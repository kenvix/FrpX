//! Windows HTTP.sys（内核态 HTTP/HTTPS）offload 桥。
//!
//! 该模块只在 Windows 编译。它把 HTTP.sys 已解析的请求转换成现有 vhost HTTP
//! 管线（`vhost::handle_http`）、frp 升级传输（WebSocket / HTTP Upgrade）与
//! 纯 HTTP 管理监听（dashboard / metricsServer）能消费的字节流，并在响应侧
//! 把 handler 写出的 HTTP/1.1 响应翻译回 HTTP.sys 的响应 API。
//!
//! * TCP/TLS/HTTP/1.1 解析、keep-alive、连接管理由内核 HTTP.sys 完成；
//! * 升级请求（101）走 HTTP.sys 的 OPAQUE 模式，之后直接裸字节双向中继；
//! * 现有 `handle_http` 的鉴权、路由、连接配额、上游池、超时、1xx/101 语义
//!   全部保留，因此行为与 raw vhost listener 尽量一致。
//!
//! 已知 HTTP.sys 约束：
//! * 除 100（内核自动生成）和 101（OPAQUE）外，HTTP.sys 不能发送 103 等
//!   interim response；这类响应会被丢弃并继续等待最终响应。
//! * 101 OPAQUE 响应里 HTTP.sys 固定把已知 `Upgrade` 头写成 `websocket`；若
//!   应用令牌不是 websocket，会额外追加一个 unknown `Upgrade: <token>`。
//! * HTTP/2 WebSocket（RFC 8441）不受支持；WS 升级只能走 HTTP/1.1。
//! * 请求 trailers 不会转发（HTTP.sys v2 的 `HTTP_REQUEST_HEADERS::TrailerCount`
//!   是保留字段，始终为 0）；CONNECT 隧道在 HTTP.sys offload 下不可用：
//!   authority-form 会被 HTTP.sys 自己以 400 拒绝，origin-form CONNECT 能到
//!   handler 但 200 之后的隧道字节不会被当作请求体，桥统一回 501 并提示改用
//!   raw listener；
//! * vhostHTTPSPort 被接管时不再做 SNI 透传，而是由 HTTP.sys 终止 TLS。
//!
//! 设计上每个请求由**独立的 OS 线程**运行（`Handle::block_on`），请求体由
//! 另一个独立读线程排进有界 channel，响应写入在 worker 线程上直接调用
//! HTTP.sys API——不占 Tokio worker 线程，也不消耗 Tokio blocking pool 的
//! 512 线程额度（否则 ~256 个慢上传就会把全部 HTTP.sys 流量饿死）。

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    io,
    pin::Pin,
    sync::{Arc, Condvar, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use nfrp_common::config::ServerConfig;
use nfrp_common::http_relay::{self, HeadParts};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

use crate::httpsys_ffi::{HttpSysDispatch, HttpSysQueue, RawHttpRequest};
use crate::registry::Registry;
use crate::vhost::{self, VhostOpts, VhostTable};

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 一次 request body 读取线程使用的块大小。
const BODY_READ_CHUNK: usize = 64 * 1024;
/// 请求体 channel 容量：有界，让 HTTP.sys 的 body 读取产生背压。
const BODY_CHANNEL_CAPACITY: usize = 8;
/// 响应头最大缓存（防御异常上游 / 错误路径无限积压）。
const MAX_RESPONSE_HEAD: usize = 1024 * 1024;
/// 每个 HTTP.sys 请求一个 handler OS 线程；显式设栈大小，避免默认 2 MiB
/// 在高并发慢上传下只保留虚拟地址空间不必要地膨胀。
const HANDLER_THREAD_STACK: usize = 2 * 1024 * 1024;
const BODY_THREAD_STACK: usize = 512 * 1024;
/// vhost 请求的独立线程闸门（管理监听另有各自的 raw 并发上限）。
const MAX_VHOST_INFLIGHT: usize = 2048;

fn vhost_request_gate() -> Arc<Semaphore> {
    static GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(Semaphore::new(MAX_VHOST_INFLIGHT)))
        .clone()
}

/// HTTP.sys 成功接管并启动的 URL 组。
///
/// `http_ports` / `https_ports` 为已成功绑定、应跳过对应 raw vhost listener 的
/// 端口。`Drop` 会显式 shutdown 所有请求队列，释放 URL 注册与接收线程。
pub(crate) struct HttpSysBound {
    pub http_ports: Vec<u16>,
    pub https_ports: Vec<u16>,
    queues: Vec<Arc<HttpSysQueue>>,
    /// 在途请求闸门；`drain_and_shutdown` 用它等在途 handler 退出。
    inflight: Option<Arc<Inflight>>,
    /// 可复用的 handler OS 线程池（`start` 时创建）。
    pool: Option<Arc<HandlerPool>>,
}

impl HttpSysBound {
    pub(crate) fn empty() -> Self {
        Self {
            http_ports: Vec::new(),
            https_ports: Vec::new(),
            queues: Vec::new(),
            inflight: None,
            pool: None,
        }
    }

    /// 是否有 HTTP.sys 队列已真正接管（管理监听 offload 用；`http_ports`
    /// 只表示 vhost 端口，管理监听不复用那套端口跳过逻辑）。
    pub(crate) fn has_queues(&self) -> bool {
        !self.queues.is_empty()
    }

    /// 本组成功绑定并启动的 URL 队列数（用于启动成功汇总）。
    pub(crate) fn queue_count(&self) -> usize {
        self.queues.len()
    }
}

impl Drop for HttpSysBound {
    fn drop(&mut self) {
        for queue in self.queues.drain(..) {
            queue.shutdown();
        }
        if let Some(pool) = self.pool.take() {
            pool.stop();
        }
    }
}

/// 一个 [`HttpSysBound`] 的在途 handler 闸门。
///
/// 每个已经派发出去的 handler 线程在 dispatch 回调里拿一个 permit 并一直
/// 持有到线程结束。`drain_and_shutdown` 用 `acquire_many(limit)` 等到所有
/// permit 归还——也就是全部在途请求都写完响应。`HttpShutdownRequestQueue`
/// 会取消“已经绑定到本进程”的请求（见 `httpsys_ffi` 的文档），所以不能在
/// 还有在途 handler 时直接 `HttpSysQueue::shutdown()`。
///
/// 等待期间新派发的请求仍可拿 permit（继续计入在途）；等全部 permit 被
/// 排空方拿到后，迟到的派发 `try_acquire_owned` 会失败并立刻回 503。
struct Inflight {
    limit: u32,
    sem: Arc<Semaphore>,
}

impl Inflight {
    fn new(limit: usize) -> Arc<Self> {
        // 调用方都是固定常量（<= MAX_VHOST_INFLIGHT），这里只做防御性夹取。
        let limit = u32::try_from(limit.max(1)).unwrap_or(u32::MAX);
        Arc::new(Self {
            limit,
            sem: Arc::new(Semaphore::new(limit as usize)),
        })
    }

    fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.sem.clone().try_acquire_owned().ok()
    }
}

type HandlerJob = Box<dyn FnOnce() + Send + 'static>;

/// 可复用的 handler OS 线程池。
///
/// 每个 HTTP.sys 请求原先都 `thread::Builder::spawn` 一个 2 MiB 栈的 OS 线程
/// （perf 审计：约 0.49 ms/请求，小 GET 比 raw 慢 1.2–1.7x 的主因）。这里让
/// 空闲 worker 复用线程：没有空闲 worker 且未到 `max` 时才新建；达到 `max`
/// 后请求在队列里等空闲 worker。慢上传（每个 handler 阻塞在请求体上）会
/// 动态把池涨到并发数，因此 >256 个慢上传仍然各自有线程、不会饿死 GET。
///
/// 线程只持有 `Arc<PoolState>`（不持有 `HttpSysBound`），`stop()` 后处理完
/// 队列里剩余的 job 就自行退出（`Drop` 不 join，避免在 Tokio current_thread
/// 测试运行时里阻塞）。空闲超过 [`POOL_IDLE_EXIT`] 的多余 worker 会自动退出，
/// 每个池保留 1 个热 worker。
struct HandlerPool {
    state: Arc<PoolState>,
}

struct PoolState {
    inner: Mutex<PoolInner>,
    cv: Condvar,
    max: usize,
}

#[derive(Default)]
struct PoolInner {
    jobs: VecDeque<HandlerJob>,
    idle: usize,
    total: usize,
    stopping: bool,
}

/// 空闲 worker 的保留时长：超时后缩容到每个池 1 个热 worker。
const POOL_IDLE_EXIT: Duration = Duration::from_secs(30);

impl HandlerPool {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(PoolState {
                inner: Mutex::new(PoolInner::default()),
                cv: Condvar::new(),
                max: max.max(1),
            }),
        })
    }

    /// 提交一个 handler job；没有空闲 worker 时按需扩容（上限 `max`）。
    fn submit(&self, job: HandlerJob) {
        let state = self.state.clone();
        let mut inner = lock(&state.inner);
        if inner.stopping {
            drop(inner);
            run_pool_job(job);
            return;
        }
        inner.jobs.push_back(job);
        if inner.idle > 0 {
            state.cv.notify_one();
            return;
        }
        if inner.total >= state.max {
            return;
        }
        inner.total += 1;
        drop(inner);
        let worker_state = state.clone();
        let spawned = std::thread::Builder::new()
            .name("nfrp-http-sys-pool".to_string())
            .stack_size(HANDLER_THREAD_STACK)
            .spawn(move || handler_worker(worker_state));
        if let Err(e) = spawned {
            warn!("无法创建 HTTP.sys handler worker 线程：{e}");
            // 回滚预占的 worker 名额，并把队列里**所有**排队的 job 在当前
            // 线程上跑掉：如果只 pop 一个，剩下的会因 total（已回滚到 0）
            // 没有 worker 接手而永远滞留，而且它们持有的 inflight permit
            // 会让 drain_and_shutdown 白等满 grace。
            let _ = drain_after_spawn_failure(&state);
        }
    }

    /// 让所有 worker 在清空剩余 job 后退出（不阻塞等待）。
    fn stop(&self) {
        let mut inner = lock(&self.state.inner);
        inner.stopping = true;
        self.state.cv.notify_all();
    }
}

/// 池 worker 的 job 执行入口：panic 不能带走 worker 线程。
///
/// 旧模型每个请求一个线程，panic 只会丢那一个线程；池里若 worker 因 panic
/// 退出而 `total` 没减，槽位就永久泄漏（total 卡在上限后不再扩容，队列里的
/// job 可能没人处理）。统一 `catch_unwind`，让 worker 继续服务。
fn run_pool_job(job: HandlerJob) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)).is_err() {
        warn!("HTTP.sys handler job panicked");
    }
}

/// spawn 失败后的收尾：归还预占的 worker 名额 + 清空队列并就地执行。
fn drain_after_spawn_failure(state: &Arc<PoolState>) -> usize {
    let jobs: Vec<HandlerJob> = {
        let mut inner = lock(&state.inner);
        inner.total = inner.total.saturating_sub(1);
        inner.jobs.drain(..).collect()
    };
    let count = jobs.len();
    for job in jobs {
        run_pool_job(job);
    }
    count
}

fn handler_worker(state: Arc<PoolState>) {
    loop {
        let job = {
            let mut inner = lock(&state.inner);
            loop {
                if let Some(job) = inner.jobs.pop_front() {
                    break Some(job);
                }
                if inner.stopping {
                    inner.total = inner.total.saturating_sub(1);
                    return;
                }
                inner.idle += 1;
                let (mut guard, wait) = state
                    .cv
                    .wait_timeout(inner, POOL_IDLE_EXIT)
                    .unwrap_or_else(|p| p.into_inner());
                guard.idle -= 1;
                inner = guard;
                if wait.timed_out() && inner.jobs.is_empty() && !inner.stopping && inner.total > 1 {
                    inner.total -= 1;
                    return;
                }
            }
        };
        if let Some(job) = job {
            run_pool_job(job);
        }
    }
}

#[derive(Debug, Clone)]
struct UrlGroup {
    https: bool,
    port: u16,
    urls: Vec<String>,
}

fn parse_url_prefix(raw: &str) -> Result<(bool, u16, String), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("空 URL 前缀".into());
    }
    let (https, rest) = if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else {
        return Err("URL 前缀必须以 http:// 或 https:// 开头".into());
    };
    if rest.is_empty() {
        return Err("URL 前缀缺少主机".into());
    }
    if rest
        .chars()
        .any(|c| c.is_whitespace() || c == '\r' || c == '\n' || c == '\0')
    {
        return Err("URL 前缀含空白或控制字符".into());
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let port = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| "IPv6 URL 前缀缺少 ]".to_string())?;
        let tail = &after_bracket[close + 1..];
        if tail.is_empty() {
            if https {
                443
            } else {
                80
            }
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("URL 前缀端口非法: {p:?}"))?
        } else {
            return Err("URL 前缀 IPv6 地址后有多余字符".into());
        }
    } else if let Some((host, p)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err("URL 前缀缺少主机".into());
        }
        p.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("URL 前缀端口非法: {p:?}"))?
    } else {
        if https {
            443
        } else {
            80
        }
    };
    let mut normalized = String::with_capacity(s.len() + 1);
    normalized.push_str(if https { "https://" } else { "http://" });
    normalized.push_str(rest);
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    Ok((https, port, normalized))
}

/// `netsh http show sslcert` 里一条 SSL 绑定的 host 部分。
#[derive(Debug, Clone, PartialEq, Eq)]
enum SslBindingHost {
    /// `*`（任意 hostname）。
    Any,
    /// `0.0.0.0`：所有 IPv4 地址的默认证书。
    Ipv4Wildcard,
    /// `[::]`：所有 IPv6 地址的默认证书。
    Ipv6Wildcard,
    /// 具体 IP 地址的绑定。
    Ip(std::net::IpAddr),
    /// `hostnameport=...` 绑定（小写、去尾点）。
    Hostname(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SslBinding {
    host: SslBindingHost,
    port: u16,
}

/// `netsh http show sslcert` 的解析结果。
#[derive(Debug, Default)]
struct SslCertInfo {
    /// 输出里出现过的所有端口。保留旧的“冒号后跟数字”扫描作为兜底，
    /// 这样即使 `netsh` 输出被本地化/格式微调，显式 `httpsUrlPrefixes` 的
    /// “该端口有 SSL 绑定”判定也不会退化。
    ports: HashSet<u16>,
    /// 结构化的 `IP:port` / `Hostname:port` 行；只有它能回答“证书覆盖了
    /// 哪些 host”。
    bindings: Vec<SslBinding>,
}

fn parse_ssl_binding_authority(value: &str, is_ip: bool) -> Option<SslBinding> {
    let value = value.trim();
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let port = rest[close + 1..].trim_start().strip_prefix(':')?.trim();
        (host, port)
    } else {
        let (host, port) = value.rsplit_once(':')?;
        (host.trim(), port.trim())
    };
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let host = if host == "*" {
        SslBindingHost::Any
    } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) if v4.is_unspecified() => SslBindingHost::Ipv4Wildcard,
            std::net::IpAddr::V6(v6) if v6.is_unspecified() => SslBindingHost::Ipv6Wildcard,
            other => SslBindingHost::Ip(other),
        }
    } else if !is_ip {
        SslBindingHost::Hostname(host.trim_end_matches('.').to_ascii_lowercase())
    } else {
        // `IP:port` 里出现非 IP 文本：不参与覆盖判定。
        return None;
    };
    Some(SslBinding { host, port })
}

/// 解析一条 `netsh http show sslcert` 的 `IP:port` / `Hostname:port` 行。
///
/// 形如（`netsh` 的标签是英文，值形如 `0.0.0.0:443` / `localhost:443`）：
/// `    IP:port                      : 0.0.0.0:443`
fn parse_ssl_binding_line(line: &str) -> Option<SslBinding> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (is_ip, rest) = lower
        .strip_prefix("ip:port")
        .map(|rest| (true, rest))
        .or_else(|| {
            lower
                .strip_prefix("hostname:port")
                .map(|rest| (false, rest))
        })?;
    let rest = &trimmed[trimmed.len() - rest.len()..];
    let value = rest.trim_start().strip_prefix(':')?.trim();
    parse_ssl_binding_authority(value, is_ip)
}

fn parse_ssl_cert_output(text: &str) -> SslCertInfo {
    let mut info = SslCertInfo::default();
    // 旧的宽松扫描：只用来守“端口上有没有绑定”的布尔问题。
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b':' {
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == i + 1 {
            continue;
        }
        if let Ok(port) = text[i + 1..j].parse::<u16>() {
            if port > 0 {
                info.ports.insert(port);
            }
        }
    }
    for line in text.lines() {
        if let Some(binding) = parse_ssl_binding_line(line) {
            info.ports.insert(binding.port);
            info.bindings.push(binding);
        }
    }
    info
}

/// 读取 HTTP.sys SSL 证书绑定（`netsh http show sslcert`）。
///
/// HTTP.sys HTTPS 的证书只能来自 LocalMachine 上下文；没有绑定时 TLS 握手会
/// 直接失败，所以显式 `httpsUrlPrefixes` 受“端口上存在绑定”检查保护。
fn ssl_cert_info() -> SslCertInfo {
    let output = match std::process::Command::new("netsh")
        .args(["http", "show", "sslcert"])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            debug!("无法运行 netsh http show sslcert: {e}");
            return SslCertInfo::default();
        }
    };
    parse_ssl_cert_output(&String::from_utf8_lossy(&output.stdout))
}

/// 是否值得运行 `netsh http show sslcert`。
///
/// 只在可能有 HTTPS 前缀时探测：显式 https 列表（含错写进 http 列表里的
/// https URL），或 `vhostHTTPSPort` 可能被自动接管（非 mux、非主监听端口）。
/// 纯 HTTP 部署不再为一次 ~300ms 的 netsh 子进程买单。
fn needs_ssl_cert_probe(
    cfg: &ServerConfig,
    bind_port: u16,
    mux_https: bool,
    parsed_has_https: bool,
) -> bool {
    parsed_has_https
        || (!mux_https
            && cfg
                .vhost_https_port
                .is_some_and(|port| port > 0 && port != bind_port))
}

/// 从 URL 前缀里取 host（IPv6 去方括号，去端口；`+` 原样返回）。
fn url_prefix_host(raw: &str) -> Option<String> {
    let rest = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(after) = authority.strip_prefix('[') {
        let close = after.find(']')?;
        return Some(after[..close].to_string());
    }
    Some(
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
            .to_string(),
    )
}

fn ssl_binding_covers_host(binding: &SslBindingHost, prefix_host: &str) -> bool {
    let is_v4 = prefix_host.parse::<std::net::Ipv4Addr>().is_ok();
    let is_v6 = prefix_host.parse::<std::net::Ipv6Addr>().is_ok();
    let is_localhost = prefix_host.eq_ignore_ascii_case("localhost");
    match binding {
        SslBindingHost::Any => true,
        // `+` 是强通配；只要有一族 IP 的默认证书就认为可接管（与 raw
        // listener 在 bindAddr=0.0.0.0 时实际只开 IPv4 的口径一致）。
        SslBindingHost::Ipv4Wildcard => is_v4 || is_localhost || prefix_host == "+",
        SslBindingHost::Ipv6Wildcard => is_v6 || is_localhost || prefix_host == "+",
        SslBindingHost::Ip(ip) => {
            if let Ok(host_ip) = prefix_host.parse::<std::net::IpAddr>() {
                host_ip == *ip
            } else {
                is_localhost && ip.is_loopback()
            }
        }
        SslBindingHost::Hostname(name) => prefix_host.eq_ignore_ascii_case(name),
    }
}

/// 这些自动推导出的 HTTPS 前缀，是否都被同一端口上某条 SSL 绑定覆盖。
///
/// 自动接管会把原来“任意 SNI 都透传给 `https` 代理”的行为换成“HTTP.sys
/// 按 sslcert 终止 TLS”。若只绑定了 `hostnameport=example.com:443`，那么
/// 其他域名的 TLS 会握手失败；要求覆盖才能自动接管，避免静默破坏 SNI 透传。
/// 显式 `httpsUrlPrefixes` 是用户主动选择，不受这个覆盖检查限制。
fn ssl_bindings_cover(bindings: &[SslBinding], port: u16, urls: &[String]) -> bool {
    !urls.is_empty()
        && urls.iter().all(|url| {
            let Some(host) = url_prefix_host(url) else {
                return false;
            };
            bindings.iter().any(|binding| {
                binding.port == port && ssl_binding_covers_host(&binding.host, &host)
            })
        })
}

/// 根据 raw vhost listener 实际绑定的地址推导默认 HTTP.sys URL 前缀。
///
/// HTTP.sys 的 URL 前缀 host 同时决定监听地址与 Host 路由：`127.0.0.1` /
/// `[::1]` 是 IP 路由（接受任意 Host），而 `localhost` 只看 Host。为了让
/// `bindAddr = "127.0.0.1"` 的部署仍能路由自定义域名且不暴露到其他网卡，
/// IP 字面量直接作为前缀、通配地址用 `+`；`localhost` 用两个回环 IP 前缀。
/// 其他主机名无法在不额外解析 DNS 的情况下安全映射，自动模式会跳过并让
/// 用户显式配置 `httpUrlPrefixes`（raw listener 保持工作）。
fn default_url_prefixes(host: &str, port: u16, https: bool) -> Result<Vec<String>, String> {
    let scheme = if https { "https" } else { "http" };
    let host = host.trim();
    let authorities: Vec<String> = match host {
        "" | "0.0.0.0" | "::" | "*" | "+" => vec!["+".to_string()],
        "localhost" => {
            if https {
                // 自动 HTTPS 通常依赖 hostnameport=localhost 的 SSL 绑定。
                vec!["localhost".to_string()]
            } else {
                vec!["127.0.0.1".to_string(), "[::1]".to_string()]
            }
        }
        "::1" => vec!["[::1]".to_string()],
        h if h.parse::<std::net::Ipv4Addr>().is_ok() => vec![h.to_string()],
        h if h.parse::<std::net::Ipv6Addr>().is_ok() => vec![format!("[{h}]")],
        other => {
            return Err(format!(
                "bindAddr/proxyBindAddr {other:?} 不是 IP 字面量，无法自动推导 HTTP.sys URL 前缀；\
                 请显式配置 [httpSys] httpUrlPrefixes / httpsUrlPrefixes，或设 enable=false"
            ))
        }
    };
    Ok(authorities
        .into_iter()
        .map(|a| format!("{scheme}://{a}:{port}/"))
        .collect())
}

/// 计算本次启动应交给 HTTP.sys 的 URL 组。
///
/// 规则：
/// * 显式 `httpUrlPrefixes` / `httpsUrlPrefixes` 优先；
/// * 为空时，Windows 默认从 `vhostHTTPPort` 派生 `http://+:{port}/`；
/// * HTTPS 默认派生仅在对应端口已存在 **覆盖推导出的全部前缀 host** 的
///   HTTP.sys SSL 绑定时启用（否则保留原有 raw SNI 监听；只绑定了某个
///   hostname 的 sslcert 不能自动接管“任意 SNI 透传”的 vhostHTTPSPort）；
/// * 与主监听端口（`bindPort`）相同的端口不改由 HTTP.sys 接管，避免两个
///   listener 抢同一端口。
fn effective_groups(
    cfg: &ServerConfig,
    bind_port: u16,
    mux_http: bool,
    mux_https: bool,
) -> Vec<UrlGroup> {
    let mut parsed: Vec<(bool, u16, String)> = Vec::new();
    let mut explicit_https_ports: Vec<u16> = Vec::new();

    let mut collect = |list: &[String], expected_https: bool, parsed: &mut Vec<_>| {
        for raw in list {
            match parse_url_prefix(raw) {
                Ok((https, port, url)) => {
                    if https != expected_https {
                        warn!(
                            "httpSys URL 前缀写错段（{} 列表）：{raw}；按实际 scheme 处理",
                            if expected_https {
                                "httpsUrlPrefixes"
                            } else {
                                "httpUrlPrefixes"
                            }
                        );
                    }
                    if https && expected_https {
                        explicit_https_ports.push(port);
                    }
                    parsed.push((https, port, url));
                }
                Err(e) => {
                    warn!("httpSys URL 前缀非法，已忽略 {raw:?}: {e}");
                }
            }
        }
    };
    collect(&cfg.http_sys.http_url_prefixes, false, &mut parsed);
    collect(&cfg.http_sys.https_url_prefixes, true, &mut parsed);

    let explicit_http = !cfg.http_sys.http_url_prefixes.is_empty();
    let explicit_https = !cfg.http_sys.https_url_prefixes.is_empty();
    let bind_host = cfg.effective_proxy_bind_addr();

    // 纯 HTTP offload 不需要证书绑定信息：`netsh http show sslcert` 每次要启动
    // 一个子进程（本机实测 ~295ms，占了 HTTP.sys 启动耗时的大头）。只有真的
    // 可能出现 HTTPS 前缀（显式 https 列表 / 可自动接管的 vhostHTTPSPort /
    // 错写到 http 列表里的 https URL）才去探测。
    let ssl = if needs_ssl_cert_probe(
        cfg,
        bind_port,
        mux_https,
        parsed.iter().any(|(https, _, _)| *https),
    ) {
        ssl_cert_info()
    } else {
        SslCertInfo::default()
    };
    let bound_ssl_ports = &ssl.ports;

    if !explicit_http && !mux_http {
        if let Some(port) = cfg.vhost_http_port.filter(|p| *p > 0) {
            if port != bind_port {
                // 不能一律用 `+`：raw listener 跟随 bindAddr/proxyBindAddr，若只绑
                // 回环地址，HTTP.sys 用通配前缀会把 vhost 暴露到所有网卡。
                match default_url_prefixes(bind_host, port, false) {
                    Ok(urls) => parsed.extend(urls.into_iter().map(|u| (false, port, u))),
                    Err(e) => warn!("httpSys 自动推导 HTTP 前缀跳过：{e}"),
                }
            }
        }
    }
    if !explicit_https && !mux_https {
        if let Some(port) = cfg.vhost_https_port.filter(|p| *p > 0) {
            if port != bind_port {
                match default_url_prefixes(bind_host, port, true) {
                    Ok(urls) => {
                        if ssl_bindings_cover(&ssl.bindings, port, &urls) {
                            parsed.extend(urls.into_iter().map(|u| (true, port, u)));
                        } else if bound_ssl_ports.contains(&port) {
                            warn!(
                                "httpSys 自动 HTTPS 跳过 :{port}：端口上已有 HTTP.sys SSL 绑定，\
                                 但没有一条覆盖推导出的全部前缀 {urls:?}（常见于仅绑定了某个 \
                                 hostnameport 的 sslcert）。继续使用 raw SNI 透传；如要由 HTTP.sys \
                                 终止 TLS，请显式配置 httpsUrlPrefixes 或补一条覆盖这些地址的 SSL 绑定"
                            );
                        } else {
                            debug!(
                                "vhostHTTPSPort :{port} 尚无 HTTP.sys SSL 绑定，保留 raw SNI listener"
                            );
                        }
                    }
                    Err(e) => warn!("httpSys 自动推导 HTTPS 前缀跳过：{e}"),
                }
            }
        }
    }

    // 显式 HTTPS 前缀但端口没有 SSL 绑定时给出明确 warning（远端 TLS 必然失败）。
    if explicit_https {
        let mut checked: HashSet<u16> = HashSet::new();
        for port in explicit_https_ports {
            if checked.insert(port) && !bound_ssl_ports.contains(&port) {
                warn!(
                    "httpSys httpsUrlPrefixes 包含端口 {port}，但未发现 HTTP.sys SSL 证书绑定；\
                     请用 netsh http add sslcert ... 绑定到 LocalMachine\\My，否则 HTTPS offload 会回退 raw listener"
                );
            }
        }
    }

    let mut groups: BTreeMap<(bool, u16), Vec<String>> = BTreeMap::new();
    let mut invalid: HashSet<(bool, u16)> = HashSet::new();
    for (https, port, url) in parsed {
        // 与主监听同端口：HTTP.sys URL 组与 raw main listener 抢端口；跳过。
        if port == bind_port {
            warn!(
                "httpSys URL {} 与主监听端口 {bind_port} 冲突，已跳过 HTTP.sys 接管",
                url
            );
            invalid.insert((https, port));
            continue;
        }
        // 无法检测证书绑定的端口（显式 https）不交给 HTTP.sys，保留 raw。
        if https && !bound_ssl_ports.contains(&port) {
            invalid.insert((https, port));
            continue;
        }
        groups.entry((https, port)).or_default().push(url);
    }

    let mut out = Vec::new();
    for ((https, port), urls) in groups {
        if invalid.contains(&(https, port)) {
            continue;
        }
        out.push(UrlGroup { https, port, urls });
    }
    out
}

/// 启动 HTTP.sys offload。返回仍成功绑定并可用的端口集合；任何组的绑定失败
/// 都会 warning 并回退到 raw listener（由调用方按返回端口决定是否启动 raw）。
pub(crate) fn start(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    table: Arc<VhostTable>,
    http_opts: VhostOpts,
    bind_port: u16,
    mux_http: bool,
    mux_https: bool,
) -> HttpSysBound {
    let mut bound = HttpSysBound::empty();
    if !cfg.http_sys.enable {
        return bound;
    }
    let groups = effective_groups(cfg, bind_port, mux_http, mux_https);
    if groups.is_empty() {
        debug!("httpSys enabled but no effective URL prefixes; using raw listeners");
        return bound;
    }
    let handle = tokio::runtime::Handle::current();
    let inflight = Inflight::new(MAX_VHOST_INFLIGHT);
    let pool = HandlerPool::new(MAX_VHOST_INFLIGHT);
    for group in groups {
        let dispatch = make_dispatch(
            handle.clone(),
            cfg.clone(),
            registry.clone(),
            table.clone(),
            http_opts.clone(),
            group.port,
            inflight.clone(),
            pool.clone(),
        );
        if let Some(queue) = start_url_group(group.https, group.port, &group.urls, dispatch) {
            if group.https && cfg.vhost_https_port == Some(group.port) {
                warn!(
                    "HTTP.sys 已接管 vhostHTTPSPort :{}：TLS 在 HTTP.sys 终止，请求按 http vhost 路由；\
                     https 类型 SNI 透传代理在该端口不再生效（如需保留请设 [httpSys] enable=false 或换端口）",
                    group.port
                );
            }
            if group.https {
                bound.https_ports.push(group.port);
            } else {
                bound.http_ports.push(group.port);
            }
            bound.queues.push(queue);
            bound.inflight = Some(inflight.clone());
            bound.pool = Some(pool.clone());
        }
    }
    bound
}

/// 绑定一个 (scheme, port) 组并启动接收线程；失败时打印 warning 并返回
/// `None`，调用方据此回退 raw listener。
fn start_url_group(
    https: bool,
    port: u16,
    urls: &[String],
    dispatch: HttpSysDispatch,
) -> Option<Arc<HttpSysQueue>> {
    let scheme = if https { "https" } else { "http" };
    let (outcomes, result) = HttpSysQueue::bind_report(urls);
    let queue = match result {
        Ok(q) => q,
        Err(e) => {
            warn!(
                "HTTP.sys 绑定 {scheme}:{port} 失败；仅当配置了对应 raw vhost 端口时才回退 raw listener：{e}"
            );
            return None;
        }
    };
    if outcomes.iter().any(|o| !o.is_bound()) {
        let details = outcomes
            .iter()
            .filter_map(|o| o.error().map(|e| format!("{}: {e}", o.url)))
            .collect::<Vec<_>>()
            .join("; ");
        warn!(
            "HTTP.sys 绑定 {scheme}:{port} 部分 URL 失败；仅当配置了对应 raw vhost 端口时才回退 raw listener：{details}"
        );
        queue.shutdown();
        return None;
    }
    match queue.start(dispatch) {
        Ok(()) => {
            info!(
                "HTTP.sys offload 已启用：{scheme}:{port}（{} 个 URL 前缀）",
                outcomes.len()
            );
            Some(queue)
        }
        Err(e) => {
            warn!(
                "HTTP.sys 启动接收线程失败 {scheme}:{port}；仅当配置了对应 raw vhost 端口时才回退 raw listener：{e}"
            );
            queue.shutdown();
            None
        }
    }
}

/// 优雅关闭全部 HTTP.sys bound：先让各请求队列停止派发新请求
/// （`HttpServerStateProperty = inactive`），再等在途 handler 写完响应，最后才
/// `HttpSysQueue::shutdown()`。
///
/// 顺序很重要：`HttpShutdownRequestQueue` 会取消已经绑定到本进程的请求；先
/// `begin_drain` 再等在途计数归零，正在处理的请求就能完整送达。等待有 grace
/// 上限，超时后仍会强制 shutdown（此时在途请求会被取消）。
///
/// 返回是否在 grace 内排空。`StartupTasks::drop` 的 abort 路径是同步的，不走
/// 这里（会直接 `HttpSysBound::drop` → `shutdown()`）。
pub(crate) async fn drain_and_shutdown(bounds: &[Arc<HttpSysBound>], grace: Duration) -> bool {
    if bounds.is_empty() {
        return true;
    }
    for bound in bounds {
        for queue in &bound.queues {
            if let Err(e) = queue.begin_drain() {
                warn!("HTTP.sys 请求队列进入 drain 状态失败（将在超时后强制关闭）：{e}");
            }
        }
    }
    let deadline = tokio::time::Instant::now() + grace;
    let mut all_drained = true;
    for bound in bounds {
        let Some(inflight) = bound.inflight.as_ref() else {
            for queue in &bound.queues {
                queue.shutdown();
            }
            if let Some(pool) = &bound.pool {
                pool.stop();
            }
            continue;
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let waited =
            tokio::time::timeout(remaining, inflight.sem.acquire_many(inflight.limit)).await;
        match waited {
            Ok(Ok(permits)) => {
                for queue in &bound.queues {
                    queue.shutdown();
                }
                if let Some(pool) = &bound.pool {
                    pool.stop();
                }
                // 拿到全部 permit 后到 shutdown 完成前，迟到的派发会快速 503。
                drop(permits);
            }
            Ok(Err(e)) => {
                all_drained = false;
                warn!("HTTP.sys 在途请求闸门意外关闭（{e}）；强制关闭队列");
                for queue in &bound.queues {
                    queue.shutdown();
                }
                if let Some(pool) = &bound.pool {
                    pool.stop();
                }
            }
            Err(_) => {
                all_drained = false;
                warn!(
                    grace_ms = grace.as_millis() as u64,
                    "HTTP.sys 优雅关闭等待在途请求超时，强制关闭（未完成的请求会被取消）"
                );
                for queue in &bound.queues {
                    queue.shutdown();
                }
                if let Some(pool) = &bound.pool {
                    pool.stop();
                }
            }
        }
    }
    all_drained
}

#[allow(clippy::too_many_arguments)]
fn make_dispatch(
    handle: tokio::runtime::Handle,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    local_port: u16,
    inflight: Arc<Inflight>,
    pool: Arc<HandlerPool>,
) -> HttpSysDispatch {
    Arc::new(move |queue, req| {
        let handle = handle.clone();
        let cfg = cfg.clone();
        let registry = registry.clone();
        let table = table.clone();
        let opts = opts.clone();
        let inflight = inflight.clone();
        let pool = pool.clone();
        let gate = vhost_request_gate();
        let Ok(permit) = gate.clone().try_acquire_owned() else {
            send_plain_response(
                &queue,
                req.request_id,
                503,
                "Service Unavailable",
                "HTTP.sys vhost 并发已达上限\n",
                true,
            );
            return;
        };
        // 排空开始后（全部 permit 已被 drain 方拿走）迟到的派发直接 503；
        // 等待期间仍允许新请求进入，它们同样计入在途。
        let Some(inflight_permit) = inflight.try_acquire() else {
            send_plain_response(
                &queue,
                req.request_id,
                503,
                "Service Unavailable",
                "HTTP.sys 正在关闭\n",
                true,
            );
            return;
        };
        // 回调运行在 HTTP.sys 接收线程上，不能阻塞；交给可复用 OS worker 池
        // （不是 Tokio blocking pool：慢上传数量不受 max_blocking_threads(512)
        // 限制，池按需增长到 MAX_VHOST_INFLIGHT；小 GET 复用空闲线程）。
        pool.submit(Box::new(move || {
            let _inflight_permit = inflight_permit;
            let _permit = permit;
            // `Handle::block_on` 对 >16 KiB 的 future 会经 Tokio AutoBox 做一次
            // `Box::pin`（perf 审计：handle_request future 约 28.5 KiB，HTTP.sys
            // 每请求因此多分配 28.5 KiB）。先进入 runtime 上下文，再用 futures
            // 的 block_on 直接轮询未装箱 future（IO/timer 驱动仍由 runtime 的
            // block_on 线程驱动，语义与 Handle::block_on 相同）。
            let _enter = handle.enter();
            let _ = futures::executor::block_on(handle_request(
                queue, req, cfg, registry, table, opts, local_port,
            ));
        }));
    })
}

// ---------------------------------------------------------------------------
// 管理监听（webServer / metricsServer）HTTP.sys offload
// ---------------------------------------------------------------------------

/// 管理监听的服务类型。
#[derive(Clone)]
enum AdminKind {
    Dashboard(crate::dashboard::DashboardAuth),
    Metrics(Option<nfrp_common::metrics_http::MetricsHandler>),
}

/// 尝试把纯 HTTP 的 `webServer` 监听交给 HTTP.sys。
///
/// 只应在未配置 `[webServer.tls]` 时调用：HTTP.sys 使用自己的 sslcert
/// 绑定，不会加载 `webServer.tls.certFile/keyFile`。失败时返回空 bound，
/// 调用方回退 raw `TcpListener`。
pub(crate) fn start_dashboard(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    auth: crate::dashboard::DashboardAuth,
    host: &str,
    port: u16,
    bind_port: u16,
) -> HttpSysBound {
    start_admin(
        AdminKind::Dashboard(auth),
        "webServer",
        host,
        port,
        bind_port,
        cfg,
        registry,
    )
}

/// 尝试把纯 HTTP 的 `metricsServer` 监听交给 HTTP.sys（仅无 TLS 时）。
pub(crate) fn start_metrics(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    handler: Option<nfrp_common::metrics_http::MetricsHandler>,
    host: &str,
    port: u16,
    bind_port: u16,
) -> HttpSysBound {
    start_admin(
        AdminKind::Metrics(handler),
        "metricsServer",
        host,
        port,
        bind_port,
        cfg,
        registry,
    )
}

#[allow(clippy::too_many_arguments)]
fn start_admin(
    kind: AdminKind,
    listener: &'static str,
    host: &str,
    port: u16,
    bind_port: u16,
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
) -> HttpSysBound {
    let mut bound = HttpSysBound::empty();
    if !cfg.http_sys.enable {
        return bound;
    }
    if admin_port_conflicts(cfg, port, bind_port, listener) {
        return bound;
    }
    let urls = match default_url_prefixes(host, port, false) {
        Ok(urls) => urls,
        Err(e) => {
            warn!("httpSys {listener} 自动推导 URL 前缀跳过（回退 raw listener）：{e}");
            return bound;
        }
    };
    let loopback_only = admin_loopback_only(host);
    let max_conns = match &kind {
        AdminKind::Dashboard(_) => crate::dashboard::MAX_DASHBOARD_CONNS,
        AdminKind::Metrics(_) => nfrp_common::metrics_http::MAX_METRICS_CONNS,
    };
    let gate = Arc::new(Semaphore::new(max_conns));
    let inflight = Inflight::new(max_conns);
    let pool = HandlerPool::new(max_conns);
    let dispatch = make_admin_dispatch(
        tokio::runtime::Handle::current(),
        cfg.clone(),
        registry.clone(),
        kind,
        loopback_only,
        gate,
        inflight.clone(),
        pool.clone(),
        port,
    );
    if let Some(queue) = start_url_group(false, port, &urls, dispatch) {
        info!("HTTP.sys offload 已接管 {listener} :{port}（loopback_only={loopback_only}）");
        bound.queues.push(queue);
        bound.inflight = Some(inflight);
        bound.pool = Some(pool);
    }
    bound
}

/// 管理监听与主端口 / vhost / 另一管理监听撞端口时不做自动 HTTP.sys
/// 接管，避免两个队列在同一端口上出现不确定的 Host 路由；回退 raw 后
/// 由原有 bind 逻辑给出错误。
fn admin_port_conflicts(cfg: &ServerConfig, port: u16, bind_port: u16, listener: &str) -> bool {
    let mut conflict = if port == bind_port {
        Some("主监听端口")
    } else if cfg.vhost_http_port == Some(port) {
        Some("vhostHTTPPort")
    } else if cfg.vhost_https_port == Some(port) {
        Some("vhostHTTPSPort")
    } else if cfg.tcpmux_http_connect_port == Some(port) {
        Some("tcpmuxHTTPConnectPort")
    } else if cfg
        .http_sys
        .http_url_prefixes
        .iter()
        .chain(cfg.http_sys.https_url_prefixes.iter())
        .filter_map(|raw| parse_url_prefix(raw).ok())
        .any(|(_, p, _)| p == port)
    {
        Some("httpSys 显式 URL 前缀")
    } else if listener == "webServer" {
        (cfg.metrics_server.is_enabled() && cfg.metrics_server.port == port)
            .then_some("metricsServer")
    } else {
        (cfg.effective_dashboard_port() == Some(port)).then_some("webServer")
    };
    if conflict.is_none() {
        // 第三个管理端口（例如同时配置 dashboard_port 与 webServer.port）可能
        // 与显式前缀同端口；上面已按解析结果覆盖，这里只剩正常情况。
        return false;
    }
    let owner = conflict.take().unwrap_or("其他监听");
    warn!("httpSys {listener} :{port} 与 {owner} 冲突，跳过 HTTP.sys 接管（回退 raw listener）");
    true
}

/// 管理监听的回环判定。与 raw 路径 `listener.local_addr()` 的口径一致：
/// IP 前缀绑定在回环 IP 上才算 loopback_only；`+` 通配不算。
fn admin_loopback_only(host: &str) -> bool {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(h);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_admin_dispatch(
    handle: tokio::runtime::Handle,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    kind: AdminKind,
    loopback_only: bool,
    gate: Arc<Semaphore>,
    inflight: Arc<Inflight>,
    pool: Arc<HandlerPool>,
    local_port: u16,
) -> HttpSysDispatch {
    Arc::new(move |queue, req| {
        let handle = handle.clone();
        let cfg = cfg.clone();
        let registry = registry.clone();
        let kind = kind.clone();
        let gate = gate.clone();
        let inflight = inflight.clone();
        let pool = pool.clone();
        let Some(inflight_permit) = inflight.try_acquire() else {
            send_plain_response(
                &queue,
                req.request_id,
                503,
                "Service Unavailable",
                "HTTP.sys 正在关闭\n",
                true,
            );
            return;
        };
        pool.submit(Box::new(move || {
            let _inflight_permit = inflight_permit;
            let _ = handle.block_on(handle_admin_request(
                queue,
                req,
                cfg,
                registry,
                kind,
                loopback_only,
                gate,
                local_port,
            ));
        }));
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_admin_request(
    queue: Arc<HttpSysQueue>,
    req: RawHttpRequest,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    kind: AdminKind,
    loopback_only: bool,
    gate: Arc<Semaphore>,
    local_port: u16,
) -> io::Result<()> {
    debug!(
        peer = %req.peer,
        method = %req.method,
        raw_url = %req.raw_url,
        host = %req.host,
        is_http2 = req.is_http2,
        has_body = req.has_body,
        "HTTP.sys 收到管理请求"
    );
    // HTTP.sys 在 absolute-form 请求里会保留 `http://host/path?x`；dashboard /
    // metricsServer 的 http1::read_request 只按普通 origin-form 切 path，
    // 所以先归一化请求目标（vhost 路径的 target_path 只用于路由，不改写请求）。
    let mut normalized = req.clone();
    normalized.raw_url = origin_form_target(&req.raw_url);
    let synthetic = match build_synthetic(&normalized) {
        Ok(s) => s,
        Err(e) => {
            debug!(peer = %req.peer, "HTTP.sys 管理请求无法转换为内部 HTTP/1.1：{e}");
            send_plain_response(
                &queue,
                req.request_id,
                400,
                "Bad Request",
                "非法的 HTTP 请求\n",
                true,
            );
            return Ok(());
        }
    };

    // 与 raw dashboard / metricsServer 的 accept 顺序一致：ACL 在 gate 与 handler
    // 之前（两类管理监听都检查；metrics 的 raw 路径在 metrics_http 内检查）。
    if !admin_acl_allows(&registry, req.peer, local_port) {
        send_plain_response(
            &queue,
            req.request_id,
            403,
            "Forbidden",
            "Forbidden\n",
            true,
        );
        return Ok(());
    }
    // 与 raw accept 的并发闸门同义：拿不到许可就快速拒绝（raw 直接断开）。
    let _permit = match gate.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            send_plain_response(
                &queue,
                req.request_id,
                503,
                "Service Unavailable",
                "Service Unavailable\n",
                true,
            );
            return Ok(());
        }
    };

    let visitor = HttpSysVisitor::new(
        queue.clone(),
        req.request_id,
        synthetic.head.to_bytes(),
        synthetic.want_body,
        synthetic.is_head,
        synthetic.body_mode,
    );
    let result: anyhow::Result<()> = match kind {
        AdminKind::Dashboard(auth) => {
            crate::dashboard::handle(
                visitor.clone(),
                req.peer,
                registry,
                auth,
                cfg,
                false,
                loopback_only,
            )
            .await
        }
        AdminKind::Metrics(handler) => {
            nfrp_common::metrics_http::handle_connection(
                visitor.clone(),
                Arc::new(cfg.metrics_server.clone()),
                handler,
                "http",
                loopback_only,
            )
            .await
        }
    };
    let failed = result.is_err();
    if let Err(e) = result {
        debug!(peer = %req.peer, "HTTP.sys 管理请求结束：{e:#}");
    }
    visitor.finish_with_disconnect(failed);
    Ok(())
}

/// 把 absolute-form 请求目标（`http://host/path?x=1`）转成 origin-form
/// （`/path?x=1`）；origin-form 原样返回。
fn origin_form_target(raw_url: &str) -> String {
    let rest = match raw_url
        .strip_prefix("http://")
        .or_else(|| raw_url.strip_prefix("https://"))
    {
        Some(rest) => rest,
        None => {
            return if raw_url.is_empty() {
                "/".to_string()
            } else {
                raw_url.to_string()
            }
        }
    };
    match rest.find(['/', '?', '#']) {
        Some(i) if rest.as_bytes()[i] == b'/' => rest[i..].to_string(),
        Some(i) => format!("/{}", &rest[i..]),
        None => "/".to_string(),
    }
}

fn admin_acl_allows(registry: &Registry, peer: std::net::SocketAddr, port: u16) -> bool {
    let sec = registry.security();
    match sec.check_ip(peer.ip()) {
        Ok(()) => true,
        Err(reason) => {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .ip(peer.ip().to_string())
                    .detail(format!("{reason}（管理监听数据面 HTTP.sys :{port}）")),
            );
            debug!(%peer, "HTTP.sys 管理面板 IP ACL 拒绝：{reason}");
            false
        }
    }
}

fn target_path(raw_url: &str) -> String {
    target_with_query(raw_url)
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string()
}

/// 去掉 absolute-form 的 scheme/authority，但保留 query/fragment；用于与
/// WebSocket / HTTP Upgrade 的精确 `GET {path} ` 请求行口径对齐。
///
/// `http://example.com?x=1` / `http://example.com` 这种没有 `/` 的
/// absolute-form 也要补成 `/?x=1` / `/`——旧实现会返回 `example.com?x=1`，
/// 导致 vhost 的 location 前缀匹配失败（404）。
fn target_with_query(raw_url: &str) -> String {
    let rest = if let Some(r) = raw_url.strip_prefix("http://") {
        r
    } else if let Some(r) = raw_url.strip_prefix("https://") {
        r
    } else {
        raw_url
    };
    if rest.starts_with('/') {
        return rest.to_string();
    }
    if let Some(i) = rest.find('/') {
        return rest[i..].to_string();
    }
    let absolute = rest.len() != raw_url.len();
    if absolute {
        // 有 scheme/authority 但没路径：保留 query/fragment，补 `/`。
        return match rest.find(['?', '#']) {
            Some(i) => format!("/{}", &rest[i..]),
            None => "/".to_string(),
        };
    }
    if raw_url.is_empty() {
        "/".to_string()
    } else {
        rest.to_string()
    }
}

fn method_is_head(method: &str) -> bool {
    method.eq_ignore_ascii_case("HEAD")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    None,
    Fixed(u64),
    Chunked,
}

struct SyntheticRequest {
    head: HeadParts,
    target_path: String,
    raw_target: String,
    upgrade: bool,
    is_head: bool,
    body_mode: BodyMode,
    want_body: bool,
}

fn build_synthetic(req: &RawHttpRequest) -> Result<SyntheticRequest, String> {
    let upgrade_header = req.header("upgrade").map(str::trim).unwrap_or("");
    let connection = req.header("connection").unwrap_or("");
    let connection_tokens: Vec<String> = connection
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    let wants_upgrade = !upgrade_header.is_empty()
        && connection_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case("upgrade"));
    let te_chunked = req
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .any(|(_, value)| {
            value
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        });
    let cl_orig = req
        .header("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let has_body = req.has_body || te_chunked || cl_orig.unwrap_or(0) > 0;
    let body_mode = if has_body {
        if te_chunked {
            BodyMode::Chunked
        } else if let Some(n) = cl_orig.filter(|n| *n > 0) {
            BodyMode::Fixed(n)
        } else {
            // HTTP/2 或被 HTTP.sys 解块后没有 CL 的请求：用 chunked 重新分帧。
            BodyMode::Chunked
        }
    } else {
        BodyMode::None
    };
    let is_connect = req.method.eq_ignore_ascii_case("CONNECT");
    // 101 响应也可能出现在没有 Upgrade 请求头的普通请求上（上游行为）；
    // CONNECT 200 之后同样是裸隧道。两者都需要在响应后能继续读客户端字节。
    let want_body = has_body || wants_upgrade || is_connect;

    let mut headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 3);
    let mut te_values: Vec<String> = Vec::new();
    let mut saw_host = false;
    for (name, value) in &req.headers {
        // 保留原始 Transfer-Encoding 值（所有同名头），让 handle_http 的
        // Go 口径 framing 校验看到与 raw 路径相同的输入：`identity, chunked`
        // / `chunked, gzip` / 两个 TE 头都应按官方返回 501，而不是被桥统一
        // 改写成合法 `chunked` 后放行。缺 TE 的 HTTP/2 请求才用合成的 chunked。
        if name.eq_ignore_ascii_case("transfer-encoding") {
            te_values.push(value.clone());
            continue;
        }
        if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        // HTTP.sys 已剥掉原始 Connection 头；其点名的逐跳字段必须在合成请求
        // 里自行删除，否则 handle_http 的 strip_hop_by_hop 看不到 Connection
        // 令牌，会把 X-Hop 之类泄漏给内网服务。
        if connection_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(name))
            && !name.eq_ignore_ascii_case("upgrade")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        headers.push((name.clone(), value.clone()));
    }
    if !saw_host && !req.host.is_empty() {
        headers.push(("Host".to_string(), req.host.clone()));
    }
    headers.push((
        "Connection".to_string(),
        if wants_upgrade {
            "Upgrade".to_string()
        } else {
            "keep-alive".to_string()
        },
    ));
    match body_mode {
        BodyMode::None => {}
        BodyMode::Fixed(n) => headers.push(("Content-Length".to_string(), n.to_string())),
        BodyMode::Chunked => {
            if te_values.is_empty() {
                headers.push(("Transfer-Encoding".to_string(), "chunked".to_string()));
            } else {
                for te in te_values {
                    headers.push(("Transfer-Encoding".to_string(), te));
                }
            }
        }
    }
    if body_mode == BodyMode::None && cl_orig == Some(0) && !wants_upgrade {
        // 保留原始 `Content-Length: 0`（raw 路径也会转发它），避免上游对
        // POST/0 的 framing 观察发生变化。
        headers.push(("Content-Length".to_string(), "0".to_string()));
    }

    // 请求行原样交给 `vhost::handle_http`：它现在同时解析 absolute-form 与
    // origin-form（absolute-form 按 authority 路由、并保留 absolute 请求行
    // 转发上游，与官方 frps 一致）。这里不能先归一化成 origin-form，否则
    // 上游看到的请求目标会与 raw vhost 不一致。
    // （管理监听仍由 `handle_admin_request` 单独归一化，因为 dashboard 的
    //  http1 解析器只接受 origin-form。）
    let raw_url = if req.raw_url.is_empty() {
        "/"
    } else {
        req.raw_url.as_str()
    };
    let start_line = format!("{} {} HTTP/1.1", req.method, raw_url);
    let mut lines = Vec::with_capacity(headers.len() + 1);
    lines.push(start_line);
    for (name, value) in &headers {
        lines.push(format!("{name}: {value}"));
    }
    let head = HeadParts::parse(&lines).map_err(|e| e.to_string())?;
    let raw_target = target_with_query(raw_url);
    Ok(SyntheticRequest {
        head,
        target_path: target_path(raw_url),
        raw_target,
        upgrade: wants_upgrade,
        is_head: method_is_head(&req.method),
        body_mode,
        want_body,
    })
}

/// Small helper for errors before/outside `handle_http`.
fn send_plain_response(
    queue: &HttpSysQueue,
    request_id: u64,
    status: u16,
    reason: &str,
    body: &str,
    close: bool,
) {
    let cl = body.len().to_string();
    let headers = [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", cl.as_str()),
    ];
    let more = !body.is_empty() || close;
    if let Err(e) = queue.send_response_head(request_id, status, reason, &headers, more) {
        debug!("HTTP.sys 发送错误响应头失败: {e}");
        return;
    }
    if !body.is_empty() {
        if let Err(e) = queue.send_response_body(request_id, body.as_bytes(), close) {
            debug!("HTTP.sys 发送错误响应体失败: {e}");
        }
    } else if close {
        let _ = queue.finish_response(request_id, true);
    }
}

fn vhost_acl_allows(registry: &Registry, peer: std::net::SocketAddr, port: u16) -> bool {
    let sec = registry.security();
    match sec.check_ip(peer.ip()) {
        Ok(()) => true,
        Err(reason) => {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .ip(peer.ip().to_string())
                    .detail(format!("{reason}（http 端口 {port} HTTP.sys 数据面）")),
            );
            debug!(%peer, "HTTP.sys vhost 数据面 IP ACL 拒绝：{reason}");
            false
        }
    }
}

async fn handle_request(
    queue: Arc<HttpSysQueue>,
    req: RawHttpRequest,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    local_port: u16,
) -> io::Result<()> {
    debug!(
        peer = %req.peer,
        method = %req.method,
        raw_url = %req.raw_url,
        host = %req.host,
        is_http2 = req.is_http2,
        has_body = req.has_body,
        headers = ?req.headers,
        "HTTP.sys 收到请求"
    );
    let synthetic = match build_synthetic(&req) {
        Ok(s) => s,
        Err(e) => {
            debug!(peer = %req.peer, "HTTP.sys 请求无法转换为内部 HTTP/1.1：{e}");
            send_plain_response(
                &queue,
                req.request_id,
                400,
                "Bad Request",
                "非法的 HTTP 请求\n",
                true,
            );
            return Ok(());
        }
    };
    let path = synthetic.target_path.as_str();
    debug!(
        peer = %req.peer,
        upgrade = synthetic.upgrade,
        target = %path,
        "HTTP.sys 请求分派"
    );
    // HTTP.sys 没有 CONNECT 隧道的语义：
    // * authority-form（`CONNECT host:port HTTP/1.1`）在进入 dispatch 前就被
    //   HTTP.sys 以 400 拒绝（URL 必须以 `/` 开头）；
    // * origin-form（`CONNECT / HTTP/1.1`）能到 handler，但 HTTP.sys 不把
    //   200 之后的字节当成请求体——`HttpReceiveRequestEntityBody` 立刻 EOF，
    //   而 200 之后客户端发来的隧道字节会被当成下一个 HTTP 请求解析。OPAQUE
    //   只能用于 101（`HTTP_SEND_RESPONSE_FLAG_OPAQUE` 对 200 返回 400）。
    // 与其让 `forward_connect` 回一个假的 200 再丢掉隧道字节，不如明确 501，
    // 让调用方在该端口改用 raw vhost（[httpSys] enable=false / 去前缀）。
    if req.method.eq_ignore_ascii_case("CONNECT") {
        debug!(
            peer = %req.peer,
            raw_url = %req.raw_url,
            "HTTP.sys offload 不支持 CONNECT 隧道，返回 501"
        );
        send_plain_response(
            &queue,
            req.request_id,
            501,
            "Not Implemented",
            "HTTP.sys offload 不支持 CONNECT 隧道：请对该端口关闭 HTTP.sys（[httpSys] \
             enable=false 或去掉对应 URL 前缀）以使用 raw vhost 的 CONNECT 隧道。\n",
            true,
        );
        return Ok(());
    }
    let ws_path = cfg.websocket.effective_path();
    let http_upgrade_path = cfg.http_upgrade.effective_path();
    // 与 raw 主端口相同的 `GET {path} ` 精确口径：带 query、非 GET 或更长
    // 子路径的普通 HTTP 请求仍交给 vhost，而不是被升级路径吞掉。
    let upgrade_target = synthetic.raw_target.as_str();
    let is_get = req.method.eq_ignore_ascii_case("GET");
    let mut is_ws = is_get && upgrade_target == ws_path;
    let mut is_http_upgrade = is_get && upgrade_target == http_upgrade_path;
    if is_ws && is_http_upgrade {
        // 与 raw 主端口同一口径：同路径时按 Upgrade 令牌消歧。
        use nfrp_common::http_upgrade::UpgradeKind;
        match UpgradeKind::from_token(req.header("upgrade").unwrap_or("")) {
            Some(UpgradeKind::Frp) => {
                is_ws = false;
                is_http_upgrade = true;
            }
            Some(UpgradeKind::WebSocket) => {
                let prefer_hu =
                    cfg.http_upgrade.effective_upgrade() == UpgradeKind::WebSocket.as_token();
                is_ws = !prefer_hu;
                is_http_upgrade = prefer_hu;
            }
            None => {
                is_ws = true;
                is_http_upgrade = false;
            }
        }
    }
    // WS / HTTP Upgrade 仍在 `HttpSysVisitor::poll_read` 里消费头部；普通 vhost
    // 请求走 `handle_http_preparsed`，直接把已构造好的 HeadParts 交给
    // handle_http（不再序列化成字节、也不再 read_head 里重新 parse）。
    let needs_initial = is_ws || is_http_upgrade;
    let visitor = HttpSysVisitor::new(
        queue.clone(),
        req.request_id,
        if needs_initial {
            synthetic.head.to_bytes()
        } else {
            Vec::new()
        },
        synthetic.want_body,
        synthetic.is_head,
        synthetic.body_mode,
    );

    if is_ws {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            nfrp_common::ws::accept(visitor.clone()),
        )
        .await;
        match result {
            Ok(Ok(ws)) => {
                // 官方 `websocket` + tls.enable=true（默认开）的线序是「明文 WS
                // 握手之后再在 WS 流上做 TLS」。HTTP.sys 已按路径/Upgrade 完成
                // 了 WS 101，下面这一步与 raw 主端口 `conn::handle_conn` 一致：
                // 0x16/0x17 → 再做 TLS；其它首字节原样回填。
                // HTTP.sys 的 https 前缀已经由内核终结过 TLS，所以这里传
                // force=false（`tls.force=true` 也不该把明文 frp 首字节当成非 TLS）。
                let stream = super::conn::tls_after_upgrade(Box::pin(ws), false).await;
                let stream = match stream {
                    Ok(stream) => stream,
                    Err(e) => {
                        debug!(peer = %req.peer, "HTTP.sys WebSocket 升级后的 TLS 协商失败：{e:#}");
                        // 流已 drop：返回后 visitor 的最后一个 clone 释放，Drop 收尾。
                        return Ok(());
                    }
                };
                let _ = super::conn::handle_stream(
                    stream,
                    req.peer,
                    cfg.clone(),
                    registry.clone(),
                    None,
                )
                .await;
            }
            Ok(Err(e)) => debug!(peer = %req.peer, "HTTP.sys WebSocket 握手失败：{e}"),
            Err(_) => debug!(peer = %req.peer, "HTTP.sys WebSocket 握手超时"),
        }
        // 不能在这里 finish：`handle_stream` 可能已把 WS 流（连同 visitor clone）
        // 放进工作连接池后返回；立刻 finish 会把 state 标成 Completed，池里之后的
        // `StartWorkConn`/代理数据写会被 "HTTP.sys 响应已经完成" 拒绝。
        // 最后一个 visitor clone 消失时 `VisitorState::drop` 统一发 DISCONNECT。
        return Ok(());
    }

    if is_http_upgrade {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            nfrp_common::http_upgrade::accept_with_config(visitor.clone(), &cfg.http_upgrade),
        )
        .await;
        match result {
            Ok(Ok(stream)) => {
                let _ = super::conn::handle_stream(
                    Box::pin(stream),
                    req.peer,
                    cfg.clone(),
                    registry.clone(),
                    None,
                )
                .await;
            }
            Ok(Err(e)) => debug!(peer = %req.peer, "HTTP.sys HTTP Upgrade 握手失败：{e}"),
            Err(_) => debug!(peer = %req.peer, "HTTP.sys HTTP Upgrade 握手超时"),
        }
        // 同 WS：流可能仍在工作连接池里，由最后一个 clone 的 Drop 收尾。
        return Ok(());
    }

    if !vhost_acl_allows(&registry, req.peer, local_port) {
        send_plain_response(
            &queue,
            req.request_id,
            403,
            "Forbidden",
            "Forbidden\n",
            true,
        );
        return Ok(());
    }

    let result = if needs_initial {
        vhost::handle_http(visitor.clone(), req.peer, table, local_port, opts, registry).await
    } else {
        vhost::handle_http_preparsed(
            visitor.clone(),
            synthetic.head,
            req.peer,
            table,
            local_port,
            opts,
            registry,
        )
        .await
    };
    let failed = result.is_err();
    if let Err(e) = result {
        debug!(peer = %req.peer, "HTTP.sys vhost HTTP 请求结束：{e:#}");
    }
    visitor.finish_with_disconnect(failed);
    Ok(())
}

// ---------------------------------------------------------------------------
// AsyncRead/AsyncWrite bridge
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ResponseState {
    /// 响应头尚未完整到达；`buf` 保存已收到的原始字节。
    Head { buf: Vec<u8> },
    /// 已把最终响应头发给 HTTP.sys，正在流式转发 body。
    /// `remaining`：定长 `Content-Length` 响应还剩多少字节；最后一字节到达时
    /// 用 `send_response_body_final` 在同一次 FFI 调用里完成响应，省掉单独的
    /// `finish_response` 内核调用。
    Streaming {
        disconnect: bool,
        remaining: Option<u64>,
    },
    /// 101 OPAQUE 已发出，后续写入是裸字节。
    Upgraded,
    /// 响应已完整结束。
    Completed,
    /// 发生错误，稍后 finish 发送关闭。
    Failed,
}

impl ResponseState {
    fn take_head_buf(&mut self) -> Vec<u8> {
        match self {
            ResponseState::Head { buf } => std::mem::take(buf),
            _ => Vec::new(),
        }
    }
}

struct VisitorState {
    queue: Arc<HttpSysQueue>,
    request_id: u64,
    /// 合成的 HTTP/1.1 请求头（AsyncRead 先交付它）。
    initial: Vec<u8>,
    initial_pos: usize,
    want_body: bool,
    /// 请求本身是否带请求体（body_mode != None）。`want_body` 在 Upgrade GET
    /// 上也为真，但那种请求没有请求体，不能据此判 early response。
    body_expected: bool,
    body_started: bool,
    body_eof: bool,
    /// 逻辑请求体已经全部交给 `handle_http`（定长 body 的最后一字节 / chunked
    /// 的终止块已经被 `poll_read` 交付）。与 `body_eof` 的区别：handler 读到
    /// 精确长度后通常不会再 poll 一次去观察 EOF，所以只看 `body_eof` 会把
    /// 每个正常 POST 都误判成 early response。
    body_complete: bool,
    body_rx: Option<mpsc::Receiver<io::Result<BodyChunk>>>,
    body_pending: Vec<u8>,
    body_pending_pos: usize,
    body_pending_last: bool,
    /// 合成请求声明的是定长 body 时的期望字节数（用于给最后一字节打 `last`）。
    fixed_body_len: Option<u64>,
    /// 请求体是否需要由桥重新编码为 HTTP/1.1 chunked（HTTP.sys 已把 body
    /// 解块，`handle_http` 看到的合成请求头又声明了 chunked）。
    chunk_body: bool,
    is_head: bool,
    response: ResponseState,
    finished: bool,
}

/// 请求体 channel 的条目。
///
/// `last` 标记逻辑上的请求体结尾：定长 body 的最后一字节，或重新分帧的
/// chunked 请求的终止块 `0\r\n\r\n`。它让 `poll_read` 不必等到 channel 关闭
/// （`None`）才能确认 body 已经完整交付。
struct BodyChunk {
    data: Vec<u8>,
    last: bool,
}

#[derive(Clone)]
struct HttpSysVisitor {
    state: Arc<Mutex<VisitorState>>,
}

impl HttpSysVisitor {
    fn new(
        queue: Arc<HttpSysQueue>,
        request_id: u64,
        initial: Vec<u8>,
        want_body: bool,
        is_head: bool,
        body_mode: BodyMode,
    ) -> Self {
        let chunk_body = body_mode == BodyMode::Chunked;
        let fixed_body_len = match body_mode {
            BodyMode::Fixed(n) => Some(n),
            _ => None,
        };
        Self {
            state: Arc::new(Mutex::new(VisitorState {
                queue,
                request_id,
                initial,
                initial_pos: 0,
                want_body,
                body_expected: body_mode != BodyMode::None,
                body_started: false,
                body_eof: false,
                body_complete: false,
                body_rx: None,
                body_pending: Vec::new(),
                body_pending_pos: 0,
                body_pending_last: false,
                fixed_body_len,
                chunk_body,
                is_head,
                response: ResponseState::Head { buf: Vec::new() },
                finished: false,
            })),
        }
    }

    /// `force_disconnect`：handler 以错误结束（典型是上游 Content-Length
    /// 未满足就提前关闭）时必须 DISCONNECT，否则 HTTP.sys 会为空缺的
    /// keep-alive body 一直等下去，HTTP/1.1 客户端挂住。
    fn finish_with_disconnect(&self, force_disconnect: bool) {
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.finalize(force_disconnect);
    }
}

impl VisitorState {
    /// 完成/取消一次 HTTP.sys 响应。幂等；显式 `finish*` 与 `Drop` 都走这里。
    ///
    /// 关键生命周期（Round 28）：WS / HTTP Upgrade 的 101 之后，流可能被工作
    /// 连接池持有（`FrpConn` 里带着 `HttpSysVisitor` 的另一个 clone）。handler
    /// 从 `handle_stream` 返回时**不能**立刻 finish —— 否则池里之后写
    /// `StartWorkConn` / 代理数据会撞上 `ResponseState::Completed`
    /// （"HTTP.sys 响应已经完成"）。所以这里不主动收尾；最后一个
    /// `Arc<Mutex<VisitorState>>` 释放时由 `Drop` 发送 DISCONNECT。
    fn finalize(&mut self, force_disconnect: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        let queue = self.queue.clone();
        let id = self.request_id;
        match &self.response {
            ResponseState::Upgraded => {
                let _ = queue.finish_response(id, true);
            }
            ResponseState::Streaming { disconnect, .. } => {
                let _ = queue.finish_response(id, *disconnect || force_disconnect);
            }
            ResponseState::Completed => {}
            ResponseState::Failed => {
                let _ = queue.finish_response(id, true);
            }
            ResponseState::Head { buf } => {
                // 没有完整响应头：如果 handle_http 在异常时一个字都没写，回 502；
                // 否则尽量按连接关闭处理。
                if buf.is_empty() {
                    send_plain_response(
                        &queue,
                        id,
                        502,
                        "Bad Gateway",
                        "后端或桥接处理失败\n",
                        true,
                    );
                } else {
                    let _ = queue.finish_response(id, true);
                }
            }
        }
        self.response = ResponseState::Completed;
        // 只有「已经开始读、既没读到逻辑结尾、也没到 EOF」才算 body 未完成；
        // 正常 POST 在读完精确长度时 body_complete=true（即便 handler 没再
        // poll 到 EOF），此时不能在响应完成后 cancel 掉 keep-alive 连接。
        let body_incomplete = self.body_started && !self.body_eof && !self.body_complete;
        self.body_rx = None;
        if body_incomplete {
            let _ = queue.cancel_request(id);
        }
    }
}

impl Drop for VisitorState {
    fn drop(&mut self) {
        // 最后一个 visitor clone（handler / 池里的升级流）消失：结束 HTTP.sys
        // 响应（101 OPAQUE 发 DISCONNECT），避免半开连接泄漏。显式 finish 过
        // 的 state 这里 no-op。
        self.finalize(false);
    }
}

impl VisitorState {
    fn start_body_pump(&mut self) {
        if self.body_started || !self.want_body {
            return;
        }
        self.body_started = true;
        let (tx, rx) = mpsc::channel::<io::Result<BodyChunk>>(BODY_CHANNEL_CAPACITY);
        self.body_rx = Some(rx);
        let queue = self.queue.clone();
        let request_id = self.request_id;
        let chunk_body = self.chunk_body;
        let mut fixed_remaining = self.fixed_body_len;
        let spawned = std::thread::Builder::new()
            .name("nfrp-http-sys-body".to_string())
            .stack_size(BODY_THREAD_STACK)
            .spawn(move || {
                let mut buf = vec![0u8; BODY_READ_CHUNK];
                loop {
                    // HTTP/2 请求体也用普通 read_body：它按到达块即时返回，
                    // END_STREAM 后返回 0；FILL_BUFFER 会等满 64 KiB 或流结束，
                    // 让双工/流式上传在部分 DATA 上卡住。
                    let read = queue.read_body(request_id, &mut buf);
                    match read {
                        Ok(0) => {
                            debug!(request_id, chunk_body, "HTTP.sys read_body EOF");
                            if chunk_body {
                                let _ = tx.blocking_send(Ok(BodyChunk {
                                    data: b"0\r\n\r\n".to_vec(),
                                    last: true,
                                }));
                            }
                            break;
                        }
                        Ok(n) => {
                            let mut last = false;
                            let data = if chunk_body {
                                let mut out = Vec::with_capacity(n + 16);
                                out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                                out.extend_from_slice(&buf[..n]);
                                out.extend_from_slice(b"\r\n");
                                out
                            } else {
                                if let Some(remaining) = fixed_remaining.as_mut() {
                                    *remaining = remaining.saturating_sub(n as u64);
                                    last = *remaining == 0;
                                }
                                buf[..n].to_vec()
                            };
                            debug!(request_id, n, chunk_body, last, "HTTP.sys read_body chunk");
                            if tx.blocking_send(Ok(BodyChunk { data, last })).is_err() {
                                break;
                            }
                            // 定长 body 的最后一字节已经发出：HTTP.sys 侧不会再有
                            // body 字节，直接结束线程，不必多等一次 read_body(0)
                            // 再让 handler 去观察 channel 关闭。
                            if last {
                                break;
                            }
                        }
                        Err(e) => {
                            debug!(request_id, error = %e, "HTTP.sys read_body error");
                            let _ = tx.blocking_send(Err(e));
                            break;
                        }
                    }
                }
            });
        // 线程句柄故意 detach：EOF/取消后线程自行结束；`finish` 会取消未读完
        // 的 request body，避免 early response 时线程挂住。
        if let Err(e) = spawned {
            debug!(request_id, error = %e, "无法创建 HTTP.sys body 读取线程");
        }
    }
}

impl AsyncRead for HttpSysVisitor {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.initial_pos < state.initial.len() {
            let n = (state.initial.len() - state.initial_pos).min(buf.remaining());
            if n > 0 {
                buf.put_slice(&state.initial[state.initial_pos..state.initial_pos + n]);
                state.initial_pos += n;
            }
            return Poll::Ready(Ok(()));
        }
        if state.body_pending_pos < state.body_pending.len() {
            let n = (state.body_pending.len() - state.body_pending_pos).min(buf.remaining());
            if n > 0 {
                buf.put_slice(
                    &state.body_pending[state.body_pending_pos..state.body_pending_pos + n],
                );
                state.body_pending_pos += n;
            }
            if state.body_pending_pos >= state.body_pending.len() {
                state.body_pending.clear();
                state.body_pending_pos = 0;
                if state.body_pending_last {
                    state.body_pending_last = false;
                    state.body_complete = true;
                }
            }
            return Poll::Ready(Ok(()));
        }
        if state.body_eof || !state.want_body {
            return Poll::Ready(Ok(()));
        }
        state.start_body_pump();
        let Some(rx) = state.body_rx.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(rx).poll_recv(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                if chunk.data.is_empty() {
                    if chunk.last {
                        state.body_complete = true;
                    }
                    return Poll::Ready(Ok(()));
                }
                let n = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..n]);
                if n < chunk.data.len() {
                    state.body_pending = chunk.data;
                    state.body_pending_pos = n;
                    state.body_pending_last = chunk.last;
                } else if chunk.last {
                    state.body_complete = true;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                state.body_eof = true;
                Poll::Ready(Err(e))
            }
            Poll::Ready(None) => {
                state.body_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl VisitorState {
    fn fail(&mut self, error: io::Error) -> io::Error {
        self.response = ResponseState::Failed;
        error
    }

    /// 解析响应头；完整时立即送往 HTTP.sys。返回 IO 错误则进入 Failed。
    fn process_response(&mut self) -> io::Result<()> {
        let queue = self.queue.clone();
        let id = self.request_id;
        let is_head = self.is_head;
        let mut buf = self.response.take_head_buf();
        loop {
            let Some(pos) = http_relay::find_subslice(&buf, b"\r\n\r\n") else {
                if buf.len() > MAX_RESPONSE_HEAD {
                    let err = io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP 响应头超过 HTTP.sys 桥上限",
                    );
                    self.response = ResponseState::Failed;
                    return Err(err);
                }
                self.response = ResponseState::Head { buf };
                return Ok(());
            };
            let head_bytes: Vec<u8> = buf.drain(..pos + 4).collect();
            let head_str = String::from_utf8_lossy(&head_bytes[..head_bytes.len() - 4]);
            let lines: Vec<String> = head_str.split("\r\n").map(str::to_string).collect();
            // 与 raw vhost 共用 `parse_upstream_head`：响应侧不能像请求侧那样
            // 静默跳过缺冒号 / 非法头名的畸形行（Go net/http Transport 会把它
            // 当协议错误）。1xx / 101 的响应头同样走这里，不能绕过校验。
            let head = match vhost::parse_upstream_head(&lines) {
                Ok(h) => h,
                Err(e) => {
                    debug!("HTTP.sys 桥解析上游响应头失败：{e}");
                    send_plain_response(
                        &queue,
                        id,
                        502,
                        "Bad Gateway",
                        "内网服务返回的响应报头不合法\n",
                        true,
                    );
                    self.response = ResponseState::Completed;
                    return Ok(());
                }
            };
            let status = head
                .start_token(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if status == 0 {
                let err = io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP 响应状态行非法: {:?}", head.start_line),
                );
                self.response = ResponseState::Failed;
                return Err(err);
            }
            // framing 校验对无正文响应（1xx/101/204/304）放行；必须对所有响应
            // 头都跑（1xx/101 分支也曾直接 continue/return 绕过它）。
            if let Err(why) = http_relay::validate_response_framing(&head) {
                debug!("HTTP.sys 桥拒绝非法的上游响应 framing：{why}");
                send_plain_response(
                    &queue,
                    id,
                    502,
                    "Bad Gateway",
                    "内网服务返回的响应报头不合法（framing 走私风险）\n",
                    true,
                );
                self.response = ResponseState::Completed;
                return Ok(());
            }
            if (100..=199).contains(&status) && status != 101 {
                // HTTP.sys 只能自动发 100；103 等 interim 被丢弃，继续等最终响应。
                debug!("HTTP.sys 丢弃 interim 响应 {status}");
                continue;
            }
            if status == 101 {
                // 101 之后是裸字节隧道。与 raw vhost 同口径：逐跳头先剥掉
                // （`send_101_opaque` 自己会发 Connection/Upgrade），101 上
                // 不应出现的 Content-Length / Transfer-Encoding 也丢掉。
                let token = head
                    .get("upgrade")
                    .unwrap_or("websocket")
                    .trim()
                    .to_string();
                let mut head = head;
                http_relay::strip_hop_by_hop(&mut head);
                let extra: Vec<(&str, &str)> = head
                    .headers
                    .iter()
                    .filter(|(k, _)| {
                        !k.eq_ignore_ascii_case("content-length")
                            && !k.eq_ignore_ascii_case("transfer-encoding")
                    })
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                queue.send_101_opaque(id, &token, &extra)?;
                if !buf.is_empty() {
                    queue.send_response_body(id, &buf, false)?;
                }
                // 101 之后可能进入裸双向流（即便请求原本没有 Upgrade 头）；
                // 允许随后 poll_read 惰性启动 body pump，否则客户端字节读不到。
                self.want_body = true;
                self.response = ResponseState::Upgraded;
                return Ok(());
            }

            // 上游在请求体还没读完时就回了最终响应（典型是 413/401 提前拒绝）：
            // 与 raw vhost 的 `early_response` 同口径，这条客户端连接必须
            // `Connection: close`，不能在请求体尚未消费完时复用。
            // 注意：正常 POST 的 handler 读完精确 Content-Length 后通常不再
            // poll 一次去观察 channel 关闭，所以不能用 `!body_eof`；用逻辑
            // 完成标记（最后一字节 / chunked 终止块已交付）加 EOF。
            let body_complete = self.body_complete || self.body_eof;
            let early_response = self.body_expected && !body_complete;
            let keep_alive = http_relay::wants_keep_alive(&head) && !early_response;

            // 逐跳头（Connection/Keep-Alive/Proxy-*/TE/Trailer/Upgrade，以及
            // Connection 点名的字段）只对当前连接有效，不能转发给客户端。
            // `Content-Length` / `Transfer-Encoding` 是端到端 framing 头，保留。
            //
            // 例外：vhost 的 407 是 `handle_http` 本地生成的认证挑战（不是从
            // 上游转发来的），`Proxy-Authenticate` 必须像 raw 路径那样送到
            // 客户端；而 `HOP_BY_HOP` 会把它剥掉。仅在 407 上补回。
            let proxy_authenticate = if status == 407 {
                head.get("proxy-authenticate").map(str::to_string)
            } else {
                None
            };
            let mut head = head;
            http_relay::strip_hop_by_hop(&mut head);
            if let Some(challenge) = proxy_authenticate {
                head.set("Proxy-Authenticate", &challenge);
            }
            // framing 判定必须在 strip_hop_by_hop **之后**：它会做 Go 1.26 口径的
            // 规范化（CL+TE 时删掉被 TE 覆盖的 CL、合并相同重复 CL、204/304
            // 去掉 CL/TE）。若在规范化前就取 `cl`，`CL: 0 + TE: chunked` 会被
            // 误判成无正文响应而丢掉真正的 chunked body。
            let no_body = is_head || http_relay::has_no_body(&head);
            let chunked = http_relay::is_chunked(&head);
            let cl = http_relay::body_length(&head);
            let eof_body = !no_body && !chunked && cl.is_none();
            let mut headers: Vec<(&str, &str)> = head
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if eof_body || !keep_alive {
                headers.push(("Connection", "close"));
            }
            let reason = head
                .start_line
                .splitn(3, ' ')
                .nth(2)
                .unwrap_or("")
                .to_string();
            let reason = if reason.bytes().all(|b| (0x20..=0x7e).contains(&b)) && !reason.is_empty()
            {
                reason
            } else {
                "OK".to_string()
            };

            if no_body || matches!(cl, Some(0)) {
                if keep_alive {
                    if let Err(e) = queue.send_response_head(id, status, &reason, &headers, false) {
                        debug!("HTTP.sys 无法发送上游响应头（{status}）：{e}");
                        send_plain_response(
                            &queue,
                            id,
                            502,
                            "Bad Gateway",
                            "HTTP.sys 无法发送上游响应头（过大或非法）\n",
                            true,
                        );
                        self.response = ResponseState::Completed;
                        return Ok(());
                    }
                } else {
                    if let Err(e) = queue.send_response_head(id, status, &reason, &headers, true) {
                        debug!("HTTP.sys 无法发送上游响应头（{status}）：{e}");
                        send_plain_response(
                            &queue,
                            id,
                            502,
                            "Bad Gateway",
                            "HTTP.sys 无法发送上游响应头（过大或非法）\n",
                            true,
                        );
                        self.response = ResponseState::Completed;
                        return Ok(());
                    }
                    queue.finish_response(id, true)?;
                }
                self.response = ResponseState::Completed;
                return Ok(());
            }

            let disconnect = eof_body || !keep_alive;
            if let Err(e) = queue.send_response_head(id, status, &reason, &headers, true) {
                debug!("HTTP.sys 无法发送上游响应头（{status}）：{e}");
                send_plain_response(
                    &queue,
                    id,
                    502,
                    "Bad Gateway",
                    "HTTP.sys 无法发送上游响应头（过大或非法）\n",
                    true,
                );
                self.response = ResponseState::Completed;
                return Ok(());
            }
            // 定长响应：跟踪剩余字节，最后一字节用 flags=0/DISCONNECT 的
            // entity-body 调用直接结束响应（少一次空 finish_response FFI）。
            let mut remaining = cl.map(|n| n as u64);
            if !buf.is_empty() {
                let last = remaining
                    .as_mut()
                    .is_some_and(|rem| buf.len() as u64 >= *rem);
                if last {
                    queue.send_response_body_final(id, &buf, disconnect)?;
                    self.response = ResponseState::Completed;
                    return Ok(());
                }
                if let Some(rem) = remaining.as_mut() {
                    *rem = rem.saturating_sub(buf.len() as u64);
                }
                queue.send_response_body(id, &buf, false)?;
            }
            self.response = ResponseState::Streaming {
                disconnect,
                remaining,
            };
            return Ok(());
        }
    }
}

impl AsyncWrite for HttpSysVisitor {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        match &mut state.response {
            ResponseState::Upgraded => {
                if let Err(e) = state
                    .queue
                    .send_response_body(state.request_id, data, false)
                {
                    let err = state.fail(e);
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(data.len()))
            }
            ResponseState::Streaming {
                disconnect,
                remaining,
            } => {
                let disconnect = *disconnect;
                let last = remaining
                    .as_mut()
                    .is_some_and(|rem| data.len() as u64 >= *rem);
                let result = if last {
                    state
                        .queue
                        .send_response_body_final(state.request_id, data, disconnect)
                } else {
                    if let Some(rem) = remaining.as_mut() {
                        *rem = rem.saturating_sub(data.len() as u64);
                    }
                    state
                        .queue
                        .send_response_body(state.request_id, data, false)
                };
                if let Err(e) = result {
                    let err = state.fail(e);
                    return Poll::Ready(Err(err));
                }
                if last {
                    state.response = ResponseState::Completed;
                }
                Poll::Ready(Ok(data.len()))
            }
            ResponseState::Completed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP.sys 响应已经完成",
            ))),
            ResponseState::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP.sys 响应已失败",
            ))),
            ResponseState::Head { buf } => {
                buf.extend_from_slice(data);
                match state.process_response() {
                    Ok(()) => Poll::Ready(Ok(data.len())),
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_prefix_handles_common_forms() {
        assert_eq!(
            parse_url_prefix("http://localhost:8080/").unwrap(),
            (false, 8080, "http://localhost:8080/".to_string())
        );
        assert_eq!(
            parse_url_prefix("https://+:443").unwrap(),
            (true, 443, "https://+:443/".to_string())
        );
        assert_eq!(
            parse_url_prefix("http://[::1]:9000/base").unwrap(),
            (false, 9000, "http://[::1]:9000/base/".to_string())
        );
        assert!(parse_url_prefix("ftp://x:1/").is_err());
        assert!(parse_url_prefix("http://:8080/").is_err());
        assert!(parse_url_prefix("http://x:0/").is_err());
    }

    #[test]
    fn target_path_strips_query_and_absolute_form() {
        assert_eq!(target_path("/a/b?x=1"), "/a/b");
        assert_eq!(target_path("http://example.com/a/b?x=1"), "/a/b");
        assert_eq!(target_path("https://example.com/"), "/");
    }

    fn head_for(method: &str, path: &str, headers: &[(&str, &str)]) -> SyntheticRequest {
        let mut req = RawHttpRequest {
            request_id: 1,
            method: method.to_string(),
            raw_url: path.to_string(),
            host: "example.com".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            peer: "127.0.0.1:12345".parse().unwrap(),
            http_version: (1, 1),
            is_http2: false,
            has_body: false,
        };
        if req.header("host").is_none() {
            req.headers.push(("Host".into(), "example.com".into()));
        }
        build_synthetic(&req).unwrap()
    }

    #[test]
    fn synthetic_request_normalizes_chunked_and_hop_headers() {
        let req = head_for(
            "POST",
            "/x",
            &[
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "999"),
                ("Expect", "100-continue"),
                ("Connection", "keep-alive"),
                ("X-Test", "a"),
            ],
        );
        // RawHttpRequest 里 has_body 为 false，但 TE:chunked 应触发 body 模式。
        assert_eq!(req.body_mode, BodyMode::Chunked);
        assert!(req.want_body);
        assert!(req.head.get("content-length").is_none());
        assert_eq!(req.head.get("transfer-encoding"), Some("chunked"));
        assert_eq!(req.head.get("expect"), None);
        assert_eq!(req.head.get("connection"), Some("keep-alive"));
        assert_eq!(req.head.get("x-test"), Some("a"));

        // Round 29：原始 TE 值必须原样保留，让 handle_http 的 Go 口径校验
        // 对 `identity, chunked` 等非唯一 chunked 形态返回 501（与 raw 一致）。
        let weird = head_for("POST", "/x", &[("Transfer-Encoding", "identity, chunked")]);
        assert_eq!(weird.body_mode, BodyMode::Chunked);
        assert_eq!(
            weird.head.get("transfer-encoding"),
            Some("identity, chunked")
        );
    }

    #[test]
    fn synthetic_upgrade_preserves_upgrade_and_sets_connection_upgrade() {
        let req = head_for(
            "GET",
            "/~!frp",
            &[
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", "abc"),
            ],
        );
        assert!(req.upgrade);
        assert!(req.want_body);
        assert_eq!(req.head.get("upgrade"), Some("websocket"));
        assert_eq!(req.head.get("connection"), Some("Upgrade"));
        assert_eq!(req.head.get("sec-websocket-key"), Some("abc"));
    }

    #[test]
    fn head_flag_marks_no_body_semantics() {
        let req = head_for("HEAD", "/", &[]);
        assert!(req.is_head);
        assert_eq!(req.body_mode, BodyMode::None);
    }

    #[test]
    fn origin_form_target_rewrites_only_absolute_form() {
        assert_eq!(origin_form_target("/a/b?x=1"), "/a/b?x=1");
        assert_eq!(origin_form_target("http://example.com/a/b?x=1"), "/a/b?x=1");
        assert_eq!(origin_form_target("https://example.com"), "/");
        assert_eq!(origin_form_target("http://example.com?x=1"), "/?x=1");
        assert_eq!(origin_form_target(""), "/");
    }

    #[test]
    fn admin_loopback_only_tracks_bound_prefix_family() {
        assert!(admin_loopback_only("127.0.0.1"));
        assert!(admin_loopback_only("localhost"));
        assert!(admin_loopback_only("[::1]"));
        assert!(!admin_loopback_only("0.0.0.0"));
        assert!(!admin_loopback_only("192.0.2.1"));
    }

    #[test]
    fn admin_prefixes_map_loopback_and_wildcard_consistently() {
        assert_eq!(
            default_url_prefixes("localhost", 7500, false).unwrap(),
            vec!["http://127.0.0.1:7500/", "http://[::1]:7500/"]
        );
        assert_eq!(
            default_url_prefixes("0.0.0.0", 7500, false).unwrap(),
            vec!["http://+:7500/"]
        );
        assert!(default_url_prefixes("dash.example.com", 7500, false).is_err());
    }

    #[test]
    fn admin_port_conflicts_detects_busy_ports() {
        let mut cfg = ServerConfig::default();
        assert!(!admin_port_conflicts(&cfg, 7500, 7000, "webServer"));

        cfg.vhost_http_port = Some(7500);
        assert!(admin_port_conflicts(&cfg, 7500, 7000, "webServer"));
        cfg.vhost_http_port = None;

        cfg.http_sys.http_url_prefixes = vec!["http://127.0.0.1:7600/".into()];
        assert!(admin_port_conflicts(&cfg, 7600, 7000, "metricsServer"));
        cfg.http_sys.http_url_prefixes.clear();

        cfg.metrics_server.port = 7700;
        assert!(admin_port_conflicts(&cfg, 7700, 7000, "webServer"));
        cfg.web_server.port = 7700;
        assert!(admin_port_conflicts(&cfg, 7700, 7000, "metricsServer"));

        assert!(admin_port_conflicts(&cfg, 7000, 7000, "metricsServer"));
    }

    #[test]
    fn target_with_query_normalizes_absolute_form_without_path() {
        assert_eq!(target_with_query("http://example.com"), "/");
        assert_eq!(target_with_query("http://example.com?x=1"), "/?x=1");
        assert_eq!(target_with_query("https://example.com#frag"), "/#frag");
        assert_eq!(target_with_query("http://example.com/a?x=1"), "/a?x=1");
        assert_eq!(target_with_query("/a?x=1"), "/a?x=1");
        assert_eq!(target_with_query("*"), "*");
        assert_eq!(target_path("http://example.com?x=1"), "/");
        assert_eq!(target_path("http://example.com/a/b?x=1"), "/a/b");
    }

    #[test]
    fn synthetic_request_keeps_absolute_form_target_for_handle_http() {
        let req = head_for("GET", "http://demo.example.com/a?x=1", &[]);
        // 请求行保持 absolute-form（vhost::handle_http 自己解析），但升级
        // 路径比对用的 target_path / raw_target 仍然剥掉 scheme/authority。
        assert_eq!(
            req.head.start_line,
            "GET http://demo.example.com/a?x=1 HTTP/1.1"
        );
        assert_eq!(req.target_path, "/a");
        assert_eq!(req.raw_target, "/a?x=1");
        assert_eq!(req.head.get("host"), Some("example.com"));

        // CONNECT 的请求行保持原样（authority-form / absolute-form 由 raw
        // CONNECT 语义自己解析；HTTP.sys 目前只放行带 `/` 的形式）。
        let connect = head_for("CONNECT", "http://demo.example.com:443", &[]);
        assert_eq!(
            connect.head.start_line,
            "CONNECT http://demo.example.com:443 HTTP/1.1"
        );
    }

    #[test]
    fn ssl_bindings_parse_and_only_cover_matching_hosts() {
        let text = "\r\nSSL Certificate bindings:\r\n-------------------------\r\n\r\n\
                    IP:port                      : 0.0.0.0:8443\r\n\
                    Certificate Hash             : aabbcc\r\n\
                    Application ID               : {00000000-0000-0000-0000-000000000000}\r\n\r\n\
                    Hostname:port                : localhost:9443\r\n\
                    Certificate Hash             : ddeeff\r\n\r\n\
                    Hostname:port                : example.com:10443\r\n\r\n\
                    IP:port                      : [::]:11443\r\n\r\n\
                    IP:port                      : 127.0.0.1:12443\r\n\r\n\
                    Hostname:port                : *:13443\r\n";
        let info = parse_ssl_cert_output(text);
        for port in [8443, 9443, 10443, 11443, 12443, 13443] {
            assert!(info.ports.contains(&port), "port {port} not parsed");
        }
        let urls = |url: &str| vec![url.to_string()];

        // 0.0.0.0 is an IPv4 default certificate: covers `+` and IPv4 literals,
        // but not an IPv6-only prefix.
        assert!(ssl_bindings_cover(
            &info.bindings,
            8443,
            &urls("https://+:8443/")
        ));
        assert!(ssl_bindings_cover(
            &info.bindings,
            8443,
            &urls("https://127.0.0.1:8443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            8443,
            &urls("https://[::1]:8443/")
        ));

        // A hostname-only binding covers only that hostname, so it cannot
        // justify flipping an arbitrary-SNI vhostHTTPSPort to HTTP.sys.
        assert!(ssl_bindings_cover(
            &info.bindings,
            9443,
            &urls("https://localhost:9443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            9443,
            &urls("https://127.0.0.1:9443/")
        ));
        assert!(ssl_bindings_cover(
            &info.bindings,
            10443,
            &urls("https://example.com:10443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            10443,
            &urls("https://+:10443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            10443,
            &urls("https://localhost:10443/")
        ));

        // [::] covers IPv6 (and localhost) only.
        assert!(ssl_bindings_cover(
            &info.bindings,
            11443,
            &urls("https://[::1]:11443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            11443,
            &urls("https://127.0.0.1:11443/")
        ));

        // A concrete loopback IP binding covers `localhost` but not other IPs.
        assert!(ssl_bindings_cover(
            &info.bindings,
            12443,
            &urls("https://localhost:12443/")
        ));
        assert!(!ssl_bindings_cover(
            &info.bindings,
            12443,
            &urls("https://127.0.0.2:12443/")
        ));

        // `*` hostname binding covers everything on its port.
        assert!(ssl_bindings_cover(
            &info.bindings,
            13443,
            &urls("https://any.example.com:13443/")
        ));
        // No binding on this port -> not covered.
        assert!(!ssl_bindings_cover(
            &info.bindings,
            9999,
            &urls("https://localhost:9999/")
        ));
        // All derived prefixes must be covered (both IPv4 and IPv6 here).
        assert!(!ssl_bindings_cover(
            &info.bindings,
            8443,
            &[
                "https://127.0.0.1:8443/".to_string(),
                "https://[::1]:8443/".to_string()
            ]
        ));
    }

    #[test]
    fn url_prefix_host_extracts_bracketed_and_plain_hosts() {
        assert_eq!(
            url_prefix_host("https://127.0.0.1:443/").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            url_prefix_host("https://[::1]:443/base").as_deref(),
            Some("::1")
        );
        assert_eq!(
            url_prefix_host("http://localhost:8080/").as_deref(),
            Some("localhost")
        );
        assert_eq!(url_prefix_host("http://+:80/").as_deref(), Some("+"));
        assert_eq!(url_prefix_host("not-a-url"), None);
    }

    #[test]
    fn ssl_probe_only_needed_when_https_is_possible() {
        let mut cfg = ServerConfig::default();
        // 纯 HTTP：不跑 netsh（本机每次 ~295ms）。
        assert!(!needs_ssl_cert_probe(&cfg, 7000, false, false));
        assert!(!needs_ssl_cert_probe(&cfg, 7000, true, false));
        // 显式 https 前缀（解析后含 https）→ 必须探测。
        assert!(needs_ssl_cert_probe(&cfg, 7000, false, true));
        assert!(needs_ssl_cert_probe(&cfg, 7000, true, true));
        // 自动 HTTPS 只在 vhostHTTPSPort 不是主端口且未被 mux 时才会走。
        cfg.vhost_https_port = Some(443);
        assert!(needs_ssl_cert_probe(&cfg, 7000, false, false));
        assert!(!needs_ssl_cert_probe(&cfg, 7000, true, false));
        cfg.vhost_https_port = Some(7000);
        assert!(!needs_ssl_cert_probe(&cfg, 7000, false, false));
        cfg.vhost_https_port = None;
        assert!(!needs_ssl_cert_probe(&cfg, 7000, false, false));
    }

    #[test]
    fn pool_spawn_failure_drains_all_queued_jobs() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let pool = HandlerPool::new(4);
        let ran = Arc::new(AtomicUsize::new(0));
        {
            let mut inner = lock(&pool.state.inner);
            // 模拟 spawn 失败：预占了一个 worker 名额，但队列里已经排了 3 个 job。
            inner.total = 1;
            for _ in 0..3 {
                let ran = ran.clone();
                inner.jobs.push_back(Box::new(move || {
                    ran.fetch_add(1, Ordering::SeqCst);
                }));
            }
        }
        let drained = drain_after_spawn_failure(&pool.state);
        assert_eq!(drained, 3, "spawn 失败必须把队列里的 job 全部跑掉");
        assert_eq!(ran.load(Ordering::SeqCst), 3);
        {
            let inner = lock(&pool.state.inner);
            assert!(inner.jobs.is_empty());
            assert_eq!(inner.total, 0, "预占的 worker 名额必须归还");
        }
        pool.stop();
    }

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral");
        listener.local_addr().expect("local_addr").port()
    }

    /// `drain_and_shutdown` must let an in-flight handler finish after the queue
    /// is disabled for new dispatches, and only then call `HttpSysQueue::shutdown`
    /// (which would cancel the request).
    #[tokio::test]
    async fn drain_and_shutdown_waits_for_inflight_handler() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let port = free_loopback_port();
        let url = format!("http://127.0.0.1:{port}/");
        let queue = match HttpSysQueue::bind([url.as_str()]) {
            Ok(queue) => queue,
            Err(e) => {
                eprintln!("skipping drain test: could not bind loopback HTTP.sys URL: {e}");
                return;
            }
        };
        let inflight = Inflight::new(8);
        let started = Arc::new(AtomicBool::new(false));
        let dispatch: HttpSysDispatch = {
            let inflight = inflight.clone();
            let started = started.clone();
            Arc::new(move |queue, req| {
                let permit = inflight
                    .try_acquire()
                    .expect("drain test dispatch must get an inflight permit");
                let started = started.clone();
                std::thread::spawn(move || {
                    let _permit = permit;
                    started.store(true, Ordering::SeqCst);
                    // Still building the response when drain_and_shutdown starts.
                    std::thread::sleep(Duration::from_millis(250));
                    let _ = queue.send_response_head(
                        req.request_id,
                        200,
                        "OK",
                        &[("Content-Length", "7")],
                        true,
                    );
                    let _ = queue.send_response_body(req.request_id, b"drained", false);
                    let _ = queue.finish_response(req.request_id, false);
                });
            })
        };
        queue.start(dispatch).expect("start HTTP.sys queue");
        let bound = Arc::new(HttpSysBound {
            http_ports: vec![port],
            https_ports: Vec::new(),
            queues: vec![queue.clone()],
            inflight: Some(inflight.clone()),
            pool: None,
        });

        let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect HTTP.sys queue");
        client
            .write_all(
                b"GET /drain HTTP/1.1\r\nHost: drain.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::SeqCst) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "handler never started"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let at = std::time::Instant::now();
        let drained =
            drain_and_shutdown(std::slice::from_ref(&bound), Duration::from_secs(3)).await;
        assert!(
            drained,
            "in-flight handler should complete inside the grace period"
        );
        assert!(
            at.elapsed() >= Duration::from_millis(200),
            "drain returned before the in-flight handler finished: {:?}",
            at.elapsed()
        );

        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut raw))
            .await
            .expect("drained client read timed out")
            .expect("drained client read failed");
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.ends_with("drained"),
            "in-flight response must be complete after graceful drain: {text:?}"
        );

        // shuts down the URL group -> prefix can be rebound immediately.
        let rebound =
            HttpSysQueue::bind([url.as_str()]).expect("URL must be free after drain_and_shutdown");
        rebound.shutdown();
        drop(rebound);
        drop(bound);
        assert!(queue.is_shutdown());
    }
}
