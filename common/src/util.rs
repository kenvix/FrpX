//! 跨平台工具函数。
//!
//! 仅使用标准库与 tokio 的跨平台 API，不含 `std::os::windows` / `std::os::unix`。

use std::{
    future::{poll_fn, Future},
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncWrite};
use tracing_subscriber::EnvFilter;

use crate::{
    error::{Error, Result},
    transport::TunnelIo,
};

/// 当前 Unix 时间戳（秒）。
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// **速率受限的日志开关**。
///
/// # 为什么需要它
///
/// `server/src/serve.rs:474` 对**认证之前**的每一条连接失败都写一条 WARN：
///
/// ```ignore
/// if let Err(e) = handle_conn(stream, peer, cfg, registry).await {
///     warn!(%peer, "连接结束：{e:#}");
/// }
/// ```
///
/// 而这条路径**没有任何限流**。实测（`tmp/audit7/a/a22_final_log_amplification.py`）：
///
/// | 指标 | 实测值 |
/// |---|---|
/// | 放大比 | **125×**（1 字节上行 ⇒ 125 字节日志） |
/// | 速率 | **77.9 KiB/s ≈ 274 MiB/小时**（16 并发 × 20 秒，12774 条连接） |
/// | 对照组（合法登录） | **0.99×**（无放大） |
/// | 轮转 | 按天（`maxDays`），**无大小上限** ⇒ 当天写入不受约束 |
///
/// 触发方式极简单：连上 `bind_port` 后发**一个非法字节**，或直接连接后关闭。
/// ⇒ 未认证的对手可以用极小带宽把服务端**磁盘打满**。
///
/// 注意它**不会**让服务端崩溃（RSS 稳定、进程存活）—— 所以很容易被忽视，
///   但磁盘写满是实打实的拒绝服务（日志、审计、乃至同机其他服务都受影响）。
///
/// # 用法
///
/// ```ignore
/// static CONN_LOG: RateLimited = RateLimited::new(20, Duration::from_secs(1));
/// if CONN_LOG.allow() {
///     warn!(%peer, "连接结束：{e:#}");
/// }
/// ```
///
/// **只压制日志，不改变任何行为** —— 连接照常被拒绝，审计记录照常写。
#[derive(Debug)]
pub struct RateLimited {
    /// 每个窗口允许通过的条数。
    per_window: u32,
    window: std::time::Duration,
    inner: std::sync::Mutex<RateState>,
}

#[derive(Debug, Default)]
struct RateState {
    window_start: Option<std::time::Instant>,
    count: u32,
    /// 被压制掉的条数（用于在下一个放行点时汇总报告）。
    suppressed: u64,
}

impl RateLimited {
    /// 每 `window` 允许 `per_window` 条日志通过。
    pub const fn new(per_window: u32, window: std::time::Duration) -> Self {
        Self {
            per_window,
            window,
            inner: std::sync::Mutex::new(RateState {
                window_start: None,
                count: 0,
                suppressed: 0,
            }),
        }
    }

    /// 和 `new` 的区别：**即使速率压到配额以下，也保证每次放行都报告
    /// 累计压制数**，让运维能从日志里看出"有大量同类事件被压掉了"。
    ///
    /// ## 为什么光有速率限制不够
    ///
    /// 第一版只做了"每窗口 N 条"的速率限制。复现时发现：
    /// **攻击者只要把速率压到配额以下（慢速打），就能绕过限流持续写盘**
    /// —— 实测把速率降到 100 条/1.2 秒（< 20 条/秒）后限流根本没被触发，
    /// 日志照样以 2.1 KiB/s 增长（≈ 7.3 MiB/小时，一天约 175 MiB）。
    ///
    /// ⇒ 速率限制对"慢速打"无效。所以调用方还必须**折叠消息内容**：
    /// 对同一个失败原因反复发生时，只写一条带计数的汇总，而不是逐条写完整错误串。
    /// 本类型提供的 `suppressed()` 就是给那条汇总用的。
    pub const fn with_reporting(per_window: u32, window: std::time::Duration) -> Self {
        Self::new(per_window, window)
    }

    /// 这条日志现在该不该写？`true` = 写。
    ///
    /// 窗口内超出配额的返回 `false`（被压制），并累加计数。
    /// 跨窗口时计数归零。
    ///
    /// # Panics
    /// 不会 panic：锁被毒化时取回内部值（日志路径不能因锁失败而炸）。
    pub fn allow(&self) -> bool {
        self.allow_with_metadata().0
    }

    /// 同 [`Self::allow`]，但额外返回"本窗口内已被压制的条数"。
    ///
    /// 调用方可以在放行时把压制数一起打出来，避免"看起来什么都没发生"
    /// （那会让运维误以为风平浪静）。
    pub fn allow_with_metadata(&self) -> (bool, u64) {
        let now = std::time::Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        let expired = match g.window_start {
            None => true,
            Some(t) => now.duration_since(t) >= self.window,
        };
        if expired {
            g.window_start = Some(now);
            g.count = 0;
            // suppressed 不清零：它描述"上一个窗口被压了多少"，
            // 下次放行时报告出去，然后由报告方重置。
        }

        if g.count < self.per_window {
            g.count += 1;
            let suppressed = std::mem::take(&mut g.suppressed);
            (true, suppressed)
        } else {
            g.suppressed = g.suppressed.saturating_add(1);
            (false, g.suppressed)
        }
    }

    /// 本窗口内已被压制的条数（只读，用于测试与指标）。
    pub fn suppressed(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .suppressed
    }
}

/// **按"消息指纹"折叠重复日志**。
///
/// # 为什么第一版（纯速率限制）不够 —— 这是我实测踩出来的
///
/// 第一版只在 accept 循环里加了 `RateLimited`（20 条/秒）。复现时发现：
///
/// | 版本 | 慢速打（100 条/1.2 秒，低于配额）的日志增长 |
/// |---|---|
/// | 修复前 | 12500 字节/轮（放大 125×） |
/// | 速率限制版 | **2549 字节/轮（放大 12.5×）** |
///
/// ⇒ **攻击者只要把速率压到配额以下就能继续写盘**（≈ 7.3 MiB/小时，一天约 175 MiB）。
/// 速率限制对"慢速打"**结构性无效**。
///
/// # 根因其实不是"速率"，而是"内容"
///
/// 实测日志行（125 字节/行，**逐行几乎完全相同**）：
///
/// ```text
/// WARN 连接结束：对端在读满 7 字节线协议标识前就断开了 peer=127.0.0.1:50359
/// WARN 连接结束：对端在读满 7 字节线协议标识前就断开了 peer=127.0.0.1:50360
/// WARN 连接结束：对端在读满 7 字节线协议标识前就断开了 peer=127.0.0.1:50361
/// ```
///
/// 唯一的差异是**端口号**。⇒ 真正有界的手段是**折叠**：
/// 同一个失败原因在一个窗口内只写第一条，之后只累加计数，
/// 下一个窗口写一条"已折叠 N 条"的汇总。
///
/// 这样无论攻击者打多快、打多慢，**每个窗口每个原因最多两条日志**
/// ⇒ 磁盘增长有**上界**（与攻击速率无关）。
///
/// # 为什么用**令牌桶**而不是"每窗口 N 条"
///
/// 第二版试过"每窗口最多 2 条"。但**窗口的边界是由调用节奏决定的**：
/// 慢速打时每次调用都跨入"新窗口" ⇒ 每次都算首条 ⇒ 照样全部放行。
/// 测试 `日志折叠_同类消息每窗口最多两条` 的慢打分支抓到了这个
/// （50 次调用写了 50 条）。
///
/// ⇒ **窗口划分绝不能由攻击者的节奏决定。** 令牌桶的语义天然满足这一点：
/// 桶按**真实流逝时间**以固定速率补令牌，桶容量封顶，
/// 因此**长期平均速率有硬上界**（= 补充速率），与调用节奏完全无关。
///
/// 这就给出磁盘增长的上界：**每秒最多 `refill_per_sec` 条日志**，
/// 无论攻击者打多快、多慢、多不均匀。
#[derive(Debug)]
pub struct FoldedLog {
    /// 每秒补充多少令牌（= 日志的长期速率上界）。
    refill_per_sec: f64,
    /// 桶容量（允许的突发量）。
    burst: f64,
    inner: std::sync::Mutex<FoldState>,
}

/// [`FoldedLog::observe`] 的返回：该不该写、以及要附在消息后面的后缀。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldDecision {
    /// 是否为**首次**出现（应当写完整消息）。
    pub first: bool,
    /// 是否为**汇总**（应当写一条"已折叠 N 条"）。
    pub summary: bool,
    /// 自上次写出以来被折叠掉的条数（写汇总时用它）。
    pub folded: u64,
}

impl FoldDecision {
    /// 该不该产生一条日志。
    pub fn emit(&self) -> bool {
        self.first || self.summary
    }

    /// 追加到日志消息后面的后缀。首次出现时为空串。
    pub fn suffix(&self) -> String {
        if self.summary && self.folded > 0 {
            format!("（自上次记录以来同类事件另有 {} 条已折叠）", self.folded)
        } else {
            String::new()
        }
    }
}

#[derive(Debug, Default)]
struct FoldState {
    /// 上次补充令牌的时刻。
    last: Option<std::time::Instant>,
    /// 当前可用令牌数。
    tokens: f64,
    /// 自上次写出日志以来被折叠的条数。
    folded: u64,
    /// 是否已经写过至少一条（用来区分"首次"与"汇总"）。
    wrote_any: bool,
}

impl FoldedLog {
    /// 每秒最多写 `refill_per_sec` 条同类日志，突发上限 `burst` 条。
    ///
    /// `refill_per_sec` 就是**长期速率的硬上界**（与调用节奏无关）。
    pub const fn new(refill_per_sec: f64, burst: f64) -> Self {
        Self {
            refill_per_sec,
            burst,
            inner: std::sync::Mutex::new(FoldState {
                last: None,
                tokens: burst,
                folded: 0,
                wrote_any: false,
            }),
        }
    }

    /// 记录一次事件，返回"该不该写日志"。
    ///
    /// * 有令牌 ⇒ 写出（首次是整个窗口的第一条完整消息，之后是带折叠数的汇总）；
    /// * 无令牌 ⇒ 折叠（只累加计数）。
    ///
    /// # Panics
    /// 不会 panic（锁毒化时取回内部值）—— 日志路径不能因锁失败而炸。
    pub fn observe(&self) -> FoldDecision {
        use std::time::Instant;
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // 按真实流逝时间补令牌（这正是"节奏无关"的来源）
        match g.last {
            None => g.last = Some(now),
            Some(t) => {
                let dt = now.duration_since(t).as_secs_f64();
                if dt > 0.0 {
                    g.tokens = (g.tokens + dt * self.refill_per_sec).min(self.burst);
                    g.last = Some(now);
                }
            }
        }

        if g.tokens >= 1.0 {
            g.tokens -= 1.0;
            let folded = std::mem::take(&mut g.folded);
            let first = !g.wrote_any;
            g.wrote_any = true;
            FoldDecision {
                first,
                // 首次之后的放行都算"汇总"，把期间折叠掉的条数带出去
                summary: !first,
                folded,
            }
        } else {
            g.folded = g.folded.saturating_add(1);
            FoldDecision {
                first: false,
                summary: false,
                folded: g.folded,
            }
        }
    }

    /// 当前累计被折叠、尚未报告的条数（只读，用于测试与指标）。
    pub fn folded(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).folded
    }
}

/// 解析 `"host:port"` 形式的地址。
///
/// 用 `tokio::net::lookup_host`，支持域名；Windows / Linux 行为一致。
/// 域名解析出多个地址时取第一个。
pub async fn resolve_addr(addr: &str) -> Result<SocketAddr> {
    resolve_all(addr)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::Resolve {
            addr: addr.to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no address returned"),
        })
}

/// 返回 resolver 的全部地址（保序），供拨号器逐个尝试。
pub async fn resolve_all(addr: &str) -> Result<Vec<SocketAddr>> {
    let iter = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| Error::Resolve {
            addr: addr.to_string(),
            source: e,
        })?;
    Ok(iter.collect())
}

/// 拼接 `host` + `port` 后解析，避免手工拼字符串出错。
pub async fn resolve_host_port(host: &str, port: u16) -> Result<SocketAddr> {
    resolve_addr(&format!("{host}:{port}")).await
}

/// 初始化 `tracing` 订阅者。
///
/// 优先级：环境变量 `RUST_LOG` > 配置里的 `log_level` > `info`。
///
/// `log_to` / `max_days` 对应官方 frp 的 `[log] to` / `[log] maxDays`：
/// `to` 为空或 `console`（默认）时写控制台，否则写文件并按天轮转。
/// 详见 [`crate::logfile`]。
///
/// 日志要不要带 ANSI 颜色转义码。
///
/// 只在**输出是终端**时才上色。这一点对第三方启动器很关键：NetTool 之类
/// 是把 frpc 的 stdout/stderr **按行读进日志面板**的，如果日志里夹着
/// `\x1b[2m` / `\x1b[32m` 这些转义码，面板上就会显示成
/// `[2m2026-09-17T...` 这种乱码。官方 frpc 也是同样的判断
/// （`IsTerminal`），所以行为和原版一致。
fn ansi_enabled() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdout().is_terminal()
}

/// 按配置装配一个订阅者，落到控制台或日志文件。
///
/// 上色只在**输出是终端**时才开：写文件时开关颜色没有意义，只会往文件里
/// 塞 `\x1b[` 转义码（官方 `disableLogColor` 的默认行为也是写文件不上色）。
///
/// `disable_print_color` 在终端
/// 场景下强制关闭 ANSI 颜色；写文件场景它没有可观察影响。
pub fn init_tracing(default_level: &str, log_to: &str, max_days: i64, disable_print_color: bool) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default_level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let ansi = ansi_enabled() && !disable_print_color;
    match crate::logfile::sink_from_config(log_to, max_days) {
        Some(sink) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(sink)
            .init(),
        None => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(ansi)
            .init(),
    }
}

/// 可以在运行时替换日志级别的热重载句柄。
///
/// 配置热重载需要在不重启进程的前提下改 `log_level`（排障时最想动的字段），
/// 所以用 tracing-subscriber 的 reload layer 把过滤器换成可替换的。
pub type LogFilterHandle =
    tracing_subscriber::reload::Handle<EnvFilter, tracing_subscriber::Registry>;

/// 与 [`init_tracing`] 相同，但额外返回一个热重载句柄。
pub fn init_tracing_reloadable(
    default_level: &str,
    log_to: &str,
    max_days: i64,
    disable_print_color: bool,
) -> Option<LogFilterHandle> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default_level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    let (layer, handle) = tracing_subscriber::reload::Layer::new(filter);
    match crate::logfile::sink_from_config(log_to, max_days) {
        Some(sink) => tracing_subscriber::registry()
            .with(layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .with_ansi(false)
                    .with_writer(sink),
            )
            .init(),
        None => tracing_subscriber::registry()
            .with(layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_target(false)
                    .with_ansi(ansi_enabled() && !disable_print_color),
            )
            .init(),
    }
    Some(handle)
}

/// 通过热重载句柄替换日志级别；返回是否成功。
pub fn reload_log_level(handle: &LogFilterHandle, level: &str) -> bool {
    match EnvFilter::try_new(level) {
        Ok(f) => handle.reload(f).is_ok(),
        Err(_) => false,
    }
}

/// 中继转发的缓冲区大小。
///
/// tokio 的 `copy_bidirectional` 默认只给 **8 KiB**；这里选 128 KiB 以减少每条流
/// 上的 read/write 次数。早先注释说 8 KiB 只能跑 475 Mbps、官方 Go `io.Copy`
/// 用 32 KiB + 内核零拷贝能到 1.6 Gbps：这些数字**没有保留原始记录，是未复现的
/// 轶事**；pinned golib v0.8.2 实际用池化 16 KiB 缓冲 + `io.CopyBuffer`（wrapper
/// 的 ReaderFrom 快路径另说）。可核对的口径：round-11 一次 4 CPU WSL2 回环
/// （256 MiB、默认 tcpMux）nfrp 中位数 87.8、官方 0.72.1 85.3 MiB/s；round-12
/// Windows 加密单流合并中位数 z 56.4 / 54.6、官方 69.1 / 68.5 MiB/s（tcpMux 开 /
/// 关），都远低于 1.6 Gbps。round-24 本机 Windows 回环 A/B sweep（旧形状、
/// 64 MiB 往返、8 样本合并中位数，双向合计）：8/16/32/64/128/256 KiB 分别
/// 93.6/103.5/107.7/112.8/115.3/73.8 MiB/s，因此保持 128 KiB；绝对数受
/// 主机负载影响，看同机相对排序。
///
/// 内存代价：每条**活跃**转发连接占 2 × 128 KiB。缓冲不再每次中继都
/// `vec![0u8; RELAY_BUF]`：两个方向各从线程本地小池取一块，结束后归还；
/// 每线程最多留 [`RELAY_BUF_POOL_SLOTS`] 块（正好一条双向中继），所以
/// 空闲时每个跑过中继的 worker 线程最多保留 2 × 128 KiB，不随连接数增长。
pub const RELAY_BUF: usize = 128 * 1024;

/// 每个线程最多缓存几块中继缓冲。
///
/// 一条双向中继同时占用两块（a→b 与 b→a 各一块），所以留 2 块就够
/// 覆盖连续新连接的稳态复用；再多留只会增加空闲内存，不会提高顺序短连接
/// 的命中率。用线程本地槽位而不是全局 `Mutex<Vec<...>>`：中继热路径每次
/// 新连接都要取放缓冲，线程本地没有锁争用；Tokio 的 worker 线程通常也会
/// 连续处理同一批连接。
const RELAY_BUF_POOL_SLOTS: usize = 2;

/// 线程本地缓冲池。槽位内联在 TLS 里，首次访问也不会为“池容器”分配堆内存。
struct RelayBufPool {
    slots: [Option<Vec<u8>>; RELAY_BUF_POOL_SLOTS],
}

std::thread_local! {
    static RELAY_BUF_POOL: std::cell::RefCell<RelayBufPool> = const {
        std::cell::RefCell::new(RelayBufPool {
            slots: [None, None],
        })
    };
}

/// 一块 [`RELAY_BUF`] 大小的中继读缓冲；Drop 时归还线程本地池。
///
/// `Vec` 始终保持 `len == RELAY_BUF`，复用时不重新清零：每次 `read` 只
/// 写入前 `n` 字节，`write` 也只读 `&buf[..n]`，旧内容不会被带出去。
struct RelayBuf(Vec<u8>);

impl RelayBuf {
    fn acquire() -> Self {
        let pooled = RELAY_BUF_POOL
            .try_with(|pool| {
                pool.borrow_mut()
                    .slots
                    .iter_mut()
                    .find_map(|slot| slot.take())
            })
            .ok()
            .flatten();
        Self(pooled.unwrap_or_else(|| vec![0u8; RELAY_BUF]))
    }
}

impl Drop for RelayBuf {
    fn drop(&mut self) {
        // 槽位已满或 TLS 正在销毁时，多出来的块直接交给分配器释放。
        let _ = RELAY_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if let Some(slot) = pool.slots.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(std::mem::take(&mut self.0));
            }
        });
    }
}

/// 官方 frp 的“线协议代理名”：客户端的顶层 `user` 非空时，代理名会带 `"{user}."` 前缀。
///
/// 对应 Go 的 `naming.AddUserPrefix`。provider 注册 `NewProxy`、
/// visitor 发起 `NewVisitorConn` 都要用这个带前缀的名字，否则跨实现找不到对方。
pub fn add_user_prefix(user: &str, name: &str) -> String {
    if user.is_empty() {
        name.to_string()
    } else {
        format!("{user}.{name}")
    }
}

/// 去掉 `"{user}."` 前缀（只剥一层），对应 Go 的 `naming.StripUserPrefix`。
///
/// 服务端在 `NewProxyResp` / `StartWorkConn` 里回的是带前缀的名字，
/// 客户端要剥掉后才能对回本地配置。
pub fn strip_user_prefix<'a>(user: &str, name: &'a str) -> &'a str {
    if user.is_empty() {
        return name;
    }
    match name.strip_prefix(user) {
        Some(rest) => rest.strip_prefix('.').unwrap_or(name),
        None => name,
    }
}

/// **规范的线上全名**：`{user}.{原始名}`，且**幂等**。
///
/// # 为什么需要它
///
/// 服务端有两条路径要算这个全名：
///
/// | 路径 | 传进来的 `name` |
/// |---|---|
/// | 客户端直连注册（`serve.rs` 的 `NewProxy`） | **原始名或全名都可能**（老版客户端只发原始名，官方 frpc 发全名） |
/// | 面板管理接口（`admin.rs` 的 `remove_proxy`） | **一定是全名**（它从 `/api/status` 列表里读出来） |
///
/// 直连那条早就写成 `add_user_prefix(user, strip_user_prefix(user, name))`
/// —— 先剥再补，无论传哪种都得到同一个结果。而**面板那条漏了 strip**，
/// 于是 `user = "alice"` + 全名 `"alice.web"` 会得到 **`"alice.alice.web"`**：
///
/// * `stop_proxy("alice.alice.web")` 查不到 ⇒ **端口不归还、域名不释放**
///   ⇒ 持续泄漏，可反复触发形成跨租户 DoS；
/// * 但客户端侧用的是原始名 ⇒ 客户端**真的删成功了** ⇒ 返回文案"已移除"
///   与真实状态不符（最难排查的那种不一致）。
///
/// # 为什么抽成函数
///
/// 与 `has_dashboard_creds` / `is_visitor_type` 同理：
/// **同一语义在两条路径上各写一遍，就一定会漂移一处。**
pub fn canonical_wire_name(user: &str, name: &str) -> String {
    add_user_prefix(user, strip_user_prefix(user, name))
}

/// 单个方向的转发阶段：读 → 写（允许部分写）→ 再读，读到 EOF 后 shutdown 写端。
enum RelayPhase {
    Reading,
    Writing,
    /// 一块数据已全部交给 writer，但还没 `poll_flush` 完。
    ///
    /// `poll_write` 返回 `Ok(n)` **不等于**字节已经交给 socket：
    /// `tokio-rustls::TlsStream`（BufWriter 语义）可以收下整块 128 KiB，
    /// 却把末尾 12–64 KiB 密文留在 rustls 的内部发送缓冲里，等下一位
    /// write/flush 才写出去；`ProxyStream` 的压缩器也会把未满块的残余
    /// 留在内部。必须先 flush 成功，才能回去等下一块 / 等对端 EOF。
    Flushing,
    ShuttingDown,
    Finished,
}

/// 单个方向的缓冲与进度。
///
/// `buf` 是 `Option`：方向结束（正常 EOF 或出错）就立刻归还缓冲，不必等
/// 另一方向 drain 完；这样错误路径也不会把已结束方向的 128 KiB 多占
/// [`RELAY_ERROR_DRAIN_GRACE`]。
struct RelayDirection {
    buf: Option<RelayBuf>,
    filled: usize,
    written: usize,
    copied: u64,
    phase: RelayPhase,
}

impl RelayDirection {
    fn new() -> Self {
        Self {
            buf: Some(RelayBuf::acquire()),
            filled: 0,
            written: 0,
            copied: 0,
            phase: RelayPhase::Reading,
        }
    }
}

/// 推进一个方向，直到挂起或结束。
///
/// 语义与原 `relay_one_direction`（`read` + `write_all` + `shutdown`）一致：
/// `poll_write` 的 `Interrupted` 重试、`Ok(0)` 报 `WriteZero`、读到 0 字节
/// 即 EOF 后 shutdown 写端。区别只是在同一个 `poll_fn` 状态机里直接借用
/// `&mut A` / `&mut B`，不再经 `tokio::io::split` 的 `Arc<Mutex<_>>`。
fn poll_relay_direction<R, W>(
    name: &'static str,
    reader: &mut R,
    writer: &mut W,
    dir: &mut RelayDirection,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<u64>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::ReadBuf;

    loop {
        match dir.phase {
            RelayPhase::Reading => {
                let read = {
                    let buf = dir.buf.as_mut().expect("reading requires relay buffer");
                    let mut rb = ReadBuf::new(&mut buf.0);
                    match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => Err(e),
                        Poll::Ready(Ok(())) => Ok(rb.filled().len()),
                    }
                };
                let n = match read {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, "relay read failed: {e}");
                        dir.buf = None;
                        dir.phase = RelayPhase::Finished;
                        return Poll::Ready(Err(e));
                    }
                };
                if n == 0 {
                    tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, "relay direction EOF");
                    dir.phase = RelayPhase::ShuttingDown;
                    continue;
                }
                dir.filled = n;
                dir.written = 0;
                dir.phase = RelayPhase::Writing;
            }
            RelayPhase::Writing => {
                let res = {
                    let buf = dir.buf.as_ref().expect("writing requires relay buffer");
                    Pin::new(&mut *writer).poll_write(cx, &buf.0[dir.written..dir.filled])
                };
                match res {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Poll::Ready(Err(e)) => {
                        tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, bytes = dir.filled, "relay write failed: {e}");
                        dir.buf = None;
                        dir.phase = RelayPhase::Finished;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        let e = std::io::Error::from(std::io::ErrorKind::WriteZero);
                        tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, bytes = dir.filled, "relay write failed: {e}");
                        dir.buf = None;
                        dir.phase = RelayPhase::Finished;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(n)) => {
                        dir.written += n;
                        if dir.written == dir.filled {
                            dir.copied += dir.filled as u64;
                            // 不能直接回 `Reading`：见 `RelayPhase::Flushing`。
                            dir.phase = RelayPhase::Flushing;
                        }
                    }
                }
            }
            RelayPhase::Flushing => match Pin::new(&mut *writer).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, "relay flush failed: {e}");
                    dir.buf = None;
                    dir.phase = RelayPhase::Finished;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => dir.phase = RelayPhase::Reading,
            },
            RelayPhase::ShuttingDown => match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, "relay shutdown failed: {e}");
                    dir.buf = None;
                    dir.phase = RelayPhase::Finished;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    tracing::debug!(target: "nfrp::relay", direction = name, copied = dir.copied, "relay direction finished");
                    dir.buf = None;
                    dir.phase = RelayPhase::Finished;
                    return Poll::Ready(Ok(dir.copied));
                }
            },
            RelayPhase::Finished => return Poll::Ready(Ok(dir.copied)),
        }
    }
}

/// 一个方向出错后，另一个方向还可以继续收尾的最长时间。
///
/// 早期响应（413 / 401 等）通常已经躺在对端的接收缓冲里；给足让它读完、
/// 写给访客并等到 EOF 的时间即可。正常半关闭不适用这个期限：一个方向
/// 正常 EOF 后，另一个方向可以无限期继续（SSE / 长轮询）。
const RELAY_ERROR_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// epoll 路径的双向转发：两个方向独立推进，单方向错误不取消另一方向。
///
/// # 为什么不用 `tokio::io::copy_bidirectional`
///
/// 它的实现先 poll `a -> b` 并用 `?` 立刻返回错误：如果 `a -> b` 的写先
/// 失败（典型场景：后端提前回了 413 后 close/abort，上传写才报
/// BrokenPipe/ConnectionReset），已经可读的 `b -> a` 413 连一次 poll 都
/// 没有就随 future 一起被丢掉；tokio 文档也明确写着出错时 “Some data read
/// from either stream may be lost”。官方 frp 的 `libio.Join` 是两个独立
/// goroutine 各拷一个方向，不会这样吞响应。
///
/// 这里用两个独立的 [`RelayDirection`] 状态机：任一方向 `Err` 后不取消
/// 另一个，而是给它 [`RELAY_ERROR_DRAIN_GRACE`] 把已就绪 / 在途的响应送完；
/// 两边都正常 EOF 时仍保持半关闭（各自 `shutdown` 写端）并等另一方向自然
/// 结束。
///
/// # 为什么每写完一块就 `poll_flush`
///
/// 有些 `AsyncWrite` 是缓冲写：`tokio-rustls::TlsStream::poll_write` 可以把
/// 128 KiB 全部收下并返回 `Ok(128 KiB)`，同时把末尾 12–64 KiB 密文留在
/// rustls 的内部发送缓冲里；`ProxyStream` 的压缩器也会把未满块的尾部留下。
/// 旧状态机写完一块就回 `Reading`，而对端 HTTP keep-alive 不会再 EOF，
/// `relay_between` 末尾那次 flush 就永远等不到 —— 尾部卡在本端，1 MiB 响应
/// 在约 1020 KiB 处停住（Round 29：Windows `tcpMux=false` 实测 7/10 超时，
/// `tcpMux=true` 15/15 正常，因为 yamux 自己的写泵会持续 flush）。
/// 因此 `Writing` 写满后先进入 `Flushing`，`poll_flush` 成功才算这一块送完。
///
/// # 为什么不再 `tokio::io::split`
///
/// `split(&mut *a)` 为每条流新建一个 `Arc<Mutex<&mut A>>`（两个方向各
/// 一次），每次读写都要加锁；而这里读、写本就在同一任务里由单个
/// `poll_fn` 顺序推进，直接 `&mut A` / `&mut B` 就够了，无需引用计数或锁。
/// 同时缓冲改为 [`RelayBuf`]：稳态下 `relay_between` 不再分配 2 × 128 KiB。
/// `tokio::io::copy_bidirectional` 的内部实现也是同样的 `poll_fn` 状态机
/// 形状，只是没有这里的错误后 drain 宽限。
async fn relay_bidirectional_epoll<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::time::{sleep_until, Instant, Sleep};

    let mut a_to_b = RelayDirection::new();
    let mut b_to_a = RelayDirection::new();
    let mut a_result: Option<std::io::Result<u64>> = None;
    let mut b_result: Option<std::io::Result<u64>> = None;
    let mut grace_sleep: Option<Pin<Box<Sleep>>> = None;

    poll_fn(|cx| {
        if a_result.is_none() {
            match poll_relay_direction("a->b", &mut *a, &mut *b, &mut a_to_b, cx) {
                Poll::Ready(r) => {
                    if r.is_err() && grace_sleep.is_none() {
                        grace_sleep = Some(Box::pin(sleep_until(
                            Instant::now() + RELAY_ERROR_DRAIN_GRACE,
                        )));
                    }
                    a_result = Some(r);
                }
                Poll::Pending => {}
            }
        }
        if b_result.is_none() {
            match poll_relay_direction("b->a", &mut *b, &mut *a, &mut b_to_a, cx) {
                Poll::Ready(r) => {
                    if r.is_err() && grace_sleep.is_none() {
                        grace_sleep = Some(Box::pin(sleep_until(
                            Instant::now() + RELAY_ERROR_DRAIN_GRACE,
                        )));
                    }
                    b_result = Some(r);
                }
                Poll::Pending => {}
            }
        }
        if a_result.is_some() && b_result.is_some() {
            return Poll::Ready(relay_outcome(&mut a_result, &mut b_result));
        }
        if let Some(sleep) = grace_sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(relay_outcome(&mut a_result, &mut b_result));
            }
        }
        Poll::Pending
    })
    .await
}

/// 汇总两个方向的结果。错误优先级与旧实现一致（a→b 的 Err 先返回）；
/// 另外覆盖了 `(a=Ok, b=Err)` 这种旧 `match` 漏掉、会误报 `TimedOut`
/// 的组合（a→b 正常 EOF 之后 b→a 才出错）。
fn relay_outcome(
    a_result: &mut Option<std::io::Result<u64>>,
    b_result: &mut Option<std::io::Result<u64>>,
) -> std::io::Result<(u64, u64)> {
    match (a_result.take(), b_result.take()) {
        (Some(Ok(a)), Some(Ok(b))) => Ok((a, b)),
        (Some(Err(e)), _) => Err(e),
        (_, Some(Err(e))) => Err(e),
        // 到点仍有方向没结束：宽限期只会在某个方向 Err 后设置，因此这里
        // 必有一个 Err 结果命中上面的分支；此分支只是防御性的收尾。
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "relay drain grace expired while one direction was still pending",
        )),
    }
}

/// 双向转发的统一入口（使用 [`RELAY_BUF`] 大小的缓冲）。
///
/// # Linux io_uring 快路径（可选）
///
/// 用 `--features nfrp-common/io-uring` 编译，并在运行期设置
/// `NFRP_IO_URING=1`（或 `auto` / `require`）后，如果两端都是裸
/// `tokio::net::TcpStream`（允许隔着已消费前缀的 `PrefixedStream` 和
/// `BoxStream`），会改走 [`crate::io_uring_relay`] 的 io_uring 后端。
///
/// 未设置 `NFRP_IO_URING_SPLICE` 时，保持原来的固定缓冲
/// `IORING_OP_READ_FIXED`/`WRITE_FIXED` 路径。设置
/// `NFRP_IO_URING_SPLICE=1`（或 `on` / `true` / `auto`）后，优先用
/// `IORING_OP_SPLICE` 做 `socket -> pipe -> socket` 零拷贝转发（每方向 1–2 个
/// 管道，不经过用户态缓冲、不注册固定缓冲）；安装时探测内核是否支持，不支持
/// （`EINVAL`/`ENOSYS`/`EOPNOTSUPP` 等）会在**同一条 ring** 内退回固定缓冲
/// READ/WRITE 路径，`auto` 不回退 epoll、`require` 也不报错。
///
/// 固定缓冲注册失败（典型是 `RLIMIT_MEMLOCK` / `ulimit -l` 不足导致 `ENOMEM`：
/// 没有 `CAP_IPC_LOCK` 时每条固定缓冲中继记 512 KiB，8 MiB 约 15 条、64 KiB
/// 一条都注册不了）同样**不会**让 io_uring 整体失败：会在同一条 ring 内退化为
/// 普通 `READ`/`WRITE`（不注册固定缓冲，槽位数不变），仍走 io_uring。因此
/// `auto` 不会因 memlock 不足回退 epoll，`require` 也不会报 `ENOMEM`；只有
/// ring 安装阶段失败（内核不支持、seccomp、eventfd 注册失败等）才在 `auto` 下
/// 自动回退到下面的 epoll 路径、或在 `require` 下返回错误。要保留固定缓冲可提高
/// 进程的 locked-memory 限额（`ulimit -l` / systemd `LimitMEMLOCK=`），详见
/// [`crate::io_uring_relay`] 模块文档。
///
/// 未设置环境变量、未开 feature、或任一端被 TLS / yamux / 加密 / 压缩 / 限流
/// 包装时，走下面的 epoll 双向中继（两个方向独立推进；单方向出错时不取消
/// 另一方向，见 [`relay_bidirectional_epoll`]）。
///
/// 为了做裸流类型探测，这里要求 `A`/`B: 'static`；现有调用点传的都是拥有所有权的
/// 流（`TcpStream` / `BoxStream` / `ThrottledStream<...>`），没有借用型流。
pub async fn relay_between<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + 'static,
    B: AsyncRead + AsyncWrite + Unpin + 'static,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        use crate::io_uring_relay::{IoUringConfig, IoUringMode, IoUringStats, UringRelayError};

        let mode = IoUringMode::from_env();
        if mode.is_enabled() {
            if let Some((a_fd, b_fd)) = crate::io_uring_relay::raw_tcp_pair(a, b) {
                let mut stats = IoUringStats::default();
                let config = IoUringConfig {
                    splice: crate::io_uring_relay::splice_enabled_from_env(),
                    ..IoUringConfig::default()
                };
                match crate::io_uring_relay::relay_raw_fds(a_fd, b_fd, config, &mut stats).await {
                    Ok(counts) => {
                        tracing::debug!(
                            target: "nfrp::io_uring",
                            a_to_b = counts.0,
                            b_to_a = counts.1,
                            read_ops = stats.read_ops,
                            write_ops = stats.write_ops,
                            submits = stats.submits,
                            cqes = stats.cqes,
                            waits = stats.wait_ready,
                            fixed_buffers = stats.fixed_buffers_used,
                            buffer_registration_fallbacks = stats.buffer_registration_fallbacks,
                            splice = stats.splice_used,
                            splice_fallbacks = stats.splice_fallbacks,
                            splice_in_ops = stats.splice_in_ops,
                            splice_out_ops = stats.splice_out_ops,
                            splice_poll_ops = stats.splice_poll_ops,
                            "裸 TCP 中继使用 io_uring 后端"
                        );
                        return Ok(counts);
                    }
                    Err(UringRelayError::Setup(e)) if mode == IoUringMode::Auto => {
                        // 安装阶段失败：还没从 socket 读走任何字节，回退 epoll 安全。
                        tracing::debug!(
                            target: "nfrp::io_uring",
                            error = %e,
                            "io_uring 安装失败，回退到 epoll 中继"
                        );
                    }
                    Err(e) => return Err(e.into_io()),
                }
            } else if mode == IoUringMode::Require {
                // require 只约束「能用的裸 TCP 连接」；TLS/yamux/限流等包装层本来
                // 就必须走用户态，仍由 epoll 路径处理。
                tracing::debug!(
                    target: "nfrp::io_uring",
                    "端点不是可拆出的裸 TcpStream，require 下仍走 epoll"
                );
            }
        }
    }

    let r = relay_bidirectional_epoll(a, b).await;

    // 收尾再 flush 两端（兜底）。
    //
    // 稳态下 `poll_relay_direction` 每写完一块就已经 flush 过（见
    // [`RelayPhase::Flushing`]），这里保留一次收尾作为防御：数据面可能被
    // ProxyStream 包了一层（压缩/加密），而那一层是**有缓冲的**；不是所有
    // `AsyncWrite::poll_shutdown` 实现都保证替调用方 flush。
    //
    // 这里抛弃错误：链路已经断开时 flush 失败是正常的，
    // 不能因为“尾部刷不出去”就把整次转发判成失败。
    let _ = tokio::io::AsyncWriteExt::flush(a).await;
    let _ = tokio::io::AsyncWriteExt::flush(b).await;
    r
}

/// 双向转发：把 `a` 收到的字节原样写给 `b`，反之亦然。
///
/// 任一端断开即返回，返回值为 `(a -> b, b -> a)` 的字节数。
pub async fn bridge(mut a: TunnelIo, mut b: TunnelIo) -> std::io::Result<(u64, u64)> {
    relay_between(&mut a, &mut b).await
}

/// 与 [`bridge`] 相同，但两端类型不同（例如一端是隧道流、一端是内网明文连接）。
pub async fn bridge_between<A, B>(mut a: A, mut b: B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + 'static,
    B: AsyncRead + AsyncWrite + Unpin + 'static,
{
    relay_between(&mut a, &mut b).await
}

/// 这个监听地址是不是"只有本机能连"？
///
/// 用途是**给管理端口做安全默认值**：面板 / 客户端管理界面在回环上不配密码
/// 可以接受（只有本机能碰），一旦绑到非回环就等于对外开放，必须要求凭据。
///
/// 判定口径刻意从严 —— **无法确认是回环的一律当作"非回环"**：
/// 空串（`""` 在所有平台上都表示"监听全部网卡"）、`0.0.0.0`、`::` 都是非回环；
/// 只有明确的 `127.x.x.x`（整个 127/8 都是回环）与 `::1` 才算。
///
/// `localhost` 也按**非回环**处理：它解析到哪个地址取决于本机 hosts 与 DNS，
/// 解析到非回环地址时就是一个对外端口，不能靠名字赌。
pub fn is_loopback_addr(addr: &str) -> bool {
    let a = addr.trim();
    if a.is_empty() {
        return false;
    }
    // `[::1]` 带方括号的写法也要认
    let bare = a
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(a);
    match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => is_loopback_ip(ip),
        // 解析不出来（域名等）⇒ 从严当作非回环
        Err(_) => false,
    }
}

/// 这个 IP 是不是回环地址（含 IPv4-mapped IPv6，如 `::ffff:127.0.0.1`）。
///
/// 与 server 面板的 `ip_is_loopback` 同口径：双栈 listener 上报的 peer /
/// `Host` 经常是 v4-mapped 形式，只认 `::1` 会把 `::ffff:127.0.0.1` 误判成
/// 非回环 —— 回环 Host 闸门会被整个关掉（DNS rebinding 防线失效）。
pub fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// 近似 Go `unicode.IsPrint`：允许类别 L / M / N / P / S 与 ASCII 空格。
///
/// 官方 `validation.ValidateRunID` 用 `!unicode.IsPrint(r)` 判 "non-printable"；
/// Rust 的 `char::is_control()` 只覆盖 Cc，因此 U+2028 / U+2029（行/段分隔符）、
/// U+00A0（NBSP）、U+200B（ZWSP）这些 Go 会拒绝的字符原先都能混进 run_id。
/// 这里按 Go 的口径收紧：
/// * 只允许 ASCII 空格（其余 White_Space 如 NBSP / Zs / Zl / Zp 都拒绝）；
/// * 拒绝 Cc 控制符；
/// * 拒绝 Cf 格式字符（ZWSP / ZWJ / 方向控制 / BOM 等，见 [`GO_CF_RANGES`]）
///   与 Co 私用区（Go 的 IsPrint 同样不含它们）；
/// * 其余（字母 / 标记 / 数字 / 标点 / 符号）放行，保留中文等合法 Unicode。
///
/// 已知近似：未分配码位（Cn）在 Rust 标准库里拿不到类别，这里会放行，而
/// Go 的 IsPrint 会拒绝；影响仅是"官方拒绝、NFRP 接受"的边界。
pub fn is_go_printable(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_ascii() {
        // Go 的 IsPrint 对 ASCII 恰好是 0x20..=0x7E。
        return c.is_ascii_graphic();
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    if c.is_alphabetic() || c.is_numeric() {
        return true;
    }
    let cp = c as u32;
    if GO_CF_RANGES.iter().any(|&(a, b)| cp >= a && cp <= b) {
        return false;
    }
    // Unicode Co（私用区）：E000..=F8FF、F0000..=FFFFD、100000..=10FFFD。
    !matches!(cp, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD)
}

/// Unicode 15.0 的 Cf（格式字符）范围；Go `unicode.IsPrint` 不含 Cf。
const GO_CF_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// 把内容里的**控制字符**转成可见转义，专门用于日志字段。
///
/// # 为什么需要它
///
/// `client_id` / SNI / `Host` 这些值**全部由远端客户端提供**。
/// 若直接 `%field` 打日志，一个带 `\n` 的值就能凭空多出一行
/// **与真实格式完全一致**的日志；带 `\u001b[2J` 还能清屏、
/// 甚至触发 OSC 52 剪贴板写入。这属于日志完整性问题。
///
/// 转义后的输出**不含真实换行与 ESC**，且仍可读。
pub struct LogSafe<'a>(pub &'a str);

impl std::fmt::Display for LogSafe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write as _;
        for c in self.0.chars() {
            if c.is_control() {
                write!(f, "\\u{{{:x}}}", c as u32)?;
            } else {
                f.write_char(c)?;
            }
        }
        Ok(())
    }
}

/// 读取主机名。
///
/// 只读环境变量（`COMPUTERNAME` / `HOSTNAME`），不使用任何平台专属 API。
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("unknown"))
}

/// 生成会话 ID（frp 的 `runID`），随机 16 字节十六进制。
///
/// 这里**必须**每次都不同：`run_id` 是服务端 `Registry` 里控制会话的主键，
/// 撞号会让新会话顶掉旧会话（visitor 会被算到错误的 client 头上）。
/// 早先的实现只用「当前秒 + pid」当种子，同一秒内接受的两个连接会得到同一个
/// run_id —— 这个坑在同时跑多个 frpc 时才会暴露。
///
/// `OsRng`（与 v1 IV / v2 nonce / Hello random 同一个源）。
///
/// 之前的实现是「`RandomState` + pid + 秒 + 自增序号」做两轮 SipHash。
/// 它**能保证不撞号**，但把安全性押在了一个 std **从未承诺**为密码学 PRF 的
/// 组件上（`RandomState` 的文档只说它"随机播种"，没说输出不可预测）。
/// 而 `run_id` 事实上是一张**可取工作连接的持有票据**：`handle_work` 只要
/// 拿到一个存在的 run_id 就能把连接塞进那个客户端的工作连接池。
/// 既然项目里其它所有安全随机都走 `OsRng`，这里没有理由用一套更弱的 —
/// 成本是零（`rand` 本来就是依赖，且 `no_std` 之外都可用）。
pub fn new_run_id() -> String {
    use rand::RngCore;

    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);

    let mut s = String::with_capacity(32);
    for b in buf {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// 统一的优雅退出信号：等待 Ctrl+C（Unix 额外监听 SIGTERM；Windows 额外监听
/// Ctrl+Break 与 SCM STOP/SHUTDOWN）。
///
/// 官方 Go 运行时在 Windows 会把 Ctrl+C 与 Ctrl+Break 都映射为 `os.Interrupt`；
/// Tokio 的 `ctrl_c()` 只注册 `CTRL_C_EVENT`，因此这里单独注册 `CTRL_BREAK_EVENT`，
/// 避免服务端在 Windows 终端 / CI 里收到 Ctrl+Break 时走默认处理器、跳过退出清理。
/// （close/logoff/shutdown 的 console 事件有独立的终止语义，暂不并入本信号。）
///
/// Windows 下还会等待 [`crate::windows_service::shutdown_requested`]：服务被
/// SCM 停止/关机时 `run_service` 会置位该全局标志，因此 `serve_on_with` 与
/// client 的既有退出路径无需额外接线就会开始优雅排空。
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => tracing::warn!("注册 SIGTERM 失败: {e}"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    #[cfg(windows)]
    let ctrl_break = async {
        match tokio::signal::windows::ctrl_break() {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::warn!("注册 Ctrl+Break 信号失败: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(windows))]
    let ctrl_break = std::future::pending::<()>();

    #[cfg(windows)]
    let service_shutdown = crate::windows_service::shutdown_requested();
    #[cfg(not(windows))]
    let service_shutdown = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
        _ = ctrl_break => {}
        _ = service_shutdown => {}
    }

    tracing::info!("收到退出信号，开始优雅关闭");
}

/// 给一条已建立的 TCP 连接打开 keepalive，并把空闲时长设为 `secs` 秒。
///
/// 的两个配置项都落到这里：
/// - 客户端 `dialServerKeepalive`（官方拨号器 `libnet.WithKeepAlive`，作用于
///   控制连接与每条新拨的工作连接）；
/// - 服务端 `tcpKeepalive`（官方在 `bind_port` 主监听器 `SetKeepAlive`，
///   作用于所有从主端口接下的 TCP 连接）。
///
/// 语义就是内核级 TCP keepalive：连接空闲 `secs` 秒后内核开始发探测包，
/// 连续无响应时**由内核**断开连接 —— 对"对端进程已死但 TCP 还没察觉"的
/// 僵连接，通常比应用层心跳更早清掉。
///
/// 调用本函数即顺带打开 `SO_KEEPALIVE`（socket2 的文档保证）。
/// `secs = 0`（关闭）由调用方过滤 —— 项目约定"0 = 关掉这项"。
pub fn set_tcp_keepalive(stream: &tokio::net::TcpStream, secs: u64) -> std::io::Result<()> {
    let ka = socket2::TcpKeepalive::new().with_time(std::time::Duration::from_secs(secs));
    socket2::SockRef::from(stream).set_tcp_keepalive(&ka)
}

/// 读回一条 TCP 连接是否已打开 keepalive（测试 / 排障用，全平台可用）。
pub fn tcp_keepalive_enabled(stream: &tokio::net::TcpStream) -> std::io::Result<bool> {
    socket2::SockRef::from(stream).keepalive()
}

/// 读回 keepalive 的空闲时长（仅 Unix：Windows 没有对应的 getsockopt）。
#[cfg(unix)]
pub fn tcp_keepalive_idle(stream: &tokio::net::TcpStream) -> std::io::Result<std::time::Duration> {
    socket2::SockRef::from(stream).tcp_keepalive_time()
}

#[cfg(test)]
mod tests {
    /// 日志字段里的控制字符必须被转义，不能产生真实换行/ESC。
    #[test]
    fn log_safe_转义控制字符() {
        let s = format!("{}", crate::util::LogSafe("a\nb\u{1b}[2Jc"));
        assert!(!s.contains('\n'), "不能留真实换行：{s:?}");
        assert!(!s.contains('\u{1b}'), "不能留真实 ESC：{s:?}");
        assert!(s.contains("\\u{a}"), "换行要转成可见形式：{s}");
        assert!(s.contains("\\u{1b}"), "ESC 要转成可见形式：{s}");
        // 正常字符原样保留
        assert_eq!(format!("{}", crate::util::LogSafe("client-1")), "client-1");
    }

    use super::*;

    /// run_id 必须每次都不同：同秒内连续生成 1000 个也要互不相同
    /// （服务端 Registry 以它为会话主键，撞号会顶掉已有会话）。
    #[test]
    fn run_id_is_unique() {
        let ids: std::collections::HashSet<String> = (0..1000).map(|_| new_run_id()).collect();
        assert_eq!(ids.len(), 1000, "run_id 出现重复");
        for id in &ids {
            assert_eq!(id.len(), 32, "run_id 应为 32 个十六进制字符：{id}");
            assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    /// run_id 必须来自**密码学随机源**，不能只是"看起来随机"。
    ///
    /// 锁两件事：
    /// 1. 每个十六进制位上都出现过足够多的不同值（不是常量填充、不是只有少数几个 bit 在变）；
    /// 2. 首字节有足够的分散度（旧实现是 `hash(秒, pid, 自增序号)`，
    ///    同一秒内高位高度相关，这条能抓到那种退化）。
    ///
    /// 第 2 条的阈值原来写的是「64 个样本里至少 55 个不同」，
    /// **失败概率高达 16%**（每跑 6 次就红一次）—— 这是个会污染 CI 的假失败。
    ///
    /// 用生日问题算一下就知道：64 个样本取自 256 个取值，不同值个数的期望是
    /// `256 × (1 − (255/256)^64) ≈ 56.7`，标准差约 2.3，**分布下沿能到 45**。
    /// 所以 55 这个阈值卡在了均值附近，天然不稳（蒙特卡洛 20 万次实测：
    /// 阈值 55 时失败率 16.2%，最小观测值 45）。
    ///
    /// 现在改成 42：既不会假红（实测失败率 0），又仍然能抓到真正退化的实现
    /// —— 比如"只有少数几个 bit 在变"或"输出常量"都会远低于这个数。
    #[test]
    fn run_id_comes_from_a_real_random_source() {
        let n = 512;
        let ids: Vec<String> = (0..n).map(|_| new_run_id()).collect();

        // 1) 每个十六进制位都应当出现多种取值（16 种可能里至少 8 种）。
        for pos in 0..32 {
            let uniq: std::collections::HashSet<char> =
                ids.iter().map(|s| s.as_bytes()[pos] as char).collect();
            assert!(
                uniq.len() >= 8,
                "第 {pos} 个十六进制位只出现了 {} 种取值，随机性不足",
                uniq.len()
            );
        }

        // 2) 首字节的分散度（阈值见上面的说明，取 42 是为了避免概率性假红）。
        let first: std::collections::HashSet<u8> = ids[..64]
            .iter()
            .map(|s| u8::from_str_radix(&s[..2], 16).unwrap())
            .collect();
        assert!(first.len() >= 42, "首字节重复过多（{} / 64）", first.len());
    }

    /// 官方 frp 的代理名带用户前缀：`user` 非空时是 `"{user}.{name}"`。
    #[test]
    fn user_prefix_roundtrip() {
        assert_eq!(add_user_prefix("", "ssh"), "ssh");
        assert_eq!(add_user_prefix("alice", "ssh"), "alice.ssh");
        assert_eq!(strip_user_prefix("", "ssh"), "ssh");
        assert_eq!(strip_user_prefix("alice", "alice.ssh"), "ssh");
        // 前缀不匹配时原样返回（与 Go 的 StripUserPrefix 一致）
        assert_eq!(strip_user_prefix("bob", "alice.ssh"), "alice.ssh");
        assert_eq!(strip_user_prefix("alice", "alice"), "alice");
    }

    /// 回环判定：口径从严 —— 确认不了的都算"非回环"。
    #[test]
    fn loopback_detection_is_strict() {
        // 明确的回环
        assert!(is_loopback_addr("127.0.0.1"));
        assert!(is_loopback_addr("127.1.2.3"), "整个 127/8 都是回环");
        assert!(is_loopback_addr("::1"));
        assert!(is_loopback_addr("[::1]"));
        assert!(is_loopback_addr("  127.0.0.1  "), "两侧空白要忽略");
        // 双栈 listener 上的回环地址常是 v4-mapped 形式：必须与 server
        // `ip_is_loopback` 同口径地认成回环（否则面板回环 Host 闸门被关掉）。
        assert!(is_loopback_addr("::ffff:127.0.0.1"));
        assert!(is_loopback_addr("[::ffff:127.0.0.1]"));
        assert!(is_loopback_addr("::ffff:127.1.2.3"), "整个 127/8 都是回环");
        assert!(is_loopback_ip("::ffff:127.0.0.1".parse().unwrap()));

        // 对外（或无法确认）一律 false
        assert!(!is_loopback_addr("0.0.0.0"));
        assert!(!is_loopback_addr("::"));
        assert!(!is_loopback_addr(""), "空串在所有平台都表示监听全部网卡");
        assert!(!is_loopback_addr("192.168.1.10"));
        assert!(!is_loopback_addr("::ffff:192.168.1.10"));
        assert!(!is_loopback_addr("::ffff:0.0.0.0"));
        assert!(!is_loopback_ip("2001:db8::1".parse().unwrap()));
        assert!(
            !is_loopback_addr("localhost"),
            "名字解析结果不可控，不能当回环"
        );
    }

    /// `run_id` 的可打印判定必须对齐 Go `unicode.IsPrint`：只拒"官方会拒的"，
    /// 同时保留中文 / emoji / 标点 / 组合记号这些合法 Unicode。
    #[test]
    fn go_is_printable_匹配_go_unicode_is_print_的关键边界() {
        // 官方接受：ASCII 可打印、中文、日文、emoji(So)、标点、组合记号。
        for c in [
            'a', 'Z', '0', ' ', '!', '~', '中', '文', 'あ', 'ß', '🎉', '，', '—', 'é', '\u{0301}',
        ] {
            assert!(is_go_printable(c), "应可打印：U+{:04X}", c as u32);
        }
        // 官方 `unicode.IsPrint` 拒绝：控制符 / 非 ASCII 空白 / 格式字符 / 私用区。
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{001b}',
            '\u{007f}', // Cc
            '\u{0085}',
            '\u{00a0}',
            '\u{2000}',
            '\u{2028}',
            '\u{2029}',
            '\u{3000}', // 非 ASCII 空白
            '\u{00ad}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{180e}',
            '\u{e000}',
            '\u{f8ff}',
            '\u{f0000}', // Cf / Co
        ] {
            assert!(!is_go_printable(c), "应拒绝：U+{:04X}", c as u32);
        }
        // ASCII 空格是 White_Space 里唯一被 Go IsPrint 接受的。
        assert!(is_go_printable(' '));
        assert!(!is_go_printable('\u{a0}'));
    }

    // -------------------------------------------------------------------
    // 日志放大（折叠）
    // -------------------------------------------------------------------

    /// **同类日志必须被折叠**。
    ///
    /// # 这条测试要守住的**关键性质**
    ///
    /// 攻击者**无论打多快、打多慢**，每个窗口每个原因最多产生 **2 条**日志。
    /// 这一条是本修复的核心 —— 因为第一版只做速率限制时，
    /// **慢速打（低于配额）可以绕过限流继续写盘**（实测仍有 12.5× 放大）。
    ///
    /// 所以这里**刻意同时测两种速率**：
    /// * 快打：一个窗口内连续 N 次 ⇒ 只应有 1 条；
    /// * 慢打：跨越多个窗口 ⇒ 每个窗口最多 2 条（首条 + 汇总），
    ///   **而不是**"因为慢所以每条都放行"。
    #[test]
    fn 日志折叠_同类消息每窗口最多两条() {
        use std::time::Duration;

        // ---- 快打：一个窗口内 1000 次 ⇒ 只有突发额度（burst）条 ----
        let f = FoldedLog::new(1.0, 2.0); // 1 条/秒，突发 2 条
        let mut emitted = 0;
        for _ in 0..1000 {
            if f.observe().emit() {
                emitted += 1;
            }
        }
        assert!(
            emitted <= 2,
            "一个窗口内 1000 次同类事件最多只能写 burst=2 条；实际 {emitted} 条 —— \
             实测修复前是 1000 条（放大 125×）"
        );
        assert!(emitted >= 1, "首条必须被写出来（否则真正的错误会被吞掉）");

        // ---- 慢打：这是前两版都栽的地方 ----
        //
        // 关键性质：**日志条数的上界必须由真实时间决定，而不是由调用节奏决定**。
        // 慢打（每 3ms 调一次、共 50 次 = 150ms）⇒ 令牌桶只补
        // 0.15s × 1/s = 0.15 个令牌 ⇒ 加上初始 burst，
        // 总写出条数应当**远小于 50**。
        let f2 = FoldedLog::new(1.0, 2.0);
        let mut emitted2 = 0;
        let t0 = std::time::Instant::now();
        for _ in 0..50 {
            if f2.observe().emit() {
                emitted2 += 1;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        let elapsed = t0.elapsed().as_secs_f64();
        // 上界 = burst + 速率 × 实际耗时（留一点余量给调度抖动）
        let bound = 2.0 + 1.0 * elapsed + 2.0;
        assert!(
            (emitted2 as f64) <= bound,
            "慢速打也必须受令牌桶约束：耗时 {elapsed:.3}s、速率 1/s ⇒ 上界约 {bound:.1}，\
             实际写了 {emitted2}/50 条 —— 如果接近 50，说明上界又由调用节奏决定了"
        );

        // ---- 上界与节奏无关：同样的 50 次调用，快打 vs 慢打 ----
        // 快打
        let ff = FoldedLog::new(1.0, 2.0);
        let mut n_fast = 0;
        for _ in 0..50 {
            if ff.observe().emit() {
                n_fast += 1;
            }
        }
        // 慢打（每 2ms 一次 = 100ms）
        let fs = FoldedLog::new(1.0, 2.0);
        let mut n_slow = 0;
        for _ in 0..50 {
            if fs.observe().emit() {
                n_slow += 1;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            n_slow <= n_fast + 3,
            "快打 {n_fast} 条、慢打 {n_slow} 条 —— 两者应当接近（慢打不能因为\
             '更慢'而绕过折叠；前两版正是栽在这里）"
        );

        // ---- 汇总里必须带上被折叠的条数，避免"看起来风平浪静" ----
        let f3 = FoldedLog::new(1.0, 1.0);
        f3.observe(); // 用掉初始令牌（首条）
        for _ in 0..10 {
            f3.observe(); // 全被折叠
        }
        std::thread::sleep(Duration::from_millis(1200)); // 补回令牌
        let d = f3.observe();
        assert!(d.emit(), "补回令牌后应当能写出汇总");
        assert!(d.folded > 0, "汇总必须报告被折叠的条数，实际 {}", d.folded);
        assert!(
            d.suffix().contains("折叠"),
            "汇总后缀要明说折叠了多少条，否则运维会以为没发生事；实际 {:?}",
            d.suffix()
        );

        // ---- 首次出现必须写完整消息（否则真正的错误会被吞掉）----
        let f4 = FoldedLog::new(1.0, 2.0);
        let d4 = f4.observe();
        assert!(d4.first && d4.emit(), "首次出现的日志必须照常写出");
        assert_eq!(d4.suffix(), "", "首次出现不该带汇总后缀");
    }

    /// TCP keepalive 设置后必须真的落到 socket 上。
    ///
    /// 全平台断言 `SO_KEEPALIVE` 从关到开；Unix 上额外断言空闲时长读回一致
    /// （Windows 没有对应的 getsockopt，socket2 的 `tcp_keepalive_time`
    /// 不覆盖 Windows）。
    #[tokio::test]
    async fn tcp_keepalive_能设置并读回() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move { l.accept().await.unwrap().0 });
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _s = h.await.unwrap();

        // 默认是关的（两个平台的 socket 默认值都是关）
        assert!(!tcp_keepalive_enabled(&c).unwrap(), "默认不该是开的");
        set_tcp_keepalive(&c, 123).unwrap();
        assert!(tcp_keepalive_enabled(&c).unwrap(), "设置后要真的开");
        #[cfg(unix)]
        assert_eq!(
            tcp_keepalive_idle(&c).unwrap(),
            std::time::Duration::from_secs(123),
            "空闲时长读回要一致"
        );
    }

    /// Round 21 extra 回归：`relay_between` 在 a→b 写失败时不能丢掉 b→a 已就绪
    /// 的早期响应。
    ///
    /// 拓扑：client ↔ relay_a == relay_b ↔ backend。backend 只读 1 KiB 就回
    /// 413 并关闭；此时 client 还在上传，a→b 的写会以 BrokenPipe 失败，而
    /// 413 已经躺在 b→a 的接收缓冲里。旧实现走 `copy_bidirectional`，会先
    /// poll a→b 并立即返回 Err，413 一次都没被 poll 就丢了。
    #[tokio::test]
    async fn relay_between_上传写失败时仍转发已就绪的早期响应() {
        use std::time::Duration;
        use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

        let (client, mut relay_a) = duplex(64 * 1024);
        let (mut relay_b, mut backend) = duplex(64 * 1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let relay = tokio::spawn(async move { relay_between(&mut relay_a, &mut relay_b).await });

        const TOTAL: usize = 1024 * 1024;
        let uploader = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            let mut sent = 0usize;
            while sent < TOTAL {
                let n = chunk.len().min(TOTAL - sent);
                if client_write.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                sent += n;
            }
        });

        // 后端只读 1 KiB（其余上传数据把 relay_b 的写缓冲填满），然后回 413
        // 并立刻关闭连接。
        let mut prefix = vec![0u8; 1024];
        backend.read_exact(&mut prefix).await.unwrap();
        const EARLY: &[u8] =
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nno!";
        backend.write_all(EARLY).await.unwrap();
        drop(backend);

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client_read.read_to_end(&mut got))
            .await
            .expect("等待早期响应超时")
            .unwrap();
        assert_eq!(
            got, EARLY,
            "a→b 写失败不能吞掉 b→a 已就绪的 413（旧实现会丢）"
        );

        let _ = tokio::time::timeout(Duration::from_secs(2), uploader)
            .await
            .expect("上传任务应及时结束");
        let relay_result = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay 任务应及时结束")
            .expect("relay 任务不应 panic");
        assert!(
            relay_result.is_err(),
            "a→b 写失败仍应把错误返回：{relay_result:?}"
        );
    }

    /// `relay_between` 的正常半关闭语义：一个方向 EOF 只 shutdown 对端写端，
    /// 另一方向仍要完整送达（请求-响应 / SSE 都依赖它）。
    #[tokio::test]
    async fn relay_between_保留半关闭双向转发语义() {
        use std::time::Duration;
        use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

        let (client, mut relay_a) = duplex(64 * 1024);
        let (mut relay_b, backend) = duplex(64 * 1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut backend_read, mut backend_write) = tokio::io::split(backend);
        let relay = tokio::spawn(async move { relay_between(&mut relay_a, &mut relay_b).await });

        const REQUEST: &[u8] = b"request-payload";
        const RESPONSE: &[u8] = b"response-payload";
        let client_task = tokio::spawn(async move {
            client_write.write_all(REQUEST).await.unwrap();
            client_write.shutdown().await.unwrap();
            let mut got = Vec::new();
            client_read.read_to_end(&mut got).await.unwrap();
            got
        });
        let backend_task = tokio::spawn(async move {
            let mut got = Vec::new();
            backend_read.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, REQUEST, "半关闭后上游必须收到完整请求");
            backend_write.write_all(RESPONSE).await.unwrap();
            backend_write.shutdown().await.unwrap();
        });

        let got = tokio::time::timeout(Duration::from_secs(2), client_task)
            .await
            .expect("client 超时")
            .unwrap();
        assert_eq!(got, RESPONSE, "半关闭后响应必须完整送回");
        tokio::time::timeout(Duration::from_secs(2), backend_task)
            .await
            .expect("backend 超时")
            .unwrap();
        let counts = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay 超时")
            .expect("relay 不应 panic")
            .expect("正常半关闭应返回 Ok");
        assert_eq!(counts, (REQUEST.len() as u64, RESPONSE.len() as u64));
    }

    /// 读端永远 `ConnectionReset`，写/关/flush 原样委托的测试流。
    struct ReadFails<S>(S);

    impl<S: AsyncRead + Unpin> AsyncRead for ReadFails<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "injected relay read error",
            )))
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ReadFails<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    /// 单向成功 + 另一向失败时，必须返回那个真实错误。旧 `match` 只有
    /// `(Some(Err), _)` / `(None, Some(Err))`，漏了 `(Some(Ok), Some(Err))`，
    /// 会误报宽限期超时的 `TimedOut`。
    #[tokio::test]
    async fn relay_between_一方向正常结束后另一方向出错返回原始错误() {
        use std::time::Duration;
        use tokio::io::{duplex, AsyncWriteExt};

        let (mut client, mut relay_a) = duplex(1024);
        let (relay_b, _backend) = duplex(1024);
        let mut relay_b = ReadFails(relay_b);

        // a→b：写 4 字节后 EOF（先让这个方向正常结束）；b→a：读端立即报错。
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            relay_between(&mut relay_a, &mut relay_b),
        )
        .await
        .expect("relay 应在另一方向失败后立即结束");
        let err = res.expect_err("b→a 的读错误必须返回 Err");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset,
            "必须返回 b→a 的原始错误，而不是 TimedOut：{err}"
        );
    }

    /// 一方向出错而另一方向永远挂起时，宽限期（250 ms）到点必须返回
    /// 原始错误，不能无限等待；未出错的正常半关闭不受这个期限影响。
    #[tokio::test]
    async fn relay_between_错误后宽限期到点返回原始错误() {
        use std::time::{Duration, Instant};
        use tokio::io::duplex;

        let (_client, relay_a) = duplex(1024);
        let (mut relay_b, _backend) = duplex(1024);
        let mut relay_a = ReadFails(relay_a);

        let started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            relay_between(&mut relay_a, &mut relay_b),
        )
        .await
        .expect("宽限期到点后 relay 必须返回");
        let elapsed = started.elapsed();
        let err = res.expect_err("读错误必须返回 Err");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(2),
            "宽限期应先等约 250 ms 再返回（实际 {elapsed:?}）"
        );
    }

    /// Round 29 回归：`relay_between` 每写完一块都必须 `poll_flush`，不能把
    /// “已报告写完、实际还留在发送缓冲里”的尾部拖到双向都 EOF 之后。
    ///
    /// `tokio-rustls` 的 `TlsStream` 与 `ProxyStream` 都是 BufWriter 语义：
    /// `poll_write` 可以收下全部字节并返回 `Ok(n)`，但最后一段（Windows 实测
    /// 12–64 KiB）仍留在内部缓冲里，要等下一次 write/flush 才真正交给 socket。
    /// 旧状态机写完一块就直接回 `Reading`；对端是 HTTP keep-alive（还会发
    /// 下一条请求、不 EOF）时，`relay_between` 末尾那次 flush 永远等不到，
    /// 尾部便一直卡在本端 —— 1 MiB 响应在约 1020 KiB 处停住。
    ///
    /// 这里的 [`TailBuffered`] 精确模拟该语义：`poll_write` 总是立刻返回
    /// `Ok(buf.len())`，但把最后 `keep_tail` 字节留在内部，只有 `poll_flush`
    /// 才真的写给内层。双向各写 1 MiB 且两端都保持连接（不 shutdown），
    /// 修复前双方 `read_exact` 都会等到超时。
    struct TailBuffered<S> {
        inner: S,
        keep_tail: usize,
        pending: Vec<u8>,
        pos: usize,
    }

    impl<S: AsyncWrite + Unpin> TailBuffered<S> {
        fn new(inner: S, keep_tail: usize) -> Self {
            Self {
                inner,
                keep_tail,
                pending: Vec::new(),
                pos: 0,
            }
        }

        /// 把 `pending` 里除末尾 `keep_tail` 字节外的部分尽量写给内层。
        fn drain(&mut self, cx: &mut Context<'_>, keep_tail: usize) -> Poll<std::io::Result<()>> {
            loop {
                let end = self.pending.len().saturating_sub(keep_tail);
                if self.pos >= end {
                    if self.pos == self.pending.len() {
                        self.pending.clear();
                        self.pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pos..end]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::from(
                            std::io::ErrorKind::WriteZero,
                        )));
                    }
                    Poll::Ready(Ok(n)) => self.pos += n,
                }
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for TailBuffered<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for TailBuffered<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            this.pending.extend_from_slice(buf);
            // 与 tokio-rustls 相同：先把能送出去的送了，剩下的留在内部，
            // 仍对调用方报告“这一整块都收下了”。
            match this.drain(cx, this.keep_tail) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            match this.drain(cx, 0) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            match this.drain(cx, 0) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn relay_between_每块写完即flush_不能等双向_eof_才送尾部() {
        use std::time::Duration;
        use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

        const TOTAL: usize = 1024 * 1024;
        const TAIL: usize = 48 * 1024;

        // 两端同时各写 1 MiB：a→b 写向 relay_b 的缓冲，b→a 写向 relay_a 的缓冲。
        // 两个方向都要覆盖（客户端下行写 TLS、服务端上行写 TLS）。
        let payload_a: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        let payload_b: Vec<u8> = (0..TOTAL).map(|i| ((i * 7 + 3) % 251) as u8).collect();

        let (client, relay_a_io) = duplex(128 * 1024);
        let (relay_b_io, backend) = duplex(128 * 1024);
        let mut relay_a = TailBuffered::new(relay_a_io, TAIL);
        let mut relay_b = TailBuffered::new(relay_b_io, TAIL);
        let relay = tokio::spawn(async move { relay_between(&mut relay_a, &mut relay_b).await });

        let client_expect = payload_b.clone();
        let backend_expect = payload_a.clone();
        let exchange = async move {
            let (mut client_read, mut client_write) = tokio::io::split(client);
            let (mut backend_read, mut backend_write) = tokio::io::split(backend);
            let client_writer = tokio::spawn(async move {
                client_write.write_all(&payload_a).await.unwrap();
                // 不 shutdown：模拟 keep-alive 访客/后端，连接还活着。
                client_write
            });
            let backend_writer = tokio::spawn(async move {
                backend_write.write_all(&payload_b).await.unwrap();
                backend_write
            });
            // 注意 `read_exact` 的长度取切片 len：`Vec::with_capacity` 的 len 是 0。
            let mut got_by_client = vec![0u8; TOTAL];
            let mut got_by_backend = vec![0u8; TOTAL];
            let (client_got, backend_got) = tokio::join!(
                client_read.read_exact(&mut got_by_client),
                backend_read.read_exact(&mut got_by_backend),
            );
            client_got.unwrap();
            backend_got.unwrap();
            let _hold_client = client_writer.await.unwrap();
            let _hold_backend = backend_writer.await.unwrap();
            (got_by_client, got_by_backend)
        };
        let (got_by_client, got_by_backend) =
            tokio::time::timeout(Duration::from_secs(10), exchange)
                .await
                .expect(
                    "双向各 1 MiB 在 keep-alive（不 EOF）下超时：尾部还留在内部发送缓冲，\
                     写完一块后没有 flush",
                );
        assert_eq!(got_by_client, client_expect, "b→a 方向尾部丢失或被改写");
        assert_eq!(got_by_backend, backend_expect, "a→b 方向尾部丢失或被改写");

        // 两端都不 EOF 是本次场景的核心；收尾时显式取消中继任务，别让它泄漏。
        relay.abort();
        let _ = relay.await;
    }
}
