//! 可观测性：进程内指标收集 + Prometheus 文本导出。
//!
//! 只用原子计数器（portable_atomic 的 `AtomicU64` / `AtomicI64`），
//! 不引入 Prometheus client crate：一是保持二进制体积，二是这里的指标量级
//! 很小（十几个时间序列），手写一个符合 [exposition format] 的编码器就是
//! 几十行的成本。
//!
//! portable_atomic 在 x86_64 / aarch64 上就是 std 原子的类型别名，
//! 在 MIPS32（OpenWrt 24kc）上提供 64 位原子 fallback，行为一致。
//!
//! 导出同时包含两套指标：
//!
//! * `nfrp_*`：NFRP 自己的聚合指标（历史字段，保持向后兼容）；
//! * `frp_server_*`：官方 frps v0.72.1 的业务指标名与标签
//!   （`pkg/metrics/prometheus/server.go`），让官方 dashboard / 告警规则可以
//!   直接复用。它们由同一份注册表计数派生，不额外维护第二套“真相”。
//!
//! [exposition format]: https://prometheus.io/docs/instrumenting/exposition_formats/

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use std::sync::Mutex;

use portable_atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// 原子计数器 / 计量表
// ---------------------------------------------------------------------------

/// 计数器（Prometheus 的 `counter`）。
///
/// 正常只增；唯一的回退是 P2P 一次已记成功的尝试被后到的失败回报改判
/// （见 [`Metrics::reclassify_p2p_success_as_failed`]），净计数仍是一次。
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.inc_by(1);
    }
    pub fn inc_by(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    /// 回退一次计数。只用于“同一尝试被改判”，不能让计数器常态化下降；
    /// 调用方必须先保证对应的 `inc` 已经发生（见 `reclassify_p2p_success_as_failed`）。
    pub fn dec(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// 可增可减的瞬时值（Prometheus 的 `gauge`）。
#[derive(Debug, Default)]
pub struct Gauge(AtomicI64);

impl Gauge {
    pub fn inc(&self) {
        self.add(1);
    }
    pub fn dec(&self) {
        self.add(-1);
    }
    pub fn add(&self, n: i64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub fn set(&self, n: i64) {
        self.0.store(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// 官方 frps 的按代理指标（`frp_server_*`）
// ---------------------------------------------------------------------------

/// 官方 `frp_server_proxy_counts_detailed` / `connection_counts` / `traffic_*`
/// 的 `name` + `type` 标签组合上限。
///
/// 官方 Go client 的 `GaugeVec` / `CounterVec` 不会删除已经出现过的 label
/// 组合；代理名由客户端任意指定，长期 churn（同名换端口、健康检查反复重建、
/// 大量一次性代理）会让历史 label 永久堆积。这里给按代理序列加硬上限：
/// 达到上限时优先淘汰「当前没有活跃连接且最久未活动」的条目。
///
/// 8192 个序列已覆盖常见部署；被淘汰的只是**历史**序列（超过上限后 dashboard
/// 不再能看到它们的历史流量），当前在线代理仍会由 registry 的真实代理表重新
/// 导出，不会因为淘汰而少算 `proxy_counts`。
const MAX_PROXY_SERIES: usize = 8192;

/// 官方指标里的一个代理标签组合：线上代理名（含 `{user}.` 前缀）+ 代理类型。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProxyLabel {
    pub name: String,
    pub proxy_type: String,
}

/// 单个 `(name, type)` 组合的按代理指标状态。
///
/// 连接数与流量只由 [`ProxySeriesHandle`] 更新；`saw_connection` /
/// `saw_traffic` 用来对齐官方 `GaugeVec` / `CounterVec` 的“首次事件后才出现
/// 序列”的语义，避免在从未有连接的代理上凭空多出 0 值序列。
#[derive(Debug)]
struct ProxySeries {
    name: String,
    proxy_type: String,
    connections_active: AtomicI64,
    traffic_in: AtomicU64,
    traffic_out: AtomicU64,
    saw_connection: AtomicBool,
    saw_traffic: AtomicBool,
    /// 最近一次活动的逻辑时钟（仅用于有界淘汰的 LRU 选择）。
    last_touch: AtomicU64,
}

impl ProxySeries {
    fn new(name: String, proxy_type: String, touch: u64) -> Self {
        Self {
            name,
            proxy_type,
            connections_active: AtomicI64::new(0),
            traffic_in: AtomicU64::new(0),
            traffic_out: AtomicU64::new(0),
            saw_connection: AtomicBool::new(false),
            saw_traffic: AtomicBool::new(false),
            last_touch: AtomicU64::new(touch),
        }
    }
}

/// 一个 `(name, type)` 序列的写句柄。
///
/// 在连接 / 会话建立时取一次，之后热路径只做原子加，不再查表、不加锁。
#[derive(Clone)]
pub struct ProxySeriesHandle {
    inner: Arc<ProxySeries>,
    touch: Arc<AtomicU64>,
}

impl ProxySeriesHandle {
    fn touch(&self) {
        let seq = self.touch.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.inner.last_touch.store(seq, Ordering::Relaxed);
    }

    /// 一条连接开始（官方 `OpenConnection`）。
    pub fn connection_opened(&self) {
        self.inner.saw_connection.store(true, Ordering::Relaxed);
        self.inner
            .connections_active
            .fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    /// 一条连接结束（官方 `CloseConnection`）。
    pub fn connection_closed(&self) {
        self.inner
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
        self.touch();
    }

    /// 上行流量（用户 → 内网服务；官方 `AddTrafficIn`）。
    pub fn traffic_in(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.inner.saw_traffic.store(true, Ordering::Relaxed);
        self.inner.traffic_in.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    /// 下行流量（内网服务 → 用户；官方 `AddTrafficOut`）。
    pub fn traffic_out(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.inner.saw_traffic.store(true, Ordering::Relaxed);
        self.inner.traffic_out.fetch_add(bytes, Ordering::Relaxed);
        self.touch();
    }

    /// 一次连接结束时把上下行字节一起记账。
    ///
    /// 即使两边都是 0 也会标记 `saw_traffic`：官方 base proxy 在连接结束时
    /// 总会调用 `AddTrafficIn/Out(..., 0)`，从而把该 label 组合的 counter
    /// 序列创建出来（值 0）。
    pub fn record_traffic(&self, up: u64, down: u64) {
        self.inner.saw_traffic.store(true, Ordering::Relaxed);
        if up > 0 {
            self.inner.traffic_in.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.inner.traffic_out.fetch_add(down, Ordering::Relaxed);
        }
        self.touch();
    }
}

#[derive(Debug)]
struct ProxySeriesTable {
    entries: HashMap<(String, String), Arc<ProxySeries>>,
    next_touch: Arc<AtomicU64>,
    capacity: usize,
}

impl Default for ProxySeriesTable {
    fn default() -> Self {
        Self::with_capacity(MAX_PROXY_SERIES)
    }
}

impl ProxySeriesTable {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            next_touch: Arc::new(AtomicU64::new(0)),
            capacity: capacity.max(1),
        }
    }

    /// 淘汰一个条目：优先选没有活跃连接的，其次选最久未活动的。
    fn evict_one(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, s)| {
                (
                    s.connections_active.load(Ordering::Relaxed) > 0,
                    s.last_touch.load(Ordering::Relaxed),
                )
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            self.entries.remove(&key);
        }
    }

    fn handle(&mut self, name: &str, proxy_type: &str) -> ProxySeriesHandle {
        let key = (name.to_string(), proxy_type.to_string());
        if let Some(existing) = self.entries.get(&key) {
            let handle = ProxySeriesHandle {
                inner: Arc::clone(existing),
                touch: Arc::clone(&self.next_touch),
            };
            handle.touch();
            return handle;
        }
        if self.entries.len() >= self.capacity {
            self.evict_one();
        }
        let seq = self.next_touch.fetch_add(1, Ordering::Relaxed);
        let series = Arc::new(ProxySeries::new(
            name.to_string(),
            proxy_type.to_string(),
            seq,
        ));
        self.entries.insert(key, Arc::clone(&series));
        ProxySeriesHandle {
            inner: series,
            touch: Arc::clone(&self.next_touch),
        }
    }

    fn snapshot(&self) -> Vec<ProxySeriesSnapshot> {
        let mut out: Vec<ProxySeriesSnapshot> = self
            .entries
            .values()
            .map(|s| ProxySeriesSnapshot {
                name: s.name.clone(),
                proxy_type: s.proxy_type.clone(),
                connections_active: s.connections_active.load(Ordering::Relaxed),
                traffic_in: s.traffic_in.load(Ordering::Relaxed),
                traffic_out: s.traffic_out.load(Ordering::Relaxed),
                saw_connection: s.saw_connection.load(Ordering::Relaxed),
                saw_traffic: s.saw_traffic.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.proxy_type.cmp(&b.proxy_type))
        });
        out
    }
}

// ---------------------------------------------------------------------------
// 指标集合
// ---------------------------------------------------------------------------

/// 服务端全部运行指标。
#[derive(Debug, Default)]
pub struct Metrics {
    pub clients_total: Counter,
    pub clients_active: Gauge,
    /// 因 token 错误 / 达到客户端上限而被拒的连接。
    pub clients_rejected: Counter,

    pub proxies_total: Counter,
    pub proxies_active: Gauge,
    pub proxy_failures: Counter,

    pub conns_total: Counter,
    pub conns_active: Gauge,
    /// 命中资源上限而被直接丢弃的连接。
    pub conns_rejected: Counter,

    /// 上行：用户 -> 内网服务（写入上行=sent to client? 约定见 bridge）
    pub bytes_up: Counter,
    /// 下行：内网服务 -> 用户
    pub bytes_down: Counter,

    pub http_requests: Counter,
    pub https_conns: Counter,
    /// tcpmux：接入的 CONNECT 隧道数（一个共享端口上的多次分发各算一次）。
    pub tcpmux_conns: Counter,

    pub visitor_conns: Counter,
    pub visitor_rejected: Counter,

    /// xtcp 打洞：成功建立 P2P 直连的次数。
    pub p2p_success: Counter,
    /// xtcp 打洞失败、回退到中继的次数。
    pub p2p_failed: Counter,

    /// 官方 `frp_server_{proxy_counts_detailed,connection_counts,traffic_in,traffic_out}`
    /// 的按 `(name, type)` 序列表（有界，见 [`MAX_PROXY_SERIES`]）。
    proxy_series: Mutex<ProxySeriesTable>,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn with_proxy_series_capacity(capacity: usize) -> Self {
        Self {
            proxy_series: Mutex::new(ProxySeriesTable::with_capacity(capacity)),
            ..Self::default()
        }
    }

    /// 取（或创建）某个 `(name, type)` 的按代理指标写句柄。
    ///
    /// 连接 / 会话建立时调用一次；后续热路径用句柄上的原子操作，不再查表。
    pub fn proxy_series(&self, name: &str, proxy_type: &str) -> ProxySeriesHandle {
        self.proxy_series
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handle(name, proxy_type)
    }

    /// 把当前在线代理记入按代理序列表（只建条目，不改变任何计数）。
    ///
    /// 由 server `Registry::metrics_snapshot` 在抓取前调用：这样即使一条代理
    /// 从未建立过连接，`frp_server_proxy_counts{,_detailed}` 也会在在线期间
    /// 出现；关闭后序列按官方语义保留为 0（直到被有界淘汰）。
    pub fn remember_active_proxies(&self, labels: &[ProxyLabel]) {
        for label in labels {
            let _ = self.proxy_series(&label.name, &label.proxy_type);
        }
    }

    /// 记录一次 P2P 尝试的终态：成功或失败并回退。
    ///
    /// 调用方负责“每次尝试只记一次”：`nathole_official::handle_report` 只在
    /// 该 sid 仍处于待回报状态时才调用这里（重复 / 过期回报会被忽略）。
    pub fn record_p2p_outcome(&self, success: bool) {
        if success {
            self.p2p_success.inc();
        } else {
            self.p2p_failed.inc();
        }
    }

    /// 把一次已经记入 `p2p_success` 的尝试改判为失败（visitor 握手超时并回退中继）。
    ///
    /// 官方 NatHole 由 provider / visitor 各自回报：provider 现在只在入站
    /// QUIC 握手 / KCP 首包之后才报成功，但 visitor 的握手超时仍可能晚于
    /// 该成功回报到达。`nathole_official::handle_report` 只在同一 sid 的首次
    /// 成功仍处于修正窗口时调用这里一次：成功计数回退 1、失败计数加 1，
    /// 因此每个尝试的终态净计数仍恰好是 1。
    pub fn reclassify_p2p_success_as_failed(&self) {
        self.p2p_success.dec();
        self.p2p_failed.inc();
    }
}

/// 某个 `(name, type)` 序列在快照里的值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySeriesSnapshot {
    pub name: String,
    pub proxy_type: String,
    pub connections_active: i64,
    pub traffic_in: u64,
    pub traffic_out: u64,
    pub saw_connection: bool,
    pub saw_traffic: bool,
}

/// 某一时刻的指标快照（全部转成普通数值，便于序列化 / 断言）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub uptime_secs: u64,
    pub clients_total: u64,
    pub clients_active: i64,
    pub clients_rejected: u64,
    pub proxies_total: u64,
    pub proxies_active: i64,
    pub proxy_failures: u64,
    pub conns_total: u64,
    pub conns_active: i64,
    pub conns_rejected: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub http_requests: u64,
    pub https_conns: u64,
    pub tcpmux_conns: u64,
    pub visitor_conns: u64,
    pub visitor_rejected: u64,
    pub p2p_success: u64,
    pub p2p_failed: u64,
    /// 当前真实在线的代理（由 server `Registry::metrics_snapshot` 填充）。
    ///
    /// 普通 `observability::Registry::snapshot()` 不持有服务器注册表，因此
    /// 这里保持为空；`encode_prometheus` 会把它与 `proxy_series` 合并，
    /// 派生官方的 `proxy_counts` / `proxy_counts_detailed`。
    pub active_proxies: Vec<ProxyLabel>,
    /// 按 `(name, type)` 的官方指标序列（有界）。
    pub proxy_series: Vec<ProxySeriesSnapshot>,
}

/// 指标收集器：持有全部原子指标与进程启动时间。
pub struct Registry {
    metrics: Arc<Metrics>,
    started: Instant,
    /// 进程启动的 Unix 秒（供 Prometheus 的 process_start_time_seconds 用）。
    started_unix: u64,
}

impl Registry {
    pub fn new() -> Self {
        Self {
            metrics: Arc::new(Metrics::new()),
            started: Instant::now(),
            started_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }

    pub fn metrics(&self) -> Arc<Metrics> {
        Arc::clone(&self.metrics)
    }

    pub fn started_unix(&self) -> u64 {
        self.started_unix
    }

    pub fn snapshot(&self) -> Snapshot {
        let m = &self.metrics;
        Snapshot {
            uptime_secs: self.started.elapsed().as_secs(),
            clients_total: m.clients_total.get(),
            clients_active: m.clients_active.get(),
            clients_rejected: m.clients_rejected.get(),
            proxies_total: m.proxies_total.get(),
            proxies_active: m.proxies_active.get(),
            proxy_failures: m.proxy_failures.get(),
            conns_total: m.conns_total.get(),
            conns_active: m.conns_active.get(),
            conns_rejected: m.conns_rejected.get(),
            bytes_up: m.bytes_up.get(),
            bytes_down: m.bytes_down.get(),
            http_requests: m.http_requests.get(),
            https_conns: m.https_conns.get(),
            tcpmux_conns: m.tcpmux_conns.get(),
            visitor_conns: m.visitor_conns.get(),
            visitor_rejected: m.visitor_rejected.get(),
            p2p_success: m.p2p_success.get(),
            p2p_failed: m.p2p_failed.get(),
            active_proxies: Vec::new(),
            proxy_series: m
                .proxy_series
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot(),
        }
    }

    /// 记录当前在线代理标签（供 server `Registry::metrics_snapshot` 调用）。
    pub fn remember_active_proxies(&self, labels: &[ProxyLabel]) {
        self.metrics.remember_active_proxies(labels);
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Prometheus 文本导出
// ---------------------------------------------------------------------------

fn push(out: &mut String, ns: &str, name: &str, help: &str, kind: &str, value: i64) {
    let full = format!("{ns}{name}");
    out.push_str("# HELP ");
    out.push_str(&full);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(&full);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    out.push_str(&full);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push_str("\n\n");
}

/// `u64` 计数器 → Prometheus 用的 `i64`。
///
/// # 为什么不能直接 `as i64`
///
/// Rust 的 `as` 在溢出时**回绕**：`u64::MAX as i64 == -1`。
/// 于是一个累加到超过 `i64::MAX`（约 9.22 × 10¹⁸）的计数器会突然变成负数。
///
/// # 为什么这值得修（尽管触发门槛极高）
///
/// Prometheus 对 `counter` 类型有硬性语义：**只能单调递增**，回绕会被
/// 判定为计数器重置（`rate()` / `increase()` 会算出离谱的值）。
/// 尤其 `bytes_up_total` / `bytes_down_total` 是业务量指标 ——
/// 在极高吞吐的部署上（8 EB 流量）真的可能摸到那条线，
/// 而一旦摸到，**所有基于它的告警与容量规划同时失真**。
///
/// 报告把这条定为"纯理论"（需 8 EB 才触发），这个判断是对的；
///   但修它的成本是**一行 `saturating`**，而收益是"这个指标永远不会撒谎"。
///   饱和到 `i64::MAX` 至少保持单调，Prometheus 不会误判重置。
///
/// 用的是**饱和**而不是"报错/丢弃"：监控指标不该因为极端值而整个消失 ——
///   那会让运维在最需要数据的时候失去数据。
fn to_metric_u64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Prometheus 文本格式的 label value 转义：`\`、`"`、换行。
///
/// 代理名由客户端控制，可能包含引号 / 反斜杠 / 换行（`nfrp` 的线上全名不做
/// 字符集限制）。不转义会破坏整段 exposition，导致 Prometheus 抓取失败。
fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn official_sample(metric: &str, labels: &[(&str, &str)], value: i64) -> String {
    let mut line = format!("frp_server_{metric}");
    if !labels.is_empty() {
        line.push('{');
        for (i, (key, value)) in labels.iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            line.push_str(key);
            line.push_str("=\"");
            line.push_str(&escape_label_value(value));
            line.push('"');
        }
        line.push('}');
    }
    line.push(' ');
    line.push_str(&value.to_string());
    line
}

/// 输出一个官方 metric family。
///
/// 与 Go prometheus client 一致：**没有任何样本时不输出 HELP / TYPE**。
/// 空向量（比如还没有任何代理）在官方 `/metrics` 里就是不存在的。
fn push_official_family(
    out: &mut String,
    metric: &str,
    help: &str,
    kind: &str,
    samples: &[String],
) {
    if samples.is_empty() {
        return;
    }
    let full = format!("frp_server_{metric}");
    out.push_str("# HELP ");
    out.push_str(&full);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(&full);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    for sample in samples {
        out.push_str(sample);
        out.push('\n');
    }
    out.push('\n');
}

/// 官方 frps v0.72.1 `pkg/metrics/prometheus/server.go` 的六组业务指标。
///
/// 名称 / HELP / TYPE / label 顺序均按官方实测输出对齐（Go client 会把 label
/// 名按字典序输出：`connection_counts` / `traffic_*` 是 `{name,type}`，
/// `proxy_counts_detailed` 也是 `{name,type}`）：
///
/// * `frp_server_client_counts` — 当前在线客户端数（= `clients_active`）；
/// * `frp_server_proxy_counts{type}` — 当前各类型代理数；
/// * `frp_server_proxy_counts_detailed{name,type}` — 当前各代理（0/1，保留历史 0）；
/// * `frp_server_connection_counts{name,type}` — 当前活跃连接数；
/// * `frp_server_traffic_in{name,type}` / `frp_server_traffic_out{name,type}`
///   — 累计上下行字节（与 `nfrp_bytes_up_total` / `nfrp_bytes_down_total` 同口径：
///   上行 = 用户 → 内网服务，下行 = 内网服务 → 用户）。
///
/// 值来自与 `nfrp_*` 相同的原子计数器 / 按代理句柄，因此两套指标不会出现
/// “同一事件只记一边”的分叉。`proxy_counts*` 来自真实在线代理表（避免
/// `proxies_active` 的计数漂移影响新指标），`connection_counts` / `traffic_*`
/// 来自有界序列表（见 [`MAX_PROXY_SERIES`]）。
fn encode_official_server_metrics(out: &mut String, snap: &Snapshot) {
    // client_counts：官方 Gauge 始终输出（即使为 0）。
    push(
        out,
        "frp_server_",
        "client_counts",
        "The current client counts of frps",
        "gauge",
        snap.clients_active,
    );

    // 当前在线代理：按 `(name, type)` 聚合（同名同类型多实例在官方是多次 inc）。
    let mut active_detailed: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut active_types: BTreeMap<String, i64> = BTreeMap::new();
    for p in &snap.active_proxies {
        *active_detailed
            .entry((p.name.clone(), p.proxy_type.clone()))
            .or_insert(0) += 1;
        *active_types.entry(p.proxy_type.clone()).or_insert(0) += 1;
    }

    // 历史序列（含已关闭代理）保留为 0，对齐官方 GaugeVec 不删除 label 的行为。
    let mut detailed = active_detailed;
    let mut by_type = active_types;
    let mut connections: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut traffic_in: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut traffic_out: BTreeMap<(String, String), i64> = BTreeMap::new();
    for s in &snap.proxy_series {
        detailed
            .entry((s.name.clone(), s.proxy_type.clone()))
            .or_insert(0);
        by_type.entry(s.proxy_type.clone()).or_insert(0);
        if s.saw_connection {
            connections.insert((s.name.clone(), s.proxy_type.clone()), s.connections_active);
        }
        if s.saw_traffic {
            traffic_in.insert(
                (s.name.clone(), s.proxy_type.clone()),
                to_metric_u64(s.traffic_in),
            );
            traffic_out.insert(
                (s.name.clone(), s.proxy_type.clone()),
                to_metric_u64(s.traffic_out),
            );
        }
    }

    let samples: Vec<String> = connections
        .iter()
        .map(|((name, ty), value)| {
            official_sample(
                "connection_counts",
                &[("name", name.as_str()), ("type", ty.as_str())],
                *value,
            )
        })
        .collect();
    push_official_family(
        out,
        "connection_counts",
        "The current connection counts",
        "gauge",
        &samples,
    );

    let samples: Vec<String> = by_type
        .iter()
        .map(|(ty, value)| official_sample("proxy_counts", &[("type", ty.as_str())], *value))
        .collect();
    push_official_family(
        out,
        "proxy_counts",
        "The current proxy counts",
        "gauge",
        &samples,
    );

    let samples: Vec<String> = detailed
        .iter()
        .map(|((name, ty), value)| {
            official_sample(
                "proxy_counts_detailed",
                &[("name", name.as_str()), ("type", ty.as_str())],
                *value,
            )
        })
        .collect();
    push_official_family(
        out,
        "proxy_counts_detailed",
        "The current number of proxies grouped by type and name",
        "gauge",
        &samples,
    );

    let samples: Vec<String> = traffic_in
        .iter()
        .map(|((name, ty), value)| {
            official_sample(
                "traffic_in",
                &[("name", name.as_str()), ("type", ty.as_str())],
                *value,
            )
        })
        .collect();
    push_official_family(
        out,
        "traffic_in",
        "The total in traffic",
        "counter",
        &samples,
    );

    let samples: Vec<String> = traffic_out
        .iter()
        .map(|((name, ty), value)| {
            official_sample(
                "traffic_out",
                &[("name", name.as_str()), ("type", ty.as_str())],
                *value,
            )
        })
        .collect();
    push_official_family(
        out,
        "traffic_out",
        "The total out traffic",
        "counter",
        &samples,
    );
}

/// 把快照编码成 Prometheus exposition format。
///
/// `namespace` 为空时 `nfrp_*` 旧指标不加前缀（测试与实践里都更方便拼）；
/// 官方 `frp_server_*` 别名始终使用官方固定名字。
pub fn encode_prometheus(snap: &Snapshot, namespace: &str) -> String {
    let ns = if namespace.is_empty() {
        String::new()
    } else {
        format!("{}_", namespace.trim_end_matches('_'))
    };
    let mut out = String::with_capacity(4096);

    let counters: &[(&str, &str, i64)] = &[
        (
            "clients_total",
            "历史累计登录的客户端数",
            to_metric_u64(snap.clients_total),
        ),
        (
            "clients_rejected",
            "被拒绝的客户端连接数",
            to_metric_u64(snap.clients_rejected),
        ),
        (
            "proxies_total",
            "历史累计注册的代理数",
            to_metric_u64(snap.proxies_total),
        ),
        (
            "proxy_failures",
            "注册失败的代理数",
            to_metric_u64(snap.proxy_failures),
        ),
        (
            "conns_total",
            "历史累计的转发连接数",
            to_metric_u64(snap.conns_total),
        ),
        (
            "conns_rejected",
            "因资源上限被拒的转发连接数",
            to_metric_u64(snap.conns_rejected),
        ),
        (
            "bytes_up_total",
            "上行的累计字节数",
            to_metric_u64(snap.bytes_up),
        ),
        (
            "bytes_down_total",
            "下行的累计字节数",
            to_metric_u64(snap.bytes_down),
        ),
        (
            "http_requests_total",
            "处理的 HTTP 请求数",
            to_metric_u64(snap.http_requests),
        ),
        (
            "https_conns_total",
            "处理的 HTTPS 透传连接数",
            to_metric_u64(snap.https_conns),
        ),
        (
            "tcpmux_conns_total",
            "处理的 tcpmux CONNECT 隧道数",
            to_metric_u64(snap.tcpmux_conns),
        ),
        (
            "visitor_conns_total",
            "visitor 接入次数",
            to_metric_u64(snap.visitor_conns),
        ),
        (
            "visitor_rejected_total",
            "被拒绝的 visitor 接入次数",
            to_metric_u64(snap.visitor_rejected),
        ),
        (
            "p2p_success_total",
            "xtcp 打洞成功次数",
            to_metric_u64(snap.p2p_success),
        ),
        (
            "p2p_failed_total",
            "xtcp 打洞失败并回退的次数",
            to_metric_u64(snap.p2p_failed),
        ),
    ];
    for (name, help, v) in counters {
        push(&mut out, &ns, name, help, "counter", *v);
    }

    let gauges: &[(&str, &str, i64)] = &[
        ("clients_active", "当前在线的客户端数", snap.clients_active),
        ("proxies_active", "当前生效的代理数", snap.proxies_active),
        ("conns_active", "当前活跃的转发连接数", snap.conns_active),
        (
            "uptime_seconds",
            "服务端已运行的秒数",
            to_metric_u64(snap.uptime_secs),
        ),
    ];
    for (name, help, v) in gauges {
        push(&mut out, &ns, name, help, "gauge", *v);
    }

    encode_official_server_metrics(&mut out, snap);

    out
}

/// 把快照输出为 JSON 对象（dashboard 的 `/api/status` 与 `/metrics?format=json` 用）。
pub fn encode_json(snap: &Snapshot) -> String {
    macro_rules! kv {
        ($k:expr, $v:expr) => {
            format!("\"{}\":{}", $k, $v)
        };
    }
    format!(
        "{{{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}}}",
        kv!("uptime_secs", snap.uptime_secs),
        kv!("clients_total", snap.clients_total),
        kv!("clients_active", snap.clients_active),
        kv!("clients_rejected", snap.clients_rejected),
        kv!("proxies_total", snap.proxies_total),
        kv!("proxies_active", snap.proxies_active),
        kv!("proxy_failures", snap.proxy_failures),
        kv!("conns_total", snap.conns_total),
        kv!("conns_active", snap.conns_active),
        kv!("conns_rejected", snap.conns_rejected),
        kv!("bytes_up", snap.bytes_up),
        kv!("bytes_down", snap.bytes_down),
        kv!("http_requests", snap.http_requests),
        kv!("https_conns", snap.https_conns),
        kv!("tcpmux_conns", snap.tcpmux_conns),
        kv!("visitor_conns", snap.visitor_conns),
        kv!("visitor_rejected", snap.visitor_rejected),
        kv!("p2p_success", snap.p2p_success),
        kv!("p2p_failed", snap.p2p_failed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap_with(v: u64) -> Snapshot {
        Snapshot {
            uptime_secs: v,
            clients_total: v,
            clients_active: v as i64,
            conns_active: v as i64,
            ..Snapshot::default()
        }
    }

    #[test]
    fn counter_and_gauge_semantics() {
        let c = Counter::default();
        c.inc();
        c.inc_by(4);
        assert_eq!(c.get(), 5);

        let g = Gauge::default();
        g.inc();
        g.inc();
        g.dec();
        assert_eq!(g.get(), 1);
        g.set(-3);
        assert_eq!(g.get(), -3, "连接释放时可能出现短暂负值也不该 panic");
    }

    #[test]
    fn prometheus_output_has_help_and_type_lines() {
        let out = encode_prometheus(&snap_with(7), "nfrp");
        // 每个指标都必须有 HELP 与 TYPE，否则 Prometheus 会把它当 untyped
        for line in out.lines() {
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with("# ")
                    || line.starts_with("nfrp_")
                    || line.starts_with("frp_server_"),
                "出现了既不是注释也不是已知前缀的指标行：{line:?}"
            );
        }
        assert!(out.contains("# HELP nfrp_conns_active "));
        assert!(out.contains("# TYPE nfrp_conns_active gauge"));
        assert!(out.contains("nfrp_conns_active 7\n"));
        assert!(out.contains("# TYPE nfrp_clients_total counter"));
    }

    #[test]
    fn prometheus_namespace_is_optional() {
        let out = encode_prometheus(&Snapshot::default(), "");
        assert!(out.contains("uptime_seconds 0\n"), "{out}");
        assert!(!out.contains("__"), "空命名空间不能产生双下划线");
    }

    #[test]
    fn json_export_is_parseable_shape() {
        let j = encode_json(&snap_with(3));
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"uptime_secs\":3"));
        assert!(j.contains("\"clients_active\":3"));
        // 简单的合法 JSON 检查：逗号数量 = 字段数 - 1（19 个字段）
        assert_eq!(j.matches(',').count(), 18, "{j}");
        assert!(!j.contains(",,"), "{j}");
    }

    #[test]
    fn registry_snapshot_tracks_changes() {
        let reg = Registry::new();
        assert_eq!(reg.snapshot().conns_active, 0);
        let m = reg.metrics();
        m.conns_total.inc();
        m.conns_active.inc();
        m.bytes_up.inc_by(1024);
        let s = reg.snapshot();
        assert_eq!(s.conns_total, 1);
        assert_eq!(s.conns_active, 1);
        assert_eq!(s.bytes_up, 1024);
        m.conns_active.dec();
        assert_eq!(reg.snapshot().conns_active, 0);
        // metrics() 必须返回同一份计数（Arc 语义）
        let m2 = reg.metrics();
        m2.bytes_down.inc();
        assert_eq!(reg.metrics().bytes_down.get(), 1);
    }

    /// P2P 终态只能落到两个计数器之一：成功 → p2p_success，失败/回退 → p2p_failed。
    #[test]
    fn p2p_outcome_helper_updates_exactly_one_counter() {
        let reg = Registry::new();
        let m = reg.metrics();
        m.record_p2p_outcome(true);
        let s = reg.snapshot();
        assert_eq!((s.p2p_success, s.p2p_failed), (1, 0));
        assert!(encode_prometheus(&s, "nfrp").contains("nfrp_p2p_success_total 1\n"));
        assert!(encode_prometheus(&s, "nfrp").contains("nfrp_p2p_failed_total 0\n"));
        assert!(encode_json(&s).contains("\"p2p_success\":1"));
        assert!(encode_json(&s).contains("\"p2p_failed\":0"));

        m.record_p2p_outcome(false);
        m.record_p2p_outcome(false);
        let s = reg.snapshot();
        assert_eq!((s.p2p_success, s.p2p_failed), (1, 2));
        assert!(encode_prometheus(&s, "nfrp").contains("nfrp_p2p_failed_total 2\n"));

        // 同一尝试先记成功、随后被失败回报改判：成功 -1、失败 +1，净增量仍是 1。
        m.reclassify_p2p_success_as_failed();
        let s = reg.snapshot();
        assert_eq!((s.p2p_success, s.p2p_failed), (0, 3));
        assert!(encode_prometheus(&s, "nfrp").contains("nfrp_p2p_success_total 0\n"));
        assert!(encode_prometheus(&s, "nfrp").contains("nfrp_p2p_failed_total 3\n"));
    }

    // ------------------------------------------------------------------
    // u64 → i64 不得回绕成负数
    // ------------------------------------------------------------------

    /// 越界的 `u64` 计数器必须**饱和**到 `i64:MAX`，绝不能变成负数。
    ///
    /// 直接 `as i64` 会回绕（`u64::MAX as i64 == -1`）。Prometheus 的
    /// `counter` 语义要求**单调递增**，一个突然变负的计数器会被判定为
    /// "计数器重置"，`rate()` / `increase()` 随即算出离谱的值 ——
    /// **基于它的告警与容量规划同时失真**。
    #[test]
    fn 越界计数器必须饱和不得回绕() {
        assert_eq!(to_metric_u64(0), 0);
        assert_eq!(to_metric_u64(1024), 1024);
        assert_eq!(to_metric_u64(i64::MAX as u64), i64::MAX);

        // 关键：越界后必须仍是**正**的
        for v in [i64::MAX as u64 + 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
            let got = to_metric_u64(v);
            assert!(got > 0, "u64 {v} 转换后不得变成非正数（回绕），实际 {got}");
            assert_eq!(got, i64::MAX, "越界一律饱和到 i64::MAX");
        }
    }

    /// 导出出来的文本里，计数器不得出现负号。
    #[test]
    fn 导出的计数器不含负值() {
        let snap = Snapshot {
            bytes_up: u64::MAX, // 极端值
            clients_total: u64::MAX,
            ..Default::default()
        };
        let s = encode_prometheus(&snap, "nfrp");

        for line in s.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let Some((name, val)) = line.rsplit_once(' ') else {
                continue;
            };
            if name.ends_with("_total") {
                let n: i64 = val.parse().unwrap_or_else(|_| panic!("{line} 不是整数"));
                assert!(n >= 0, "{name} 导出了负值 {n}（u64 回绕，L15）：{line}");
            }
        }
        assert!(s.contains("9223372036854775807"), "应饱和到 i64::MAX");
    }

    // ------------------------------------------------------------------
    // 官方 frps v0.72.1 Prometheus 指标名 / 标签
    // ------------------------------------------------------------------

    fn proxy_label(name: &str, proxy_type: &str) -> ProxyLabel {
        ProxyLabel {
            name: name.to_string(),
            proxy_type: proxy_type.to_string(),
        }
    }

    fn assert_help_and_type(out: &str, metric: &str, kind: &str, help: &str) {
        assert!(
            out.contains(&format!("# HELP frp_server_{metric} {help}\n")),
            "缺 HELP {metric}:\n{out}"
        );
        assert!(
            out.contains(&format!("# TYPE frp_server_{metric} {kind}\n")),
            "缺 TYPE {metric}:\n{out}"
        );
    }

    /// 六组官方系列名、HELP/TYPE、标签顺序与旧 `nfrp_*` 必须同时出现。
    #[test]
    fn official_frp_server_metrics_use_official_names_labels_and_values() {
        let snap = Snapshot {
            uptime_secs: 9,
            clients_active: 1,
            proxies_active: 2,
            bytes_up: 123,
            bytes_down: 45,
            active_proxies: vec![
                proxy_label("alice.echo", "tcp"),
                proxy_label("alice.web", "http"),
            ],
            proxy_series: vec![
                ProxySeriesSnapshot {
                    name: "alice.echo".into(),
                    proxy_type: "tcp".into(),
                    connections_active: 2,
                    traffic_in: 123,
                    traffic_out: 45,
                    saw_connection: true,
                    saw_traffic: true,
                },
                ProxySeriesSnapshot {
                    name: "alice.web".into(),
                    proxy_type: "http".into(),
                    connections_active: 0,
                    traffic_in: 0,
                    traffic_out: 0,
                    saw_connection: true,
                    saw_traffic: false,
                },
            ],
            ..Default::default()
        };
        let out = encode_prometheus(&snap, "nfrp");

        assert_help_and_type(
            &out,
            "client_counts",
            "gauge",
            "The current client counts of frps",
        );
        assert_help_and_type(
            &out,
            "connection_counts",
            "gauge",
            "The current connection counts",
        );
        assert_help_and_type(&out, "proxy_counts", "gauge", "The current proxy counts");
        assert_help_and_type(
            &out,
            "proxy_counts_detailed",
            "gauge",
            "The current number of proxies grouped by type and name",
        );
        assert_help_and_type(&out, "traffic_in", "counter", "The total in traffic");
        assert_help_and_type(&out, "traffic_out", "counter", "The total out traffic");

        assert!(out.contains("frp_server_client_counts 1\n"), "{out}");
        // 标签按字典序（与官方 Go client 实际输出一致）。
        assert!(
            out.contains("frp_server_proxy_counts{type=\"http\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts{type=\"tcp\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"alice.echo\",type=\"tcp\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"alice.web\",type=\"http\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_connection_counts{name=\"alice.echo\",type=\"tcp\"} 2\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_connection_counts{name=\"alice.web\",type=\"http\"} 0\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_traffic_in{name=\"alice.echo\",type=\"tcp\"} 123\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_traffic_out{name=\"alice.echo\",type=\"tcp\"} 45\n"),
            "{out}"
        );
        // web 从未有流量：不凭空造 traffic 序列（对齐官方 CounterVec 首次 Add 才出现）。
        assert!(
            !out.contains("frp_server_traffic_in{name=\"alice.web\""),
            "{out}"
        );

        // 向后兼容：旧的聚合指标一个不少。
        assert!(out.contains("nfrp_clients_active 1\n"), "{out}");
        assert!(out.contains("nfrp_proxies_active 2\n"), "{out}");
        assert!(out.contains("nfrp_conns_active 0\n"), "{out}");
        assert!(out.contains("nfrp_bytes_up_total 123\n"), "{out}");
        assert!(out.contains("nfrp_bytes_down_total 45\n"), "{out}");
        assert!(out.contains("nfrp_uptime_seconds 9\n"), "{out}");
    }

    /// 没有任何代理 / 序列时，官方只输出恒存在的 `client_counts`（与实测一致），
    /// 空 GaugeVec / CounterVec 不输出空 family。
    #[test]
    fn official_empty_vectors_emit_no_family_like_go_client() {
        let out = encode_prometheus(&Snapshot::default(), "nfrp");
        assert!(out.contains("frp_server_client_counts 0\n"), "{out}");
        for metric in [
            "connection_counts",
            "proxy_counts",
            "proxy_counts_detailed",
            "traffic_in",
            "traffic_out",
        ] {
            assert!(
                !out.contains(&format!("frp_server_{metric}")),
                "空向量不应输出 {metric}：\n{out}"
            );
        }
    }

    /// 代理名可含引号 / 反斜杠 / 换行；label value 必须按 exposition 规则转义，
    /// 否则一个恶意代理名就能让整页 `/metrics` 解析失败。
    #[test]
    fn official_label_values_are_escaped() {
        let evil = "a\"b\\c\nd";
        let snap = Snapshot {
            active_proxies: vec![proxy_label(evil, "tcp")],
            ..Default::default()
        };
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains(r#"frp_server_proxy_counts_detailed{name="a\"b\\c\nd",type="tcp"} 1"#),
            "{out}"
        );
        // 未转义的裸换行会把一条样本拆成两行：样本行之外不应再有裸 name 片段。
        let sample = out
            .lines()
            .find(|l| l.starts_with("frp_server_proxy_counts_detailed"))
            .expect("应有 detailed 样本");
        assert!(sample.ends_with(r#"",type="tcp"} 1"#), "{sample}");
    }

    /// 句柄事件同时驱动按代理 connection / traffic 序列；关闭后连接归零、流量保留。
    #[test]
    fn proxy_series_handle_tracks_connections_and_traffic() {
        let reg = Registry::new();
        let metrics = reg.metrics();
        let handle = metrics.proxy_series("alice.echo", "tcp");
        handle.connection_opened();
        handle.connection_opened();
        handle.traffic_in(10);
        handle.traffic_out(6);

        let snap = reg.snapshot();
        let series = snap
            .proxy_series
            .iter()
            .find(|s| s.name == "alice.echo" && s.proxy_type == "tcp")
            .expect("应有按代理序列");
        assert_eq!(series.connections_active, 2);
        assert_eq!((series.traffic_in, series.traffic_out), (10, 6));
        assert!(series.saw_connection && series.saw_traffic);

        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_connection_counts{name=\"alice.echo\",type=\"tcp\"} 2\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_traffic_in{name=\"alice.echo\",type=\"tcp\"} 10\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_traffic_out{name=\"alice.echo\",type=\"tcp\"} 6\n"),
            "{out}"
        );

        handle.connection_closed();
        handle.connection_closed();
        handle.record_traffic(5, 7);
        let snap = reg.snapshot();
        let series = &snap.proxy_series[0];
        assert_eq!(series.connections_active, 0);
        assert_eq!((series.traffic_in, series.traffic_out), (15, 13));
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_connection_counts{name=\"alice.echo\",type=\"tcp\"} 0\n"),
            "{out}"
        );
    }

    /// 在线代理由注册表真实表驱动 `proxy_counts*`；关闭后保留 0 值历史序列；
    /// 从未在线过的历史序列不能虚构当前计数。
    #[test]
    fn proxy_counts_follow_active_inventory_and_keep_zero_history() {
        let reg = Registry::new();
        let labels = vec![proxy_label("alice.echo", "tcp")];
        reg.remember_active_proxies(&labels);
        let mut snap = reg.snapshot();
        snap.active_proxies = labels.clone();
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_proxy_counts{type=\"tcp\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"alice.echo\",type=\"tcp\"} 1\n"),
            "{out}"
        );
        // 仅被 remember 过、从未连接：不应出现 connection / traffic 序列。
        assert!(!out.contains("frp_server_connection_counts"), "{out}");
        assert!(!out.contains("frp_server_traffic_in"), "{out}");

        // 代理关闭：active 清空，但序列保留为 0。
        snap.active_proxies.clear();
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_proxy_counts{type=\"tcp\"} 0\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"alice.echo\",type=\"tcp\"} 0\n"),
            "{out}"
        );
    }

    /// 按代理序列表必须有界：超限时淘汰最久未活动且无活跃连接的条目，
    /// 活跃连接的条目优先保留（防客户端 churn 代理名造成无界内存增长）。
    #[test]
    fn proxy_series_table_is_bounded_and_prefers_evicting_idle_series() {
        let metrics = Metrics::with_proxy_series_capacity(3);
        let idle_old = metrics.proxy_series("old", "tcp");
        drop(idle_old);
        let active = metrics.proxy_series("active", "tcp");
        active.connection_opened();
        let idle_mid = metrics.proxy_series("mid", "tcp");
        drop(idle_mid);
        // 表已满（3 条）。新序列应淘汰最老的 idle（"old"），保留有连接的 "active"。
        let _fresh = metrics.proxy_series("fresh", "tcp");
        let snap = metrics_snapshot_from(&metrics);
        let names: Vec<&str> = snap.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["active", "fresh", "mid"], "{names:?}");
        active.connection_closed();

        // 继续插入，所有条目都 idle 后按 LRU 淘汰。
        for i in 0..10 {
            let _ = metrics.proxy_series(&format!("churn-{i}"), "tcp");
        }
        let snap = metrics_snapshot_from(&metrics);
        assert_eq!(snap.len(), 3, "序列表绝不能超过上限");
        assert!(snap.iter().any(|s| s.name == "churn-9"), "{snap:?}");
    }

    fn metrics_snapshot_from(metrics: &Metrics) -> Vec<ProxySeriesSnapshot> {
        metrics
            .proxy_series
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }
}
