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
//! * `go_*` / `process_*` / `promhttp_*`：官方 frps 默认 Prometheus registry
//!   （client_golang v1.25.0 的 Go / Process collector 与 promhttp 自监控）
//!   中 dashboard 常用的运行时与进程族。Rust 没有 Go runtime，因此只发布可
//!   获得的近似值并明确标注占位值；具体口径见 [`encode_runtime_metrics`]。
//!
//! [exposition format]: https://prometheus.io/docs/instrumenting/exposition_formats/

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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

// ---------------------------------------------------------------------------
// 官方管理 API 的按代理统计（流量历史 / 启停时间 / 离线保留）
// ---------------------------------------------------------------------------

/// 官方 `/api/traffic/{name}` 与 `/api/v2/proxies/{name}/traffic` 返回的天数。
///
/// 与官方 `pkg/metrics/mem.ReserveDays` 一致（7 天）。
pub const PROXY_TRAFFIC_DAYS: usize = 7;

/// 单代理某一天的流量（`day` 为 1970-01-01 起、按服务器**本地时区**的日历日）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyTrafficPoint {
    pub day: i64,
    pub traffic_in: u64,
    pub traffic_out: u64,
}

/// 官方管理 API 视角下的单代理统计快照（在线 + 离线保留项）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyStatsSnapshot {
    pub name: String,
    pub proxy_type: String,
    pub user: String,
    pub client_id: String,
    /// 最近一次 `NewProxy` / `CloseProxy` 维护的状态；API 合并在线表时以在线表为准。
    pub online: bool,
    pub last_start_at: i64,
    pub last_close_at: i64,
    pub today_traffic_in: u64,
    pub today_traffic_out: u64,
    /// 按日期从旧到新（`PROXY_TRAFFIC_DAYS` 项，最后一项是今天）。
    pub history: Vec<ProxyTrafficPoint>,
}

/// 单个本地日历日的计数器槽。`day` 标记该槽当前属于哪一天，`i64::MIN` = 空。
#[derive(Debug)]
struct TrafficSlot {
    day: AtomicI64,
    traffic_in: AtomicU64,
    traffic_out: AtomicU64,
}

impl Default for TrafficSlot {
    fn default() -> Self {
        Self {
            day: AtomicI64::new(i64::MIN),
            traffic_in: AtomicU64::new(0),
            traffic_out: AtomicU64::new(0),
        }
    }
}

/// 按日流量环（7 天，服务器本地时区；与官方 `metric.NewDateCounter` 一致）。
///
/// 热路径（每条连接 / UDP 报文 / HTTP chunk）只做原子加；仅当某个日期槽
/// 第一次被使用时才短暂拿一次 `rotate` 锁完成轮换，所以不会给数据面引入
/// 每包互斥锁。
#[derive(Debug)]
struct DailyTraffic {
    slots: [TrafficSlot; PROXY_TRAFFIC_DAYS],
    rotate: Mutex<()>,
}

impl Default for DailyTraffic {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| TrafficSlot::default()),
            rotate: Mutex::new(()),
        }
    }
}

impl DailyTraffic {
    fn add(&self, day: i64, traffic_in: u64, traffic_out: u64) {
        if traffic_in == 0 && traffic_out == 0 {
            return;
        }
        let idx = day.rem_euclid(PROXY_TRAFFIC_DAYS as i64) as usize;
        let slot = &self.slots[idx];
        if slot.day.load(Ordering::Acquire) != day {
            let _guard = self.rotate.lock().unwrap_or_else(|e| e.into_inner());
            if slot.day.load(Ordering::Acquire) != day {
                // 先把槽标记为空再清零：读者按 `day` 标签匹配，不会看到
                // "新日期 + 旧计数" 的半成品状态。
                slot.day.store(i64::MIN, Ordering::Release);
                slot.traffic_in.store(0, Ordering::Relaxed);
                slot.traffic_out.store(0, Ordering::Relaxed);
                slot.day.store(day, Ordering::Release);
            }
        }
        if traffic_in > 0 {
            slot.traffic_in.fetch_add(traffic_in, Ordering::Relaxed);
        }
        if traffic_out > 0 {
            slot.traffic_out.fetch_add(traffic_out, Ordering::Relaxed);
        }
    }

    fn snapshot(&self, today: i64) -> Vec<ProxyTrafficPoint> {
        let _guard = self.rotate.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(PROXY_TRAFFIC_DAYS);
        for age in (0..PROXY_TRAFFIC_DAYS as i64).rev() {
            let day = today - age;
            let (traffic_in, traffic_out) = self
                .slots
                .iter()
                .find(|s| s.day.load(Ordering::Acquire) == day)
                .map(|s| {
                    (
                        s.traffic_in.load(Ordering::Relaxed),
                        s.traffic_out.load(Ordering::Relaxed),
                    )
                })
                .unwrap_or((0, 0));
            out.push(ProxyTrafficPoint {
                day,
                traffic_in,
                traffic_out,
            });
        }
        out
    }

    fn reset(&self) {
        let _guard = self.rotate.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &self.slots {
            slot.day.store(i64::MIN, Ordering::Release);
            slot.traffic_in.store(0, Ordering::Relaxed);
            slot.traffic_out.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct ProxyStatMeta {
    proxy_type: String,
    user: String,
    client_id: String,
    online: bool,
    last_start_at: i64,
    last_close_at: i64,
}

/// 官方 `mem.ProxyStatistics` 的等价物：按代理名保留（含已下线项，直到
/// `/api/v2/system/prune` 或 `DELETE /api/proxies?status=offline` 清除）。
#[derive(Debug)]
struct OfficialProxyStat {
    meta: Mutex<ProxyStatMeta>,
    traffic: DailyTraffic,
}

impl OfficialProxyStat {
    fn new(proxy_type: &str, user: &str, client_id: &str) -> Self {
        Self {
            meta: Mutex::new(ProxyStatMeta {
                proxy_type: proxy_type.to_string(),
                user: user.to_string(),
                client_id: client_id.to_string(),
                online: false,
                last_start_at: 0,
                last_close_at: 0,
            }),
            traffic: DailyTraffic::default(),
        }
    }

    /// 记录一次 `NewProxy`。同名换类型时按官方 `NewProxy` 语义重置统计。
    fn mark_started(&self, proxy_type: &str, user: &str, client_id: &str, now: i64) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        if meta.proxy_type != proxy_type {
            meta.proxy_type = proxy_type.to_string();
            meta.last_close_at = 0;
            self.traffic.reset();
        }
        meta.user = user.to_string();
        meta.client_id = client_id.to_string();
        meta.last_start_at = now;
        meta.online = true;
    }

    /// 记录一次关闭。官方保留流量桶与旧 `last_close_at`，直到被 prune。
    fn mark_closed(&self, now: i64) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.online = false;
        meta.last_close_at = now;
    }

    /// 从在线代理表补记一条（例如仅被 Prometheus 抓取发现的旧路径）。
    /// 不覆盖已有的 user / clientID，避免抓取路径把租户信息清空。
    fn mark_online_if_needed(&self, proxy_type: &str, now: i64) {
        let mut meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        if meta.proxy_type != proxy_type {
            meta.proxy_type = proxy_type.to_string();
            meta.user.clear();
            meta.client_id.clear();
            meta.last_close_at = 0;
            self.traffic.reset();
        } else if meta.online && meta.last_start_at != 0 {
            return;
        }
        meta.online = true;
        // 从离线恢复时按官方语义刷新 lastStartTime（若只有旧 start 则也补上）。
        if meta.last_start_at == 0 || meta.last_close_at != 0 {
            meta.last_start_at = now;
        }
    }

    fn snapshot(&self, now_secs: i64) -> ProxyStatsSnapshot {
        let meta = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        let history = self.traffic.snapshot(day_for(now_secs));
        let today = history.last().copied().unwrap_or_default();
        ProxyStatsSnapshot {
            name: String::new(),
            proxy_type: meta.proxy_type.clone(),
            user: meta.user.clone(),
            client_id: meta.client_id.clone(),
            online: meta.online,
            last_start_at: meta.last_start_at,
            last_close_at: meta.last_close_at,
            today_traffic_in: today.traffic_in,
            today_traffic_out: today.traffic_out,
            history,
        }
    }
}

/// 当前 Unix 秒。
fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 给定时区偏移（秒）下的本地日历日序号（1970-01-01 起的天数）。
///
/// 单独拆出来是为了能在测试里不依赖宿主时区、稳定验证跨日边界：
/// 官方 `metric.NewDateCounter` 的 `calendarDate(time.Now())` 按本地日历日
/// 分桶，旧实现按 UTC 分桶，在东八区 00:00–08:00 会把流量记到前一天。
fn local_day_for_offset(unix_secs: i64, offset_secs: i32) -> i64 {
    (unix_secs + i64::from(offset_secs)).div_euclid(86_400)
}

/// Unix 秒对应的服务器本地日历日序号（1970-01-01 起的天数）。
pub fn local_day_for(unix_secs: i64) -> i64 {
    use chrono::{Local, TimeZone};
    let offset = Local
        .timestamp_opt(unix_secs, 0)
        // 夏令时回拨的重复小时里 `single()` 是 None；取 earliest，不能落回 UTC。
        .earliest()
        .map(|dt| dt.offset().local_minus_utc())
        .unwrap_or(0);
    local_day_for_offset(unix_secs, offset)
}

/// 本地日历日序号 → `YYYY-MM-DD`。
pub fn local_date_string_for_day(day: i64) -> String {
    use chrono::{Duration, NaiveDate};
    let base = NaiveDate::from_ymd_opt(1970, 1, 1).expect("1970-01-01 是合法日期");
    let delta = Duration::try_days(day).unwrap_or_else(Duration::zero);
    base.checked_add_signed(delta)
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

/// 官方 v1 `lastStartTime/lastCloseTime` 的格式（本地时区 `MM-DD HH:MM:SS`）。
pub fn local_time_string(unix_secs: i64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(unix_secs, 0).earliest() {
        Some(dt) => dt.format("%m-%d %H:%M:%S").to_string(),
        None => String::new(),
    }
}

/// 当前本地日（1970-01-01 起的天数）。
fn day_for(unix_secs: i64) -> i64 {
    local_day_for(unix_secs)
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
    /// 官方管理 API 的按代理统计（启停时间 / 按日流量 / 离线保留）。
    /// 与 Prometheus 的累计 counter 共用同一条流量记录路径，避免两套口径。
    stat: Option<Arc<OfficialProxyStat>>,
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
        if let Some(stat) = &self.stat {
            stat.traffic.add(day_for(unix_now_secs()), bytes, 0);
        }
        self.touch();
    }

    /// 下行流量（内网服务 → 用户；官方 `AddTrafficOut`）。
    pub fn traffic_out(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.inner.saw_traffic.store(true, Ordering::Relaxed);
        self.inner.traffic_out.fetch_add(bytes, Ordering::Relaxed);
        if let Some(stat) = &self.stat {
            stat.traffic.add(day_for(unix_now_secs()), 0, bytes);
        }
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
        if let Some(stat) = &self.stat {
            stat.traffic.add(day_for(unix_now_secs()), up, down);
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
                stat: None,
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
            stat: None,
        }
    }

    /// prune 不再删除序列（官方 GaugeVec 永久保留 label）；保留方法供测试 /
    /// 将来的显式清理使用。
    #[allow(dead_code)]
    fn remove(&mut self, name: &str, proxy_type: &str) {
        self.entries
            .remove(&(name.to_string(), proxy_type.to_string()));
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

    /// 当前按 `(name, type)` 的在途连接数（只读，不创建序列）。
    fn active_connections(&self) -> HashMap<(String, String), i64> {
        self.entries
            .values()
            .map(|series| {
                (
                    (series.name.clone(), series.proxy_type.clone()),
                    series.connections_active.load(Ordering::Relaxed),
                )
            })
            .collect()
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
    /// 官方管理 API 的按代理统计：按**代理名**保留（含离线项，直到 prune）。
    ///
    /// 与 `proxy_series` 的 `(name,type)` 指标表分开：官方 `mem.ProxyStatistics`
    /// 以 name 为主键、同名换类型时重置，且离线项不会因没有活跃连接被指标
    /// 序列的 LRU 淘汰。上限见 [`MAX_OFFICIAL_PROXY_STATS`]。
    proxy_stats: Mutex<HashMap<String, Arc<OfficialProxyStat>>>,
    /// 官方 `mem.ProxyTypeCounts` 的 key 集合：某个代理类型一旦注册过就保留。
    ///
    /// 官方 `NewProxy` 给 `ProxyTypeCounts[type]` 建计数并在 `CloseProxy` 里
    /// 减到 0 —— map 项**不删**；`/api/serverinfo` 的 `proxyTypeCount` 因而
    /// 在类型全部离线后仍输出 `{"tcp":0,...}`。这里单独记 key 集合，在线数
    /// 每次从真实代理表现算（不依赖 NewProxy/CloseProxy 的加减平衡）。
    seen_proxy_types: Mutex<BTreeSet<String>>,
}

/// 官方按代理统计（含离线历史）的硬上限，防止长期 churn 撑爆内存。
/// 达到上限时先淘汰最久未关闭的离线项；在线项不会被淘汰。
const MAX_OFFICIAL_PROXY_STATS: usize = 8192;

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
        self.record_proxy_type(proxy_type);
        let stat = self.proxy_stat(name, proxy_type);
        let mut handle = self
            .proxy_series
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handle(name, proxy_type);
        handle.stat = Some(stat);
        handle
    }

    /// 当前按 `(name, type)` 的在途连接数（供官方管理 API 的 `curConns`）。
    ///
    /// 覆盖所有代理类型：TCP/UDP 走端口后端在途数；HTTP / HTTPS / tcpmux /
    /// stcp / xtcp / sudp 由 `ConnGuard::for_proxy` 的 `connection_opened` /
    /// `connection_closed` 维护在这里。
    pub fn proxy_active_connections(&self) -> HashMap<(String, String), i64> {
        self.proxy_series
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_connections()
    }

    fn proxy_stat(&self, name: &str, proxy_type: &str) -> Arc<OfficialProxyStat> {
        let mut stats = self.proxy_stats.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stat) = stats.get(name) {
            return Arc::clone(stat);
        }
        if stats.len() >= MAX_OFFICIAL_PROXY_STATS {
            let victim = stats
                .iter()
                .filter(|(_, s)| !s.meta.lock().unwrap_or_else(|e| e.into_inner()).online)
                .min_by_key(|(_, s)| {
                    s.meta
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .last_close_at
                })
                .map(|(name, _)| name.clone());
            if let Some(victim) = victim {
                stats.remove(&victim);
            }
        }
        let stat = Arc::new(OfficialProxyStat::new(proxy_type, "", ""));
        stats.insert(name.to_string(), Arc::clone(&stat));
        stat
    }

    fn record_proxy_type(&self, proxy_type: &str) {
        if proxy_type.is_empty() {
            return;
        }
        self.seen_proxy_types
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(proxy_type.to_string());
    }

    /// 曾经注册过的代理类型（含当前已无在线代理的类型）。
    pub fn seen_proxy_types(&self) -> BTreeSet<String> {
        self.seen_proxy_types
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 记录一次 `NewProxy`（供官方管理 API 的 `lastStartAt` / 今日流量）。
    ///
    /// 同名换类型时按官方 `mem.NewProxy` 语义重建该记录的流量桶。
    pub fn note_proxy_started(&self, name: &str, proxy_type: &str, user: &str, client_id: &str) {
        let now = unix_now_secs();
        let stat = self.proxy_stat(name, proxy_type);
        stat.mark_started(proxy_type, user, client_id, now);
        self.record_proxy_type(proxy_type);
        // 官方 `NewProxy` 会立刻在 `proxyCount` / `proxyCountDetailed` 两个
        // GaugeVec 上 `Inc()`，从而**创建 label 序列** —— 即使这条代理在两次
        // 抓取之间就下线了，零值序列也必须留在 `/metrics` 里。这里先建条目；
        // 连接 / 流量序列仍要等真实事件（saw_connection / saw_traffic）。
        if !proxy_type.is_empty() {
            let _ = self
                .proxy_series
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .handle(name, proxy_type);
        }
    }

    /// 记录一次 `CloseProxy`（包括客户端断开 / 被踢后的兜底回收）。
    pub fn note_proxy_closed(&self, name: &str) {
        let now = unix_now_secs();
        let stats = self.proxy_stats.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stat) = stats.get(name) {
            stat.mark_closed(now);
        }
    }

    fn ensure_proxy_online(&self, name: &str, proxy_type: &str) {
        let now = unix_now_secs();
        let stat = self.proxy_stat(name, proxy_type);
        stat.mark_online_if_needed(proxy_type, now);
    }

    /// 官方管理 API 的按代理统计快照（在线 + 离线保留项，按名字排序）。
    pub fn official_proxy_stats(&self) -> Vec<ProxyStatsSnapshot> {
        let now = unix_now_secs();
        let stats: Vec<(String, Arc<OfficialProxyStat>)> = self
            .proxy_stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(name, stat)| (name.clone(), Arc::clone(stat)))
            .collect();
        let mut out: Vec<ProxyStatsSnapshot> = stats
            .into_iter()
            .map(|(name, stat)| {
                let mut snap = stat.snapshot(now);
                snap.name = name;
                snap
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// 今天（本地时区）所有代理的流量之和（官方 `/api/serverinfo` 的 totalTraffic*）。
    pub fn today_traffic_totals(&self) -> (u64, u64) {
        let mut traffic_in = 0u64;
        let mut traffic_out = 0u64;
        for snap in self.official_proxy_stats() {
            traffic_in = traffic_in.saturating_add(snap.today_traffic_in);
            traffic_out = traffic_out.saturating_add(snap.today_traffic_out);
        }
        (traffic_in, traffic_out)
    }

    /// 清除不在线代理的统计（官方 `PruneOfflineProxies` / `ClearOfflineProxies`）。
    ///
    /// `active` 是当前真实在线的代理名集合。返回 `(cleared, total)`：`cleared`
    /// 为被清除条数，`total` 为清除前统计总数（含仅在线表里有、统计表里缺项者）。
    pub fn prune_offline_proxies(&self, active: &HashSet<String>) -> (usize, usize) {
        let (removed, total): (Vec<String>, usize) = {
            let mut stats = self.proxy_stats.lock().unwrap_or_else(|e| e.into_inner());
            let total = stats.len()
                + active
                    .iter()
                    .filter(|name| !stats.contains_key(*name))
                    .count();
            let names: Vec<String> = stats
                .keys()
                .filter(|name| !active.contains(*name))
                .cloned()
                .collect();
            let removed = names
                .into_iter()
                .filter(|name| stats.remove(name).is_some())
                .collect();
            (removed, total)
        };
        // 注意：**不要**清 `proxy_series`。官方 `PruneOfflineProxies` 只删
        // `mem.ProxyStatistics`，Prometheus GaugeVec 的 label 序列由 client_golang
        // 永久保留（在线数归零后仍输出 0）。旧实现随 prune 把序列删掉，导致
        // prune 之后 `frp_server_proxy_counts*` 的零值样本整族消失。
        (removed.len(), total)
    }

    /// 把当前在线代理记入按代理序列表（只建条目，不改变任何计数）。
    ///
    /// 由 server `Registry::metrics_snapshot` 在抓取前调用：这样即使一条代理
    /// 从未建立过连接，`frp_server_proxy_counts{,_detailed}` 也会在在线期间
    /// 出现；关闭后序列按官方语义保留为 0（直到被有界淘汰）。
    pub fn remember_active_proxies(&self, labels: &[ProxyLabel]) {
        for label in labels {
            let _ = self.proxy_series(&label.name, &label.proxy_type);
            self.ensure_proxy_online(&label.name, &label.proxy_type);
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
    push_value(out, ns, name, help, kind, value);
}

/// 写一个**不带 label** 的 metric family（任意可 `Display` 的数值）。
fn push_plain(out: &mut String, name: &str, help: &str, kind: &str, value: impl std::fmt::Display) {
    push_value(out, "", name, help, kind, value);
}

fn push_value(
    out: &mut String,
    ns: &str,
    name: &str,
    help: &str,
    kind: &str,
    value: impl std::fmt::Display,
) {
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

/// 构造一条带 label 的样本行（label value 按 exposition 规则转义）。
fn labeled_sample(metric: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) -> String {
    let mut line = String::from(metric);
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

/// 写一个带 label 的 metric family（用于 `go_info` 与 promhttp 的 `code`）。
fn push_labeled_family(out: &mut String, name: &str, help: &str, kind: &str, samples: &[String]) {
    if samples.is_empty() {
        return;
    }
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    for sample in samples {
        out.push_str(sample);
        out.push('\n');
    }
    out.push('\n');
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

// ---------------------------------------------------------------------------
// Go runtime / process / promhttp 兼容指标
// ---------------------------------------------------------------------------
//
// 官方 frps v0.72.1 的 `/metrics` 来自 client_golang 默认 registry：
// `promhttp.Handler()` 除了 `frp_server_*` 还会输出 go_*（Go collector）、
// process_*（Process collector）与 promhttp_*（handler 自监控）。这里不引入
// 新依赖，用 std + 极少量 Win32 FFI 采集 Rust 侧可获得的近似值；名称 / HELP /
// TYPE 对齐 client_golang v1.25.0（frp v0.72.1 的 go.mod 版本）的默认输出，
// 让依赖这些名字的现有 dashboard / 告警规则仍能渲染。
//
// Rust 与 Go 的差异及近似口径（全部是近似，不是假装成 Go 的测量）：
//
// * `go_goroutines`：Tokio 当前 runtime 的 `num_alive_tasks()` + OS 线程数；
//   不在 Tokio runtime 里（例如单测直接调用）时退化为 OS 线程数。Go 的
//   goroutine 含 runtime 内部 goroutine，这里用「存活任务 + 线程」近似。
// * `go_threads`：当前 OS 线程数（Go 的 HELP 写的是 created，但 dashboard
//   通常按线程数使用）；Linux 读 `/proc/self/status` 的 `Threads`，Windows 用
//   Toolhelp32 枚举本进程线程；其它平台退化为 `available_parallelism()`。
// * `go_info{version}`：版本标签是 `rust-nfrp-<crate version>`，不是 `go1.x`。
// * `go_sched_gomaxprocs_threads`：`available_parallelism()`（约等于 GOMAXPROCS）。
// * `process_cpu_seconds_total`：Linux 用 `/proc/self/stat` 的 utime+stime
//   （USER_HZ=100，Linux procfs 对用户态固定用 100）；Windows 用
//   `GetProcessTimes`。
// * `process_resident_memory_bytes` / `process_virtual_memory_bytes`：Linux 读
//   `/proc/self/status` 的 VmRSS / VmSize；Windows 用 `GetProcessMemoryInfo`
//   的 WorkingSetSize / PrivateUsage（与 client_golang 的 Windows collector
//   一致，后者是 private commit 而非完整虚拟地址空间）。
// * `process_open_fds` / `process_max_fds`：Linux 数 `/proc/self/fd` 与
//   `/proc/self/limits` 的 Max open files；Windows 用 `GetProcessHandleCount`
//   （句柄数近似 fd）与 client_golang 固定的 16*1024*1024。`/proc/self/fd`
//   的计数含扫描目录自身打开的那个 fd（与 procfs 口径一致，可能 +1）。
// * `process_virtual_memory_max_bytes`：仅 Linux 的 Max address space；Windows
//   官方 collector 也不输出该族。`unlimited` 输出 `u64::MAX`（同 procfs）。
// * `process_start_time_seconds`：Linux 用 `/proc/stat` 的 btime +
//   `/proc/self/stat` 的 starttime；Windows 用 `GetProcessTimes` 的创建时间；
//   其它平台退化为 `Registry.started_unix` 估算（会略晚于真实进程启动）。
// * `process_network_receive_bytes_total` / `process_network_transmit_bytes_total`：
//   仅 Linux，从 `/proc/self/net/dev` 汇总所有接口（网络命名空间级，不是单
//   socket 归属）；Windows 官方 collector 不输出这两个族。
// * `go_gc_duration_seconds`：Rust 无 GC，输出零值 summary（quantile 全 0、
//   sum=0、count=0），表示没有 GC 停顿。`go_memstats_last_gc_time_seconds` /
//   `go_memstats_next_gc_bytes` 也固定 0。`go_gc_gogc_percent` /
//   `go_gc_gomemlimit_bytes` 输出 Go 默认值 100 / i64::MAX 作为兼容占位
//   （Rust 没有 GOGC / GOMEMLIMIT 可调）。
// * `go_memstats_*`：通过本模块的轻量计数 `#[global_allocator]` 得到 Rust 堆
//   的当前 / 累计分配字节、malloc / free 次数与存活分配数；`sys_bytes` 与
//   `heap_sys_bytes` 用进程虚拟内存近似，`heap_idle_bytes` 用
//   `virtual - allocated` 近似。Go 内部结构（mcache / mspan / buck_hash /
//   gc_sys / other_sys / stack）没有 Rust 对应物，固定报 0。
// * `promhttp_*`：本进程 `/metrics` 编码次数（`code="200"` 在响应完成后 +1；
//   500 / 503 不由编码器产生，固定 0）与并发抓取数，对齐官方
//   `promhttp.Handler()` 的默认自监控。`encode_prometheus` 的每次调用都计
//   一次抓取（含 HEAD）。
//
// Linux / Windows 之外的平台：只输出运行时 / 分配器近似与 start_time 兜底；
// process_* 里拿不到的 CPU / RSS / VSIZE / fd / 网络族直接省略（不填 0）。

/// 一次抓取得到的 Go/process 兼容近似值。
///
/// `None` 表示当前平台 / 环境拿不到该值，对应 metric family 整体省略。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuntimeStats {
    /// `go_goroutines`：Tokio 存活任务 + OS 线程近似。
    pub goroutines: u64,
    /// `go_threads`：OS 线程数（不支持的平台为 available_parallelism 兜底）。
    pub threads: u64,
    /// `go_sched_gomaxprocs_threads`：可用并行度。
    pub max_procs: u64,
    pub start_time_seconds: Option<u64>,
    /// CPU 时间（纳秒）：utime + stime。
    pub cpu_time_nanos: Option<u64>,
    pub open_fds: Option<u64>,
    pub max_fds: Option<u64>,
    pub resident_memory_bytes: Option<u64>,
    pub virtual_memory_bytes: Option<u64>,
    pub virtual_memory_max_bytes: Option<u64>,
    pub network_receive_bytes: Option<u64>,
    pub network_transmit_bytes: Option<u64>,
    /// 当前 Rust 堆上仍存活的分配字节（计数分配器）。
    pub alloc_bytes: u64,
    /// 进程启动以来 Rust 堆累计分配字节（只增）。
    pub alloc_bytes_total: u64,
    /// Rust 堆 malloc / alloc 次数（只增）。
    pub mallocs_total: u64,
    /// Rust 堆 free / dealloc 次数（只增）。
    pub frees_total: u64,
}

/// 轻量计数分配器：给 `go_memstats_*` 提供真实 Rust 堆统计。
///
/// 只把 `System` 包一层做 relaxed 原子计数，不改变分配语义。选择在本模块
/// 声明 `#[global_allocator]`（而不是依赖 allocator crate）是为了不增加依赖；
/// 32 位目标用 portable_atomic 的 fallback 实现（不分配内存，可安全用于
/// allocator 回调）。
mod allocator {
    use std::alloc::{GlobalAlloc, Layout, System};

    use portable_atomic::{AtomicU64, Ordering};

    static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);
    static ALLOCATED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static MALLOCS: AtomicU64 = AtomicU64::new(0);
    static FREES: AtomicU64 = AtomicU64::new(0);

    pub(super) struct CountingAllocator;

    #[inline]
    fn record_alloc(size: usize) {
        if size > 0 {
            let size = size as u64;
            ALLOCATED_BYTES.fetch_add(size, Ordering::Relaxed);
            ALLOCATED_TOTAL.fetch_add(size, Ordering::Relaxed);
            MALLOCS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn record_release(size: usize) {
        if size > 0 {
            let size = size as u64;
            // `saturating_sub` 防极少数不经过本分配器的分配被释放时把当前
            // 占用量回绕成一个巨大的值；正常配对的 alloc/dealloc 下等价于 -size。
            let _ = ALLOCATED_BYTES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(size))
            });
        }
    }

    unsafe impl GlobalAlloc for CountingAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: 委托给 System，layout 由调用方保证有效。
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                record_alloc(layout.size());
            }
            ptr
        }

        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: 同上。
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                record_alloc(layout.size());
            }
            ptr
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if layout.size() > 0 {
                record_release(layout.size());
                FREES.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: ptr / layout 由调用方保证是此前从本分配器分配的。
            unsafe { System.dealloc(ptr, layout) }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: ptr / layout 由调用方保证有效，new_size 由调用方保证 > 0。
            let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
            if !new_ptr.is_null() {
                let old = layout.size();
                if new_size > old {
                    let delta = (new_size - old) as u64;
                    ALLOCATED_BYTES.fetch_add(delta, Ordering::Relaxed);
                    ALLOCATED_TOTAL.fetch_add(delta, Ordering::Relaxed);
                } else if old > new_size {
                    record_release(old - new_size);
                }
            }
            new_ptr
        }
    }

    #[global_allocator]
    static GLOBAL: CountingAllocator = CountingAllocator;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct AllocSnapshot {
        pub allocated_bytes: u64,
        pub allocated_total: u64,
        pub mallocs: u64,
        pub frees: u64,
    }

    pub(super) fn snapshot() -> AllocSnapshot {
        // 读取顺序保证两个派生关系在并发抓取下也不会翻转：
        // `allocated_total >= allocated_bytes`（先读当前、再读只增总量）与
        // `mallocs >= frees`（先读只增的 frees、再读只增的 mallocs）。
        AllocSnapshot {
            allocated_bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
            allocated_total: ALLOCATED_TOTAL.load(Ordering::Relaxed),
            frees: FREES.load(Ordering::Relaxed),
            mallocs: MALLOCS.load(Ordering::Relaxed),
        }
    }
}

/// 各平台从 OS 拿到的进程级原始值；拿不到的字段为 `None`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcessStats {
    start_time_seconds: Option<u64>,
    cpu_time_nanos: Option<u64>,
    open_fds: Option<u64>,
    max_fds: Option<u64>,
    resident_memory_bytes: Option<u64>,
    virtual_memory_bytes: Option<u64>,
    virtual_memory_max_bytes: Option<u64>,
    network_receive_bytes: Option<u64>,
    network_transmit_bytes: Option<u64>,
    threads: Option<u64>,
}

#[cfg(target_os = "linux")]
mod platform {
    use super::ProcessStats;

    /// Linux procfs 的 CPU 时间单位：用户态 ABI 固定为 USER_HZ=100。
    const USER_HZ: u64 = 100;
    const NANOS_PER_TICK: u64 = 1_000_000_000 / USER_HZ;

    fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key).map(str::trim))
    }

    fn status_u64(status: &str, key: &str) -> Option<u64> {
        status_field(status, key)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }

    /// `VmRSS` / `VmSize` 的单位是 kB（1024 字节）。
    fn status_kib(status: &str, key: &str) -> Option<u64> {
        status_u64(status, key)?.checked_mul(1024)
    }

    /// 解析 `/proc/self/stat`：返回 `(cpu_ticks, start_ticks, num_threads)`。
    ///
    /// `comm` 可以包含空格和右括号，所以必须从**最后一个** `)` 之后开始数
    /// 字段（state 是第 3 个字段）。
    fn parse_stat(stat: &str) -> Option<(u64, u64, u64)> {
        let close = stat.rfind(')')?;
        let rest = stat.get(close + 1..)?.trim_start();
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        let num_threads: u64 = fields.get(17)?.parse().ok()?;
        let start_ticks: u64 = fields.get(19)?.parse().ok()?;
        Some((utime.saturating_add(stime), start_ticks, num_threads))
    }

    fn boot_time_seconds() -> Option<u64> {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        stat.lines().find_map(|line| {
            line.strip_prefix("btime ")
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
    }

    /// 从 `/proc/self/limits` 取某一行的 soft limit；`unlimited` → u64::MAX。
    fn limit_soft(limits: &str, prefix: &str) -> Option<u64> {
        let line = limits.lines().find(|line| line.starts_with(prefix))?;
        let soft = line.get(prefix.len()..)?.split_whitespace().next()?;
        if soft == "unlimited" {
            Some(u64::MAX)
        } else {
            soft.parse().ok()
        }
    }

    fn open_fds() -> Option<u64> {
        let entries = std::fs::read_dir("/proc/self/fd").ok()?;
        Some(entries.filter_map(Result::ok).count() as u64)
    }

    /// 返回 `(rx_bytes, tx_bytes)`；所有接口求和（网络命名空间级）。
    fn network_bytes() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/self/net/dev").ok()?;
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
        let mut parsed = false;
        for line in text.lines() {
            let Some((_, data)) = line.split_once(':') else {
                continue;
            };
            let mut cols = data.split_whitespace();
            let Some(rx) = cols.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            // rx bytes 之后还有 packets / errs / drop / fifo / frame /
            // compressed / multicast 七个字段，tx bytes 是第 8 个剩余字段。
            let Some(tx) = cols.nth(7).and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            rx_total = rx_total.saturating_add(rx);
            tx_total = tx_total.saturating_add(tx);
            parsed = true;
        }
        parsed.then_some((rx_total, tx_total))
    }

    pub(super) fn collect_process() -> ProcessStats {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();

        let stat_fields = parse_stat(&stat);
        let (cpu_ticks, start_ticks) = stat_fields.map(|(c, s, _)| (c, s)).unwrap_or((0, 0));
        let threads = status_u64(&status, "Threads:")
            .or_else(|| stat_fields.map(|(_, _, n)| n))
            .filter(|n| *n > 0);

        // 启动时间 = 开机时刻（btime，整秒）+ starttime ticks；btime 是按
        // 当前墙钟回推的，时钟调整后会有一点误差（与 procfs 的算法一致）。
        let start_time_seconds = if stat_fields.is_some() && start_ticks > 0 {
            boot_time_seconds().map(|boot| boot.saturating_add(start_ticks / USER_HZ))
        } else {
            None
        };
        let cpu_time_nanos = stat_fields.map(|_| cpu_ticks.saturating_mul(NANOS_PER_TICK));
        let (network_receive_bytes, network_transmit_bytes) = match network_bytes() {
            Some((rx, tx)) => (Some(rx), Some(tx)),
            None => (None, None),
        };

        ProcessStats {
            start_time_seconds,
            cpu_time_nanos,
            open_fds: open_fds(),
            max_fds: limit_soft(&limits, "Max open files"),
            resident_memory_bytes: status_kib(&status, "VmRSS:"),
            virtual_memory_bytes: status_kib(&status, "VmSize:"),
            virtual_memory_max_bytes: limit_soft(&limits, "Max address space"),
            network_receive_bytes,
            network_transmit_bytes,
            threads,
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::mem::size_of;

    use super::ProcessStats;

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    /// client_golang 的 Windows Process collector 固定上报 16 MiB。
    const WINDOWS_MAX_FDS: u64 = 16 * 1024 * 1024;
    /// FILETIME 的 epoch（1601-01-01）到 Unix epoch 的 100ns 数。
    const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn to_u64(&self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct ThreadEntry32 {
        size: u32,
        usage: u32,
        thread_id: u32,
        owner_process_id: u32,
        base_priority: i32,
        delta_priority: i32,
        flags: u32,
    }

    // 与 Windows SDK 的 PROCESS_MEMORY_COUNTERS 布局一致。
    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetCurrentProcessId() -> u32;
        fn GetProcessTimes(
            process: Handle,
            creation_time: *mut FileTime,
            exit_time: *mut FileTime,
            kernel_time: *mut FileTime,
            user_time: *mut FileTime,
        ) -> i32;
        fn GetProcessHandleCount(process: Handle, handle_count: *mut u32) -> i32;
        // Windows 7+ 的 kernel32 导出；等价于 psapi!GetProcessMemoryInfo。
        fn K32GetProcessMemoryInfo(
            process: Handle,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    fn process_thread_count() -> Option<u64> {
        // SAFETY: 标准 Win32 调用；快照句柄在返回前关闭。
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: 无参数、总是返回当前进程 id 的伪句柄值。
        let owner_pid = unsafe { GetCurrentProcessId() };
        let mut entry = ThreadEntry32 {
            size: size_of::<ThreadEntry32>() as u32,
            usage: 0,
            thread_id: 0,
            owner_process_id: 0,
            base_priority: 0,
            delta_priority: 0,
            flags: 0,
        };
        let mut count = 0u64;
        // SAFETY: entry 已按 API 要求填好 dwSize；snapshot 有效。
        let mut ok = unsafe { Thread32First(snapshot, &mut entry) } != 0;
        while ok {
            if entry.owner_process_id == owner_pid {
                count += 1;
            }
            // SAFETY: 同上，entry 跨调用复用。
            ok = unsafe { Thread32Next(snapshot, &mut entry) } != 0;
        }
        // SAFETY: snapshot 是本函数创建的有效句柄。
        unsafe { CloseHandle(snapshot) };
        (count > 0).then_some(count)
    }

    pub(super) fn collect_process() -> ProcessStats {
        // SAFETY: GetCurrentProcess 返回当前进程的伪句柄，无需关闭。
        let process = unsafe { GetCurrentProcess() };

        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: 所有输出指针都指向本栈帧中有效的 FileTime。
        let times_ok =
            unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) }
                != 0;

        let mut cpu_time_nanos = None;
        let mut start_time_seconds = None;
        if times_ok {
            let creation_100ns = creation.to_u64();
            start_time_seconds = creation_100ns
                .checked_sub(FILETIME_UNIX_EPOCH)
                .map(|since_epoch| since_epoch / 10_000_000);
            let cpu_100ns = kernel.to_u64().saturating_add(user.to_u64());
            cpu_time_nanos = cpu_100ns.checked_mul(100);
        }

        let mut memory = ProcessMemoryCounters {
            cb: size_of::<ProcessMemoryCounters>() as u32,
            ..ProcessMemoryCounters::default()
        };
        // SAFETY: memory.cb 已设置，指针有效；失败时字段保持 0（不使用）。
        let memory_ok = unsafe {
            K32GetProcessMemoryInfo(
                process,
                &mut memory,
                size_of::<ProcessMemoryCounters>() as u32,
            )
        } != 0;
        let (resident_memory_bytes, virtual_memory_bytes) = if memory_ok {
            (
                Some(memory.working_set_size as u64),
                Some(memory.private_usage as u64),
            )
        } else {
            (None, None)
        };

        let mut handle_count = 0u32;
        // SAFETY: handle_count 是有效栈指针。
        let open_fds = if unsafe { GetProcessHandleCount(process, &mut handle_count) } != 0 {
            Some(u64::from(handle_count))
        } else {
            None
        };

        ProcessStats {
            start_time_seconds,
            cpu_time_nanos,
            open_fds,
            max_fds: Some(WINDOWS_MAX_FDS),
            resident_memory_bytes,
            virtual_memory_bytes,
            virtual_memory_max_bytes: None,
            network_receive_bytes: None,
            network_transmit_bytes: None,
            threads: process_thread_count(),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::ProcessStats;

    pub(super) fn collect_process() -> ProcessStats {
        ProcessStats::default()
    }
}

fn available_parallelism() -> u64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
        .max(1)
}

fn tokio_alive_tasks() -> Option<u64> {
    tokio::runtime::Handle::try_current()
        .ok()
        .map(|handle| handle.metrics().num_alive_tasks() as u64)
}

/// 采集一次运行时 / 进程近似值。
///
/// `fallback_start_unix` 只在 OS 拿不到进程启动时间时使用（非 Linux/Windows），
/// 由调用方从 `Snapshot::uptime_secs` 反推得到。
pub fn collect_runtime_stats(fallback_start_unix: u64) -> RuntimeStats {
    let process = platform::collect_process();
    let max_procs = available_parallelism();
    let threads = process.threads.unwrap_or(max_procs).max(1);
    // 在 Tokio runtime 内：存活任务 + OS 线程（近似 Go 的用户 goroutine +
    // runtime 线程）；不在 runtime 内时只有线程数可报。
    let goroutines = match tokio_alive_tasks() {
        Some(tasks) => tasks.saturating_add(threads).max(1),
        None => threads,
    };
    let alloc = allocator::snapshot();
    RuntimeStats {
        goroutines,
        threads,
        max_procs,
        start_time_seconds: process
            .start_time_seconds
            .or_else(|| (fallback_start_unix > 0).then_some(fallback_start_unix)),
        cpu_time_nanos: process.cpu_time_nanos,
        open_fds: process.open_fds,
        max_fds: process.max_fds,
        resident_memory_bytes: process.resident_memory_bytes,
        virtual_memory_bytes: process.virtual_memory_bytes,
        virtual_memory_max_bytes: process.virtual_memory_max_bytes,
        network_receive_bytes: process.network_receive_bytes,
        network_transmit_bytes: process.network_transmit_bytes,
        alloc_bytes: alloc.allocated_bytes,
        alloc_bytes_total: alloc.allocated_total,
        mallocs_total: alloc.mallocs,
        frees_total: alloc.frees,
    }
}

static PROMHTTP_IN_FLIGHT: AtomicU64 = AtomicU64::new(0);
static PROMHTTP_REQUESTS_200: AtomicU64 = AtomicU64::new(0);

/// 保证 `encode_prometheus` 提前返回 / panic 时 in-flight 计数能回落。
struct InFlightGuard;

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        PROMHTTP_IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 把纳秒格式化成 Prometheus 可解析的秒数（避免科学计数法 / 精度丢失）。
fn format_seconds_from_nanos(nanos: u64) -> String {
    let secs = nanos / 1_000_000_000;
    let frac = nanos % 1_000_000_000;
    if frac == 0 {
        return secs.to_string();
    }
    let mut frac = format!("{frac:09}");
    while frac.ends_with('0') {
        frac.pop();
    }
    format!("{secs}.{frac}")
}

/// client_golang v1.25.0 default Go collector 的 `go_memstats_*` 族元数据。
///
/// 名称 / 类型 / HELP 逐字对齐官方（frp v0.72.1 依赖 client_golang v1.25.0）；
/// 值由 [`encode_go_memstats_metrics`] 从 Rust 计数分配器与进程内存近似。
const GO_MEMSTATS_FAMILIES: &[(&str, &str, &str)] = &[
    ("go_memstats_alloc_bytes", "gauge", "Number of bytes allocated in heap and currently in use. Equals to /memory/classes/heap/objects:bytes."),
    ("go_memstats_alloc_bytes_total", "counter", "Total number of bytes allocated in heap until now, even if released already. Equals to /gc/heap/allocs:bytes."),
    ("go_memstats_buck_hash_sys_bytes", "gauge", "Number of bytes used by the profiling bucket hash table. Equals to /memory/classes/profiling/buckets:bytes."),
    ("go_memstats_frees_total", "counter", "Total number of heap objects frees. Equals to /gc/heap/frees:objects + /gc/heap/tiny/allocs:objects."),
    ("go_memstats_gc_sys_bytes", "gauge", "Number of bytes used for garbage collection system metadata. Equals to /memory/classes/metadata/other:bytes."),
    ("go_memstats_heap_alloc_bytes", "gauge", "Number of heap bytes allocated and currently in use, same as go_memstats_alloc_bytes. Equals to /memory/classes/heap/objects:bytes."),
    ("go_memstats_heap_idle_bytes", "gauge", "Number of heap bytes waiting to be used. Equals to /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
    ("go_memstats_heap_inuse_bytes", "gauge", "Number of heap bytes that are in use. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes"),
    ("go_memstats_heap_objects", "gauge", "Number of currently allocated objects. Equals to /gc/heap/objects:objects."),
    ("go_memstats_heap_released_bytes", "gauge", "Number of heap bytes released to OS. Equals to /memory/classes/heap/released:bytes."),
    ("go_memstats_heap_sys_bytes", "gauge", "Number of heap bytes obtained from system. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes + /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
    ("go_memstats_last_gc_time_seconds", "gauge", "Number of seconds since 1970 of last garbage collection."),
    ("go_memstats_mallocs_total", "counter", "Total number of heap objects allocated, both live and gc-ed. Semantically a counter version for go_memstats_heap_objects gauge. Equals to /gc/heap/allocs:objects + /gc/heap/tiny/allocs:objects."),
    ("go_memstats_mcache_inuse_bytes", "gauge", "Number of bytes in use by mcache structures. Equals to /memory/classes/metadata/mcache/inuse:bytes."),
    ("go_memstats_mcache_sys_bytes", "gauge", "Number of bytes used for mcache structures obtained from system. Equals to /memory/classes/metadata/mcache/inuse:bytes + /memory/classes/metadata/mcache/free:bytes."),
    ("go_memstats_mspan_inuse_bytes", "gauge", "Number of bytes in use by mspan structures. Equals to /memory/classes/metadata/mspan/inuse:bytes."),
    ("go_memstats_mspan_sys_bytes", "gauge", "Number of bytes used for mspan structures obtained from system. Equals to /memory/classes/metadata/mspan/inuse:bytes + /memory/classes/metadata/mspan/free:bytes."),
    ("go_memstats_next_gc_bytes", "gauge", "Number of heap bytes when next garbage collection will take place. Equals to /gc/heap/goal:bytes."),
    ("go_memstats_other_sys_bytes", "gauge", "Number of bytes used for other system allocations. Equals to /memory/classes/other:bytes."),
    ("go_memstats_stack_inuse_bytes", "gauge", "Number of bytes obtained from system for stack allocator in non-CGO environments. Equals to /memory/classes/heap/stacks:bytes."),
    ("go_memstats_stack_sys_bytes", "gauge", "Number of bytes obtained from system for stack allocator. Equals to /memory/classes/heap/stacks:bytes + /memory/classes/os-stacks:bytes."),
    ("go_memstats_sys_bytes", "gauge", "Number of bytes obtained from system. Equals to /memory/classes/total:byte."),
];

const GO_GC_GOGC_HELP: &str = "Heap size target percentage configured by the user, otherwise 100. This value is set by the GOGC environment variable, and the runtime/debug.SetGCPercent function. Sourced from /gc/gogc:percent.";
const GO_GC_GOMEMLIMIT_HELP: &str = "Go runtime memory limit configured by the user, otherwise math.MaxInt64. This value is set by the GOMEMLIMIT environment variable, and the runtime/debug.SetMemoryLimit function. Sourced from /gc/gomemlimit:bytes.";
const GO_SCHED_GOMAXPROCS_HELP: &str = "The current runtime.GOMAXPROCS setting, or the number of operating system threads that can execute user-level Go code simultaneously. Sourced from /sched/gomaxprocs:threads.";

fn encode_go_memstats_metrics(out: &mut String, stats: &RuntimeStats) {
    let allocated = stats.alloc_bytes;
    // `heap_sys` 至少覆盖已分配字节，保证 heap_idle + heap_inuse == heap_sys。
    let heap_sys = stats
        .virtual_memory_bytes
        .map_or(allocated, |virtual_bytes| virtual_bytes.max(allocated));
    let heap_idle = heap_sys.saturating_sub(allocated);
    let heap_objects = stats.mallocs_total.saturating_sub(stats.frees_total);

    for &(name, kind, help) in GO_MEMSTATS_FAMILIES {
        let value = match name {
            "go_memstats_alloc_bytes" => allocated,
            "go_memstats_alloc_bytes_total" => stats.alloc_bytes_total,
            "go_memstats_buck_hash_sys_bytes" => 0,
            "go_memstats_frees_total" => stats.frees_total,
            "go_memstats_gc_sys_bytes" => 0,
            "go_memstats_heap_alloc_bytes" => allocated,
            "go_memstats_heap_idle_bytes" => heap_idle,
            "go_memstats_heap_inuse_bytes" => allocated,
            "go_memstats_heap_objects" => heap_objects,
            "go_memstats_heap_released_bytes" => 0,
            "go_memstats_heap_sys_bytes" => heap_sys,
            "go_memstats_last_gc_time_seconds" => 0,
            "go_memstats_mallocs_total" => stats.mallocs_total,
            "go_memstats_mcache_inuse_bytes" => 0,
            "go_memstats_mcache_sys_bytes" => 0,
            "go_memstats_mspan_inuse_bytes" => 0,
            "go_memstats_mspan_sys_bytes" => 0,
            "go_memstats_next_gc_bytes" => 0,
            "go_memstats_other_sys_bytes" => 0,
            "go_memstats_stack_inuse_bytes" => 0,
            "go_memstats_stack_sys_bytes" => 0,
            "go_memstats_sys_bytes" => heap_sys,
            _ => unreachable!("go_memstats family without a value mapping: {name}"),
        };
        push_plain(out, name, help, kind, value);
    }
}

fn encode_go_runtime_metrics(out: &mut String, stats: &RuntimeStats) {
    // Rust 没有 GC：零停顿、零周期；保持 summary 类型与 quantile 标签，方便
    // 现有 dashboard 的 GC 面板直接渲染。
    out.push_str("# HELP go_gc_duration_seconds A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles.\n");
    out.push_str("# TYPE go_gc_duration_seconds summary\n");
    for quantile in ["0", "0.25", "0.5", "0.75", "1"] {
        out.push_str(&format!(
            "go_gc_duration_seconds{{quantile=\"{quantile}\"}} 0\n"
        ));
    }
    out.push_str("go_gc_duration_seconds_sum 0\n");
    out.push_str("go_gc_duration_seconds_count 0\n\n");

    // 没有 GOGC / GOMEMLIMIT 可设：固定为 Go 默认值作为兼容占位。
    push_plain(out, "go_gc_gogc_percent", GO_GC_GOGC_HELP, "gauge", 100u64);
    push_plain(
        out,
        "go_gc_gomemlimit_bytes",
        GO_GC_GOMEMLIMIT_HELP,
        "gauge",
        i64::MAX as u64,
    );
    push_plain(
        out,
        "go_goroutines",
        "Number of goroutines that currently exist.",
        "gauge",
        stats.goroutines,
    );
    let info = [labeled_sample(
        "go_info",
        &[("version", concat!("rust-nfrp-", env!("CARGO_PKG_VERSION")))],
        1u64,
    )];
    push_labeled_family(
        out,
        "go_info",
        "Information about the Go environment.",
        "gauge",
        &info,
    );

    encode_go_memstats_metrics(out, stats);

    push_plain(
        out,
        "go_sched_gomaxprocs_threads",
        GO_SCHED_GOMAXPROCS_HELP,
        "gauge",
        stats.max_procs,
    );
    push_plain(
        out,
        "go_threads",
        "Number of OS threads created.",
        "gauge",
        stats.threads,
    );
}

fn encode_process_metrics(out: &mut String, stats: &RuntimeStats) {
    if let Some(nanos) = stats.cpu_time_nanos {
        push_plain(
            out,
            "process_cpu_seconds_total",
            "Total user and system CPU time spent in seconds.",
            "counter",
            format_seconds_from_nanos(nanos),
        );
    }
    if let Some(value) = stats.max_fds {
        push_plain(
            out,
            "process_max_fds",
            "Maximum number of open file descriptors.",
            "gauge",
            value,
        );
    }
    if let Some(value) = stats.network_receive_bytes {
        push_plain(
            out,
            "process_network_receive_bytes_total",
            "Number of bytes received by the process over the network.",
            "counter",
            value,
        );
    }
    if let Some(value) = stats.network_transmit_bytes {
        push_plain(
            out,
            "process_network_transmit_bytes_total",
            "Number of bytes sent by the process over the network.",
            "counter",
            value,
        );
    }
    if let Some(value) = stats.open_fds {
        push_plain(
            out,
            "process_open_fds",
            "Number of open file descriptors.",
            "gauge",
            value,
        );
    }
    if let Some(value) = stats.resident_memory_bytes {
        push_plain(
            out,
            "process_resident_memory_bytes",
            "Resident memory size in bytes.",
            "gauge",
            value,
        );
    }
    if let Some(value) = stats.start_time_seconds {
        push_plain(
            out,
            "process_start_time_seconds",
            "Start time of the process since unix epoch in seconds.",
            "gauge",
            value,
        );
    }
    if let Some(value) = stats.virtual_memory_bytes {
        push_plain(
            out,
            "process_virtual_memory_bytes",
            "Virtual memory size in bytes.",
            "gauge",
            value,
        );
    }
    if let Some(value) = stats.virtual_memory_max_bytes {
        push_plain(
            out,
            "process_virtual_memory_max_bytes",
            "Maximum amount of virtual memory available in bytes.",
            "gauge",
            value,
        );
    }
}

fn encode_promhttp_metrics(out: &mut String, in_flight: u64) {
    push_plain(
        out,
        "promhttp_metric_handler_requests_in_flight",
        "Current number of scrapes being served.",
        "gauge",
        in_flight,
    );
    let samples = [
        labeled_sample(
            "promhttp_metric_handler_requests_total",
            &[("code", "200")],
            PROMHTTP_REQUESTS_200.load(Ordering::Relaxed),
        ),
        labeled_sample(
            "promhttp_metric_handler_requests_total",
            &[("code", "500")],
            0u64,
        ),
        labeled_sample(
            "promhttp_metric_handler_requests_total",
            &[("code", "503")],
            0u64,
        ),
    ];
    push_labeled_family(
        out,
        "promhttp_metric_handler_requests_total",
        "Total number of scrapes by HTTP status code.",
        "counter",
        &samples,
    );
}

fn encode_runtime_metrics(out: &mut String, stats: &RuntimeStats, in_flight: u64) {
    encode_go_runtime_metrics(out, stats);
    encode_process_metrics(out, stats);
    encode_promhttp_metrics(out, in_flight);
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

    // promhttp 自监控：与官方 `promhttp.Handler()` 一样，抓取期间的 in-flight
    // 值包含当前请求；响应完成后（函数返回前）再把 200 计数 +1。
    // `InFlightGuard` 保证提前返回 / panic 时也能回落。
    let in_flight = PROMHTTP_IN_FLIGHT
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let _in_flight_guard = InFlightGuard;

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

    // 官方默认 registry 还会输出 Go / Process / promhttp 自监控；名字是官方
    // 固定名，不跟随 `namespace`。`uptime_secs` 只用于在拿不到 OS 进程启动
    // 时间的平台（非 Linux/Windows）兜底 `process_start_time_seconds`。
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fallback_start_unix = now_unix.saturating_sub(snap.uptime_secs);
    let runtime = collect_runtime_stats(fallback_start_unix);
    encode_runtime_metrics(&mut out, &runtime, in_flight);

    PROMHTTP_REQUESTS_200.fetch_add(1, Ordering::Relaxed);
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
                    || line.starts_with("frp_server_")
                    || line.starts_with("go_")
                    || line.starts_with("process_")
                    || line.starts_with("promhttp_"),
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
                // `process_cpu_seconds_total` 是浮点秒数；其余 `_total` 是整数
                // 计数器，统一按 f64 解析即可覆盖两者。
                let n: f64 = val.parse().unwrap_or_else(|_| panic!("{line} 不是数字"));
                assert!(n >= 0.0, "{name} 导出了负值 {n}（u64 回绕，L15）：{line}");
            }
        }
        assert!(s.contains("9223372036854775807"), "应饱和到 i64::MAX");
    }

    // ------------------------------------------------------------------
    // 官方 frps v0.72.1 Prometheus 指标名 / 标签
    // ------------------------------------------------------------------

    #[test]
    fn daily_traffic_rolls_local_days_and_retains_seven_days() {
        let traffic = DailyTraffic::default();
        let day = 20_000i64;
        traffic.add(day - 1, 10, 20);
        traffic.add(day, 30, 40);
        traffic.add(day, 1, 2);
        let snap = traffic.snapshot(day);
        assert_eq!(snap.len(), PROXY_TRAFFIC_DAYS);
        assert_eq!(snap[0].day, day - 6);
        assert_eq!(snap[5].day, day - 1);
        assert_eq!((snap[5].traffic_in, snap[5].traffic_out), (10, 20));
        assert_eq!(snap[6].day, day);
        assert_eq!((snap[6].traffic_in, snap[6].traffic_out), (31, 42));
        assert_eq!((snap[0].traffic_in, snap[0].traffic_out), (0, 0));

        // 第 8 天与第 1 天复用同一槽位：轮换后旧日计数清零，不串到新日期。
        let future = day + 7;
        traffic.add(future, 5, 6);
        let snap = traffic.snapshot(future);
        assert_eq!(snap[0].day, future - 6);
        assert_eq!((snap[0].traffic_in, snap[0].traffic_out), (0, 0));
        assert_eq!(snap[6].day, future);
        assert_eq!((snap[6].traffic_in, snap[6].traffic_out), (5, 6));

        traffic.reset();
        assert!(traffic
            .snapshot(future)
            .iter()
            .all(|p| p.traffic_in == 0 && p.traffic_out == 0));
    }

    #[test]
    fn official_proxy_stats_track_start_close_traffic_and_type_reset() {
        let metrics = Metrics::new();
        metrics.note_proxy_started("p", "tcp", "u", "c");
        let snap = metrics.official_proxy_stats();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].name, "p");
        assert_eq!(snap[0].proxy_type, "tcp");
        assert_eq!(snap[0].user, "u");
        assert_eq!(snap[0].client_id, "c");
        assert!(snap[0].online);
        assert!(snap[0].last_start_at > 0);
        assert_eq!(snap[0].last_close_at, 0);
        assert_eq!(snap[0].history.len(), PROXY_TRAFFIC_DAYS);

        metrics.proxy_series("p", "tcp").record_traffic(11, 22);
        metrics.proxy_series("p", "tcp").record_traffic(3, 4);
        let snap = &metrics.official_proxy_stats()[0];
        assert_eq!((snap.today_traffic_in, snap.today_traffic_out), (14, 26));
        assert_eq!(
            (
                snap.history.last().unwrap().traffic_in,
                snap.history.last().unwrap().traffic_out
            ),
            (14, 26)
        );
        assert_eq!(metrics.today_traffic_totals(), (14, 26));

        metrics.note_proxy_closed("p");
        let snap = &metrics.official_proxy_stats()[0];
        assert!(!snap.online);
        assert!(snap.last_close_at > 0);
        assert_eq!((snap.today_traffic_in, snap.today_traffic_out), (14, 26));

        // 同名换类型：官方 NewProxy 语义是整个统计重建（流量归零）。
        metrics.note_proxy_started("p", "http", "u", "c");
        let snap = &metrics.official_proxy_stats()[0];
        assert_eq!(snap.proxy_type, "http");
        assert!(snap.online);
        assert_eq!(snap.last_close_at, 0);
        assert_eq!((snap.today_traffic_in, snap.today_traffic_out), (0, 0));
        assert!(snap
            .history
            .iter()
            .all(|p| p.traffic_in == 0 && p.traffic_out == 0));
    }

    #[test]
    fn prune_offline_proxies_counts_only_offline_and_keeps_active() {
        let metrics = Metrics::new();
        metrics.note_proxy_started("online", "tcp", "u", "c");
        metrics.note_proxy_started("offline", "tcp", "u", "c");
        metrics.note_proxy_closed("offline");
        let active: HashSet<String> = ["online".to_string()].into_iter().collect();
        assert_eq!(metrics.prune_offline_proxies(&active), (1, 2));
        let snap = metrics.official_proxy_stats();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].name, "online");
        assert_eq!(metrics.prune_offline_proxies(&active), (0, 1));
    }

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

    // ------------------------------------------------------------------
    // Go runtime / process / promhttp 兼容指标
    // ------------------------------------------------------------------
    //
    // 期望的 HELP / TYPE 逐字来自官方 frps v0.72.1
    // （client_golang v1.25.0 默认 registry）在 Windows 上的实测 `/metrics`
    // 输出；Linux 额外多出 process_virtual_memory_max_bytes 与两个网络族。

    const EXPECTED_GO_FAMILIES: &[(&str, &str, &str)] = &[
        ("go_gc_duration_seconds", "summary", "A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles."),
        ("go_gc_gogc_percent", "gauge", "Heap size target percentage configured by the user, otherwise 100. This value is set by the GOGC environment variable, and the runtime/debug.SetGCPercent function. Sourced from /gc/gogc:percent."),
        ("go_gc_gomemlimit_bytes", "gauge", "Go runtime memory limit configured by the user, otherwise math.MaxInt64. This value is set by the GOMEMLIMIT environment variable, and the runtime/debug.SetMemoryLimit function. Sourced from /gc/gomemlimit:bytes."),
        ("go_goroutines", "gauge", "Number of goroutines that currently exist."),
        ("go_info", "gauge", "Information about the Go environment."),
        ("go_memstats_alloc_bytes", "gauge", "Number of bytes allocated in heap and currently in use. Equals to /memory/classes/heap/objects:bytes."),
        ("go_memstats_alloc_bytes_total", "counter", "Total number of bytes allocated in heap until now, even if released already. Equals to /gc/heap/allocs:bytes."),
        ("go_memstats_buck_hash_sys_bytes", "gauge", "Number of bytes used by the profiling bucket hash table. Equals to /memory/classes/profiling/buckets:bytes."),
        ("go_memstats_frees_total", "counter", "Total number of heap objects frees. Equals to /gc/heap/frees:objects + /gc/heap/tiny/allocs:objects."),
        ("go_memstats_gc_sys_bytes", "gauge", "Number of bytes used for garbage collection system metadata. Equals to /memory/classes/metadata/other:bytes."),
        ("go_memstats_heap_alloc_bytes", "gauge", "Number of heap bytes allocated and currently in use, same as go_memstats_alloc_bytes. Equals to /memory/classes/heap/objects:bytes."),
        ("go_memstats_heap_idle_bytes", "gauge", "Number of heap bytes waiting to be used. Equals to /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
        ("go_memstats_heap_inuse_bytes", "gauge", "Number of heap bytes that are in use. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes"),
        ("go_memstats_heap_objects", "gauge", "Number of currently allocated objects. Equals to /gc/heap/objects:objects."),
        ("go_memstats_heap_released_bytes", "gauge", "Number of heap bytes released to OS. Equals to /memory/classes/heap/released:bytes."),
        ("go_memstats_heap_sys_bytes", "gauge", "Number of heap bytes obtained from system. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes + /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
        ("go_memstats_last_gc_time_seconds", "gauge", "Number of seconds since 1970 of last garbage collection."),
        ("go_memstats_mallocs_total", "counter", "Total number of heap objects allocated, both live and gc-ed. Semantically a counter version for go_memstats_heap_objects gauge. Equals to /gc/heap/allocs:objects + /gc/heap/tiny/allocs:objects."),
        ("go_memstats_mcache_inuse_bytes", "gauge", "Number of bytes in use by mcache structures. Equals to /memory/classes/metadata/mcache/inuse:bytes."),
        ("go_memstats_mcache_sys_bytes", "gauge", "Number of bytes used for mcache structures obtained from system. Equals to /memory/classes/metadata/mcache/inuse:bytes + /memory/classes/metadata/mcache/free:bytes."),
        ("go_memstats_mspan_inuse_bytes", "gauge", "Number of bytes in use by mspan structures. Equals to /memory/classes/metadata/mspan/inuse:bytes."),
        ("go_memstats_mspan_sys_bytes", "gauge", "Number of bytes used for mspan structures obtained from system. Equals to /memory/classes/metadata/mspan/inuse:bytes + /memory/classes/metadata/mspan/free:bytes."),
        ("go_memstats_next_gc_bytes", "gauge", "Number of heap bytes when next garbage collection will take place. Equals to /gc/heap/goal:bytes."),
        ("go_memstats_other_sys_bytes", "gauge", "Number of bytes used for other system allocations. Equals to /memory/classes/other:bytes."),
        ("go_memstats_stack_inuse_bytes", "gauge", "Number of bytes obtained from system for stack allocator in non-CGO environments. Equals to /memory/classes/heap/stacks:bytes."),
        ("go_memstats_stack_sys_bytes", "gauge", "Number of bytes obtained from system for stack allocator. Equals to /memory/classes/heap/stacks:bytes + /memory/classes/os-stacks:bytes."),
        ("go_memstats_sys_bytes", "gauge", "Number of bytes obtained from system. Equals to /memory/classes/total:byte."),
        ("go_sched_gomaxprocs_threads", "gauge", "The current runtime.GOMAXPROCS setting, or the number of operating system threads that can execute user-level Go code simultaneously. Sourced from /sched/gomaxprocs:threads."),
        ("go_threads", "gauge", "Number of OS threads created."),
    ];

    const EXPECTED_PROMHTTP_FAMILIES: &[(&str, &str, &str)] = &[
        (
            "promhttp_metric_handler_requests_in_flight",
            "gauge",
            "Current number of scrapes being served.",
        ),
        (
            "promhttp_metric_handler_requests_total",
            "counter",
            "Total number of scrapes by HTTP status code.",
        ),
    ];

    /// 进程族：Linux / Windows 实际能采集到的六族。
    const EXPECTED_PROCESS_FAMILIES: &[(&str, &str, &str)] = &[
        (
            "process_cpu_seconds_total",
            "counter",
            "Total user and system CPU time spent in seconds.",
        ),
        (
            "process_max_fds",
            "gauge",
            "Maximum number of open file descriptors.",
        ),
        (
            "process_open_fds",
            "gauge",
            "Number of open file descriptors.",
        ),
        (
            "process_resident_memory_bytes",
            "gauge",
            "Resident memory size in bytes.",
        ),
        (
            "process_start_time_seconds",
            "gauge",
            "Start time of the process since unix epoch in seconds.",
        ),
        (
            "process_virtual_memory_bytes",
            "gauge",
            "Virtual memory size in bytes.",
        ),
    ];

    /// 只有 Linux（procfs）能采集到的进程族。
    const EXPECTED_LINUX_PROCESS_FAMILIES: &[(&str, &str, &str)] = &[
        (
            "process_network_receive_bytes_total",
            "counter",
            "Number of bytes received by the process over the network.",
        ),
        (
            "process_network_transmit_bytes_total",
            "counter",
            "Number of bytes sent by the process over the network.",
        ),
        (
            "process_virtual_memory_max_bytes",
            "gauge",
            "Maximum amount of virtual memory available in bytes.",
        ),
    ];

    fn assert_family_headers(out: &str, families: &[(&str, &str, &str)]) {
        for (name, kind, help) in families {
            assert!(
                out.contains(&format!("# HELP {name} {help}\n")),
                "缺官方 HELP：{name}\n{out}"
            );
            assert!(
                out.contains(&format!("# TYPE {name} {kind}\n")),
                "缺官方 TYPE：{name} ({kind})\n{out}"
            );
        }
    }

    /// 通用 exposition 自检：每条样本所属 family 都恰好声明一次 HELP/TYPE，
    /// 所有样本值都是有限数字，summary 的 `_sum` / `_count` 归到基础 family。
    fn assert_prometheus_exposition_well_formed(out: &str) {
        use std::collections::{HashMap, HashSet};

        let mut declared: HashMap<&str, &str> = HashMap::new();
        let mut helped: HashSet<&str> = HashSet::new();
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut parts = rest.split_whitespace();
                let name = parts.next().expect("TYPE 行缺 family 名");
                let kind = parts.next().expect("TYPE 行缺类型");
                assert!(
                    matches!(
                        kind,
                        "counter" | "gauge" | "summary" | "histogram" | "untyped"
                    ),
                    "未知 metric 类型 {kind}：{line}"
                );
                assert!(declared.insert(name, kind).is_none(), "TYPE 重复：{name}");
            } else if let Some(rest) = line.strip_prefix("# HELP ") {
                let name = rest.split_whitespace().next().expect("HELP 行缺 family 名");
                assert!(helped.insert(name), "HELP 重复：{name}");
            }
        }
        assert_eq!(
            declared.len(),
            helped.len(),
            "HELP 与 TYPE 声明的 family 数量不一致"
        );
        for name in declared.keys() {
            assert!(helped.contains(name), "有 TYPE 但缺 HELP：{name}");
        }
        for line in out.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (sample, raw_value) = line.rsplit_once(' ').expect("样本行缺空格");
            let family = sample.split('{').next().expect("样本缺 family 名");
            let base = family
                .strip_suffix("_sum")
                .or_else(|| family.strip_suffix("_count"))
                .unwrap_or(family);
            assert!(
                declared.contains_key(base),
                "样本没有 HELP/TYPE 声明：{sample}"
            );
            let value: f64 = raw_value
                .parse()
                .unwrap_or_else(|_| panic!("样本值不是数字：{line}"));
            assert!(value.is_finite(), "样本值不是有限数：{line}");
        }
    }

    fn runtime_stats_fixture() -> RuntimeStats {
        RuntimeStats {
            goroutines: 42,
            threads: 7,
            max_procs: 4,
            start_time_seconds: Some(1_700_000_123),
            cpu_time_nanos: Some(1_500_000_000),
            open_fds: Some(12),
            max_fds: Some(65_536),
            resident_memory_bytes: Some(10 * 1024 * 1024),
            virtual_memory_bytes: Some(64 * 1024 * 1024),
            virtual_memory_max_bytes: Some(128 * 1024 * 1024),
            network_receive_bytes: Some(111),
            network_transmit_bytes: Some(222),
            alloc_bytes: 4096,
            alloc_bytes_total: 8192,
            mallocs_total: 10,
            frees_total: 6,
        }
    }

    /// 官方 v0.72.1 `/metrics` 里的 go_* / process_* / promhttp_* 族在 NFRP
    /// 输出中都存在，名称、HELP、TYPE 与 client_golang v1.25.0 一致；
    /// `nfrp_*` / `frp_server_*` 旧指标一个不少且不被 namespace 串改。
    #[test]
    fn go_process_and_promhttp_families_use_official_names_help_and_types() {
        let out = encode_prometheus(&snap_with(11), "nfrp");
        assert_family_headers(&out, EXPECTED_GO_FAMILIES);
        assert_family_headers(&out, EXPECTED_PROMHTTP_FAMILIES);
        #[cfg(any(target_os = "linux", windows))]
        assert_family_headers(&out, EXPECTED_PROCESS_FAMILIES);
        #[cfg(target_os = "linux")]
        assert_family_headers(&out, EXPECTED_LINUX_PROCESS_FAMILIES);
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            // 其它平台只有 start_time 兜底，其余 process_* 不应凭空输出 0。
            assert!(out.contains("# HELP process_start_time_seconds "), "{out}");
            assert!(
                out.contains("# TYPE process_start_time_seconds gauge"),
                "{out}"
            );
            assert!(!out.contains("process_resident_memory_bytes"), "{out}");
            assert!(!out.contains("process_cpu_seconds_total"), "{out}");
        }
        assert_prometheus_exposition_well_formed(&out);

        let version = concat!("rust-nfrp-", env!("CARGO_PKG_VERSION"));
        assert!(
            out.contains(&format!("go_info{{version=\"{version}\"}} 1\n")),
            "go_info 的版本 label 应为 rust-nfrp 版本：\n{out}"
        );
        for quantile in ["0", "0.25", "0.5", "0.75", "1"] {
            assert!(
                out.contains(&format!(
                    "go_gc_duration_seconds{{quantile=\"{quantile}\"}} 0\n"
                )),
                "go_gc_duration_seconds 缺 quantile={quantile}：\n{out}"
            );
        }
        assert!(out.contains("go_gc_duration_seconds_sum 0\n"));
        assert!(out.contains("go_gc_duration_seconds_count 0\n"));
        assert!(out.contains("promhttp_metric_handler_requests_total{code=\"200\"} "));
        assert!(out.contains("promhttp_metric_handler_requests_total{code=\"500\"} 0\n"));
        assert!(out.contains("promhttp_metric_handler_requests_total{code=\"503\"} 0\n"));

        // 运行时族使用官方固定名，不跟 `nfrp_` namespace 走。
        assert!(!out.contains("nfrp_go_"), "{out}");
        assert!(!out.contains("nfrp_process_"), "{out}");
        assert!(!out.contains("nfrp_promhttp_"), "{out}");
        // 既有业务指标保留。
        assert!(out.contains("nfrp_clients_active 11\n"), "{out}");
        assert!(out.contains("frp_server_client_counts 11\n"), "{out}");
    }

    /// 用确定性的样本值验证每个族的数值格式与「拿不到就整族省略」的语义；
    /// 同时覆盖 summary / seconds 小数 / u64 边界格式。
    #[test]
    fn runtime_stats_encoding_formats_values_and_omits_unavailable_families() {
        let stats = runtime_stats_fixture();
        let mut out = String::new();
        encode_runtime_metrics(&mut out, &stats, 1);
        assert_prometheus_exposition_well_formed(&out);
        assert_family_headers(&out, EXPECTED_GO_FAMILIES);
        assert_family_headers(&out, EXPECTED_PROCESS_FAMILIES);
        assert_family_headers(&out, EXPECTED_LINUX_PROCESS_FAMILIES);
        assert_family_headers(&out, EXPECTED_PROMHTTP_FAMILIES);

        for expected in [
            "go_goroutines 42\n",
            "go_threads 7\n",
            "go_sched_gomaxprocs_threads 4\n",
            "go_gc_gogc_percent 100\n",
            "go_gc_gomemlimit_bytes 9223372036854775807\n",
            "go_memstats_alloc_bytes 4096\n",
            "go_memstats_alloc_bytes_total 8192\n",
            "go_memstats_heap_alloc_bytes 4096\n",
            "go_memstats_heap_inuse_bytes 4096\n",
            "go_memstats_heap_objects 4\n",
            "go_memstats_heap_idle_bytes 67104768\n",
            "go_memstats_heap_sys_bytes 67108864\n",
            "go_memstats_sys_bytes 67108864\n",
            "go_memstats_mallocs_total 10\n",
            "go_memstats_frees_total 6\n",
            "go_memstats_last_gc_time_seconds 0\n",
            "go_memstats_next_gc_bytes 0\n",
            "process_cpu_seconds_total 1.5\n",
            "process_max_fds 65536\n",
            "process_open_fds 12\n",
            "process_resident_memory_bytes 10485760\n",
            "process_start_time_seconds 1700000123\n",
            "process_virtual_memory_bytes 67108864\n",
            "process_virtual_memory_max_bytes 134217728\n",
            "process_network_receive_bytes_total 111\n",
            "process_network_transmit_bytes_total 222\n",
            "promhttp_metric_handler_requests_in_flight 1\n",
        ] {
            assert!(out.contains(expected), "缺样本 {expected:?}：\n{out}");
        }
        // Go 内部结构没有对应物 → 固定 0，而不是省略。
        for zero in [
            "go_memstats_buck_hash_sys_bytes 0\n",
            "go_memstats_gc_sys_bytes 0\n",
            "go_memstats_mcache_inuse_bytes 0\n",
            "go_memstats_mcache_sys_bytes 0\n",
            "go_memstats_mspan_inuse_bytes 0\n",
            "go_memstats_mspan_sys_bytes 0\n",
            "go_memstats_other_sys_bytes 0\n",
            "go_memstats_stack_inuse_bytes 0\n",
            "go_memstats_stack_sys_bytes 0\n",
        ] {
            assert!(out.contains(zero), "缺零值占位 {zero:?}：\n{out}");
        }

        // 除 start_time 外没有任何 process_* 的输入：只输出 start_time 兜底，
        // 其余进程族必须整体缺席（不能输出假 0 误导 dashboard）。
        let minimal = RuntimeStats {
            goroutines: 3,
            threads: 2,
            max_procs: 1,
            start_time_seconds: Some(1_700_000_000),
            ..RuntimeStats::default()
        };
        let mut minimal_out = String::new();
        encode_runtime_metrics(&mut minimal_out, &minimal, 1);
        assert_prometheus_exposition_well_formed(&minimal_out);
        assert!(minimal_out.contains("go_goroutines 3\n"));
        assert!(minimal_out.contains("go_threads 2\n"));
        assert!(minimal_out.contains("process_start_time_seconds 1700000000\n"));
        for absent in [
            "process_cpu_seconds_total",
            "process_max_fds",
            "process_open_fds",
            "process_resident_memory_bytes",
            "process_virtual_memory_bytes",
            "process_virtual_memory_max_bytes",
            "process_network_receive_bytes_total",
            "process_network_transmit_bytes_total",
        ] {
            assert!(
                !minimal_out.contains(absent),
                "缺数据的 {absent} 不应输出：\n{minimal_out}"
            );
        }
        assert!(minimal_out.contains("go_memstats_alloc_bytes 0\n"));
    }

    #[test]
    fn format_seconds_from_nanos_keeps_decimal_precision() {
        assert_eq!(format_seconds_from_nanos(0), "0");
        assert_eq!(format_seconds_from_nanos(1), "0.000000001");
        assert_eq!(format_seconds_from_nanos(1_500_000_000), "1.5");
        assert_eq!(format_seconds_from_nanos(125_000_000), "0.125");
        assert_eq!(format_seconds_from_nanos(2_000_000_000), "2");
    }

    /// 当前平台的采集器必须返回「真实可 sanity 检查」的值，并按平台差异
    /// 保留或省略族；分配器计数只增、且 `_total >= allocated`。
    #[test]
    fn runtime_stats_collector_reports_platform_values() {
        let before_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("系统时间应晚于 1970")
            .as_secs();
        let stats = collect_runtime_stats(before_unix);
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("系统时间应晚于 1970")
            .as_secs();

        assert!(stats.goroutines >= 1, "{stats:?}");
        assert!(stats.threads >= 1, "{stats:?}");
        assert!(stats.max_procs >= 1, "{stats:?}");
        assert!(stats.goroutines >= stats.threads, "{stats:?}");
        let start = stats
            .start_time_seconds
            .expect("start_time 应有 OS 值或 Registry 兜底");
        assert!(
            start > 0 && start <= now_unix.saturating_add(5),
            "{stats:?}"
        );
        assert!(
            now_unix.saturating_sub(start) < 86_400,
            "进程启动时间不应早于一天前：start={start} now={now_unix}"
        );
        assert!(
            stats.alloc_bytes_total >= stats.alloc_bytes,
            "累计分配应 >= 当前存活分配：{stats:?}"
        );
        assert!(
            stats.mallocs_total >= stats.frees_total,
            "malloc 次数应 >= free 次数：{stats:?}"
        );

        #[cfg(any(target_os = "linux", windows))]
        {
            assert!(stats.cpu_time_nanos.is_some(), "{stats:?}");
            assert!(stats.resident_memory_bytes.unwrap() > 0, "{stats:?}");
            assert!(stats.virtual_memory_bytes.unwrap() > 0, "{stats:?}");
            assert!(
                stats.open_fds.unwrap() > 0,
                "至少应能扫到自身 fd / 句柄：{stats:?}"
            );
            assert!(stats.max_fds.unwrap() > 0, "{stats:?}");
        }
        #[cfg(target_os = "linux")]
        {
            assert!(stats.virtual_memory_max_bytes.is_some(), "{stats:?}");
            assert!(stats.network_receive_bytes.is_some(), "{stats:?}");
            assert!(stats.network_transmit_bytes.is_some(), "{stats:?}");
        }
        #[cfg(windows)]
        {
            // 与 client_golang 的 Windows Process collector 对齐。
            assert_eq!(stats.max_fds, Some(16 * 1024 * 1024));
            assert_eq!(stats.virtual_memory_max_bytes, None);
            assert_eq!(stats.network_receive_bytes, None);
            assert_eq!(stats.network_transmit_bytes, None);
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            assert!(stats.cpu_time_nanos.is_none(), "{stats:?}");
            assert!(stats.resident_memory_bytes.is_none(), "{stats:?}");
        }

        let later = collect_runtime_stats(before_unix);
        assert!(later.alloc_bytes_total >= stats.alloc_bytes_total);
        assert!(later.mallocs_total >= stats.mallocs_total);
        assert!(later.frees_total >= stats.frees_total);
    }

    /// 计数分配器确实接入全局 allocator：分配会让 mallocs/total 增长，
    /// 释放会让 frees 增长；不是装饰性的假计数。
    #[test]
    fn counting_allocator_tracks_real_allocations() {
        let before = allocator::snapshot();
        let buffer = vec![0x5a_u8; 64 * 1024];
        let during = allocator::snapshot();
        assert!(
            during.allocated_total >= before.allocated_total + 64 * 1024,
            "64 KiB 分配应计入累计分配：before={before:?} during={during:?}"
        );
        assert!(
            during.mallocs > before.mallocs,
            "分配应计入 mallocs：before={before:?} during={during:?}"
        );
        drop(buffer);
        let after = allocator::snapshot();
        assert!(
            after.frees > during.frees,
            "释放应计入 frees：during={during:?} after={after:?}"
        );
    }

    /// 没有 Tokio runtime 时 `go_goroutines` 退化为 OS 线程数。
    #[test]
    fn go_goroutines_falls_back_to_threads_outside_tokio_runtime() {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "普通 #[test] 线程不应处于 Tokio runtime 中"
        );
        let stats = collect_runtime_stats(1);
        assert_eq!(stats.goroutines, stats.threads, "{stats:?}");
    }

    /// Tokio runtime 内：`go_goroutines` 必须把存活的 spawned task 计入，
    /// 否则仪表盘在代理连接多时看不到任务增长。
    #[test]
    fn go_goroutines_counts_alive_tokio_tasks_inside_runtime() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("创建 current-thread Tokio runtime");
        runtime.block_on(async {
            let before = collect_runtime_stats(1);
            let tasks: Vec<_> = (0..3)
                .map(|_| tokio::spawn(std::future::pending::<()>()))
                .collect();
            tokio::task::yield_now().await;
            let with_tasks = collect_runtime_stats(1);
            // 进程线程数是全进程共享的（并行跑其它测试时会波动），所以比较
            // 「goroutines - threads」这个任务部分，而不是跨调用的绝对值。
            let before_tasks = before.goroutines.saturating_sub(before.threads);
            let with_tasks_only = with_tasks.goroutines.saturating_sub(with_tasks.threads);
            assert!(
                with_tasks_only >= before_tasks + 3,
                "3 个存活任务应计入 go_goroutines：before={before:?} with_tasks={with_tasks:?}"
            );
            assert!(with_tasks.threads >= 1, "{with_tasks:?}");
            for task in tasks {
                task.abort();
            }
        });
    }

    /// promhttp 自监控：每次 encode 都让 200 计数加一（在响应完成后），
    /// 抓取中的 in-flight 至少为 1，500 / 503 始终为 0。
    #[test]
    fn promhttp_counters_track_scrapes_and_in_flight() {
        fn read_counter(out: &str, prefix: &str) -> u64 {
            out.lines()
                .find_map(|line| line.strip_prefix(prefix))
                .map(|value| {
                    value
                        .trim()
                        .parse::<u64>()
                        .unwrap_or_else(|_| panic!("{prefix} 不是整数：{value}"))
                })
                .unwrap_or_else(|| panic!("缺样本 {prefix}：\n{out}"))
        }

        let first = encode_prometheus(&Snapshot::default(), "nfrp");
        let first_200 = read_counter(
            &first,
            "promhttp_metric_handler_requests_total{code=\"200\"} ",
        );
        assert!(read_counter(&first, "promhttp_metric_handler_requests_in_flight ") >= 1);
        assert!(first.contains("promhttp_metric_handler_requests_total{code=\"500\"} 0\n"));
        assert!(first.contains("promhttp_metric_handler_requests_total{code=\"503\"} 0\n"));

        let second = encode_prometheus(&Snapshot::default(), "nfrp");
        let second_200 = read_counter(
            &second,
            "promhttp_metric_handler_requests_total{code=\"200\"} ",
        );
        assert!(
            second_200 > first_200,
            "上一次成功抓取应在下一次输出中计入 200 计数：first={first_200} second={second_200}"
        );
        assert!(read_counter(&second, "promhttp_metric_handler_requests_in_flight ") >= 1);
    }

    /// Round 28：`lastStartTime` / 流量分桶用服务器本地日历日，不是 UTC。
    /// 用固定偏移验证跨日边界（东八区 00:00–08:00 对应 UTC 前一天）。
    #[test]
    fn local_day_boundary_uses_offset_not_utc() {
        let ts = chrono::DateTime::parse_from_rfc3339("2026-12-18T16:30:00Z")
            .expect("合法时间")
            .timestamp();
        let east8 = local_day_for_offset(ts, 8 * 3600);
        assert_eq!(local_date_string_for_day(east8), "2026-12-19");
        assert_eq!(
            local_date_string_for_day(local_day_for_offset(ts, 0)),
            "2026-12-18"
        );
        // 本地 00:00:00 已属于新的一天；前一秒仍属旧的一天。
        let midnight = chrono::DateTime::parse_from_rfc3339("2026-12-18T16:00:00Z")
            .expect("合法时间")
            .timestamp();
        assert_eq!(
            local_date_string_for_day(local_day_for_offset(midnight, 8 * 3600)),
            "2026-12-19"
        );
        assert_eq!(
            local_date_string_for_day(local_day_for_offset(midnight - 1, 8 * 3600)),
            "2026-12-18"
        );
        // 负偏移（西五区）同样按本地日分桶。
        let west5 = local_day_for_offset(ts, -5 * 3600);
        assert_eq!(local_date_string_for_day(west5), "2026-12-18");

        // v1 时间串是本地 `MM-DD HH:MM:SS`（14 字符）。
        let s = local_time_string(ts);
        assert_eq!(s.len(), 14);
        assert_eq!(&s[2..3], "-");
        assert_eq!(&s[5..6], " ");
        assert_eq!(&s[8..9], ":");
        // 与 chrono 的本地格式化一致（宿主时区不同也成立）。
        use chrono::TimeZone;
        let expected = chrono::Local
            .timestamp_opt(ts, 0)
            .earliest()
            .expect("本地时间")
            .format("%m-%d %H:%M:%S")
            .to_string();
        assert_eq!(s, expected);
    }

    /// Round 28：`NewProxy` 时就应创建零值 Gauge 序列（官方 GaugeVec `Inc()`
    /// 建 label），即使两次抓取之间代理就下线；prune 只清 mem 统计，不能删
    /// Prometheus 的 label 序列。类型 key 也随 `ProxyTypeCounts` 永久保留。
    #[test]
    fn proxy_started_creates_zero_series_and_prune_keeps_them() {
        let reg = Registry::new();
        reg.metrics().note_proxy_started("p", "tcp", "u", "c");
        assert!(reg.metrics().seen_proxy_types().contains("tcp"));
        let snap = reg.snapshot();
        assert!(
            snap.proxy_series
                .iter()
                .any(|s| s.name == "p" && s.proxy_type == "tcp"),
            "note_proxy_started 应立即建零值序列：{snap:?}"
        );
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_proxy_counts{type=\"tcp\"} 0\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"p\",type=\"tcp\"} 0\n"),
            "{out}"
        );

        reg.metrics().note_proxy_closed("p");
        let active: HashSet<String> = HashSet::new();
        assert_eq!(reg.metrics().prune_offline_proxies(&active), (1, 1));
        assert!(reg.metrics().seen_proxy_types().contains("tcp"));
        let snap = reg.snapshot();
        assert!(
            snap.proxy_series
                .iter()
                .any(|s| s.name == "p" && s.proxy_type == "tcp"),
            "prune 后零值序列应保留：{snap:?}"
        );
        let out = encode_prometheus(&snap, "nfrp");
        assert!(
            out.contains("frp_server_proxy_counts{type=\"tcp\"} 0\n"),
            "{out}"
        );
        assert!(
            out.contains("frp_server_proxy_counts_detailed{name=\"p\",type=\"tcp\"} 0\n"),
            "{out}"
        );
    }
}
