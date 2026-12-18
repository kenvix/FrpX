//! 官方 frp ≥0.52 的 xtcp `NatHole` 控制器（服务端侧）。
//!
//! 这里不是 NFrp 自己那套“UDP HELLO + 服务端回 PEER”的牵线协议，而是
//! 官方 frpc 使用的控制连接消息流：
//!
//! ```text
//! visitor --NatHoleVisitor--------> frps
//! frps --- StartWorkConn --------> provider
//! frps --- NatHoleSid -----------> provider（在刚拿到的工作连接上）
//! provider --NatHoleClient--------> frps
//! visitor <--NatHoleResp---------- frps --NatHoleResp--> provider
//! ```
//!
//! 注意 `NatHoleSid` 必须走**工作连接**，不是控制连接。官方 frpc 的
//! xtcp 代理在 `InWorkConn()` 里读这条消息，控制连接上只有 `NatHoleClient`
//! 和 `NatHoleResp`。
//!
//! 双方拿到 `NatHoleResp` 后，各自在本地 UDP socket 上按
//! `detect_behavior` 发/收探测包，真正的打洞数据不经过 frps。
//!
//! # 覆盖范围
//!
//! 已按官方 `pkg/nathole/{classify,analysis,controller}.go` 实现：
//!
//! * NAT 分类：`EasyNAT` / `HardNAT`、NoChange / IPChanged / PortChanged /
//!   BothChanged、端口差值与“规律端口变化”；
//! * 官方 mode 0~4 行为表、按历史成功率打分和成功回报；
//! * 端口预测（`portsRangeNumber` / `portsRandomNumber`）、随机监听端口
//!   （`listenRandomPorts`）、TTL、send delay、read timeout；
//! * 多个 STUN 映射地址（`candidateAddrs` 全量传给双方，由 frpc 自己探测）。
//!
//! 服务端只负责**分类和下发行为**；真正的 UDP 探测/端口扫描仍由官方 frpc
//! 在本地完成。失败时官方客户端会按 `fallbackTo = "stcp"` 回退中继。

use std::{
    collections::{hash_map::Entry, HashMap},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use nfrp_common::frp::msg::{
    FrpMessage, NatHoleClient, NatHoleDetectBehavior, NatHoleReport, NatHoleResp, NatHoleSid,
    NatHoleVisitor, PortsRange, StartWorkConn,
};
use tracing::{debug, info, warn};

use crate::{pool::ClientState, registry::Registry, visitor::VisitorEntry};

/// 等 provider 回 `NatHoleClient` 的时间，对齐官方 `NatHoleTimeout`（10 秒）。
const WAIT_CLIENT: Duration = Duration::from_secs(10);

/// 最多同时保留多少条未配对会话。每条只存几个地址字符串，但仍要防
/// 已认证客户端无限建会话；超过就把新的挡回去，让它回退中继。
const MAX_SESSIONS: usize = 2048;

struct Session {
    sid: String,
    proxy_name: String,
    visitor_client: Arc<ClientState>,
    provider_client: Arc<ClientState>,
    visitor_txn: String,
    visitor_protocol: String,
    visitor_mapped: Vec<String>,
    visitor_assisted: Vec<String>,
    /// visitor 控制连接的 peer（用于在 provider 侧写 PROXY 头 / 插件 XFF）。
    visitor_peer: SocketAddr,
    created: Instant,
}

fn sessions() -> &'static Mutex<HashMap<String, Session>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_sessions() -> std::sync::MutexGuard<'static, HashMap<String, Session>> {
    sessions().lock().unwrap_or_else(|e| e.into_inner())
}

/// 官方 `natholeAnalysisDataReserveHours` 的默认值（168 小时）。
const DEFAULT_ANALYSIS_RESERVE_HOURS: u64 = 168;
/// 分析记录上限：保留期再长也不能让内存无限增长。
/// 每条只有两三个 `String`，8192 条约几 MB，足够覆盖一台 frps 的常见规模。
const MAX_ANALYSIS_RECORDS: usize = 8192;
/// 洞记录条数上限：和 [`MAX_ANALYSIS_RECORDS`] 对齐，也给默认 168h 保留期
/// 兜底。每条 `HoleRecords` 最多 21 个 `BehaviorScore`（`Vec` 扩容后堆上
/// 最多约 1 KiB），4096 条约几 MiB；另有字节预算兜住超长 key。
const MAX_HOLE_RECORDS: usize = 4096;
/// 洞记录估算字节预算。指纹 key 来自客户端 `mapped_addrs` 的首个主机名，
/// 单条消息上限 64 KiB，光靠条数上限挡不住超长 key；超出后同样按 LRU 淘汰。
const MAX_HOLE_RECORDS_BYTES: usize = 8 * 1024 * 1024;
/// `hole_records` 周期清理间隔：访问路径按这个间隔惰性扫表，后台任务也按
/// 同一间隔主动清理，避免完全没有新握手时过期记录一直滞留。
const HOLE_RECORDS_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct AnalysisRecord {
    last_seen: Instant,
    attempts: u64,
    successes: u64,
}

fn analysis() -> &'static Mutex<HashMap<String, AnalysisRecord>> {
    static ANALYSIS: OnceLock<Mutex<HashMap<String, AnalysisRecord>>> = OnceLock::new();
    ANALYSIS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn analysis_reserve() -> &'static Mutex<Duration> {
    static RESERVE: OnceLock<Mutex<Duration>> = OnceLock::new();
    RESERVE.get_or_init(|| Mutex::new(Duration::from_secs(DEFAULT_ANALYSIS_RESERVE_HOURS * 3600)))
}

/// 安装官方 `natholeAnalysisDataReserveHours`。
///
/// 0 按官方语义处理为“不保留历史记录”（配置仍合法；不把 0 当 168，
/// 否则用户明确写 0 想关掉分析缓存却关不掉）。
pub fn configure_analysis_reserve(hours: u64) {
    let secs = hours.saturating_mul(3600);
    *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner()) = Duration::from_secs(secs);
    {
        let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
        // 保留期变了：别沿用旧窗口下“刚清理过”的时间闸门，下一次访问 /
        // 后台清理立即按新窗口扫一遍。
        cache.last_prune = None;
        if hours == 0 {
            cache.clear();
        }
    }
    if hours == 0 {
        analysis().lock().unwrap_or_else(|e| e.into_inner()).clear();
        report_infos()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
    // 在 `serve_with` 的 async 上下文里第一次调用时启动后台周期清理；
    // 单测 / 无 Tokio 运行时的调用方仍由访问路径的 `maybe_prune` 兜底。
    spawn_hole_record_pruner();
}

fn analysis_key(visitor: &ClientState, provider: &ClientState, proxy: &str) -> String {
    format!("{}|{}|{}", visitor.peer_ip(), provider.peer_ip(), proxy)
}

/// 记录一次尝试，并按保留期清理过期项。
fn record_analysis(key: &str, success: bool) {
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    let mut g = analysis().lock().unwrap_or_else(|e| e.into_inner());
    if reserve.is_zero() {
        g.clear();
        return;
    }
    g.retain(|_, r| r.last_seen.elapsed() < reserve);
    let entry = g.entry(key.to_string()).or_insert(AnalysisRecord {
        last_seen: Instant::now(),
        attempts: 0,
        successes: 0,
    });
    entry.last_seen = Instant::now();
    entry.attempts += 1;
    if success {
        entry.successes += 1;
    }
    // 上限保护：超过后按最久未使用淘汰，保持 O(n log n) 的极低频清理。
    if g.len() > MAX_ANALYSIS_RECORDS {
        let mut items: Vec<(String, Instant)> =
            g.iter().map(|(k, r)| (k.clone(), r.last_seen)).collect();
        items.sort_by_key(|(_, at)| *at);
        for (k, _) in items.into_iter().take(g.len() - MAX_ANALYSIS_RECORDS) {
            g.remove(&k);
        }
    }
}

/// 官方 `RecommandBehavior` 的 Rust 镜像。
#[derive(Clone, Copy, Default, Debug)]
struct RecommandBehavior {
    role: &'static str,
    ttl: i64,
    send_delay_ms: i64,
    ports_range_number: i64,
    ports_random_number: i64,
    listen_random_ports: i64,
}

const fn behavior(
    role: &'static str,
    ttl: i64,
    send_delay_ms: i64,
    ports_range_number: i64,
    ports_random_number: i64,
    listen_random_ports: i64,
) -> RecommandBehavior {
    RecommandBehavior {
        role,
        ttl,
        send_delay_ms,
        ports_range_number,
        ports_random_number,
        listen_random_ports,
    }
}

const SENDER: &str = "sender";
const RECEIVER: &str = "receiver";

// 完全照抄官方 `analysis.go` 的 mode0Behaviors。
const MODE0: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 7, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 4, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 5000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 10000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 5000, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 10000, 0, 0, 0),
    ),
];

const MODE1: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
];

const MODE2: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 7, 0, 0, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 4, 0, 0, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 256),
    ),
];

const MODE3: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 7, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 4, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
];

const MODE4: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 7, 0, 2, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 4, 0, 2, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 0, 0, 2, 0, 256),
    ),
];

fn behaviors_by_mode(mode: i64) -> &'static [(RecommandBehavior, RecommandBehavior)] {
    match mode {
        1 => MODE1,
        2 => MODE2,
        3 => MODE3,
        4 => MODE4,
        _ => MODE0,
    }
}

/// 官方 `ClassifyNATFeature` 的 Rust 镜像。
#[derive(Debug, Clone, PartialEq, Eq)]
struct NatFeature {
    nat_type: &'static str,
    behavior: &'static str,
    ports_difference: i64,
    regular_ports_change: bool,
    public_network: bool,
}

fn split_host_port(addr: &str) -> Result<(String, String), String> {
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port().to_string()));
    }
    // 兼容带方括号的 IPv6 与主机名；官方位置只会拿到 IP。
    if let Some((host, port)) = addr.rsplit_once(':') {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return Ok((host.to_string(), port.to_string()));
        }
    }
    Err(format!("invalid address: {addr}"))
}

fn parse_ips(addrs: &[String]) -> Vec<String> {
    addrs
        .iter()
        .filter_map(|a| split_host_port(a).ok().map(|(ip, _)| ip))
        .collect()
}

fn classify_nat_feature(addresses: &[String], local_ips: &[String]) -> Result<NatFeature, String> {
    if addresses.len() <= 1 {
        return Err("not enough addresses".to_string());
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
            .map_err(|_| format!("invalid port in {addr}"))?;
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

fn classify_feature_count(features: &[&NatFeature]) -> (usize, usize, usize) {
    let mut easy = 0;
    let mut hard = 0;
    let mut regular = 0;
    for f in features {
        if f.nat_type == "EasyNAT" {
            easy += 1;
        } else {
            hard += 1;
            if f.regular_ports_change {
                regular += 1;
            }
        }
    }
    (easy, hard, regular)
}

#[derive(Debug, Clone)]
struct BehaviorScore {
    mode: i64,
    index: usize,
    score: i32,
}

#[derive(Debug)]
struct HoleRecords {
    scores: Vec<BehaviorScore>,
    last_update: Instant,
}

fn scores_by_mode(mode: i64, default: i32) -> Vec<BehaviorScore> {
    behaviors_by_mode(mode)
        .iter()
        .enumerate()
        .map(|(index, _)| BehaviorScore {
            mode,
            index,
            score: default,
        })
        .collect()
}

fn scores_by_mode2(mode: i64, sender_score: i32, receiver_score: i32) -> Vec<BehaviorScore> {
    behaviors_by_mode(mode)
        .iter()
        .enumerate()
        .map(|(index, (a, _))| BehaviorScore {
            mode,
            index,
            score: if a.role == SENDER {
                sender_score
            } else {
                receiver_score
            },
        })
        .collect()
}

impl HoleRecords {
    fn new(c: &NatFeature, v: &NatFeature) -> Self {
        let mut scores = Vec::new();
        let (easy, hard, regular) = classify_feature_count(&[c, v]);
        let append_mode0 = |scores: &mut Vec<BehaviorScore>| {
            if c.public_network {
                // client 是公网：让 client 当 sender 会失败，官方把 client
                // 的 sender 分数压到 0、receiver 分数设为 1。
                scores.extend(scores_by_mode2(0, 0, 1));
            } else if v.public_network {
                scores.extend(scores_by_mode2(0, 1, 0));
            } else {
                scores.extend(scores_by_mode(0, 0));
            }
        };

        if easy == 2 {
            append_mode0(&mut scores);
        } else if hard == 1 && regular == 1 {
            scores.extend(scores_by_mode(1, 0));
            scores.extend(scores_by_mode(2, 0));
            append_mode0(&mut scores);
        } else if hard == 1 && regular == 0 {
            scores.extend(scores_by_mode(2, 0));
            scores.extend(scores_by_mode(1, 0));
            append_mode0(&mut scores);
        } else if hard == 2 && regular == 2 {
            scores.extend(scores_by_mode(3, 0));
            scores.extend(scores_by_mode(4, 0));
        } else if hard == 2 && regular == 1 {
            scores.extend(scores_by_mode(4, 0));
        } else {
            scores.extend(scores_by_mode(0, 1));
            scores.extend(scores_by_mode(1, 1));
            scores.extend(scores_by_mode(3, 1));
        }
        Self {
            scores,
            last_update: Instant::now(),
        }
    }

    fn recommend(&mut self) -> (i64, usize) {
        if self.scores.is_empty() {
            return (0, 0);
        }
        // 官方 `slices.MaxFunc` 在并列时保留**第一个**，Rust 的 max_by_key
        // 会保留最后一个，因此这里手写循环。
        let mut best = 0usize;
        for i in 1..self.scores.len() {
            if self.scores[i].score > self.scores[best].score {
                best = i;
            }
        }
        let mode = self.scores[best].mode;
        let index = self.scores[best].index;
        self.scores[best].score -= 1;
        self.last_update = Instant::now();
        (mode, index)
    }

    fn report_success(&mut self, mode: i64, index: usize) {
        self.last_update = Instant::now();
        if let Some(s) = self
            .scores
            .iter_mut()
            .find(|s| s.mode == mode && s.index == index)
        {
            s.score = (s.score + 2).min(10);
        }
    }
}

/// 有界的官方 `hole_records` 缓存。
///
/// * 条数受 [`MAX_HOLE_RECORDS`] 限制、估算字节受
///   [`MAX_HOLE_RECORDS_BYTES`] 限制，超出后按 `last_update` 从旧到新淘汰
///   （刚访问的 key 不参与本次淘汰）；
/// * `natholeAnalysisDataReserveHours` 到期项由 [`Self::maybe_prune`] 按
///   [`HOLE_RECORDS_PRUNE_INTERVAL`] 的间隔清理，后台任务也会主动清理；
/// * 保留期为 0 时按官方语义“不保留历史”：整表清空，本次推荐用栈上的
///   临时 [`HoleRecords`] 计算、不写回。
struct HoleCache {
    records: HashMap<String, HoleRecords>,
    /// 按 [`hole_entry_bytes`] 估算的已保留字节数（含 key 与 HashMap 槽位）。
    bytes: usize,
    /// 最近一次按保留期清理的时间；`None` 表示下一次访问时立即清理。
    last_prune: Option<Instant>,
}

fn hole_cache() -> &'static Mutex<HoleCache> {
    static CACHE: OnceLock<Mutex<HoleCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(HoleCache {
            records: HashMap::new(),
            bytes: 0,
            last_prune: None,
        })
    })
}

/// 估算一条 `hole_records` 记录占用的字节数：key 堆内存、`String` /
/// `HoleRecords` 结构体、`scores` 堆内存，再留一点 HashMap 槽位余量。
fn hole_entry_bytes(key: &str, records: &HoleRecords) -> usize {
    key.len()
        + std::mem::size_of::<String>()
        + std::mem::size_of::<HoleRecords>()
        + records.scores.capacity() * std::mem::size_of::<BehaviorScore>()
        + 16
}

impl HoleCache {
    fn clear(&mut self) {
        self.records.clear();
        self.bytes = 0;
    }

    /// 清掉超过保留期的项（`reserve == 0` 时等价于全部清空），返回清掉的条数。
    fn prune_expired(&mut self, reserve: Duration, now: Instant) -> usize {
        if reserve.is_zero() {
            let removed = self.records.len();
            self.clear();
            return removed;
        }
        let before = self.records.len();
        let mut freed = 0usize;
        self.records.retain(|key, records| {
            if now.saturating_duration_since(records.last_update) < reserve {
                true
            } else {
                freed += hole_entry_bytes(key, records);
                false
            }
        });
        self.bytes = self.bytes.saturating_sub(freed);
        before - self.records.len()
    }

    /// 距上次清理超过 [`HOLE_RECORDS_PRUNE_INTERVAL`] 才真正扫表，避免每次
    /// 握手都 O(n) 遍历；`last_prune == None`（首次 / 保留期刚变）立即扫。
    fn maybe_prune(&mut self, reserve: Duration, now: Instant) -> usize {
        let due = self
            .last_prune
            .is_none_or(|last| now.saturating_duration_since(last) >= HOLE_RECORDS_PRUNE_INTERVAL);
        if !due {
            return 0;
        }
        let removed = self.prune_expired(reserve, now);
        self.last_prune = Some(now);
        removed
    }

    fn get_or_insert(&mut self, key: &str, c: &NatFeature, v: &NatFeature) -> &mut HoleRecords {
        match self.records.entry(key.to_string()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let records = HoleRecords::new(c, v);
                self.bytes += hole_entry_bytes(key, &records);
                entry.insert(records)
            }
        }
    }

    /// 条数 / 字节双上限：超出后按 `last_update` 从旧到新淘汰。本次刚访问的
    /// `keep` 不参与淘汰（同一时钟刻度下批量写入也能保住本次推荐用的记录）。
    fn enforce_limits(&mut self, keep: &str) {
        if self.records.len() <= MAX_HOLE_RECORDS && self.bytes <= MAX_HOLE_RECORDS_BYTES {
            return;
        }
        let mut items: Vec<(String, Instant)> = self
            .records
            .iter()
            .filter(|(key, _)| key.as_str() != keep)
            .map(|(key, records)| (key.clone(), records.last_update))
            .collect();
        items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        for (key, _) in items {
            if self.records.len() <= MAX_HOLE_RECORDS && self.bytes <= MAX_HOLE_RECORDS_BYTES {
                break;
            }
            if let Some(records) = self.records.remove(&key) {
                self.bytes = self.bytes.saturating_sub(hole_entry_bytes(&key, &records));
            }
        }
    }
}

/// 立即按当前保留期清理 `hole_records`（后台周期任务用），并刷新时间闸门。
fn prune_hole_records_now() -> usize {
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
    let removed = cache.prune_expired(reserve, now);
    cache.last_prune = Some(now);
    removed
}

/// 启动 `hole_records` 的后台周期清理任务（进程内只启动一次）。
///
/// `serve_with` 在 async 上下文里调用 `configure_analysis_reserve`，首次
/// 配对（`get_recommand_behaviors`）也会兜底调用一次；这里借当前 Tokio
/// 运行时 spawn 一个每 [`HOLE_RECORDS_PRUNE_INTERVAL`] 扫一次的任务：即使
/// 没有新握手，过期记录也会被主动清掉。单测 / 无运行时调用方没有后台
/// 任务，由访问路径上的 [`HoleCache::maybe_prune`] 兜底。
fn spawn_hole_record_pruner() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.load(Ordering::Acquire) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(HOLE_RECORDS_PRUNE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // `interval` 的第一次 tick 立即返回，先消费掉；之后每 60 秒清一次。
        ticker.tick().await;
        loop {
            ticker.tick().await;
            prune_hole_records_now();
        }
    });
}

fn fingerprint_key(
    c: &NatFeature,
    v: &NatFeature,
    c_addrs: &[String],
    v_addrs: &[String],
) -> String {
    // 官方用 MD5 拼接同样的字段；这里直接保留可读串，语义完全一致，
    // 而且不需要为一个内部缓存键额外引入 md5 依赖。
    let v_ip = parse_ips(v_addrs).into_iter().next().unwrap_or_default();
    let c_ip = parse_ips(c_addrs).into_iter().next().unwrap_or_default();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        v_ip,
        v.nat_type,
        v.behavior,
        v.regular_ports_change,
        c_ip,
        c.nat_type,
        c.behavior,
        c.regular_ports_change
    )
}

/// 用给定记录选 mode/index，并按方向交换行为。
///
/// 记录由调用方决定是否写回全局缓存：保留期为 0 时 `get_recommand_behaviors`
/// 只传一份栈上的临时 [`HoleRecords`]，不落表。
fn recommend_behavior(
    c: &NatFeature,
    records: &mut HoleRecords,
) -> (i64, usize, RecommandBehavior, RecommandBehavior) {
    let (mode, index) = records.recommend();
    let behaviors = behaviors_by_mode(mode);
    let (mut c_behavior, mut v_behavior) = behaviors
        .get(index)
        .copied()
        .unwrap_or((RecommandBehavior::default(), RecommandBehavior::default()));
    match mode {
        1 => {
            // HardNAT 永远是 sender。
            if c.nat_type == "EasyNAT" {
                std::mem::swap(&mut c_behavior, &mut v_behavior);
            }
        }
        2 => {
            // HardNAT 永远是 receiver。
            if c.nat_type == "HardNAT" {
                std::mem::swap(&mut c_behavior, &mut v_behavior);
            }
        }
        // 规律端口变化的一侧是 sender。
        4 if !c.regular_ports_change => {
            std::mem::swap(&mut c_behavior, &mut v_behavior);
        }
        4 => {}
        _ => {}
    }
    (mode, index, c_behavior, v_behavior)
}

/// 官方 `Analyzer.GetRecommandBehaviors`：选 mode/index，并按方向交换行为。
///
/// `natholeAnalysisDataReserveHours = 0` 按官方“不保留历史”处理：清空旧记录，
/// 本次推荐用一份临时记录计算、不写回。其余保留期下缓存同时受条数与估算
/// 字节预算约束，超过后按最久未更新淘汰。
fn get_recommand_behaviors(
    key: &str,
    c: &NatFeature,
    v: &NatFeature,
) -> (i64, usize, RecommandBehavior, RecommandBehavior) {
    // `serve_on` 等没经过 `configure_analysis_reserve` 的入口，也在首次配对
    // 时兜底启动后台周期清理（进程内只 spawn 一次）。
    spawn_hole_record_pruner();
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
    if reserve.is_zero() {
        cache.clear();
        cache.last_prune = Some(now);
        let mut records = HoleRecords::new(c, v);
        return recommend_behavior(c, &mut records);
    }
    cache.maybe_prune(reserve, now);
    let result = {
        let records = cache.get_or_insert(key, c, v);
        recommend_behavior(c, records)
    };
    cache.enforce_limits(key);
    result
}

fn report_success(key: &str, mode: i64, index: usize) {
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
    if reserve.is_zero() {
        cache.clear();
        cache.last_prune = Some(now);
        return;
    }
    cache.maybe_prune(reserve, now);
    if let Some(r) = cache.records.get_mut(key) {
        r.report_success(mode, index);
    }
}

/// sid -> (analysis key, mode, index)，供 `NatHoleReport` 回写成功率。
struct ReportInfo {
    key: String,
    mode: i64,
    index: usize,
    created: Instant,
}

fn report_infos() -> &'static Mutex<HashMap<String, ReportInfo>> {
    static REPORTS: OnceLock<Mutex<HashMap<String, ReportInfo>>> = OnceLock::new();
    REPORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 已下发 sid、仍在等 `NatHoleReport` 的官方打洞尝试（sid -> 创建时间）。
///
/// 与 [`report_infos`] 不同，这张表在 `start_session` 就写入：provider 在
/// 配对**失败**时也会回报 `success = false`，此时还没有分析记录，但同样
/// 是一次应当计入 `p2p_failed` 的终态。
fn pending_attempts() -> &'static Mutex<HashMap<String, Instant>> {
    static ATTEMPTS: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 等待客户端 `NatHoleReport` 的窗口，与 `report_infos` 的 60 秒一致。
const ATTEMPT_TTL: Duration = Duration::from_secs(60);
/// 首次成功回报之后，仍允许后到的失败回报把这次尝试改判为失败的窗口。
///
/// 两个客户端的终态回报都在打洞的几秒内到达；60 秒与 `report_infos` /
/// `pending_attempts` 的 TTL 一致，只需要覆盖先后到达的竞态。
const RECONCILE_TTL: Duration = Duration::from_secs(60);

fn note_pending_attempt(sid: &str) {
    let now = Instant::now();
    let mut g = pending_attempts().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, at| now.saturating_duration_since(*at) < ATTEMPT_TTL);
    g.insert(sid.to_string(), now);
}

/// 认领一个官方打洞尝试的终态；只有首次认领返回 `true`。
fn claim_pending_attempt(sid: &str) -> bool {
    let now = Instant::now();
    let mut g = pending_attempts().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, at| now.saturating_duration_since(*at) < ATTEMPT_TTL);
    g.remove(sid).is_some()
}

/// 已回报成功、仍可能被后到的失败回报改判的官方尝试（sid -> 成功回报时间）。
///
/// provider 只在 QUIC 握手 / KCP 首包之后才回报成功，但 visitor 的握手超时
/// 可能几乎同时发生：visitor 已决定回退中继并回报 `false` 时，provider 的
/// 入站 accept 可能刚好完成并先回报了 `true`。首个 `true` 先照常计成功；
/// 同一 sid 随后的 `false` 会把这次成功改判为失败（成功计数 -1、失败 +1），
/// 而不是被“已回报”丢弃。重复的 `true` / `false` 仍不重复计数。
fn provisional_successes() -> &'static Mutex<HashMap<String, Instant>> {
    static SUCCESSES: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    SUCCESSES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn note_provisional_success(sid: &str) {
    let now = Instant::now();
    let mut g = provisional_successes()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    g.retain(|_, at| now.saturating_duration_since(*at) < RECONCILE_TTL);
    g.entry(sid.to_string()).or_insert(now);
}

fn has_provisional_success(sid: &str) -> bool {
    let now = Instant::now();
    let mut g = provisional_successes()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    g.retain(|_, at| now.saturating_duration_since(*at) < RECONCILE_TTL);
    g.contains_key(sid)
}

fn take_provisional_success(sid: &str) -> bool {
    let now = Instant::now();
    let mut g = provisional_successes()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    g.retain(|_, at| now.saturating_duration_since(*at) < RECONCILE_TTL);
    g.remove(sid).is_some()
}

/// 服务端已判定该 sid 失败（超时 / 配对校验错误 / 工作连接失败）。
///
/// 只有在尝试尚未被客户端回报认领时才记一次 `p2p_failed`：随后迟到的
/// `NatHoleReport{success:false}` 会因为认领不到而不再重复计数。
fn fail_pending_attempt(registry: &Registry, sid: &str) {
    if claim_pending_attempt(sid) {
        registry.metrics().record_p2p_outcome(false);
    }
}

/// 官方 `Controller.HandleReport`：只有 `success = true` 才加分。
///
/// 每个已下发 sid 的官方或私有尝试只计一次：首次匹配的回报更新
/// `p2p_success` / `p2p_failed`，重复或过期的 `NatHoleReport` 只记 debug。
/// 官方尝试的首次成功是“暂定”的：若同一 sid 随后收到 `success = false`
/// （典型是 visitor 的 QUIC 握手超时、已回退中继），则把这次成功改判为
/// 失败——成功计数 -1、失败计数 +1——净计数仍恰好是 1。
pub fn handle_report(registry: &Registry, m: &NatHoleReport) {
    if m.sid.is_empty() {
        return;
    }
    let info = {
        let mut g = report_infos().lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, r| r.created.elapsed() < Duration::from_secs(60));
        g.remove(&m.sid)
    };
    // 先认领官方尝试；若没有，再看是不是本服务端私有牵线下发的 sid。
    // 两者都用一次性移除实现去重，所以重复回报不会重复计数。
    let official_attempt = claim_pending_attempt(&m.sid);

    // 1) 首次回报的官方尝试（配对分析记录可能因超过 60 秒已过期）。
    if info.is_some() || official_attempt {
        if let Some(info) = info {
            if m.success {
                report_success(&info.key, info.mode, info.index);
            }
            info!(
                sid = %m.sid,
                success = m.success,
                mode = info.mode,
                index = info.index,
                "官方 NatHole 打洞结果回报"
            );
        } else {
            info!(
                sid = %m.sid,
                success = m.success,
                official = official_attempt,
                "NatHole 打洞结果回报（无配对分析记录）"
            );
        }
        registry.metrics().record_p2p_outcome(m.success);
        if m.success {
            note_provisional_success(&m.sid);
        }
        return;
    }

    // 2) 首次回报是成功、后到的失败回报：把先记的成功改判为失败（只一次）。
    //    这是 provider 的入站 accept 完成与 visitor 握手超时撞在一起的竞态。
    if !m.success && take_provisional_success(&m.sid) {
        registry.metrics().reclassify_p2p_success_as_failed();
        info!(
            sid = %m.sid,
            success = false,
            "NatHole 打洞结果回报：后到的失败回报把先前的成功改判为失败（visitor 已回退中继）"
        );
        return;
    }
    if m.success && has_provisional_success(&m.sid) {
        debug!(sid = %m.sid, success = true, "NatHoleReport 对应尝试不存在或已回报");
        return;
    }

    // 3) 私有 RTNL 尝试：visitor 在连接真正建立/失败后回报一次。
    if registry.p2p().is_some_and(|hub| hub.claim_outcome(&m.sid)) {
        info!(
            sid = %m.sid,
            success = m.success,
            official = false,
            "NatHole 打洞结果回报（无配对分析记录）"
        );
        registry.metrics().record_p2p_outcome(m.success);
        return;
    }
    debug!(sid = %m.sid, success = m.success, "NatHoleReport 对应尝试不存在或已回报");
}

fn get_range_ports(addrs: &[String], difference: i64, max_number: i64) -> Vec<PortsRange> {
    if max_number <= 0 {
        return Vec::new();
    }
    let Some(addr) = addrs.last() else {
        return Vec::new();
    };
    let Ok((_, port)) = split_host_port(addr) else {
        return Vec::new();
    };
    let Ok(port) = port.parse::<i64>() else {
        return Vec::new();
    };
    vec![PortsRange {
        from: (port - difference - 5).max(port - max_number).max(1),
        to: (port + difference + 5).min(port + max_number).min(65535),
    }]
}

/// visitor 的第一条消息只是 `pre_check`：官方 frpc 用它确认
/// “provider 在不在、我这个 user 能不能访问”，此时还没有 NAT 地址。
///
/// 成功后必须回 `error` 为空的响应；失败要回明确的错误，官方客户端
/// 才会按 `fallbackTo = "stcp"` 回退。
pub fn precheck(entry: &VisitorEntry, visitor_user: &str) -> Result<(), String> {
    if !entry.check_user(visitor_user) {
        return Err(format!(
            "xtcp visitor user [{}] not allowed for [{}]",
            visitor_user, entry.proxy_name
        ));
    }
    Ok(())
}

/// 收到带 `mapped_addrs` 的官方 `NatHoleVisitor` 后开一条会话。
///
/// 调用方（[`crate::p2p::handle_nat_hole_visitor`]）已完成 provider 存在性、
/// 签名、用户白名单校验；这里只负责配对和超时。
pub fn start_session(
    registry: &Arc<Registry>,
    visitor_client: &Arc<ClientState>,
    entry: &Arc<VisitorEntry>,
    m: &NatHoleVisitor,
    visitor_peer: SocketAddr,
) -> Result<(), String> {
    if m.mapped_addrs.is_empty() {
        return Err("nat hole visitor has no mapped_addrs".to_string());
    }

    let sid = format!(
        "{}{}",
        nfrp_common::util::now_unix_secs(),
        nfrp_common::util::new_run_id()
    );
    let provider_client = entry.client.clone();
    let session = Session {
        sid: sid.clone(),
        proxy_name: entry.proxy_name.clone(),
        visitor_client: visitor_client.clone(),
        provider_client: provider_client.clone(),
        visitor_txn: m.transaction_id.clone(),
        visitor_protocol: m.protocol.clone(),
        visitor_mapped: m.mapped_addrs.clone(),
        visitor_assisted: m.assisted_addrs.clone(),
        visitor_peer,
        created: Instant::now(),
    };

    {
        let mut g = lock_sessions();
        g.retain(|_, s| s.created.elapsed() < WAIT_CLIENT);
        if g.len() >= MAX_SESSIONS {
            return Err("too many pending nat hole sessions".to_string());
        }
        g.insert(sid.clone(), session);
    }
    // 从 sid 下发这一刻起，这就算一次“已开始”的打洞尝试：之后的成功或
    // 失败回报（包括配对前就失败时 provider 发来的 success=false）都按
    // 一次性认领计数；服务端自己的超时 / 校验失败分支走 fail_pending_attempt。
    note_pending_attempt(&sid);
    // 官方 `natholeAnalysisDataReserveHours`：每次配对尝试都留一条记录，
    // 保留期到期后在下一次写入时清理。当前 mode0 不用它挑选行为，但这条
    // 数据是真实产生/过期的，不是一个只解析不生效的配置。
    record_analysis(
        &analysis_key(visitor_client, &provider_client, &entry.proxy_name),
        false,
    );

    // 官方 frps 的 xtcp 并不是把 `NatHoleClient` 发在 provider 的控制连接上，
    // 而是先向 provider 要一条工作连接，在这条连接上写 `NatHoleSid`，然后
    // provider 才用控制连接回 `NatHoleClient{sid, mapped_addrs}`。
    //
    // 先前这里直接把 `NatHoleClient` 投递到控制连接，官方 frpc 的 xtcp
    // 处理器根本不会读它（它在等 `StartWorkConn`），表现为 visitor 5 秒后
    // `context deadline exceeded`、服务端 10 秒后报“等 provider 超时”。
    // 真实 0.71 frpc e2e 暴露了这一点，因此按官方 `server/proxy/xtcp.go`
    // 的 `writeNatHoleSid` 流程补上。
    //
    // 不能在这里 await：本函数跑在 visitor 的控制连接循环里，等 provider
    // 交工作连接会一起阻塞 visitor 的响应。用独立任务做，失败就把明确错误
    // 投递回 visitor 的控制通道。
    let sid_for_work = sid.clone();
    let provider_for_work = provider_client.clone();
    let visitor_for_work = visitor_client.clone();
    let txn_for_work = m.transaction_id.clone();
    let proxy_for_work = entry.proxy_name.clone();
    let registry_for_work = registry.clone();
    tokio::spawn(async move {
        let work = provider_for_work
            .acquire_work_conn_within(Duration::from_secs(5))
            .await;
        let Some(work) = work else {
            let removed = lock_sessions().remove(&sid_for_work);
            if removed.is_some() {
                warn!(sid = %sid_for_work, "provider 未在 5 秒内交出 NatHole 工作连接");
                fail_pending_attempt(&registry_for_work, &sid_for_work);
                send_error(
                    &visitor_for_work,
                    &txn_for_work,
                    "provider did not provide a work connection for nat hole",
                );
            }
            return;
        };
        let mut work_conn = work.conn;
        // 官方 `GetWorkConnFromPool` 在拿到工作连接后**立即**写一条
        // `StartWorkConn`，frpc 的 `handleReqWorkConn` 靠它决定把这条连接
        // 交给哪个代理。直接写 `NatHoleSid` 会让 frpc 用错误的类型读
        // StartWorkConn，随后按空代理名分发失败，工作连接被丢弃。
        let err = match work_conn
            .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: proxy_for_work,
                ..Default::default()
            }))
            .await
        {
            Err(e) => Some(format!("failed to send StartWorkConn: {e:#}")),
            Ok(()) => match work_conn
                .send_msg(&FrpMessage::NatHoleSid(NatHoleSid {
                    sid: sid_for_work.clone(),
                    ..Default::default()
                }))
                .await
            {
                Err(e) => Some(format!("failed to send NatHoleSid: {e:#}")),
                Ok(()) => None,
            },
        };
        if let Some(err) = err {
            let removed = lock_sessions().remove(&sid_for_work);
            if removed.is_some() {
                warn!(sid = %sid_for_work, "向 provider 发送 NatHole 工作连接消息失败：{err}");
                fail_pending_attempt(&registry_for_work, &sid_for_work);
                send_error(&visitor_for_work, &txn_for_work, err);
            }
        }
        // 官方写完 Sid 就关闭工作连接；provider 的数据面走 UDP。
        drop(work_conn);
    });

    // 独立超时任务，只把错误投递回控制通道。
    let sid_for_timeout = sid.clone();
    let txn = m.transaction_id.clone();
    let registry_for_timeout = registry.clone();
    tokio::spawn(async move {
        tokio::time::sleep(WAIT_CLIENT).await;
        let removed = lock_sessions().remove(&sid_for_timeout);
        if let Some(s) = removed {
            warn!(
                sid = %sid_for_timeout,
                proxy = %s.proxy_name,
                "等待 provider 的 NatHoleClient 超时"
            );
            fail_pending_attempt(&registry_for_timeout, &sid_for_timeout);
            s.visitor_client
                .forward_to_client(FrpMessage::NatHoleResp(NatHoleResp {
                    transaction_id: txn,
                    error: "wait for provider NatHoleClient timeout".to_string(),
                    ..Default::default()
                }));
        }
    });

    debug!(
        %sid, proxy = %entry.proxy_name, txn = %m.transaction_id,
        "已创建官方 NatHole 会话，等待 provider 回 NatHoleClient"
    );
    Ok(())
}

/// 处理 provider 回来的 `NatHoleClient`：配对成功后分别给双方回
/// `NatHoleResp`。返回 `true` 表示确实消费了一条已知会话。
pub fn handle_client(
    registry: &Registry,
    provider_client: &Arc<ClientState>,
    m: &NatHoleClient,
) -> bool {
    if m.sid.is_empty() {
        return false;
    }

    // 先确认 sid 存在且确实是这个 provider 的会话，再摘除；否则一个
    // 认证过的其他客户端只要猜到 sid 就能把别人的会话顶掉。
    let session = {
        let mut g = lock_sessions();
        match g.get(&m.sid) {
            Some(s) if Arc::ptr_eq(&s.provider_client, provider_client) => g.remove(&m.sid),
            _ => None,
        }
    };
    let Some(s) = session else {
        return false;
    };

    if s.proxy_name != m.proxy_name {
        warn!(
            sid = %m.sid,
            expected = %s.proxy_name,
            got = %m.proxy_name,
            "NatHoleClient 的代理名不匹配，丢弃"
        );
        send_error(
            &s.visitor_client,
            &s.visitor_txn,
            "NatHoleClient proxy_name mismatch",
        );
        // 配对已经失败且不会再回 NatHoleResp：由服务端记一次失败并认领本次
        // 尝试；provider 若随后再发 success=false 的 NatHoleReport 会被去重。
        fail_pending_attempt(registry, &s.sid);
        return true;
    }

    if m.mapped_addrs.is_empty() {
        send_error(
            &s.visitor_client,
            &s.visitor_txn,
            "provider NatHoleClient has no mapped_addrs",
        );
        send_error(
            provider_client,
            &m.transaction_id,
            "provider NatHoleClient has no mapped_addrs",
        );
        fail_pending_attempt(registry, &s.sid);
        return true;
    }

    let protocol = if s.visitor_protocol.is_empty() {
        // 官方 0.71 的 visitor 会带 `quic`；没带时按官方默认走 quic。
        "quic"
    } else {
        &s.visitor_protocol
    };

    let c_feature = match classify_nat_feature(&m.mapped_addrs, &parse_ips(&m.assisted_addrs)) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("classify provider nat feature error: {e}");
            send_error(&s.visitor_client, &s.visitor_txn, msg.clone());
            send_error(provider_client, &m.transaction_id, msg);
            fail_pending_attempt(registry, &s.sid);
            return true;
        }
    };
    let v_feature = match classify_nat_feature(&s.visitor_mapped, &parse_ips(&s.visitor_assisted)) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("classify visitor nat feature error: {e}");
            send_error(&s.visitor_client, &s.visitor_txn, msg.clone());
            send_error(provider_client, &m.transaction_id, msg);
            fail_pending_attempt(registry, &s.sid);
            return true;
        }
    };

    let key = fingerprint_key(&c_feature, &v_feature, &m.mapped_addrs, &s.visitor_mapped);
    let (mode, index, c_behavior, v_behavior) =
        get_recommand_behaviors(&key, &c_feature, &v_feature);

    // 官方 `analysis()` 的 read timeout：两端最大 send delay + 5s；任一端
    // 使用随机监听端口时再留 30s 扫描窗口。
    let mut timeout_ms = c_behavior.send_delay_ms.max(v_behavior.send_delay_ms) + 5_000;
    if c_behavior.listen_random_ports > 0 || v_behavior.listen_random_ports > 0 {
        timeout_ms += 30_000;
    }

    let v_read_timeout = timeout_ms - v_behavior.send_delay_ms;
    let c_read_timeout = timeout_ms - c_behavior.send_delay_ms;
    let visitor_resp = build_response(
        &s.visitor_txn,
        &s.sid,
        protocol,
        &m.mapped_addrs,
        &m.assisted_addrs,
        detect_behavior(
            mode,
            v_behavior,
            v_read_timeout,
            c_feature.ports_difference,
            &m.mapped_addrs,
        ),
    );
    let mut provider_resp = build_response(
        &m.transaction_id,
        &s.sid,
        protocol,
        &s.visitor_mapped,
        &s.visitor_assisted,
        detect_behavior(
            mode,
            c_behavior,
            c_read_timeout,
            v_feature.ports_difference,
            &s.visitor_mapped,
        ),
    );
    // 与私有 NatHoleClient 一致：把 visitor 的真实 peer 带给 provider，供
    // PROXY 协议头 / 插件来源地址使用。官方响应里这是未知字段，会被忽略。
    provider_resp.src_addr = s.visitor_peer.ip().to_string();
    provider_resp.src_port = s.visitor_peer.port();

    {
        let mut g = report_infos().lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, r| r.created.elapsed() < Duration::from_secs(60));
        g.insert(
            s.sid.clone(),
            ReportInfo {
                key,
                mode,
                index,
                created: Instant::now(),
            },
        );
    }

    record_analysis(
        &analysis_key(&s.visitor_client, provider_client, &s.proxy_name),
        true,
    );
    info!(
        sid = %s.sid,
        proxy = %s.proxy_name,
        mode,
        index,
        provider_nat = ?c_feature,
        visitor_nat = ?v_feature,
        provider_role = c_behavior.role,
        visitor_role = v_behavior.role,
        "官方 NatHole 配对成功，已按 NAT 分类下发 mode {mode} index {index}"
    );
    s.visitor_client
        .forward_to_client(FrpMessage::NatHoleResp(visitor_resp));
    provider_client.forward_to_client(FrpMessage::NatHoleResp(provider_resp));
    true
}

fn build_response(
    transaction_id: &str,
    sid: &str,
    protocol: &str,
    candidate_addrs: &[String],
    assisted_addrs: &[String],
    detect_behavior: NatHoleDetectBehavior,
) -> NatHoleResp {
    // 官方 `newNatHoleResponse` 用 `slices.Compact` 去掉**相邻**重复地址。
    let mut candidates = candidate_addrs.to_vec();
    candidates.dedup();
    let mut assisted = assisted_addrs.to_vec();
    assisted.dedup();
    NatHoleResp {
        transaction_id: transaction_id.to_string(),
        sid: sid.to_string(),
        protocol: protocol.to_string(),
        candidate_addrs: candidates,
        assisted_addrs: assisted,
        detect_behavior,
        ..Default::default()
    }
}

fn detect_behavior(
    mode: i64,
    behavior: RecommandBehavior,
    read_timeout_ms: i64,
    ports_difference: i64,
    candidate_addrs: &[String],
) -> NatHoleDetectBehavior {
    NatHoleDetectBehavior {
        role: behavior.role.to_string(),
        mode,
        ttl: behavior.ttl,
        send_delay_ms: behavior.send_delay_ms,
        read_timeout_ms,
        candidate_ports: get_range_ports(
            candidate_addrs,
            ports_difference,
            behavior.ports_range_number,
        ),
        send_random_ports: behavior.ports_random_number,
        listen_random_ports: behavior.listen_random_ports,
    }
}

fn send_error(client: &ClientState, txn: &str, err: impl Into<String>) {
    client.forward_to_client(FrpMessage::NatHoleResp(NatHoleResp {
        transaction_id: txn.to_string(),
        error: err.into(),
        ..Default::default()
    }));
}

/// 清理会话表（测试与进程退出前用；正常超时由 spawn 的任务负责）。
#[cfg(test)]
pub(crate) fn clear_sessions() {
    lock_sessions().clear();
    pending_attempts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[cfg(test)]
pub(crate) fn clear_analysis() {
    analysis().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
pub(crate) fn analysis_snapshot() -> Vec<(String, u64, u64)> {
    analysis()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, r)| (k.clone(), r.attempts, r.successes))
        .collect()
}

/// 测试用：清空 `hole_records` 并复位周期清理闸门。
#[cfg(test)]
fn clear_hole_records() {
    let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.clear();
    cache.last_prune = None;
}

#[cfg(test)]
fn hole_records_len() -> usize {
    hole_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .records
        .len()
}

/// 测试用：按同样的字节口径移除一条 `hole_records`。
#[cfg(test)]
fn remove_hole_record(key: &str) {
    let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(records) = cache.records.remove(key) {
        cache.bytes = cache.bytes.saturating_sub(hole_entry_bytes(key, &records));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pool::{CtrlCmd, WorkItem},
        registry::{Registry, ServerLimits},
    };
    use nfrp_common::frp::{conn::FrpConn, WireVersion};
    use tokio::sync::mpsc;

    fn client(user: &str, ip: &str) -> (Arc<ClientState>, mpsc::UnboundedReceiver<CtrlCmd>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        let c = Arc::new(ClientState::new(
            "run".into(),
            "id".into(),
            user.to_string(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            ip.parse().unwrap(),
        ));
        (c, rx)
    }

    fn test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[test]
    fn 分析记录受保留期与_0_小时开关控制() {
        let _l = test_lock().blocking_lock();
        clear_analysis();
        clear_hole_records();
        configure_analysis_reserve(1);
        record_analysis("a|b|p", false);
        record_analysis("a|b|p", true);
        let snap = analysis_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].1, 2);
        assert_eq!(snap[0].2, 1);

        // 0 小时 = 不保留历史（与官方“保留 0 小时”一致），不能装作默认 168。
        configure_analysis_reserve(0);
        assert!(analysis_snapshot().is_empty());
        assert_eq!(hole_records_len(), 0);
        configure_analysis_reserve(168);
        clear_hole_records();
    }

    #[test]
    fn classify_官方三种_nat_行为() {
        let easy =
            classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1000".into()], &[]).unwrap();
        assert_eq!(easy.nat_type, "EasyNAT");
        assert_eq!(easy.behavior, "BehaviorNoChange");

        let regular =
            classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1002".into()], &[]).unwrap();
        assert_eq!(regular.nat_type, "HardNAT");
        assert_eq!(regular.behavior, "BehaviorPortChanged");
        assert_eq!(regular.ports_difference, 2);
        assert!(regular.regular_ports_change);

        let both =
            classify_nat_feature(&["1.2.3.4:1000".into(), "5.6.7.8:1200".into()], &[]).unwrap();
        assert_eq!(both.nat_type, "HardNAT");
        assert_eq!(both.behavior, "BehaviorBothChanged");
        assert!(!both.regular_ports_change);

        let public = classify_nat_feature(
            &["127.0.0.1:1000".into(), "127.0.0.1:1000".into()],
            &["127.0.0.1".into()],
        )
        .unwrap();
        assert!(public.public_network);
        assert_eq!(public.nat_type, "EasyNAT");
        assert!(classify_nat_feature(&["1.2.3.4:1".into()], &[]).is_err());
    }

    #[test]
    fn mode_选择与端口预测范围() {
        let _l = test_lock().blocking_lock();
        configure_analysis_reserve(168);
        clear_hole_records();
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
        let (mode, index, cb, vb) = get_recommand_behaviors("t-hard-easy", &c, &v);
        assert_eq!((mode, index), (1, 0), "HardNAT + 规律端口应先试 mode1");
        assert_eq!(cb.role, SENDER, "HardNAT 一侧必须是 sender");
        assert_eq!(vb.role, RECEIVER);

        let ports = get_range_ports(&["2.2.2.2:2000".into()], 2, 10);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].from, 1993);
        assert_eq!(ports[0].to, 2007);

        let behavior = detect_behavior(1, vb, 5_000, 2, &["2.2.2.2:2000".into()]);
        assert_eq!(behavior.mode, 1);
        assert_eq!(behavior.candidate_ports[0].from, 1993);
        assert_eq!(behavior.read_timeout_ms, 5_000);
    }

    /// 六个 mode 选择分支必须与官方 `analysis.go` 一一对应。
    ///
    /// # 为什么需要这条
    ///
    /// 官方 `newMakeHoleRecordsWithClock` 按 `(easyCount, hardCount,
    /// portsChangedRegularCount)` 选不同的 mode 组合，共 6 个分支。
    /// 只测其中一个（比如只测 easy==2 的 mode0）时，剩下的分支哪怕写错
    /// 也不会被发现 —— 而这几个分支正好决定**对称 NAT / 双防火墙**下
    /// 能不能打洞成功。
    ///
    /// 这里把 6 个分支的**首个 mode**都钉死，任何一条被改坏都会红。
    #[test]
    fn mode_选择的六个分支与官方一致() {
        let _l = test_lock().blocking_lock();
        // 不用 clear()：全局表被别的测试共用，清了会让它们拿不到自己的条目
        // （`nat_report_成功会回写分数` 就是这么被搞挂的）。
        // 这里每个用例都用唯一的 session 名，天然隔离。
        // 构造 NAT 特征：ports 决定 easy/hard 与"规律端口变化"
        //   easy：两个端口相同（NoChange / 映射稳定）
        //   hard + regular：端口差 1~5（可预测）
        //   easy2：端口差 >5 且不规律（不可预测）
        let easy = |name: &str| {
            classify_nat_feature(&[format!("{name}:2000"), format!("{name}:2000")], &[]).unwrap()
        };
        let hard_regular = |name: &str| {
            classify_nat_feature(&[format!("{name}:2000"), format!("{name}:2002")], &[]).unwrap()
        };
        let hard_random = |name: &str| {
            classify_nat_feature(&[format!("{name}:2000"), format!("{name}:9000")], &[]).unwrap()
        };

        // 前置确认：三个构造器真的造出了预期的类别
        assert_eq!(easy("11.0.0.1").nat_type, "EasyNAT");
        assert!(hard_regular("12.0.0.1").nat_type != "EasyNAT");
        assert!(hard_regular("12.0.0.1").regular_ports_change);
        assert!(hard_random("13.0.0.1").nat_type != "EasyNAT");
        assert!(!hard_random("13.0.0.1").regular_ports_change);

        // ---- 官方 6 个分支 ----
        // 1) easy==2                    → mode0
        // 2) hard==1 && regular==1      → mode1 打头
        // 3) hard==1 && regular==0      → mode2 打头
        // 4) hard==2 && regular==2      → mode3 打头
        // 5) hard==2 && regular==1      → mode4 打头
        // 6) default（hard==2 && regular==0）→ mode0 打头（分数 1，"硬试"）
        let cases: [(&str, NatFeature, NatFeature, i64); 6] = [
            ("easy-easy", easy("21.0.0.1"), easy("21.0.0.2"), 0),
            ("hard1-reg1", hard_regular("22.0.0.1"), easy("22.0.0.2"), 1),
            ("hard1-reg0", hard_random("23.0.0.1"), easy("23.0.0.2"), 2),
            (
                "hard2-reg2",
                hard_regular("24.0.0.1"),
                hard_regular("24.0.0.2"),
                3,
            ),
            (
                "hard2-reg1",
                hard_regular("25.0.0.1"),
                hard_random("25.0.0.2"),
                4,
            ),
            (
                "hard2-reg0",
                hard_random("26.0.0.1"),
                hard_random("26.0.0.2"),
                0,
            ),
        ];

        for (label, c, v, want_mode) in cases {
            let (mode, _index, cb, vb) = get_recommand_behaviors(label, &c, &v);
            assert_eq!(
                mode, want_mode,
                "分支 {label} 的首选 mode 应为 {want_mode}，实际 {mode}"
            );
            // 角色必须**一 sender 一 receiver**，否则双方都在等对方发包。
            // 具体谁做 sender 由 mode 行为表决定（不同 mode 不同），
            // 所以这里只钉"不重合"，不钉具体方向。
            assert_ne!(
                cb.role,
                vb.role,
                "分支 {label}: 两侧角色不能相同（{cb_role} vs {vb_role}）",
                cb_role = cb.role,
                vb_role = vb.role
            );
        }
    }

    #[test]
    fn 公网一侧永远做_receiver() {
        let _l = test_lock().blocking_lock();
        configure_analysis_reserve(168);
        clear_hole_records();
        let c = classify_nat_feature(
            &["127.0.0.1:1000".into(), "127.0.0.1:1000".into()],
            &["127.0.0.1".into()],
        )
        .unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
        let (mode, index, cb, vb) = get_recommand_behaviors("t-public", &c, &v);
        assert_eq!(mode, 0);
        assert_eq!(index, 1, "公网一侧的 receiver 行为应优先");
        assert_eq!(cb.role, RECEIVER);
        assert_eq!(vb.role, SENDER);
    }

    #[test]
    fn nat_report_成功会回写分数() {
        let _l = test_lock().blocking_lock();
        // 这张表是**全局共享**的，多个测试并发跑时会互相 `clear()`。
        //   原先的写法是「clear → 写入 → 之后再去表里读」，中间被别的测试
        //   清一次就 `unwrap()` 到 None（实测确实偶发失败）。
        //   现在改用唯一的 session 名避免撞车，且不再 clear 别人的数据。
        configure_analysis_reserve(168);
        let sid = format!("t-report-{}", std::process::id());
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
        let (mode, index, _, _) = get_recommand_behaviors(&sid, &c, &v);
        let score = |m, i| {
            hole_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .records
                .get(&sid)
                .expect("刚写入的 session 必须还在表里")
                .scores
                .iter()
                .find(|s| s.mode == m && s.index == i)
                .expect("该 mode/index 必须有分数条目")
                .score
        };
        let before = score(mode, index);
        report_success(&sid, mode, index);
        assert_eq!(score(mode, index), (before + 2).min(10));
        // 用完即清，别给后面的测试留垃圾
        remove_hole_record(&sid);
    }

    /// Round 22：`hole_records` 也遵循 `natholeAnalysisDataReserveHours = 0`
    /// 的“不保留历史”语义：切到 0 清掉旧记录，之后的配对只做临时推荐、
    /// 不把记录写回全局表（旧实现把 0 当成 keep-all，挂上就永久不清）。
    #[test]
    fn hole_records_保留期为_0_时清空且不写回() {
        let _l = test_lock().blocking_lock();
        clear_hole_records();
        configure_analysis_reserve(1);
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();

        let (mode, index, cb, vb) = get_recommand_behaviors("t-reserve-keep", &c, &v);
        assert_eq!((mode, index), (1, 0), "HardNAT + 规律端口应先试 mode1");
        assert_eq!(cb.role, SENDER);
        assert_eq!(vb.role, RECEIVER);
        assert_eq!(hole_records_len(), 1, "非 0 保留期应记录 fingerprint");

        configure_analysis_reserve(0);
        assert_eq!(hole_records_len(), 0, "configure(0) 必须清空 hole_records");
        assert_eq!(
            hole_cache().lock().unwrap_or_else(|e| e.into_inner()).bytes,
            0,
            "清空时字节计数也要归零"
        );

        // 0 保留期下仍要给出正确推荐，但只在栈上算、不写回全局表。
        let (mode0, index0, cb0, vb0) = get_recommand_behaviors("t-reserve-zero", &c, &v);
        assert_eq!((mode0, index0), (mode, index));
        assert_eq!(cb0.role, SENDER);
        assert_eq!(vb0.role, RECEIVER);
        assert_eq!(hole_records_len(), 0, "reserve=0 时不得保留 hole_records");

        // 之后到达的成功回报也不能把记录“复活”出来。
        report_success("t-reserve-zero", mode0, index0);
        assert_eq!(hole_records_len(), 0);

        configure_analysis_reserve(168);
        clear_hole_records();
    }

    /// Round 22：`hole_records` 必须有条数上限；超出后按最久未更新淘汰，
    /// 且刚访问（本次推荐）的 key 不能被自己挤掉。
    #[test]
    fn hole_records_超过条数上限按最久未更新淘汰() {
        let _l = test_lock().blocking_lock();
        configure_analysis_reserve(168);
        clear_hole_records();
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
        let now = Instant::now();
        {
            let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            for i in 0..MAX_HOLE_RECORDS {
                let mut records = HoleRecords::new(&c, &v);
                // 越早写入越旧：lru-0 最旧，lru-(MAX-1) 最新。
                records.last_update = now - Duration::from_secs((MAX_HOLE_RECORDS - i) as u64);
                let key = format!("lru-{i}");
                cache.bytes += hole_entry_bytes(&key, &records);
                cache.records.insert(key, records);
            }
            assert!(
                cache.bytes <= MAX_HOLE_RECORDS_BYTES,
                "测试构造的 {} 条不应先撞字节预算（{} > {}）",
                MAX_HOLE_RECORDS,
                cache.bytes,
                MAX_HOLE_RECORDS_BYTES
            );
            assert_eq!(cache.records.len(), MAX_HOLE_RECORDS);
        }

        // 刷新最旧的一条：lru-1 变成最旧。
        report_success("lru-0", 0, 0);
        let _ = get_recommand_behaviors("lru-new", &c, &v);
        {
            let cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                cache.records.len(),
                MAX_HOLE_RECORDS,
                "超出条数上限后必须淘汰回上限"
            );
            assert!(
                cache.records.contains_key("lru-0"),
                "刚访问过的键不能先被淘汰"
            );
            assert!(
                !cache.records.contains_key("lru-1"),
                "应淘汰最久未更新的 lru-1"
            );
            assert!(cache.records.contains_key("lru-new"));
        }

        // 再访问 lru-2 刷新它，新键应淘汰下一个最旧的 lru-3。
        let _ = get_recommand_behaviors("lru-2", &c, &v);
        let _ = get_recommand_behaviors("lru-new2", &c, &v);
        {
            let cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(cache.records.len(), MAX_HOLE_RECORDS);
            assert!(cache.records.contains_key("lru-2"), "访问会刷新 LRU 位置");
            assert!(
                !cache.records.contains_key("lru-3"),
                "应淘汰最久未更新的 lru-3"
            );
            assert!(cache.records.contains_key("lru-new"));
            assert!(cache.records.contains_key("lru-new2"));
            assert!(cache.bytes <= MAX_HOLE_RECORDS_BYTES);
        }
        clear_hole_records();
    }

    /// Round 22：保留期到期后由周期清理删除（而不是永久保留）；清理按
    /// 时间闸门周期触发，后台任务入口 `prune_hole_records_now` 也可主动触发。
    #[test]
    fn hole_records_过期项由周期清理删除() {
        let _l = test_lock().blocking_lock();
        configure_analysis_reserve(1); // 1 小时保留期
        clear_hole_records();
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();

        let _ = get_recommand_behaviors("aged-key", &c, &v);
        let _ = get_recommand_behaviors("fresh-key", &c, &v);
        {
            let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(cache.records.len(), 2);
            cache.records.get_mut("aged-key").unwrap().last_update =
                Instant::now() - Duration::from_secs(2 * 3600);
        }

        // 未到清理间隔：访问路径不扫表（过期项暂时留着）。
        let _ = get_recommand_behaviors("within-window", &c, &v);
        assert!(
            hole_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .records
                .contains_key("aged-key"),
            "清理间隔未到时不应每次访问都全表扫"
        );

        // 后台周期任务入口：不管有没有新访问，直接清掉过期项。
        assert_eq!(prune_hole_records_now(), 1);
        {
            let cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !cache.records.contains_key("aged-key"),
                "超过 1h 保留期的记录必须被清掉"
            );
            assert!(cache.records.contains_key("fresh-key"));
            assert!(cache.records.contains_key("within-window"));
        }

        // 访问路径的周期闸门：把“上次清理时间”拨到 60 秒之前，下一次
        // 访问应再次触发清理。
        {
            let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            cache.records.get_mut("fresh-key").unwrap().last_update =
                Instant::now() - Duration::from_secs(2 * 3600);
            cache.last_prune =
                Some(Instant::now() - HOLE_RECORDS_PRUNE_INTERVAL - Duration::from_secs(1));
        }
        let _ = get_recommand_behaviors("trigger-key", &c, &v);
        {
            let cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !cache.records.contains_key("fresh-key"),
                "到期项应由访问路径的周期清理删除"
            );
            assert!(cache.records.contains_key("trigger-key"));
        }

        configure_analysis_reserve(168);
        clear_hole_records();
    }

    /// Round 22：指纹 key 可以来自很长的 `mapped_addrs` 主机名，必须有
    /// 估算字节预算兜底；超出后同样按 LRU 淘汰，且保留本次访问的 key。
    #[test]
    fn hole_records_超过字节预算也按最久未更新淘汰() {
        let _l = test_lock().blocking_lock();
        configure_analysis_reserve(168);
        clear_hole_records();
        let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
        let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
        let now = Instant::now();
        let long_host = "h".repeat(100_000);
        {
            let mut cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            let mut i = 0usize;
            while cache.bytes <= MAX_HOLE_RECORDS_BYTES {
                let mut records = HoleRecords::new(&c, &v);
                records.last_update = now - Duration::from_secs((10_000 - i) as u64);
                let key = format!("big-{i:04}-{long_host}");
                cache.bytes += hole_entry_bytes(&key, &records);
                cache.records.insert(key, records);
                i += 1;
                assert!(i < 200, "测试自检：字节预算应只允许不到 200 条超长 key");
            }
            assert!(
                cache.records.len() < MAX_HOLE_RECORDS,
                "本用例先撞字节预算（{} 条），不应触发条数上限",
                cache.records.len()
            );
        }
        let before_len = hole_records_len();
        let _ = get_recommand_behaviors("small-new", &c, &v);
        {
            let cache = hole_cache().lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                cache.bytes <= MAX_HOLE_RECORDS_BYTES,
                "新记录触发字节预算淘汰后必须回到预算内：{} > {}",
                cache.bytes,
                MAX_HOLE_RECORDS_BYTES
            );
            assert!(
                cache.records.len() <= before_len,
                "应淘汰至少一条超长 key 后再保留新记录"
            );
            assert!(cache.records.contains_key("small-new"));
            assert!(
                !cache.records.keys().any(|k| k.starts_with("big-0000-")),
                "最旧的超长 key 应先被淘汰"
            );
        }
        clear_hole_records();
    }

    fn take_nat_hole_resp(rx: &mut mpsc::UnboundedReceiver<CtrlCmd>) -> NatHoleResp {
        match rx.try_recv().expect("expected queued message") {
            CtrlCmd::Send(msg) => match *msg {
                FrpMessage::NatHoleResp(resp) => resp,
                other => panic!("unexpected message: {}", other.name()),
            },
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn precheck_uses_provider_user_and_allowlist() {
        let (provider, _prx) = client("provider", "5.6.7.8");
        let entry = VisitorEntry {
            proxy_name: "xtcp-test".into(),
            secret_key: "sk".into(),
            allow_users: vec![],
            provider_user: "provider".into(),
            client: provider,
            proxy_type: "xtcp".into(),
        };
        assert!(precheck(&entry, "provider").is_ok());
        assert!(precheck(&entry, "visitor").is_err());

        let entry2 = VisitorEntry {
            allow_users: vec!["*".into()],
            ..entry
        };
        assert!(precheck(&entry2, "visitor").is_ok());
        // Round 22：空 VisitorUser 是已认证的 OIDC 空 sub（不再是匿名），
        // 官方 `slices.Contains(allowUsers, "*")` 与 RBAC 的 "*" 都放行它。
        assert!(precheck(&entry2, "").is_ok());

        let entry3 = VisitorEntry {
            allow_users: vec!["visitor".into()],
            ..entry2
        };
        assert!(precheck(&entry3, "visitor").is_ok());
        assert!(
            precheck(&entry3, "").is_err(),
            "具名 allowlist 仍不能匹配空身份"
        );
    }

    #[tokio::test]
    async fn mode0_swaps_candidate_addresses_and_roles() {
        let _guard = test_lock().lock().await;
        clear_sessions();
        let registry = Arc::new(Registry::unlimited());
        let (visitor, mut vrx) = client("visitor", "1.2.3.4");
        let (provider, mut prx) = client("provider", "5.6.7.8");
        let entry = Arc::new(VisitorEntry {
            proxy_name: "xtcp-test".into(),
            secret_key: "sk".into(),
            allow_users: vec![],
            provider_user: "provider".into(),
            client: provider.clone(),
            proxy_type: "xtcp".into(),
        });
        let m = NatHoleVisitor {
            transaction_id: "v-txn".into(),
            proxy_name: "xtcp-test".into(),
            protocol: "quic".into(),
            mapped_addrs: vec!["1.2.3.4:1000".into(), "1.2.3.4:1000".into()],
            assisted_addrs: vec!["192.168.1.10:1001".into()],
            ..Default::default()
        };
        start_session(
            &registry,
            &visitor,
            &entry,
            &m,
            "203.0.113.5:40002".parse().unwrap(),
        )
        .unwrap();

        let sid = {
            let g = lock_sessions();
            g.keys().next().cloned().unwrap()
        };
        // 官方流程：先向 provider 要一条工作连接，在它上面写 NatHoleSid。
        let req = tokio::time::timeout(Duration::from_secs(2), prx.recv())
            .await
            .expect("provider 未及时收到 RequestWork")
            .expect("provider 通道关闭");
        assert!(
            matches!(req, CtrlCmd::RequestWork),
            "provider 必须先收到 RequestWork"
        );
        let (server_side, provider_side) = tokio::io::duplex(64 * 1024);
        let mut provider_frp = FrpConn::new(Box::pin(provider_side), WireVersion::V1);
        assert!(provider
            .submit_work(WorkItem::new(FrpConn::new(
                Box::pin(server_side),
                WireVersion::V1
            )))
            .is_none());
        let first = tokio::time::timeout(Duration::from_secs(2), provider_frp.recv_msg())
            .await
            .expect("provider 应收到 StartWorkConn")
            .expect("读取 StartWorkConn 失败")
            .expect("连接提前关闭");
        match first {
            FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "xtcp-test"),
            other => panic!("unexpected provider message: {}", other.name()),
        }
        let second = tokio::time::timeout(Duration::from_secs(2), provider_frp.recv_msg())
            .await
            .expect("provider 应收到 NatHoleSid")
            .expect("读取 NatHoleSid 失败")
            .expect("连接提前关闭");
        match second {
            FrpMessage::NatHoleSid(m) => assert_eq!(m.sid, sid),
            other => panic!("unexpected provider message: {}", other.name()),
        }
        drop(provider_frp);

        let cm = NatHoleClient {
            transaction_id: "c-txn".into(),
            proxy_name: "xtcp-test".into(),
            sid: sid.clone(),
            mapped_addrs: vec!["5.6.7.8:2000".into(), "5.6.7.8:2000".into()],
            assisted_addrs: vec!["192.168.1.11:2001".into()],
            ..Default::default()
        };
        assert!(handle_client(&registry, &provider, &cm));

        let vresp = take_nat_hole_resp(&mut vrx);
        assert_eq!(vresp.transaction_id, "v-txn");
        assert_eq!(vresp.protocol, "quic");
        assert_eq!(vresp.candidate_addrs, vec!["5.6.7.8:2000"]);
        assert_eq!(vresp.assisted_addrs, vec!["192.168.1.11:2001"]);
        assert_eq!(vresp.detect_behavior.role, "receiver");
        assert_eq!(vresp.detect_behavior.mode, 0);
        assert_eq!(vresp.detect_behavior.ttl, 7);

        let presp = take_nat_hole_resp(&mut prx);
        assert_eq!(presp.transaction_id, "c-txn");
        assert_eq!(presp.candidate_addrs, vec!["1.2.3.4:1000"]);
        assert_eq!(presp.assisted_addrs, vec!["192.168.1.10:1001"]);
        assert_eq!(presp.detect_behavior.role, "sender");
        assert_eq!(
            presp.src_addr, "203.0.113.5",
            "provider 的 NatHoleResp 必须带 visitor peer（PROXY 头/XFF）"
        );
        assert_eq!(presp.src_port, 40002);
        assert!(
            vresp.src_addr.is_empty(),
            "visitor 侧响应不需要来源地址（保持官方字段形态）"
        );

        assert!(lock_sessions().is_empty());
        // 配对成功但客户端尚未回报终态：两个计数器都还是 0。
        assert_eq!(registry.metrics().p2p_success.get(), 0);
        assert_eq!(registry.metrics().p2p_failed.get(), 0);
        // 首次回报成功 → p2p_success +1；重复/过期回报（visitor/provider 各
        // 报一次，或重试）不得再次计数。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
        );
        assert_eq!(registry.metrics().p2p_success.get(), 1);
        assert_eq!(registry.metrics().p2p_failed.get(), 0);
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
        );
        handle_report(
            &registry,
            &NatHoleReport {
                sid: "unknown-sid".into(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 0),
            "重复成功 / 未知 sid 的回报不得再次计数"
        );
        // 随后到达的失败回报（visitor 握手超时、已回退中继）把这次成功改判为
        // 失败：成功 -1、失败 +1，净计数仍是一次。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 1),
            "后到的失败回报必须把先记的成功改判为失败"
        );
        // 改判之后重复的 false / true 都不得再改判。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
        );
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 1),
            "同一 sid 净计数仍恰好一次：改判后的重复/矛盾回报不得再改动"
        );
    }

    #[tokio::test]
    async fn wrong_provider_cannot_steal_session() {
        let _guard = test_lock().lock().await;
        clear_sessions();
        let registry = Arc::new(Registry::unlimited());
        let (visitor, _vrx) = client("visitor", "1.2.3.4");
        let (provider, _prx) = client("provider", "5.6.7.8");
        let (attacker, _arx) = client("attacker", "9.9.9.9");
        let entry = Arc::new(VisitorEntry {
            proxy_name: "xtcp-test".into(),
            secret_key: "sk".into(),
            allow_users: vec![],
            provider_user: "provider".into(),
            client: provider,
            proxy_type: "xtcp".into(),
        });
        let m = NatHoleVisitor {
            transaction_id: "v-txn".into(),
            proxy_name: "xtcp-test".into(),
            mapped_addrs: vec!["1.2.3.4:1000".into()],
            ..Default::default()
        };
        start_session(
            &registry,
            &visitor,
            &entry,
            &m,
            "203.0.113.5:40002".parse().unwrap(),
        )
        .unwrap();
        let sid = lock_sessions().keys().next().cloned().unwrap();
        let cm = NatHoleClient {
            transaction_id: "a-txn".into(),
            proxy_name: "xtcp-test".into(),
            sid: sid.clone(),
            mapped_addrs: vec!["9.9.9.9:3000".into()],
            ..Default::default()
        };
        assert!(!handle_client(&registry, &attacker, &cm));
        assert!(lock_sessions().contains_key(&sid));
    }

    /// 官方打洞失败的计数语义：
    /// * 配对校验失败（provider 回空的 mapped_addrs）由服务端记一次
    ///   `p2p_failed`；随后迟到的 `NatHoleReport{success:false}` 不得重复计；
    /// * 配对建立后客户端回报失败 → 记一次 `p2p_failed`；
    /// * 重复回报、失败之后到达的成功回报、空/未知 sid 都不再改计数。
    #[tokio::test]
    async fn failed_reports_and_validation_errors_are_counted_once() {
        let _guard = test_lock().lock().await;
        clear_sessions();
        let registry = Arc::new(Registry::unlimited());
        let (visitor, _vrx) = client("visitor", "1.2.3.4");
        let (provider, _prx) = client("provider", "5.6.7.8");
        let entry = Arc::new(VisitorEntry {
            proxy_name: "xtcp-test".into(),
            secret_key: "sk".into(),
            allow_users: vec![],
            provider_user: "provider".into(),
            client: provider.clone(),
            proxy_type: "xtcp".into(),
        });
        let m = NatHoleVisitor {
            transaction_id: "v-txn".into(),
            proxy_name: "xtcp-test".into(),
            mapped_addrs: vec!["1.2.3.4:1000".into()],
            ..Default::default()
        };
        let peer: SocketAddr = "203.0.113.5:40002".parse().unwrap();

        // 1) 配对失败：provider 的 NatHoleClient 缺少 mapped_addrs。
        start_session(&registry, &visitor, &entry, &m, peer).unwrap();
        let sid = lock_sessions().keys().next().cloned().unwrap();
        let bad = NatHoleClient {
            transaction_id: "c-bad".into(),
            proxy_name: "xtcp-test".into(),
            sid: sid.clone(),
            ..Default::default()
        };
        assert!(handle_client(&registry, &provider, &bad));
        assert_eq!(registry.metrics().p2p_failed.get(), 1);
        assert_eq!(registry.metrics().p2p_success.get(), 0);
        // provider 客户端随后按失败回报：服务端已认领该尝试，不能计第二次。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 1),
            "校验失败 + 客户端失败回报只能算一次回退"
        );

        // 2) 配对建立后客户端回报失败（例如 MakeHole 超时）。
        clear_sessions();
        start_session(&registry, &visitor, &entry, &m, peer).unwrap();
        let sid2 = lock_sessions().keys().next().cloned().unwrap();
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid2.clone(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 2)
        );
        // 重复/失败后到达的成功/空/未知回报都不得改变计数（失败是最终结论，
        // 不会被后到的成功反改）。
        for report in [
            NatHoleReport {
                sid: sid2.clone(),
                success: false,
            },
            NatHoleReport {
                sid: sid2.clone(),
                success: true,
            },
            NatHoleReport {
                sid: String::new(),
                success: true,
            },
            NatHoleReport {
                sid: "unknown-sid".into(),
                success: true,
            },
        ] {
            handle_report(&registry, &report);
        }
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 2),
            "同一 sid 只计一次；失败后到达的成功与空/未知 sid 都不再改动"
        );
    }

    /// Round 21 v28：provider 在连接建立后先回报成功，visitor 随后因 QUIC
    /// 握手超时回报失败并回退中继。后到的失败必须把先记的成功改判为失败
    /// （成功 -1、失败 +1），之后重复/相反的回报都不得再改；净计数仍为 1。
    ///
    /// 这里用 `start_session` 直接制造“只有 pending_attempt、没有配对分析
    /// 记录”的官方尝试，覆盖 `handle_report` 的第二条官方分支。
    #[tokio::test]
    async fn late_visitor_failure_reclassifies_provider_success_once() {
        let _guard = test_lock().lock().await;
        clear_sessions();
        let registry = Arc::new(Registry::unlimited());
        let (visitor, _vrx) = client("visitor", "1.2.3.4");
        let (provider, _prx) = client("provider", "5.6.7.8");
        let entry = Arc::new(VisitorEntry {
            proxy_name: "xtcp-test".into(),
            secret_key: "sk".into(),
            allow_users: vec![],
            provider_user: "provider".into(),
            client: provider,
            proxy_type: "xtcp".into(),
        });
        let m = NatHoleVisitor {
            transaction_id: "v-txn".into(),
            proxy_name: "xtcp-test".into(),
            mapped_addrs: vec!["1.2.3.4:1000".into()],
            ..Default::default()
        };
        start_session(
            &registry,
            &visitor,
            &entry,
            &m,
            "203.0.113.5:40002".parse().unwrap(),
        )
        .unwrap();
        let sid = lock_sessions().keys().next().cloned().unwrap();

        // provider 的“入站 accept 已完成”成功回报先到。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 0)
        );
        // visitor 的 QUIC 握手超时失败回报后到：改判为失败。
        handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 1),
            "后到的 visitor 失败必须把 provider 的成功改判为失败"
        );
        // 改判后重复失败、再报成功、空/未知 sid 都不得再改变净计数。
        for report in [
            NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
            NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
            NatHoleReport {
                sid: String::new(),
                success: false,
            },
            NatHoleReport {
                sid: "unknown-sid".into(),
                success: true,
            },
        ] {
            handle_report(&registry, &report);
        }
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 1),
            "同一 sid 净计数恰好一次"
        );
    }
}
