//! 细粒度限流：令牌桶，按「用户 + 代理」维度计费。
//!
//! 与官方 `bandwidthLimit` 的区别：
//!
//! * 官方是**每代理一条**的粗粒度上限，且落在一个简单的"每秒清零"计数器上；
//! * 这里是**规则表**（用户 × 代理，支持 `*` 通配），每个键一个独立令牌桶，
//!   支持突发（burst）而不是硬性按秒切断 —— 后者会让大响应体在秒边界上
//!   出现规律性抖动。
//!
//! 计费点在服务端的桥接层（`bridge`），按**实际搬运的字节数**扣令牌，
//! 欠账时桥接任务 `sleep` 等桶回满，而不是丢包。
//!
//! 令牌桶状态是有界的（条目数 + 估算字节 + 空闲 TTL，见
//! [`RATE_LIMIT_BUCKET_CAP`] 等常量）；服务端还会在代理关闭 / 会话回收时
//! 立即 `forget` 对应桶。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// 令牌桶表的条目上限，超过后按 LRU 淘汰。
///
/// 键由客户端可控的 `user + proxy` 组成（通配规则下每个代理名都是一个新桶）。
/// 不设上限时，「CloseProxy → 换名重来」或断线重连的 churn 会让这张表
/// 无限增长，一个桶都不会被释放。
pub const RATE_LIMIT_BUCKET_CAP: usize = 4096;

/// 令牌桶表保留键的估算字节预算；与 [`RATE_LIMIT_BUCKET_CAP`] 同时生效，
/// 哪个先触发就按 LRU 淘汰。
///
/// 只按条目数封顶不够：线上允许 16 KiB 级的长代理名，4096 个长键会钉住
/// 上百 MiB。按 `键长 + 固定开销` 估算后，短名仍可用满 4096 条，长名则
/// 自动收敛到约 1 MiB。
pub const RATE_LIMIT_BUCKET_MAX_BYTES: usize = 1024 * 1024;

/// 空闲令牌桶的过期时间。
///
/// **只有桶已经回满（`tokens >= burst`）且空闲超过该时长才会被清掉**：
/// 此时丢弃旧桶等同于保留旧桶（下次取仍是满额），不会额外放行一次突发。
/// 仍欠账 / 未回满的桶不会被 TTL 提前重置；它们由 LRU 上限兜底。
pub const RATE_LIMIT_BUCKET_IDLE_TTL: Duration = Duration::from_secs(10 * 60);

/// 每条令牌桶在键字符串之外的固定开销估算：`Arc<str>` 控制块、哈希桶 /
/// BTree 节点里的指针、`TokenBucket` 本体与分配器余量。
const RATE_LIMIT_BUCKET_ENTRY_OVERHEAD: usize = 160;

/// 一条限流规则。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitRule {
    /// 代理全名（`user.name`）；`*` 表示任意。
    #[serde(default)]
    pub proxy: String,
    /// 用户；`*` 表示任意。
    #[serde(default)]
    pub user: String,
    /// 速率，字节/秒。0 = 该规则不生效。
    #[serde(default)]
    pub rate: u64,
    /// 突发上限，字节。0 折算成 `rate`（即最多攒 1 秒的量）。
    #[serde(default)]
    pub burst: u64,
}

impl RateLimitRule {
    pub fn effective(&self) -> bool {
        self.rate > 0
    }

    pub fn burst(&self) -> u64 {
        if self.burst > 0 {
            self.burst
        } else {
            self.rate
        }
    }

    fn matches(&self, user: &str, proxy: &str) -> bool {
        let user_ok = self.user.is_empty() || self.user == "*" || self.user == user;
        let proxy_ok = self.proxy.is_empty()
            || self.proxy == "*"
            || self.proxy == proxy
            // 允许只写短名（`web`）匹配全名（`alice.web`）
            || proxy.rsplit('.').next() == Some(self.proxy.as_str());
        user_ok && proxy_ok
    }
}

/// 令牌桶。
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate: u64, burst: u64, now: Instant) -> Self {
        let burst = burst.max(1) as f64;
        Self {
            rate: rate.max(1) as f64,
            burst,
            tokens: burst,
            last: now,
        }
    }

    /// 申请 `n` 字节的额度。
    ///
    /// 返回需要等待的时间（`ZERO` = 立即放行）。
    ///
    /// 等待时间严格等于"补齐这 `n` 字节还差多少额度 / 速率"：慢速链路
    /// （比如 1 KiB/s）不会因为一次读 16 KiB 就被允许按 16 KiB/s 跑。
    /// 调用方负责把单次 `n` 限制在合理范围内（见 `copy_throttled` 的缓冲大小）——
    /// 限流器本身**不**替调用方截断额度，否则等于偷偷放大速率。
    pub fn take(&mut self, n: u64, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            return Duration::ZERO;
        }
        let deficit = n as f64 - self.tokens;
        // 先记账（负额度），再让调用方睡够 deficit/rate 秒 —— 醒来时
        // 桶恰好回到 0，不多不少。绝不把欠账截断到 burst：那会让
        // "一次大读"绕过速率上限。
        self.tokens = -deficit;
        Duration::from_secs_f64(deficit / self.rate)
    }

    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    /// 当前时刻是否已回满。回满后丢弃桶状态与保留它完全等价。
    fn is_full(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens + elapsed * self.rate >= self.burst
    }

    /// 自上次取用以来的空闲时长。
    fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last)
    }
}

#[derive(Debug, Clone)]
struct BucketEntry {
    bucket: TokenBucket,
    /// LRU 次序：越大越新。
    lru_seq: u64,
}

/// 有界令牌桶表：`entries` 与 `order` 必须同步维护。
///
/// 条目上限与字节预算双界，超限时优先淘汰**已回满**的桶（丢状态无副作用），
/// 否则淘汰最久未使用的桶。空闲过期额外要求桶已回满，见
/// [`RATE_LIMIT_BUCKET_IDLE_TTL`]。
#[derive(Debug)]
struct BucketTable {
    entries: HashMap<Arc<str>, BucketEntry>,
    /// `lru_seq -> 同一个 Arc`；键只在 `entries` 里存一份。
    order: BTreeMap<u64, Arc<str>>,
    retained_bytes: usize,
    next_seq: u64,
    cap: usize,
    max_bytes: usize,
    idle_ttl: Duration,
}

impl BucketTable {
    fn new(cap: usize, max_bytes: usize, idle_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            retained_bytes: 0,
            next_seq: 0,
            cap: cap.max(1),
            max_bytes: max_bytes.max(1),
            idle_ttl,
        }
    }

    fn key_cost(key: &str) -> usize {
        key.len().saturating_add(RATE_LIMIT_BUCKET_ENTRY_OVERHEAD)
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    /// 删除一个键，同时维护 LRU 次序与字节计数。
    fn remove_key(&mut self, key: &str) -> bool {
        if let Some(entry) = self.entries.remove(key) {
            self.order.remove(&entry.lru_seq);
            self.retained_bytes = self.retained_bytes.saturating_sub(Self::key_cost(key));
            true
        } else {
            false
        }
    }

    /// 丢掉空闲超过 TTL 且已回满的桶，返回数量。
    fn prune_expired(&mut self, now: Instant) -> usize {
        let ttl = self.idle_ttl;
        let expired: Vec<Arc<str>> = self
            .entries
            .iter()
            .filter(|(_, e)| e.bucket.idle_for(now) >= ttl && e.bucket.is_full(now))
            .map(|(k, _)| k.clone())
            .collect();
        let n = expired.len();
        for key in &expired {
            self.remove_key(key);
        }
        n
    }

    /// 淘汰一个桶：优先淘汰已回满的（丢弃无副作用），否则最久未用的。
    fn evict_one(&mut self, now: Instant) -> bool {
        let safe = self.order.iter().find_map(|(_, key)| {
            if self
                .entries
                .get(&**key)
                .is_some_and(|e| e.bucket.is_full(now))
            {
                Some(key.clone())
            } else {
                None
            }
        });
        if let Some(key) = safe {
            return self.remove_key(&key);
        }
        let Some((_, key)) = self.order.pop_first() else {
            return false;
        };
        self.remove_key(&key)
    }

    /// 取额度：命中已有桶则刷新 LRU 并扣令牌；新键则先保证有空位再插入。
    fn acquire(&mut self, key: String, rate: u64, burst: u64, n: u64, now: Instant) -> Duration {
        let existing = self
            .entries
            .get_key_value(key.as_str())
            .map(|(k, e)| (k.clone(), e.lru_seq));
        if let Some((stored_key, old_seq)) = existing {
            self.order.remove(&old_seq);
            let seq = self.alloc_seq();
            let entry = self
                .entries
                .get_mut(key.as_str())
                .expect("get_key_value 刚找到的桶不应消失");
            entry.lru_seq = seq;
            let wait = entry.bucket.take(n, now);
            self.order.insert(seq, stored_key);
            return wait;
        }

        let cost = Self::key_cost(&key);
        // 到条目上限或字节预算才顺手清过期项；平时由 5s 周期 sweep 清。
        if self.entries.len() >= self.cap
            || self.retained_bytes.saturating_add(cost) > self.max_bytes
        {
            self.prune_expired(now);
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.cap
                || self.retained_bytes.saturating_add(cost) > self.max_bytes)
        {
            if !self.evict_one(now) {
                break;
            }
        }
        let stored_key: Arc<str> = Arc::from(key);
        let seq = self.alloc_seq();
        let mut bucket = TokenBucket::new(rate, burst, now);
        let wait = bucket.take(n, now);
        self.entries.insert(
            stored_key.clone(),
            BucketEntry {
                bucket,
                lru_seq: seq,
            },
        );
        self.order.insert(seq, stored_key);
        self.retained_bytes = self.retained_bytes.saturating_add(cost);
        wait
    }

    fn sweep(&mut self, now: Instant) -> usize {
        self.prune_expired(now)
    }

    /// 删除指定 `user + proxy` 的全部桶（键格式为 `user\0proxy\0rate\0burst`）。
    fn forget(&mut self, user: &str, proxy: &str) -> usize {
        let keys: Vec<Arc<str>> = self
            .entries
            .keys()
            .filter(|k| {
                let mut parts = k.split('\0');
                parts.next() == Some(user) && parts.next() == Some(proxy)
            })
            .cloned()
            .collect();
        let n = keys.len();
        for key in &keys {
            self.remove_key(key);
        }
        n
    }
}

/// 规则表 + 有界令牌桶表。
///
/// 命中已有桶时只刷新 LRU、绝不重置令牌；达到条目上限或字节预算时才按
/// LRU 淘汰（优先淘汰已回满的桶）。空闲 TTL 同样只清理已回满的桶，因此
/// 常规限流语义 —— 包括一次大读后的欠账等待 —— 不会被清理提前放大。
#[derive(Debug)]
pub struct RateLimiter {
    rules: Vec<RateLimitRule>,
    buckets: Mutex<BucketTable>,
    /// 统计：累计因限流等待的次数（指标 / 测试用）。
    throttled: portable_atomic::AtomicU64,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::with_limits(
            Vec::new(),
            RATE_LIMIT_BUCKET_CAP,
            RATE_LIMIT_BUCKET_MAX_BYTES,
            RATE_LIMIT_BUCKET_IDLE_TTL,
        )
    }
}

impl RateLimiter {
    pub fn new(rules: Vec<RateLimitRule>) -> Self {
        Self::with_limits(
            rules,
            RATE_LIMIT_BUCKET_CAP,
            RATE_LIMIT_BUCKET_MAX_BYTES,
            RATE_LIMIT_BUCKET_IDLE_TTL,
        )
    }

    /// 带自定义边界的构造（测试 / 嵌入式使用）。生产走 [`Self::new`]。
    pub fn with_limits(
        rules: Vec<RateLimitRule>,
        max_buckets: usize,
        max_bytes: usize,
        idle_ttl: Duration,
    ) -> Self {
        Self {
            rules: rules.into_iter().filter(|r| r.effective()).collect(),
            buckets: Mutex::new(BucketTable::new(max_buckets, max_bytes, idle_ttl)),
            throttled: portable_atomic::AtomicU64::new(0),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[RateLimitRule] {
        &self.rules
    }

    pub fn throttled_count(&self) -> u64 {
        self.throttled.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 清掉空闲超过 TTL 且已回满的令牌桶，返回清掉的数量。
    ///
    /// 由服务端 5s 周期清理调用（见 `Registry::sweep_expired`）。
    pub fn sweep(&self) -> usize {
        self.sweep_at(Instant::now())
    }

    /// 可注入时钟的 [`Self::sweep`]（测试用）。
    pub fn sweep_at(&self, now: Instant) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sweep(now)
    }

    /// 删除某用户 + 代理的全部令牌桶，返回删除数量。
    ///
    /// `CloseProxy` / 会话回收时调用，关闭后无需再等到空闲 TTL 才释放。
    pub fn forget(&self, user: &str, proxy: &str) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .forget(user, proxy)
    }

    /// 当前令牌桶数量（观测 / 测试用，不做惰性清理）。
    pub fn bucket_count(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// 当前令牌桶键与固定开销的估算保留字节数（观测 / 测试用）。
    pub fn bucket_bytes(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retained_bytes
    }

    /// 命中该用户 + 代理的第一条规则。
    pub fn rule_for(&self, user: &str, proxy: &str) -> Option<&RateLimitRule> {
        self.rules.iter().find(|r| r.matches(user, proxy))
    }

    /// 命中规则的有效速率（字节/秒）。转发层用它决定单次读多大 ——
    /// 块越小，低速率下的"一次性透支"越少。
    pub fn rate_for(&self, user: &str, proxy: &str) -> Option<u64> {
        self.rule_for(user, proxy).map(|r| r.rate)
    }

    /// 申请额度，返回需要等待的时间。
    pub fn acquire(&self, user: &str, proxy: &str, n: u64) -> Duration {
        self.acquire_at(user, proxy, n, Instant::now())
    }

    /// 可注入时钟的版本（测试用）。
    pub fn acquire_at(&self, user: &str, proxy: &str, n: u64, now: Instant) -> Duration {
        let Some(rule) = self.rule_for(user, proxy) else {
            return Duration::ZERO;
        };
        let key = format!("{user}\0{proxy}\0{}\0{}", rule.rate, rule.burst());
        let wait = {
            let mut g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
            g.acquire(key, rule.rate, rule.burst(), n, now)
        };
        if !wait.is_zero() {
            self.throttled
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        wait
    }

    /// 异步版：需要等就 `sleep`。
    pub async fn throttle(&self, user: &str, proxy: &str, n: u64) {
        let wait = self.acquire(user, proxy, n);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn 没有规则时不等待() {
        let lim = RateLimiter::new(vec![]);
        assert!(lim.acquire_at("u", "p", 1_000_000, t0()).is_zero());
    }

    #[test]
    fn 突发额度内立即放行超出后要等() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 1000,
            burst: 2000,
        }]);
        let now = t0();
        // 桶初始 2000：先拿走 2000，不等待
        assert!(lim.acquire_at("u", "p", 2000, now).is_zero());
        // 再要 1000：需要 1 秒回血
        let wait = lim.acquire_at("u", "p", 1000, now);
        assert!(wait >= Duration::from_millis(900), "实际 {wait:?}");
        assert_eq!(lim.throttled_count(), 1);
    }

    #[test]
    fn 时间推进后额度会恢复() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 1000,
            burst: 1000,
        }]);
        let now = t0();
        assert!(lim.acquire_at("u", "p", 1000, now).is_zero());
        let later = now + Duration::from_millis(1500);
        assert!(
            lim.acquire_at("u", "p", 1000, later).is_zero(),
            "1.5 秒后应攒够 1 秒的量"
        );
    }

    #[test]
    fn 规则按用户和代理区分_桶也分开() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "web".into(),
            user: "alice".into(),
            rate: 100,
            burst: 100,
        }]);
        let now = t0();
        assert!(lim.acquire_at("alice", "alice.web", 100, now).is_zero());
        // 桶分开：bob 用同名代理不受 alice 的欠账影响
        assert!(lim.acquire_at("bob", "bob.web", 100, now).is_zero());
        // 不同代理也不共享
        assert!(lim.acquire_at("alice", "alice.ssh", 100, now).is_zero());
    }

    #[test]
    fn 通配规则能命中短名() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 1,
            burst: 1,
        }]);
        assert!(lim.rule_for("anyone", "anyone.anything").is_some());

        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "web".into(),
            user: "".into(),
            rate: 1,
            burst: 1,
        }]);
        assert!(
            lim.rule_for("alice", "alice.web").is_some(),
            "短名应匹配全名"
        );
    }

    #[test]
    fn 零速率规则被忽略() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 0,
            burst: 100,
        }]);
        assert!(lim.is_empty());
        assert!(lim.acquire_at("u", "p", 1 << 30, t0()).is_zero());
    }

    #[test]
    fn 大额度按真实速率等待_不截断欠账() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 1000,
            burst: 1000,
        }]);
        let now = t0();
        // 一次要 10 MB：必须等 10000 秒。0.7.0 把它硬截到 1 秒，
        // 等于允许低速率链路按 burst 透支，实际速率被放大 1000 倍。
        let wait = lim.acquire_at("u", "p", 10_000_000, now);
        assert!(
            wait >= Duration::from_secs(9_999),
            "等待时间不能被 burst 截断，实际 {wait:?}"
        );
    }

    #[test]
    fn 低速率下每块按一秒的量切分就不会超速() {
        let lim = RateLimiter::new(vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate: 1024,
            burst: 1024,
        }]);
        assert_eq!(lim.rate_for("u", "u.web"), Some(1024));
        // 转发层用 rate_for 把单次读切成 ≤1024 字节，因此每次最多欠 1 秒。
        let now = t0();
        assert!(lim.acquire_at("u", "u.web", 1024, now).is_zero());
        let wait = lim.acquire_at("u", "u.web", 1024, now);
        assert!(wait >= Duration::from_millis(999), "实际 {wait:?}");
    }

    fn wildcard(rate: u64, burst: u64) -> Vec<RateLimitRule> {
        vec![RateLimitRule {
            proxy: "*".into(),
            user: "*".into(),
            rate,
            burst,
        }]
    }

    /// Round 22 Finding 2：空闲且已回满的桶按 TTL 清理；未回满的桶保留，
    /// 避免 TTL 把尚在欠账的限流状态提前重置成满额突发。
    #[test]
    fn 空闲回满的桶按_ttl_清理_未回满的桶保留() {
        let ttl = Duration::from_secs(10);
        let lim = RateLimiter::with_limits(wildcard(1000, 1000), 16, 1 << 20, ttl);
        let now = t0();
        assert!(lim.acquire_at("alice", "alice.web", 500, now).is_zero());
        assert_eq!(lim.bucket_count(), 1);

        // 到 TTL 前不清理。
        assert_eq!(lim.sweep_at(now + Duration::from_secs(9)), 0);
        assert_eq!(lim.bucket_count(), 1);
        // 到 TTL 时桶早已回满：丢弃等价于保留，可安全清理。
        assert_eq!(lim.sweep_at(now + ttl), 1);
        assert_eq!(lim.bucket_count(), 0);
        assert_eq!(lim.bucket_bytes(), 0, "清理后字节计数必须同步归还");
        // 清理后重新使用是满桶（丢失状态不会减少额度）。
        assert!(lim
            .acquire_at("alice", "alice.web", 1000, now + ttl)
            .is_zero());

        // 大突发 + 低速：空闲超过 TTL 也远未回满，不能提前丢掉欠账。
        let slow = RateLimiter::with_limits(wildcard(1, 10_000), 16, 1 << 20, ttl);
        assert!(slow
            .acquire_at("alice", "alice.slow", 10_000, now)
            .is_zero());
        assert_eq!(slow.sweep_at(now + ttl), 0);
        assert_eq!(slow.bucket_count(), 1);
        assert_eq!(
            slow.sweep_at(now + Duration::from_secs(9_999)),
            0,
            "只回血 9999/10000 字节，还没回满"
        );
        assert_eq!(
            slow.sweep_at(now + Duration::from_secs(10_000)),
            1,
            "回满且空闲超过 TTL 后才可清理"
        );

        // 未回满的桶经中间取用后仍保留此前的欠账：60 秒只回血 60 字节，
        // 再取 10000 字节必须等约 9940 秒，而不是被当成新桶立即放行。
        let active = RateLimiter::with_limits(wildcard(1, 10_000), 16, 1 << 20, ttl);
        assert!(active
            .acquire_at("alice", "alice.active", 10_000, now)
            .is_zero());
        let wait = active.acquire_at(
            "alice",
            "alice.active",
            10_000,
            now + Duration::from_secs(60),
        );
        assert!(wait >= Duration::from_secs(9_900), "实际 {wait:?}");
    }

    /// 达到条目上限时按 LRU 淘汰；被保留的活跃桶必须继续带着欠账计费。
    #[test]
    fn 达到条目上限时按_lru_淘汰_活跃桶欠账不丢() {
        let lim =
            RateLimiter::with_limits(wildcard(1000, 1000), 2, 1 << 20, Duration::from_secs(3600));
        let now = t0();
        assert!(lim.acquire_at("u", "a", 1000, now).is_zero());
        assert!(lim.acquire_at("u", "b", 1000, now).is_zero());
        let later = now + Duration::from_millis(1);
        // A 刚取过，欠 999 字节；B 仍是最久未用。
        let wait = lim.acquire_at("u", "a", 1000, later);
        assert!(
            wait >= Duration::from_millis(990),
            "A 应欠账，实际 {wait:?}"
        );
        // 新键 C 触发上限：应先淘汰 B，保留刚用过的 A。
        assert!(lim.acquire_at("u", "c", 1000, later).is_zero());
        assert_eq!(lim.bucket_count(), 2);
        // A 的欠账未被淘汰重置：再取 1000 字节要等约 1.999 秒。
        let wait = lim.acquire_at("u", "a", 1000, later);
        assert!(
            wait >= Duration::from_millis(1900),
            "A 的欠账应保留，实际 {wait:?}"
        );
        // B 已被淘汰：重新出现时是满桶，立即放行。
        assert!(lim.acquire_at("u", "b", 1000, later).is_zero());
        assert_eq!(lim.bucket_count(), 2);
    }

    /// 上限压力下优先淘汰已回满的桶（丢弃状态无副作用），而不是硬按 LRU
    /// 丢掉一个尚在欠账、更可能仍在活跃转发的桶。
    #[test]
    fn 达到条目上限时优先淘汰已回满的桶() {
        let lim =
            RateLimiter::with_limits(wildcard(1000, 1000), 2, 1 << 20, Duration::from_secs(3600));
        let now = t0();
        // A 借 3000：初始 1000 + 欠 2000，要到 t0+3s 才回满。
        let wait = lim.acquire_at("u", "a", 3000, now);
        assert!(wait >= Duration::from_secs(1), "实际 {wait:?}");
        // B 在 t0+1s 取 0 字节：桶保持满额，LRU 次序比 A 新。
        let t1 = now + Duration::from_secs(1);
        assert!(lim.acquire_at("u", "b", 0, t1).is_zero());
        // t0+2s：A 仍欠 0 字节（未回满），B 已回满。
        let t2 = now + Duration::from_secs(2);
        assert!(lim.acquire_at("u", "c", 1000, t2).is_zero());
        assert_eq!(lim.bucket_count(), 2);
        // A（最旧但未回满）应被保留；若被重置，这次 1000 字节会立即放行。
        let wait = lim.acquire_at("u", "a", 1000, t2);
        assert!(
            wait >= Duration::from_millis(990),
            "未回满的 A 不应被优先淘汰，实际 {wait:?}"
        );
    }

    /// 字节预算与条目上限同时生效；16 KiB 长名也会被计费，不能因预算小
    /// 而被静默跳过限流。
    #[test]
    fn 字节预算按长键淘汰且_16kib_名字仍受限流() {
        let now = t0();
        let lim =
            RateLimiter::with_limits(wildcard(1000, 1000), 64, 1000, Duration::from_secs(3600));
        let a = format!("u.{}", "a".repeat(300));
        let b = format!("u.{}", "b".repeat(300));
        let c = format!("u.{}", "c".repeat(300));
        assert!(lim.acquire_at("u", &a, 1000, now).is_zero());
        assert!(lim.acquire_at("u", &b, 1000, now).is_zero());
        assert_eq!(lim.bucket_count(), 2);
        assert!(lim.bucket_bytes() <= 1000);
        assert!(lim.acquire_at("u", &c, 1000, now).is_zero());
        assert_eq!(lim.bucket_count(), 2, "第三个长键应触发字节预算淘汰");
        assert!(lim.bucket_bytes() <= 1000);
        // A 最旧被淘汰，B 的欠账仍在：再取 1000 要等约 1 秒。
        let wait = lim.acquire_at("u", &b, 1000, now);
        assert!(wait >= Duration::from_millis(900), "B 不应被重置：{wait:?}");

        // 16 KiB 级长名：单条成本高于小预算也仍必须限流，不能被静默跳过。
        let huge = format!("alice.{}", "x".repeat(16 * 1024));
        let small =
            RateLimiter::with_limits(wildcard(1000, 1000), 64, 256, Duration::from_secs(3600));
        assert!(small.acquire_at("alice", &huge, 1000, now).is_zero());
        assert_eq!(small.bucket_count(), 1, "超预算的单条长名桶也应保留");
        assert!(small.bucket_bytes() > 256);
        let wait = small.acquire_at("alice", &huge, 1000, now);
        assert!(
            wait >= Duration::from_millis(900),
            "超预算长名仍必须按速率计费：{wait:?}"
        );
    }

    /// `forget` 只删除指定 user + proxy 的桶，且不会误伤同前缀的其它代理名。
    #[test]
    fn forget_只删除指定用户与代理的桶() {
        let lim =
            RateLimiter::with_limits(wildcard(1000, 1000), 16, 1 << 20, Duration::from_secs(3600));
        let now = t0();
        assert!(lim.acquire_at("alice", "alice.web", 1000, now).is_zero());
        assert!(lim.acquire_at("alice", "alice.ssh", 1000, now).is_zero());
        assert!(lim.acquire_at("alice", "alice.web2", 1000, now).is_zero());
        assert!(lim.acquire_at("bob", "bob.web", 1000, now).is_zero());
        assert_eq!(lim.bucket_count(), 4);

        assert_eq!(lim.forget("alice", "alice.web"), 1);
        assert_eq!(lim.bucket_count(), 3);
        assert_eq!(
            lim.forget("alice", "alice.web"),
            0,
            "重复 forget 应为空操作"
        );
        // alice.web2 的键以 alice.web 为前缀，但不能被误删。
        let wait = lim.acquire_at("alice", "alice.web2", 1000, now);
        assert!(wait >= Duration::from_millis(900), "alice.web2 不应被误删");

        // 被 forget 的键重新出现时是满桶；同用户其它代理的欠账仍在。
        assert!(lim.acquire_at("alice", "alice.web", 1000, now).is_zero());
        let wait = lim.acquire_at("alice", "alice.ssh", 1000, now);
        assert!(wait >= Duration::from_millis(900), "alice.ssh 的欠账应保留");
        let wait = lim.acquire_at("bob", "bob.web", 1000, now);
        assert!(wait >= Duration::from_millis(900), "bob.web 的欠账应保留");
        assert_eq!(lim.bucket_count(), 4);
    }
}
