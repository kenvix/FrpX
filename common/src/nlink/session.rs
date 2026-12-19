//! 会话标识、trace id、零信任身份令牌、断线续传状态。

use portable_atomic::AtomicU64;
use std::collections::HashMap;
use std::fmt;
use std::sync::{atomic::Ordering, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// connection id
// ---------------------------------------------------------------------------

/// 16 字节连接标识。
///
/// 它与四元组**解耦**：客户端进程生成一次，之后所有重连都带同一个值。
/// 这是"断线续传"（服务端保留代理状态）与"QUIC 连接迁移"（连接地址变了但
/// 逻辑连接没变）的共同基础。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ConnectionId([u8; 16]);

impl ConnectionId {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut b = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut b);
        // 版本位：与 UUIDv4 同样的布局，方便人眼识别"这是随机 id"
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        Self(b)
    }

    pub fn from_bytes(b: [u8; 16]) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// trace id
// ---------------------------------------------------------------------------

/// 端到端 trace id。控制连接、工作连接、日志、扩展帧共用同一个值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TraceId([u8; 16]);

impl TraceId {
    pub fn random() -> Self {
        Self(ConnectionId::random().0)
    }

    pub fn from_bytes(b: [u8; 16]) -> Self {
        Self(b)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 从字符串解析（32 位十六进制）。接受带 `-` 的 UUID 写法。
    pub fn parse(s: &str) -> Option<Self> {
        // 全程按字节处理：旧写法先按字符过滤再按字节切片（`&clean[i * 2..]`），
        // 非 ASCII 输入（如 "€" 占 3 字节）会切在字符中间直接 panic。
        // 这里只把 ASCII `-` 去掉，剩下的必须恰好是 32 个 ASCII 十六进制字节。
        let clean: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
        if clean.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for (i, pair) in clean.as_chunks::<2>().0.iter().enumerate() {
            out[i] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
        }
        Some(Self(out))
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// 零信任身份令牌
// ---------------------------------------------------------------------------

/// 身份令牌的签名密钥。
///
/// 配置了 `auth.token` 时从它派生（换 token 就等于吊销了所有旧令牌）；
/// 没有 token 的纯 OIDC 部署由服务端启动时生成**每进程随机密钥**传进来
/// （`serve/startup.rs::nlink_secret`）—— 若直接传空串，密钥会退化成公开
/// 常量 `sha256("nlink-identity|")`，谁都能伪造。派生用
/// `sha256("nlink-identity|" + secret)`，与 frp 控制通道的密钥派生
/// （HKDF / PBKDF2）**分开域**，避免同一份密钥在两种用途之间复用。
#[derive(Clone)]
pub struct IdentityKey([u8; 32]);

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 密钥不进日志：与项目里其它凭据类型的处理保持一致。
        f.write_str("IdentityKey(<redacted>)")
    }
}

impl IdentityKey {
    pub fn derive(secret: &str) -> Self {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"nlink-identity|");
        h.update(secret.as_bytes());
        let out = h.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&out);
        Self(key)
    }

    fn mac(&self, msg: &[u8]) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.0).expect("HMAC 支持任意长度密钥");
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    /// 签发：`v1.<过期秒>.<64 位十六进制>`。
    ///
    /// 令牌绑定 `run_id + user + 过期时间`，所以：
    /// * 换客户端 / 换用户 → 旧令牌立即失效；
    /// * 过期 → 失效（默认 300 秒，够一次重连 + 一批工作连接）。
    pub fn issue(&self, run_id: &str, user: &str, ttl: Duration, now: SystemTime) -> String {
        let exp = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(ttl.as_secs().max(1));
        let mac = self.mac(&identity_message(run_id, user, exp));
        format!("v1.{exp}.{}", hex(&mac))
    }

    /// 校验。
    pub fn verify(&self, token: &str, run_id: &str, user: &str, now: SystemTime) -> Result<()> {
        let mut it = token.split('.');
        let (Some("v1"), Some(exp), Some(sig), None) = (it.next(), it.next(), it.next(), it.next())
        else {
            bail!("身份令牌格式不对");
        };
        let exp: u64 = exp
            .parse()
            .map_err(|_| anyhow::anyhow!("身份令牌过期时间不是数字"))?;
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        // 允许 30 秒时钟回拨，不放宽过期。
        if now_secs > exp.saturating_add(30) {
            bail!("身份令牌已过期");
        }
        let want = self.mac(&identity_message(run_id, user, exp));
        let got = unhex(sig).ok_or_else(|| anyhow::anyhow!("身份令牌签名不是十六进制"))?;
        // 常量时间比较
        if got.len() != want.len() {
            bail!("身份令牌签名长度不对");
        }
        let mut diff = 0u8;
        for (a, b) in got.iter().zip(want.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            bail!("身份令牌签名不匹配");
        }
        Ok(())
    }
}

fn identity_message(run_id: &str, user: &str, exp: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(run_id.len() + user.len() + 32);
    v.extend_from_slice(b"nlink-identity-v1\0");
    v.extend_from_slice(run_id.as_bytes());
    v.push(0);
    v.extend_from_slice(user.as_bytes());
    v.push(0);
    v.extend_from_slice(&exp.to_be_bytes());
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `Instant + Duration` 在 TTL 极大（例如配置里写了 `u64::MAX` 秒）时会溢出
/// panic。这种情况按“不过期”处理：退到 10 年后，足够覆盖进程寿命。
fn saturating_deadline(now: Instant, ttl: Duration) -> Instant {
    now.checked_add(ttl)
        .unwrap_or_else(|| now + Duration::from_secs(10 * 365 * 24 * 3600))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    // 按字节切块并自己解码半字节。旧写法用 `&s[i * 2..i * 2 + 2]`：
    // 非 ASCII 的 token 签名（长度可能是偶数，但字节索引不在字符边界上）
    // 会让预认证的工作连接在校验令牌时直接 panic，进而拖垮 frps。
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

// ---------------------------------------------------------------------------
// 一次性续传令牌
// ---------------------------------------------------------------------------

/// 续传令牌的签名密钥。
///
/// 密钥材料与身份令牌相同（`auth.token`；无 token 的 OIDC 部署为每进程
/// 随机密钥），但派生前缀用 `nlink-resume|`，两种令牌互不通用。
///
/// # 为什么续传需要一次性令牌
///
/// 0.7.1 及以前，续传的身份凭据是 `user + client_id + session_id` 三元组。
/// 那是**长期有效的会话标识**，不是凭证：`session_id` 一旦泄露（明文链路上的
/// 观察者就能看到 preamble），持有者可以抢在原客户端之前完成续传，
/// 占住原会话的代理与端口。
///
/// 这里引入一次性令牌：
///
/// * 服务端在**登录成功时**签发（那时连接还在，能发得出去），写入 `ResumeResp`；
/// * 令牌用 HMAC 绑定 `session + user + client_id + 过期 + nonce`，
///   所以拿到 `session_id` 也伪造不出；
/// * 重连时客户端在 preamble TLV 里带回，服务端验证后**立即消费**；
/// * 被抢先使用 ⇒ 真客户端再来时令牌已失效，会明确失败并告警 ——
///   攻击从"静默成功"变成"可检测"。
///
/// **注意：这不是 TLS 的替代品。** 明文链路上观察者仍能直接抄走令牌并抢先消费，
/// 只是能检测到。根治中间人仍然需要 `transport.tls.force = true`。
#[derive(Clone)]
pub struct ResumeKey([u8; 32]);

impl fmt::Debug for ResumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 密钥不进日志
        f.write_str("ResumeKey(<redacted>)")
    }
}

impl ResumeKey {
    pub fn derive(secret: &str) -> Self {
        use sha2::Digest;
        let mut h = Sha256::new();
        // 与 identity 的派生前缀不同，避免两种令牌共用密钥材料
        h.update(b"nlink-resume|");
        h.update(secret.as_bytes());
        let out = h.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&out);
        Self(key)
    }

    fn mac(&self, msg: &[u8]) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.0).expect("HMAC 支持任意长度密钥");
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    /// 签发：`r1.<过期秒>.<nonce 十六进制>.<签名十六进制>`。
    ///
    /// `nonce` 让每次签发的令牌都不同 —— 即使同一会话重复签，旧令牌也不会
    /// 因为"签名相同"而被误判成新令牌。
    pub fn issue(
        &self,
        session: ConnectionId,
        user: &str,
        client_id: &str,
        ttl: Duration,
        now: SystemTime,
    ) -> String {
        let exp = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_add(ttl.as_secs().max(1));
        let mut nonce = [0u8; 16];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut nonce);
        }
        let sig = self.mac(&resume_message(session, user, client_id, exp, &nonce));
        format!("r1.{exp}.{}.{}", hex(&nonce), hex(&sig))
    }

    /// 校验令牌。
    ///
    /// 只做**签名与过期**校验；"是否已被消费"由调用方的待用表负责——
    /// 因为消费必须是原子的（校验 + 删除一步完成），放在这里会拆成两步。
    pub fn verify(
        &self,
        token: &str,
        session: ConnectionId,
        user: &str,
        client_id: &str,
        now: SystemTime,
    ) -> Result<()> {
        let mut it = token.split('.');
        let (Some("r1"), Some(exp), Some(nonce_hex), Some(sig), None) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            bail!("续传令牌格式不对");
        };
        let exp: u64 = exp
            .parse()
            .map_err(|_| anyhow::anyhow!("续传令牌过期时间不是数字"))?;
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        // 允许 30 秒时钟回拨，但不放宽过期
        if now_secs > exp.saturating_add(30) {
            bail!("续传令牌已过期");
        }
        let nonce =
            unhex(nonce_hex).ok_or_else(|| anyhow::anyhow!("续传令牌 nonce 不是十六进制"))?;
        if nonce.len() != 16 {
            bail!("续传令牌 nonce 长度不对");
        }
        let mut n = [0u8; 16];
        n.copy_from_slice(&nonce);
        let want = self.mac(&resume_message(session, user, client_id, exp, &n));
        let got = unhex(sig).ok_or_else(|| anyhow::anyhow!("续传令牌签名不是十六进制"))?;
        if got.len() != want.len() {
            bail!("续传令牌签名长度不对");
        }
        // 常量时间比较，避免按字节计时侧信道
        let mut diff = 0u8;
        for (a, b) in got.iter().zip(want.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            bail!("续传令牌签名不匹配");
        }
        Ok(())
    }
}

fn resume_message(
    session: ConnectionId,
    user: &str,
    client_id: &str,
    exp: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 + user.len() + client_id.len());
    v.extend_from_slice(b"nlink-resume-v1\0");
    v.extend_from_slice(session.as_bytes());
    v.extend_from_slice(&exp.to_be_bytes());
    v.extend_from_slice(nonce);
    v.push(0);
    v.extend_from_slice(user.as_bytes());
    v.push(0);
    v.extend_from_slice(client_id.as_bytes());
    v
}

// ---------------------------------------------------------------------------
// 断线续传状态
// ---------------------------------------------------------------------------

/// 服务端为一次会话保留的状态。
#[derive(Debug, Clone)]
pub struct ResumeEntry {
    pub run_id: String,
    pub user: String,
    pub trace: TraceId,
    /// 已注册的代理全名（只用于日志与自检；真正的监听器在 `ClientState` 里）。
    pub proxies: Vec<String>,
    pub expires_at: Instant,
}

impl ResumeEntry {
    pub fn alive(&self, now: Instant) -> bool {
        now < self.expires_at
    }
}

/// 续传状态的短期存储。
///
/// 只保留 `resume_ttl`（默认 30 秒）—— 足够覆盖"切网 / 地铁进隧道"这类
/// 秒级中断，又不会让状态无限堆积。过期条目在每次 `put` / `take` 时顺带清理。
#[derive(Debug, Default)]
pub struct ResumeRegistry {
    inner: Mutex<HashMap<ConnectionId, ResumeEntry>>,
}

impl ResumeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, id: ConnectionId, mut entry: ResumeEntry, ttl: Duration) {
        let now = Instant::now();
        entry.expires_at = saturating_deadline(now, ttl);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| v.alive(now));
        g.insert(id, entry);
    }

    /// 取走一个仍有效的条目（一次性：续传成功后不应再被第二个连接复用）。
    pub fn take(&self, id: ConnectionId) -> Option<ResumeEntry> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| v.alive(now));
        g.remove(&id)
    }

    pub fn len(&self) -> usize {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| v.alive(now));
        g.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 清掉过期条目，返回清理数量。
    pub fn sweep(&self) -> usize {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|_, v| v.alive(now));
        before - g.len()
    }
}

// ---------------------------------------------------------------------------
// 待用续传令牌表
// ---------------------------------------------------------------------------

/// 一条已签发、尚未被使用的续传令牌。
#[derive(Debug, Clone)]
struct IssuedToken {
    /// 当前（最近签发）的令牌原文（含签名）。
    token: String,
    /// 上一次签发、仍在宽限期内的令牌。
    ///
    /// 滚动刷新时，新令牌是先登记再通过 `ResumeResp` 下发的；对端可能
    /// 还没读到（或帧在断线时丢了）就拿着旧令牌回来续传。只认最新一张
    /// 会把这种"刷新丢失"误判成令牌不一致 ⇒ 续传失败、暂停会话被回收。
    /// 因此旧令牌保留到它自己的签名过期为止；任一令牌成功消费后整条移除。
    previous: Option<String>,
    /// 这条令牌属于哪个会话。
    ///
    /// 留着是为了将来排查"令牌串会话"——校验时只用 `token`，但这个字段
    /// 让 Debug 输出能直接看出归属，不至于只剩一个裸签名。
    #[allow(dead_code)]
    session: ConnectionId,
    expires_at: Instant,
    /// 签发代次：每次 `issue` 递增。清理旧会话时用它避免误删同 session
    /// 重新签发的新令牌（见 [`PendingTokens::forget_generation`]）。
    generation: u64,
}

/// 服务端持有的"已签发待消费"令牌集合。
///
/// # 为什么需要这张表
///
/// 只靠签名校验挡不住重放：令牌一旦泄露，签名依然是有效的。所以签发的每个
/// 令牌都要登记，续传时**校验 + 删除**在同一把锁里完成 —— 用掉一次就没了。
///
/// # 容量保护
///
/// 每个会话保留最近一次签发的新令牌 + 上一张仍有效的旧令牌（滚动刷新的宽限），
/// 所以表大小天然被并发会话数限制，不需要额外的 LRU。过期条目在每次操作时清理。
#[derive(Debug, Default)]
pub struct PendingTokens {
    inner: Mutex<HashMap<ConnectionId, IssuedToken>>,
    next_generation: AtomicU64,
}

impl PendingTokens {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一个新签发的令牌，返回是否登记成功。
    ///
    /// 同一会话重新签发时，旧令牌**降级为上一条宽限令牌**而不是立刻作废：
    /// 刷新帧可能还在路上 / 已丢失，客户端手里仍是旧令牌。旧令牌保留直到
    /// 它自己的签名过期，不作为新的"当前令牌"。任一令牌被成功消费后，
    /// 整条（当前 + 上一条）一起移除，防重放语义不变。
    pub fn issue(&self, session: ConnectionId, token: String, ttl: Duration) -> bool {
        self.issue_with_generation(session, token, ttl);
        true
    }

    /// 同 [`Self::issue`]，但返回本次签发的代次（>0）。
    ///
    /// 调用方把代次记在会话上，最终回收时用
    /// [`Self::forget_generation`] 只删自己那一代，避免把同一 session id
    /// 刚重新签发的新令牌误删。
    pub fn issue_with_generation(
        &self,
        session: ConnectionId,
        token: String,
        ttl: Duration,
    ) -> u64 {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| v.expires_at > now);
        let previous = g.remove(&session).map(|old| old.token);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        g.insert(
            session,
            IssuedToken {
                token,
                previous,
                session,
                expires_at: saturating_deadline(now, ttl),
                generation,
            },
        );
        generation
    }

    /// 当前登记条目的签发代次；不存在 / 已过期时为 `None`。
    pub fn generation(&self, session: ConnectionId) -> Option<u64> {
        let now = Instant::now();
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&session)
            .filter(|v| v.expires_at > now)
            .map(|v| v.generation)
    }

    /// 该 `session` 是否登记有待用令牌条目（含已过期但尚未被清理的条目）。
    ///
    /// 续传校验用它回答"这个 session 是不是发过令牌"：只要登记过，就说明
    /// 它是一张由令牌保护的新式会话 —— 缺少 `TAG_RESUME_TOKEN` 的请求不能
    /// 借"我是旧客户端"降级通过，哪怕握手时故意省略了 `resume-token` 能力位。
    /// 条目过期并不改变这一点：过期令牌本来也续不上，缺令牌更不该放行。
    pub fn has_pending(&self, session: ConnectionId) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.contains_key(&session)
    }

    /// 消费一个令牌：**校验 + 删除在同一个临界区内完成**。
    ///
    /// 返回 `Ok(())` 表示令牌有效且已被消费；之后同一个令牌再来就是失败。
    /// 这是防重放的核心 —— 如果分成"先校验、后删除"两步，两个并发请求
    /// 可能都通过校验。
    pub fn consume(
        &self,
        session: ConnectionId,
        token: &str,
        user: &str,
        client_id: &str,
        key: &ResumeKey,
        now: SystemTime,
    ) -> Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let inst = Instant::now();
        let Some(entry) = g.get(&session) else {
            bail!("该会话没有待用的续传令牌（未签发或已被使用）");
        };
        if entry.expires_at <= inst {
            g.remove(&session);
            bail!("续传令牌已过期");
        }
        // 先验签名，再比对原文，最后才删除 —— 任何一步失败都不消费，
        // 否则一个畸形令牌就能把合法客户端的凭证"用掉"。
        //
        // 当前令牌与上一条宽限令牌都接受：滚动刷新时客户端可能还没收到
        // 新令牌。`key.verify` 会按令牌自带的 exp 卡过期，所以旧令牌不会
        // 活得比它原本的签名有效期更久。
        key.verify(token, session, user, client_id, now)?;
        if entry.token != token && entry.previous.as_deref() != Some(token) {
            bail!("续传令牌与本次签发的不一致");
        }
        g.remove(&session);
        Ok(())
    }

    pub fn len(&self) -> usize {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, v| v.expires_at > now);
        g.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 清掉过期令牌，返回清理数量。
    pub fn sweep(&self) -> usize {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = g.len();
        g.retain(|_, v| v.expires_at > now);
        before - g.len()
    }

    /// 会话彻底结束（不续传）时丢弃它的令牌。
    pub fn forget(&self, session: ConnectionId) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&session);
    }

    /// 仅当当前登记条目仍属于 `generation` 时丢弃它，返回是否删除。
    ///
    /// 用于会话最终回收：同一 `session` 可能已经因为一次新的登录 / 刷新
    /// 签发了更新一代的令牌，旧会话回收时不能把新令牌一并删掉。
    pub fn forget_generation(&self, session: ConnectionId, generation: u64) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.get(&session).is_some_and(|e| e.generation == generation) {
            g.remove(&session);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_id_是随机的且带版本位() {
        let a = ConnectionId::random();
        let b = ConnectionId::random();
        assert_ne!(a, b);
        assert_eq!(a.as_bytes()[6] & 0xf0, 0x40);
        assert_eq!(a.to_hex().len(), 32);
    }

    #[test]
    fn trace_id_可以十六进制往返() {
        let t = TraceId::random();
        assert_eq!(TraceId::parse(&t.to_hex()), Some(t));
        // 带横线的 UUID 写法也要认
        let h = t.to_hex();
        let dashed = format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        );
        assert_eq!(TraceId::parse(&dashed), Some(t));
        assert_eq!(TraceId::parse("不是十六进制"), None);
    }

    #[test]
    fn trace_id_解析多字节输入不会_panic() {
        // 旧实现按 `clean.len()`（字节数）判断 32，然后按字节索引切片。
        // 下面两条都是 32 字节但切在 "€"（3 字节）中间 ⇒ 旧代码直接 panic。
        assert_eq!(
            TraceId::parse(&format!("{}ab", "€".repeat(10))),
            None,
            "32 字节的多字节输入应安全返回 None"
        );
        assert_eq!(
            TraceId::parse(&format!("a{}b", "€".repeat(10))),
            None,
            "首字符是 ASCII、后面是多字节字符时也不能切在字符中间"
        );
        // 2 字节的字符（"é"）按 16 组切出来边界恰好对齐，但每段不是十六进制。
        assert_eq!(TraceId::parse(&"é".repeat(16)), None);
        // 纯 ASCII 大小写十六进制都接受，带横线仍照旧。
        assert_eq!(
            TraceId::parse("00112233445566778899AABBCCDDEEFF"),
            TraceId::parse("00112233-4455-6677-8899-aabbccddeeff")
        );
    }

    #[test]
    fn unhex_对多字节与非法输入安全返回_none() {
        assert_eq!(unhex("48656c6c6f").unwrap(), b"Hello");
        assert_eq!(unhex("48656C6C6F").unwrap(), b"Hello");
        assert_eq!(unhex("0"), None, "奇数长度");
        assert_eq!(unhex("zz"), None, "非十六进制");
        // 6 字节（偶数），但按字节切片会切在 "€" 的中间 ⇒ 旧实现 panic。
        assert_eq!(unhex("€€"), None);
        assert_eq!(unhex("ab€d"), None);
        assert_eq!(unhex("é"), None);
    }

    #[test]
    fn 身份令牌签验往返() {
        let key = IdentityKey::derive("s3cret");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let tok = key.issue("run-1", "alice", Duration::from_secs(300), now);
        assert!(key.verify(&tok, "run-1", "alice", now).is_ok());
        // 换用户 / 换 run_id 都不认
        assert!(key.verify(&tok, "run-2", "alice", now).is_err());
        assert!(key.verify(&tok, "run-1", "bob", now).is_err());
        // 换密钥不认
        let other = IdentityKey::derive("other");
        assert!(other.verify(&tok, "run-1", "alice", now).is_err());
    }

    #[test]
    fn 身份令牌会过期且篡改必失败() {
        let key = IdentityKey::derive("s3cret");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let tok = key.issue("r", "u", Duration::from_secs(60), now);
        let later = now + Duration::from_secs(120);
        assert!(key.verify(&tok, "r", "u", later).is_err(), "过期必须拒绝");

        let mut tampered = tok.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(
            key.verify(&tampered, "r", "u", now).is_err(),
            "改一个字符必须失败"
        );
        assert!(key.verify("v1.1.zz", "r", "u", now).is_err());
        assert!(key.verify("garbage", "r", "u", now).is_err());
    }

    #[test]
    fn 身份令牌的多字节签名与过期时间不会_panic() {
        let key = IdentityKey::derive("s3cret");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let exp = now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 300;
        // 旧 unhex 按字节切片；这些签名长度是偶数但并非全部落在字符边界上。
        for sig in ["€€", "ab€d", "不是十六进制", "éééé"] {
            let tok = format!("v1.{exp}.{sig}");
            assert!(
                key.verify(&tok, "r", "u", now).is_err(),
                "畸形的多字节签名必须被拒绝而不是 panic：{tok:?}"
            );
        }
        // 非 ASCII 的过期时间字段也只是解析失败。
        assert!(key.verify("v1.一二.abcdef", "r", "u", now).is_err());
        // 合法令牌仍然正常。
        let good = key.issue("r", "u", Duration::from_secs(300), now);
        assert!(key.verify(&good, "r", "u", now).is_ok());
    }

    #[test]
    fn 身份令牌的过期时间算术不会溢出() {
        let key = IdentityKey::derive("s3cret");
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        // `now + ttl` 在 TTL 极大时不能溢出 panic。
        let tok = key.issue("r", "u", Duration::from_secs(u64::MAX), now);
        let exp = tok.split('.').nth(1).unwrap().to_string();
        assert_eq!(exp, u64::MAX.to_string(), "过期时间应饱和到 u64::MAX");
        assert!(key.verify(&tok, "r", "u", now).is_ok());

        // `exp + 30` 在 exp=u64::MAX 时也不能溢出（debug 下裸 `+` 会 panic）。
        let max_exp = format!("v1.{}.{}", u64::MAX, "00".repeat(32));
        assert!(key.verify(&max_exp, "r", "u", now).is_err());
    }

    #[test]
    fn 身份密钥不进_debug() {
        let key = IdentityKey::derive("s3cret");
        let s = format!("{key:?}");
        assert!(!s.contains("s3cret"));
        assert!(s.contains("redacted"));
    }

    #[test]
    fn 续传条目过期后取不到() {
        let reg = ResumeRegistry::new();
        let id = ConnectionId::random();
        reg.put(
            id,
            ResumeEntry {
                run_id: "r".into(),
                user: "u".into(),
                trace: TraceId::random(),
                proxies: vec!["u.web".into()],
                expires_at: Instant::now(),
            },
            Duration::from_millis(1),
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(reg.take(id).is_none());
        assert!(reg.is_empty());
    }

    #[test]
    fn 续传条目只能被取一次() {
        let reg = ResumeRegistry::new();
        let id = ConnectionId::random();
        reg.put(
            id,
            ResumeEntry {
                run_id: "r".into(),
                user: "u".into(),
                trace: TraceId::random(),
                proxies: vec![],
                expires_at: Instant::now(),
            },
            Duration::from_secs(30),
        );
        assert!(reg.take(id).is_some());
        assert!(reg.take(id).is_none(), "同一条续传状态不能被复用两次");
    }

    // ---- 一次性续传令牌 ----

    fn now() -> SystemTime {
        SystemTime::now()
    }

    #[test]
    fn 续传令牌签验往返() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        key.verify(&tok, sid, "alice", "cid-1", now())
            .expect("同一组参数应当验得过");
    }

    #[test]
    fn 续传令牌换了任何一项绑定值都失败() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());

        // 换 session
        let other = ConnectionId::random();
        assert!(key.verify(&tok, other, "alice", "cid-1", now()).is_err());
        // 换 user
        assert!(key.verify(&tok, sid, "bob", "cid-1", now()).is_err());
        // 换 client_id
        assert!(key.verify(&tok, sid, "alice", "cid-2", now()).is_err());
        // 篡改签名
        let mut bad = tok.clone();
        bad.pop();
        bad.push(if tok.ends_with('0') { '1' } else { '0' });
        assert!(key.verify(&bad, sid, "alice", "cid-1", now()).is_err());
    }

    #[test]
    fn 续传令牌会过期() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(1), now());
        // 用未来的时间去验：远超过期 + 30 秒宽限
        let future = now() + Duration::from_secs(3600);
        assert!(key.verify(&tok, sid, "alice", "cid-1", future).is_err());
    }

    #[test]
    fn 续传令牌的多字节_nonce_与签名不会_panic() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let now = SystemTime::now();
        let exp = now.duration_since(UNIX_EPOCH).unwrap().as_secs() + 60;
        let nonce = "00112233445566778899aabbccddeeff";
        let sig = "00".repeat(32);

        let bad_tokens = [
            // nonce 是多字节且长度偶数：旧 unhex 切片会切在字符中间。
            format!("r1.{exp}.{}.{sig}", "€€"),
            format!("r1.{exp}.{}.{sig}", "ab€d"),
            // nonce 合法、签名是多字节。
            format!("r1.{exp}.{nonce}.{}", "€€"),
            format!("r1.{exp}.{nonce}.{}", "ab€d"),
            // 2 字节字符按偶数字节对齐，也应当只是普通的“不是十六进制”。
            format!("r1.{exp}.{nonce}.{}", "é".repeat(32)),
            // 非 ASCII 的过期时间同样只是解析失败。
            format!("r1.一.{nonce}.{sig}"),
        ];
        for tok in &bad_tokens {
            assert!(
                key.verify(tok, sid, "alice", "cid-1", now).is_err(),
                "畸形的多字节令牌必须被拒绝而不是 panic：{tok:?}"
            );
        }

        // 合法令牌仍然正常。
        let good = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now);
        assert!(key.verify(&good, sid, "alice", "cid-1", now).is_ok());
    }

    #[test]
    fn 续传令牌的过期时间算术不会溢出() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(u64::MAX), now);
        let exp = tok.split('.').nth(1).unwrap().to_string();
        assert_eq!(exp, u64::MAX.to_string(), "过期时间应饱和到 u64::MAX");
        assert!(key.verify(&tok, sid, "alice", "cid-1", now).is_ok());

        // 待用令牌表 / 续传状态的 `Instant + ttl` 同样不能因极大 TTL panic。
        let table = PendingTokens::new();
        let good = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now);
        assert!(table.issue(sid, good, Duration::from_secs(u64::MAX)));
        assert!(!table.is_empty());
        let reg = ResumeRegistry::new();
        let sid2 = ConnectionId::random();
        reg.put(
            sid2,
            ResumeEntry {
                run_id: "r".into(),
                user: "u".into(),
                trace: TraceId::random(),
                proxies: vec![],
                expires_at: Instant::now(),
            },
            Duration::from_secs(u64::MAX),
        );
        assert!(reg.take(sid2).is_some());
    }

    #[test]
    fn 不同密钥签出的令牌互不认() {
        let a = ResumeKey::derive("secret-a");
        let b = ResumeKey::derive("secret-b");
        let sid = ConnectionId::random();
        let tok = a.issue(sid, "u", "c", Duration::from_secs(60), now());
        assert!(b.verify(&tok, sid, "u", "c", now()).is_err());
    }

    #[test]
    fn 续传密钥不进_debug() {
        let k = ResumeKey::derive("super-secret-value");
        let s = format!("{k:?}");
        assert!(
            !s.contains("super-secret-value"),
            "密钥不能出现在 Debug 里：{s}"
        );
    }

    #[test]
    fn 令牌只能用一次() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, tok.clone(), Duration::from_secs(60));

        table
            .consume(sid, &tok, "alice", "cid-1", &key, now())
            .expect("首次应当成功");
        // 第二次：令牌已被消费
        let e = table
            .consume(sid, &tok, "alice", "cid-1", &key, now())
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("已被使用") || format!("{e:#}").contains("没有待用"),
            "第二次必须失败：{e:#}"
        );
    }

    #[test]
    fn 畸形令牌不会消耗合法客户的凭证() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let good = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, good.clone(), Duration::from_secs(60));

        // 先用一个乱码令牌试图消费
        assert!(table
            .consume(sid, "r1.garbage", "alice", "cid-1", &key, now())
            .is_err());
        // 合法令牌必须仍然可用 —— 校验失败不能消费
        table
            .consume(sid, &good, "alice", "cid-1", &key, now())
            .expect("畸形令牌不该把合法凭证用掉");
    }

    /// Round 10：滚动刷新后旧令牌进入宽限期而不是立刻作废。
    ///
    /// 新令牌是先登记再通过 `ResumeResp` 下发的；对端可能没读到（帧丢了 /
    /// 连接断了），手里只有旧令牌。把旧令牌立刻覆盖会让这种"刷新丢失"
    /// 退化成全新登录，暂停会话的监听器 / 端口全被回收。
    #[test]
    fn 重新签发后旧令牌在宽限期仍可用() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let old = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        let first_gen = table.issue_with_generation(sid, old.clone(), Duration::from_secs(60));
        let new = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        let second_gen = table.issue_with_generation(sid, new.clone(), Duration::from_secs(60));
        assert!(second_gen > first_gen, "每次签发代次必须递增");
        assert_eq!(table.generation(sid), Some(second_gen));

        // 客户端还攥着旧令牌 ⇒ 仍能续传成功。
        table
            .consume(sid, &old, "alice", "cid-1", &key, now())
            .expect("刷新丢失后旧令牌必须在宽限期内仍可用");
        // 任一令牌成功消费后整条移除：新令牌也不能重放。
        assert!(
            table
                .consume(sid, &new, "alice", "cid-1", &key, now())
                .is_err(),
            "旧令牌消费成功后新令牌也必须失效"
        );
        assert_eq!(table.len(), 0, "已消费的会话不能留下条目");
    }

    /// 反向：客户端收到了新令牌并成功续传后，旧令牌也不能被重放。
    #[test]
    fn 新令牌消费后旧令牌也失效() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let old = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, old.clone(), Duration::from_secs(60));
        let new = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, new.clone(), Duration::from_secs(60));
        table
            .consume(sid, &new, "alice", "cid-1", &key, now())
            .expect("新令牌可用");
        assert!(table
            .consume(sid, &old, "alice", "cid-1", &key, now())
            .is_err());
    }

    /// 宽限不等于永久：旧令牌自己的签名过期后必须被 `key.verify` 拒掉。
    #[test]
    fn 旧令牌宽限仍受自身签名过期约束() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let old = key.issue(sid, "alice", "cid-1", Duration::from_secs(10), now());
        table.issue(sid, old.clone(), Duration::from_secs(60));
        let new = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, new.clone(), Duration::from_secs(60));
        // 10s 过期 + 30s 允许的时钟回拨宽限之后，旧令牌才真正过期；
        // 表项还在（新令牌的 TTL 是 60s）。
        let later = now() + Duration::from_secs(41);
        assert!(table
            .consume(sid, &old, "alice", "cid-1", &key, later)
            .is_err());
        // 新令牌仍应可用（上面的失败不能消费表项）。
        table
            .consume(sid, &new, "alice", "cid-1", &key, later)
            .expect("旧令牌过期不应连累新令牌");
    }

    /// 最终回收只删自己那一代：同 session 已经重新签发的新令牌不能被旧会话删掉。
    #[test]
    fn 只有当前一代可以丢弃令牌() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let old = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        let old_gen = table.issue_with_generation(sid, old.clone(), Duration::from_secs(60));
        let new = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        let new_gen = table.issue_with_generation(sid, new.clone(), Duration::from_secs(60));
        assert!(new_gen > old_gen, "每次签发代次必须递增");

        assert!(
            !table.forget_generation(sid, old_gen),
            "旧会话回收不能删掉同 session 新签发的令牌"
        );
        table
            .consume(sid, &new, "alice", "cid-1", &key, now())
            .expect("新令牌必须还在");
        assert!(table.is_empty());

        // 当前代可以删。
        let sid2 = ConnectionId::random();
        let tok = key.issue(sid2, "alice", "cid-1", Duration::from_secs(60), now());
        let gen = table.issue_with_generation(sid2, tok, Duration::from_secs(60));
        assert!(table.forget_generation(sid2, gen));
        assert!(table.is_empty());
    }

    /// 5s 清理器调用的 `sweep`：过期条目清掉，未过期的保留。
    #[test]
    fn sweep_只清理过期令牌() {
        let key = ResumeKey::derive("secret");
        let table = PendingTokens::new();
        let short = ConnectionId::random();
        let long = ConnectionId::random();
        let t1 = key.issue(short, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(short, t1, Duration::from_millis(20));
        let t2 = key.issue(long, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(long, t2, Duration::from_secs(60));

        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(table.sweep(), 1, "只该清掉过期的那一条");
        assert_eq!(table.len(), 1);
        assert!(table.generation(long).is_some());
        assert!(table.generation(short).is_none());
    }

    #[test]
    fn 没有登记过的令牌不可用() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        // 签名合法，但没登记
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        assert!(table
            .consume(sid, &tok, "alice", "cid-1", &key, now())
            .is_err());
    }

    #[test]
    fn 忘记会话后令牌失效() {
        let key = ResumeKey::derive("secret");
        let sid = ConnectionId::random();
        let table = PendingTokens::new();
        let tok = key.issue(sid, "alice", "cid-1", Duration::from_secs(60), now());
        table.issue(sid, tok.clone(), Duration::from_secs(60));
        table.forget(sid);
        assert!(table.is_empty());
        assert!(table
            .consume(sid, &tok, "alice", "cid-1", &key, now())
            .is_err());
    }
}
