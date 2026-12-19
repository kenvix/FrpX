//! 虚拟主机路由表（等价官方 `pkg/util/vhost`）。
//!
//! 职责：持有全局 `VhostTable`，负责路由注册 / 注销 / 查找与同名冲突判定；
//! 域名匹配（精确 → 逐级通配 → `*` 兜底）、最长路径前缀、`routeByHTTPUser`
//! 三级优先级的语义全部收敛在这里。
//!
//! 锁顺序契约：`VhostTable::inner` 的 `RwLock<VhostInner>` 是**唯一**路由表锁。
//! 读者（`lookup` / `contains_domain` / `conflicting_owners`）只拿读锁，
//! 每个请求的路由查找可以并发进行；写者（`register` / `register_many` /
//! `remove_proxy` / `unregister_client`）拿写锁。持锁期间**不**获取任何其它锁（`ClientState`
//! 的连接池锁、`Registry` 的锁都只在锁外调用），因此不存在与连接计数原子量
//! 或连接池锁的嵌套关系。调用方也不得在持有其它锁时回调本模块。
//! 需要失效 HTTP 上游连接池（`super::http::purge_*`）时，也一律在释放路由表
//! 写锁之后调用 —— 路由表锁从不与 `HttpUpstreamPool` 的锁嵌套。
//!
//! 不变量：`inner.exact` / `inner.wildcard` 里的空 `Vec` 在注销路径上立即清掉，
//! map 不堆只增不减的 key；`VhostRoute.client` 恒为服务端握手后持有的
//! `Arc<ClientState>`，归属判定只用 `Arc::ptr_eq`，绝不读客户端自报字段。
//! 写者只有 `register` / `register_many` / `remove_proxy` / `unregister_client`，`lookup` /
//! `contains_domain` 只读；`routes` 只追加/替换，不原地改字段。

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
};

use anyhow::{bail, Result};
use tracing::debug;

use crate::pool::ClientState;

// ---------------------------------------------------------------------------
// 路由表
// ---------------------------------------------------------------------------
/// 虚拟主机的三种形态。
///
/// 路由本身（域名匹配、最长前缀、`routeByHTTPUser`）三种完全共用 —— 都是官方
/// `pkg/util/vhost` 那一套。差别只有两点：
///
/// * **域名从哪来**：http 看 `Host` 头、https 看 ClientHello 的 SNI、
///   tcpmux 看 CONNECT 请求行里的 authority；
/// * **连接怎么交给内网服务**：http 要按帧收发报文、https 原样透传 TLS 字节、
///   tcpmux 是"回合"一次然后变成裸 TCP 隧道。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum VhostKind {
    /// 明文 HTTP。
    Http,
    /// HTTPS（只嗅探 SNI，**不终止 TLS**）。
    Https,
    /// tcpmux：若干条代理共用服务端的 `tcpmuxHTTPConnectPort`，按 CONNECT 的
    /// authority 分发。
    TcpMux,
}

impl VhostKind {
    /// 日志 / 报错里用的名字。
    pub fn label(self) -> &'static str {
        match self {
            VhostKind::Http => "http",
            VhostKind::Https => "https",
            VhostKind::TcpMux => "tcpmux",
        }
    }
}

/// 一条虚拟主机路由。
pub struct VhostRoute {
    pub proxy_name: String,
    pub client: Arc<ClientState>,
    /// 域名（小写）。支持前缀通配 `*.example.com`。
    pub domain: String,
    /// 路径前缀，按长度倒序排列；空表示匹配全部。
    pub locations: Vec<String>,
    pub http_user: String,
    pub http_pwd: String,
    pub route_by_http_user: String,
    pub rewrite_host: String,
    pub req_headers: HashMap<String, String>,
    pub resp_headers: HashMap<String, String>,
    /// 这条路由属于哪种虚拟主机。
    pub kind: VhostKind,
    /// `loadBalancer.group`（空 = 不参与负载均衡组）。
    pub group: String,
    /// `loadBalancer.groupKey`：加入已有组时的认证凭据。
    pub group_key: String,
    /// HTTP 上游连接池的「清池代次」。
    ///
    /// Round 15：NLink 续传 adoption 会**原地复用**同一个 `Arc<VhostRoute>`，
    /// 所以只看路由身份无法区分清池前后取出的 work-conn。每次清池递增此代次，
    /// `PoolKey` 携带取流时的代次；在途请求把旧代次的连接放回池时会被丢弃。
    pub(crate) pool_epoch: AtomicU64,
}

impl VhostRoute {
    /// 当前上游连接池代次（`PoolKey` 用）。
    pub(crate) fn pool_epoch(&self) -> u64 {
        self.pool_epoch.load(Ordering::Acquire)
    }

    /// 让该路由已签出的 `PoolKey` 全部失效（清池 / adoption / 重注册时调用）。
    pub(crate) fn bump_pool_epoch(&self) {
        self.pool_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// 本条路由里**命中且最长**的路径前缀。
    ///
    /// 必须取最长：同一个代理可以配多个 `locations`（例如 `/api` 与 `/api/admin`），
    /// 用 `find` 会退化成"配置里写在前头的赢"，那 `/api/admin` 永远轮不到。
    pub fn match_location(&self, path: &str) -> Option<&str> {
        self.locations
            .iter()
            .filter(|loc| path.starts_with(loc.as_str()))
            .max_by_key(|loc| loc.len())
            .map(|s| s.as_str())
    }

    /// 本路由所属负载均衡组的身份；非分组路由为 `None`。
    ///
    /// 组身份 = `kind + domain + locations + routeByHTTPUser + group`；
    /// **tcpmux 组**额外把 `httpUser + httpPassword` 计入身份。同名 group 但
    /// 域名 / 路径 / 作用域不同不算同一组，不能把不同路由混在一起轮询（官方
    /// `HTTPGroup` / `HTTPSGroup` / `TCPMuxGroup` 同样要求组内成员的路由参数
    /// 一致）。
    ///
    /// `routeByHTTPUser` 同时是官方 `HTTPGroup` / `TCPMuxGroup` 的**组参数**：
    /// 同租户 + 同名 group 的成员 routeBy 必须一致，否则官方在比较 `group_key`
    /// 之前就返回 `ErrGroupParamsInvalid`。scope 里带着 routeBy 会让不同
    /// routeBy 的成员得到不同 scope，所以不能只在 `existing_scope ==
    /// route_scope` 的分支里校验；`register` 在「同租户不同作用域可共存」之前
    /// 另做组参数一致性校验（官方 `HTTPSGroup` 只比较 group/domain，不比较
    /// routeBy，故 HTTPS 维持按 scope 区分）。
    ///
    /// 认证字段只对 tcpmux 计入：tcpmux 的认证发生在**选中成员之后**，只比
    /// 选中成员自己的 `http_user` / `http_pwd`。若不同凭据的成员能共享组，
    /// 认证结果（甚至"要不要认证"）就会随轮询游标变化。官方 `TCPMuxGroup`
    /// 要求组内成员 username/password 完全相同，不一致直接
    /// `ErrGroupParamsInvalid`；这里把认证字段纳入 tcpmux 组身份，并在
    /// `register` 对不一致成员给出同名错误（见那里）。
    ///
    /// HTTP / HTTPS 组不比较认证字段：官方 `HTTPGroup` 只比较 group、domain、
    /// location、routeByHTTPUser，整组用**首个成员**的 RouteConfig 认证；
    /// `HTTPSGroup` 只比较 group、domain（HTTPS 不读 httpUser/httpPassword）。
    /// 因此这里把非 tcpmux 组的认证字段归一成空串，成员可带不同凭据加入；
    /// HTTP 的组级认证在 `register` 加入时同步为首成员凭据（见那里）。
    fn group_scope(&self) -> Option<VhostGroupKey> {
        if self.group.is_empty() {
            return None;
        }
        let mut locations = self.locations.clone();
        locations.sort();
        let (http_user, http_pwd) = match self.kind {
            VhostKind::TcpMux => (self.http_user.clone(), self.http_pwd.clone()),
            VhostKind::Http | VhostKind::Https => (String::new(), String::new()),
        };
        Some(VhostGroupKey {
            kind: self.kind,
            domain: self.domain.clone(),
            locations,
            route_by_http_user: self.route_by_http_user.clone(),
            http_user,
            http_pwd,
            group: self.group.clone(),
        })
    }

    /// 本条分组路由的组凭据是否接受候选 `probe`（**只比组认证字段**）。
    ///
    /// 同租户 + 同组名 + 相同 `group_key`；tcpmux 组还要求
    /// `httpUser` / `httpPassword` 一致（HTTP / HTTPS 组用首成员凭据，
    /// 不比较候选的认证字段）。`domain` / `locations` /
    /// `routeByHTTPUser` 属于组参数而不是组凭据：知道密钥的候选即使想
    /// 换作用域，也仍持有该组密钥，可用于「整会话回收前是否已授权」的
    /// 判断（见 [`VhostTable::candidate_authorized_for_client_groups`]）。
    ///
    /// 调用方必须先确认 `self.group` 非空。
    fn group_auth_matches(&self, probe: &VhostReclaimProbe<'_>) -> bool {
        self.client.user == probe.user
            && self.group == probe.group
            && nfrp_common::frp::msg::constant_time_eq(&self.group_key, probe.group_key)
            && (self.kind != VhostKind::TcpMux
                || (nfrp_common::frp::msg::constant_time_eq(&self.http_user, probe.http_user)
                    && nfrp_common::frp::msg::constant_time_eq(&self.http_pwd, probe.http_pwd)))
    }
}

/// 一个 vhost 负载均衡组的身份（组内成员这些项必须全同）。
///
/// `http_user` / `http_pwd` 只对 tcpmux 有值：认证是组级属性，不能随轮询
/// 选中哪条路由而改变（官方 `TCPMuxGroup` 要求组内成员 username/password
/// 相同，否则 `ErrGroupParamsInvalid`）。HTTP / HTTPS 组恒为空串，允许成员
/// 携带不同凭据（官方 `HTTPGroup` 以首成员 RouteConfig 认证整组，
/// `HTTPSGroup` 不使用这两个字段）。
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Clone, Hash)]
struct VhostGroupKey {
    kind: VhostKind,
    domain: String,
    /// 排序后的 locations，成员间书写顺序不影响组身份。
    locations: Vec<String>,
    route_by_http_user: String,
    http_user: String,
    http_pwd: String,
    group: String,
}

// 手写 `PartialEq`：tcpmux 组的 `http_user` / `http_pwd` 也用常量时间比较
// （与 `group_key` / `handle_tcpmux` 的凭据比较同一口径），其余字段仍可用 `==`。
impl PartialEq for VhostGroupKey {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.domain == other.domain
            && self.locations == other.locations
            && self.route_by_http_user == other.route_by_http_user
            && nfrp_common::frp::msg::constant_time_eq(&self.http_user, &other.http_user)
            && nfrp_common::frp::msg::constant_time_eq(&self.http_pwd, &other.http_pwd)
            && self.group == other.group
    }
}

impl Eq for VhostGroupKey {}

#[derive(Default)]
struct VhostInner {
    /// 精确域名 → 路由列表
    exact: HashMap<String, Vec<Arc<VhostRoute>>>,
    /// 通配后缀（`*.example.com` 记作 `example.com`）→ 路由列表
    wildcard: HashMap<String, Vec<Arc<VhostRoute>>>,
    /// 每个负载均衡组的轮询游标（按组身份隔离）。
    ///
    /// 组被完全摘掉（最后一个成员 CloseProxy / 断开 / 回收）后由
    /// [`VhostInner::prune_group_rr`] 清掉，不会只增不减。
    group_rr: HashMap<VhostGroupKey, AtomicU64>,
}

impl VhostInner {
    /// 丢掉已经没有任何路由引用的组轮询游标。
    fn prune_group_rr(&mut self, removed: &[Arc<VhostRoute>]) {
        if self.group_rr.is_empty() {
            return;
        }
        for route in removed {
            let Some(scope) = route.group_scope() else {
                continue;
            };
            let bucket = match route.domain.strip_prefix("*.") {
                Some(suffix) => self.wildcard.get(suffix),
                None => self.exact.get(&route.domain),
            };
            let live = bucket.is_some_and(|routes| {
                routes
                    .iter()
                    .any(|r| r.group_scope().as_ref() == Some(&scope))
            });
            if !live {
                self.group_rr.remove(&scope);
            }
        }
    }
}

/// 全局虚拟主机路由表。
#[derive(Default)]
pub struct VhostTable {
    pub(crate) nginx: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// 见模块头部的锁顺序契约：`lookup` 只拿**读锁**，不再把每个请求串行化。
    inner: RwLock<VhostInner>,
}

/// "这两条路由属于同一个客户端吗"。
///
/// 用 `Arc::ptr_eq` 比**连接身份**，而不是比客户端可自报的字段：
/// `VhostRoute.client` 是服务端在握手后持有的 `Arc<ClientState>`，
/// 客户端无法伪造。与 `unregister_client` 用的是同一套判据。
fn same_owner(a: &VhostRoute, b: &VhostRoute) -> bool {
    Arc::ptr_eq(&a.client, &b.client)
}

/// 一次路径匹配的结果。
///
/// 绝大多数域名只有一条候选路由；`One` 让热路径不用分配候选 `Vec`，也不用
/// 为了比较长度而构造中间 `String`（最终返回的 `loc: String` 仍只分配一次）。
/// 只有并列最长前缀（负载均衡组）才需要 `Many`。
enum Matched<'a> {
    One {
        route: &'a Arc<VhostRoute>,
        loc: &'a str,
    },
    Many {
        candidates: Vec<&'a Arc<VhostRoute>>,
        loc: &'a str,
    },
}

/// 在一张域名桶里找"最长匹配路径"的路由。
///
/// `exact_user` 分两轮：先只认"用户名精确匹配"的路由，找不到才退到
/// "不限用户名"的兜底路由。顺序必须这样，不能混在一轮里 —— 兜底路由的
/// `route_by_http_user` 是空串，混着扫的话它先注册就会把精确路由盖掉
/// （官方 `getExactOrAllUsersLocked` 也是这个顺序）。
///
/// 同一域名、同一最长路径下可能有多条候选（负载均衡组的多个成员）。这里
/// 返回**全部并列最长**的候选，由 [`choose_candidate`] 按组轮询选一条。
fn match_list<'a>(
    list: &'a [Arc<VhostRoute>],
    path: &str,
    auth_user: Option<&str>,
    kind: VhostKind,
    exact_user: bool,
) -> Option<Matched<'a>> {
    let wanted = auth_user.unwrap_or("");
    let mut best: Option<&'a Arc<VhostRoute>> = None;
    let mut best_loc: &'a str = "";
    let mut best_len = 0usize;
    // 只有出现并列最长前缀时才分配：第一条达到最长前缀的候选 + 并列候选。
    // 单候选路径保持零分配（`Vec::new()` 不申请堆内存）。
    let mut tied: Vec<&'a Arc<VhostRoute>> = Vec::new();

    for route in list {
        if route.kind != kind {
            continue;
        }
        if exact_user {
            if route.route_by_http_user.is_empty() || route.route_by_http_user != wanted {
                continue;
            }
        } else if !route.route_by_http_user.is_empty() {
            continue;
        }
        let Some(loc) = route.match_location(path) else {
            continue;
        };
        let len = loc.len();
        match best {
            None => {
                best = Some(route);
                best_loc = loc;
                best_len = len;
            }
            Some(_) if len > best_len => {
                best = Some(route);
                best_loc = loc;
                best_len = len;
                tied.clear();
            }
            Some(current) if len == best_len => {
                // 首条并列候选：先把当前 best 补到最前面，保持旧实现的顺序。
                if tied.is_empty() {
                    tied.push(current);
                }
                tied.push(route);
            }
            Some(_) => {}
        }
    }

    let best = best?;
    if tied.is_empty() {
        Some(Matched::One {
            route: best,
            loc: best_loc,
        })
    } else {
        Some(Matched::Many {
            candidates: tied,
            loc: best_loc,
        })
    }
}

/// 在并列的最长前缀候选里选一条：
/// * 只有一个 ⇒ 就是它（快路径）；
/// * 多个 ⇒ 同一负载均衡组的成员，按组游标轮询（Round 10）。
///   优先未暂停 / 未停止的成员（NLink 续传窗口内该成员暂时不能配对
///   工作连接，跳过它可让同组其他成员继续服务）；全都不可用时退回
///   全体，让数据面按原行为回 502 而不是 404。
fn choose_candidate(g: &VhostInner, matched: Matched<'_>) -> (Arc<VhostRoute>, usize) {
    match matched {
        Matched::One { route, loc } => (Arc::clone(route), loc.len()),
        Matched::Many { candidates, loc } => {
            // 常见的组内全员存活路径不再分配 `live` 副本。
            let all_live = candidates
                .iter()
                .all(|r| !r.client.is_suspended() && !r.client.is_stopped());
            let live: Vec<&Arc<VhostRoute>>;
            let pool: &[&Arc<VhostRoute>] = if all_live {
                &candidates
            } else {
                live = candidates
                    .iter()
                    .filter(|r| !r.client.is_suspended() && !r.client.is_stopped())
                    .copied()
                    .collect();
                if live.is_empty() {
                    &candidates
                } else {
                    &live
                }
            };
            let idx = pool[0]
                .group_scope()
                .and_then(|scope| g.group_rr.get(&scope))
                .map(|counter| counter.fetch_add(1, Ordering::Relaxed) as usize % pool.len())
                .unwrap_or(0);
            (Arc::clone(pool[idx]), loc.len())
        }
    }
}

impl VhostTable {
    /// One representative per domain, regardless of path and backend count.
    #[cfg(unix)]
    pub(crate) fn http_domains(&self, out: &mut Vec<Arc<VhostRoute>>) {
        out.clear();
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        out.extend(
            g.exact
                .values()
                .chain(g.wildcard.values())
                .filter_map(|bucket| bucket.iter().find(|r| r.kind == VhostKind::Http).cloned()),
        );
    }

    fn publish_routes(&self) {
        if let Some(notify) = self.nginx.get() {
            notify();
        }
    }

    /// 一次注册多条路由：整体成功，否则回滚本次尝试的全部改动。
    ///
    /// 多域名 `NewProxy`（`customDomains` + `subdomain`）必须作为一笔事务生效。
    /// 早先 `register_vhost` 逐域名调用 [`Self::register`]；后续域名冲突时前面
    /// 已插入的路由留在表里，而 `client.add_proxy` 尚未执行 ⇒ 域名在线却不在
    /// `ClientState.proxies` 中，既绕过 `maxProxies` / `proxies_active` 记账，
    /// 也隐藏于 `/api/status`。
    ///
    /// 这里在**同一次** `inner` 写锁内注册全部路由：任何一条失败都会按逆序
    /// 恢复本次触及的域名桶（包括被本次尝试替换掉的原路由）与组轮询游标，
    /// 使失败等价于从未尝试。成功后才在锁外清掉被替换旧路由的 HTTP 上游池。
    pub fn register_many(&self, routes: Vec<Arc<VhostRoute>>) -> Result<()> {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut publish = false;
        // 所有域名注册成功后再更新轮询游标。
        let mut groups = Vec::new();
        // 每步只快照本次碰到的桶（精确 / 通配 + 域名键），回滚按逆序恢复。
        let mut undo: Vec<(bool, String, Vec<Arc<VhostRoute>>)> = Vec::with_capacity(routes.len());
        let mut replaced_all: Vec<Arc<VhostRoute>> = Vec::new();
        for route in routes {
            let (wildcard, key) = match route.domain.strip_prefix("*.") {
                Some(suffix) => (true, suffix.to_string()),
                None => (false, route.domain.clone()),
            };
            let before = if wildcard {
                g.wildcard.get(&key).cloned().unwrap_or_default()
            } else {
                g.exact.get(&key).cloned().unwrap_or_default()
            };
            if !publish && route.kind == VhostKind::Http && self.nginx.get().is_some() {
                publish = !before.iter().any(|r| r.kind == VhostKind::Http);
            }
            match Self::register_locked(&mut g, route, &mut groups) {
                Ok(replaced) => {
                    undo.push((wildcard, key, before));
                    replaced_all.extend(replaced);
                }
                Err(err) => {
                    // 失败这一步本身也可能在 `entry(...).or_default()` 里新建了
                    // 空桶后才 bail（尚未调用 `undo.push`）；先把它恢复到调用前，
                    // 再逆序恢复此前成功的那几步。
                    let map = if wildcard {
                        &mut g.wildcard
                    } else {
                        &mut g.exact
                    };
                    if before.is_empty() {
                        map.remove(&key);
                    } else {
                        map.insert(key, before);
                    }
                    for (wildcard, key, before) in undo.into_iter().rev() {
                        // 空 `Vec` = 本次尝试前这个桶不存在（或为空），
                        // 回滚时直接删 key，不留下空桶。
                        let map = if wildcard {
                            &mut g.wildcard
                        } else {
                            &mut g.exact
                        };
                        if before.is_empty() {
                            map.remove(&key);
                        } else {
                            map.insert(key, before);
                        }
                    }
                    drop(g);
                    return Err(err);
                }
            }
        }
        for scope in groups {
            g.group_rr.entry(scope).or_insert_with(|| AtomicU64::new(0));
        }
        g.prune_group_rr(&replaced_all);
        drop(g);
        if publish {
            self.publish_routes();
        }
        for old in replaced_all {
            super::http::purge_route_upstreams(&old);
        }
        Ok(())
    }

    /// 注册单条路由；等价于 [`Self::register_many`] 只传入这一条。
    pub fn register(&self, route: Arc<VhostRoute>) -> Result<()> {
        self.register_many(vec![route])
    }

    /// 注册路由；同一域名 + 同一路径前缀冲突时报错（与 frp 行为一致）。
    ///
    /// **"这条路由是不是我的"必须同时比客户端身份，
    /// 不能只比代理名。**
    ///
    /// 原先这里三处都只比 `proxy_name`：
    ///
    /// ```ignore
    /// let same_proxy = existing.proxy_name == route.proxy_name;
    /// ...
    /// list.retain(|r| r.proxy_name != route.proxy_name);
    /// ```
    ///
    /// 而 `proxy_name` 是**线协议名** `{user}.{name}`，其中的 `user` 由客户端在
    /// 登录报文里**自报**（`serve.rs:774` 的 `login.user`），默认配置（无 `[[roles]]`）
    /// 下 `role_for` 对任何用户名都返回 unrestricted（`security.rs:785`）。
    ///
    /// 于是两个**不同租户**只要声明同一个 `user`，就得到**同一个 wire name**：
    /// `same_proxy` 为真 ⇒ 冲突检查被跳过 ⇒ `retain` 把**对方**的路由删掉 ⇒
    /// 攻击者顶掉受害者已生效的域名，之后发往该域名的**全部流量**（含 Cookie、
    /// Authorization）都改投攻击者的内网服务。
    ///
    /// 实测（`tmp/audit4-probe-vhost-hijack.py`）：受害者注册后 `web.test` 回
    /// `I-AM-VICTIM`，攻击者用同一 `user` 注册同名代理后变成 `I-AM-ATTACKER`。
    ///
    /// 对照：**TCP 端口那条路径没有这个洞**（`registry.rs:573` 用的是
    /// `same_client(&b.client, &client) && b.proxy_name == proxy_name`）。
    /// 也就是说"这条代理是不是我的"这个判断，仓库里**已经有一处写对了**，
    /// 只是没铺到 vhost。本函数与下面的 `remove_proxy` 就是把那半截补上。
    fn register_locked(
        g: &mut VhostInner,
        mut route: Arc<VhostRoute>,
        groups: &mut Vec<VhostGroupKey>,
    ) -> Result<Vec<Arc<VhostRoute>>> {
        let list = if let Some(suffix) = route.domain.strip_prefix("*.") {
            g.wildcard.entry(suffix.to_string()).or_default()
        } else {
            g.exact.entry(route.domain.clone()).or_default()
        };
        for existing in list.iter() {
            // HTTP / HTTPS / tcpmux 各有独立监听器/选区；同一域名可以同时
            // 注册 http 与 https，不能互相判成路径占用冲突。
            if existing.kind != route.kind {
                continue;
            }
            // 同一个客户端 + 同一个名字，才算"同一条代理的重复注册"。
            let same_proxy =
                same_owner(existing, &route) && existing.proxy_name == route.proxy_name;
            // 只有**完全相同**的路径才算冲突。
            //
            // 早先这里把"前缀互相包含"也算冲突（`/api` 与 `/api/admin` 不能共存），
            // 但路由本来就是按**最长前缀**匹配的，嵌套路径之间并没有歧义，
            // 官方 frp 也是按精确路径去重、允许嵌套的。
            let duplicate = existing
                .locations
                .iter()
                .any(|a| route.locations.iter().any(|b| a == b));
            // `route_by_http_user` 的**合法用途**：**同一个租户**自己在
            //   同一「域名 + 路径」上开多条路由，靠访问者用户名区分
            //   （官方 tcpmux 的 "Route by HTTP user" 就是这个拓扑）。
            //
            // **跨租户一律算冲突**，
            //   不许用 `route_by_http_user` 逃逸归属判定。
            //
            // 原先是 `duplicate && same_scope`（作用域**相同**才算冲突），
            // 于是**跨租户 + 作用域不同**这一组合被放行。而
            // `route_by_http_user` **完全由客户端自报、注册时全仓无校验**
            // （`serve.rs` → `msg.rs` 直传；`CompiledRbac::check_proxy` 从不读它）。
            //
            // 攻击链（实测可复现）：
            //   ① 受害者 B 注册 `custom_domains=["web.test"]` + `locations=["/"]`，
            //      未配 `routeByHTTPUser`（默认空串 ⇒ 兜底路由）；
            //   ② 攻击者 A 注册**同样的域名与路径**，但带 `routeByHTTPUser="alice"`；
            // ③ `same_proxy=false`（H1 已拦）、`duplicate=true`、
            //      **`same_scope=false`** ⇒ 冲突检查跳过 ⇒ 攻击者路由入表，
            //      且**返回注册成功、无任何告警**；
            //   ④ 之后**带 `Authorization: Basic alice:...` 的访客请求**会在
            //      `lookup` 的第 1 轮（`exact_user=true`）命中攻击者的路由
            //      ⇒ 流量改投攻击者内网服务 —— 可读取其 Authorization / Cookie
            //      （**凭证收割**）并返回任意响应（钓鱼）。
            //      而 `same_scope` 永久为 false ⇒ 受害者之后怎么重注册都不冲突，
            //      域名被**静默寄生**。
            //
            // 关于审计报告给的修法：它建议
            //   `same_scope = same_owner(existing,&route) && existing.route_by_http_user == route.route_by_http_user`。
            //   **那个写法是错的**（本轮实测核对）：跨租户攻击时 `same_owner` 本来就是
            //   false，改完 `same_scope` 仍是 false、结论**完全不变**（对攻击无效）；
            //   反而在"跨租户 + 作用域相同"时把原本生效的冲突检查**关掉**了
            //   —— 等于**新开一个洞**。这正是"审计建议不能照抄"的又一例。
            //
            // 正确判据（本处实现）：**豁免共存的前提是"同一个租户"**，
            //   与作用域是否相同无关：
            //   * 同租户 + 作用域不同 ⇒ 允许共存（自己的二级路由）；
            //   * 同租户 + 作用域相同 ⇒ 冲突（真重复）；
            //   * 跨租户 ⇒ 一律冲突。
            //
            // 这是一处**有意的行为收紧**：跨租户共用域名 + 路径、靠
            //   `routeByHTTPUser` 区分，从本版起不再允许。同租户的多作用域
            //   拓扑（官方 tcpmux 文档里的用法）**不受影响**。
            //   理由：服务端无法分辨"合法的跨租户多作用域"与"寄生劫持"，
            //   而后者能直接收割凭据 —— 收紧比放开安全。
            let same_scope = existing.route_by_http_user == route.route_by_http_user;
            let cross_owner = !same_owner(existing, &route);
            // ---- 负载均衡组（Round 10）----
            //
            // 官方 `loadBalancer.group`：同组、同 `kind + domain + locations
            // + routeByHTTPUser`、同租户、且 `group_key` 一致的成员共用一条
            // 路由，由 `lookup` 轮询分摊。tcpmux 还要求 `httpUser +
            // httpPassword` 一致（官方 `TCPMuxGroup`）；HTTP/HTTPS 不比较
            // 认证字段（官方 `HTTPGroup` 用首成员凭据认证整组）。校验通过
            // ⇒ 允许共存（`continue`）；组参数不一致（HTTP / tcpmux 的
            // routeByHTTPUser、tcpmux 的 httpUser/httpPassword）先报
            // `group params invalid`，其余不是同一组身份时退回原来的冲突规则。
            if !same_proxy && duplicate {
                if let (Some(existing_scope), Some(route_scope)) =
                    (existing.group_scope(), route.group_scope())
                {
                    // 官方 `HTTPGroup` / `TCPMuxGroup` 先比较组参数、再比较
                    // `groupKey`，不一致直接 `ErrGroupParamsInvalid`：
                    //   * HTTPGroup：domain / location / routeByHTTPUser；
                    //   * TCPMuxGroup：domain / routeByHTTPUser / username / password；
                    //   * HTTPSGroup：只比较 group / domain，不看 routeByHTTPUser
                    //     与 httpUser / httpPassword。
                    // `routeByHTTPUser` 也在 `group_scope` 里，所以 routeBy 不同的
                    // 成员 scope 也不同；若只在 `existing_scope == route_scope`
                    // 分支里校验，同租户（尤其同客户端）的第二条路由会落入
                    // 「同租户 + 作用域不同 ⇒ 允许共存」，绕过组参数检查
                    // （v14：同客户端 tcpmux 组 routeBy 不同曾被接受，官方却报
                    // group params invalid）。因此这里先按 group 名 + 租户比较
                    // 组参数；scope 相等时这些字段必然相等，不会误伤加入路径。
                    if existing.group == route.group
                        && existing.client.user == route.client.user
                        && matches!(route.kind, VhostKind::Http | VhostKind::TcpMux)
                    {
                        let route_by_mismatch =
                            existing.route_by_http_user != route.route_by_http_user;
                        // tcpmux 的认证是组级属性：官方 `TCPMuxGroup` 要求整组
                        // username/password 相同。Round 21 前认证字段不在组
                        // 身份里，匿名 / 错密码的 CONNECT 会随轮询落到不同凭据
                        // 的成员上（实测 6/12 匿名 CONNECT 拿到 200）。
                        let auth_mismatch = route.kind == VhostKind::TcpMux
                            && (!nfrp_common::frp::msg::constant_time_eq(
                                &existing.http_user,
                                &route.http_user,
                            ) || !nfrp_common::frp::msg::constant_time_eq(
                                &existing.http_pwd,
                                &route.http_pwd,
                            ));
                        if route_by_mismatch || auth_mismatch {
                            debug!(
                                domain = %route.domain,
                                group = %route.group,
                                proxy = %route.proxy_name,
                                route_by_http_user = %route.route_by_http_user,
                                "vhost 负载均衡组成员组参数不一致"
                            );
                            let params = if route.kind == VhostKind::TcpMux {
                                "routeByHTTPUser / httpUser / httpPassword"
                            } else {
                                "routeByHTTPUser"
                            };
                            bail!(
                                "group params invalid: 负载均衡组成员必须使用相同的 {}（域名 {}）",
                                params,
                                route.domain
                            );
                        }
                    }
                    if existing_scope == route_scope {
                        if existing.client.user != route.client.user {
                            // 跨租户不能靠 group 名共享路由（与 TCP 组的
                            // `owner_user` 判定 / 原 vhost 跨租户一律冲突同口径）。
                            debug!(
                                domain = %route.domain,
                                group = %route.group,
                                "vhost 负载均衡组跨租户加入被拒"
                            );
                        } else if !nfrp_common::frp::msg::constant_time_eq(
                            &existing.group_key,
                            &route.group_key,
                        ) {
                            // 组名对得上但密钥不对：与 TCP 组 ErrGroupAuthFailed 同义。
                            // 常量时间比较，避免按字节泄露密钥前缀。
                            debug!(
                                domain = %route.domain,
                                group = %route.group,
                                "vhost 负载均衡组 group_key 校验失败"
                            );
                        } else {
                            // HTTPGroup 的组级认证 = **首个成员**注册时的
                            // RouteConfig.Username/Password。NFRP 每个成员各持
                            // 一条 VhostRoute，`handle_http` 只校验轮询选中成员
                            // 的 http_user/http_pwd；因此后加入的 HTTP 成员在
                            // 这里把认证字段同步成首成员的值，轮询到任一成员
                            // 都等价于官方首成员认证（首成员离组后剩余成员仍
                            // 沿用该组凭据，与官方 vhost 路由保留首成员
                            // RouteConfig 一致）。HTTPS 不读这两个字段，保留
                            // 成员自身配置即可。
                            if route.kind == VhostKind::Http {
                                if let Some(inner) = Arc::get_mut(&mut route) {
                                    inner.http_user = existing.http_user.clone();
                                    inner.http_pwd = existing.http_pwd.clone();
                                } else {
                                    debug!(
                                        domain = %route.domain,
                                        group = %route.group,
                                        proxy = %route.proxy_name,
                                        "vhost HTTP 组成员路由被共享，无法同步首成员认证配置"
                                    );
                                }
                            }
                            debug!(
                                domain = %route.domain,
                                group = %route.group,
                                proxy = %route.proxy_name,
                                "vhost 负载均衡组加入成功"
                            );
                            continue;
                        }
                        bail!(
                            "域名 {} 的路径已被占用（可能与 group / group_key 配置有关，详情见服务端日志）",
                            route.domain
                        );
                    }
                }
                if cross_owner || same_scope {
                    // **文案不再回显占用者的代理名**。
                    //
                    // 原先这里是 `"域名 {} 的路径已被代理 {} 占用"`，把
                    // `existing.proxy_name`（带租户前缀的**线上全名**，
                    // 如 `alice.site`）原样回给了调用方。实测可复现：
                    //
                    // ```json
                    // {"error":"域名 alice-internal.corp.local 的路径已被代理 alice.site 占用"}
                    // ```
                    //
                    // # 为什么这是问题
                    //
                    // 1. **同轮已经修过同类问题**：`registry.rs::reserve_port` 的
                    // 端口冲突文案已被刻意统一成"不含占用者"（见那里的 L14 注释），
                    //    **这条漏了** —— 又一次"防线没铺满"。
                    // 2. 它把**别人的代理名**送出来，而代理名正是 D-4/D-2 那类
                    //    攻击所需的"别家租户的名字"。
                    // 3. 它的可复现性取决于 `detailed_errors_to_client`
                    //    （默认 `true`，与官方一致）—— 但"要不要回显**别人的**名字"
                    //    不该由那个面向**自己配置排查**的通用开关决定。
                    //
                    // # 修法
                    //
                    // 照搬 `registry.rs` 的做法：回一条只承认"冲突"的固定文案，
                    // 细节（域名 + 占用者）走 `debug!` 只进服务端日志。
                    // 注意**保留 route.domain**：它是**调用方自己请求的**域名，
                    //   不是别人的信息，回显它有助于用户排查自己的配置。
                    debug!(
                        domain = %route.domain,
                        occupied_by = %existing.proxy_name,
                        "http 路由冲突（细节仅服务端可见）"
                    );
                    bail!("域名 {} 的路径已被占用（详情见服务端日志）", route.domain);
                }
            }
        }
        // 只清理**自己**的旧路由（同一客户端 + 同名），不再误删别人的。
        // 先把被替换的旧路由记下来：它们留在 HTTP 上游池里的空闲 work-conn
        // 连着旧 localAddr，释放路由表写锁后要按路由身份清掉。
        let replaced: Vec<Arc<VhostRoute>> = list
            .iter()
            .filter(|r| {
                r.kind == route.kind && same_owner(r, &route) && r.proxy_name == route.proxy_name
            })
            .cloned()
            .collect();
        list.retain(|r| {
            !(r.kind == route.kind && same_owner(r, &route) && r.proxy_name == route.proxy_name)
        });
        if let Some(scope) = route.group_scope() {
            groups.push(scope);
        }
        list.push(route);
        Ok(replaced)
    }

    /// 摘掉某一条代理注册的全部路由（客户端主动 `CloseProxy`）。
    ///
    /// 早先只有 `unregister_client`，于是客户端单独关掉一个 http 代理时，
    /// 域名仍然留在表里：重连再注册同一个域名会被判成路径冲突，
    /// 而且请求还会被路由到一个已经关掉的代理上。
    ///
    /// 本函数原先也**只比名字**，
    /// 于是客户端 A 对 `"victim.web"` 调一次 `CloseProxy`，就能把**受害者 B**
    /// 的路由一起摘掉 —— 一次不需要任何权限的拒绝服务（B 的隧道在自己的客户端
    /// 还活着的情况下对外静默失效）。现在必须带客户端身份。
    pub fn remove_proxy(&self, client: &Arc<ClientState>, proxy_name: &str) -> bool {
        let (removed, removed_routes) = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut removed = false;
            let mut removed_routes: Vec<Arc<VhostRoute>> = Vec::new();
            for list in g.exact.values_mut() {
                let before = list.len();
                list.retain(|r| {
                    let hit = Arc::ptr_eq(&r.client, client) && r.proxy_name == proxy_name;
                    if hit {
                        removed_routes.push(Arc::clone(r));
                    }
                    !hit
                });
                removed |= list.len() != before;
            }
            for list in g.wildcard.values_mut() {
                let before = list.len();
                list.retain(|r| {
                    let hit = Arc::ptr_eq(&r.client, client) && r.proxy_name == proxy_name;
                    if hit {
                        removed_routes.push(Arc::clone(r));
                    }
                    !hit
                });
                removed |= list.len() != before;
            }
            g.exact.retain(|_, v| !v.is_empty());
            g.wildcard.retain(|_, v| !v.is_empty());
            g.prune_group_rr(&removed_routes);
            (removed, removed_routes)
        };
        // 锁外清池：CloseProxy 之后旧注册的空闲 work-conn 仍连着旧 localAddr，
        // 不能让同名重注册（或管理员 remove+add）复用。
        if self.nginx.get().is_some() && removed_routes.iter().any(|r| r.kind == VhostKind::Http) {
            self.publish_routes();
        }
        for route in &removed_routes {
            route.bump_pool_epoch();
        }
        super::http::purge_proxy_upstreams(client, proxy_name);
        removed
    }

    /// NLink 续传直接复用旧注册（`adopted`）时，清掉该代理留在 HTTP 上游
    /// 连接池里的空闲 work-conn。
    ///
    /// 续传复用不会走 [`Self::register`] / [`Self::remove_proxy`]，所以那两处
    /// 的池失效钩子都不会触发；而 `NewProxy` 的 wire 指纹看不到客户端侧的
    /// `localAddr` / plugin target，改过之后旧的空闲 work-conn 仍连着旧后端。
    /// 这里按 `(client, proxy_name)` 做一次不改变路由的定向清池。
    pub(crate) fn purge_proxy_upstreams(&self, client: &Arc<ClientState>, proxy_name: &str) {
        // 先递增**仍在路由表里**的匹配路由代次：续传 adoption 不换 `Arc`，
        // 在途请求手里持有的是旧代次 `PoolKey`；它们返回时 `put` 会据此丢弃，
        // 而不是把旧后端的连接重新塞回采纳后的路由池里。
        let routes: Vec<Arc<VhostRoute>> = {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            g.exact
                .values()
                .chain(g.wildcard.values())
                .flatten()
                .filter(|r| Arc::ptr_eq(&r.client, client) && r.proxy_name == proxy_name)
                .cloned()
                .collect()
        };
        for route in &routes {
            route.bump_pool_epoch();
        }
        super::http::purge_proxy_upstreams(client, proxy_name);
    }

    /// 客户端断开时清掉它注册的所有路由。
    pub fn unregister_client(&self, client: &Arc<ClientState>) {
        let removed_routes: Vec<Arc<VhostRoute>> = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut removed_routes = Vec::new();
            for list in g.exact.values_mut() {
                list.retain(|r| {
                    let hit = Arc::ptr_eq(&r.client, client);
                    if hit {
                        removed_routes.push(Arc::clone(r));
                    }
                    !hit
                });
            }
            for list in g.wildcard.values_mut() {
                list.retain(|r| {
                    let hit = Arc::ptr_eq(&r.client, client);
                    if hit {
                        removed_routes.push(Arc::clone(r));
                    }
                    !hit
                });
            }
            g.exact.retain(|_, v| !v.is_empty());
            g.wildcard.retain(|_, v| !v.is_empty());
            g.prune_group_rr(&removed_routes);
            removed_routes
        };
        // 客户端断开：它名下所有代理的空闲 HTTP 上游流一并清掉（锁外）。
        if self.nginx.get().is_some() && removed_routes.iter().any(|r| r.kind == VhostKind::Http) {
            self.publish_routes();
        }
        for route in &removed_routes {
            route.bump_pool_epoch();
        }
        super::http::purge_client_upstreams(client);
    }

    /// 按域名 + 路径查路由（精确优先，其次通配）。
    ///
    /// **只拿读锁**：多个请求可以并发查表。单个候选（绝大多数请求）走
    /// 不分配候选 `Vec`、不构造中间 `String` 的快速路径；只有并列最长
    /// 前缀的负载均衡组候选才收集候选并按组游标轮询。
    pub fn lookup(
        &self,
        host: &str,
        path: &str,
        auth_user: Option<&str>,
        kind: VhostKind,
    ) -> Option<(Arc<VhostRoute>, String)> {
        self.lookup_match(host, path, auth_user, kind)
            .map(|(route, len)| (route, path[..len].to_owned()))
    }

    /// 返回路由和匹配前缀的字节长度，转发请求时无需复制路径。
    pub(super) fn lookup_match(
        &self,
        host: &str,
        path: &str,
        auth_user: Option<&str>,
        kind: VhostKind,
    ) -> Option<(Arc<VhostRoute>, usize)> {
        // 小写化只在 Host 真的含 ASCII 大写时才分配；典型的小写 Host 直接借用。
        let bare = host.trim().trim_end_matches('.');
        let lowered: std::borrow::Cow<'_, str> = if bare.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(bare.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(bare)
        };
        let host: &str = &lowered;
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());

        // 同一张表里也要两轮：先精确用户名、再兜底（见 `match_list` 的说明）
        let in_table = |list: Option<&Vec<Arc<VhostRoute>>>| -> Option<(Arc<VhostRoute>, usize)> {
            let list = list?;
            if auth_user.is_some_and(|user| !user.is_empty()) {
                if let Some(matched) = match_list(list, path, auth_user, kind, true) {
                    return Some(choose_candidate(&g, matched));
                }
            }
            match_list(list, path, auth_user, kind, false).map(|m| choose_candidate(&g, m))
        };

        if let Some(hit) = in_table(g.exact.get(host)) {
            return Some(hit);
        }
        // 候选域名的顺序 = 官方 `getByRoute`：精确域名 → 逐级通配 → `*`。
        // 通配走查要求"替换后至少还剩三段"（`*.example.com`），否则 `a.b` 会去
        // 匹配 `*.b`、`example.com` 会匹配 `*.com` —— 官方明确不让这样兜底。
        //
        // 不再构造 `Vec<String>` + `labels[i..].join(".")`：每级后缀都是
        // `host` 的切片，直接按 `&str` 查表（每请求省掉一批分配）。
        if !g.wildcard.is_empty() && host.len() <= 253 {
            let mut suffix = host;
            while let Some(dot) = suffix.find('.') {
                suffix = &suffix[dot + 1..];
                // 至少还要有一个点（两段）才允许命中通配。
                if !suffix.contains('.') {
                    break;
                }
                if let Some(hit) = in_table(g.wildcard.get(suffix)) {
                    return Some(hit);
                }
            }
        }
        // 全部域名都不中时看有没有 `*` 兜底代理（官方 `getByRoute` 的最后一步）
        in_table(g.exact.get("*"))
    }

    /// 该域名有没有被任何路由占用（用于提示冲突）。
    #[allow(dead_code)]
    pub fn contains_domain(&self, host: &str) -> bool {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.exact.contains_key(host) || g.wildcard.values().any(|v| !v.is_empty())
    }

    /// 当前生效的全部路由的只读快照（管理 API 展示 `conf` 用）。
    ///
    /// 只拿 `inner` 读锁并克隆 `Arc`，不改路由表、不获取其它锁。返回顺序
    /// 未定义，调用方需要稳定顺序时自行排序。同一个代理的多域名会各占一条
    /// （官方 `customDomains` 也正是逐域名注册），由调用方按
    /// `(client, proxy_name)` 聚合。
    pub fn routes(&self) -> Vec<Arc<VhostRoute>> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.exact
            .values()
            .chain(g.wildcard.values())
            .flatten()
            .cloned()
            .collect()
    }

    /// 与一条**待注册**路由（域名 + 类型 + 路径集合）在占用层面冲突的现有
    /// 路由归属客户端。
    ///
    /// 只按同一个域名键（精确 / 通配后缀）、同一种 [`VhostKind`] 和路径集合
    /// 有交集来匹配，**不读** `group` / `group_key` / `route_by_http_user` /
    /// 租户。暂停会话回收不能直接用这个结果（否则错误 `group_key`、换组名
    /// 或非分组路由都会把暂停中的分组成员判成可回收）；应使用
    /// [`Self::reclaimable_conflict_owners`]。保留本方法供仅需「谁占着这个
    /// 域名」的管理 / 测试调用。
    ///
    /// 只读：不修改路由表，不获取除 `inner` 之外的任何锁。
    pub fn conflicting_owners(
        &self,
        domain: &str,
        kind: VhostKind,
        locations: &[String],
    ) -> Vec<Arc<ClientState>> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let list = if let Some(suffix) = domain.strip_prefix("*.") {
            g.wildcard.get(suffix)
        } else {
            g.exact.get(domain)
        };
        let Some(list) = list else {
            return Vec::new();
        };
        let mut owners: Vec<Arc<ClientState>> = Vec::new();
        for existing in list {
            if existing.kind != kind {
                continue;
            }
            let duplicate = existing
                .locations
                .iter()
                .any(|a| locations.iter().any(|b| a == b));
            if !duplicate {
                continue;
            }
            if !owners.iter().any(|o| Arc::ptr_eq(o, &existing.client)) {
                owners.push(existing.client.clone());
            }
        }
        owners
    }

    /// 暂停会话回收用的冲突谓词：返回**可以被本次新会话回收**的现有路由归属。
    ///
    /// 与 [`Self::conflicting_owners`] 只做占用匹配不同，这里把 `group` /
    /// `group_key` / `routeByHTTPUser` / `httpUser` / `httpPassword` 与租户
    /// 一并纳入判定，保证回收不会绕过 [`Self::register`] 的组认证：
    ///
    /// * 现有路由不是分组成员：同域名键 + 同 kind + 路径有交集即为真实冲突，
    ///   同 user 的新会话可回收（原有重启兜底语义不变）；
    /// * 现有路由是分组成员：候选也必须在同一组、同一租户，且 `group_key`
    ///   （常量时间比较）一致；**tcpmux 组**还要求 `http_user` / `http_pwd`
    ///   一致（HTTP / HTTPS 组不比较认证字段，整组用首成员凭据）。
    ///   - 组身份（`kind + domain + locations + routeByHTTPUser + group`，
    ///     tcpmux 再加 `httpUser + httpPassword`）也一致 ⇒ `register` 会直接
    ///     把它作为新成员加入，不需要回收，返回空；
    ///   - 组认证通过但组参数不同（同名 group 的 `routeByHTTPUser` 不同现在会
    ///     按官方报 `group params invalid`；`locations` 不同则按路径冲突或独立
    ///     组处理）⇒ 候选已通过组认证，属于可回收的真实冲突；
    ///   - 组名不同、未带组、密钥 / 认证配置不一致、跨租户 ⇒ 视为认证失败，
    ///     不回收，保留暂停会话并让原注册错误返回。否则同 user 无密钥的
    ///     新会话只要换个组名 / 不带组，就能把暂停中的组路由顶掉。
    ///
    /// 调用方（`Registry::suspended_conflicts_with`）拿的是**新会话**的候选
    /// 路由与暂停会话的旧路由比较：两者 `Arc<ClientState>` 必然不同，因此
    /// `register` 中「同 owner + 不同 `routeByHTTPUser` 的非分组 / 异组 / HTTPS
    /// 路由可共存」的例外在这里不适用（同组 HTTP / tcpmux 的 routeBy 不同现在
    /// 直接报 `group params invalid`，但已通过组认证的候选（组密钥一致；
    /// tcpmux 还需凭据一致）仍可回收）。
    ///
    /// 只读：不修改路由表，不获取除 `inner` 之外的任何锁。
    pub fn reclaimable_conflict_owners(
        &self,
        domain: &str,
        probe: &VhostReclaimProbe<'_>,
    ) -> Vec<Arc<ClientState>> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let list = if let Some(suffix) = domain.strip_prefix("*.") {
            g.wildcard.get(suffix)
        } else {
            g.exact.get(domain)
        };
        let Some(list) = list else {
            return Vec::new();
        };
        let candidate_scope = probe_group_scope(domain, probe);
        let mut owners: Vec<Arc<ClientState>> = Vec::new();
        for existing in list {
            if !reclaimable_conflict(existing, &candidate_scope, probe) {
                continue;
            }
            if !owners.iter().any(|o| Arc::ptr_eq(o, &existing.client)) {
                owners.push(existing.client.clone());
            }
        }
        owners
    }

    /// 候选 `probe` 是否已通过暂停会话 `client` **全部**分组 vhost 路由的
    /// 组认证（同租户 + 同组名 + 正确 `group_key`；tcpmux 组还要求
    /// `httpUser` / `httpPassword` 一致）。
    ///
    /// 整会话回收会经 `cleanup_client` 删除该会话的**所有** vhost 路由，其中
    /// 也包括受 `group_key` 保护的分组路由。只看 `reclaimable_conflict_owners`
    /// 的逐路由判定不够：只要暂停会话还挂着一条普通兄弟路由（或 TCP / UDP
    /// 端口 / visitor），候选就能借那条冲突触发整会话清理，再以错误 key
    /// 抢注已变空的分组域名。因此整会话清理前必须确认候选持有该会话每个
    /// 分组路由的组凭据。
    ///
    /// 只比较组凭据（见 [`VhostRoute::group_auth_matches`]），不要求候选与
    /// 各分组路由的 `domain` / `locations` / `routeByHTTPUser` 相同：持有全部
    /// 组密钥的候选本来就有资格重新注册这些组。没有分组路由时返回 `true`
    /// （沿用原有重启兜底回收语义）。
    ///
    /// 只读：只拿 `inner` 读锁。
    pub fn candidate_authorized_for_client_groups(
        &self,
        client: &Arc<ClientState>,
        probe: &VhostReclaimProbe<'_>,
    ) -> bool {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.exact
            .values()
            .chain(g.wildcard.values())
            .flatten()
            .filter(|route| Arc::ptr_eq(&route.client, client) && !route.group.is_empty())
            .all(|route| route.group_auth_matches(probe))
    }

    /// 只对与候选 `probe` 真正冲突且**可回收**的路由做路由级摘除，保留暂停
    /// 会话的其它路由（尤其是受保护的分组兄弟路由），返回摘掉的路由条数。
    ///
    /// 与 [`Self::reclaimable_conflict_owners`] 共用 [`reclaimable_conflict`]
    /// 谓词，因此不会删掉：
    /// * 同组、同组身份（本可加入）的分组路由；
    /// * 组名不同 / 未带组 / `group_key` 错误 / tcpmux 认证不一致 / 跨租户的
    ///   分组路由；
    /// * 其它域名、路径、kind 或不归 `client` 所有的路由。
    ///
    /// 供 `Registry::reclaim_suspended_conflicts` 在候选**没有**通过暂停会话
    /// 全部分组路由认证时使用：此时不能整会话清理，否则分组路由会被连带删掉
    /// 并向错误 group_key 的候选开放空桶；改为只摘掉普通兄弟路由（或候选
    /// 恰好持有该组密钥、但组参数不同的分组路由），分组路由原样保留。
    ///
    /// `domains` 须已归一化为小写精确域名（含 `*.` 通配形式）。只拿 `inner`
    /// 写锁；锁外递增被摘路由的池代次并清 HTTP 上游池。
    pub fn remove_reclaimable_conflicting_routes(
        &self,
        client: &Arc<ClientState>,
        domains: &[String],
        probe: &VhostReclaimProbe<'_>,
    ) -> usize {
        let removed_routes: Vec<Arc<VhostRoute>> = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let mut removed_routes: Vec<Arc<VhostRoute>> = Vec::new();
            for domain in domains {
                let candidate_scope = probe_group_scope(domain, probe);
                let list = if let Some(suffix) = domain.strip_prefix("*.") {
                    g.wildcard.get_mut(suffix)
                } else {
                    g.exact.get_mut(domain)
                };
                let Some(list) = list else {
                    continue;
                };
                list.retain(|existing| {
                    let hit = Arc::ptr_eq(&existing.client, client)
                        && reclaimable_conflict(existing, &candidate_scope, probe);
                    if hit {
                        removed_routes.push(Arc::clone(existing));
                    }
                    !hit
                });
            }
            g.exact.retain(|_, list| !list.is_empty());
            g.wildcard.retain(|_, list| !list.is_empty());
            g.prune_group_rr(&removed_routes);
            removed_routes
        };
        let removed = removed_routes.len();
        if self.nginx.get().is_some() && removed_routes.iter().any(|r| r.kind == VhostKind::Http) {
            self.publish_routes();
        }
        for route in &removed_routes {
            route.bump_pool_epoch();
        }
        for route in &removed_routes {
            super::http::purge_route_upstreams(route);
        }
        removed
    }
}

/// 暂停会话回收时与现有路由比对的「候选路由身份」。
///
/// 字段取自一条即将注册的 `NewProxy`（域名由调用方按候选域名逐个传入），
/// 与 [`VhostRoute`] 中参与冲突 / 组身份判定的字段一一对应；不持有客户端
/// 连接。`user` 必须是**发起本次注册的新会话**的登录 user，用于排除跨租户
/// 的同名组。
#[derive(Clone, Copy, Debug)]
pub struct VhostReclaimProbe<'a> {
    pub kind: VhostKind,
    pub locations: &'a [String],
    pub route_by_http_user: &'a str,
    pub http_user: &'a str,
    pub http_pwd: &'a str,
    pub group: &'a str,
    pub group_key: &'a str,
    pub user: &'a str,
}

/// 由候选路由身份构造与 [`VhostRoute::group_scope`] 同口径的组身份。
///
/// 字段必须与 `VhostRoute::group_scope` 保持同步：多 / 少一项都会让
/// [`VhostTable::reclaimable_conflict_owners`] 把「本可加入同组」的候选误判
/// 成冲突（或相反）。
fn probe_group_scope(domain: &str, probe: &VhostReclaimProbe<'_>) -> Option<VhostGroupKey> {
    if probe.group.is_empty() {
        return None;
    }
    let mut locations = probe.locations.to_vec();
    locations.sort();
    // 与 `VhostRoute::group_scope` 一致：认证字段只在 tcpmux 组参与身份；
    // HTTP / HTTPS 组归一成空串（不同凭据的成员可以加入同一组）。
    let (http_user, http_pwd) = match probe.kind {
        VhostKind::TcpMux => (probe.http_user.to_string(), probe.http_pwd.to_string()),
        VhostKind::Http | VhostKind::Https => (String::new(), String::new()),
    };
    Some(VhostGroupKey {
        kind: probe.kind,
        domain: domain.to_string(),
        locations,
        route_by_http_user: probe.route_by_http_user.to_string(),
        http_user,
        http_pwd,
        group: probe.group.to_string(),
    })
}

/// 一条现有路由是否与候选 `probe` 构成**可回收**的真实冲突。
///
/// 判定口径（[`VhostTable::reclaimable_conflict_owners`] 与
/// [`VhostTable::remove_reclaimable_conflicting_routes`] 共用）：
/// * 同 `kind`、路径集合有交集、同租户（`user`）；
/// * 非分组旧路由：直接算真实冲突；
/// * 分组旧路由：候选必须通过该组的组认证（`group` / `group_key` /
///   tcpmux 认证）；通过后若组参数也完全一致（`group_scope` 相等），
///   `register` 会直接加入而不是冲突，不算可回收；组参数不同才算冲突。
///
/// 组认证不通过的候选（错误 key / 换组名 / 不带组 / tcpmux 认证不一致 /
/// 跨租户）一律不算可回收，避免借回收绕过组密钥。
fn reclaimable_conflict(
    existing: &VhostRoute,
    candidate_scope: &Option<VhostGroupKey>,
    probe: &VhostReclaimProbe<'_>,
) -> bool {
    if existing.kind != probe.kind {
        return false;
    }
    if !existing
        .locations
        .iter()
        .any(|a| probe.locations.iter().any(|b| a == b))
    {
        return false;
    }
    if existing.client.user != probe.user {
        return false;
    }
    if !existing.group.is_empty() {
        if !existing.group_auth_matches(probe) {
            return false;
        }
        // 组身份与组参数完全一致：register 会作为新成员加入，不是冲突，
        // 不需要也不应该回收暂停成员。
        if existing.group_scope().as_ref() == candidate_scope.as_ref() {
            return false;
        }
    }
    true
}
#[cfg(test)]
pub(crate) mod tests {
    //! 路由表单元测试：域名优先级、路径前缀、跨租户归属与注销回收。
    //!
    //! `route` / `route_of` / `table_with` 是**跨模块**共用的测试构造器，
    //! 因此对 crate 可见；其余辅助函数保持私有。

    use super::*;
    use crate::pool::dummy_client;
    // -----------------------------------------------------------------------
    // 辅助构造
    // -----------------------------------------------------------------------

    pub(crate) fn route(
        name: &str,
        domain: &str,
        locations: &[&str],
        kind: VhostKind,
    ) -> Arc<VhostRoute> {
        Arc::new(VhostRoute {
            proxy_name: name.to_string(),
            client: dummy_client(name),
            domain: domain.to_string(),
            locations: locations.iter().map(|s| s.to_string()).collect(),
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })
    }

    fn http_route(name: &str, domain: &str) -> Arc<VhostRoute> {
        route(name, domain, &["/"], VhostKind::Http)
    }

    /// 用**指定的**客户端构造路由。
    ///
    /// `route()` 每次都会新建一个 `Arc<ClientState>`，两个路由即便同名也属于
    /// **不同**租户 —— 这正好是 H1 要覆盖的场景，所以需要能显式传入归属。
    pub(crate) fn route_of(
        client: &Arc<ClientState>,
        name: &str,
        domain: &str,
        locations: &[&str],
    ) -> Arc<VhostRoute> {
        Arc::new(VhostRoute {
            proxy_name: name.to_string(),
            client: client.clone(),
            domain: domain.to_string(),
            locations: locations.iter().map(|s| s.to_string()).collect(),
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })
    }

    pub(crate) fn table_with(routes: Vec<Arc<VhostRoute>>) -> VhostTable {
        let t = VhostTable::default();
        for r in routes {
            t.register(r).expect("注册路由");
        }
        t
    }

    // -----------------------------------------------------------------------
    // 路由表
    // -----------------------------------------------------------------------

    #[test]
    fn nginx_only_needs_a_publication_for_the_first_path_on_a_domain() {
        let table = VhostTable::default();
        let count = Arc::new(AtomicU64::new(0));
        let updates = count.clone();
        assert!(table
            .nginx
            .set(Box::new(move || {
                updates.fetch_add(1, Ordering::Relaxed);
            }))
            .is_ok());
        let client = dummy_client("web");
        for (name, location) in [("images", "/img"), ("api", "/api")] {
            table
                .register(route_of(&client, name, "site.example", &[location]))
                .unwrap();
        }
        assert_eq!(count.load(Ordering::Relaxed), 1);
        let (route, prefix) = table
            .lookup_match("site.example", "/api/posts", None, VhostKind::Http)
            .unwrap();
        assert_eq!(route.proxy_name, "api");
        assert_eq!(prefix, 4);
    }

    #[test]
    fn exact_domain_lookup() {
        let t = table_with(vec![http_route("web", "a.example.com")]);
        let (hit, loc) = t
            .lookup("a.example.com", "/x", None, VhostKind::Http)
            .expect("应命中");
        assert_eq!(hit.proxy_name, "web");
        assert_eq!(loc, "/");
        assert!(t
            .lookup("nope.example.com", "/", None, VhostKind::Http)
            .is_none());
    }

    #[test]
    fn host_matching_is_case_insensitive_and_tolerates_trailing_dot() {
        let t = table_with(vec![http_route("web", "a.example.com")]);
        // DNS 大小写无关，且很多客户端会带上根域名的尾部点
        assert!(t
            .lookup("A.Example.COM", "/", None, VhostKind::Http)
            .is_some());
        assert!(t
            .lookup("a.example.com.", "/", None, VhostKind::Http)
            .is_some());
    }

    #[test]
    fn wildcard_matches_subdomains_at_any_depth() {
        let t = table_with(vec![http_route("web", "*.example.com")]);
        assert!(t
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .is_some());
        assert!(t
            .lookup("a.b.example.com", "/", None, VhostKind::Http)
            .is_some());
        // 裸域名本身不该被 *.example.com 匹配
        assert!(t
            .lookup("example.com", "/", None, VhostKind::Http)
            .is_none());
    }

    #[test]
    fn exact_route_wins_over_wildcard() {
        let t = table_with(vec![
            http_route("wild", "*.example.com"),
            http_route("exact", "a.example.com"),
        ]);
        let (hit, _) = t
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("应命中");
        assert_eq!(hit.proxy_name, "exact", "精确域名必须优先于通配");
        let (hit2, _) = t
            .lookup("b.example.com", "/", None, VhostKind::Http)
            .expect("应命中");
        assert_eq!(hit2.proxy_name, "wild");
    }

    #[test]
    fn longest_location_prefix_wins() {
        // 注册顺序故意打乱：排序必须发生在查表侧或者通过 locations 的顺序保证
        let t = table_with(vec![
            route("admin", "x.com", &["/api/admin"], VhostKind::Http),
            route("api", "x.com", &["/api"], VhostKind::Http),
            route("root", "x.com", &["/"], VhostKind::Http),
        ]);
        let hit = |p: &str| {
            t.lookup("x.com", p, None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name
                .clone()
        };
        assert_eq!(hit("/api/admin/u"), "admin");
        assert_eq!(hit("/api/u"), "api");
        assert_eq!(hit("/other"), "root");
    }

    #[test]
    fn https_routes_do_not_leak_into_http_lookups() {
        let t = table_with(vec![route("secure", "x.com", &["/"], VhostKind::Https)]);
        assert!(
            t.lookup("x.com", "/", None, VhostKind::Http).is_none(),
            "http 请求绝不能打到 https 路由上（两者在同一张表里）"
        );
        assert!(t.lookup("x.com", "/", None, VhostKind::Https).is_some());
    }

    /// `route_by_http_user` 让**同一个租户**的多条路由共用一个域名 + 路径。
    ///
    /// 这些路由必须来自**同一个客户端** ——
    ///   跨租户的"多作用域"现在一律算冲突（服务端无法分辨合法的多作用域
    ///   与寄生劫持，而后者能直接收割凭据）。原先用 `route()` 辅助函数
    ///   逐个新建客户端，恰好把"跨租户"这个语义喂了进去。
    #[test]
    fn route_by_http_user_filters_candidates() {
        let t = VhostTable::default();
        // 两条路由同属一个客户端（真实拓扑：一台 frpc 挂多条代理）
        let me = dummy_client("me");
        let mut alice = route_of(&me, "alice-app", "x.com", &["/"]);
        Arc::get_mut(&mut alice).unwrap().route_by_http_user = "alice".to_string();
        t.register(alice).expect("注册");
        t.register(route_of(&me, "anon", "x.com", &["/"]))
            .expect("同租户 + 不同作用域 ⇒ 允许共存");

        assert_eq!(
            t.lookup("x.com", "/", Some("alice"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "alice-app"
        );
        assert_eq!(
            t.lookup("x.com", "/", Some("bob"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "anon"
        );
        assert_eq!(
            t.lookup("x.com", "/", None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "anon"
        );
    }

    /// **跨租户**不得靠 `route_by_http_user`
    /// 在同一个域名 + 路径上寄生。
    ///
    /// 修复前 `same_scope` 只比字符串 ⇒ 攻击者填一个**不同的作用域值**
    /// 就能跳过冲突检查、注册成功且无告警；之后**带该用户名的 Basic 凭据**
    /// 的访客请求会被 `lookup` 第 1 轮命中攻击者的路由，流量与凭据一起被收割。
    #[test]
    fn 跨租户不得靠_route_by_http_user_寄生() {
        let t = VhostTable::default();
        let victim = dummy_client("victim-run");
        let attacker = dummy_client("attacker-run");

        // 受害者：兜底路由（未配 routeByHTTPUser）
        t.register(route_of(&victim, "victim-web", "web.test", &["/"]))
            .expect("受害者注册");

        // 攻击者：同样的域名 + 路径，但带一个**不同的**作用域值
        let mut evil = route_of(&attacker, "evil-web", "web.test", &["/"]);
        Arc::get_mut(&mut evil).unwrap().route_by_http_user = "alice".to_string();
        let e = t
            .register(evil)
            .expect_err("跨租户 + 不同作用域也必须冲突（M1）");
        // 文案改为"已被占用"，**不再回显占用者**。
        //   同时断言它**不泄露**别人的代理名。
        let msg = e.to_string();
        assert!(msg.contains("已被占用"), "{msg}");
        assert!(
            !msg.contains("victim-web"),
            "冲突文案不得回显占用者的代理名（D-3）：{msg}"
        );

        // 关键断言：带 alice 凭据的请求仍然打到**受害者**那里，没被寄生
        assert_eq!(
            t.lookup("web.test", "/", Some("alice"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "victim-web",
            "攻击者没能入表，带凭据的请求必须仍归受害者"
        );
    }

    /// 跨租户 + **相同**作用域同样冲突（原有保护，防回退）。
    ///
    /// 这一条专门盯着审计报告给的那个**错误修法**：它建议把
    ///   `same_scope` 改成 `same_owner && (作用域相等)`，那会让跨租户同作用域
    ///   从"冲突"变成"共存" —— **新开一个洞**。
    #[test]
    fn 跨租户同作用域必须冲突() {
        let t = VhostTable::default();
        let a = dummy_client("a-run");
        let b = dummy_client("b-run");
        t.register(route_of(&a, "a-web", "web.test", &["/"]))
            .expect("先注册");
        assert!(
            t.register(route_of(&b, "b-web", "web.test", &["/"]))
                .is_err(),
            "跨租户 + 同作用域 + 同路径必须冲突"
        );
    }

    #[test]
    fn duplicate_location_is_rejected_but_nesting_is_allowed() {
        let t = table_with(vec![route("a", "x.com", &["/api"], VhostKind::Http)]);
        // 完全相同的路径：两个代理没法区分 -> 冲突
        assert!(t
            .register(route("dup", "x.com", &["/api"], VhostKind::Http))
            .is_err());
        // 嵌套路径：由最长前缀规则裁决，不算冲突（frp 同款行为）
        assert!(t
            .register(route("nested", "x.com", &["/api/v1"], VhostKind::Http))
            .is_ok());
        assert!(t
            .register(route("root", "x.com", &["/"], VhostKind::Http))
            .is_ok());
        assert!(t
            .register(route("side", "x.com", &["/admin"], VhostKind::Http))
            .is_ok());
        // 验证嵌套之后路由仍然走得对
        assert_eq!(
            t.lookup("x.com", "/api/v1/x", None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "nested"
        );
        assert_eq!(
            t.lookup("x.com", "/api/x", None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "a"
        );
    }

    /// 同一条代理（**同一客户端**同名）重复注册 ⇒ 替换而非堆积。
    ///
    /// 这个用例现在必须显式用**同一个** client ——
    /// 原先 `route()` 每次都新建 Arc，两个路由其实属于不同租户，
    /// 恰好因为修复前的代码"只比名字"才通过。修复后它正确地判成了冲突，
    /// 于是这条测试暴露了自己在无意中依赖了那个 bug（见下面的 H1 用例）。
    #[test]
    fn same_proxy_reregistration_replaces_old_route() {
        let t = VhostTable::default();
        let me = dummy_client("me");
        t.register(route_of(&me, "same", "x.com", &["/old"]))
            .unwrap();
        t.register(route_of(&me, "same", "x.com", &["/new"]))
            .unwrap();
        let list = { t.inner.read().unwrap().exact.get("x.com").cloned().unwrap() };
        assert_eq!(list.len(), 1, "同一客户端的同名代理重复注册应替换而非堆积");
        assert_eq!(list[0].locations, vec!["/new"]);
    }

    /// Round 22 security finding #1：`register_many` 必须原子：后续域名冲突时
    /// 回滚本次已插入的精确 / 通配路由，且不碰别人的原路由。
    ///
    /// 旧 `register_vhost` 逐域名调用 `register`，后续域名冲突时前面的路由
    /// 留在表里在线可用，却因 `client.add_proxy` 尚未执行而不计入 maxProxies。
    #[test]
    fn register_many_rolls_back_all_inserted_routes_on_conflict() {
        let t = VhostTable::default();
        let victim = dummy_client("victim");
        let me = dummy_client("me");
        t.register(route_of(&victim, "victim-web", "occupied.example", &["/"]))
            .expect("先占住 occupied.example");

        let err = t
            .register_many(vec![
                route_of(&me, "squat", "squat.example", &["/"]),
                route_of(&me, "wild", "*.wild.example", &["/"]),
                route_of(&me, "squat", "occupied.example", &["/"]),
            ])
            .expect_err("后续域名冲突，整批必须失败");
        assert!(err.to_string().contains("已被占用"), "{err}");
        assert!(
            t.lookup("squat.example", "/", None, VhostKind::Http)
                .is_none(),
            "先插入的精确域名必须回滚，不能成为孤儿路由"
        );
        assert!(
            t.lookup("a.wild.example", "/", None, VhostKind::Http)
                .is_none(),
            "先插入的通配域名也必须回滚"
        );
        // 冲突域名仍是原占用者，且表里没有空桶残留。
        let (hit, _) = t
            .lookup("occupied.example", "/", None, VhostKind::Http)
            .expect("原路由仍在");
        assert!(Arc::ptr_eq(&hit.client, &victim));
        let g = t.inner.read().unwrap();
        assert!(!g.exact.contains_key("squat.example"), "不得留下空桶");
        assert!(!g.wildcard.contains_key("wild.example"), "不得留下空桶");
    }

    /// 回滚不能简单调用 `remove_proxy(client, proxy_name)`：本次尝试若已替换
    /// 同一客户端的同名旧路由，失败后必须恢复旧路由原来的内容。
    #[test]
    fn register_many_rollback_restores_replaced_same_owner_route() {
        let t = VhostTable::default();
        let me = dummy_client("me");
        let other = dummy_client("other");
        t.register(route_of(&me, "same", "x.com", &["/old"]))
            .unwrap();
        t.register(route_of(&other, "taken", "taken.com", &["/"]))
            .unwrap();

        let err = t
            .register_many(vec![
                // 与已有同 owner + 同 proxy_name：会替换掉 /old 那条。
                route_of(&me, "same", "x.com", &["/new"]),
                route_of(&me, "same", "taken.com", &["/"]),
            ])
            .expect_err("第二条冲突");
        assert!(err.to_string().contains("已被占用"), "{err}");

        let list = {
            t.inner
                .read()
                .unwrap()
                .exact
                .get("x.com")
                .cloned()
                .expect("x.com 桶")
        };
        assert_eq!(list.len(), 1, "原有路由必须恢复且不重复");
        assert_eq!(list[0].locations, vec!["/old"], "被替换前的旧路由必须恢复");
        assert!(t.lookup("x.com", "/old", None, VhostKind::Http).is_some());
        assert!(
            t.lookup("x.com", "/new", None, VhostKind::Http).is_none(),
            "失败的 /new 不能残留"
        );
        assert!(Arc::ptr_eq(&list[0].client, &me));
        // 只回滚本次尝试，原占用者不受影响。
        assert!(t.lookup("taken.com", "/", None, VhostKind::Http).is_some());
    }

    /// 加入已有 vhost 组也是本次尝试的改动：后续域名失败时成员必须撤回，
    /// 本次新建组的轮询游标也不能残留。
    #[test]
    fn register_many_rollback_withdraws_group_members_and_cursors() {
        let t = VhostTable::default();
        let me = dummy_client("me");
        let other = dummy_client("other");
        let mut existing = route_of(&me, "member-a", "group.example", &["/"]);
        {
            let r = Arc::get_mut(&mut existing).unwrap();
            r.group = "g".into();
            r.group_key = "secret".into();
        }
        t.register(existing).expect("首个组成员");
        t.register(route_of(&other, "taken", "taken.example", &["/"]))
            .unwrap();
        let rr_before = t.inner.read().unwrap().group_rr.len();

        let mut joining = route_of(&me, "member-b", "group.example", &["/"]);
        {
            let r = Arc::get_mut(&mut joining).unwrap();
            r.group = "g".into();
            r.group_key = "secret".into();
        }
        let mut fresh_group = route_of(&me, "fresh", "fresh.example", &["/"]);
        {
            let r = Arc::get_mut(&mut fresh_group).unwrap();
            r.group = "g2".into();
            r.group_key = "secret".into();
        }
        let err = t
            .register_many(vec![
                joining,
                fresh_group,
                route_of(&me, "clash", "taken.example", &["/"]),
            ])
            .expect_err("第三条冲突");
        assert!(err.to_string().contains("已被占用"), "{err}");

        let g = t.inner.read().unwrap();
        let members = g.exact.get("group.example").expect("原组域名桶");
        assert_eq!(members.len(), 1, "本次加入的组成员必须撤回");
        assert_eq!(members[0].proxy_name, "member-a");
        assert_eq!(g.group_rr.len(), rr_before, "新建组的轮询游标不得残留");
    }

    // ------------------------------------------------------------------
    // 跨租户的域名路由劫持
    // ------------------------------------------------------------------

    /// H1 核心回归：**不同租户**用同一个代理名注册同一个域名 ⇒ 必须被拒。
    ///
    /// 修复前的行为：`same_proxy` 只比名字 ⇒ 判成"同一条代理的重复注册" ⇒
    /// 跳过冲突检查 ⇒ `retain` 把**对方**的路由删掉 ⇒ 攻击者顶掉受害者的域名。
    ///
    /// 修复后：`same_owner` 比 `Arc::ptr_eq`，两个租户 ⇒ 不是 same_proxy ⇒
    /// 同名同路径 ⇒ 走冲突检查 ⇒ 拒绝。
    #[test]
    fn 跨租户同名代理不得顶掉别人的域名路由() {
        let t = VhostTable::default();
        let victim = dummy_client("victim-run");
        let attacker = dummy_client("attacker-run");

        // 受害者先注册并生效
        t.register(route_of(&victim, "victim.web", "web.test", &["/"]))
            .expect("受害者注册");
        let (hit, _) = t
            .lookup("web.test", "/", None, VhostKind::Http)
            .expect("域名应可用");
        assert!(Arc::ptr_eq(&hit.client, &victim), "域名此时应归受害者");

        // 攻击者用**同一个代理名**注册**同一个域名** ⇒ 必须被拒
        let err = t
            .register(route_of(&attacker, "victim.web", "web.test", &["/"]))
            .expect_err("跨租户同名同域名必须被拒绝");
        let msg = err.to_string();
        // 文案改为"已被占用"，**不再回显占用者**。
        assert!(msg.contains("已被占用"), "错误要说清冲突：{msg}");
        assert!(
            !msg.contains("victim.web"),
            "冲突文案不得回显占用者的代理名（D-3）：{msg}"
        );

        // 关键断言：域名**仍然**归受害者，没有被顶掉
        let (hit2, _) = t
            .lookup("web.test", "/", None, VhostKind::Http)
            .expect("域名仍应可用");
        assert!(
            Arc::ptr_eq(&hit2.client, &victim),
            "攻击者注册被拒后，域名必须仍归受害者"
        );
        assert_eq!(hit2.proxy_name, "victim.web");
    }

    /// H1 的第二个面：客户端 A 不能靠 `CloseProxy` 摘掉 B 的同名路由。
    #[test]
    fn 跨租户不得靠关代理摘掉别人的域名路由() {
        let t = VhostTable::default();
        let victim = dummy_client("victim-run");
        let attacker = dummy_client("attacker-run");
        t.register(route_of(&victim, "victim.web", "web.test", &["/"]))
            .unwrap();

        // 攻击者"关掉"一个自己根本没有的同名代理
        let removed = t.remove_proxy(&attacker, "victim.web");
        assert!(!removed, "攻击者没有这条代理，不该摘掉任何东西");
        assert!(
            t.lookup("web.test", "/", None, VhostKind::Http).is_some(),
            "受害者的域名路由必须还在"
        );

        // 受害者自己关才有效
        assert!(t.remove_proxy(&victim, "victim.web"));
        assert!(
            t.lookup("web.test", "/", None, VhostKind::Http).is_none(),
            "持有者自己关应当真的摘掉"
        );
    }

    #[test]
    fn different_proxies_can_share_exact_domain_with_distinct_paths() {
        let t = VhostTable::default();
        for (n, p) in [("one", "/a"), ("two", "/b")] {
            t.register(route(n, "x.com", &[p], VhostKind::Http))
                .unwrap();
        }
        let list = { t.inner.read().unwrap().exact.get("x.com").cloned().unwrap() };
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn unregister_client_reclaims_all_its_domains() {
        let t = VhostTable::default();
        let client = dummy_client("owner");
        for d in ["a.com", "b.com", "*.c.com"] {
            let mut r = route("p", d, &["/"], VhostKind::Http);
            Arc::get_mut(&mut r).unwrap().client = client.clone();
            t.register(r).unwrap();
        }
        assert!(t.lookup("a.com", "/", None, VhostKind::Http).is_some());
        t.unregister_client(&client);
        for d in ["a.com", "b.com", "x.c.com"] {
            assert!(
                t.lookup(d, "/", None, VhostKind::Http).is_none(),
                "{d} 应被回收"
            );
        }
        // 空桶也要清掉，否则长期跑下来 map 里会堆满只增不减的 key
        let g = t.inner.read().unwrap();
        assert!(g.exact.is_empty() && g.wildcard.is_empty());
    }

    #[test]
    fn unrelated_client_keeps_its_routes() {
        let t = VhostTable::default();
        let owner = dummy_client("owner");
        let other = dummy_client("other");
        let mut keep = route("keep", "keep.com", &["/"], VhostKind::Http);
        Arc::get_mut(&mut keep).unwrap().client = other.clone();
        let mut drop_me = route("drop", "drop.com", &["/"], VhostKind::Http);
        Arc::get_mut(&mut drop_me).unwrap().client = owner.clone();
        t.register(keep).unwrap();
        t.register(drop_me).unwrap();

        t.unregister_client(&owner);
        assert!(t.lookup("drop.com", "/", None, VhostKind::Http).is_none());
        assert!(
            t.lookup("keep.com", "/", None, VhostKind::Http).is_some(),
            "不能误删别人的域名"
        );
    }

    /// 通配走查的规则与官方 `getByRoute` 一致：逐级把**最左标签**换成 `*`，
    /// 且不会退到只剩两段的后缀 —— 所以 `*.com` 谁都匹配不到
    /// （官方那句注释就是"别让 example.com 命中 *.com"）。
    #[test]
    fn 通配走查不会退到只剩两段的后缀() {
        let t = table_with(vec![route("tld", "*.com", &["/"], VhostKind::Http)]);
        assert!(t
            .lookup("example.com", "/", None, VhostKind::Http)
            .is_none());
        assert!(t
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .is_none());

        // 正常的三段通配照旧要多深有多深
        let t2 = table_with(vec![route(
            "wild",
            "*.example.com",
            &["/"],
            VhostKind::Http,
        )]);
        assert!(t2
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .is_some());
        assert!(t2
            .lookup("a.b.example.com", "/", None, VhostKind::Http)
            .is_some());
    }

    // ------------------------------------------------------------------
    // Round 10：http / https / tcpmux 的 loadBalancer.group
    // ------------------------------------------------------------------

    fn grouped_route(
        client: &Arc<ClientState>,
        name: &str,
        domain: &str,
        group: &str,
        group_key: &str,
    ) -> Arc<VhostRoute> {
        let mut r = route_of(client, name, domain, &["/"]);
        let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
        inner.group = group.to_string();
        inner.group_key = group_key.to_string();
        r
    }

    /// tcpmux 组成员：locations 固定为 `[""]`，并带 `httpUser` / `httpPassword`。
    fn grouped_tcpmux_route(
        client: &Arc<ClientState>,
        name: &str,
        user: &str,
        pwd: &str,
    ) -> Arc<VhostRoute> {
        let mut r = route_of(client, name, "group.test", &[""]);
        let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
        inner.kind = VhostKind::TcpMux;
        inner.group = "muxgrp".into();
        inner.group_key = "k".into();
        inner.http_user = user.into();
        inner.http_pwd = pwd.into();
        r
    }

    fn owner_with_user(run_id: &str, user: &str) -> Arc<ClientState> {
        let mut c = dummy_client(run_id);
        Arc::get_mut(&mut c)
            .expect("dummy_client 返回独立 Arc")
            .user = user.to_string();
        c
    }

    fn lookup_names(t: &VhostTable, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| {
                t.lookup("group.test", "/", None, VhostKind::Http)
                    .expect("组内应命中")
                    .0
                    .proxy_name
                    .clone()
            })
            .collect()
    }

    fn tcpmux_lookup_names(t: &VhostTable, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| {
                t.lookup("group.test", "", None, VhostKind::TcpMux)
                    .expect("tcpmux 组内应命中")
                    .0
                    .proxy_name
                    .clone()
            })
            .collect()
    }

    /// 同组、同作用域、同 group_key 的第二个成员必须能注册成功，且请求按
    /// 轮询在成员间分摊（旧实现第二成员被"路径已被占用"拒绝）。
    #[test]
    fn group_members_join_and_requests_round_robin() {
        let t = VhostTable::default();
        let a = dummy_client("group-a");
        let b = dummy_client("group-b");
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "k"))
            .expect("首个成员应注册成功");
        t.register(grouped_route(&b, "web-b", "group.test", "webgrp", "k"))
            .expect("同组第二个成员应能加入，而不是报路径已被占用");

        let hits = lookup_names(&t, 6);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-a").count(), 3);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-b").count(), 3);
        for pair in hits.windows(2) {
            assert_ne!(pair[0], pair[1], "连续请求应交替轮到不同成员：{hits:?}");
        }
    }

    /// group_key 不对 / 跨租户的同名组成员必须被拒（不泄露组名 / 占用者）。
    #[test]
    fn group_rejects_wrong_key_and_cross_tenant_members() {
        // 错误 group_key
        let t = VhostTable::default();
        let a = dummy_client("a");
        let b = dummy_client("b");
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "right"))
            .unwrap();
        let err = t
            .register(grouped_route(&b, "web-b", "group.test", "webgrp", "wrong"))
            .expect_err("group_key 不一致必须拒绝");
        assert!(err.to_string().contains("已被占用"), "{err}");
        assert!(
            !err.to_string().contains("webgrp"),
            "冲突文案不能回显组名 / 占用者：{err}"
        );
        assert_eq!(lookup_names(&t, 3), vec!["web-a", "web-a", "web-a"]);

        // 跨租户（同组名 + 同 group_key 也不行）
        let t2 = VhostTable::default();
        let alice = owner_with_user("alice-run", "alice");
        let bob = owner_with_user("bob-run", "bob");
        t2.register(grouped_route(
            &alice,
            "alice.web-a",
            "group.test",
            "webgrp",
            "k",
        ))
        .unwrap();
        t2.register(grouped_route(
            &bob,
            "bob.web-b",
            "group.test",
            "webgrp",
            "k",
        ))
        .expect_err("跨租户不能靠同名 group 共享域名 / 路径");
        assert_eq!(lookup_names(&t2, 2), vec!["alice.web-a", "alice.web-a"]);
    }

    /// CloseProxy / 会话回收只摘掉自己那个成员；最后一个成员走掉后路由与
    /// 轮询游标一起清空（不能把别人的成员一并带走，也不能只增不减）。
    #[test]
    fn group_member_removal_keeps_other_members_and_prunes_rr() {
        let t = VhostTable::default();
        let a = dummy_client("group-a");
        let b = dummy_client("group-b");
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "k"))
            .unwrap();
        t.register(grouped_route(&b, "web-b", "group.test", "webgrp", "k"))
            .unwrap();

        // CloseProxy：A 关掉自己的代理，B 必须继续服务（旧实现要么删整条
        // 路由、要么 B 根本没注册进来）。
        assert!(t.remove_proxy(&a, "web-a"));
        assert_eq!(
            lookup_names(&t, 4),
            vec!["web-b", "web-b", "web-b", "web-b"]
        );
        assert!(!t.remove_proxy(&a, "web-a"), "重复 CloseProxy 不应再命中");

        // 会话最终回收：B 的客户端注销后路由与游标都清掉。
        t.unregister_client(&b);
        assert!(t.lookup("group.test", "/", None, VhostKind::Http).is_none());
        let g = t.inner.read().unwrap();
        assert!(g.exact.is_empty(), "空域名桶必须清掉");
        assert!(g.group_rr.is_empty(), "没有成员后组轮询游标必须清掉");
    }

    /// 同租户 + 同 group 名但 locations 不同不算同一组：不重合时可以各自
    /// 共存（不同组身份），重合时按冲突处理。
    ///
    /// 同 group 名 + 同 locations 但 `routeByHTTPUser` 不同：官方
    /// `HTTPGroup.Register` 比较 routeByHTTPUser，不一致返回
    /// `ErrGroupParamsInvalid`，不能再当作「同租户不同作用域」放行；只有换成
    /// 不同 group 名（独立组）时，两条不同 routeBy 的路由才能共存。
    #[test]
    fn group_scope_includes_locations_and_route_by_http_user() {
        let t = VhostTable::default();
        let me = dummy_client("scope-owner");
        let mut a = route_of(&me, "web-a", "group.test", &["/a"]);
        {
            let inner = Arc::get_mut(&mut a).unwrap();
            inner.group = "webgrp".into();
            inner.group_key = "k".into();
        }
        let mut b = route_of(&me, "web-b", "group.test", &["/b"]);
        {
            let inner = Arc::get_mut(&mut b).unwrap();
            inner.group = "webgrp".into();
            inner.group_key = "k".into();
        }
        t.register(a).expect("/a 成员");
        t.register(b)
            .expect("/b 成员（同名 group 不同 locations 不算同组）");
        assert_eq!(
            t.lookup("group.test", "/a/x", None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "web-a"
        );
        assert_eq!(
            t.lookup("group.test", "/b/x", None, VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "web-b"
        );

        // 同 locations 但 routeByHTTPUser 不同：官方 HTTPGroup 按组参数不一致
        // 拒绝第二成员（`group params invalid`），不能放行成两条独立路由。
        let t2 = VhostTable::default();
        let mut u1 = route_of(&me, "u1", "group.test", &["/"]);
        {
            let inner = Arc::get_mut(&mut u1).unwrap();
            inner.group = "webgrp".into();
            inner.group_key = "k".into();
            inner.route_by_http_user = "alice".into();
        }
        let mut u2 = route_of(&me, "u2", "group.test", &["/"]);
        {
            let inner = Arc::get_mut(&mut u2).unwrap();
            inner.group = "webgrp".into();
            inner.group_key = "k".into();
            inner.route_by_http_user = "bob".into();
        }
        t2.register(u1).unwrap();
        let err = t2
            .register(u2)
            .expect_err("同组 routeByHTTPUser 不同的 HTTP 成员必须被拒（官方 HTTPGroup）");
        assert!(
            err.to_string().contains("group params invalid"),
            "应报 group params invalid：{err}"
        );
        assert_eq!(
            t2.lookup("group.test", "/", Some("alice"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "u1"
        );
        assert!(
            t2.lookup("group.test", "/", Some("bob"), VhostKind::Http)
                .is_none(),
            "被拒的 routeBy 路由不得进入路由表"
        );

        // 换成不同的 group 名：属于两个独立组，不同 routeByHTTPUser 可以共存。
        let t3 = VhostTable::default();
        let mut g1 = route_of(&me, "g1", "group.test", &["/"]);
        {
            let inner = Arc::get_mut(&mut g1).unwrap();
            inner.group = "webgrp-a".into();
            inner.group_key = "k".into();
            inner.route_by_http_user = "alice".into();
        }
        let mut g2 = route_of(&me, "g2", "group.test", &["/"]);
        {
            let inner = Arc::get_mut(&mut g2).unwrap();
            inner.group = "webgrp-b".into();
            inner.group_key = "k".into();
            inner.route_by_http_user = "bob".into();
        }
        t3.register(g1).expect("独立组 g1");
        t3.register(g2)
            .expect("不同 group 名 + 不同 routeByHTTPUser 可共存");
        assert_eq!(
            t3.lookup("group.test", "/", Some("alice"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "g1"
        );
        assert_eq!(
            t3.lookup("group.test", "/", Some("bob"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "g2"
        );
    }

    /// 续传窗口内成员被挂起（`is_suspended`）时，组轮询应跳过它，让其他
    /// 活着的成员继续服务；恢复后续传成员重新参与分摊。
    #[test]
    fn group_round_robin_skips_suspended_member() {
        let t = VhostTable::default();
        let a = dummy_client("group-a");
        let b = dummy_client("group-b");
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "k"))
            .unwrap();
        t.register(grouped_route(&b, "web-b", "group.test", "webgrp", "k"))
            .unwrap();
        b.set_suspended(true);
        assert_eq!(
            lookup_names(&t, 4),
            vec!["web-a", "web-a", "web-a", "web-a"]
        );

        b.set_suspended(false);
        let hits = lookup_names(&t, 4);
        assert!(hits.contains(&"web-a".to_string()));
        assert!(hits.contains(&"web-b".to_string()));
    }

    /// 同一客户端的同名代理重复注册（配置变了再发一次 NewProxy）应替换
    /// 自己的旧成员，不能在组里堆出两条同名成员。
    #[test]
    fn group_member_reregistration_replaces_not_duplicates() {
        let t = VhostTable::default();
        let a = dummy_client("group-a");
        let b = dummy_client("group-b");
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "k"))
            .unwrap();
        t.register(grouped_route(&b, "web-b", "group.test", "webgrp", "k"))
            .unwrap();
        t.register(grouped_route(&a, "web-a", "group.test", "webgrp", "k"))
            .unwrap();
        let list_len = {
            let g = t.inner.read().unwrap();
            g.exact.get("group.test").map(|v| v.len()).unwrap_or(0)
        };
        assert_eq!(list_len, 2, "同名代理重复注册应替换而不是堆成 3 条");
        let hits = lookup_names(&t, 4);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-b").count(), 2);
    }

    /// https / tcpmux 与 http 共用同一张路由表与分组逻辑：三种 kind 都要
    /// 能加入同组并轮询（旧实现三者都没读 group 字段）。
    #[test]
    fn group_round_robin_works_for_https_and_tcpmux_too() {
        for kind in [VhostKind::Https, VhostKind::TcpMux] {
            let t = VhostTable::default();
            let a = dummy_client("kind-a");
            let b = dummy_client("kind-b");
            let locations: &[&str] = if kind == VhostKind::TcpMux {
                &[""]
            } else {
                &["/"]
            };
            let mut ra = route_of(&a, "web-a", "group.test", locations);
            Arc::get_mut(&mut ra).unwrap().kind = kind;
            {
                let inner = Arc::get_mut(&mut ra).unwrap();
                inner.group = "webgrp".into();
                inner.group_key = "k".into();
            }
            let mut rb = route_of(&b, "web-b", "group.test", locations);
            Arc::get_mut(&mut rb).unwrap().kind = kind;
            {
                let inner = Arc::get_mut(&mut rb).unwrap();
                inner.group = "webgrp".into();
                inner.group_key = "k".into();
            }
            t.register(ra)
                .unwrap_or_else(|e| panic!("{kind:?}: 首成员：{e}"));
            t.register(rb)
                .unwrap_or_else(|e| panic!("{kind:?}: 第二成员应能加入：{e}"));
            let hits: Vec<String> = (0..4)
                .map(|_| {
                    t.lookup("group.test", "/", None, kind)
                        .unwrap_or_else(|| panic!("{kind:?}: 组应命中"))
                        .0
                        .proxy_name
                        .clone()
                })
                .collect();
            assert_eq!(
                hits.iter().filter(|n| n.as_str() == "web-a").count(),
                2,
                "{kind:?}: 应轮询到 web-a：{hits:?}"
            );
            assert_eq!(
                hits.iter().filter(|n| n.as_str() == "web-b").count(),
                2,
                "{kind:?}: 应轮询到 web-b：{hits:?}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Round 21：loadBalancer.group 的认证配置（httpUser / httpPassword）
    // ------------------------------------------------------------------

    /// tcpmux 组必须把 `httpUser` / `httpPassword` 计入组身份（官方
    /// `TCPMuxGroup` 对组内成员要求 username/password 完全相同，否则
    /// `ErrGroupParamsInvalid`）。
    ///
    /// 修复前组身份不含认证字段：凭据不同（甚至空凭据）的成员能加入同一
    /// 组，`handle_tcpmux` 只校验轮询选中成员的凭据，于是匿名 / 错密码的
    /// CONNECT 会随游标落到无认证或不同凭据的成员上，认证结果取决于轮询。
    #[test]
    fn tcpmux_group_scope_includes_http_credentials() {
        let t = VhostTable::default();
        let me = dummy_client("mux-scope-owner");
        t.register(grouped_tcpmux_route(&me, "mux-a", "alice", "s3cret"))
            .expect("首个成员应注册成功");
        t.register(grouped_tcpmux_route(&me, "mux-b", "alice", "s3cret"))
            .expect("凭据相同的第二个成员应能加入同一组");

        // 空凭据 / 不同用户名 / 同用户名不同密码：都必须按官方语义拒绝，
        // 不能进入这个组（否则认证门会随轮询切换）。
        for (name, user, pwd) in [
            ("mux-anon", "", ""),
            ("mux-bad-user", "bob", "s3cret"),
            ("mux-bad-pwd", "alice", "wrong"),
        ] {
            let err = t
                .register(grouped_tcpmux_route(&me, name, user, pwd))
                .expect_err("凭据不一致的 tcpmux 组成员必须被拒绝");
            assert!(
                err.to_string().contains("group params invalid"),
                "{name}: 应报 group params invalid（对齐官方）：{err}"
            );
        }

        // 被拒成员没有进入路由表：仍只有两条成员且按轮询交替。
        let len = {
            let g = t.inner.read().unwrap();
            g.exact.get("group.test").map(|v| v.len()).unwrap_or(0)
        };
        assert_eq!(len, 2, "被拒的成员不得留在组里");
        let hits = tcpmux_lookup_names(&t, 4);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "mux-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "mux-b").count(), 2);
        for pair in hits.windows(2) {
            assert_ne!(pair[0], pair[1], "连续两次应轮到不同成员：{hits:?}");
        }

        // 无论选中哪条路由，它携带的都是同一套（组级）凭据。
        for _ in 0..4 {
            let (route, _) = t
                .lookup("group.test", "", None, VhostKind::TcpMux)
                .expect("组内应命中");
            assert_eq!(
                (route.http_user.as_str(), route.http_pwd.as_str()),
                ("alice", "s3cret"),
                "轮询选中的成员必须使用同一套组凭据"
            );
        }
    }

    /// 反向顺序同样成立：首个成员是空凭据时，带凭据的第二个成员不能加入
    /// （否则匿名请求会轮询到无认证成员）；两个空凭据成员仍可成组。
    #[test]
    fn tcpmux_group_credentials_must_match_even_when_first_member_is_anonymous() {
        let t = VhostTable::default();
        let me = dummy_client("mux-anon-owner");
        t.register(grouped_tcpmux_route(&me, "anon-a", "", ""))
            .expect("首个匿名成员");
        let err = t
            .register(grouped_tcpmux_route(&me, "auth-b", "alice", "s3cret"))
            .expect_err("空凭据组不接受带凭据的新成员（认证配置不一致）");
        assert!(
            err.to_string().contains("group params invalid"),
            "应报 group params invalid：{err}"
        );
        t.register(grouped_tcpmux_route(&me, "anon-b", "", ""))
            .expect("空凭据成员之间仍可成组");

        let hits = tcpmux_lookup_names(&t, 4);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "anon-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "anon-b").count(), 2);
        for _ in 0..4 {
            let (route, _) = t
                .lookup("group.test", "", None, VhostKind::TcpMux)
                .expect("组内应命中");
            assert!(route.http_user.is_empty() && route.http_pwd.is_empty());
        }
    }

    /// 官方 `HTTPGroup` / `TCPMuxGroup` 的组参数包含 `routeByHTTPUser`：同租户、
    /// 同名 group、同 `groupKey` 下，`routeByHTTPUser` 不同的第二个成员必须
    /// 报 `group params invalid`（官方先比较组参数、再比较 groupKey），不能
    /// 因「同租户不同作用域」被当成独立路由放行。
    ///
    /// v14 复现：同客户端 tcpmux 组先注册 `routeBy=alice`、再注册
    /// `routeBy=bob` 时 NFRP 曾两条都接受（认证门随 routeBy 各自生效），官方
    /// `TCPMuxGroup` 拒绝第二条（`group params invalid`）。
    #[test]
    fn group_rejects_differing_route_by_http_user_for_http_and_tcpmux() {
        // tcpmux：同 group、同租户、routeBy 不同（无论凭据 / groupKey 如何）
        // 都按官方 TCPMuxGroup 报 group params invalid。
        let me = dummy_client("routeby-mux-owner");
        let t = VhostTable::default();
        let mk_mux = |name: &str, route_by: &str, user: &str, pwd: &str, key: &str| {
            let mut r = grouped_tcpmux_route(&me, name, user, pwd);
            let inner = Arc::get_mut(&mut r).expect("grouped_tcpmux_route 返回独立 Arc");
            inner.route_by_http_user = route_by.into();
            inner.group_key = key.into();
            r
        };
        t.register(mk_mux("mux-a", "alice", "alice", "s3cret", "k"))
            .expect("tcpmux 首成员");
        for (name, route_by, user, pwd, key) in [
            ("mux-b", "bob", "bob", "b3cret", "k"),
            ("mux-c", "bob", "alice", "s3cret", "k"),
            ("mux-d", "bob", "bob", "b3cret", "wrong-key"),
        ] {
            let err = t
                .register(mk_mux(name, route_by, user, pwd, key))
                .expect_err("routeByHTTPUser 不同的 tcpmux 组成员必须被拒");
            assert!(
                err.to_string().contains("group params invalid"),
                "{name}: 应报 group params invalid（对齐官方 TCPMuxGroup）：{err}"
            );
        }
        let mux_len = {
            let g = t.inner.read().unwrap();
            g.exact.get("group.test").map(|v| v.len()).unwrap_or(0)
        };
        assert_eq!(mux_len, 1, "被拒的 tcpmux 成员不得进入路由表");
        assert_eq!(
            t.lookup("group.test", "", Some("alice"), VhostKind::TcpMux)
                .expect("首成员的 routeBy 路由应命中")
                .0
                .proxy_name,
            "mux-a"
        );
        assert!(
            t.lookup("group.test", "", Some("bob"), VhostKind::TcpMux)
                .is_none(),
            "官方只保留首成员，bob 的 routeBy 路由不存在"
        );

        // routeBy 一致且凭据一致的成员照常加入同一组并轮询。
        t.register(mk_mux("mux-e", "alice", "alice", "s3cret", "k"))
            .expect("routeBy 与凭据一致的成员应能加入");
        let hits: Vec<String> = (0..4)
            .map(|_| {
                t.lookup("group.test", "", Some("alice"), VhostKind::TcpMux)
                    .expect("组内应命中")
                    .0
                    .proxy_name
                    .clone()
            })
            .collect();
        assert_eq!(hits.iter().filter(|n| n.as_str() == "mux-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "mux-e").count(), 2);
        for pair in hits.windows(2) {
            assert_ne!(pair[0], pair[1], "同 routeBy 成员应轮询交替：{hits:?}");
        }

        // HTTP：同 group、同租户、routeBy 不同同样按官方 HTTPGroup 报
        // group params invalid（凭据不参与比较，本轮不改这一点）。
        let t_http = VhostTable::default();
        let mk_http = |name: &str, route_by: &str| {
            let mut r = grouped_route(&me, name, "group.test", "webgrp", "k");
            Arc::get_mut(&mut r)
                .expect("grouped_route 返回独立 Arc")
                .route_by_http_user = route_by.into();
            r
        };
        t_http.register(mk_http("web-a", "alice")).unwrap();
        let err = t_http
            .register(mk_http("web-b", "bob"))
            .expect_err("同组 routeByHTTPUser 不同的 HTTP 成员必须被拒");
        assert!(
            err.to_string().contains("group params invalid"),
            "HTTP 应对齐官方 HTTPGroup：{err}"
        );
        assert_eq!(
            t_http
                .lookup("group.test", "/", Some("alice"), VhostKind::Http)
                .unwrap()
                .0
                .proxy_name,
            "web-a"
        );
        assert!(t_http
            .lookup("group.test", "/", Some("bob"), VhostKind::Http)
            .is_none());

        // HTTPS：官方 HTTPSGroup 只比较 group / domain，不比较 routeByHTTPUser，
        // 因此同租户同组、不同 routeBy 的两个 HTTPS 成员都注册成功（维持现状）。
        let t_https = VhostTable::default();
        let mk_https = |name: &str, route_by: &str| {
            let mut r = grouped_route(&me, name, "group.test", "securegrp", "k");
            let inner = Arc::get_mut(&mut r).expect("grouped_route 返回独立 Arc");
            inner.kind = VhostKind::Https;
            inner.route_by_http_user = route_by.into();
            r
        };
        t_https.register(mk_https("secure-a", "alice")).unwrap();
        t_https
            .register(mk_https("secure-b", "bob"))
            .expect("官方 HTTPSGroup 不比较 routeByHTTPUser");
        let https_len = {
            let g = t_https.inner.read().unwrap();
            g.exact.get("group.test").map(|v| v.len()).unwrap_or(0)
        };
        assert_eq!(https_len, 2, "HTTPSGroup 两个不同 routeBy 成员共存");
    }

    /// HTTP 组与官方 `HTTPGroup` 一致：成员 `httpUser`/`httpPassword` 可以
    /// 不同，整组用**首个成员**的凭据认证（后加入成员在注册时同步为首成员
    /// 凭据，故无论轮询选中哪条路由，`handle_http` 校验的都是首成员那一套）。
    #[test]
    fn http_group_allows_differing_credentials_and_uses_first_member_auth() {
        let t = VhostTable::default();
        let me = dummy_client("http-group-auth");
        let mk = |name: &str, user: &str, pwd: &str| {
            let mut r = grouped_route(&me, name, "group.test", "webgrp", "k");
            let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
            inner.http_user = user.into();
            inner.http_pwd = pwd.into();
            r
        };
        t.register(mk("web-a", "alice", "s3cret"))
            .expect("HTTP 组首成员应注册成功");
        t.register(mk("web-b", "bob", "b3cret"))
            .expect("官方 HTTPGroup 接受认证配置不同的成员，不能报 group params invalid");
        t.register(mk("web-c", "", ""))
            .expect("带空凭据的成员同样可加入（整组仍以首成员凭据为准）");

        let hits = lookup_names(&t, 6);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-b").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "web-c").count(), 2);
        for _ in 0..6 {
            let (route, _) = t
                .lookup("group.test", "/", None, VhostKind::Http)
                .expect("HTTP 组内应命中");
            assert_eq!(
                (route.http_user.as_str(), route.http_pwd.as_str()),
                ("alice", "s3cret"),
                "HTTP 组必须按首成员凭据认证（官方 HTTPGroup 语义），实际选中 {}",
                route.proxy_name
            );
        }
    }

    /// 首成员为空凭据时，后加入成员自己的凭据不能让整组变成"已认证"：
    /// 官方 HTTPGroup 注册的是首成员的空凭据 RouteConfig，整组匿名。
    #[test]
    fn http_group_with_anonymous_first_member_stays_unauthenticated() {
        let t = VhostTable::default();
        let me = dummy_client("http-group-anon-first");
        let mk = |name: &str, user: &str, pwd: &str| {
            let mut r = grouped_route(&me, name, "group.test", "webgrp", "k");
            let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
            inner.http_user = user.into();
            inner.http_pwd = pwd.into();
            r
        };
        t.register(mk("anon-a", "", "")).unwrap();
        t.register(mk("cred-b", "bob", "b3cret"))
            .expect("首成员匿名时带凭据的成员仍可加入（官方接受）");

        let hits = lookup_names(&t, 4);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "anon-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "cred-b").count(), 2);
        for _ in 0..4 {
            let (route, _) = t
                .lookup("group.test", "/", None, VhostKind::Http)
                .expect("HTTP 组内应命中");
            assert!(
                route.http_user.is_empty() && route.http_pwd.is_empty(),
                "首成员匿名 ⇒ 整组匿名，不能因轮询到带凭据成员而要求认证"
            );
        }
    }

    /// HTTPS 组与官方 `HTTPSGroup` 一致：只比较 group/domain（外加 NFRP 的
    /// locations/routeByHTTPUser），不比较 httpUser/httpPassword；HTTPS 数据面
    /// 也不读这两个字段，因此不同凭据的成员可以共存并轮询。
    #[test]
    fn https_group_ignores_http_credentials_in_scope() {
        let t = VhostTable::default();
        let me = dummy_client("https-group-auth");
        let mk = |name: &str, user: &str, pwd: &str| {
            let mut r = grouped_route(&me, name, "group.test", "webgrp", "k");
            let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
            inner.kind = VhostKind::Https;
            inner.http_user = user.into();
            inner.http_pwd = pwd.into();
            r
        };
        t.register(mk("secure-a", "alice", "s3cret")).unwrap();
        t.register(mk("secure-b", "bob", "b3cret"))
            .expect("HTTPSGroup 不比较认证字段（HTTPS 也不读它们）");

        let hits: Vec<String> = (0..4)
            .map(|_| {
                t.lookup("group.test", "/", None, VhostKind::Https)
                    .expect("HTTPS 组内应命中")
                    .0
                    .proxy_name
                    .clone()
            })
            .collect();
        assert_eq!(hits.iter().filter(|n| n.as_str() == "secure-a").count(), 2);
        assert_eq!(hits.iter().filter(|n| n.as_str() == "secure-b").count(), 2);
    }

    // ------------------------------------------------------------------
    // Round 11：RwLock 读路径与单候选快路径
    // ------------------------------------------------------------------

    /// 持读锁时还能再次 `lookup`：证明 `lookup` 只拿读锁（若它拿写锁，
    /// 这里会自锁）；写锁在外部读锁释放后才可用。
    #[test]
    fn lookup_只拿读锁且不阻塞其它读者() {
        let t = table_with(vec![http_route("web", "a.example.com")]);
        let guard = t.inner.read().unwrap();
        let hit = t
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("持读锁时 lookup 不得阻塞");
        assert_eq!(hit.0.proxy_name, "web");
        assert!(t.inner.try_write().is_err(), "外部读锁未释放时不该拿到写锁");
        drop(guard);
        drop(t.inner.try_write().expect("读锁释放后写锁应可用"));
    }

    /// 多线程并发查找（读锁可共享）必须一直命中且结果正确。
    #[test]
    fn 多线程并发查找保持正确() {
        let t = Arc::new(table_with(vec![http_route("web", "a.example.com")]));
        let barrier = Arc::new(std::sync::Barrier::new(5));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let t = t.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..2000 {
                    let hit = t.lookup("A.Example.com.", "/x", None, VhostKind::Http);
                    assert_eq!(hit.expect("并发查找应命中").0.proxy_name, "web");
                }
            }));
        }
        barrier.wait();
        for h in handles {
            h.join().expect("查找线程不应 panic");
        }
    }

    /// 单候选快路径也必须返回**最长** location 与正确路由。
    #[test]
    fn 单候选快路径返回最长_location() {
        let t = table_with(vec![route(
            "multi",
            "x.com",
            &["/", "/api", "/api/admin"],
            VhostKind::Http,
        )]);
        let (hit, loc) = t
            .lookup("x.com", "/api/admin/u", None, VhostKind::Http)
            .expect("应命中");
        assert_eq!(hit.proxy_name, "multi");
        assert_eq!(loc, "/api/admin", "必须返回最长匹配前缀");
        let (_, loc2) = t.lookup("x.com", "/other", None, VhostKind::Http).unwrap();
        assert_eq!(loc2, "/");
    }

    /// 精确用户名的一轮优先于更长路径的兜底路由（旧语义，快路径不得破坏）。
    #[test]
    fn 精确用户名优先于更长路径的兜底路由() {
        let t = VhostTable::default();
        let me = dummy_client("me");
        let mut alice = route_of(&me, "alice-app", "x.com", &["/"]);
        Arc::get_mut(&mut alice).unwrap().route_by_http_user = "alice".into();
        t.register(alice).unwrap();
        t.register(route_of(&me, "fallback", "x.com", &["/api/admin"]))
            .unwrap();

        let hit = |user: Option<&str>| {
            t.lookup("x.com", "/api/admin/x", user, VhostKind::Http)
                .map(|(r, loc)| (r.proxy_name.clone(), loc))
        };
        assert_eq!(
            hit(Some("alice")),
            Some(("alice-app".to_string(), "/".to_string()))
        );
        assert_eq!(
            hit(Some("bob")),
            Some(("fallback".to_string(), "/api/admin".to_string()))
        );
        assert_eq!(
            hit(None),
            Some(("fallback".to_string(), "/api/admin".to_string()))
        );
    }

    /// 通配后缀改为切片查表后，顺序必须与旧的逐级标签拼接一致：
    /// 更具体的通配先命中，裸域名不匹配 `*.example.com`。
    #[test]
    fn 通配后缀切片走查顺序与旧实现一致() {
        let t = table_with(vec![
            http_route("deep", "*.b.example.com"),
            http_route("shallow", "*.example.com"),
        ]);
        let name = |h: &str| {
            t.lookup(h, "/", None, VhostKind::Http)
                .map(|(r, _)| r.proxy_name.clone())
        };
        assert_eq!(name("a.b.example.com").as_deref(), Some("deep"));
        assert_eq!(name("x.y.b.example.com").as_deref(), Some("deep"));
        assert_eq!(name("x.example.com").as_deref(), Some("shallow"));
        assert_eq!(name("example.com"), None, "裸域名不该被 *.example.com 匹配");

        let t2 = table_with(vec![http_route("deep", "*.b.example.com")]);
        assert!(t2
            .lookup("b.example.com", "/", None, VhostKind::Http)
            .is_none());
        assert!(t2
            .lookup("a.b.example.com", "/", None, VhostKind::Http)
            .is_some());
    }

    /// 手动微基准（默认跳过）：
    /// `cargo test --release -p nfrp-server bench_vhost_lookup -- --ignored --nocapture`
    #[test]
    #[ignore = "manual microbenchmark; run with --release --ignored --nocapture"]
    fn bench_vhost_lookup() {
        use std::hint::black_box;
        use std::time::Instant;

        let single = table_with(vec![http_route("web", "bench.example.com")]);
        let wildcard = table_with(vec![http_route("wild", "*.example.com")]);
        let group = VhostTable::default();
        let a = dummy_client("bench-a");
        let b = dummy_client("bench-b");
        group
            .register(grouped_route(&a, "web-a", "bench.example.com", "g", "k"))
            .unwrap();
        group
            .register(grouped_route(&b, "web-b", "bench.example.com", "g", "k"))
            .unwrap();

        let n = 2_000_000u32;
        let bench = |label: &str, host: &str, f: &dyn Fn(&str) -> bool| {
            for _ in 0..10_000 {
                black_box(f(host));
            }
            let t0 = Instant::now();
            for _ in 0..n {
                black_box(f(host));
            }
            let d = t0.elapsed();
            println!(
                "vhost lookup {label}: {:.1} ns/op",
                d.as_nanos() as f64 / f64::from(n)
            );
        };

        bench("single-candidate", "bench.example.com", &|h| {
            single
                .lookup_match(h, "/api/x", None, VhostKind::Http)
                .is_some()
        });
        bench("wildcard", "a.b.example.com", &|h| {
            wildcard
                .lookup_match(h, "/api/x", None, VhostKind::Http)
                .is_some()
        });
        bench("group-rr (2 members)", "bench.example.com", &|h| {
            group
                .lookup_match(h, "/api/x", None, VhostKind::Http)
                .is_some()
        });
    }

    // ------------------------------------------------------------------
    // Round 21 extra：暂停会话回收谓词的组身份 / 认证 scope
    // ------------------------------------------------------------------

    /// 暂停中的分组路由只能被「同组 + 同租户 + 正确 group_key」的候选回收；
    /// tcpmux 组还要求 `httpUser` / `httpPassword` 一致。同组同密钥的等身份
    /// 候选会被 register 直接加入，不算可回收冲突；换组名 / 不带组 / 错 key /
    /// tcpmux 错认证 / 跨租户都返回空。
    #[test]
    fn reclaimable_conflict_owners_respects_group_key_and_auth_scope() {
        #[allow(clippy::too_many_arguments)]
        fn probe<'a>(
            kind: VhostKind,
            locations: &'a [String],
            group: &'a str,
            group_key: &'a str,
            http_user: &'a str,
            http_pwd: &'a str,
            route_by_http_user: &'a str,
            user: &'a str,
        ) -> VhostReclaimProbe<'a> {
            VhostReclaimProbe {
                kind,
                locations,
                route_by_http_user,
                http_user,
                http_pwd,
                group,
                group_key,
                user,
            }
        }

        let locations = vec!["/".to_string()];
        let make_route = |client: &Arc<ClientState>,
                          name: &str,
                          group: &str,
                          key: &str,
                          http_user: &str,
                          http_pwd: &str,
                          scope: &str|
         -> Arc<VhostRoute> {
            let mut r = route_of(client, name, "x17-group.test", &["/"]);
            let inner = Arc::get_mut(&mut r).expect("route_of 返回独立 Arc");
            inner.group = group.into();
            inner.group_key = key.into();
            inner.http_user = http_user.into();
            inner.http_pwd = http_pwd.into();
            inner.route_by_http_user = scope.into();
            r
        };

        let victim = owner_with_user("x17-victim-run", "alice");
        let table = VhostTable::default();
        table
            .register(make_route(
                &victim,
                "victim-web",
                "x17grp",
                "secret-key",
                "alice",
                "s3cret",
                "",
            ))
            .expect("暂停会话的组路由");
        let owners =
            |p: &VhostReclaimProbe<'_>| table.reclaimable_conflict_owners("x17-group.test", p);
        let hit = |p: &VhostReclaimProbe<'_>| {
            let o = owners(p);
            assert_eq!(o.len(), 1, "应只返回暂停中的 victim 一个 owner");
            assert!(Arc::ptr_eq(&o[0], &victim));
        };

        // 错误 groupKey（同组同 scope）：不是可回收冲突，否则密钥检查被绕过。
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "wrong-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(owners(&p).is_empty(), "错误 groupKey 不得判为可回收");

        // 换组名 / 不带组 / 跨租户：都不能借回收顶掉暂停中的组路由。
        for (group, key) in [("other-grp", "secret-key"), ("", "")] {
            let p = probe(
                VhostKind::Http,
                &locations,
                group,
                key,
                "alice",
                "s3cret",
                "",
                "alice",
            );
            assert!(owners(&p).is_empty(), "组名 {group:?} 的候选不得判为可回收");
        }
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "bob",
        );
        assert!(owners(&p).is_empty(), "跨租户不得回收别人的暂停组路由");

        // HTTP/HTTPS 组不比较 httpUser/httpPassword：正确 groupKey 下凭据不同
        // 是合法加入（register 会把首成员凭据同步给新成员），不能回收。
        for (user, pwd) in [("alice", "wrong"), ("", "")] {
            let p = probe(
                VhostKind::Http,
                &locations,
                "x17grp",
                "secret-key",
                user,
                pwd,
                "",
                "alice",
            );
            assert!(
                owners(&p).is_empty(),
                "HTTP 组不同凭据仍可加入，不应回收（{user:?}/{pwd:?}）"
            );
        }

        // 正确 key + 完全相同组参数：register 直接加入同组，不回收。
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(owners(&p).is_empty(), "同组等身份可加入，不应回收");

        // 换 routeByHTTPUser（group scope 不同，且 register 因此不比较 key）：
        // 正确 key 属于真实冲突可回收；错误 key 仍然必须返回空。
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "secret-key",
            "alice",
            "s3cret",
            "visitor",
            "alice",
        );
        hit(&p);
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "wrong-key",
            "alice",
            "s3cret",
            "visitor",
            "alice",
        );
        assert!(
            owners(&p).is_empty(),
            "换 routeByHTTPUser 绕开 register 的 key 比较后仍不能回收"
        );

        // 非分组暂停路由保留旧的同 user 冲突回收语义；候选是否带组不影响。
        let plain = VhostTable::default();
        let plain_victim = owner_with_user("x17-plain-run", "alice");
        plain
            .register(make_route(&plain_victim, "plain-web", "", "", "", "", ""))
            .expect("非分组旧路由");
        let plain_owners =
            |p: &VhostReclaimProbe<'_>| plain.reclaimable_conflict_owners("x17-group.test", p);
        let p = probe(VhostKind::Http, &locations, "", "", "", "", "", "alice");
        assert_eq!(plain_owners(&p).len(), 1, "同 user 非分组旧路由仍应可回收");
        let p = probe(
            VhostKind::Http,
            &locations,
            "",
            "",
            "",
            "",
            "visitor",
            "alice",
        );
        assert_eq!(
            plain_owners(&p).len(),
            1,
            "新会话的 routeByHTTPUser 不同也属真实冲突，可回收"
        );
        let p = probe(
            VhostKind::Http,
            &locations,
            "x17grp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert_eq!(
            plain_owners(&p).len(),
            1,
            "非分组旧路由可被分组候选作为真实冲突回收"
        );
        let p = probe(VhostKind::Http, &locations, "", "", "", "", "", "bob");
        assert!(
            plain_owners(&p).is_empty(),
            "非分组旧路由也仅同 user 可回收"
        );

        // tcpmux 组把 httpUser/httpPassword 计入组身份：同 groupKey 但凭据
        // 不一致时 register 报 group params invalid，同样不能回收暂停会话。
        let mux_locations = vec![String::new()];
        let mux_victim = owner_with_user("x17-mux-run", "alice");
        let mux = VhostTable::default();
        let mut mux_route = make_route(
            &mux_victim,
            "mux-victim",
            "muxgrp",
            "secret-key",
            "alice",
            "s3cret",
            "",
        );
        {
            let inner = Arc::get_mut(&mut mux_route).expect("route_of 返回独立 Arc");
            inner.kind = VhostKind::TcpMux;
            inner.locations = vec![String::new()];
        }
        mux.register(mux_route).expect("tcpmux 旧组路由");
        let mux_owners =
            |p: &VhostReclaimProbe<'_>| mux.reclaimable_conflict_owners("x17-group.test", p);

        let p = probe(
            VhostKind::TcpMux,
            &mux_locations,
            "muxgrp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(
            mux_owners(&p).is_empty(),
            "tcpmux 同组同凭据可加入，不应回收"
        );
        for (http_user, http_pwd) in [("alice", "wrong"), ("", "")] {
            let p = probe(
                VhostKind::TcpMux,
                &mux_locations,
                "muxgrp",
                "secret-key",
                http_user,
                http_pwd,
                "",
                "alice",
            );
            assert!(
                mux_owners(&p).is_empty(),
                "tcpmux 组凭据不一致不得判为可回收（{http_user:?}/{http_pwd:?}）"
            );
        }
        let p = probe(
            VhostKind::TcpMux,
            &mux_locations,
            "muxgrp",
            "wrong-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(mux_owners(&p).is_empty(), "tcpmux 错 groupKey 不得可回收");
        // 同组 key/凭据一致但 routeByHTTPUser 不同：`register` 现在按官方报
        // `group params invalid`；候选已通过组认证（同组 + 正确 key + 相同
        // tcpmux 凭据），暂停回收仍把它当作可回收的真实冲突。
        let p = probe(
            VhostKind::TcpMux,
            &mux_locations,
            "muxgrp",
            "wrong-key",
            "alice",
            "s3cret",
            "visitor",
            "alice",
        );
        assert!(
            mux_owners(&p).is_empty(),
            "tcpmux 换 routeByHTTPUser 但 groupKey 错误仍不得可回收"
        );
        let p = probe(
            VhostKind::TcpMux,
            &mux_locations,
            "muxgrp",
            "secret-key",
            "alice",
            "s3cret",
            "visitor",
            "alice",
        );
        let o = mux_owners(&p);
        assert_eq!(
            o.len(),
            1,
            "tcpmux 组认证通过（key + 凭据）但 routeBy 不同，属可回收真实冲突"
        );
        assert!(Arc::ptr_eq(&o[0], &mux_victim));
    }

    /// Round 21 sibling follow-up：候选未通过暂停会话**全部**分组路由的组
    /// 认证时，不能整会话回收；vhost 路由级回收只摘掉真正冲突的普通兄弟
    /// 路由（或候选已授权但组参数不同的分组路由），受保护的分组路由原样
    /// 保留并继续归暂停会话所有。
    #[test]
    fn candidate_group_gate_and_route_scoped_removal_preserve_sibling_groups() {
        #[allow(clippy::too_many_arguments)]
        fn probe<'a>(
            locations: &'a [String],
            group: &'a str,
            group_key: &'a str,
            http_user: &'a str,
            http_pwd: &'a str,
            route_by_http_user: &'a str,
            user: &'a str,
        ) -> VhostReclaimProbe<'a> {
            VhostReclaimProbe {
                kind: VhostKind::Http,
                locations,
                route_by_http_user,
                http_user,
                http_pwd,
                group,
                group_key,
                user,
            }
        }

        let victim = owner_with_user("sibling-victim-run", "alice");
        let table = VhostTable::default();
        let mut group_route = route_of(&victim, "victim-group", "group.test", &["/"]);
        {
            let inner = Arc::get_mut(&mut group_route).expect("route_of 返回独立 Arc");
            inner.group = "sibling-grp".into();
            inner.group_key = "secret-key".into();
            inner.http_user = "alice".into();
            inner.http_pwd = "s3cret".into();
        }
        table
            .register(route_of(&victim, "victim-plain", "plain.test", &["/"]))
            .expect("注册普通兄弟路由");
        table
            .register(route_of(&victim, "victim-plain2", "plain2.test", &["/"]))
            .expect("注册第二条普通兄弟路由");
        table.register(group_route).expect("注册受保护分组路由");

        let locations = vec!["/".to_string()];
        let group_owner = || -> Arc<ClientState> {
            table
                .lookup("group.test", "/", None, VhostKind::Http)
                .expect("分组路由仍在路由表中")
                .0
                .client
                .clone()
        };

        // 未带组 / 错误 key 的普通兄弟候选不能通过全部分组路由的认证；正确
        // key 可以通过（作用域不同也仍持有密钥）；跨租户不能通过。
        let plain_probe = probe(&locations, "", "", "", "", "", "alice");
        assert!(
            !table.candidate_authorized_for_client_groups(&victim, &plain_probe),
            "普通候选未持有分组密钥，不能整会话回收"
        );
        let wrong_key = probe(
            &locations,
            "sibling-grp",
            "wrong-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(
            !table.candidate_authorized_for_client_groups(&victim, &wrong_key),
            "错误 groupKey 不能通过全部分组路由认证"
        );
        let right_key = probe(
            &locations,
            "sibling-grp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        assert!(
            table.candidate_authorized_for_client_groups(&victim, &right_key),
            "正确 groupKey 可对全部分组路由授权"
        );
        let right_key_other_scope = probe(
            &locations,
            "sibling-grp",
            "secret-key",
            "alice",
            "s3cret",
            "visitor",
            "alice",
        );
        assert!(
            table.candidate_authorized_for_client_groups(&victim, &right_key_other_scope),
            "组认证只看密钥 / 租户 / tcpmux 凭据，不要求作用域相同"
        );
        let other_user = probe(
            &locations,
            "sibling-grp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "bob",
        );
        assert!(
            !table.candidate_authorized_for_client_groups(&victim, &other_user),
            "跨租户不能通过组认证"
        );

        // 没有分组路由的会话直接视为已授权（保留原有普通 vhost 回收语义）。
        let plain_only = VhostTable::default();
        let plain_victim = owner_with_user("sibling-plain-only-run", "alice");
        plain_only
            .register(route_of(&plain_victim, "only", "only.test", &["/"]))
            .expect("注册普通路由");
        assert!(plain_only.candidate_authorized_for_client_groups(&plain_victim, &plain_probe));

        // 普通兄弟候选只摘掉冲突的那条普通路由；另一条普通路由和分组路由
        // 都必须保留（整会话清理会误删分组路由）。
        let plain_domains = vec!["plain.test".to_string()];
        assert_eq!(
            table.remove_reclaimable_conflicting_routes(&victim, &plain_domains, &plain_probe),
            1,
            "只应摘掉 plain.test 这一条冲突路由"
        );
        assert!(table
            .lookup("plain.test", "/", None, VhostKind::Http)
            .is_none());
        assert!(table
            .lookup("plain2.test", "/", None, VhostKind::Http)
            .is_some());
        assert!(Arc::ptr_eq(&group_owner(), &victim));

        // 错误 key 的候选不能摘掉分组路由；正确 key 但组参数（作用域）不同
        // 才是可回收的真实冲突，路由级回收也只摘这一条。
        let group_domains = vec!["group.test".to_string()];
        assert_eq!(
            table.remove_reclaimable_conflicting_routes(&victim, &group_domains, &wrong_key),
            0,
            "错误 groupKey 不得摘掉分组路由"
        );
        assert!(Arc::ptr_eq(&group_owner(), &victim));
        assert_eq!(
            table.remove_reclaimable_conflicting_routes(
                &victim,
                &group_domains,
                &right_key_other_scope
            ),
            1,
            "正确 key 且组参数不同的真实冲突可路由级回收"
        );
        assert!(table
            .lookup("group.test", "/", None, VhostKind::Http)
            .is_none());
        assert!(table
            .lookup("plain2.test", "/", None, VhostKind::Http)
            .is_some());

        // tcpmux 组把 httpUser / httpPassword 计入组认证：凭据不一致时即使
        // groupKey 正确也不能整会话回收。
        let mux_victim = owner_with_user("sibling-mux-run", "alice");
        let mut mux_route = route_of(&mux_victim, "mux-victim", "mux.test", &[""]);
        {
            let inner = Arc::get_mut(&mut mux_route).expect("route_of 返回独立 Arc");
            inner.kind = VhostKind::TcpMux;
            inner.group = "muxgrp".into();
            inner.group_key = "secret-key".into();
            inner.http_user = "alice".into();
            inner.http_pwd = "s3cret".into();
        }
        let mux = VhostTable::default();
        mux.register(mux_route).expect("注册 tcpmux 分组路由");
        let mux_locations = vec![String::new()];
        let mut mux_wrong_creds = probe(
            &mux_locations,
            "muxgrp",
            "secret-key",
            "alice",
            "wrong",
            "",
            "alice",
        );
        mux_wrong_creds.kind = VhostKind::TcpMux;
        assert!(
            !mux.candidate_authorized_for_client_groups(&mux_victim, &mux_wrong_creds),
            "tcpmux 凭据不一致不能通过组认证"
        );
        let mut mux_right = probe(
            &mux_locations,
            "muxgrp",
            "secret-key",
            "alice",
            "s3cret",
            "",
            "alice",
        );
        mux_right.kind = VhostKind::TcpMux;
        assert!(mux.candidate_authorized_for_client_groups(&mux_victim, &mux_right));
    }
}
