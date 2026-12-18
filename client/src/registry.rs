//! 客户端侧的代理表：既装着配置里读出来的代理，也装着面板**动态下发**的代理。
//!
//! 以前它是个 `Arc<HashMap<..>>`，登录时建好就再也不变 —— 面板想加条隧道
//! 只能改配置文件重启。现在换成读写锁包着的活表：
//!
//! * `ServerCmd{op:"add_proxy"}` → [`ProxyTable::insert_dynamic`]，随后补发一条 `NewProxy`；
//! * `ServerCmd{op:"remove_proxy"}` → [`ProxyTable::remove_dynamic`]。
//!
//! 表里只存**原始名**（配置里的 `name`，不带 `{user}.` 前缀），
//! 线上全名的转换统一由 [`crate::util::strip_user_prefix`] 负责。
//!
//! 表里每条都带**来源标记** [`ProxyOrigin`]，
//! 远程下发只许操作 `Dynamic` 那批。详见这两个 enum 的注释。

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use nfrp_common::{config::ProxyConfig, throttle::SharedLimiter};

/// 一条代理的**来源**。
///
/// 为什么必须区分：配置文件的语义是"**本机用户**看着它写下的意图"，
/// 服务端不该有能力让它在运行期失效或被人顶掉。而在此之前
/// `ProxyTable` 把两类代理混在一张 `HashMap` 里、只按名字操作，
/// 于是有两条实弹证成的越权（`tmp/f2_remove_config_proxy.py` 等）：
///
/// * **F2**：面板下发 `remove_proxy("victim-ssh")` 能把用户**配置文件里**
///   那条隧道删掉（实测端口立刻连不上，客户端日志 `total=0`）；
/// * **F3**：一条**服务端自己判为失败**的同名 `add_proxy`（先覆盖、再因端口
///   冲突回滚删除）会把用户的配置代理**永久**打掉 —— 因为回滚是"按名字删"，
///   删掉的是它刚覆盖进去的那条，而**原配置永远不会被恢复**。
///
/// 修法就是给每条代理记来源，远程增删**只碰 `Dynamic`**：
/// 想覆盖/删除配置里的代理 ⇒ 明确拒绝并告诉调用方"请改本机配置文件"。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProxyOrigin {
    /// 来自本机配置文件（含 `--gen-config` 写出来的那份）。
    Config,
    /// 来自服务端下发（面板"添加代理"）或 store 恢复。
    Dynamic,
}

/// 表里的一条记录。
#[derive(Clone)]
struct ProxyEntry {
    cfg: ProxyConfig,
    origin: ProxyOrigin,
    /// 这条代理的**共享**带宽限流器。
    ///
    /// 官方 frpc 的 `BaseProxy.limiter` 在 `NewProxy` 时按代理创建一次，之后
    /// 这条代理的所有工作连接、UDP/SUDP 数据面、插件流以及 P2P 直连都共用
    /// 同一个 `rate.Limiter`。之前客户端是每条工作连接各自新建 limiter：
    /// 同一代理并发两条连接时总速率会被放大成两倍；而且 `udp` / `sudp` 和
    /// 插件分支在 limiter 之前就 `return` 了，完全没限速。
    ///
    /// `bandwidthLimitMode = server` 或限额为 0 时是 `None` —— 服务端模式由
    /// frps 的代理级 limiter 执行，客户端绝不能重复限流。
    limiter: Option<Arc<SharedLimiter>>,
}

impl ProxyEntry {
    /// 按配置建条目；限流速率在**插入时**算一次，之后整条代理共用这一个
    /// `Arc<SharedLimiter>`。配置被动态替换时自然换成新的限流器（旧连接
    /// 仍持有旧 `Arc` 直到结束，不会突然被换掉额度）。
    fn new(cfg: ProxyConfig, origin: ProxyOrigin) -> Self {
        let rate = crate::work_conn::client_bandwidth_limit(&cfg);
        Self {
            cfg,
            origin,
            limiter: (rate > 0).then(|| Arc::new(SharedLimiter::new(rate))),
        }
    }
}

/// 一份可变的代理表。`clone` 出来的是同一个表的另一个句柄，很便宜。
#[derive(Clone, Default)]
pub struct ProxyTable {
    inner: Arc<RwLock<HashMap<String, ProxyEntry>>>,
    /// 本地代理名 → 服务端确认的**实际线上全名**（仅在该名字被 NewProxy
    /// 插件改写时存在）。
    ///
    /// `NewProxyResp` 回显的 `proxy_name` 是插件改写后的最终名；之后服务端
    /// 下发的 `StartWorkConn` / `NatHoleClient` 以及客户端发出的 `CloseProxy`
    /// / `ResumeCommit` 都必须用这个名字，而不是按本地 `name` 重新拼
    /// `{user}.`。没有别名时按默认规则拼前缀。
    ///
    /// 单独一张表（而不是挂在 `ProxyEntry` 上）：面板删除 / 回滚会先把条目从
    /// 表里摘掉，调用方随后还要用别名补发 `CloseProxy`；条目没了别名不能跟着
    /// 消失。重新插入同名条目或会话里清别名时再删掉。
    wire_aliases: Arc<RwLock<HashMap<String, String>>>,
}

impl ProxyTable {
    /// 从配置构造：**全部标为 [`ProxyOrigin::Config`]**。
    pub fn from_iter<I: IntoIterator<Item = ProxyConfig>>(items: I) -> Self {
        let map = items
            .into_iter()
            .map(|p| (p.name.clone(), ProxyEntry::new(p, ProxyOrigin::Config)))
            .collect::<HashMap<_, _>>();
        Self {
            inner: Arc::new(RwLock::new(map)),
            wire_aliases: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// 把一批代理**并入**表并标为 [`ProxyOrigin::Dynamic`]（store 恢复用）。
    ///
    /// 已存在的同名条目不覆盖（配置优先，与 `store::merge_initial` 同口径）。
    pub fn load_dynamic<I: IntoIterator<Item = ProxyConfig>>(&self, items: I) {
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        for p in items {
            g.entry(p.name.clone())
                .or_insert_with(|| ProxyEntry::new(p, ProxyOrigin::Dynamic));
        }
    }

    /// 按**原始名**查一条代理。
    pub fn get(&self, name: &str) -> Option<Arc<ProxyConfig>> {
        self.read().get(name).map(|e| Arc::new(e.cfg.clone()))
    }

    /// 取这条代理的**共享**带宽限流器。
    ///
    /// 同一条代理的每条工作连接、UDP/SUDP 数据面、插件流和 P2P 直连都必须
    /// 通过这个入口拿**同一个** `Arc`：这样多条连接并发时合计速率才等于
    /// `bandwidthLimit`（与官方“每个代理一个 limiter”一致）。
    ///
    /// `server` 模式 / 未配置限额 / 代理不存在时返回 `None`（不限流）。
    pub fn bandwidth_limiter(&self, name: &str) -> Option<Arc<SharedLimiter>> {
        self.read().get(name).and_then(|e| e.limiter.clone())
    }

    /// 这条代理的来源（不存在时 `None`）。
    pub fn origin_of(&self, name: &str) -> Option<ProxyOrigin> {
        self.read().get(name).map(|e| e.origin)
    }

    /// 记下服务端确认的最终线上全名（`NewProxyResp` 回显的 `proxy_name`）。
    pub fn set_wire_alias(&self, name: &str, wire_name: &str) {
        let mut g = match self.wire_aliases.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        g.insert(name.to_string(), wire_name.to_string());
    }

    /// 清除别名（回退到 `{wire_user}.{name}`）。
    pub fn clear_wire_alias(&self, name: &str) {
        let mut g = match self.wire_aliases.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        g.remove(name);
    }

    /// 该本地代理在线上使用的名字：优先用服务端确认的插件改写名，否则
    /// 按当前生效身份拼 `{wire_user}.{name}`。
    ///
    /// `CloseProxy` / `ResumeCommit` / 健康注销等所有"按本地名找线上名"的
    /// 地方都必须用它：插件改名后继续拼原名会关错 / 漏报，服务端会留下
    /// 孤儿注册或在续传对账时把它当成已删除。
    pub fn wire_name(&self, name: &str, wire_user: &str) -> String {
        if let Some(alias) = self
            .wire_aliases
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
        {
            return alias;
        }
        nfrp_common::util::add_user_prefix(wire_user, name)
    }

    /// 按服务端确认的插件改写别名反查本地代理名。
    ///
    /// `NewProxyResp` 回显的是完整线上名（`alice.renamed`），而面板
    /// `ServerCmd(remove_proxy)` 下发的是剥掉 `{user}.` 前缀的裸线上名
    /// （`renamed`）；比较时把两边都按本端用户剥一次前缀，调用方无需知道
    /// 传进来的是哪一种。未命中返回 `None`，由调用方继续走原有兜底。
    ///
    /// 不要求本地条目仍在表里：删除路径会先摘条目、再按别名补 `CloseProxy`，
    /// 调用方自行决定是否过滤。别名本身只在收到新的 `NewProxyResp` 或重新
    /// 插入同名条目时更新 / 清除。
    pub fn local_name_for_wire_alias(&self, wire_user: &str, wire_name: &str) -> Option<String> {
        let wanted = nfrp_common::util::strip_user_prefix(wire_user, wire_name);
        self.wire_aliases
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find_map(|(name, alias)| {
                (nfrp_common::util::strip_user_prefix(wire_user, alias) == wanted)
                    .then(|| name.clone())
            })
    }

    /// 把服务端下发 / 回显的线上全名解析回本地代理名与配置。
    ///
    /// 先按服务端确认的插件改写别名匹配（完整线上名或剥过前缀的裸线上名
    /// 均可），再退回"剥 `{user}.` 前缀后查本地表"的旧规则。别名只有在本
    /// 会话收到成功 `NewProxyResp` 后才会写入。
    pub fn resolve_uploaded(
        &self,
        wire_user: &str,
        wire_name: &str,
    ) -> Option<(String, Arc<ProxyConfig>)> {
        if let Some(name) = self.local_name_for_wire_alias(wire_user, wire_name) {
            if let Some(p) = self.get(&name) {
                return Some((name, p));
            }
        }
        let raw = nfrp_common::util::strip_user_prefix(wire_user, wire_name);
        self.get(raw).map(|p| (raw.to_string(), p))
    }

    /// 拿读锁；锁被写脏时**照用不误**。
    ///
    /// 锁被 poison 只说明"曾经有线程持着它 panic 了"，不代表表里的数据坏了。
    /// 这里要是像 `lock().unwrap()` 那样跟着 panic，一个不相干的线程崩溃
    /// 就会让整个客户端的代理表再也读不出来。
    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, ProxyEntry>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    /// 所有代理名（原始名），顺序不稳定 —— 只用于日志与诊断。
    pub fn names(&self) -> Vec<String> {
        self.read().keys().cloned().collect()
    }

    /// 表里全部代理的副本，**按名字排序**。
    ///
    /// 给 Web 界面用：面板上的列表必须顺序稳定，否则每 3 秒刷新一次，
    /// 行序就会跳来跳去（`HashMap` 的迭代顺序每次都不一样）。
    pub fn list(&self) -> Vec<ProxyConfig> {
        let mut v: Vec<ProxyConfig> = self.read().values().map(|e| e.cfg.clone()).collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// **远程下发**的新增/覆盖（`ServerCmd{op:"add_proxy"}`）。
    ///
    /// 与 [`Self:insert`] 的区别：**拒绝覆盖配置文件里的代理**（F3 的修法）。
    ///
    /// 为什么必须拒绝而不是"悄悄覆盖"：服务端下发同名 `add_proxy` 时，
    /// 客户端先 `insert`（此刻用户那条就没了）→ 服务端再因端口冲突回滚
    /// 并下发 `remove_proxy` → 按名字删掉的是刚塞进去的那条 ⇒
    /// **用户的配置永远不会被恢复**。一条"注定失败"的命令就能永久打掉用户隧道。
    pub fn insert_dynamic(&self, p: ProxyConfig) -> Result<Option<ProxyConfig>, String> {
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(existing) = g.get(&p.name) {
            if existing.origin == ProxyOrigin::Config {
                return Err(format!(
                    "代理 [{}] 来自本机配置文件，远程下发不能覆盖它；\
                     请在本机改配置文件（或换个名字）",
                    p.name
                ));
            }
        }
        // 新配置换掉同名旧条目：旧的插件改写别名作废（重新注册后由
        // NewProxyResp 再写）。在持有 inner 写锁时锁 wire_aliases 是安全的
        // （没有反过来的加锁顺序）。
        self.clear_wire_alias(&p.name);
        Ok(
            g.insert(p.name.clone(), ProxyEntry::new(p, ProxyOrigin::Dynamic))
                .map(|e| e.cfg),
        )
    }

    /// **远程下发**的删除（`ServerCmd{op:"remove_proxy"}`）。
    ///
    /// **拒绝删除配置文件里的代理**（F2 的修法）。
    pub fn remove_dynamic(&self, name: &str) -> Result<Option<ProxyConfig>, String> {
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        if let Some(existing) = g.get(name) {
            if existing.origin == ProxyOrigin::Config {
                return Err(format!(
                    "代理 [{name}] 来自本机配置文件，远程下发不能删除它；\
                     请在本机改配置文件"
                ));
            }
        }
        Ok(g.remove(name).map(|e| e.cfg))
    }

    /// 本机侧的无条件新增/覆盖（**只在测试与本机流程里用**）。
    ///
    /// 远程下发的路径必须走 [`Self::insert_dynamic`] —— 那个会拒绝覆盖配置代理。
    pub fn insert(&self, p: ProxyConfig) -> Option<ProxyConfig> {
        self.clear_wire_alias(&p.name);
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let origin = g
            .get(&p.name)
            .map(|e| e.origin)
            .unwrap_or(ProxyOrigin::Dynamic);
        g.insert(p.name.clone(), ProxyEntry::new(p, origin))
            .map(|e| e.cfg)
    }

    /// 本机侧的无条件删除（**只在测试与本机流程里用**）。
    ///
    /// 远程下发的路径必须走 [`Self::remove_dynamic`]。
    pub fn remove(&self, name: &str) -> Option<ProxyConfig> {
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        g.remove(name).map(|e| e.cfg)
    }

    /// 本机侧以 [`ProxyOrigin::Config`] 来源写入 / 覆盖（配置热重载用）。
    ///
    /// 与 [`Self::insert`] 不同：即使同名旧条目是 `Dynamic`（例如 store 恢复
    /// 的动态代理被新配置里的同名代理接管）或原本不存在，写入后来源都必须是
    /// `Config` —— 否则远程面板仍能通过 `remove_proxy` 把配置文件里的代理删掉。
    /// 旧条目的限流器 / 别名随覆盖一起作废（新配置换新限流器；别名待新
    /// `NewProxyResp` 确认后再写）。
    pub fn insert_config(&self, p: ProxyConfig) -> Option<ProxyConfig> {
        self.clear_wire_alias(&p.name);
        let mut g = match self.inner.write() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        g.insert(p.name.clone(), ProxyEntry::new(p, ProxyOrigin::Config))
            .map(|e| e.cfg)
    }

    /// 一次读锁下取出「配置 + 来源」快照（热重载 diff 用，避免 list 与
    /// origin_of 两次加锁之间被增删改写）。
    pub fn snapshot_with_origin(&self) -> Vec<(ProxyConfig, ProxyOrigin)> {
        let g = self.read();
        let mut out: Vec<(ProxyConfig, ProxyOrigin)> =
            g.values().map(|e| (e.cfg.clone(), e.origin)).collect();
        out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        out
    }

    pub fn len(&self) -> usize {
        self.read().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::config::ProxyConfig;

    fn p(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn 句柄共享同一份表() {
        let t = ProxyTable::from_iter([p("a"), p("b")]);
        let t2 = t.clone();
        assert_eq!(t.len(), 2);
        t2.insert(p("c"));
        assert_eq!(t.len(), 3, "clone 出来的句柄应当看到同一份表");
        assert!(t.get("c").is_some());
    }

    #[test]
    fn 按原始名增删() {
        let t = ProxyTable::from_iter([p("web")]);
        assert_eq!(t.get("web").unwrap().name, "web");
        assert!(t.get("nope").is_none());

        // 覆盖：返回的是被顶掉的那条
        let old = t.insert(p("web"));
        assert!(old.is_some(), "覆盖同名代理应当返回旧值");
        assert_eq!(t.len(), 1, "覆盖不该把条目数变多");

        assert!(t.remove("web").is_some());
        assert_eq!(t.len(), 0);
        assert!(t.remove("web").is_none(), "删两次不该 panic");
    }

    // ------------------------------------------------------------------
    // /F3：远程下发不得动配置里的代理
    // ------------------------------------------------------------------

    /// 远程 `remove` 不能删配置文件里的代理。
    #[test]
    fn 远程删除不得动配置里的代理() {
        let t = ProxyTable::from_iter([p("victim-ssh")]);
        assert_eq!(t.origin_of("victim-ssh"), Some(ProxyOrigin::Config));

        let e = t
            .remove_dynamic("victim-ssh")
            .expect_err("删配置代理必须被拒");
        assert!(e.contains("配置文件"), "错误要说清原因：{e}");
        assert!(t.get("victim-ssh").is_some(), "被拒之后那条代理必须还在");
    }

    /// 远程 `add` 不能覆盖配置文件里的代理。
    ///
    /// 这正是"双杀"链条的第一环：覆盖成功之后，服务端一回滚就会把
    /// 用户那条永久删掉。只要这里拒绝，整条链就断了。
    #[test]
    fn 远程新增不得覆盖配置里的代理() {
        let mut cfg = p("my-web");
        cfg.remote_port = 18202;
        let t = ProxyTable::from_iter([cfg.clone()]);

        let mut evil = p("my-web");
        evil.local_addr = "127.0.0.1:9".into();
        let e = t.insert_dynamic(evil).expect_err("覆盖配置代理必须被拒");
        assert!(e.contains("配置文件"), "错误要说清原因：{e}");

        // 用户那条必须**原样**还在（端口没变）
        let got = t.get("my-web").expect("配置代理必须还在");
        assert_eq!(got.remote_port, 18202, "配置代理的端口不该被改掉");
    }

    /// 动态代理之间可以正常增删（别修得过头，把面板功能也堵了）。
    #[test]
    fn 动态代理之间照常增删() {
        let t = ProxyTable::from_iter([p("cfg-one")]);
        t.insert_dynamic(p("dyn-one")).expect("新增动态代理");
        assert_eq!(t.origin_of("dyn-one"), Some(ProxyOrigin::Dynamic));

        // 同名动态代理可以覆盖（面板重复点"添加"）
        t.insert_dynamic(p("dyn-one"))
            .expect("覆盖动态代理应当允许");

        // 删除动态代理也可以
        assert!(t.remove_dynamic("dyn-one").expect("删动态代理").is_some());
        assert!(t.get("dyn-one").is_none());

        // 配置那条始终没被动过
        assert!(t.get("cfg-one").is_some());
    }

    /// store 恢复进来的算动态（能被远程删），配置的算静态。
    #[test]
    fn store_恢复的代理算动态() {
        let t = ProxyTable::from_iter([p("from-config")]);
        t.load_dynamic([p("from-store")]);

        assert_eq!(t.origin_of("from-config"), Some(ProxyOrigin::Config));
        assert_eq!(t.origin_of("from-store"), Some(ProxyOrigin::Dynamic));
        // 动态的可以远程删
        assert!(t.remove_dynamic("from-store").expect("应可删").is_some());
    }

    /// 锁被写脏（poison）时不能让整个客户端崩掉 —— 拿不到锁就退化成"读不到"。
    #[test]
    fn 锁损坏时不panic() {
        let t = ProxyTable::from_iter([p("a")]);
        let t2 = t.clone();
        let _ = std::thread::spawn(move || {
            let _g = t2.inner.write().unwrap();
            panic!("故意把锁写脏");
        })
        .join();
        // 即便持有写锁的线程 panic 了，这里也必须能继续读写
        t.insert(p("b"));
        assert!(t.get("b").is_some(), "poison 之后仍要能读");
        assert!(t.names().contains(&"b".to_string()));
        assert_eq!(t.len(), 2);
    }

    // ------------------------------------------------------------------
    // Round 6：客户端限流器必须**每个代理一份、全客户端共用**
    // ------------------------------------------------------------------

    fn limited(name: &str, limit: &str, mode: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.to_string(),
            bandwidth_limit: limit.to_string(),
            bandwidth_limit_mode: mode.to_string(),
            ..Default::default()
        }
    }

    /// 同一个代理无论取多少次都是**同一个** `Arc<SharedLimiter>` —— 工作连接、
    /// UDP/SUDP、插件、P2P 直连全部共用这一份额度，而不是各建各的。
    #[test]
    fn 同一代理的限流器全局共享() {
        let t = ProxyTable::from_iter([
            limited("slow", "8KB", "client"),
            limited("unlimited", "0", ""),
            limited("srv-only", "8KB", "server"),
        ]);

        let a = t.bandwidth_limiter("slow").expect("client 模式应建限流器");
        let b = t.bandwidth_limiter("slow").expect("第二次取必须还在");
        assert!(
            Arc::ptr_eq(&a, &b),
            "同一代理的每次取用都必须是同一个 Arc（否则每条连接各自限额）"
        );
        assert_eq!(a.rate(), 8 * 1024);

        assert!(
            t.bandwidth_limiter("unlimited").is_none(),
            "限额为 0 = 不限"
        );
        assert!(
            t.bandwidth_limiter("srv-only").is_none(),
            "server 模式由 frps 限流，客户端必须跳过（不能双重限流）"
        );
        assert!(t.bandwidth_limiter("missing").is_none());
    }

    /// 不同代理的限流器互相独立：一个代理的欠账不能算到另一个头上。
    #[test]
    fn 不同代理的限流器互相独立() {
        let t = ProxyTable::from_iter([limited("a", "4KB", ""), limited("b", "4KB", "")]);
        let a = t.bandwidth_limiter("a").unwrap();
        let b = t.bandwidth_limiter("b").unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(a.rate(), 4096);
        assert_eq!(b.rate(), 4096);
    }

    /// 动态新增 / 覆盖 / 删除代理时，限流器跟着条目走：新配置换新 limiter，
    /// 删除后查不到，恢复配置（`load_dynamic`）也会按限额重建。
    #[test]
    fn 动态增删代理时限流器跟着更新() {
        let t = ProxyTable::default();
        t.insert_dynamic(limited("dyn", "4KB", "client"))
            .expect("新增动态代理");
        let old = t.bandwidth_limiter("dyn").expect("新增后应有 limiter");
        assert_eq!(old.rate(), 4096);

        // 同名覆盖：旧连接手里的 Arc 保留旧速率，新连接拿新 limiter。
        t.insert_dynamic(limited("dyn", "16KB", "client"))
            .expect("覆盖动态代理");
        let new = t.bandwidth_limiter("dyn").expect("覆盖后应有 limiter");
        assert!(!Arc::ptr_eq(&old, &new), "配置换了必须换一个新的 limiter");
        assert_eq!(new.rate(), 16 * 1024);
        assert_eq!(old.rate(), 4096, "在途旧连接手里的 Arc 不受影响");

        // 覆盖成 server 模式 → 不再由客户端限流
        t.insert_dynamic(limited("dyn", "16KB", "server"))
            .expect("覆盖为 server 模式");
        assert!(t.bandwidth_limiter("dyn").is_none());

        t.remove_dynamic("dyn").expect("删除动态代理");
        assert!(t.bandwidth_limiter("dyn").is_none());

        // store 恢复进来的动态代理同样按限额建 limiter
        t.load_dynamic([limited("restored", "2KB", "client")]);
        assert_eq!(
            t.bandwidth_limiter("restored").map(|l| l.rate()),
            Some(2048)
        );
    }

    /// Round 24：按别名反查本地名时，完整线上名与剥过 `{user}.` 的裸线上名
    /// （面板 `remove_proxy` 下发的就是后者）都要能命中；别人的前缀不能剥。
    /// 条目被摘掉后别名仍保留，删除路径还要靠它补 `CloseProxy`。
    #[test]
    fn wire_alias_reverse_lookup_accepts_stripped_wire_name() {
        let t = ProxyTable::default();
        t.insert_dynamic(p("target")).expect("插入动态代理");
        assert!(
            t.local_name_for_wire_alias("alice", "alice.target")
                .is_none(),
            "没有别名时不能凭空命中"
        );
        t.set_wire_alias("target", "alice.renamed");
        assert_eq!(
            t.local_name_for_wire_alias("alice", "alice.renamed")
                .as_deref(),
            Some("target"),
            "完整线上名应能反查到本地名"
        );
        assert_eq!(
            t.local_name_for_wire_alias("alice", "renamed").as_deref(),
            Some("target"),
            "面板 remove 下发的裸线上名应能反查到本地名"
        );
        assert!(
            t.local_name_for_wire_alias("bob", "renamed").is_none(),
            "别人的 user 前缀不能被剥掉后误命中"
        );
        assert!(t.local_name_for_wire_alias("alice", "other").is_none());

        // user 为空时按原样比较。
        let empty_user = ProxyTable::default();
        empty_user
            .insert_dynamic(p("target"))
            .expect("插入动态代理");
        empty_user.set_wire_alias("target", "renamed");
        assert_eq!(
            empty_user
                .local_name_for_wire_alias("", "renamed")
                .as_deref(),
            Some("target")
        );

        // 条目摘掉后别名仍在：settle / Web 删除随后还要靠它发 CloseProxy。
        t.remove_dynamic("target").expect("删除动态代理");
        assert_eq!(
            t.local_name_for_wire_alias("alice", "renamed").as_deref(),
            Some("target"),
            "删除后别名必须保留到调用方补发 CloseProxy"
        );
    }
}
