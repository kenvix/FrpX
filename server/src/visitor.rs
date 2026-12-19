//! stcp / xtcp 的 **visitor 接入表**。
//!
//! 与 tcp / udp / http 不同，stcp / xtcp 的 provider **不在公网上开端口**：
//! 服务端只为它登记一条记录（`provider 的工作连接来源 + 共享密钥`），
//! 等 visitor 主动连进来时再校验密钥、把双方配对。
//!
//! 对应官方 frps 的 `server/visitor.Manager` + `proxy.startVisitorListener`。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::ClientState;

/// 一条已注册的 stcp / xtcp 代理（等待 visitor 来连）。
pub struct VisitorEntry {
    pub proxy_name: String,
    /// provider 配置的共享密钥；visitor 的签名必须由它算出。
    pub secret_key: String,
    /// 允许接入的访客列表；为空时退化为"只允许 provider 自己的 user"。
    pub allow_users: Vec<String>,
    /// provider 客户端在 `Login` 里声明的顶层 `user`（`allow_users` 为空时的默认白名单）。
    pub provider_user: String,
    /// provider 所属的客户端，配对工作连接时要用它去要连接。
    pub client: Arc<ClientState>,
    /// `stcp` / `xtcp` / `sudp`（仅用于日志/遥测）。
    pub proxy_type: String,
}

impl VisitorEntry {
    /// 校验 visitor 的签名：`hex(md5(secret_key + timestamp))`。
    ///
    /// **`skew` 是必需参数，
    ///    新鲜性校验就嵌在函数体里**。
    ///
    /// # 原先为什么错了
    ///
    /// 旧签名是 `check_sign(&self, sign_key, timestamp)`，只比内容、
    /// **完全不看 `timestamp` 有多旧** ⇒ 嗅探到一条 `NewVisitorConn`
    /// 即可**无限期重放**加入他人的私密隧道。实测**一年前**的报文仍被接受。
    ///
    /// 这与 M3 修过的"登录凭证重放"是**同一个洞的另一条路径** ——
    /// M3 只铺了主登录一处，而凭证入口一共有 6 个
    ///
    /// # 为什么把 skew 做成必需参数
    ///
    /// 只要"只校验内容"这个入口存在，调用方就可能忘了查新鲜性 ——
    /// 这正是本轮的成因。现在**没有只比内容的入口**：想校验签名就必须
    /// 提供时间窗口（`skew = 0` 是显式的"我要关掉它"，不是默认值）。
    pub fn check_sign(&self, sign_key: &str, timestamp: i64, skew: u64) -> bool {
        nfrp_common::security::verify_shared_secret_proof(
            &self.secret_key,
            sign_key,
            timestamp,
            skew,
            "visitor 签名",
        )
        .is_ok()
    }

    /// 校验访客用户是否被允许，语义与官方 frps 完全一致：
    ///
    /// ```text
    /// if allowUsers == [] { allowUsers = [provider.User] }   // 空 → 只允许同一 user
    /// allow  <=>  allowUsers 含 visitorUser  或  allowUsers 含 "*"
    /// ```
    ///
    /// 注意比对的是**访问方 frpc 顶层的 `user`**（`Login.User`），不是 `[[visitors]]` 的 `name`。
    ///
    /// # 空身份（OIDC 空 `sub`）与 `"*"`
    ///
    /// 官方 frps 0.72.1 的 `server/visitor/visitor.go`（`NewConn`）直接做
    /// `slices.Contains(allowUsers, visitorUser) || slices.Contains(allowUsers, "*")`
    /// —— **没有**"空 `visitorUser` 一律拒绝"这一层；`allowUsers` 为空时由
    /// `server/proxy/proxy.go` 补成 `[provider.User]`。Round 21 起，缺失 / `null`
    /// 的 OIDC `sub` 归一成空串并作为**已验证的授权身份**（go-oidc 兼容）：
    ///
    /// * RBAC 的 `users = ["*"]` 接受它；
    /// * `allow_users` 为空时，provider 与 visitor 都是空 `sub` 也按 `"" == ""`
    ///   放行；
    /// * 若 `allow_users = ["*"]` 反而拒绝它，同一个已验证会话会在 RBAC 与
    ///   `allowUsers` 两处得到相反结论，也与官方语义不符。
    ///
    /// 因此 `"*"` 现在**放行空 `visitor_user`**；具名条目仍按字符串精确匹配，
    /// 空 `visitor_user` 匹配不到 `"bob"`（只有显式写 `""` 条目才会命中）。
    /// 空 `allow_users` 仍退化为 `provider_user == visitor_user`。
    ///
    /// # 安全前提（为什么空串不再等于"匿名"）
    ///
    /// 历史上 `handle_visitor` 在 `run_id` 为空 / 查不到会话时会把 visitor
    /// 身份退化成 `""`，于是 `"*"` 把匿名连接当成合法访客（第六轮 D-2）。
    /// 现在 `handle_visitor` 对空 / 未知 `run_id` 一律拒绝，身份只从已登录
    /// 会话的 `ClientState.user` 反查（`p2p` / `NatHole` 路径同样取自登记
    /// 会话）；OIDC 的空 `sub` 是服务端验签后的结果，不是客户端自报的
    /// `Login.user`。所以这里的空串是"已认证但无租户标识"，`"*"` 放行安全。
    ///
    /// 判据集中在 [`nfrp_common::security::allow_users_permits`]。
    pub fn check_user(&self, visitor_user: &str) -> bool {
        nfrp_common::security::allow_users_permits(
            &self.allow_users,
            &self.provider_user,
            visitor_user,
        )
    }
}

/// 一条 stcp / xtcp 代理的只读快照（给面板 / API 用）。
#[derive(Debug, Clone)]
pub struct VisitorInfo {
    pub proxy_name: String,
    pub proxy_type: String,
    pub provider_user: String,
    pub allow_users: Vec<String>,
    pub client_id: String,
}

/// 全局的 visitor 表（按代理名索引）。
#[derive(Default)]
pub struct VisitorTable {
    inner: Mutex<HashMap<String, Arc<VisitorEntry>>>,
}

impl VisitorTable {
    pub(crate) fn count(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 注册一条 stcp / xtcp 代理；同名重复注册会失败（与 frp 的 "repeated" 行为一致）。
    pub fn register(&self, entry: VisitorEntry) -> Result<(), String> {
        let name = entry.proxy_name.clone();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.contains_key(&name) {
            return Err(format!("custom listener for [{name}] is repeated"));
        }
        g.insert(name, Arc::new(entry));
        Ok(())
    }

    /// 按代理名查一条记录。
    pub fn get(&self, name: &str) -> Option<Arc<VisitorEntry>> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// 按**访客实际使用的线上名**查记录，兼容官方 frpc / NFRP OIDC 混用的命名。
    ///
    /// 官方 frpc 的 visitor 只按自己配置的顶层 `user` 拼 `{user}.{name}`（OIDC
    /// 下常为空 ⇒ `name`）；NFRP OIDC 客户端按服务端回显的 sub 拼 `{sub}.{name}`。
    /// 同一 NFRP 服务端上两种客户端可能混用，而 provider 的注册名由它自己的
    /// 客户端类型决定。先精确查；再尝试剥掉访客自己的前缀（NFRP visitor →
    /// 官方 provider 的 `name`）与补上访客自己的前缀（官方 visitor → 同 sub 的
    /// NFRP provider 的 `{sub}.{name}`）。不跨 user 猜测；`allow_users` 校验仍
    /// 由调用方按找到的条目执行。
    pub fn get_for_visitor(&self, visitor_user: &str, name: &str) -> Option<Arc<VisitorEntry>> {
        if let Some(e) = self.get(name) {
            return Some(e);
        }
        let stripped = nfrp_common::util::strip_user_prefix(visitor_user, name);
        if stripped != name {
            if let Some(e) = self.get(stripped) {
                return Some(e);
            }
        }
        if !visitor_user.is_empty() {
            let prefixed = nfrp_common::util::add_user_prefix(visitor_user, name);
            if prefixed != name {
                if let Some(e) = self.get(&prefixed) {
                    return Some(e);
                }
            }
        }
        None
    }

    /// 客户端主动 `CloseProxy` 时摘掉一条记录，之后同名代理可以重新注册。
    ///
    /// **必须同时比客户端身份，不能只比名字**。
    ///
    /// 这是 H1 的**同一个根因、漏掉的第二处**：
    /// vhost 的三处判定在 H1 里补上了客户端身份，而本函数漏了。
    /// 注意**同一个文件里** `unregister_client`（下面）一直是对的
    /// —— 用的是 `Arc::ptr_eq(&e.client, client)`。
    ///
    /// 原先只按名字摘的后果：客户端 A 发一条
    /// `CloseProxy("{victim}.{name}")` 就能摘掉**受害者 B** 的 stcp/xtcp 注册记录
    /// ⇒ B 的私密隧道对新 visitor 立即失效（B 自己的客户端还活着、日志无异常）。
    /// 而且 `register` 只在"名字已存在"时失败，所以摘掉之后攻击者还能把
    /// **自己的**记录注册到那个名字上，让 B 的隧道彻底连不上（DoS）。
    ///
    /// 与 H1 的 `remove_proxy` 面完全同构：**一次不需要任何权限的跨租户拒绝服务**。
    pub fn remove(&self, client: &Arc<ClientState>, name: &str) -> Option<Arc<VisitorEntry>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // 先确认这条记录确实属于这个客户端，再摘 —— 不能"先删了再看是谁的"
        match g.get(name) {
            Some(e) if Arc::ptr_eq(&e.client, client) => g.remove(name),
            _ => None,
        }
    }

    /// 全部 stcp / xtcp 代理的快照（面板展示用）。
    pub fn list(&self) -> Vec<VisitorInfo> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|e| VisitorInfo {
                proxy_name: e.proxy_name.clone(),
                proxy_type: e.proxy_type.clone(),
                provider_user: e.provider_user.clone(),
                allow_users: e.allow_users.clone(),
                client_id: e.client.client_id().to_string(),
            })
            .collect()
    }

    /// 客户端断开时回收它的全部 stcp / xtcp 代理。
    pub fn unregister_client(&self, client: &Arc<ClientState>) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, e| !Arc::ptr_eq(&e.client, client));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::dummy_client;

    fn entry(name: &str, client: &Arc<ClientState>) -> VisitorEntry {
        VisitorEntry {
            proxy_name: name.to_string(),
            secret_key: "sk".to_string(),
            allow_users: Vec::new(),
            provider_user: "u".to_string(),
            client: client.clone(),
            proxy_type: "stcp".to_string(),
        }
    }

    /// 持有者自己能摘掉自己的记录。
    #[test]
    fn 持有者可以摘掉自己的_visitor_记录() {
        let t = VisitorTable::default();
        let me = dummy_client("me");
        t.register(entry("u.sec1", &me)).expect("注册");
        assert!(t.get("u.sec1").is_some());

        assert!(t.remove(&me, "u.sec1").is_some(), "持有者应当能摘掉");
        assert!(t.get("u.sec1").is_none(), "摘掉之后查不到了");
    }

    /// **空 `sub` 是已验证身份**：`allow_users = ["*"]` 必须放行空访客
    /// （与官方 frps `slices.Contains(allowUsers, "*")` 及 RBAC `users=["*"]`
    /// 一致）；具名白名单不能凭空匹配空身份；空 `allow_users` 仍是同 user。
    ///
    /// 安全前提：调用方 `handle_visitor` 已拒绝空 / 未知 `run_id` 且身份取自
    /// 会话（`ClientState.user`），因此这里的空串不再代表匿名连接 —— 它是
    /// OIDC 缺失 / `null` `sub` 归一后的空身份。第六轮 D-2 的匿名路径由
    /// "空 `run_id` 一律拒绝"堵住，不再靠本函数拒绝空串。
    #[test]
    fn allow_users_对空身份与官方语义一致() {
        // 空 allow_users：退化成"只允许 provider 自己的 user"
        let mut e = entry("u.sec1", &dummy_client("me"));
        e.allow_users = Vec::new();
        e.provider_user = "bob".into();
        assert!(
            !e.check_user(""),
            "空身份不能等同于 provider_user（除非 provider_user 本身是空）"
        );
        assert!(e.check_user("bob"), "provider 自己的 user 应当放行");
        assert!(!e.check_user("alice"), "别的 user 应当拒绝");

        // -5：provider 自己也是空 user（默认场景）时，
        //   空身份 == 空 provider_user 必须放行（否则 visitor 功能不可用）。
        e.allow_users = Vec::new();
        e.provider_user = String::new();
        assert!(
            e.check_user(""),
            "双方都没配 user 是默认场景，官方语义放行；不许回归"
        );
        assert!(!e.check_user("alice"), "空 provider 只允许空身份");

        // Round 22：`["*"]` 是对"任意已认证身份"开放，OIDC 空 sub 也在其中
        // （官方 frp / RBAC 的 "*" 都不排除空身份）。
        e.allow_users = vec!["*".into()];
        assert!(
            e.check_user(""),
            "`allow_users = [\"*\"]` 必须放行 OIDC 空 sub 访客；\
             匿名路径由 handle_visitor 拒绝空/未知 run_id 负责"
        );
        assert!(
            e.check_user("anyone"),
            "有身份的任意用户应当放行（* 的本意）"
        );

        // 具名白名单同样不能被空身份命中
        e.allow_users = vec!["bob".into(), "carol".into()];
        assert!(!e.check_user(""), "空身份不得命中具名白名单");
        assert!(e.check_user("bob"));
        assert!(e.check_user("carol"));
        assert!(!e.check_user("dave"));
    }

    /// Round 22：OIDC 空 `sub` 登录后 `ClientState.user == ""`；它作为
    /// visitor 访问 `allow_users=["*"]` 的隧道必须被接受，而具名白名单
    /// `["bob"]` 仍拒绝它。`dummy_client` 的 `user` 正是空串，等价于
    /// `resolve_login_identity(Oidc, "", "admin").0`。
    #[test]
    fn 空_sub_会话可被星号_allow_users_放行_具名白名单仍拒绝() {
        let visitor = dummy_client("oidc-empty-sub-run");
        assert!(
            visitor.user.is_empty(),
            "前置：dummy_client 模拟 OIDC 空 sub 会话"
        );

        let mut e = entry("alice.stcp", &dummy_client("provider-run"));
        e.provider_user = "alice".into();

        e.allow_users = vec!["*".into()];
        assert!(
            e.check_user(&visitor.user),
            "空 sub visitor 访问 allow_users=[\"*\"] 必须放行（Round 21 回归）"
        );

        e.allow_users = vec!["bob".into()];
        assert!(
            !e.check_user(&visitor.user),
            "空 sub visitor 不能匹配具名白名单"
        );
    }

    /// B-1 核心回归：**别的租户不能按名字摘掉我的记录**。
    ///
    /// 修复前 `remove` 只比名字 ⇒ 攻击者发一条
    /// `CloseProxy("u.sec1")` 就能摘掉受害者的 stcp 注册记录，
    /// 之后还能把**自己的**记录注册到那个名字上（`register` 只在重名时失败），
    /// 让受害者的私密隧道彻底连不上 —— 一次不需要任何权限的跨租户 DoS。
    #[test]
    fn 别的租户不得按名字摘掉我的_visitor_记录() {
        let t = VisitorTable::default();
        let victim = dummy_client("victim-run");
        let attacker = dummy_client("attacker-run");
        t.register(entry("victim.sec1", &victim))
            .expect("受害者注册");

        // 攻击者按名字摘 —— 必须失败（摘不到任何东西）
        assert!(
            t.remove(&attacker, "victim.sec1").is_none(),
            "攻击者不该能摘掉别人的记录"
        );
        assert!(t.get("victim.sec1").is_some(), "受害者的记录必须还在");

        // 而且攻击者也不能趁机把同名记录据为己有（register 会因重名失败）
        assert!(
            t.register(entry("victim.sec1", &attacker)).is_err(),
            "重名注册应当失败，攻击者不能抢占受害者的名字"
        );
        // 确认表里那条仍然属于受害者
        assert!(
            Arc::ptr_eq(&t.get("victim.sec1").unwrap().client, &victim),
            "记录必须仍归受害者"
        );
    }

    /// 断开清理只清自己的（这个函数一直都写对了，锁住防回退）。
    #[test]
    fn 断开只清自己的_visitor_记录() {
        let t = VisitorTable::default();
        let a = dummy_client("a");
        let b = dummy_client("b");
        t.register(entry("a.s", &a)).unwrap();
        t.register(entry("b.s", &b)).unwrap();

        t.unregister_client(&a);
        assert!(t.get("a.s").is_none(), "自己的应当被清掉");
        assert!(t.get("b.s").is_some(), "别人的不该被清掉");
    }

    /// Round 29：同一 NFRP OIDC 服务端上，官方 frpc 与 NFRP 客户端混用时
    /// visitor 的线上名有两种（`name` / `{sub}.name`）；按访客身份兼容查找。
    #[test]
    fn get_for_visitor_兼容官方与_nfrp_oidc_线上名() {
        let c = dummy_client("run-wire-compat");
        // provider 是官方 OIDC 客户端：注册无前缀 `echo`。
        let official_provider = VisitorTable::default();
        official_provider.register(entry("echo", &c)).unwrap();
        assert!(official_provider.get_for_visitor("sub", "echo").is_some());
        assert!(official_provider
            .get_for_visitor("sub", "sub.echo")
            .is_some());
        assert!(official_provider.get_for_visitor("", "echo").is_some());

        // provider 是 NFRP OIDC 客户端：注册 `{sub}.echo`。
        let nfrp_provider = VisitorTable::default();
        nfrp_provider.register(entry("sub.echo", &c)).unwrap();
        assert!(nfrp_provider.get_for_visitor("sub", "sub.echo").is_some());
        assert!(nfrp_provider.get_for_visitor("sub", "echo").is_some());
        // 访客与 provider 的 sub 不同：不能凭空猜中。
        assert!(nfrp_provider.get_for_visitor("other", "echo").is_none());
    }
}
