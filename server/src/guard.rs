//! 服务端的安全守卫：把认证 / ACL / RBAC / 审计四件事收在一处。
//!
//! 不把它们散在 `serve.rs` 各处，是因为这四者**共用同一份配置快照**，
//! 而且判定的**顺序**是有约束的：
//!
//! ```text
//!   连上来 ──▶ ① ACL（IP 白/黑名单）      ← 最便宜，先挡掉
//!          ──▶ ② 认证（token / OIDC）     ← 决定"你是谁"
//!          ──▶ ③ RBAC（你能不能加这条代理）← 决定"你能干什么"
//!          ──▶ ④ 审计（谁在什么时候做了什么）← 前面每一步都要留痕
//! ```
//!
//! 顺序反过来会出问题：先认证再查 ACL 意味着攻击者能用无效凭证把
//! 认证路径刷爆（OIDC 上一次失败就是一次 JWKS 验签，很贵）。
//!
//! # 关闭时零开销
//!
//! 四件都关（默认）时，[`SecurityContext`] 里的判定就是几条空 `Vec` 的
//! `is_empty()` —— 不构造事件、不查表、不分配。

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use frpx_common::config::ServerConfig;
use frpx_common::security::{
    AclConfig, AuthProvider, CompiledAcl, CompiledRbac, OidcUnavailableState, Role,
    ServerAuthConfig,
};

use crate::audit::AuditLog;

/// 认证校验器，可**在运行期被替换**。
///
/// 这里原来是裸的 `AuthProvider`（普通字段 + 外层 `Arc<SecurityContext>`），
/// 于是 `refresh_oidc(&self)` 拿不到 `&mut`，**拉到的 JWKS 根本没法回填** ——
/// 旧代码在 `refresh_oidc` 里新建一个 verifier、拉完就让它随函数结束被 drop，
/// `self.auth` 永远是 `OidcUnavailable`。后果是配了 `method = "oidc"` 的服务端
/// **拒绝所有人登录**（fail-closed，无绕过，但功能是死的）。
/// 换成 `Arc<RwLock<...>>` 之后刷新才能真正生效。
pub type AuthSlot = Arc<RwLock<AuthProvider>>;

/// 服务端安全上下文（配置的**编译产物**）。
pub struct SecurityContext {
    /// 认证校验器（可热替换 —— OIDC 的 JWKS 拉取成功后要回填）。
    pub auth: AuthSlot,
    /// 认证配置（决定心跳/工作连接要不要复核）。
    pub auth_cfg: ServerAuthConfig,
    pub(crate) reports: Option<crate::reports::Reports>,
    honeypot: Option<crate::honeypot::Table>,
    acl: CompiledAcl,
    rbac: CompiledRbac,
    /// 审计日志（未启用时是个空操作实例）。
    pub audit: Arc<AuditLog>,
    /// 凭证时间戳允许的偏差秒数（0 = 显式关闭）。
    ///
    /// 放在这里而不是每个调用点各传一次 ——
    ///   让"校验凭证"与"查新鲜性"用**同一个**来源，调用方没有机会漏。
    max_clock_skew_secs: u64,
    /// `refresh_oidc` 首次安装 verifier 的单飞锁。
    ///
    /// 并发调用（启动刷新 + 多个登录失败同时重试）只能有一个真正拉 JWKS 并
    /// 写回 `auth`；后到的调用者拿到锁后要**重新检查**槽位，不能拿自己新建的
    /// verifier 覆盖已经就绪的那个 —— 否则绑定在旧 verifier `subjects` 里的
    /// 会话 subject / generation 会随旧 verifier 被替换而丢失。
    ///
    /// 一旦装好，后续 JWKS 刷新由 `OidcVerifier` 在**同一个 Arc 内就地更新**
    /// （未知 kid / 过期时在本次验签内同步刷新并重试），不再替换 `auth` 槽。
    oidc_refresh_lock: tokio::sync::Mutex<()>,
}

impl SecurityContext {
    /// 读当前认证校验器（短临界区，只 clone 一份 `AuthProvider`）。
    ///
    /// 锁中毒时沿用项目口径（`unwrap_or_else(|e| e.into_inner())`）：
    /// 毒化只意味着"之前有线程 panic 过"，校验器本身仍可用，
    /// 在这里直接 panic 会把一次偶发故障放大成永久不可用。
    pub fn auth(&self) -> AuthProvider {
        self.auth.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 凭证时间戳允许的偏差秒数（**所有**凭证校验路径都该用它）。
    pub fn max_clock_skew_secs(&self) -> u64 {
        self.max_clock_skew_secs
    }
}

impl std::fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityContext")
            .field("auth", &self.auth())
            .field("acl_empty", &self.acl.is_empty())
            .field("rbac_disabled", &self.rbac.is_disabled())
            .field("audit_enabled", &self.audit.is_enabled())
            .finish()
    }
}

impl Default for SecurityContext {
    fn default() -> Self {
        Self {
            auth: Arc::new(RwLock::new(AuthProvider::default())),
            auth_cfg: ServerAuthConfig::default(),
            reports: None,
            honeypot: None,
            acl: CompiledAcl::default(),
            rbac: CompiledRbac::default_unrestricted(),
            audit: Arc::new(AuditLog::disabled()),
            // 默认与 `ServerConfig::default_max_clock_skew()` 保持一致（300 秒）。
            // 测试里直接构造 `SecurityContext::default()` 时也应当有窗口，
            // 否则测试会掩盖"忘了传 skew"的问题。
            max_clock_skew_secs: 300,
            oidc_refresh_lock: tokio::sync::Mutex::new(()),
        }
    }
}

impl SecurityContext {
    /// 从服务端配置编译。
    ///
    /// 任何一处配置写错都**在启动时报错**，而不是等到某个客户端连上来才炸 ——
    /// 尤其是 CIDR / 端口范围这类字符串，写错了没人会主动去发现。
    pub fn from_config(cfg: &ServerConfig) -> anyhow::Result<Self> {
        let auth_cfg = cfg.effective_auth();
        auth_cfg.validate()?;
        let (auth, needs_refresh) = AuthProvider::from_server_config(&auth_cfg)?;
        let auth = if needs_refresh {
            // OIDC 的 JWKS 要联网拉，构造函数里不做（异步 + 可能超时）。
            // 拉取在 `serve_with` 启动时单独跑一次；这里先标记为"未就绪"，
            // 于是"IdP 拉不到"时是**明确拒绝登录**，而不是放行。
            AuthProvider::OidcUnavailable(OidcUnavailableState {
                reason: "JWKS 尚未拉取".into(),
                // 未就绪也不能丢掉 auth.token：control_key() 的口径必须与 Oidc 一致。
                token: auth_cfg.token.clone(),
            })
        } else {
            auth
        };
        let acl = cfg.acl.compile()?;
        if !cfg.acl.is_empty() {
            tracing::info!(
                allow = cfg.acl.allow.len(),
                deny = cfg.acl.deny.len(),
                "已启用 IP 白/黑名单（deny 优先）"
            );
        }
        let rbac = cfg.rbac_config().compile()?;
        if !rbac.is_disabled() {
            tracing::info!(roles = cfg.roles.len(), "已启用基于角色的权限校验");
        }
        let audit = Arc::new(AuditLog::from_config(&cfg.audit)?);
        if audit.is_enabled() {
            tracing::info!(
                path = ?audit.path(),
                capacity = cfg.audit.max_entries,
                "已启用审计日志"
            );
        }

        // token 为空又开着 OIDC？那 OIDC 才是实际生效的，不用说"没有认证"。
        //
        // 改用唯一真源 `ServerConfig:has_no_auth()`。
        //   原先这里是就地写的一套口径（`auth.method() == Token &&
        //   cfg.effective_auth().token.is_empty()`），而 `main.rs` 那边用的是
        //   裸的 `cfg.token.is_empty()` —— **两套口径必然漂移一处**：
        //   纯 OIDC 部署会被 main.rs 误报成"没有认证，任何人都能连"。
        //   本处的口径本来就是对的，收进 `has_no_auth()` 让两处共用。
        if cfg.has_no_auth() {
            tracing::warn!(
                "服务端没有配置任何 token —— 任何人都能连上来。\
                 请配置 token 或 [auth] method = \"oidc\"；\
                 仅在没有公网入口时才可以这样跑。"
            );
        }

        Ok(Self {
            auth: Arc::new(RwLock::new(auth)),
            auth_cfg,
            reports: crate::reports::Reports::load(cfg.honeypot_enabled)?,
            honeypot: cfg
                .honeypot_enabled
                .then(|| crate::honeypot::Table::open(&cfg.honeypot_table))
                .transpose()?,
            acl,
            rbac,
            audit,
            max_clock_skew_secs: cfg.max_clock_skew_secs,
            oidc_refresh_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// OIDC 模式下启动时拉一次 JWKS，**成功后真正回填** `self.auth`。
    ///
    /// 拉不到**不拦启动**（IdP 可能只是暂时不可达），但会一直拒绝登录，
    /// 并在日志里把原因说清楚；之后每次登录失败都会重新尝试拉取
    /// （见 [`Self::refresh_oidc`] 自身的幂等性 + `serve.rs` 的登录失败路径），
    /// IdP 恢复后自动可用。
    ///
    /// 已经就绪之后，IdP 轮换签名密钥无需重启：`OidcVerifier` 在未知 `kid` /
    /// JWKS 过期时会单飞、限速、有界地同步刷新**同一个** verifier（就地更新
    /// JWKS，保留 subject 绑定），不会换掉这里的 `auth` 槽位。
    ///
    ///
    /// 旧实现是：
    /// ```ignore
    /// match &self.auth {
    ///     AuthProvider::OidcUnavailable(_) => {
    ///         let (v, _) = AuthProvider::from_server_config(&self.auth_cfg)?;
    ///         if let AuthProvider::Oidc(verifier) = v {
    ///             verifier.refresh().await?;      // ← 拉成功了……
    ///             info!("OIDC JWKS 已就绪");
    ///         }
    ///     }                                       // ← ……然后 verifier 在这里被 drop
    ///     ...
    /// }
    /// ```
    /// `self.auth` 是普通字段（外层 `Arc<SecurityContext>`），`&self` 拿不到 `&mut`，
    /// 所以拉到的 JWKS **没有任何地方能存**，`self.auth` 永远停在 `OidcUnavailable`
    /// ⇒ 配了 `method = "oidc"` 的服务端**拒绝所有人登录**，且日志还写着"已就绪"。
    /// 更糟的是文档引用的 `Self::ensure_ready` **全仓根本不存在**（那句注释在说谎）。
    ///
    /// 现在 `auth` 是 `Arc<RwLock<AuthProvider>>`，可以真正写回。
    pub async fn refresh_oidc(&self) -> anyhow::Result<()> {
        // 单飞：并发调用（启动刷新 + 多个登录失败同时重试）只允许一个真正去拉
        // JWKS。**拿到锁后必须重新检查**槽位：
        //
        // * 别的调用者可能已经装好了 `Oidc`；此时直接返回，不能用本次新建的
        //   verifier 覆盖它 —— 新 verifier 的 `subjects` 是空表，覆盖会让已经
        //   登录成功的会话（subject / generation 绑定在旧 verifier 里）在后续
        //   心跳 / 新工作连接时被误判为“没有对应的已登录会话”。
        // * token 方式（以及与 OIDC 无关的状态）仍是空操作。
        //
        // 装好之后 JWKS 轮换刷新都在同一个 `Arc<OidcVerifier>` 内就地更新
        // （见 `OidcVerifier::verify_token` / `refresh_sync_singleflight`），
        // 不再替换槽位。
        let _gate = match self.oidc_refresh_lock.try_lock() {
            Ok(gate) => gate,
            Err(_) => {
                // 已有一次刷新在跑：等它结束再重新检查槽位。若它成功了，这里
                // 看到 Oidc 直接返回；若它失败了，槽位仍是 OidcUnavailable ——
                // **不要立刻再拉一次**，否则 N 个并发失败登录会把一次 20 秒的
                // IdP 超时串行放大成 N×20 秒。返回错误让调用方稍后重试。
                let _gate = self.oidc_refresh_lock.lock().await;
                return match self.auth() {
                    AuthProvider::Oidc(_) | AuthProvider::Token(_) => Ok(()),
                    AuthProvider::OidcUnavailable(s) => {
                        anyhow::bail!("OIDC JWKS 刷新刚完成但未成功（{}），稍后重试", s.reason)
                    }
                };
            }
        };
        let current = self.auth();
        match current {
            AuthProvider::Oidc(_) => return Ok(()),
            AuthProvider::Token(_) => return Ok(()), // token 方式，与 OIDC 无关
            AuthProvider::OidcUnavailable(_) => {}
        }

        // 新建一个 verifier 去拉 JWKS（拉取失败时保留 OidcUnavailable，继续拒绝登录）
        let (v, needs_refresh) = AuthProvider::from_server_config(&self.auth_cfg)?;
        if !needs_refresh {
            return Ok(());
        }
        let AuthProvider::Oidc(verifier) = v else {
            return Ok(());
        };
        verifier.refresh().await?;

        // 关键：把拉好的 verifier 写回去，否则这次刷新等于白做
        match self.auth.write() {
            Ok(mut g) => *g = AuthProvider::Oidc(verifier),
            Err(e) => *e.into_inner() = AuthProvider::Oidc(verifier),
        }
        tracing::info!(issuer = %self.auth_cfg.oidc.issuer, "OIDC JWKS 已就绪");
        Ok(())
    }

    /// ① IP 白 / 黑名单。
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), String> {
        self.acl.check(ip)?;
        if self.reports.as_ref().is_some_and(|r| r.blocked(ip)) {
            if self
                .honeypot
                .as_ref()
                .is_some_and(|table| table.allowed(ip))
            {
                return Ok(());
            }
            return Err("IP blocked by FrpX".into());
        }
        if self
            .honeypot
            .as_ref()
            .is_some_and(|table| table.blocked(ip))
        {
            return Err("IP blocked by Nginx HoneyPot".into());
        }
        Ok(())
    }

    /// ② 认证。返回身份（OIDC 的 `sub`，token 方式为空）。
    ///
    /// `run_id` 会把 OIDC 的 subject 绑定到本会话。
    pub fn verify_login(&self, cred: &str, ts: i64, run_id: &str) -> anyhow::Result<String> {
        // 取一份当前快照（短锁），避免在验签（可能很贵）期间占着读锁。
        let auth = self.auth();
        // 新鲜性校验在 `verify_login` 内部完成（`skew` 是必需参数）——
        // 这里把配置里的窗口传进去，调用方**没有机会漏**。
        auth.verify_login(cred, ts, run_id, self.max_clock_skew_secs)
    }

    /// [`Self::verify_login`] 的两阶段版本：OIDC 只验签，subject 绑定由调用方
    /// 在会话真正建立（登记 / `hub.join` 成功）后 `commit()`。
    pub fn verify_login_pending(
        &self,
        cred: &str,
        ts: i64,
        run_id: &str,
    ) -> anyhow::Result<(
        String,
        Option<frpx_common::auth::oidc::PendingSubjectBinding>,
    )> {
        let auth = self.auth();
        auth.verify_login_pending(cred, ts, run_id, self.max_clock_skew_secs)
    }

    /// 校验**原始 token**（SSH 网关专用，见 `common::security::verify_raw_token`）。
    ///
    /// SSH 网关的 `--token` 是用户在 SSH 命令行里输入的原始值，不是
    /// `auth_key(token, ts)` 派生值，所以不能走 [`Self::verify_login`]。
    pub fn verify_raw_token(&self, raw: &str) -> anyhow::Result<String> {
        self.auth().verify_raw_token(raw)
    }

    /// 只做新鲜性校验（不校验凭证内容）。
    ///
    /// 给"自己手写凭证比对"的路径用：工作连接在 token 模式下是就地
    /// `auth_key(token, ts)` 比对的，不适合整体改走 `verify_login`
    /// （那条路径还要处理"空 token / 空凭证 / 能力位"三种兼容形态）。
    ///
    /// 但"忘了调它"这件事本身是 G-1 的成因，所以：
    ///   1. 工作连接那处**已经改成调用 `verify_login`**，本函数目前只作为
    ///      纵深防御与测试入口保留；
    ///   2. 新增的 `visitor` / `p2p` 两处走
    ///      [`frpx_common::security::verify_shared_secret_proof`]，
    ///      那里的新鲜性校验是**嵌在函数体里**的，不是可选项。
    pub fn check_freshness(&self, ts: i64, what: &str) -> anyhow::Result<()> {
        frpx_common::security::check_freshness(ts, self.max_clock_skew_secs, what)
    }

    /// ② 心跳 / 工作连接的后续复核。判据与登录一致，走同一份当前校验器。
    ///
    /// `ts` / `skew` 必须一起传入：token 模式下这里比 `auth_key(token, ts)`
    /// 并校验 `ts` 的新鲜性（`skew` 来自本上下文，调用方漏不掉时间窗口）。
    /// `run_id` 必需：OIDC 要求 token 的 subject 与**该会话**登录时的一致。
    pub fn verify_followup(
        &self,
        key: &str,
        ts: i64,
        what: &str,
        run_id: &str,
    ) -> anyhow::Result<()> {
        let auth = self.auth();
        auth.verify_followup(key, ts, what, run_id, self.max_clock_skew_secs)
    }

    /// 会话结束时解除 OIDC subject 绑定。
    pub fn forget_session(&self, run_id: &str) {
        let auth = self.auth();
        auth.forget_session(run_id);
    }

    /// 仅当绑定仍是 `generation` 这一代时才解除（同 run_id 已被新会话覆盖时，
    /// 旧会话的延迟清理不能误删新绑定）。
    pub fn forget_session_if(
        &self,
        run_id: &str,
        generation: frpx_common::auth::oidc::SubjectGeneration,
    ) {
        let auth = self.auth();
        auth.forget_session_if(run_id, generation);
    }

    /// 当前认证方式（决定心跳/工作连接要不要复核）。
    pub fn auth_method(&self) -> frpx_common::security::AuthMethod {
        self.auth().method()
    }

    /// ③ 为某个用户名解析角色。
    pub fn role_for(&self, user: &str) -> anyhow::Result<Role> {
        self.rbac.role_for(user)
    }

    /// ③ 注册代理前的权限检查。`used_proxies` 见 [`CompiledRbac::check_proxy`]。
    pub fn check_proxy(
        &self,
        role: &Role,
        name: &str,
        ty: &str,
        port: u16,
        used_proxies: usize,
    ) -> anyhow::Result<()> {
        self.rbac.check_proxy(role, name, ty, port, used_proxies)
    }

    pub fn rbac(&self) -> &CompiledRbac {
        &self.rbac
    }

    pub fn acl(&self) -> &CompiledAcl {
        &self.acl
    }
}

/// 让配置里的 [`AclConfig`] 能被直接编译（类型别名方便调用方）。
pub type AclSource = AclConfig;

#[cfg(test)]
mod tests {
    use super::*;
    use frpx_common::security::{AuditConfig, RoleConfig};

    fn cfg_with<F: FnOnce(&mut ServerConfig)>(f: F) -> ServerConfig {
        let mut c = ServerConfig::default();
        f(&mut c);
        c
    }

    #[test]
    fn 默认配置不改变任何行为() {
        let ctx = SecurityContext::from_config(&ServerConfig::default()).unwrap();
        assert!(ctx.acl().is_empty());
        assert!(ctx.rbac().is_disabled());
        assert!(!ctx.audit.is_enabled());
        // 默认 token 为空：官方空 token 客户端发的是 `auth_key("", ts)`，
        // 不是空串；服务端同样按 `md5("" + ts)` 比较（Round 27 起不再因
        // `secret.is_empty()` 跳过校验，否则空服务端 token + 非空客户端 token
        // 会“登录成功但控制通道密钥不一致”）。
        //
        // 时间戳要用**当前时间** —— `verify_login` 自带新鲜性校验。
        let ts = frpx_common::util::now_unix_secs() as i64;
        let empty_key = frpx_common::frp::msg::auth_key("", ts);
        assert!(ctx.verify_login(&empty_key, ts, "run-x").is_ok());
        assert!(ctx.verify_login("随便", ts, "run-x").is_err());
        // 任何人都拿到全权
        let r = ctx.role_for("anyone").unwrap();
        assert!(r.allow_manage && r.allow_port(22));
        // 没有 ACL 时任何 IP 都放行
        assert!(ctx.check_ip("8.8.8.8".parse().unwrap()).is_ok());
    }

    #[test]
    fn acl_在构造期就校验格式() {
        let c = cfg_with(|c| {
            c.acl = AclConfig {
                allow: vec!["不是网段".into()],
                deny: vec![],
            };
        });
        let e = SecurityContext::from_config(&c).unwrap_err().to_string();
        assert!(e.contains("非法"), "{e}");
    }

    #[test]
    fn rbac_在构造期就校验端口范围() {
        let c = cfg_with(|c| {
            c.roles = vec![RoleConfig {
                name: "x".into(),
                port_range: Some("30000-20000".into()),
                ..Default::default()
            }];
        });
        assert!(SecurityContext::from_config(&c).is_err());
    }

    #[test]
    fn 完整链路_acl_认证_权限() {
        let c = cfg_with(|c| {
            c.token = "s3cret".into();
            c.acl = AclConfig {
                allow: vec!["10.0.0.0/8".into()],
                deny: vec!["10.9.9.9".into()],
            };
            c.roles = vec![RoleConfig {
                name: "dev".into(),
                users: vec!["*".into()],
                allow_proxy_types: vec!["tcp".into()],
                port_range: Some("20000-30000".into()),
                ..Default::default()
            }];
        });
        let ctx = SecurityContext::from_config(&c).unwrap();

        // ① ACL
        assert!(ctx.check_ip("10.1.2.3".parse().unwrap()).is_ok());
        assert!(
            ctx.check_ip("10.9.9.9".parse().unwrap()).is_err(),
            "deny 优先"
        );
        assert!(
            ctx.check_ip("8.8.8.8".parse().unwrap()).is_err(),
            "不在白名单"
        );

        // ② 认证：正确的 md5 才过
        //
        // 用**当前时间**（原先写死 1700000000 = 2023-11-14）。
        //   `verify_login` 现在自带新鲜性校验，写死的时间戳会被窗口拦下，
        //   于是这条测试会"因为过期而失败"而不是"因为凭证对而通过"。
        let ts = frpx_common::util::now_unix_secs() as i64;
        let good = frpx_common::frp::msg::auth_key("s3cret", ts);
        assert!(ctx.verify_login(&good, ts, "run-1").is_ok());
        assert!(ctx.verify_login("wrong", ts, "run-1").is_err());

        // **同一个正确凭证、换成过期的时间戳必须被拒**。
        //   这是漏洞的核心：原先"凭证对"就放行，不看有多旧。
        let stale_ts = ts - 365 * 24 * 3600; // 一年前
        let stale_good = frpx_common::frp::msg::auth_key("s3cret", stale_ts);
        assert!(
            ctx.verify_login(&stale_good, stale_ts, "run-1").is_err(),
            "一年前的正确凭证必须被拒（否则就是无限期重放）"
        );

        // ③ RBAC
        let r = ctx.role_for("whoever").unwrap();
        assert!(ctx.check_proxy(&r, "a", "tcp", 25000, 0).is_ok());
        assert!(ctx.check_proxy(&r, "b", "tcp", 80, 0).is_err());
        assert!(ctx.check_proxy(&r, "c", "http", 0, 0).is_err());
    }

    #[test]
    fn oidc_未就绪时拒绝登录而不是放行() {
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: "https://idp.example.com".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = SecurityContext::from_config(&c).unwrap();
        // JWKS 还没拉：必须拒绝。**绝不能**因为"验不了"就放行。
        //
        // 时间戳要用当前时间 —— `verify_login` 现在先判新鲜性，
        //   传 0 会先撞上"时间戳超出偏差"，就测不到"OIDC 未就绪必须拒绝"了。
        //   两种失败**都拒绝**（都是 fail-closed），但这条测试要盯的是后者。
        let e = ctx
            .verify_login(
                "any.token.here",
                frpx_common::util::now_unix_secs() as i64,
                "run-a",
            )
            .unwrap_err()
            .to_string();
        assert!(e.contains("OIDC"), "{e}");
        assert!(ctx.auth_method() == frpx_common::security::AuthMethod::Oidc);
    }

    /// 回归（Round 5）：OIDC + 配置 `auth.token` 时，即使 JWKS 尚未拉取
    /// （槽位是 `OidcUnavailable`），控制密钥也要保留配置里的 token ——
    /// 与就绪后的 `Oidc` 以及客户端 `Credential::control_key` 保持同一口径。
    #[test]
    fn oidc_未就绪时仍保留配置_token_作控制密钥() {
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                token: "configured-control-token".into(),
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: "https://idp.example.com".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = SecurityContext::from_config(&c).unwrap();
        assert!(matches!(ctx.auth(), AuthProvider::OidcUnavailable(_)));
        assert_eq!(
            ctx.auth().control_key("jwt-access-token"),
            "configured-control-token",
            "JWKS 未就绪时也不能把 auth.token 丢掉"
        );
    }

    /// **认证槽必须可被写回** —— 这是 C 那个缺陷的锁定测试。
    ///
    /// 旧实现把 `auth` 做成不可变字段，`refresh_oidc` 拉到的 JWKS **没有任何
    /// 地方能存**，函数一结束 verifier 就被 drop，`self.auth` 永远停在
    /// `OidcUnavailable` ⇒ 配了 oidc 的服务端拒绝所有人登录。
    /// 这里直接锁"槽位可写、且写进去之后验签行为随之改变"这个不变量。
    #[test]
    fn 认证槽可写回_否则_oidc_永久不可用() {
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: "https://idp.example.com".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = SecurityContext::from_config(&c).unwrap();

        // 初始：未就绪，拒绝登录（fail-closed）
        assert!(matches!(ctx.auth(), AuthProvider::OidcUnavailable(_)));
        assert!(ctx.verify_login("t", 0, "run-a").is_err());

        // 模拟"JWKS 拉取成功、verifier 被回填"
        let (v, _) = AuthProvider::from_server_config(&c.effective_auth()).unwrap();
        assert!(matches!(v, AuthProvider::Oidc(_)), "应当构造出 Oidc 变体");
        *ctx.auth.write().unwrap() = v;

        // 槽位真的变了 —— 旧实现做不到这一点（它会永远停在 OidcUnavailable）
        assert!(
            matches!(ctx.auth(), AuthProvider::Oidc(_)),
            "回填后槽位必须是 Oidc，否则 oidc 模式永远登不上"
        );
        // 认证方式不变（仍走 OIDC 路径）
        assert_eq!(ctx.auth_method(), frpx_common::security::AuthMethod::Oidc);
    }

    /// 刷新是幂等的：已经是可用状态时不应重复拉取（也不能把状态改坏）。
    #[tokio::test]
    async fn oidc_已就绪时刷新是空操作() {
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: "https://idp.example.com".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = SecurityContext::from_config(&c).unwrap();
        let (v, _) = AuthProvider::from_server_config(&c.effective_auth()).unwrap();
        *ctx.auth.write().unwrap() = v;

        // 已是 Oidc：直接返回 Ok，不去联网
        ctx.refresh_oidc().await.unwrap();
        assert!(matches!(ctx.auth(), AuthProvider::Oidc(_)));
    }

    /// token 方式下刷新 OIDC 不应当改变任何东西。
    #[tokio::test]
    async fn token_方式下刷新_oidc_是空操作() {
        let c = cfg_with(|c| {
            c.token = "s3cret".into();
        });
        let ctx = SecurityContext::from_config(&c).unwrap();
        ctx.refresh_oidc().await.unwrap();
        assert_eq!(ctx.auth_method(), frpx_common::security::AuthMethod::Token);
    }

    #[test]
    fn oidc_配置缺_issuer_时构造就失败() {
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                ..Default::default()
            };
        });
        assert!(SecurityContext::from_config(&c).is_err());
    }

    #[test]
    fn 审计启用后能查到登录事件() {
        let c = cfg_with(|c| {
            c.audit = AuditConfig {
                enable: true,
                path: String::new(),
                max_entries: 10,
                max_file_mb: 0, // 本用例不涉轮转
            };
        });
        let ctx = SecurityContext::from_config(&c).unwrap();
        assert!(ctx.audit.is_enabled());
        ctx.audit.record(crate::audit::AuditEvent::new(
            crate::audit::kind::LOGIN,
            true,
        ));
        assert_eq!(ctx.audit.len(), 1);
    }

    // ------------------------------------------------------------------
    // Round 27：并发 refresh_oidc 的单飞 / subject 绑定保持
    // ------------------------------------------------------------------

    /// 最小 mock IdP：discovery 第一次请求延迟 150ms，后续请求延迟 400ms。
    ///
    /// 这个差异化延迟给“并发 refresh 各自新建 verifier 并写回”的旧实现制造
    /// 确定性竞态窗口：第一个 refresh 先装好 verifier，测试在旧 verifier 上绑定
    /// subject；第二个 refresh 400ms 后才返回并把它覆盖 ⇒ 绑定丢失。
    struct SlowOidcMock {
        port: u16,
        discovery_requests: Arc<std::sync::atomic::AtomicUsize>,
        jwks_requests: Arc<std::sync::atomic::AtomicUsize>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl SlowOidcMock {
        async fn start(fail: bool) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::TcpListener;

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let discovery_requests = Arc::new(AtomicUsize::new(0));
            let jwks_requests = Arc::new(AtomicUsize::new(0));
            let d = discovery_requests.clone();
            let j = jwks_requests.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else {
                        break;
                    };
                    let d = d.clone();
                    let j = j.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let Ok(n) = s.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let path = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        let (status, body) = match path.as_str() {
                            "/.well-known/openid-configuration" => {
                                let idx = d.fetch_add(1, Ordering::SeqCst);
                                if idx == 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                                } else {
                                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                                }
                                if fail {
                                    ("404 Not Found", "{}".to_string())
                                } else {
                                    (
                                        "200 OK",
                                        format!(
                                            r#"{{"issuer":"http://127.0.0.1:{port}","jwks_uri":"http://127.0.0.1:{port}/jwks"}}"#
                                        ),
                                    )
                                }
                            }
                            "/jwks" => {
                                j.fetch_add(1, Ordering::SeqCst);
                                if fail {
                                    ("404 Not Found", "{}".to_string())
                                } else {
                                    (
                                        "200 OK",
                                        r#"{"keys":[{"kty":"RSA","kid":"k","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#
                                            .to_string(),
                                    )
                                }
                            }
                            _ => ("404 Not Found", "{}".to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            Self {
                port,
                discovery_requests,
                jwks_requests,
                handle,
            }
        }

        fn issuer(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }
    }

    impl Drop for SlowOidcMock {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    /// 两个并发 `refresh_oidc` 必须单飞：只发一次 discovery / 一次 JWKS；
    /// 先装好的 verifier 不能被后到的调用者新建的 verifier 覆盖（否则绑定在
    /// 它 `subjects` 里的会话 subject/generation 会丢失）。
    #[tokio::test]
    async fn 并发_refresh_oidc_单飞且不覆盖已绑定的_subject() {
        use std::sync::atomic::Ordering;

        let idp = SlowOidcMock::start(false).await;
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: idp.issuer(),
                    allow_insecure_issuer: true,
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = Arc::new(SecurityContext::from_config(&c).unwrap());

        let t1 = {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.refresh_oidc().await })
        };
        let t2 = {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.refresh_oidc().await })
        };

        // 等第一个 refresh 把 Oidc 装进槽位。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if matches!(ctx.auth(), AuthProvider::Oidc(_)) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "refresh_oidc 未在 3 秒内就绪"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let installed = ctx.auth();
        let AuthProvider::Oidc(first) = &installed else {
            unreachable!()
        };
        first.bind_subject_for_test("run-live", "alice");

        t1.await.unwrap().unwrap();
        t2.await.unwrap().unwrap();

        let after = match ctx.auth() {
            AuthProvider::Oidc(v) => v,
            other => panic!("expected Oidc, got {other:?}"),
        };
        assert!(
            Arc::ptr_eq(first, &after),
            "并发 refresh 后的 auth 槽必须仍是同一个 verifier"
        );
        assert_eq!(
            after.subject_for("run-live").as_deref(),
            Some("alice"),
            "并发 refresh 不能覆盖已就绪 verifier 导致 subject 绑定丢失"
        );
        assert_eq!(
            idp.discovery_requests.load(Ordering::SeqCst),
            1,
            "并发 refresh_oidc 必须单飞，只发一次 discovery"
        );
        assert_eq!(
            idp.jwks_requests.load(Ordering::SeqCst),
            1,
            "并发 refresh_oidc 必须单飞，只拉一次 JWKS"
        );
    }

    /// 并发 `refresh_oidc` 在拉取**失败**时也必须单飞：等待者复用同一次尝试的
    /// 结果，而不是串行重试（否则 N 个并发失败登录会把一次 20 秒的 IdP 超时
    /// 放大成 N×20 秒）。
    #[tokio::test]
    async fn 并发_refresh_oidc_失败时也只尝试一次() {
        use std::sync::atomic::Ordering;

        let idp = SlowOidcMock::start(true).await;
        let c = cfg_with(|c| {
            c.auth = ServerAuthConfig {
                method: frpx_common::security::AuthMethod::Oidc,
                oidc: frpx_common::auth::oidc::ServerOidcConfig {
                    issuer: idp.issuer(),
                    allow_insecure_issuer: true,
                    ..Default::default()
                },
                ..Default::default()
            };
        });
        let ctx = Arc::new(SecurityContext::from_config(&c).unwrap());

        let t1 = {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.refresh_oidc().await })
        };
        let t2 = {
            let ctx = ctx.clone();
            tokio::spawn(async move { ctx.refresh_oidc().await })
        };
        let r1 = t1.await.unwrap();
        let r2 = t2.await.unwrap();
        assert!(r1.is_err(), "IdP 404 时第一次 refresh 应失败：{r1:?}");
        assert!(r2.is_err(), "等待同一次刷新的第二个调用也应失败：{r2:?}");
        assert!(
            matches!(ctx.auth(), AuthProvider::OidcUnavailable(_)),
            "失败后槽位应保持 OidcUnavailable（fail-closed）"
        );
        assert_eq!(
            idp.discovery_requests.load(Ordering::SeqCst),
            1,
            "并发失败刷新也必须单飞：等待者不能串行再拉一次 discovery"
        );
    }
}
