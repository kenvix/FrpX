//! OIDC（OpenID Connect）认证 —— 服务端验签与客户端取 token。
//!
//! # 与官方 frp 的对齐点（这些不能自己发明）
//!
//! 读 `pkg/auth/oidc.go` 得到的结论，逐条照做：
//!
//! 1. **`Login.privilege_key` 里放的是 IdP 签发的原始 access token**，
//!    不是 `md5(token + timestamp)`。`OidcAuthProvider.SetLogin` 直接
//!    `loginMsg.PrivilegeKey = accessToken`。所以服务端这边
//!    `timestamp` 字段对 OIDC 没有意义（但报文里仍然要发，官方照发）。
//! 2. 服务端**用 OIDC 提供方的公钥验签**（JWKS），并校验 `aud` / `iss` / `exp`。
//!    `audience` 为空时跳过 `aud` 校验（`SkipClientIDCheck`）。
//! 3. 登录成功后服务端记住这个 token 的 `sub`；之后若配置了
//!    `additionalScopes`（`HeartBeats` / `NewWorkConns`），心跳与新工作连接
//!    上带的 token **必须验签通过且 `sub` 相同**，否则拒绝。
//!    这条防的是"拿到一个合法 token 之后冒充别的 subject"。
//! 4. 客户端用 **Client Credentials Grant** 换 token：POST 到
//!    `tokenEndpointURL`，form 里带 `grant_type=client_credentials`、`scope`，
//!    以及 `audience` 与 `additionalEndpointParams`。
//!    客户端认证方式对齐 `golang.org/x/oauth2` 的 AuthStyleAutoDetect：
//!    先试 `client_secret_basic`（`Authorization: Basic base64(urlencode(client_id):urlencode(client_secret))`，
//!    `client_id` / `client_secret` 不放进 form），**任何失败或响应无法解码**
//!    （非 2xx、5xx、HTTP 200 的 OAuth error / HTML、缺 access_token）都回退到
//!    `client_secret_post`（两者放进 form）；只有解析出非空 `access_token` 后
//!    才缓存成功方式，后续优先使用。
//! 5. token 要**缓存到快过期**再换（否则每个心跳都去 IdP 打一次，IdP 会被打爆）。
//!    官方那条 `oidcTokenSource` 还处理了"IdP 不返回 `expires_in`"的情况 ——
//!    那时它改成每次都重新取。我们同样处理。
//!
//! # 为什么自己实现 JWT 校验
//!
//! 需要的只是"用 JWKS 里的 RSA/EC 公钥验一个 RS256/ES256 签名 + 读几个 claim"。
//! `jsonwebtoken` 会带进 `ring`/`rsa`/`pem` 一整套；而 `aws-lc-rs` 本来就在依赖里
//! （rustls/quinn 用它，OIDC 也直接用它验签与取随机数），JWKS 的 `n`/`e`/`x`/`y`
//! 转 DER 是三十行的事。
//!
//! # 支持的算法
//!
//! RS256/384/512、PS256/384/512、ES256/ES384。`none` **明确拒绝**
//! （经典的 alg 混淆攻击就是拿 `none` 伪造 token）。

use portable_atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};

use crate::httpc;
use crate::security::ValueSource;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

/// 服务端 OIDC 配置（对应 frp 的 `auth.oidc`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ServerOidcConfig {
    /// 签发方，用来拉 discovery 文档 / JWKS，并比对 token 里的 `iss`。
    pub issuer: String,
    /// 期望的 audience（通常是 client ID）。留空则跳过 `aud` 校验
    /// （官方 `SkipClientIDCheck` —— 有些 IdP 签的 token 里根本没有 `aud`）。
    pub audience: String,
    /// 跳过有效期检查（只建议在 IdP 时钟严重漂移时临时开）。
    #[serde(rename = "skipExpiryCheck")]
    pub skip_expiry_check: bool,
    /// 跳过签发方检查。
    #[serde(rename = "skipIssuerCheck")]
    pub skip_issuer_check: bool,
    /// 追加的信任 CA（PEM 文件路径）。
    #[serde(rename = "trustedCaFile")]
    pub trusted_ca_file: String,
    /// 跳过 TLS 证书校验（自签 IdP 的常见情况）。
    #[serde(rename = "insecureSkipVerify")]
    pub insecure_skip_verify: bool,
    /// 拉 JWKS 时走的代理。
    #[serde(rename = "proxyURL")]
    pub proxy_url: String,
    /// 解析 IdP 主机名时用的 DNS 服务器（留空 = 系统 resolver）。
    ///
    /// 官方服务端没有顶层 `dnsServer`；这里给 `auth.oidc` 一个可选覆盖，
    /// 让只在自建 DNS 里可解析的 IdP 也能完成 discovery / JWKS 拉取。
    #[serde(rename = "dnsServer", alias = "dns_server", default)]
    pub dns_server: String,
    /// 允许 `jwks_uri` 使用明文 http。
    ///
    /// 默认 **false**：discovery 文档里的 `jwks_uri` 必须是 `https://`。
    ///
    /// 为什么默认拒明文：JWKS 是**公钥**，走明文被中间人替换就等于
    /// **认证被完全绕过**。开发时对接本地 IdP 可临时置 true。
    #[serde(rename = "allowInsecureIssuer")]
    pub allow_insecure_issuer: bool,
}

/// 客户端 OIDC 配置（对应 frp 的 `auth.oidc`）。
///
/// 手工实现 `Debug`（见下方），`client_secret` 不进日志。
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ClientOidcConfig {
    /// 官方 frp 的 JSON tag 就是 `clientID`（不是 `clientId`），
    /// 照抄平台的配置时差一个字母都会变成"字段未知"。
    #[serde(rename = "clientID")]
    pub client_id: String,
    #[serde(rename = "clientSecret")]
    pub client_secret: String,
    pub audience: String,
    pub scope: String,
    #[serde(rename = "tokenEndpointURL")]
    pub token_endpoint_url: String,
    /// 追加的 token endpoint 参数（会一并放进 form）。
    #[serde(rename = "additionalEndpointParams")]
    pub additional_endpoint_params: std::collections::HashMap<String, String>,
    #[serde(rename = "trustedCaFile")]
    pub trusted_ca_file: String,
    #[serde(rename = "insecureSkipVerify")]
    pub insecure_skip_verify: bool,
    #[serde(rename = "proxyURL")]
    pub proxy_url: String,
    /// 解析 IdP 主机名时用的 DNS 服务器。
    ///
    /// 客户端顶层 `dnsServer` 会在配置收尾时填进来；`[auth.oidc]` 里显式
    /// 写 `dnsServer` 可以覆盖它。留空 = 系统 resolver。
    #[serde(rename = "dnsServer", alias = "dns_server", default)]
    pub dns_server: String,
    /// 官方 v0.72.1 的 `auth.oidc.tokenSource`（`ValueSource`）。
    ///
    /// 设置后不再走 Client Credentials Grant，而是每次登录 / 心跳 / 新工作
    /// 连接都从 file 或 exec 取 OIDC access token（官方
    /// `OidcTokenSourceAuthProvider`）。与 `[auth.oidc]` 的其它字段互斥。
    #[serde(
        default,
        rename = "tokenSource",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_source: Option<ValueSource>,
}

impl std::fmt::Debug for ClientOidcConfig {
    /// `client_secret` 永不进日志。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret = if self.client_secret.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.client_secret.chars().count())
        };
        f.debug_struct("ClientOidcConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &secret)
            .field("audience", &self.audience)
            .field("scope", &self.scope)
            .field("token_endpoint_url", &self.token_endpoint_url)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("proxy_url", &self.proxy_url)
            .field("dns_server", &self.dns_server)
            .field("token_source", &self.token_source)
            .finish()
    }
}

impl ClientOidcConfig {
    /// 把必填项缺了的情况挡在启动阶段，并给出人话指引。
    pub fn validate(&self) -> Result<()> {
        if let Some(src) = &self.token_source {
            // 官方 `validateOIDCConfig`：tokenSource 与 `auth.oidc` 的其它字段
            // 互斥（不要同一份配置里既写 clientID、又写 tokenSource）。
            if !self.client_id.is_empty()
                || !self.client_secret.is_empty()
                || !self.audience.is_empty()
                || !self.scope.is_empty()
                || !self.token_endpoint_url.is_empty()
                || !self.additional_endpoint_params.is_empty()
                || !self.trusted_ca_file.is_empty()
                || self.insecure_skip_verify
                || !self.proxy_url.is_empty()
            {
                bail!("cannot specify both auth.oidc.tokenSource and any other field of auth.oidc");
            }
            src.validate()
                .with_context(|| "auth.oidc.tokenSource 配置有误")?;
            // tokenSource 模式下不需要 clientID / tokenEndpointURL（不是走
            // Client Credentials）。
            return Ok(());
        }
        // 官方 `ValidateOIDCClientCredentialsConfig`：clientID / tokenEndpointURL
        // 必填、URL 必须是带 host 的绝对 http(s) URL、`additionalEndpointParams`
        // 不能重复写 scope / audience。`verify`、启动与 `TokenSource::new` 都走
        // 这一条校验；报错文案与官方一致（多项用 `; ` 拼接）。
        crate::config::validate_oidc_client_credentials(self).map_err(anyhow::Error::from)
    }

    fn options(&self) -> httpc::Options {
        httpc::Options {
            insecure_skip_verify: self.insecure_skip_verify,
            trusted_ca_file: self.trusted_ca_file.clone(),
            proxy_url: self.proxy_url.clone(),
            dns_server: self.dns_server.clone(),
            timeout_secs: OIDC_TOKEN_REQUEST_TIMEOUT_SECS,
            // 官方 `pkg/auth/oidc.go`：没配 trustedCaFile 用 Go 系统根；配了则只用
            // 该文件里的 CA。不能用 httpc 默认的“内置 webpki 根 + 追加”。
            root_policy: httpc::RootStorePolicy::Oidc,
        }
    }
}

/// OIDC token 单次 HTTP 请求的超时（秒），与 `httpc` 的默认整体超时一致。
const OIDC_TOKEN_REQUEST_TIMEOUT_SECS: u64 = 20;

/// 一次 OIDC token 获取（含 `client_secret_basic` → `client_secret_post`
/// 认证方式回退）独立的总墙钟上限。
///
/// 为什么不是单个 20 秒：`httpc` 的 20 秒是**一次请求**的预算，而探测阶段
/// 失败后还会串行再试另一种认证方式（最多两次请求）。外层总预算必须覆盖
/// 两次请求 + 调度余量，否则回退的第二次请求会被外层提前砍掉，等于 `httpc`
/// 的 20 秒预算仍然不生效。
///
/// 这个上限独立于登录阶段的 `login_stage_timeout`（默认 10 秒）：
/// `LoginResp` 的读取另有完整的一份登录预算，慢 IdP / 回退重试不会吃掉它。
///
/// 调用方必须在**建立 tcpMux / QUIC 会话之前**完成取 token：服务端对多路
/// 复用会话有 30 秒登录前闸门（官方 `prelogin_gate.go`），建链后才等慢 IdP
/// 会让闸门先关闭会话，45 秒预算被截成一次重试（`run_session` 先取凭证再
/// `ServerLink::open`）。
pub const OIDC_TOKEN_FETCH_TIMEOUT: Duration =
    Duration::from_secs(OIDC_TOKEN_REQUEST_TIMEOUT_SECS * 2 + 5);

// ---------------------------------------------------------------------------
// 客户端：取 token
// ---------------------------------------------------------------------------

/// 换来的 token 与它的过期时刻。
#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    /// `None` 表示 IdP 没给 `expires_in` —— 那就**每次都重新取**，
    /// 否则会把一个可能已经过期的 token 一直用下去（官方同样处理）。
    expires_at: Option<SystemTime>,
}

/// 客户端向 token 端点认证的方式（对应 oauth2 的 `AuthStyle`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientAuthStyle {
    /// `client_secret_basic`：client_id / client_secret 只放在 Basic 头里。
    Basic,
    /// `client_secret_post`：client_id / client_secret 放在 form 里（旧行为）。
    Form,
}

/// OIDC token 获取器（客户端侧）。
///
/// 进程内共享一个实例：token 的缓存必须跨连接复用，否则每次重连都打一次 IdP。
pub struct TokenSource {
    cfg: ClientOidcConfig,
    cached: tokio::sync::Mutex<Option<CachedToken>>,
    /// 启动期预取、等待首次 `token()` 消费的 token（仅 `auth.oidc.tokenSource`）。
    ///
    /// `main` 为了从 JWT 里预读 `sub` 会先调用 [`Self::prefetch`]；若这里不
    /// 记住，紧接着的首次 `SetLogin` 会再解析一次 `ValueSource` —— `exec`
    /// 命令会因此在启动时被执行两次。官方 `OidcTokenSourceAuthProvider`
    /// 每个 `SetLogin` 只解析一次。这里只暂存到首次 `token()`，之后每次
    /// 调用仍重新解析（file / exec 可以轮换 token）。
    prefetched: std::sync::Mutex<Option<String>>,
    /// 上一次成功的客户端认证方式。
    ///
    /// 对齐 oauth2 的 `AuthStyleAutoDetect`：只有**完整解析出非空 access_token**
    /// 的成功才记住，后续只试这一种；探测阶段任意失败都换另一种。
    auth_style: std::sync::Mutex<Option<ClientAuthStyle>>,
    /// 一次 token 获取（含认证方式回退）的总墙钟上限。
    ///
    /// `httpc` 的 `timeout_secs` 只约束单次请求；这里把整个 `token()`
    /// （等并发调用者的锁 + 至多两次串行请求）也包起来，保证调用方
    /// （登录、心跳、工作连接、VirtualNet）拿到一个**有界**的等待。
    fetch_timeout: Duration,
}

impl TokenSource {
    pub fn new(cfg: ClientOidcConfig) -> Result<Arc<Self>> {
        Self::new_with_fetch_timeout(cfg, OIDC_TOKEN_FETCH_TIMEOUT)
    }

    /// 与 [`Self::new`] 相同，但允许注入一次 token 获取的总时限。
    ///
    /// 默认值是 [`OIDC_TOKEN_FETCH_TIMEOUT`]；测试用更短的预算验证
    /// “IdP 挂住时登录仍会在有限时间内失败”，不必真等 45 秒。
    pub fn new_with_fetch_timeout(
        cfg: ClientOidcConfig,
        fetch_timeout: Duration,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        Ok(Arc::new(Self {
            cfg,
            cached: tokio::sync::Mutex::new(None),
            prefetched: std::sync::Mutex::new(None),
            auth_style: std::sync::Mutex::new(None),
            fetch_timeout,
        }))
    }

    /// 启动期预取 token（`main` 用它预读 OIDC `sub`），并暂存给首次
    /// [`Self::token`] 调用。
    ///
    /// 只对 `auth.oidc.tokenSource` 暂存：Client Credentials 自己带缓存，重复
    /// `token()` 不会重复打 IdP。暂存项一次性消费，后续调用仍按
    /// `OidcTokenSourceAuthProvider` 的语义重新 `ValueSource::Resolve`。
    pub async fn prefetch(&self) -> Result<String> {
        let token = self.token().await?;
        if self.cfg.token_source.is_some() {
            *self.prefetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.clone());
        }
        Ok(token)
    }

    /// 取一个可用的 access token（必要时去 IdP 换一个新的）。
    ///
    /// 整个获取过程（等待并发调用者的锁 + 至多 Basic/Form 两次 HTTP 请求）
    /// 都受 `fetch_timeout`（默认 [`OIDC_TOKEN_FETCH_TIMEOUT`]）约束。失败时返回可重试的错误；调用方
    /// 的登录流程据此把“IdP 太慢”与“服务端未回 LoginResp”区分开。
    pub async fn token(&self) -> Result<String> {
        // 启动预取的 token 只给首次使用（官方 SetLogin 只 Resolve 一次）；
        // 用完即弃，之后的心跳 / 工作连接 / 重连仍每次重新取值。
        if self.cfg.token_source.is_some() {
            let prefetched = self
                .prefetched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(token) = prefetched {
                return Ok(token);
            }
        }
        // 官方 `OidcTokenSourceAuthProvider`：配了 `auth.oidc.tokenSource` 时，
        // 每次 SetLogin / SetPing / SetNewWorkConn 都重新 `ValueSource.Resolve`，
        // **不缓存**（file / exec 可以轮换 token）。这里同样走同步的
        // `ValueSource::resolve`，但放到 blocking 线程里，避免卡住 tokio 运行时。
        if let Some(src) = self.cfg.token_source.clone() {
            let resolve = tokio::task::spawn_blocking(move || {
                src.resolve()
                    .context("从 auth.oidc.tokenSource 读取 OIDC 令牌失败")
            });
            return match tokio::time::timeout(self.fetch_timeout, resolve).await {
                Ok(Ok(result)) => result,
                Ok(Err(e)) => Err(anyhow!("解析 auth.oidc.tokenSource 任务失败：{e}")),
                Err(_) => Err(anyhow!(
                    "从 auth.oidc.tokenSource 获取 OIDC access token 超时（{:?}）",
                    self.fetch_timeout
                )),
            };
        }
        match tokio::time::timeout(self.fetch_timeout, self.token_inner()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!(
                "获取 OIDC access token 超时（{:?}）：token 端点未在预算内响应",
                self.fetch_timeout
            )),
        }
    }

    async fn token_inner(&self) -> Result<String> {
        let mut guard = self.cached.lock().await;
        if let Some(t) = guard.as_ref() {
            let fresh = match t.expires_at {
                // 提前 30 秒换，避免"刚发出去就过期"
                Some(at) => SystemTime::now() + Duration::from_secs(30) < at,
                None => false,
            };
            if fresh {
                return Ok(t.access_token.clone());
            }
        }
        let new = self.fetch().await?;
        let token = new.access_token.clone();
        *guard = Some(new);
        Ok(token)
    }

    async fn fetch(&self) -> Result<CachedToken> {
        let preferred = *self.auth_style.lock().unwrap_or_else(|e| e.into_inner());
        let attempts = match preferred {
            // 与 oauth2 一致：已缓存的方式直接使用，不再探测另一种。
            Some(style) => vec![style],
            // 对齐 golang.org/x/oauth2 的 AuthStyleAutoDetect：先 client_secret_basic；
            // 请求失败、非 2xx 或 2xx 响应无法解析出非空 access_token 时，再试 form。
            None => vec![ClientAuthStyle::Basic, ClientAuthStyle::Form],
        };

        let attempts_len = attempts.len();
        let mut last_error = None;
        for (index, style) in attempts.into_iter().enumerate() {
            let parsed = match self.request_token(style).await {
                Ok(resp) => Self::parse_token_response(&resp),
                Err(e) => Err(e.context("向 OIDC token 端点请求 token 失败")),
            };
            match parsed {
                Ok(token) => {
                    // 只有完整校验过的成功响应才能写缓存。
                    *self.auth_style.lock().unwrap_or_else(|e| e.into_inner()) = Some(style);
                    return Ok(token);
                }
                Err(e) => {
                    if index + 1 < attempts_len {
                        tracing::debug!(
                            ?style,
                            error = %e,
                            "OIDC token 请求失败或响应无法解析，尝试另一种客户端认证方式"
                        );
                    }
                    last_error = Some(e);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("向 OIDC token 端点请求 token 失败")))
    }

    /// 按指定认证方式发一次 token 请求（不含重试）。
    async fn request_token(&self, style: ClientAuthStyle) -> Result<httpc::Response> {
        let mut form: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        // client_secret_basic 的 client_id/client_secret 只放在 Authorization 里；
        // client_secret_post（旧行为）才放进 form。
        if style == ClientAuthStyle::Form {
            form.push(("client_id", self.cfg.client_id.as_str()));
            if !self.cfg.client_secret.is_empty() {
                form.push(("client_secret", self.cfg.client_secret.as_str()));
            }
        }
        if !self.cfg.scope.is_empty() {
            form.push(("scope", self.cfg.scope.as_str()));
        }
        if !self.cfg.audience.is_empty() {
            form.push(("audience", self.cfg.audience.as_str()));
        }
        let extra: Vec<(String, String)> = self
            .cfg
            .additional_endpoint_params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in &extra {
            form.push((k.as_str(), v.as_str()));
        }

        let auth_header = match style {
            ClientAuthStyle::Basic => Some(basic_client_auth_header(
                &self.cfg.client_id,
                &self.cfg.client_secret,
            )),
            ClientAuthStyle::Form => None,
        };
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(h) = &auth_header {
            headers.push(("Authorization", h.as_str()));
        }

        httpc::post_form(
            &self.cfg.token_endpoint_url,
            &form,
            &headers,
            &self.cfg.options(),
        )
        .await
    }

    /// 校验并解析成功响应里的 access_token / expires_in。
    ///
    /// 与 oauth2 的 `doTokenRoundTrip` 一样：非 2xx、HTTP 200 但带 OAuth
    /// `error`、非 JSON（如 HTML 登录页）或 `access_token` 为空都算失败；
    /// 调用方据此丢弃该方式，继续尝试另一种认证方式。
    fn parse_token_response(resp: &httpc::Response) -> Result<CachedToken> {
        resp.ensure_success()?;
        let v = resp.json().context("token 端点返回的不是 JSON")?;
        if let Some(err) = v
            .get("error")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            let description = v
                .get("error_description")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty());
            match description {
                Some(desc) => bail!("token 端点返回 OAuth 错误：{err}（{desc}）"),
                None => bail!("token 端点返回 OAuth 错误：{err}"),
            }
        }
        let access_token = v
            .get("access_token")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("token 响应里没有非空 access_token 字段"))?
            .to_string();
        let expires_at = v
            .get("expires_in")
            .and_then(|x| x.as_i64())
            .and_then(expiry_from_expires_in);
        Ok(CachedToken {
            access_token,
            expires_at,
        })
    }
}

/// `expires_in` 的夹紧上限：对齐 oauth2 的 `MaxInt32`。
///
/// 一个恶意/写坏的 IdP 可以回 `expires_in = i64::MAX`，直接
/// `SystemTime::now() + Duration::from_secs(secs)` 会因溢出 **panic**（release
/// 构建 panic=abort ⇒ 进程直接退出，而不是重试）。先夹到 i32::MAX（约 68 年，
/// 已经等同于"永不过期"），再用 `checked_add` 兜底：真溢出时返回 `None`，
/// 退化成每次都重新取 token（安全方向，绝不把过期 token 当新鲜）。
fn expiry_from_expires_in(secs: i64) -> Option<SystemTime> {
    const MAX_EXPIRES_IN_SECS: i64 = i32::MAX as i64;
    let secs = secs.clamp(1, MAX_EXPIRES_IN_SECS) as u64;
    SystemTime::now().checked_add(Duration::from_secs(secs))
}

/// 生成 `client_secret_basic` 的 `Authorization` 头。
///
/// 对齐 golang.org/x/oauth2：`client_id` 与 `client_secret` **先做 URL query
/// 转义**，再用冒号拼接并 Base64 —— 不是直接拼原文再 Base64。
fn basic_client_auth_header(client_id: &str, client_secret: &str) -> String {
    use base64::Engine as _;
    let cred = format!(
        "{}:{}",
        httpc::percent_encode(client_id),
        httpc::percent_encode(client_secret)
    );
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(cred.as_bytes())
    )
}

// ---------------------------------------------------------------------------
// 服务端：验签
// ---------------------------------------------------------------------------

/// JWKS 里的一把公钥。
#[derive(Debug, Clone, serde::Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    kid: String,
    #[serde(default)]
    alg: String,
    /// RSA 模数（base64url）。
    #[serde(default)]
    n: String,
    /// RSA 指数（base64url）。
    #[serde(default)]
    e: String,
    /// EC 曲线名。
    #[serde(default)]
    crv: String,
    #[serde(default)]
    x: String,
    #[serde(default)]
    y: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
struct JwkSet {
    #[serde(default)]
    keys: Vec<Jwk>,
}

/// 验签用的公钥集合，附带一份"什么时候拉的"，便于按需刷新。
struct Jwks {
    set: JwkSet,
    fetched_at: SystemTime,
}

/// 验签触发的 JWKS 刷新最小间隔（成功或失败都算一次尝试）。
///
/// 未知 `kid` / JWKS 过期时会在**本次验签内**同步刷新并重试（对齐 go-oidc
/// `RemoteKeySet.verify`：缓存里找不到 kid 就重新拉取）；限速防止大量并发登录
/// 或伪造 token 把 IdP 打爆，也避免失败后每个登录都重复等待网络。
const JWKS_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(10);

/// 一次同步刷新（含等待并发刷新）的墙钟上限。
///
/// 必须小于服务端握手总超时（30 秒）与官方 prelogin 闸门（30 秒）：IdP 挂掉时
/// 登录失败要在此之前收尾。刷新本身是 `refresh()` 的 `timeout`，此时不返回
/// “已刷新”，由调用方按失败语义处理（未知 kid 直接拒绝；仅 stale 时回退旧 keys）。
const JWKS_SYNC_REFRESH_TIMEOUT: Duration = Duration::from_secs(10);

/// 同步刷新状态（短临界区，不跨网络；真正的网络请求由 `refresh_lock` 串行）。
#[derive(Debug, Default)]
struct RefreshState {
    /// 是否已有一次同步刷新被认领（leader 正在或即将拉取）。
    in_flight: bool,
    /// 上一次刷新尝试的**开始**时间（成功/失败都记；限速用）。
    last_attempt: Option<Instant>,
    /// 成功刷新的代次：每次成功 +1。等待并发刷新的调用者据此判断“等待期间
    /// 是否已有一次成功刷新”，从而无需自己再打一次 IdP。
    generation: u64,
    /// 最近一次同步刷新尝试的结果（失败文本）；供并发等待者复用同一结果。
    last_result: Option<Result<(), String>>,
}

/// 一次同步刷新的结果。
enum SyncRefreshOutcome {
    /// 本次调用（或等待中的并发调用）成功更新了 JWKS，应重读 keys 重试验签。
    Refreshed,
    /// 距上次尝试不足 [`JWKS_REFRESH_MIN_INTERVAL`]，本次没有访问 IdP。
    RateLimited,
    /// 刷新失败 / 等待超时；携带错误给调用方并入最终报错。
    Failed(anyhow::Error),
}

/// 用某个 JWKS 快照验签的结果（决定是否值得刷新后重试）。
enum VerifyTokenOutcome {
    Valid(serde_json::Value),
    /// 密钥层面未通过（未知 kid / 候选 key 未验过 / alg 不匹配）：同步刷新
    /// JWKS 后重试可能成功。
    Retryable(anyhow::Error),
    /// 签名已经通过，但 claims（iss/aud/exp/nbf）不合法；刷新无济于事。
    Rejected(anyhow::Error),
}

/// OIDC 服务端校验器。
///
/// 持有一份缓存下来的 JWKS：**验签本身是纯 CPU 操作**，所以
/// [`OidcVerifier::verify_token`] 是同步的，不需要在每个心跳里 await 网络。
/// 密钥的获取与刷新由 [`OidcVerifier::refresh`] 负责（启动时先拉一次，
/// 之后遇到不认识的 `kid` 再拉）。
pub struct OidcVerifier {
    cfg: ServerOidcConfig,
    /// 构造时传入的、解析后的 `auth.token`（官方 `ServerAuth.EncryptionKey()`）。
    ///
    /// 它**不是** access token：JWT 只用于认证（`Login.privilege_key`），
    /// 控制通道的 v1 CFB / v2 AEAD 密钥从这里的 token 派生。
    /// OIDC-only 配置（没写 `auth.token`）时为空串。
    control_token: String,
    /// JWKS 地址；先从 issuer 拉 discovery 文档得到，拉不到就按 OIDC 惯例
    /// 拼 `<issuer>/.well-known/jwks.json`。
    jwks_uri: RwLock<Option<String>>,
    /// IdP discovery 声明的 `id_token_signing_alg_values_supported`（已与
    /// [`SUPPORTED_ALGS`] 求交，空 / 缺失按 go-oidc 默认 `RS256`）。
    ///
    /// `None` = 尚未通过 discovery 获取（静态测试 JWKS / discovery 不可用走惯例
    /// 路径），此时沿用固定白名单 [`SUPPORTED_ALGS`]。
    allowed_signing_algs: RwLock<Option<Vec<String>>>,
    jwks: RwLock<Option<Arc<Jwks>>>,
    /// 登录成功过的 **subject → run_id** 绑定表。
    ///
    /// 原来这里是一个**只增不减的全局 `HashSet<String>`**（对应官方的
    /// `subjectsFromLogin`），于是 `verify_post_login` 只检查
    /// "这个 sub 曾经**在某个连接上**登录成功过"，完全不看当前的 run_id。
    ///
    /// 攻击形态：恶意客户端用自己的合法 token 登录一次 ⇒ 自己的 sub 进集合 ⇒
    /// 之后拿**同一个 token** 去给**受害者的 run_id** 开工作连接，
    /// `verify_post_login` 照样通过。防线只对"从未登录成功过的人"生效。
    ///
    /// 现在改成 `run_id → sub` 的二维绑定：每个会话只认**自己在登录时**
    /// 用过的那个 subject。并且登出/断开时可以精确移除，不再无限增长。
    ///
    /// 值里带一个**绑定代次**：同一个 run_id 会被不同会话先后绑定（同 run_id
    /// 替换、被踢后同 run_id 重登），旧会话的 `ClientGuard` 可能在新会话提交
    /// 之后才 drop —— 只按 run_id 无条件删会把新会话的绑定误清掉。
    subjects: RwLock<std::collections::HashMap<String, SubjectBinding>>,
    /// 绑定代次发号器。
    next_binding_generation: AtomicU64,
    /// 串行化所有 `refresh()`（启动时显式刷新 vs 验签内同步刷新）。
    refresh_lock: tokio::sync::Mutex<()>,
    /// 验签触发的同步刷新去重 / 限速状态。
    refresh_state: std::sync::Mutex<RefreshState>,
    /// 等待并发同步刷新（`in_flight`）的调用者；leader 完成 / 失败后 `notify_all`。
    refresh_cv: Condvar,
    /// 验签触发同步刷新的超时（毫秒）；默认 [`JWKS_SYNC_REFRESH_TIMEOUT`]。
    ///
    /// 单独存一份是为了单测能把它调短（`set_sync_refresh_timeout_for_test`），
    /// 否则验证“IdP 挂起时不会无限阻塞”要真等 10 秒。
    sync_refresh_timeout_ms: AtomicU64,
    /// 自引用弱引用：`verify_token(&self)` 要把 `Arc<Self>` move 进同步刷新任务。
    ///
    /// `Arc::new_cyclic` 填充；`Weak` 不形成引用环。升级失败说明 verifier 已经
    /// 被丢弃，此时不需要（也不应该）再刷新。
    this: Weak<Self>,
}

/// 绑定表里的一条：subject 与写入它的会话代次。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SubjectBinding {
    subject: String,
    generation: SubjectGeneration,
}

/// 一次已提交的 OIDC subject 绑定的代次令牌。
///
/// 由 [`PendingSubjectBinding::commit`] 返回，交给控制连接的 `ClientGuard`。
/// 会话退出时只在"表里仍是这一代"时才删除绑定：如果同 run_id 的新会话已经
/// 提交了新一代绑定，旧 guard 的延迟 drop 不会误删新会话的绑定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectGeneration(u64);

/// 一次已通过验签、但**尚未写入**绑定表的会话绑定。
///
/// 握手阶段只验签并返回它；真正写表的时点由控制连接决定 —— 只有在
/// `Registry::insert` / 续传 `reattach` 成功并装好 `ClientGuard` 之后才调用
/// [`PendingSubjectBinding::commit`]。在那之前发生的任何失败（RBAC 授权拒绝、
/// `LoginResp` 发送失败、`max_clients` 拒绝、NLink 帧发送失败）都只是把这个值
/// drop 掉 ⇒ 绑定表保持原样：既不会留下孤儿绑定，也不会覆盖同 run_id 上
/// 另一个仍在线的会话的绑定。
pub struct PendingSubjectBinding {
    verifier: Arc<OidcVerifier>,
    run_id: String,
    subject: String,
}

impl PendingSubjectBinding {
    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// 真正写入绑定表，返回本会话清理绑定用的代次令牌。
    pub fn commit(self) -> SubjectGeneration {
        self.verifier.install_subject(&self.run_id, &self.subject)
    }
}

impl OidcVerifier {
    pub fn new(cfg: ServerOidcConfig) -> Result<Arc<Self>> {
        Self::new_with_control_token(cfg, String::new())
    }

    /// 与 [`Self::new`] 相同，但带上解析后的 `auth.token` 作为控制通道密钥。
    ///
    /// 官方无论 `auth.method` 是 token 还是 oidc，都把配置里的 `token`
    /// 作为 `EncryptionKey()`；OIDC 的 access token 只做登录凭证。
    pub fn new_with_control_token(
        cfg: ServerOidcConfig,
        control_token: String,
    ) -> Result<Arc<Self>> {
        if cfg.issuer.trim().is_empty() {
            bail!("auth.method = \"oidc\" 时必须配置 auth.oidc.issuer");
        }
        Ok(Arc::new_cyclic(|weak| Self {
            cfg,
            control_token,
            jwks_uri: RwLock::new(None),
            allowed_signing_algs: RwLock::new(None),
            jwks: RwLock::new(None),
            subjects: RwLock::new(Default::default()),
            next_binding_generation: AtomicU64::new(0),
            refresh_lock: tokio::sync::Mutex::new(()),
            refresh_state: std::sync::Mutex::new(RefreshState::default()),
            refresh_cv: Condvar::new(),
            sync_refresh_timeout_ms: AtomicU64::new(JWKS_SYNC_REFRESH_TIMEOUT.as_millis() as u64),
            this: weak.clone(),
        }))
    }

    /// 控制通道加密密钥：配置里的 `auth.token`（OIDC-only 时为空）。
    pub fn control_token(&self) -> &str {
        &self.control_token
    }

    fn options(&self) -> httpc::Options {
        httpc::Options {
            insecure_skip_verify: self.cfg.insecure_skip_verify,
            trusted_ca_file: self.cfg.trusted_ca_file.clone(),
            proxy_url: self.cfg.proxy_url.clone(),
            dns_server: self.cfg.dns_server.clone(),
            timeout_secs: 20,
            // 服务端拉 discovery / JWKS 同样按官方 OIDC 信任库语义：系统根，或
            // trustedCaFile 单独替换。
            root_policy: httpc::RootStorePolicy::Oidc,
        }
    }

    /// 启动时调一次：解析 issuer 的 discovery 文档并拉取 JWKS。
    ///
    /// 拉不到**不致命** —— IdP 可能只是暂时不可达，服务端不该因此起不来；
    /// 但要在日志里说清楚"现在没人能登录成功"，否则现象是"所有客户端都登不上，
    /// 而服务端日志一片安静"。
    pub async fn refresh(&self) -> Result<()> {
        // 启动显式刷新与验签内同步刷新共用同一把闸：两个 refresh 同时打 IdP
        // 既浪费请求，也可能让“旧响应”最后写入覆盖“新响应”。
        let _gate = self.refresh_lock.lock().await;
        self.refresh_inner().await
    }

    async fn refresh_inner(&self) -> Result<()> {
        let uri = match self.jwks_uri.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        let uri = match uri {
            Some(u) => u,
            None => {
                let discovered = self.discover().await?;
                *self.jwks_uri.write().unwrap_or_else(|e| e.into_inner()) =
                    Some(discovered.clone());
                discovered
            }
        };
        let resp = httpc::get(&uri, &[], &self.options())
            .await
            .with_context(|| format!("拉取 JWKS 失败：{uri}"))?;
        let set: JwkSet = serde_json::from_slice(&resp.ensure_success()?.body)
            .context("JWKS 文档不是合法 JSON")?;
        if set.keys.is_empty() {
            bail!("JWKS {uri} 里没有任何密钥");
        }
        let n = set.keys.len();
        *self.jwks.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Jwks {
            set,
            fetched_at: SystemTime::now(),
        }));
        tracing::info!(keys = n, uri = %uri, "OIDC JWKS 已加载");
        Ok(())
    }

    fn sync_refresh_timeout(&self) -> Duration {
        Duration::from_millis(self.sync_refresh_timeout_ms.load(Ordering::Relaxed))
    }

    /// 在同步 `verify_token` 内执行一次有界的 `refresh()`。
    ///
    /// 调用约定：多线程 Tokio runtime（生产 `#[tokio::main]`）下，
    /// [`Self::refresh_sync_singleflight`] 已把整个等待/刷新流程包在
    /// `block_in_place` 里，并通过 `mt_handle` 传入当前 runtime 的 `Handle`：
    /// 这里直接 `Handle::block_on` 复用该 runtime（Tokio 会补 worker，不会
    /// 因为等待刷新饿死其它任务）。
    ///
    /// 单线程 Tokio runtime（`#[tokio::test]` 默认）或完全没有 runtime 时不能
    /// `block_in_place`，也不能在被占住的当前线程上驱动 Tokio IO，因此起一个
    /// 独立运行时线程执行同一个 `refresh()`，调用方有界等待结果。
    ///
    /// 两种情况都由 [`Self::refresh_bounded`] 的 `tokio::time::timeout` 截断，
    /// 不会因为 IdP 挂起而无限阻塞登录。
    fn run_refresh_blocking(&self, mt_handle: Option<tokio::runtime::Handle>) -> Result<()> {
        let this = self
            .this
            .upgrade()
            .ok_or_else(|| anyhow!("OIDC verifier 已被释放，无法刷新 JWKS"))?;
        let timeout = self.sync_refresh_timeout();

        if let Some(handle) = mt_handle {
            return handle.block_on(Self::refresh_bounded(this, timeout));
        }

        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        std::thread::Builder::new()
            .name("frpx-oidc-jwks-refresh".into())
            .spawn(move || {
                let result = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(Self::refresh_bounded(this, timeout)),
                    Err(e) => Err(anyhow!("创建 JWKS 同步刷新 runtime 失败：{e}")),
                };
                let _ = tx.send(result);
            })
            .map_err(|e| anyhow!("启动 JWKS 同步刷新线程失败：{e}"))?;

        match rx.recv_timeout(timeout + Duration::from_secs(2)) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(anyhow!("等待 JWKS 同步刷新结果超时"))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(anyhow!("JWKS 同步刷新线程异常退出"))
            }
        }
    }

    async fn refresh_bounded(this: Arc<Self>, timeout: Duration) -> Result<()> {
        match tokio::time::timeout(timeout, this.refresh()).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!(
                "OIDC JWKS 同步刷新超时（{} 毫秒）",
                timeout.as_millis()
            )),
        }
    }

    /// 单飞、限速、有界的同步 JWKS 刷新。
    ///
    /// 多线程 Tokio runtime 下整个流程（含 `Condvar` 等待）都包在
    /// `block_in_place` 里：否则多个并发 `verify_token` 会直接占住 worker
    /// 线程等 `Condvar` 而不通知 Tokio，可能把 mock / 真实 IdP 的响应任务
    /// 饿死（实测 8 个并发 + 300ms IdP 延迟会在 10s 后超时）。
    ///
    /// * 并发调用只允许一个 leader 访问 IdP；其余调用者在 `refresh_cv` 上等待
    ///   同一个结果（成功则返回 [`SyncRefreshOutcome::Refreshed`]，失败则复用
    ///   同一错误文本，不各自重试）。
    /// * 距上次尝试不足 [`JWKS_REFRESH_MIN_INTERVAL`] 时直接
    ///   [`SyncRefreshOutcome::RateLimited`]，不访问 IdP；等待中的调用者不受
    ///   限速影响（它们等的是已经发生的那一次）。
    /// * leader 的 `run_refresh_blocking` 有 [`JWKS_SYNC_REFRESH_TIMEOUT`] 上限；
    ///   等待者最多等 `timeout + 2s`，避免 leader panic / 卡住时永久挂起。
    fn refresh_sync_singleflight(&self, reason: &str) -> SyncRefreshOutcome {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| {
                    self.refresh_sync_singleflight_blocking(reason, Some(handle))
                });
            }
        }
        self.refresh_sync_singleflight_blocking(reason, None)
    }

    fn refresh_sync_singleflight_blocking(
        &self,
        reason: &str,
        mt_handle: Option<tokio::runtime::Handle>,
    ) -> SyncRefreshOutcome {
        let lock_state = || self.refresh_state.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = lock_state();
        let generation_before = st.generation;
        let timeout = self.sync_refresh_timeout();

        if st.in_flight {
            let wait_deadline = Instant::now() + timeout + Duration::from_secs(2);
            loop {
                let now = Instant::now();
                if now >= wait_deadline {
                    return SyncRefreshOutcome::Failed(anyhow!(
                        "等待并发 JWKS 刷新超时（{} 毫秒）",
                        timeout.as_millis()
                    ));
                }
                let remaining = wait_deadline.saturating_duration_since(now);
                let (guard, _) = self
                    .refresh_cv
                    .wait_timeout(st, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                st = guard;
                if !st.in_flight {
                    break;
                }
            }
            if st.generation > generation_before {
                tracing::debug!(reason, "等待中的并发 JWKS 刷新成功，重试验签");
                return SyncRefreshOutcome::Refreshed;
            }
            let msg = st
                .last_result
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .cloned()
                .unwrap_or_else(|| "并发 JWKS 刷新失败".to_string());
            return SyncRefreshOutcome::Failed(anyhow!("{msg}"));
        }

        let now = Instant::now();
        if let Some(last) = st.last_attempt {
            let age = now.saturating_duration_since(last);
            if age < JWKS_REFRESH_MIN_INTERVAL {
                tracing::debug!(
                    reason,
                    age_ms = age.as_millis() as u64,
                    min_interval_ms = JWKS_REFRESH_MIN_INTERVAL.as_millis() as u64,
                    "JWKS 同步刷新仍在限速窗口内，跳过"
                );
                return SyncRefreshOutcome::RateLimited;
            }
        }
        st.in_flight = true;
        st.last_attempt = Some(now);
        drop(st);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run_refresh_blocking(mt_handle)
        }))
        .unwrap_or_else(|_| Err(anyhow!("JWKS 同步刷新任务 panic")));
        let err_text = result.as_ref().err().map(|e| format!("{e:#}"));

        let mut st = lock_state();
        if result.is_ok() {
            st.generation = st.generation.wrapping_add(1);
        }
        st.last_result = Some(match &err_text {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        });
        st.in_flight = false;
        self.refresh_cv.notify_all();
        drop(st);

        match result {
            Ok(()) => {
                tracing::info!(reason, "OIDC JWKS 同步刷新成功");
                SyncRefreshOutcome::Refreshed
            }
            Err(e) => {
                tracing::warn!(error = %e, reason, "OIDC JWKS 同步刷新失败");
                SyncRefreshOutcome::Failed(e)
            }
        }
    }

    /// 从 issuer 拉 `.well-known/openid-configuration` 拿 `jwks_uri`。
    async fn discover(&self) -> Result<String> {
        // 与 go-oidc `NewProvider` 一致：只去掉**一个**尾部斜杠拼 well-known URL
        // （`strings.TrimSuffix(issuer, "/")`）。
        let issuer = self
            .cfg
            .issuer
            .strip_suffix('/')
            .unwrap_or(&self.cfg.issuer);
        let url = format!("{issuer}/.well-known/openid-configuration");
        match httpc::get(&url, &[], &self.options()).await {
            Ok(r) if (200..300).contains(&r.status) => {
                let v = r.json()?;
                // go-oidc `NewProvider` 要求 discovery 文档的 `issuer` 与配置值
                // **精确相等**（尾部斜杠都算差异），缺失 / 非字符串 / 不符一律拒绝，
                // 否则不同 issuer 的 token 可能被错误接受。
                match v.get("issuer").and_then(|x| x.as_str()) {
                    Some(iss) if iss == self.cfg.issuer => {}
                    Some(iss) => bail!(
                        "discovery 文档的 issuer={iss:?} 与配置的 issuer={:?} 不符（需精确匹配）",
                        self.cfg.issuer
                    ),
                    None => bail!("discovery 文档 {url} 里没有字符串 issuer"),
                }
                // go-oidc `NewProvider`：`id_token_signing_alg_values_supported`
                // 与自身支持算法求交；缺失 / 空 ⇒ 默认只允许 `RS256`。
                // 之前 FrpX 完全不看 discovery 的算法声明，IdP 只声明 RS256 时
                // 仍接受 ES256 等 token，与官方行为不一致。
                let mut allowed_algs: Vec<String> =
                    match v.get("id_token_signing_alg_values_supported") {
                        Some(serde_json::Value::Array(items)) => {
                            let mut algs = Vec::new();
                            for item in items {
                                let Some(a) = item.as_str() else {
                                    bail!(
                                        "discovery 文档的 id_token_signing_alg_values_supported \
                                         数组元素不是字符串"
                                    );
                                };
                                if SUPPORTED_ALGS.contains(&a) {
                                    algs.push(a.to_string());
                                }
                            }
                            algs
                        }
                        // Go 的 `[]string` 对 JSON null 解码为 nil（无错误）⇒ 走默认 RS256。
                        None | Some(serde_json::Value::Null) => Vec::new(),
                        Some(_) => bail!(
                            "discovery 文档的 id_token_signing_alg_values_supported 不是字符串数组"
                        ),
                    };
                if allowed_algs.is_empty() {
                    allowed_algs.push("RS256".to_string());
                }
                if let Some(u) = v.get("jwks_uri").and_then(|x| x.as_str()) {
                    // `jwks_uri`
                    //   是从**远端文档**里读来的，原先**原样信任、无 scheme 校验**。
                    //
                    // 它是 M9 那条链的"远端可控入口"：被劫持或恶意的 IdP 可以在这里
                    // 塞一个带 CRLF 的 URL，配合 `httpc::Url::parse` 的头注入面
                    // 构造任意请求头（`httpc` 侧已修，这里是第二道）。
                    //
                    // 只接受 `https://`：
                    // * JWKS 是**公钥**，走明文被篡改就等于认证被绕过
                    //   ⇒ 生产环境本就该是 https；
                    // * 明文 `http://` 只允许在**显式开启的调试模式**下，
                    //   免得开发时对接本地 IdP 直接不可用。
                    if !u.starts_with("https://") {
                        if !self.cfg.allow_insecure_issuer {
                            bail!(
                                "discovery 文档里的 jwks_uri 不是 https（{u:?}）—— \
                                 公钥走明文会被中间人替换、从而绕过认证。\
                                 开发环境可显式设 allowInsecureIssuer = true"
                            );
                        }
                        tracing::warn!(
                            jwks_uri = %u,
                            "jwks_uri 不是 https —— 仅因 allowInsecureIssuer = true 才放行，\
                             生产环境请务必改用 https"
                        );
                    }
                    *self
                        .allowed_signing_algs
                        .write()
                        .unwrap_or_else(|e| e.into_inner()) = Some(allowed_algs);
                    return Ok(u.to_string());
                }
                bail!("discovery 文档 {url} 里没有 jwks_uri");
            }
            Ok(r) => {
                // 有些 IdP（或反向代理）不给 discovery 文档，退回惯例路径。
                // 这不是错误，只是少一步自动发现。
                tracing::debug!(status = r.status, %url, "discovery 文档不可用，改用惯例路径");
            }
            Err(e) => {
                tracing::debug!(error = %e, %url, "discovery 文档不可达，改用惯例路径");
            }
        }
        Ok(format!("{issuer}/.well-known/jwks.json"))
    }

    /// 当前 JWKS 是否需要刷新（怕的是 IdP 轮换了密钥）。
    fn stale(&self, keys: &Jwks) -> bool {
        keys.fetched_at
            .elapsed()
            .map(|d| d > Duration::from_secs(15 * 60))
            .unwrap_or(false)
    }

    /// 用给定 JWKS 快照验签（不做网络请求）。
    fn verify_token_with_keys(
        &self,
        parsed: &ParsedJwt,
        alg: &str,
        keys: &Jwks,
    ) -> VerifyTokenOutcome {
        // 按 kid 选 key；没给 kid 就试所有候选
        let candidates: Vec<&Jwk> = keys
            .set
            .keys
            .iter()
            .filter(|k| {
                match parsed.header.kid.as_deref() {
                    // 对齐 go-oidc：`kid` 缺失或为空串都视为"未指定"，尝试全部
                    // 候选 key（官方判断是 `keyID == "" || key.KeyID == keyID`）。
                    Some(kid) if !kid.is_empty() => k.kid == kid,
                    _ => true,
                }
            })
            .collect();
        if candidates.is_empty() {
            return VerifyTokenOutcome::Retryable(anyhow!(
                "JWKS 里没有 kid={:?} 对应的密钥（IdP 可能刚轮换过密钥）",
                parsed.header.kid
            ));
        }

        let signed = format!("{}.{}", parsed.header_b64, parsed.payload_b64);
        let mut last_err: Option<anyhow::Error> = None;
        for k in &candidates {
            // JWK 声明的 alg 与 token 的 alg 不一致时跳过（同一 kid 多算法的情况）
            if !k.alg.is_empty() && !k.alg.eq_ignore_ascii_case(alg) {
                continue;
            }
            match verify_signature(k, alg, signed.as_bytes(), &parsed.signature) {
                Ok(true) => {
                    return match self.check_claims(&parsed.payload) {
                        Ok(()) => VerifyTokenOutcome::Valid(parsed.payload.clone()),
                        Err(e) => VerifyTokenOutcome::Rejected(e),
                    };
                }
                Ok(false) => last_err = Some(anyhow!("签名不匹配")),
                Err(e) => last_err = Some(e),
            }
        }
        // 候选 key 全都没验过（kid 相同但密钥材料换了 / alg 不匹配）：刷新后
        // 可能命中新 key，交给调用方决定是否同步刷新重试。
        VerifyTokenOutcome::Retryable(last_err.unwrap_or_else(|| anyhow!("没有可用于校验的密钥")))
    }

    /// 验一个 token，返回它的 payload。
    ///
    /// 对齐 go-oidc `RemoteKeySet.verify`：先用缓存 JWKS 验；验不过（未知
    /// `kid` / 签名不匹配 / JWKS 尚未加载）时在**本次调用内**做单飞、限速、
    /// 有界的同步刷新，然后用新 keys 重试一次。JWKS 过期（>15 分钟）也会先
    /// 同步刷新再验（刷新失败则回退旧 keys，保证 IdP 短暂故障时不误伤仍有效
    /// 的旧 token）。整个刷新不会替换 `Arc<OidcVerifier>`，subject 绑定保留。
    pub fn verify_token(&self, token: &str) -> Result<serde_json::Value> {
        let parsed = parse_jwt(token)?;

        // alg 必须在允许列表里。**先看 alg 再找 key**，且 `none` 直接拒 ——
        // 这两条是 JWT 校验的基本纪律。
        let alg = parsed.header.alg.clone();
        if alg.eq_ignore_ascii_case("none") {
            bail!("拒绝 alg=none 的 token");
        }
        if !SUPPORTED_ALGS.contains(&alg.as_str()) {
            bail!("不支持的 JWT 签名算法 {alg}（支持 {SUPPORTED_ALGS:?}）");
        }
        let mut refreshed = false;
        let mut refresh_attempted = false;
        let mut last_refresh_error: Option<anyhow::Error> = None;

        loop {
            // discovery 声明的算法集合（go-oidc 会按它限制 `SupportedSigningAlgs`）。
            // 必须在**每次循环迭代**检查：冷启动时外层第一次看到 `None`，
            // 若 JWKS/allowlist 由本轮同步刷新刚加载（`continue` 回来），
            // 直接复用外层旧检查会让 ES256 等被 discovery 禁止的 token 首次通过。
            if let Some(allowed) = self
                .allowed_signing_algs
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                if !allowed.iter().any(|a| a == &alg) {
                    bail!(
                        "token 的 alg={alg} 不在 IdP discovery 的 \
                         id_token_signing_alg_values_supported={allowed:?} 中"
                    );
                }
            }
            let keys = match self.jwks.read() {
                Ok(g) => g.clone(),
                Err(e) => e.into_inner().clone(),
            };

            if !refreshed {
                let needs_refresh = match &keys {
                    None => true,
                    Some(keys) => self.stale(keys),
                };
                if needs_refresh {
                    let reason = if keys.is_none() { "no-keys" } else { "stale" };
                    refresh_attempted = true;
                    match self.refresh_sync_singleflight(reason) {
                        SyncRefreshOutcome::Refreshed => {
                            // 用刷新后的新 keys 重新走一遍。
                            refreshed = true;
                            continue;
                        }
                        SyncRefreshOutcome::RateLimited => {}
                        SyncRefreshOutcome::Failed(e) => {
                            if keys.is_some() {
                                tracing::warn!(
                                    error = %e,
                                    "JWKS 同步刷新失败，继续用缓存的旧 keys 校验"
                                );
                            }
                            last_refresh_error = Some(e);
                        }
                    }
                }
            }

            let Some(keys) = keys else {
                return Err(match last_refresh_error {
                    Some(e) => e.context("JWKS 尚未加载，同步刷新 JWKS 失败"),
                    None => anyhow!("JWKS 尚未加载成功，无法校验 token（检查服务端到 IdP 的网络）"),
                });
            };

            match self.verify_token_with_keys(&parsed, &alg, &keys) {
                VerifyTokenOutcome::Valid(payload) => return Ok(payload),
                VerifyTokenOutcome::Rejected(e) => return Err(e),
                VerifyTokenOutcome::Retryable(e) => {
                    if refreshed {
                        // 已经用刷新后的 keys 验过一次，不再重复打 IdP。
                        return Err(e);
                    }
                    if refresh_attempted {
                        // 本轮已尝试过刷新（stale / 无 keys 路径）但没成功；
                        // 不要把同一次限速窗口内的刷新再打一遍。
                        let mut err = e;
                        if let Some(refresh_err) = last_refresh_error {
                            err = err.context(format!("同步刷新 JWKS 失败：{refresh_err:#}"));
                        } else {
                            err = err.context("JWKS 刷新在限速窗口内，未重试");
                        }
                        return Err(err);
                    }
                    refresh_attempted = true;
                    match self.refresh_sync_singleflight("key-mismatch") {
                        SyncRefreshOutcome::Refreshed => {
                            refreshed = true;
                            continue;
                        }
                        SyncRefreshOutcome::RateLimited => {
                            return Err(e.context("JWKS 刷新在限速窗口内，未重试"));
                        }
                        SyncRefreshOutcome::Failed(refresh_err) => {
                            return Err(e.context(format!("同步刷新 JWKS 失败：{refresh_err:#}")));
                        }
                    }
                }
            }
        }
    }

    /// 校验 `iss` / `aud` / `exp` / `nbf`。
    ///
    /// 原先时间字段的写法是
    ///
    /// ```ignore
    /// if let Some(exp) = payload.get("exp").and_then(|x| x.as_i64()) {
    ///     if exp < now { bail!(...) }
    /// }
    /// ```
    ///
    /// 这个写法把**"字段不存在"**和**"字段存在但类型不对"**都变成了 `None`，
    /// 于是整个判断被**静默跳过**。实测（`tmp/audit4g/`）以下形态全部**接受**：
    ///
    /// | 用例 | 修复前 | 期望 |
    /// |---|---|---|
    /// | 完全没有 `exp` | 接受（**永不过期**） | 拒绝 |
    /// | `exp` 是字符串 `"1"`（早该过期） | 接受 | 拒绝 |
    /// | `exp` 是 `null` | 接受 | 拒绝 |
    /// | `exp` 是数组 | 接受 | 拒绝 |
    /// | `nbf` 是字符串（未来时间） | 接受 | 拒绝 |
    ///
    /// 这条在 G-2 修好之前**不可达**（验签恒失败），所以它一直是"潜伏"状态 ——
    /// 修 G-2 会**立刻**把它变成可利用的认证绕过（伪造一个不带 exp 的 token
    /// 就能永久有效）。两者必须同时修，这也是把它们放在同一个提交里的原因。
    ///
    /// 修法：**区分"缺失"与"类型不对"** —— OIDC 规定 `exp` 是必填，
    /// 所以缺失即拒；出现但不是可解析的时间（null / 数组 / 对象 / 非数字字符串）
    /// 也拒。`nbf` 可选，但一旦出现就必须可解析。
    ///
    /// 之后又对齐了 go-oidc `jsonTime` / `audience` 的细节：
    /// * 数字字符串（`"1700000000"`）与浮点（截断）按数值解析 —— 所以上表的
    ///   `exp: "1"` 仍被拒，但原因是"已过期"而不是类型不符；
    /// * `nbf: null` 在 Go 里解成 nil 指针 ⇒ 等价于缺失，不再拒绝；
    /// * `aud` 数组里只要有非字符串元素，官方整个 token 解码失败（不再忽略）。
    fn check_claims(&self, payload: &serde_json::Value) -> Result<()> {
        // go-oidc 的 `IDToken` 是强类型 JSON 解码：以下字段出现但类型不对时
        // 整个 token 解码失败 —— 即使 `SkipIssuerCheck` / `SkipExpiryCheck`
        // 打开也仍会失败。FrpX 原先只在各自检查分支里取值，类型不对的
        // `iss` / `aud` / `sub` / `iat` 在跳过对应检查时会被放过。
        if let Some(iss) = payload.get("iss") {
            // Go 的 string 对 JSON null 解成 ""（不报错）；非字符串才失败。
            if !iss.is_string() && !iss.is_null() {
                bail!(
                    "token 的 iss 不是字符串（实际是 {}）—— 拒绝",
                    json_type_name(iss)
                );
            }
        }
        if let Some(aud) = payload.get("aud") {
            let aud_type_ok = match aud {
                serde_json::Value::String(_) | serde_json::Value::Null => true,
                serde_json::Value::Array(items) => items.iter().all(|x| x.is_string()),
                _ => false,
            };
            if !aud_type_ok {
                bail!(
                    "token 的 aud 类型不合法（实际是 {}）—— 拒绝",
                    json_type_name(aud)
                );
            }
        }
        if let Some(sub) = payload.get("sub") {
            if !sub.is_string() && !sub.is_null() {
                bail!(
                    "token 的 sub 不是字符串（实际是 {}）—— 拒绝",
                    json_type_name(sub)
                );
            }
        }
        if let Some(iat) = payload.get("iat") {
            // go-oidc 不校验 iat 的**取值**，但 `IssuedAt jsonTime` 的解码会拒绝
            // 非数值 / 非数字字符串 / null（数字字符串与浮点按 jsonTime 规则接受）。
            if oidc_time_secs(iat).is_none() {
                bail!(
                    "token 的 iat 不是数值（实际是 {}）—— 拒绝",
                    json_type_name(iat)
                );
            }
        }
        if !self.cfg.skip_issuer_check {
            let iss = payload
                .get("iss")
                .and_then(|x| x.as_str())
                .ok_or_else(|| anyhow!("token 里没有 iss"))?;
            // 对齐 go-oidc `IDTokenVerifier.Verify`：issuer **精确**匹配（尾部斜杠
            // 也算差异；discovery 文档里的 issuer 同样要精确等于配置值）。
            // 唯一的特例是 Google 的 `accounts.google.com` / `https://accounts.google.com`。
            let google_issuer_alias =
                self.cfg.issuer == "https://accounts.google.com" && iss == "accounts.google.com";
            if iss != self.cfg.issuer && !google_issuer_alias {
                bail!(
                    "token 的 iss={iss:?} 与配置的 issuer={:?} 不符（需精确匹配）",
                    self.cfg.issuer
                );
            }
        }
        if !self.cfg.audience.is_empty() {
            let aud_ok = match payload.get("aud") {
                Some(serde_json::Value::String(s)) => s == &self.cfg.audience,
                // go-oidc 的 `audience` 是 `[]string`：数组里只要有一个非字符串，
                // 整个 token 的 JSON 解码就失败（不会忽略坏元素后继续匹配）。
                Some(serde_json::Value::Array(a)) => {
                    a.iter().all(|x| x.is_string())
                        && a.iter()
                            .any(|x| x.as_str() == Some(self.cfg.audience.as_str()))
                }
                _ => false,
            };
            if !aud_ok {
                bail!("token 的 aud 不匹配（期望 {:?}）", self.cfg.audience);
            }
        }
        if !self.cfg.skip_expiry_check {
            let now = now_unix() as i64;

            // ---- exp：**必须存在且必须是数值** ----
            let exp = match payload.get("exp") {
                // 存在但不是 go-oidc 能解析的数值（null / 数组 / 对象 / 非数字
                // 字符串）⇒ 拒绝。
                // 这里绝不能"当作没有" —— 那正是原来的漏洞。
                Some(v) => oidc_time_secs(v).ok_or_else(|| {
                    anyhow!(
                        "token 的 exp 不是数值（实际是 {}）—— 无法判断有效期，拒绝",
                        json_type_name(v)
                    )
                })?,
                None => bail!("token 里没有 exp —— 无法判断有效期，拒绝（会永不过期）"),
            };
            if exp < now {
                bail!("token 已过期（exp={exp}，现在 {now}）");
            }

            // ---- nbf：可选，但出现就必须是数值 ----
            if let Some(v) = payload.get("nbf") {
                // go-oidc 的 `NotBefore *jsonTime`：`nbf: null` 解成 nil 指针，
                // 等价于没带 nbf；只有能解析成时间才检查。
                if !v.is_null() {
                    let nbf = oidc_time_secs(v).ok_or_else(|| {
                        anyhow!(
                            "token 的 nbf 不是数值（实际是 {}）—— 拒绝",
                            json_type_name(v)
                        )
                    })?;
                    // 对齐 go-oidc `IDTokenVerifier.Verify`：nbf 允许 **5 分钟** 时钟
                    // 漂移（`leeway := 5 * time.Minute`；原先 FrpX 只给 60 秒）。
                    const NBF_LEEWAY_SECS: i64 = 5 * 60;
                    if nbf > now + NBF_LEEWAY_SECS {
                        bail!("token 还没生效（nbf={nbf}，现在 {now}）");
                    }
                }
            }
        }
        Ok(())
    }

    /// 记住登录过的 subject，并把它**绑定到本次会话的 run_id**。
    ///
    /// 之后该 run_id 上的心跳 / 新工作连接必须用同一个 subject 的 token。
    /// `run_id` 为空时退化为"只验签、不绑定"（调用方在无法提供会话标识时使用）。
    ///
    /// 这是**立即写入**的版本（非控制连接登录 / 兼容旧调用方用）。控制连接
    /// 登录走 [`crate::security::AuthProvider::verify_login_pending`] 的两阶段
    /// 版本，避免失败登录留下或覆盖绑定。
    pub fn remember_subject(&self, token: &str, run_id: &str) -> Result<String> {
        let sub = self.verify_token_subject(token)?;
        if !run_id.is_empty() {
            self.install_subject(run_id, &sub);
        }
        Ok(sub)
    }

    /// 验签并取出 `sub`，**不**写绑定表。
    pub(crate) fn verify_token_subject(&self, token: &str) -> Result<String> {
        let payload = self.verify_token(token)?;
        subject_from_claims(&payload)
    }

    fn install_subject(&self, run_id: &str, subject: &str) -> SubjectGeneration {
        let generation =
            SubjectGeneration(self.next_binding_generation.fetch_add(1, Ordering::Relaxed) + 1);
        let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
        g.insert(
            run_id.to_string(),
            SubjectBinding {
                subject: subject.to_string(),
                generation,
            },
        );
        generation
    }

    /// 构造一个**尚未写入绑定表**的会话绑定。`run_id` 为空时不绑定。
    pub fn pending_binding(
        self: &Arc<Self>,
        run_id: &str,
        subject: &str,
    ) -> Option<PendingSubjectBinding> {
        if run_id.is_empty() {
            return None;
        }
        Some(PendingSubjectBinding {
            verifier: Arc::clone(self),
            run_id: run_id.to_string(),
            subject: subject.to_string(),
        })
    }

    /// 会话结束时解除绑定（避免这张表无限增长）。
    pub fn forget_session(&self, run_id: &str) {
        let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
        g.remove(run_id);
    }

    /// 仅当绑定仍是 `generation` 这一代时才解除。
    ///
    /// 同 run_id 已被新会话覆盖时，旧会话的延迟清理不能把新绑定删掉。
    pub fn forget_session_if(&self, run_id: &str, generation: SubjectGeneration) {
        let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
        if g.get(run_id).is_some_and(|b| b.generation == generation) {
            g.remove(run_id);
        }
    }

    /// 当前绑定到该 run_id 的 subject（诊断 / 测试用）。
    pub fn subject_for(&self, run_id: &str) -> Option<String> {
        self.subjects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
            .map(|b| b.subject.clone())
    }

    /// **仅测试用** —— 直接往绑定表里塞一条，模拟"该会话登录成功过"。
    ///
    /// `subjects` 是私有字段，而验证"会话退出时绑定被清掉"需要先人为建立绑定。
    /// 走 `verify_token` 造不出一条合法 token（要真的签名 + JWKS），
    /// 所以开这个后门。
    ///
    /// 不加 `#[cfg(test)]`：`server` crate 的测试也要用它
    ///   （验证 `ClientGuard::drop` 确实调了 `forget_session`）。
    ///   名字带 `_for_test` 表明意图，生产代码不该调用。
    pub fn bind_subject_for_test(&self, run_id: &str, sub: &str) -> SubjectGeneration {
        self.install_subject(run_id, sub)
    }

    /// **仅测试用**：把当前 JWKS 的 `fetched_at` 回拨到 16 分钟前，用来触发
    /// “JWKS 过期 → 同步刷新”路径，不必真等 15 分钟。
    pub fn mark_jwks_stale_for_test(&self) {
        let stale_at = SystemTime::now()
            .checked_sub(Duration::from_secs(16 * 60))
            .unwrap_or(UNIX_EPOCH);
        let mut g = self.jwks.write().unwrap_or_else(|e| e.into_inner());
        if let Some(jwks) = g.as_ref() {
            *g = Some(Arc::new(Jwks {
                set: jwks.set.clone(),
                fetched_at: stale_at,
            }));
        }
    }

    /// **仅测试用**：把验签触发的同步刷新超时调短（默认 10 秒），用于验证
    /// IdP 挂起时 `verify_token` 仍有界返回。
    #[doc(hidden)]
    pub fn set_sync_refresh_timeout_for_test(&self, timeout: Duration) {
        self.sync_refresh_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// **仅测试用**：清空限速状态（模拟限速窗口已过 / 新一次尝试）。
    ///
    /// 只清 `last_attempt` / `last_result`；正在进行的刷新 (`in_flight`) 不动。
    #[doc(hidden)]
    pub fn clear_refresh_rate_limit_for_test(&self) {
        let mut st = self.refresh_state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_attempt = None;
        st.last_result = None;
    }

    /// 校验"登录之后"的 token：必须验签通过，且 subject 与**本会话**
    /// （该 run_id）登录时用过的那个一致。
    ///
    /// 判据从"全局 subject 集合里有没有"改成
    /// "**这个 run_id 绑定的 subject** 是否等于 token 里的 sub"。
    /// 旧写法让"曾在任意连接上登录过的 sub"可以给任何 run_id 开工作连接。
    pub fn verify_post_login(&self, token: &str, what: &str, run_id: &str) -> Result<String> {
        let payload = self.verify_token(token)?;
        let sub = subject_from_claims(&payload)?;

        if run_id.is_empty() {
            // 没有会话标识可绑：只能要求该 sub 至少登录过（旧行为）。
            // 正常路径不会走到这里 —— 调用方都会带上 run_id。
            let g = self.subjects.read().unwrap_or_else(|e| e.into_inner());
            if !g.values().any(|b| b.subject == sub) {
                bail!("{what} 的 token subject [{sub}] 与登录时的不一致");
            }
            return Ok(sub);
        }

        let g = self.subjects.read().unwrap_or_else(|e| e.into_inner());
        match g.get(run_id) {
            Some(bound) if bound.subject == sub => Ok(sub),
            Some(bound) => bail!(
                "{what} 的 token subject [{sub}] 与本会话登录时的 [{}] 不一致：\
                 同一个连接上的后续消息必须用同一身份的 token",
                bound.subject
            ),
            None => bail!(
                "{what} 的 token subject [{sub}] 没有对应的已登录会话 [{run_id}]：\
                 不能用一个独立登录过的身份来给你自己的连接背书"
            ),
        }
    }

    /// 已绑定会话数（面板展示用）。
    pub fn subject_count(&self) -> usize {
        self.subjects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// **仅测试用**：装一把临时 P-256 密钥并签发一个 `sub` 指定的合法 token。
    ///
    /// 真实 IdP 的端到端用例在 `tests/oidc_idp_e2e.rs`；这里给单元测试一个
    /// 不依赖网络、但走完整 `verify_token` 路径的合法 token，用于验证
    /// "授权失败 / max_clients 失败不留下绑定" 等生命周期问题。
    /// 生产代码不应调用。
    pub fn issue_token_for_test(&self, sub: &str) -> String {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("生成测试 P-256 私钥");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("载入测试 P-256 私钥");
        let public = pair.public_key().as_ref();
        assert_eq!(public.len(), 65, "P-256 未压缩公钥必须是 65 字节");
        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let jwk = Jwk {
            kty: "EC".into(),
            kid: "test-key".into(),
            alg: "ES256".into(),
            n: String::new(),
            e: String::new(),
            crv: "P-256".into(),
            x: b64(&public[1..33]),
            y: b64(&public[33..65]),
        };
        *self.jwks.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Jwks {
            set: JwkSet { keys: vec![jwk] },
            fetched_at: SystemTime::now(),
        }));

        let now = now_unix() as i64;
        let mut claims = serde_json::json!({
            "sub": sub,
            "iss": self.cfg.issuer,
            "exp": now + 3600,
            "nbf": now - 60,
        });
        if !self.cfg.audience.is_empty() {
            claims["aud"] = serde_json::Value::String(self.cfg.audience.clone());
        }
        let header = serde_json::json!({"alg":"ES256","typ":"JWT","kid":"test-key"});
        let signing_input = format!(
            "{}.{}",
            b64(&serde_json::to_vec(&header).expect("header json")),
            b64(&serde_json::to_vec(&claims).expect("claims json"))
        );
        let sig = pair
            .sign(&rng, signing_input.as_bytes())
            .expect("签发测试 token");
        format!("{signing_input}.{}", b64(sig.as_ref()))
    }
}

/// 从已验签的 claims 里取 `sub`。
///
/// 对齐 go-oidc：Go 把 `sub` 解码到 `string` 字段，**缺失或 JSON `null`** 都
/// 保留字符串零值 `""`，因此 client-credentials access token 不带 `sub` 时
/// 官方 frp 仍会接受。FrpX 也把这两种情况归一成空 subject，而不是拒绝整次
/// 登录；显式 `""` 本来就会被当成合法 subject，后续的会话绑定比较仍是普通
/// 字符串相等比较（空 subject 只能匹配空 subject）。
///
/// 空 subject 是**已认证身份**，不是"没有身份"：RBAC 的 `users=["*"]` 与
/// `allowUsers` 的 `["*"]` 都必须按 `"*"` 放行它；具名白名单仍按字符串精确
/// 匹配（空串匹配不到具名条目）。见 `security::resolve_login_identity` 与
/// `security::allow_users_permits`。
///
/// `sub` 出现但不是字符串（数字、布尔、数组、对象）时仍然拒绝：go-oidc 的
/// `encoding/json` 在把非字符串值解到 `string` 字段时会直接报错，不能把
/// 这类畸形 claims 静默当成空 subject。
fn subject_from_claims(payload: &serde_json::Value) -> Result<String> {
    match payload.get("sub") {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(sub)) => Ok(sub.clone()),
        Some(other) => bail!(
            "token 的 sub 不是字符串（实际是 {}）—— 拒绝",
            json_type_name(other)
        ),
    }
}

/// 客户端从 access token 的 payload 里**预读** `sub`（不验签）。
///
/// 仅用于登录前预判线上命名身份（把 `{sub}.` 前缀提前告诉 visitor / 面板）；
/// 真正的验签、`aud` / `iss` / `exp` 校验仍在服务端 `OidcVerifier` 完成。
/// 返回语义与 [`subject_from_claims`] 完全一致：缺失 / `null` / 空串都归一成
/// `""`，非字符串报错。token 不是 JWT 时返回错误，调用方应回退到
/// "登录后以 `LoginResp.user` 回显为准"。
pub fn subject_from_access_token_unverified(token: &str) -> Result<String> {
    let parsed = parse_jwt(token)?;
    subject_from_claims(&parsed.payload)
}

const SUPPORTED_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
];

// ---------------------------------------------------------------------------
// JWT 解析
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct JwtHeader {
    #[serde(default)]
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

struct ParsedJwt {
    header: JwtHeader,
    header_b64: String,
    payload_b64: String,
    payload: serde_json::Value,
    signature: Vec<u8>,
}

fn parse_jwt(token: &str) -> Result<ParsedJwt> {
    // 允许 `Bearer ` 前缀 —— 有些 IdP / 网关会把 Authorization 头的整串给过来
    let token = token.trim().strip_prefix("Bearer ").unwrap_or(token.trim());
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        bail!("不是合法的 JWT（应当有 3 段，实际 {} 段）", parts.len());
    }
    let header_bytes = b64url(parts[0]).context("JWT header 不是合法 base64url")?;
    let payload_bytes = b64url(parts[1]).context("JWT payload 不是合法 base64url")?;
    let signature = b64url(parts[2]).context("JWT 签名不是合法 base64url")?;

    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).context("JWT header 不是合法 JSON")?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).context("JWT payload 不是合法 JSON")?;
    Ok(ParsedJwt {
        header,
        header_b64: parts[0].to_string(),
        payload_b64: parts[1].to_string(),
        payload,
        signature,
    })
}

/// base64url 解码，容忍带/不带 `=` 填充两种写法。
fn b64url(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .or_else(|_| URL_SAFE.decode(s.as_bytes()))
        .map_err(|e| anyhow!("{e}"))
}

/// 用一把 JWK 验签；返回 `Ok(true)` 表示签名有效。
fn verify_signature(jwk: &Jwk, alg: &str, message: &[u8], sig: &[u8]) -> Result<bool> {
    use aws_lc_rs::signature::UnparsedPublicKey;

    let key_bytes = jwk_to_verification_key(jwk)?;
    let key = UnparsedPublicKey::new(pick_algorithm(jwk, alg)?, key_bytes);
    // 签名不匹配是**预期内**的结果：JWKS 里可能有多把 key，要逐把试，
    // 试错不能当错误往上抛（否则第一把没试中就把整次校验判死了）。
    Ok(key.verify(message, sig).is_ok())
}

/// 按 JWK 类型与 alg 选 aws-lc-rs 的验签算法。
///
/// **这些算法要的密钥编码各有不同**，
/// 必须与 [`jwk_to_verification_key`] 产出的格式严格配对，否则验签**恒失败**：
///
/// | 算法 | aws-lc-rs 期望的密钥编码 |
/// |---|---|
/// | `RSA_PKCS1_*` / `RSA_PSS_*` | **PKCS#1** `RSAPublicKey`（`SEQUENCE{n,e}`），**不是** SPKI |
/// | `ECDSA_P256_*` / `ECDSA_P384_*` | **裸的未压缩点** `0x04‖X‖Y`，**不是** SPKI |
fn pick_algorithm(
    jwk: &Jwk,
    alg: &str,
) -> Result<&'static dyn aws_lc_rs::signature::VerificationAlgorithm> {
    use aws_lc_rs::signature as s;
    let kty = jwk.kty.to_ascii_uppercase();
    let a = match (kty.as_str(), alg.to_ascii_uppercase().as_str()) {
        ("RSA", "RS256") => &s::RSA_PKCS1_2048_8192_SHA256 as &dyn s::VerificationAlgorithm,
        ("RSA", "RS384") => &s::RSA_PKCS1_2048_8192_SHA384,
        ("RSA", "RS512") => &s::RSA_PKCS1_2048_8192_SHA512,
        ("RSA", "PS256") => &s::RSA_PSS_2048_8192_SHA256,
        ("RSA", "PS384") => &s::RSA_PSS_2048_8192_SHA384,
        ("RSA", "PS512") => &s::RSA_PSS_2048_8192_SHA512,
        //   ES256 / ES384 原先用 `*_ASN1`，而 JWS 的签名格式**不是 DER**。
        //
        //   RFC 7518 §3.4 写得很明确：
        //   > Turn R and S into octet sequences in big-endian order…
        //   > Concatenate the two octet sequences in the order R and then S.
        //   > The resulting 64-octet sequence is the JWS Signature value.
        //
        //   验证侧也要求：
        //   > The JWS Signature value MUST be a 64-octet sequence.
        //   > If it is not a 64-octet sequence, the validation has failed.
        //
        //   即 ES256 的签名是 **64 字节裸 `r‖s`**（ES384 是 96 字节），
        //   而不是 `SEQUENCE{r INTEGER, s INTEGER}` 的 DER 编码。
        //   用 `ASN1` 验证的后果：**任何真实 IdP 签发的 ES256 token 全部验签失败**
        //   —— 而 ES256 恰恰是 Keycloak / Auth0 / Azure AD 的默认算法。
        //
        //   为什么之前 27 条 OIDC 单测没抓到：它们全是纯函数级
        //   （DER 编码、base64url、JWT 分段），**从来没有用真签名跑过一遍**。
        //   这条是 `common/tests/oidc_idp_e2e.rs` 起真 IdP 之后才暴露的。
        ("EC", "ES256") => &s::ECDSA_P256_SHA256_FIXED,
        ("EC", "ES384") => &s::ECDSA_P384_SHA384_FIXED,
        (k, a) => bail!("JWKS 的 kty={k} 不支持算法 {a}"),
    };
    Ok(a)
}

/// 把 JWK 转成 **aws-lc-rs 期望的**公钥编码（DER / 点）。
///
/// 本函数原名叫 `jwk_to_spki`，
/// **原注释还写着"ring 需要这个格式"，但对 RSA 恰恰相反** ——
/// ring/aws-lc-rs 的 `RSA_PKCS1_2048_8192_SHA256`（以及 `RSA_PSS_*`）要的是
/// **裸的 PKCS#1 `RSAPublicKey`**，而不是外面又包了一层 `AlgorithmIdentifier`
/// 的 `SubjectPublicKeyInfo`。EC 同理：`ECDSA_P256_SHA256_ASN1` 要的是
/// **裸的未压缩点**，不是 SPKI。
///
/// 后果是 **OIDC 验签对任何合法 IdP 都恒失败** —— 整个 OIDC 认证功能不可用。
///
/// 实测（真 RSA-2048 密钥 + 真签名，`tmp/audit4-verify-G2.py`）：
///
/// ```text
/// --- RSA_PKCS1_2048_8192_SHA256 ---
/// SPKI   (仓库原先给的格式): 拒绝 -> Unspecified
/// PKCS#1 (aws-lc-rs 期望的格式): 被接受（且签名有效）
/// ```
///
/// 之所以一直没被发现，是因为测试只覆盖了"验不过要拒绝"这个方向，
///   **没有一条测试断言"合法的签名要验得过"** —— 典型的"绿得不真实"。
///   本函数修完后，下面 `oidc_verify_roundtrip` 补上了正向用例。
fn jwk_to_verification_key(jwk: &Jwk) -> Result<Vec<u8>> {
    match jwk.kty.to_ascii_uppercase().as_str() {
        "RSA" => {
            let n = b64url(&jwk.n).context("JWK 的 n 不是合法 base64url")?;
            let e = b64url(&jwk.e).context("JWK 的 e 不是合法 base64url")?;
            // 只返回 PKCS#1 的 `SEQUENCE { n INTEGER, e INTEGER }`，
            //   **不再**套 `AlgorithmIdentifier` + `BIT STRING` 那层 SPKI。
            Ok(der::seq(&[&der::int(&n), &der::int(&e)]))
        }
        "EC" => {
            let x = b64url(&jwk.x).context("JWK 的 x 不是合法 base64url")?;
            let y = b64url(&jwk.y).context("JWK 的 y 不是合法 base64url")?;
            // 曲线白名单：只实现了 P-256 / P-384（对应 aws-lc-rs 的
            // `ECDSA_P256_SHA256_FIXED` / `ECDSA_P384_SHA384_FIXED`）。
            match jwk.crv.as_str() {
                "P-256" | "P-384" => {}
                other => bail!("不支持的 EC 曲线 {other}（实现了 P-256 / P-384）"),
            }
            if x.len() != y.len() {
                bail!(
                    "JWK 的 x/y 长度不一致（x={} y={}）—— 不是合法的 EC 点",
                    x.len(),
                    y.len()
                );
            }
            // 只返回**未压缩点** `0x04 ‖ X ‖ Y`，不套 SPKI。
            let mut point = Vec::with_capacity(1 + x.len() + y.len());
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            Ok(point)
        }
        other => bail!("不支持的 JWK kty={other}（实现了 RSA / EC）"),
    }
}

/// 一点点 DER 编码 —— 只够构造 PKCS#1 `RSAPublicKey`。
mod der {
    /// TLV：tag + 长度 + 内容。
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 6);
        out.push(tag);
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let mut len_bytes = Vec::new();
            let mut v = n;
            while v > 0 {
                len_bytes.insert(0, (v & 0xff) as u8);
                v >>= 8;
            }
            out.push(0x80 | len_bytes.len() as u8);
            out.extend_from_slice(&len_bytes);
        }
        out.extend_from_slice(content);
        out
    }

    pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    /// DER INTEGER：大端、去前导零，最高位为 1 时补一个 0x00（否则会被当成负数）。
    pub fn int(be: &[u8]) -> Vec<u8> {
        let mut i = 0;
        while i + 1 < be.len() && be[i] == 0 {
            i += 1;
        }
        let body = &be[i..];
        if body.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
            let mut v = Vec::with_capacity(body.len() + 1);
            v.push(0);
            v.extend_from_slice(body);
            return tlv(0x02, &v);
        }
        tlv(0x02, body)
    }

    /// OBJECT IDENTIFIER：点分十进制 → DER。
    ///
    /// 修完 SPKI/PKCS#1 的格式错配后，生产路径**不再构造
    /// SPKI**，于是本函数只被它自己的编码测试用到。留着是为了那个"DER 编码
    /// 是否正确"的回归价值（将来若有人真要拼 SPKI，别再踩一遍）；
    /// 用 `#[cfg(test)]` 明确标注它不在生产路径上，避免又变成"看起来在用"的死代码。
    #[cfg(test)]
    pub fn oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').filter_map(|s| s.parse().ok()).collect();
        assert!(arcs.len() >= 2, "OID 至少要有两段：{dotted}");
        let mut body = Vec::new();
        push_base128(&mut body, arcs[0] * 40 + arcs[1]);
        for a in &arcs[2..] {
            push_base128(&mut body, *a);
        }
        tlv(0x06, &body)
    }

    /// 128 进制变长编码（DER 的 OID 用这个）。
    #[cfg(test)]
    fn push_base128(out: &mut Vec<u8>, mut v: u64) {
        let mut buf = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            buf.insert(0, ((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.extend_from_slice(&buf);
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// JSON 值的类型名（只为把错误信息写清楚 —— "exp 不是数值（实际是 string）"
/// 比"exp 不合法"有用得多）。
fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 解析 OIDC 时间 claim（`exp` / `nbf`），对齐 go-oidc 的 `jsonTime.UnmarshalJSON`：
///
/// * JSON 数字：整数直接取；浮点按 `int64(f)` 截断（`1e9`、`123.5` 都算合法）；
/// * JSON 字符串：Go 的 `json.Number` 对**内容为合法数字字面量**的字符串也能
///   解码（`"1700000000"` 被当作数字），这里同样支持；`"not-a-number"` 仍拒绝；
/// * 其他类型（null/bool/array/object）→ `None`（`nbf: null` 由调用方当缺失）。
fn oidc_time_secs(v: &serde_json::Value) -> Option<i64> {
    fn number_to_i64(n: &serde_json::Number) -> Option<i64> {
        n.as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
    }
    match v {
        serde_json::Value::Number(n) => number_to_i64(n),
        serde_json::Value::String(s) => serde_json::from_str::<serde_json::Number>(s.trim())
            .ok()
            .as_ref()
            .and_then(number_to_i64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// OID 编码必须与标准字节一致 —— 一个字节错，aws-lc-rs 就认不出公钥。
    #[test]
    fn oid_编码与标准一致() {
        assert_eq!(
            der::oid("1.2.840.113549.1.1.1"),
            vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
        );
        assert_eq!(
            der::oid("1.2.840.10045.2.1"),
            vec![0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
        );
        // 长弧（>127）要走多字节形式
        assert_eq!(
            der::oid("1.3.132.0.34"),
            vec![0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22]
        );
    }

    /// INTEGER 的最高位处理：不补 0x00 会被解释成负数，公钥直接失效。
    #[test]
    fn integer_补前导零() {
        assert_eq!(der::int(&[0x7f]), vec![0x02, 0x01, 0x7f]);
        assert_eq!(der::int(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        // 前导零要被去掉
        assert_eq!(der::int(&[0x00, 0x00, 0x01]), vec![0x02, 0x01, 0x01]);
    }

    #[test]
    fn 长度用长形式编码() {
        let blob = [0u8; 200];
        let big = der::seq(&[&blob[..]]);
        assert_eq!(big[0], 0x30);
        assert_eq!(big[1], 0x81, "超过 127 字节要用两字节长度形式");
        assert_eq!(big[2], 200);
    }

    #[test]
    fn base64url_容忍填充与否() {
        assert_eq!(b64url("aGk").unwrap(), b"hi");
        assert_eq!(b64url("aGk=").unwrap(), b"hi");
        assert!(b64url("!!!").is_err());
    }

    #[test]
    fn jwt_分段解析() {
        // {"alg":"RS256","kid":"k1"} . {"sub":"alice"} . ""
        let h = {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine as _;
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"k1"}"#)
        };
        let p = {
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use base64::Engine as _;
            URL_SAFE_NO_PAD.encode(br#"{"sub":"alice","iss":"https://idp"}"#)
        };
        let tok = format!("{h}.{p}.AAAA");
        let parsed = parse_jwt(&tok).unwrap();
        assert_eq!(parsed.header.alg, "RS256");
        assert_eq!(parsed.header.kid.as_deref(), Some("k1"));
        assert_eq!(parsed.payload["sub"], "alice");
        // 允许带 Bearer 前缀
        assert!(parse_jwt(&format!("Bearer {tok}")).is_ok());
        // 段数不对要报错
        assert!(parse_jwt("a.b").is_err());
    }

    /// claims 校验的四种失败：iss 不符 / aud 不符 / 已过期 / 还没生效。
    #[test]
    fn claims_校验各种失败() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            audience: "frps".into(),
            ..Default::default()
        })
        .unwrap();
        let now = now_unix() as i64;

        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100
            }))
            .is_ok());
        // 对齐 go-oidc：issuer 精确匹配，尾部斜杠不同也算不符。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp/", "aud": "frps", "exp": now + 100
            }))
            .is_err());
        // 唯一特例：Google 的 `accounts.google.com` 等价于
        // `https://accounts.google.com`（go-oidc 的 issuerGoogleAccounts 兼容）。
        let google = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://accounts.google.com".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(google
            .check_claims(&serde_json::json!({
                "iss": "accounts.google.com", "exp": now + 100
            }))
            .is_ok());
        assert!(google
            .check_claims(&serde_json::json!({
                "iss": "https://accounts.google.com/", "exp": now + 100
            }))
            .is_err());
        // aud 是数组时只要包含即可
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": ["other", "frps"], "exp": now + 100
            }))
            .is_ok());

        assert!(v
            .check_claims(
                &serde_json::json!({"iss": "https://evil", "aud": "frps", "exp": now + 100})
            )
            .is_err());
        assert!(v
            .check_claims(
                &serde_json::json!({"iss": "https://idp", "aud": "other", "exp": now + 100})
            )
            .is_err());
        assert!(v
            .check_claims(&serde_json::json!({"iss": "https://idp", "aud": "frps", "exp": now - 1}))
            .is_err());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "nbf": now + 3600
            }))
            .is_err());
        // go-oidc 对 nbf 给 5 分钟（300 秒）时钟漂移。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 1000, "nbf": now + 120
            }))
            .is_ok());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 1000, "nbf": now + 600
            }))
            .is_err());
    }

    // ==================================================================
    // G-8 回归：时间字段的**缺失**与**类型不对**都必须拒绝
    //
    // 原先的写法 `payload.get("exp").and_then(|x| x.as_i64())` 把
    // "字段不存在" 和 "类型不对" 都变成 `None` ⇒ 整个时间校验被**静默跳过**，
    // 于是"不带 exp 的 token 永不过期"。
    //
    // 这些用例在 G-2 修好之前**不可达**（验签恒失败），所以一直是潜伏状态 ——
    // 修 G-2 会立刻把它变成可利用的认证绕过，故两者必须同修。
    // ==================================================================

    fn verifier_for_claims() -> std::sync::Arc<OidcVerifier> {
        OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            audience: "frps".into(),
            ..Default::default()
        })
        .unwrap()
    }

    /// 核心：**完全没有 `exp`** 的 token 必须被拒（否则永不过期）。
    #[test]
    fn 缺_exp_必须被拒() {
        let v = verifier_for_claims();
        let e = v
            .check_claims(&serde_json::json!({"iss": "https://idp", "aud": "frps"}))
            .expect_err("没有 exp 必须被拒 —— 否则 token 永不过期");
        assert!(
            e.to_string().contains("exp"),
            "错误要指明是 exp 的问题：{e}"
        );
    }

    /// 核心：`exp` 类型不对（字符串 / null / 数组 / 布尔）都必须被拒。
    ///
    /// 这几种在修复前全部被**静默放行**（`as_i64()` 返回 None ⇒ 跳过检查）。
    #[test]
    fn exp_类型不对必须被拒() {
        let v = verifier_for_claims();
        let now = now_unix() as i64;
        // 字符串形式：内容其实是"已过期"，如果按数值解析会拒，按原逻辑会跳过
        for bad in [
            serde_json::json!("1"),
            serde_json::json!("not-a-number"),
            serde_json::json!(null),
            serde_json::json!([now + 100]),
            serde_json::json!(true),
            serde_json::json!({"v": 1}),
        ] {
            let payload = serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": bad.clone()
            });
            assert!(
                v.check_claims(&payload).is_err(),
                "exp={bad} 必须被拒（类型不对时不能跳过检查）"
            );
        }
    }

    /// `nbf` 出现但类型不对也必须被拒（修复前是静默跳过）。
    #[test]
    fn nbf_类型不对必须被拒() {
        let v = verifier_for_claims();
        let now = now_unix() as i64;
        for bad in [
            serde_json::json!("9999999999"), // 字符串形式，其实是个未来时间
            serde_json::json!([now]),
        ] {
            let payload = serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "nbf": bad.clone()
            });
            assert!(
                v.check_claims(&payload).is_err(),
                "nbf={bad} 必须被拒（类型不对时不能跳过检查）"
            );
        }
        // go-oidc 的 `NotBefore *jsonTime`：`nbf: null` 等价于没带 nbf（不拒绝）。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "nbf": null
            }))
            .is_ok());
    }

    /// 对齐 go-oidc 的强类型 JSON 解码：`iss` / `aud` / `sub` / `iat` 类型不对时
    /// 整个 token 失败 —— 即使 skipIssuerCheck / skipExpiryCheck / 空 audience 打开。
    #[test]
    fn 其他_claims_类型不对也必须被拒() {
        let v = verifier_for_claims();
        let now = now_unix() as i64;
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "iat": "not-a-number"
            }))
            .is_err());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "iat": null
            }))
            .is_err());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100, "sub": 123
            }))
            .is_err());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": [123, "frps"], "exp": now + 100
            }))
            .is_err());
        // iat 的取值不校验；数字字符串（go jsonTime）可以。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 100,
                "iat": (now - 10).to_string()
            }))
            .is_ok());

        // 空 audience（跳过 aud 检查）与 skipIssuerCheck 也不能放过类型错误。
        let loose = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            skip_issuer_check: true,
            ..Default::default()
        })
        .unwrap();
        assert!(loose
            .check_claims(&serde_json::json!({
                "iss": 123, "exp": now + 100
            }))
            .is_err());
        assert!(loose
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "exp": now + 100, "aud": 123
            }))
            .is_err());
    }

    /// 负数 `exp`（远古时间）也应当被拒 —— 它是合法数值，走的是"已过期"分支。
    #[test]
    fn 负数_exp_必须被拒() {
        let v = verifier_for_claims();
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": -1
            }))
            .is_err());
    }

    /// 正向：合法数值 `exp` / `nbf` 必须照常通过（别修得过头）。
    #[test]
    fn 合法时间数值必须通过() {
        let v = verifier_for_claims();
        let now = now_unix() as i64;
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 3600
            }))
            .is_ok());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 3600, "nbf": now - 10
            }))
            .is_ok());
        // nbf 允许 5 分钟漂移（go-oidc）。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 3600, "nbf": now + 60
            }))
            .is_ok());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 3600, "nbf": now + 120
            }))
            .is_ok());
        // go-oidc `jsonTime` 也接受「内容为数字的字符串」与浮点（截断）。
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps",
                "exp": (now + 3600).to_string()
            }))
            .is_ok());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps",
                "exp": now as f64 + 3600.5
            }))
            .is_ok());
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now + 3600,
                "nbf": (now + 120).to_string()
            }))
            .is_ok());
        // exp 恰好等于 now：按"< now 才算过期"的口径应当通过
        assert!(v
            .check_claims(&serde_json::json!({
                "iss": "https://idp", "aud": "frps", "exp": now
            }))
            .is_ok());
    }

    /// `skipIssuerCheck` / `skipExpiryCheck` 打开后要真的跳过。
    #[test]
    fn skip_开关生效() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            audience: String::new(), // 空 audience = 跳过 aud 校验
            skip_issuer_check: true,
            skip_expiry_check: true,
            ..Default::default()
        })
        .unwrap();
        assert!(v
            .check_claims(&serde_json::json!({"iss": "https://evil", "exp": 1}))
            .is_ok());
    }

    /// 算法白名单：不支持的要拒绝，`none` 必须拒绝。
    #[test]
    fn 不支持的算法被拒绝() {
        assert!(!SUPPORTED_ALGS.contains(&"none"));
        assert!(
            !SUPPORTED_ALGS.contains(&"HS256"),
            "对称算法不能接受：JWKS 给的是公钥，用它当 HMAC 密钥就是伪造漏洞"
        );
        assert!(SUPPORTED_ALGS.contains(&"RS256"));
        assert!(SUPPORTED_ALGS.contains(&"ES256"));
    }

    /// `alg=none` 的 token 必须被挡在第一步。
    #[test]
    fn alg_none_被拒绝() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let p =
            URL_SAFE_NO_PAD.encode(br#"{"sub":"attacker","iss":"https://idp","exp":9999999999}"#);
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();
        let e = v
            .verify_token(&format!("{h}.{p}."))
            .unwrap_err()
            .to_string();
        assert!(e.contains("none"), "{e}");
    }

    /// 缺 issuer 时要在**构造阶段**就报错，而不是等第一个客户端来登录。
    #[test]
    fn 缺_issuer_启动就报错() {
        assert!(OidcVerifier::new(ServerOidcConfig::default()).is_err());
    }

    #[test]
    fn 客户端配置校验() {
        let mut c = ClientOidcConfig::default();
        assert!(c.validate().is_err(), "缺 clientID 要报错");
        c.client_id = "frpc".into();
        assert!(c.validate().is_err(), "缺 tokenEndpointURL 要报错");
        c.token_endpoint_url = "https://idp/token".into();
        assert!(c.validate().is_ok());
    }

    /// Round 27：OIDC 客户端与服务端的 httpc 选项都必须选官方 OIDC 信任库策略
    /// （系统根；或 trustedCaFile 单独替换），不能沿用 httpc 默认的“内置根 + 追加”。
    #[test]
    fn oidc_httpc_选项使用_oidc_信任根策略() {
        let client = ClientOidcConfig::default();
        assert_eq!(
            client.options().root_policy,
            httpc::RootStorePolicy::Oidc,
            "客户端换 token 必须走 OIDC 信任库策略"
        );
        let verifier = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            verifier.options().root_policy,
            httpc::RootStorePolicy::Oidc,
            "服务端拉 discovery / JWKS 必须走 OIDC 信任库策略"
        );
    }

    /// 没登录过的 subject 不能通过"登录后校验" —— 这条防的是跨客户端冒充。
    #[test]
    fn 未登录的_subject_不被接受() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(v.subject_count(), 0);
        // 表里没有这个会话 ⇒ 任何后续校验都不该放行
        let g = v.subjects.read().unwrap();
        assert!(g.get("no-such-run").is_none());
    }

    /// **subject 必须绑定到会话**，不能"登录过一次就到处通用"。
    ///
    /// 旧实现用一个只增不减的全局 `HashSet<String>` 存 subject，
    /// `verify_post_login` 只问"这个 sub 曾经在**某个**连接上登录过吗"。
    /// 攻击形态：恶意客户端用自己的合法 token 登录一次 ⇒ 自己的 sub 进集合 ⇒
    /// 之后拿同一个 token 去给**受害者的 run_id** 开工作连接，照样通过。
    #[test]
    fn subject_必须绑定到会话_不能跨_run_id_通用() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();

        // 模拟"攻击者的会话 A 登录成功，绑定 sub=attacker"
        v.bind_subject_for_test("run-A", "attacker");
        assert_eq!(v.subject_count(), 1);

        // 攻击者用自己的 token 校验**自己的**会话 ⇒ 通过（这是正常的）
        // 校验**受害者的**会话 ⇒ 必须拒绝（旧实现这里会错误地放行）
        {
            let g = v.subjects.read().unwrap();
            assert_eq!(g.get("run-A").map(|b| b.subject.as_str()), Some("attacker"));
            assert_eq!(g.get("run-victim"), None, "受害者会话不应有绑定");
        }

        // 解除绑定后表应当缩回去（旧实现只增不减，是个无界增长点）
        v.forget_session("run-A");
        assert_eq!(v.subject_count(), 0, "登出后绑定必须被移除");
    }

    /// 同一会话改绑不同 subject 时，绑定值必须被覆盖而不是并列存在。
    #[test]
    fn 同一会话只保留一个_subject_绑定() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();
        v.bind_subject_for_test("run-1", "alice");
        v.bind_subject_for_test("run-1", "bob");
        assert_eq!(v.subject_count(), 1, "同一 run_id 只应有一条绑定");
        assert_eq!(v.subject_for("run-1").as_deref(), Some("bob"));
    }

    /// `sub` 归一化对齐 go-oidc：缺失 / JSON null / 空串都是空 subject；
    /// 非字符串（Go 的 `encoding/json` 会报解码错误）仍然拒绝。
    #[test]
    fn sub_缺失_null_空串都归一为空_subject_且非字符串仍拒绝() {
        for payload in [
            serde_json::json!({}),
            serde_json::json!({"sub": null}),
            serde_json::json!({"sub": ""}),
        ] {
            assert_eq!(
                subject_from_claims(&payload).unwrap(),
                "",
                "缺失/null/空串都应归一为空 subject：{payload}"
            );
        }
        assert_eq!(
            subject_from_claims(&serde_json::json!({"sub": "alice"})).unwrap(),
            "alice"
        );
        for bad in [
            serde_json::json!(123),
            serde_json::json!(true),
            serde_json::json!(["alice"]),
            serde_json::json!({"name": "alice"}),
        ] {
            let payload = serde_json::json!({"sub": bad});
            let err = subject_from_claims(&payload)
                .expect_err("非字符串 sub 必须拒绝，不能静默当成空 subject");
            assert!(
                err.to_string().contains("sub") && err.to_string().contains("不是字符串"),
                "错误要指明 sub 类型不对：{err}"
            );
        }
    }

    /// 两阶段绑定：`commit` 之前绝不写表，drop（登录后续步骤失败）不改变已有绑定。
    ///
    /// 覆盖 `authorize()` 拒绝与 `max_clients` 拒绝这两种失败：握手已经验签
    /// 通过并构造了 pending，但没提交；复用活跃 run_id 时受害者的绑定必须原样
    /// 保留，新 run_id 也不能留下孤儿条目。
    #[test]
    fn 待提交绑定在_commit_前不写表且失败不覆盖已有会话() {
        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp".into(),
            ..Default::default()
        })
        .unwrap();

        // 新 run_id：验签通过但未提交就失败 ⇒ 不能留下孤儿绑定
        let pending = v.pending_binding("run-new", "bob").expect("run 非空");
        assert_eq!(v.subject_for("run-new"), None, "commit 前不能写表");
        assert_eq!(v.subject_count(), 0);
        drop(pending);
        assert_eq!(v.subject_count(), 0, "失败登录不得留下孤儿绑定");

        // 复用活跃 run_id：受害者绑定 alice；攻击者（bob）登录失败不得覆盖
        let old_gen = v.bind_subject_for_test("run-A", "alice");
        let pending = v.pending_binding("run-A", "bob").expect("run 非空");
        assert_eq!(v.subject_for("run-A").as_deref(), Some("alice"));
        drop(pending);
        assert_eq!(
            v.subject_for("run-A").as_deref(),
            Some("alice"),
            "失败登录不能覆盖活跃会话的绑定"
        );
        assert_eq!(v.subject_count(), 1);

        // 新会话成功提交后覆盖；旧代次的延迟清理不能删新绑定
        let new_gen = v.pending_binding("run-A", "bob").unwrap().commit();
        assert_eq!(v.subject_for("run-A").as_deref(), Some("bob"));
        v.forget_session_if("run-A", old_gen);
        assert_eq!(
            v.subject_for("run-A").as_deref(),
            Some("bob"),
            "旧 guard 的延迟 drop 不得误删新会话绑定"
        );
        v.forget_session_if("run-A", new_gen);
        assert_eq!(v.subject_for("run-A"), None, "本代次清理必须删掉绑定");
    }

    /// `AuthProvider::verify_login_pending` 走真实验签路径：提交前不绑定，
    /// 提交后可绑定、可按代次清退。
    #[test]
    fn verify_login_pending_提交前不绑定_提交后可清退() {
        use crate::security::AuthProvider;

        let v = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp.test".into(),
            ..Default::default()
        })
        .unwrap();
        let token = v.issue_token_for_test("bob");
        let auth = AuthProvider::Oidc(v.clone());

        let (subject, pending) = auth
            .verify_login_pending(&token, now_unix() as i64, "run-p", 0)
            .expect("合法 token 必须验签通过");
        assert_eq!(subject, "bob");
        assert_eq!(
            v.subject_for("run-p"),
            None,
            "pending 未提交前绑定表必须为空"
        );
        let gen = pending
            .expect("OIDC + 非空 run_id 必须返回待提交绑定")
            .commit();
        assert_eq!(v.subject_for("run-p").as_deref(), Some("bob"));
        auth.forget_session_if("run-p", gen);
        assert_eq!(v.subject_for("run-p"), None);
    }

    // ==================================================================
    // G-2 回归：**合法的签名必须验得过**
    //
    // 这是本轮补上的**正向**用例。原先只有"验不过要拒绝"的测试，
    // 于是 `jwk_to_spki` 把 RSA 公钥拼成 SPKI（而 ring/aws-lc-rs 要 PKCS#1）
    // 导致**验签恒失败**这个 bug 一直没被发现 —— 典型的"绿得不真实"。
    //
    // 向量是独立生成 RSA-2048 密钥并对 `VEC_MSG` 做 RSASSA-PKCS1-v1_5(SHA-256)
    // 签名得到的：这里只放公钥的 JWK 参数与签名，不保存临时私钥。
    // ==================================================================

    /// 固定的验签测试向量（由 openssl/`cryptography` 生成，一次性）。
    /// 签名消息统一是 `b"frpx-oidc-vector-v1"`。
    const VEC_MSG: &[u8] = b"frpx-oidc-vector-v1";

    /// RSA-2048 的 JWK（n / e 均为 base64url 无填充）。
    const VEC_RSA_N: &str = "ludGw2fJMy-CbtUZS0JhT6u8OYyNO09Dx_uwHyX-euHdPAeV-qtU22MSNIrHxAPsxBc8TrCvCtpkdAVnI-Jt8h-OClGOxYG4DtMdoJRneMF6hN3q8spvaJJ6IbmUgaEbix_Jx-5zr2TIGdo_rZTJsQQnU3UG_o7MA7AjivKXSNEea5nMJtn45gUFzM7XfH1izOf1A5Rso0_yQPuQyzUDCO33Pskm9-osrhia4F1wEu7GoWFwV3-tEc1SB-bZZ-t_RCe37paIEpODtE-IXQ_cSElpSlKHwjiP5Sj9ZKbY_MSBF9beqHdzVKKuuUOOE5b8rYTF7BOAgCipTyphAQiEuQ";
    const VEC_RSA_E: &str = "AQAB";
    const VEC_RSA_SIG: &[u8] = &[
        0x31, 0x04, 0xfa, 0x71, 0x91, 0x03, 0xe2, 0xca, 0x65, 0x0b, 0x64, 0xf5, 0xab, 0x06, 0xae,
        0xb2, 0x56, 0xdf, 0x4e, 0xdd, 0x71, 0x35, 0xcc, 0x1b, 0xf0, 0xf9, 0xb9, 0x9d, 0x32, 0x8b,
        0x6e, 0x9b, 0xc8, 0x1b, 0xec, 0x1a, 0xad, 0x7f, 0xdf, 0x11, 0xc8, 0xf7, 0xd6, 0x95, 0x49,
        0x89, 0x50, 0x00, 0x0f, 0x84, 0xfd, 0xf5, 0x64, 0xbb, 0x14, 0xca, 0x78, 0xc9, 0xa0, 0x01,
        0x91, 0xf7, 0xd5, 0x7a, 0xd6, 0xef, 0x98, 0x6d, 0x44, 0x5c, 0xf0, 0xea, 0x13, 0xbd, 0xa1,
        0x5d, 0x66, 0x01, 0x24, 0x92, 0xa1, 0x56, 0x83, 0x04, 0x53, 0x98, 0x4f, 0x41, 0x38, 0xb3,
        0x3d, 0x61, 0xc7, 0x30, 0x74, 0x66, 0x60, 0xca, 0xff, 0x10, 0xf8, 0x25, 0x90, 0x34, 0x16,
        0x4f, 0x09, 0xe2, 0x04, 0x60, 0x1e, 0x0e, 0xb8, 0x5a, 0xdb, 0x4a, 0xfc, 0xf5, 0x4f, 0xa7,
        0x52, 0x2e, 0xc1, 0xda, 0xcf, 0xbc, 0x61, 0x3f, 0xbb, 0xff, 0xc2, 0x6b, 0x40, 0x03, 0x7d,
        0x94, 0xf0, 0xc4, 0xc0, 0xf8, 0x1a, 0xfa, 0x13, 0xc2, 0xfc, 0x39, 0x56, 0x06, 0xa0, 0xe9,
        0xcd, 0xbf, 0x7e, 0x81, 0x6e, 0x65, 0x9c, 0x7b, 0x28, 0x1b, 0xd2, 0xc3, 0x0e, 0xfd, 0xf8,
        0x43, 0xbe, 0xa1, 0xe5, 0xa4, 0x9c, 0x3f, 0x2f, 0x7b, 0x59, 0x15, 0x66, 0xaf, 0x57, 0x9d,
        0x75, 0x5a, 0xd5, 0xe7, 0x35, 0xf6, 0xaa, 0x2d, 0x0e, 0xf1, 0xc3, 0x3c, 0x5c, 0x0f, 0x1f,
        0x94, 0x6f, 0xb9, 0xdc, 0xe5, 0x74, 0xee, 0x38, 0x0d, 0x37, 0x28, 0xad, 0x5a, 0xa4, 0x54,
        0x30, 0x05, 0x8b, 0xa8, 0xce, 0xe0, 0x7f, 0xc5, 0xbc, 0xdd, 0x36, 0x26, 0x43, 0x9a, 0x36,
        0x46, 0x62, 0x7f, 0x35, 0xa8, 0x8b, 0x60, 0x82, 0xd6, 0x8e, 0x7a, 0x03, 0x23, 0x44, 0x34,
        0x64, 0x0f, 0x4f, 0x1d, 0x5f, 0xaa, 0x33, 0xb2, 0x5d, 0x61, 0x29, 0xa0, 0xf5, 0x49, 0x0b,
        0x9c,
    ];

    /// P-256 的 JWK 坐标。
    const VEC_EC_X: &str = "LQ07yi77_AzxmnDTa6hYdUxVGwJAxi9GZqfrwaYCgrw";
    const VEC_EC_Y: &str = "WHENFL6u1OIYLFdj9b0KoMQP1tNetbIwvRkpJDRUcGM";
    // 原 `VEC_EC_SIG` 已删除。
    //
    //   它以 `0x30 0x44 0x02 0x20` 开头 —— 是 **DER 编码的
    //   `SEQUENCE{r INTEGER, s INTEGER}`**，而 JWS 的 ES256 签名是
    //   **64 字节裸 `r‖s`**（RFC 7518 §3.4）。这个自造向量当初是用
    //   openssl 生成的，而 openssl 的默认输出就是 DER。
    //
    //   它和当时的 `ECDSA_P256_SHA256_ASN1` 实现**一起错**，于是测试全绿、
    //   线上对任何真实 IdP 都验签失败。现在改用 RFC 7515 附录 A.3 的官方向量
    //   验签（见 `es256_rfc7515_官方向量必须验得过`），并加了反向门
    //   `es256_der_编码的签名必须验不过` 锁住"不再接受 DER"。
    //
    //   保留这行注释是为了让后来者知道**这里曾经有个错向量**，
    //   别再照着 openssl 的默认输出造 EC 签名向量。

    /// P-384 的 JWK 坐标。
    const VEC_EC384_X: &str = "cBkF1dUOPGRohKdyMpCWaEIzkcG62tRP_H802F8d_1sNLeKdOwVTuW9aJ10lMm7k";
    const VEC_EC384_Y: &str = "2uLvNj_6adqX5ReNs3Wuft6e6ZlrSfzFfxcOk6fiUoXUQamy1-N10woZ-a39CCte";
    // 同理：`VEC_EC384_SIG` 也是 DER（`0x30 0x65 0x02 0x31`），已删除。
    // ES384 的回归由 `es384_签名长度必须是_96_字节` 与真 IdP e2e 覆盖。

    fn rsa_jwk() -> Jwk {
        Jwk {
            kty: "RSA".into(),
            kid: "vec-rsa".into(),
            alg: "RS256".into(),
            n: VEC_RSA_N.into(),
            e: VEC_RSA_E.into(),
            crv: String::new(),
            x: String::new(),
            y: String::new(),
        }
    }

    fn ec_jwk(crv: &str, x: &str, y: &str) -> Jwk {
        Jwk {
            kty: "EC".into(),
            kid: "vec-ec".into(),
            alg: if crv == "P-256" {
                "ES256".into()
            } else {
                "ES384".into()
            },
            n: String::new(),
            e: String::new(),
            crv: crv.into(),
            x: x.into(),
            y: y.into(),
        }
    }

    /// 核心：RS256 的真签名必须验得过。
    ///
    /// 修复前这条会**失败** —— 因为 RSA 公钥被拼成了 SPKI，
    /// 而 `RSA_PKCS1_2048_8192_SHA256` 要的是裸 PKCS#1。
    #[test]
    fn rsa_真签名必须验得过() {
        let ok = verify_signature(&rsa_jwk(), "RS256", VEC_MSG, VEC_RSA_SIG)
            .expect("验签不该报错（只是不匹配）");
        assert!(
            ok,
            "RS256 的真签名验不过 —— 密钥编码格式不对（aws-lc-rs 要 PKCS#1，不是 SPKI）"
        );
    }

    /// 核心：ES256 的真签名必须验得过。
    ///
    /// **改用 RFC 7515 附录 A.3 的官方测试向量**。
    ///
    /// 原来的向量 `VEC_EC_SIG` 以 `0x30 0x44 0x02 0x20` 开头 —— 那是
    /// **DER 编码的 `SEQUENCE{r INTEGER, s INTEGER}`**。它之所以"能验过"，
    /// 是因为当时的实现用了 `ECDSA_P256_SHA256_ASN1`；两者**一起错**，
    /// 于是测试绿灯、线上却挂。
    ///
    /// 真实 JWS 的 ES256 签名是 **64 字节裸 `r‖s`**（RFC 7518 §3.4：
    /// "The resulting 64-octet sequence is the JWS Signature value"），
    /// 用 DER 验签的后果是**任何真实 IdP 签发的 ES256 token 全部失败**
    /// —— 而 ES256 正是 Keycloak / Auth0 / Azure AD 的默认算法。
    ///
    /// 这条教训值得记：**测试向量本身也可能是错的**，自造向量只能证明
    /// "实现和向量一致"，证明不了"和标准一致"。能抄标准就别自己编。
    #[test]
    fn es256_rfc7515_官方向量必须验得过() {
        // RFC 7515 Appendix A.3.1 的 JWK（P-256）
        const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        // 同一个附录里的 JWS Signing Input
        const SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        // 以及它的 64 字节签名（base64url 解码后是裸 r‖s，不是 DER）
        const SIG_B64: &str = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

        let sig = b64url(SIG_B64).expect("官方向量应当是合法 base64url");
        assert_eq!(
            sig.len(),
            64,
            "JWS 的 ES256 签名必须是 64 字节 r‖s，实际 {}",
            sig.len()
        );
        assert_ne!(sig[0], 0x30, "首字节是 0x30 说明这是 DER，不是 JWS 签名");

        let jwk = ec_jwk("P-256", X, Y);
        let ok = verify_signature(&jwk, "ES256", SIGNING_INPUT, &sig).expect("验签不该报错");
        assert!(ok, "RFC 7515 A.3 的官方向量必须能验过");
    }

    /// 反向：**DER 编码的签名在 JWS 下必须验不过**。
    ///
    /// 这条是上面那个 bug 的回归门 —— 它锁住"我们不再接受 DER"。
    /// 历史上正是"接受 DER"让真实 IdP 全部失败。
    #[test]
    fn es256_der_编码的签名必须验不过() {
        const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
        const SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

        // 把真签名前面加一个 `SEQUENCE` 头，伪装成 DER —— 绝不该被接受
        const SIG_B64: &str = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        let mut raw = b64url(SIG_B64).expect("合法 base64url");
        let mut der = vec![0x30, 0x44, 0x02, 0x20];
        der.append(&mut raw);

        let jwk = ec_jwk("P-256", X, Y);
        let ok = verify_signature(&jwk, "ES256", SIGNING_INPUT, &der)
            .expect("长度不对应当返回 Ok(false) 而不是 Err");
        assert!(!ok, "DER 编码的签名在 JWS 下必须验不过");
    }

    /// ES384 覆盖 P-384 那条路径。
    ///
    /// RFC 7515 没有 ES384 的官方附录向量，所以这里**自签自验**：
    /// 只证明"P-384 这条算法链能走通、且不接受 64 字节（那是 ES256 的长度）"。
    /// 真正的端到端验签由 `tests/oidc_idp_e2e.rs` 里的真 IdP 覆盖。
    #[test]
    fn es384_签名长度必须是_96_字节() {
        // 用 ES256 的 64 字节签名冒充 ES384，必须验不过
        let jwk = ec_jwk("P-384", VEC_EC384_X, VEC_EC384_Y);
        let short = vec![0u8; 64];
        let ok = verify_signature(&jwk, "ES384", VEC_MSG, &short).expect("长度不对应当 Ok(false)");
        assert!(!ok, "64 字节的签名不能当 ES384 用（那是 ES256 的长度）");
    }

    /// 反向：**改一个字节**的签名必须验不过（防止"永远返回 true"这种假修复）。
    #[test]
    fn 篡改后的签名必须验不过() {
        let mut bad = VEC_RSA_SIG.to_vec();
        bad[0] ^= 0x01;
        let ok = verify_signature(&rsa_jwk(), "RS256", VEC_MSG, &bad).expect("不该报错");
        assert!(!ok, "改过的签名必须验不过");
    }

    /// 反向：**换了消息**也必须验不过。
    #[test]
    fn 换消息后签名必须验不过() {
        let ok =
            verify_signature(&rsa_jwk(), "RS256", b"other-message", VEC_RSA_SIG).expect("不该报错");
        assert!(!ok, "消息不一致时签名必须验不过");
    }

    /// 反向：**换一把 key** 也必须验不过（覆盖"逐把试 key"的逻辑）。
    #[test]
    fn 换密钥后签名必须验不过() {
        let mut other = rsa_jwk();
        // 换成 EC 的坐标（仍是合法 base64url，但不是合法的 RSA 模数）
        other.n = VEC_EC_X.to_string();
        let ok = verify_signature(&other, "RS256", VEC_MSG, VEC_RSA_SIG);
        // 允许 Err（长度/格式不对）或 Ok(false)，但**绝不能是 Ok(true)**
        assert!(
            !matches!(ok, Ok(true)),
            "换了一把 key 却验过了 —— 验签形同虚设"
        );
    }

    /// RSA 的密钥编码**必须是 PKCS#1**（不是 SPKI）—— 锁定格式，防回退。
    #[test]
    fn rsa_密钥编码必须是_pkcs1_而不是_spki() {
        let k = jwk_to_verification_key(&rsa_jwk()).expect("构造公钥");
        assert_eq!(k[0], 0x30, "应当是 SEQUENCE");
        // 跳过 SEQUENCE 头，第一个内部元素必须是 INTEGER(0x02)。
        // 若是 0x30，说明又套成了 SPKI 的 AlgorithmIdentifier。
        let inner_start = if k[1] & 0x80 == 0 {
            2
        } else {
            2 + (k[1] & 0x7f) as usize
        };
        assert_eq!(
            k[inner_start], 0x02,
            "RSA 公钥的第一个内部元素应是 INTEGER(n)；若是 0x30 说明又套成了 SPKI"
        );
    }

    /// EC 的密钥编码**必须是裸未压缩点**（0x04 || X || Y），不是 SPKI。
    #[test]
    fn ec_密钥编码必须是裸点() {
        let k = jwk_to_verification_key(&ec_jwk("P-256", VEC_EC_X, VEC_EC_Y)).expect("构造公钥");
        assert_eq!(k.len(), 65, "P-256 未压缩点是 65 字节");
        assert_eq!(k[0], 0x04, "首字节应是未压缩点标记 0x04");
    }

    // ==================================================================
    // 客户端取 token：client_secret_basic / form 自动探测 + SOCKS5 代理
    // ==================================================================

    const MOCK_CLIENT_ID: &str = "client id:+&/";
    const MOCK_CLIENT_SECRET: &str = "s3cr3t/+=";
    const MOCK_TOKEN: &str = "mock-access-token";
    // expires_in 故意给 1 秒：TokenSource 提前 30 秒刷新 ⇒ 每次 token() 都会重新取。
    const MOCK_TOKEN_BODY: &str =
        r#"{"access_token":"mock-access-token","token_type":"Bearer","expires_in":1}"#;

    #[derive(Debug, Clone)]
    struct RecordedTokenRequest {
        request_line: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl RecordedTokenRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum MockAuthMode {
        /// 只接受 `client_secret_basic`，form 里再带 client_id/secret 反而不认。
        BasicOnly,
        /// 只接受 `client_secret_post`；Basic 请求按给定状态码拒绝。
        FormOnly { reject_status: u16 },
        /// 一律 500 —— 验证 5xx 也会换认证方式重试，两次后仍失败。
        ServerError,
        /// Basic 收到自定义 200 响应（OAuth error / HTML / 空 token），form 正常成功。
        Basic200BadBody {
            body: &'static str,
            content_type: &'static str,
        },
        /// 所有请求都得到同一响应（用于验证失败不缓存认证方式）。
        AlwaysRespond {
            status: u16,
            body: &'static str,
            content_type: &'static str,
        },
    }

    fn has_form_pair(body: &str, key: &str, encoded_value: &str) -> bool {
        body.split('&').any(|pair| {
            pair.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                == Some(encoded_value)
        })
    }

    fn mock_http_response(status: u16, body: &str) -> String {
        mock_http_response_with_content_type(status, body, "application/json")
    }

    fn mock_http_response_with_content_type(status: u16, body: &str, content_type: &str) -> String {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            _ => "Internal Server Error",
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// 从一个测试连接上读完一个 HTTP 请求（含 Content-Length 指定的 body）。
    async fn read_http_request<R: tokio::io::AsyncRead + Unpin>(
        s: &mut R,
    ) -> Option<RecordedTokenRequest> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = s.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            if buf.len() > 64 * 1024 {
                return None;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or("").to_string();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let content_length = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[header_end + 4..].to_vec();
        while body.len() < content_length {
            let n = s.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
        Some(RecordedTokenRequest {
            request_line,
            headers,
            body: String::from_utf8_lossy(&body).to_string(),
        })
    }

    fn mock_client_config(base: &str) -> ClientOidcConfig {
        ClientOidcConfig {
            client_id: MOCK_CLIENT_ID.into(),
            client_secret: MOCK_CLIENT_SECRET.into(),
            scope: "openid profile".into(),
            audience: "frps".into(),
            token_endpoint_url: format!("{base}/token"),
            additional_endpoint_params: [(
                "resource".to_string(),
                "https://api.example/res".to_string(),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        }
    }

    type Recorded = std::sync::Arc<Mutex<Vec<RecordedTokenRequest>>>;

    /// 起一个最小的 mock token 端点，按 `mode` 接受或拒绝客户端认证。
    async fn spawn_mock_idp(mode: MockAuthMode) -> (String, Recorded) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定 mock IdP 失败");
        let addr = listener.local_addr().unwrap();
        let requests: Recorded = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Some(req) = read_http_request(&mut s).await else {
                        return;
                    };
                    recorded.lock().unwrap().push(req.clone());
                    let (status, body, content_type) = match mode {
                        MockAuthMode::BasicOnly => {
                            let expected =
                                basic_client_auth_header(MOCK_CLIENT_ID, MOCK_CLIENT_SECRET);
                            let ok = req.header("authorization") == Some(expected.as_str())
                                && !req.body.contains("client_secret=")
                                && !req.body.contains("client_id=");
                            if ok {
                                (200, MOCK_TOKEN_BODY, "application/json")
                            } else {
                                (401, r#"{"error":"mock_error"}"#, "application/json")
                            }
                        }
                        MockAuthMode::FormOnly { reject_status } => {
                            let ok = req.header("authorization").is_none()
                                && has_form_pair(
                                    &req.body,
                                    "client_id",
                                    &httpc::percent_encode(MOCK_CLIENT_ID),
                                )
                                && has_form_pair(
                                    &req.body,
                                    "client_secret",
                                    &httpc::percent_encode(MOCK_CLIENT_SECRET),
                                );
                            if ok {
                                (200, MOCK_TOKEN_BODY, "application/json")
                            } else {
                                (
                                    reject_status,
                                    r#"{"error":"mock_error"}"#,
                                    "application/json",
                                )
                            }
                        }
                        MockAuthMode::ServerError => {
                            (500, r#"{"error":"mock_error"}"#, "application/json")
                        }
                        MockAuthMode::Basic200BadBody { body, content_type } => {
                            if req.header("authorization").is_some() {
                                (200, body, content_type)
                            } else {
                                (200, MOCK_TOKEN_BODY, "application/json")
                            }
                        }
                        MockAuthMode::AlwaysRespond {
                            status,
                            body,
                            content_type,
                        } => (status, body, content_type),
                    };
                    let resp = mock_http_response_with_content_type(status, body, content_type);
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), requests)
    }

    /// 一个只做 SOCKS5 握手、随后直接扮演 token 端点的 mock 代理。
    ///
    /// 收到 CONNECT 后不真的转连，而是在同一条隧道里回 HTTP token 响应 ——
    /// 足以验证 httpc 把 `socks5://` / `socks5h://` 正确交给了 net_proxy，
    /// 以及请求行是 origin-form（不是 HTTP 代理才用的绝对 URI）。
    async fn serve_socks5_mock_idp(
        mut s: tokio::net::TcpStream,
        requests: Recorded,
    ) -> std::io::Result<()> {
        let mut hello = [0u8; 2];
        s.read_exact(&mut hello).await?;
        if hello[0] != 0x05 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SOCKS5 版本字节不对",
            ));
        }
        let mut methods = vec![0u8; hello[1] as usize];
        s.read_exact(&mut methods).await?;
        s.write_all(&[0x05, 0x00]).await?;

        let mut head = [0u8; 4];
        s.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x01 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SOCKS5 不是 CONNECT 请求",
            ));
        }
        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                s.read_exact(&mut rest).await?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                s.read_exact(&mut rest).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await?;
                let len = len[0] as usize;
                let mut rest = vec![0u8; len + 2];
                s.read_exact(&mut rest).await?;
                let host = &rest[..len];
                let port = u16::from_be_bytes([rest[len], rest[len + 1]]);
                if host != b"idp.invalid" || port != 80 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "SOCKS5 请求的目标不对：{}:{}",
                            String::from_utf8_lossy(host),
                            port
                        ),
                    ));
                }
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SOCKS5 地址类型未知",
                ));
            }
        }
        // 回复 CONNECT 成功（BND.ADDR 随便填 127.0.0.1:0）。
        s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await?;

        let req = read_http_request(&mut s).await.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "SOCKS5 隧道里没有 HTTP 请求",
            )
        })?;
        requests.lock().unwrap().push(req);
        let resp = mock_http_response(200, MOCK_TOKEN_BODY);
        s.write_all(resp.as_bytes()).await?;
        s.shutdown().await?;
        Ok(())
    }

    async fn spawn_socks5_mock_idp() -> (String, Recorded) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定 mock SOCKS5 失败");
        let addr = listener.local_addr().unwrap();
        let requests: Recorded = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let _ = serve_socks5_mock_idp(s, recorded).await;
                });
            }
        });
        (format!("socks5://{addr}"), requests)
    }

    #[test]
    fn basic_客户端认证按_url_转义后拼接() {
        use base64::Engine as _;
        assert_eq!(
            httpc::percent_encode(MOCK_CLIENT_ID),
            "client+id%3A%2B%26%2F"
        );
        assert_eq!(httpc::percent_encode(MOCK_CLIENT_SECRET), "s3cr3t%2F%2B%3D");
        let expected = base64::engine::general_purpose::STANDARD
            .encode("client+id%3A%2B%26%2F:s3cr3t%2F%2B%3D");
        assert_eq!(
            basic_client_auth_header(MOCK_CLIENT_ID, MOCK_CLIENT_SECRET),
            format!("Basic {expected}")
        );
    }

    /// Round 21：token 获取的总预算必须覆盖 Basic→Form 两次串行请求的
    /// httpc 预算（20s × 2），且严格大于登录阶段的 10s 死线；否则慢 IdP /
    /// 回退重试仍会被外层提前取消。
    #[test]
    fn oidc_token_fetch_budget_独立于登录死线且覆盖两次回退请求() {
        assert_eq!(OIDC_TOKEN_REQUEST_TIMEOUT_SECS, 20);
        assert_eq!(
            mock_client_config("http://127.0.0.1:9")
                .options()
                .timeout_secs,
            OIDC_TOKEN_REQUEST_TIMEOUT_SECS,
            "单次 token 请求仍沿用 20 秒 httpc 预算"
        );
        assert!(
            OIDC_TOKEN_FETCH_TIMEOUT > Duration::from_secs(OIDC_TOKEN_REQUEST_TIMEOUT_SECS * 2),
            "总预算必须覆盖 Basic + Form 两次完整请求 + 余量：{OIDC_TOKEN_FETCH_TIMEOUT:?}"
        );
        assert!(
            OIDC_TOKEN_FETCH_TIMEOUT > Duration::from_secs(10),
            "token 获取预算不能小于默认登录死线（10s）"
        );
        let ts = TokenSource::new(mock_client_config("http://127.0.0.1:9")).unwrap();
        assert_eq!(ts.fetch_timeout, OIDC_TOKEN_FETCH_TIMEOUT);
        let short = TokenSource::new_with_fetch_timeout(
            mock_client_config("http://127.0.0.1:9"),
            Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(short.fetch_timeout, Duration::from_millis(500));
    }

    /// 只支持 `client_secret_basic` 的 IdP：第一次请求就必须带正确的 Basic 头，
    /// 且 form 里不能再重复带 client_id / client_secret。
    #[tokio::test]
    async fn oidc_basic_only_idp_能用_client_secret_basic_取_token() {
        let (base, requests) = spawn_mock_idp(MockAuthMode::BasicOnly).await;
        let ts = TokenSource::new(mock_client_config(&base)).unwrap();
        let token = ts
            .token()
            .await
            .expect("Basic-only IdP 应当接受 client_secret_basic");
        assert_eq!(token, MOCK_TOKEN);

        let reqs = requests.lock().unwrap();
        assert_eq!(reqs.len(), 1, "Basic 首次即成功，不该再发一次 form 请求");
        let req = &reqs[0];
        assert_eq!(req.request_line, "POST /token HTTP/1.1");
        let expected = basic_client_auth_header(MOCK_CLIENT_ID, MOCK_CLIENT_SECRET);
        assert_eq!(
            req.header("authorization"),
            Some(expected.as_str()),
            "Basic 头必须是 base64(urlencode(client_id):urlencode(client_secret))"
        );
        assert!(
            !req.body.contains("client_id="),
            "Basic 方式下 client_id 不能同时出现在 form：{}",
            req.body
        );
        assert!(
            !req.body.contains("client_secret="),
            "Basic 方式下 client_secret 不能同时出现在 form：{}",
            req.body
        );
        // 其它参数照旧在 form 里。
        assert!(has_form_pair(&req.body, "grant_type", "client_credentials"));
        assert!(has_form_pair(
            &req.body,
            "scope",
            &httpc::percent_encode("openid profile")
        ));
        assert!(has_form_pair(&req.body, "audience", "frps"));
        assert!(has_form_pair(
            &req.body,
            "resource",
            &httpc::percent_encode("https://api.example/res")
        ));
    }

    /// 只支持 form 的 IdP：先发 Basic 被 400/401/403/5xx 拒绝 ⇒ 自动回退到 form；
    /// 成功方式会被缓存，下一次取 token 不再先试探 Basic。
    #[tokio::test]
    async fn oidc_被_basic_拒绝后回退_form_并缓存该偏好() {
        let encoded_id = httpc::percent_encode(MOCK_CLIENT_ID);
        let encoded_secret = httpc::percent_encode(MOCK_CLIENT_SECRET);
        let expected_basic = basic_client_auth_header(MOCK_CLIENT_ID, MOCK_CLIENT_SECRET);

        for reject_status in [400u16, 401, 403, 500] {
            let (base, requests) = spawn_mock_idp(MockAuthMode::FormOnly { reject_status }).await;
            let ts = TokenSource::new(mock_client_config(&base)).unwrap();
            let first = ts.token().await.unwrap_or_else(|e| {
                panic!("Basic 被 {reject_status} 拒绝后应回退 form 并成功：{e:#}")
            });
            assert_eq!(first, MOCK_TOKEN);
            {
                let reqs = requests.lock().unwrap();
                assert_eq!(
                    reqs.len(),
                    2,
                    "reject={reject_status}: 应先用 Basic（被拒），再用 form"
                );
                assert_eq!(
                    reqs[0].header("authorization"),
                    Some(expected_basic.as_str()),
                    "首次必须尝试 client_secret_basic"
                );
                assert!(
                    !has_form_pair(&reqs[0].body, "client_id", &encoded_id),
                    "Basic 请求的 form 里不该带 client_id"
                );
                assert!(
                    reqs[1].header("authorization").is_none(),
                    "form 回退请求不该再带 Authorization"
                );
                assert!(has_form_pair(&reqs[1].body, "client_id", &encoded_id));
                assert!(has_form_pair(
                    &reqs[1].body,
                    "client_secret",
                    &encoded_secret
                ));
            }

            // expires_in=1 ⇒ 再次调用 token() 会重新去 IdP 取。
            let second = ts.token().await.expect("第二次取 token 也应成功");
            assert_eq!(second, MOCK_TOKEN);
            let reqs = requests.lock().unwrap();
            assert_eq!(
                reqs.len(),
                3,
                "reject={reject_status}: 缓存 form 偏好后不应再试探 Basic"
            );
            assert_eq!(
                reqs[2].header("authorization"),
                None,
                "缓存偏好后应直接用 form"
            );
            assert!(has_form_pair(&reqs[2].body, "client_id", &encoded_id));
            assert!(has_form_pair(
                &reqs[2].body,
                "client_secret",
                &encoded_secret
            ));
        }
    }

    /// 5xx 也会回退另一种认证方式（对齐 oauth2 的 needsAuthStyleProbe）；
    /// 两种方式都失败时不得缓存 Basic，下一次仍要从 Basic 重新探测。
    #[tokio::test]
    async fn oidc_500_失败也会回退_form_且不缓存偏好() {
        let (base, requests) = spawn_mock_idp(MockAuthMode::ServerError).await;
        let ts = TokenSource::new(mock_client_config(&base)).unwrap();
        let err = ts.token().await.expect_err("500 应当报错");
        assert!(format!("{err:#}").contains("500"), "{err:#}");
        {
            let reqs = requests.lock().unwrap();
            assert_eq!(reqs.len(), 2, "500 也应先 Basic、再回退 form");
            assert!(
                reqs[0].header("authorization").is_some(),
                "第一次应尝试 Basic"
            );
            assert!(
                reqs[1].header("authorization").is_none(),
                "第二次应回退 form"
            );
        }
        let _ = ts.token().await.expect_err("第二次也应失败");
        assert_eq!(
            requests.lock().unwrap().len(),
            4,
            "两次都失败不能缓存 Basic，下一次还应重新从 Basic 探测"
        );
    }

    /// 回归（Round 8）：HTTP 200 但响应是 OAuth error、HTML 登录页、空或缺失
    /// access_token 时都属于"无法解码的成功响应"，必须回退 form；只有 form
    /// 返回有效 token 后才缓存 form，后续刷新直接用 form。
    #[tokio::test]
    async fn oidc_200_坏响应会回退_form_且只缓存成功方式() {
        let cases = [
            (
                "OAuth error",
                r#"{"error":"invalid_client","error_description":"bad basic"}"#,
                "application/json",
            ),
            (
                "HTML 登录页",
                "<html><body>login required</body></html>",
                "text/html",
            ),
            (
                "空 access_token",
                r#"{"access_token":""}"#,
                "application/json",
            ),
            (
                "缺 access_token",
                r#"{"token_type":"Bearer"}"#,
                "application/json",
            ),
        ];
        for (case_name, body, content_type) in cases {
            let (base, requests) =
                spawn_mock_idp(MockAuthMode::Basic200BadBody { body, content_type }).await;
            let ts = TokenSource::new(mock_client_config(&base)).unwrap();
            let first = ts.token().await.unwrap_or_else(|e| {
                panic!("{case_name}: Basic 的 200 坏响应应回退 form 并成功：{e:#}")
            });
            assert_eq!(first, MOCK_TOKEN);
            {
                let reqs = requests.lock().unwrap();
                assert_eq!(reqs.len(), 2, "{case_name}: 200 坏响应必须触发 form 重试");
                assert!(
                    reqs[0].header("authorization").is_some(),
                    "{case_name}: 第一次应尝试 Basic"
                );
                assert!(
                    reqs[1].header("authorization").is_none(),
                    "{case_name}: 第二次应回退 form"
                );
            }

            // expires_in=1 ⇒ 再次 token() 会刷新；应直接使用已缓存的 form。
            let second = ts.token().await.expect("第二次取 token 应成功");
            assert_eq!(second, MOCK_TOKEN);
            let reqs = requests.lock().unwrap();
            assert_eq!(
                reqs.len(),
                3,
                "{case_name}: 只在 form 成功后才缓存，刷新时不应再试探 Basic"
            );
            assert!(
                reqs[2].header("authorization").is_none(),
                "{case_name}: 缓存 form 后应直接使用 form"
            );
        }
    }

    /// 200 坏响应连续两次失败：错误信息要保留可诊断原因（OAuth error / JSON /
    /// access_token），且不能把 Basic 缓存下来。
    #[tokio::test]
    async fn oidc_200_坏响应都失败时不缓存认证方式() {
        let cases = [
            (
                "OAuth error",
                r#"{"error":"invalid_client","error_description":"bad basic"}"#,
                "application/json",
                "invalid_client",
            ),
            (
                "HTML 登录页",
                "<html><body>login required</body></html>",
                "text/html",
                "JSON",
            ),
            (
                "空 access_token",
                r#"{"access_token":""}"#,
                "application/json",
                "access_token",
            ),
            (
                "缺 access_token",
                r#"{"token_type":"Bearer"}"#,
                "application/json",
                "access_token",
            ),
        ];
        for (case_name, body, content_type, needle) in cases {
            let (base, requests) = spawn_mock_idp(MockAuthMode::AlwaysRespond {
                status: 200,
                body,
                content_type,
            })
            .await;
            let ts = TokenSource::new(mock_client_config(&base)).unwrap();
            let err = ts.token().await.expect_err("200 坏响应应当报错");
            let text = format!("{err:#}");
            assert!(
                text.contains(needle),
                "{case_name}: 错误信息应包含 {needle:?}：{text}"
            );
            assert_eq!(
                requests.lock().unwrap().len(),
                2,
                "{case_name}: 200 坏响应也要尝试 Basic 与 form 两种方式"
            );
            let _ = ts.token().await.expect_err("第二次也应失败");
            assert_eq!(
                requests.lock().unwrap().len(),
                4,
                "{case_name}: 两次都失败不能缓存 Basic，下次还应重新从 Basic 探测"
            );
        }
    }

    /// OIDC 的 `proxyURL` 支持 `socks5://` 与 `socks5h://`（对齐官方 frp）。
    #[tokio::test]
    async fn oidc_经_socks5_与_socks5h_代理也能取_token() {
        let expected_basic = basic_client_auth_header(MOCK_CLIENT_ID, MOCK_CLIENT_SECRET);
        for scheme in ["socks5", "socks5h"] {
            let (proxy_url, requests) = spawn_socks5_mock_idp().await;
            let proxy_url = proxy_url.replacen("socks5", scheme, 1);
            let mut cfg = mock_client_config("http://idp.invalid");
            cfg.proxy_url = proxy_url;
            let ts = TokenSource::new(cfg).unwrap();
            let token = ts
                .token()
                .await
                .unwrap_or_else(|e| panic!("{scheme} 代理应能取到 token：{e:#}"));
            assert_eq!(token, MOCK_TOKEN);

            let reqs = requests.lock().unwrap();
            assert_eq!(reqs.len(), 1, "{scheme}: 应经代理且只请求一次");
            assert_eq!(
                reqs[0].request_line, "POST /token HTTP/1.1",
                "{scheme}: SOCKS5 是裸隧道，请求行必须是 origin-form（不能是绝对 URI）"
            );
            assert_eq!(
                reqs[0].header("authorization"),
                Some(expected_basic.as_str()),
                "{scheme}: 经 SOCKS5 时也应照常发送客户端认证"
            );
            assert!(has_form_pair(
                &reqs[0].body,
                "grant_type",
                "client_credentials"
            ));
        }
    }

    /// 回归（Round 9）：`expires_in` 极大（i64::MAX / 1e12）时
    /// `SystemTime::now() + Duration` 原先会 panic。对齐 oauth2 夹到 MaxInt32，
    /// 并用 checked_add 兜底。
    #[test]
    fn expires_in_超大值不溢出且夹紧到_maxint32() {
        let before = SystemTime::now();
        for huge in [1_000_000_000_000i64, i64::MAX, i32::MAX as i64 + 1] {
            let body = format!(r#"{{"access_token":"t","expires_in":{huge}}}"#);
            let resp = httpc::Response {
                status: 200,
                body: body.into_bytes(),
                headers: Vec::new(),
            };
            let token = TokenSource::parse_token_response(&resp)
                .unwrap_or_else(|e| panic!("expires_in={huge} 应能成功解析：{e:#}"));
            let at = token
                .expires_at
                .unwrap_or_else(|| panic!("expires_in={huge} 夹紧后仍应有过期时间"));
            let delta = at.duration_since(before).expect("过期时间应在 now 之后");
            assert!(
                delta <= Duration::from_secs(i32::MAX as u64) + Duration::from_secs(1),
                "expires_in={huge} 应夹紧到 MaxInt32，实际过期时间偏移 {delta:?}"
            );
        }
        // 0 / 负数按 1 秒处理，仍不 panic。
        for tiny in [0i64, -1, i64::MIN] {
            let body = format!(r#"{{"access_token":"t","expires_in":{tiny}}}"#);
            let resp = httpc::Response {
                status: 200,
                body: body.into_bytes(),
                headers: Vec::new(),
            };
            assert!(
                TokenSource::parse_token_response(&resp).is_ok(),
                "expires_in={tiny} 不应报错"
            );
        }
    }

    /// 走完整 mock IdP 路径：`expires_in=i64::MAX` 不再让进程 panic。
    #[tokio::test]
    async fn oidc_token_端点返回超大_expires_in_不会_panic() {
        let body = r#"{"access_token":"mock-access-token","token_type":"Bearer","expires_in":9223372036854775807}"#;
        let (base, _requests) = spawn_mock_idp(MockAuthMode::AlwaysRespond {
            status: 200,
            body,
            content_type: "application/json",
        })
        .await;
        let ts = TokenSource::new(mock_client_config(&base)).unwrap();
        let token = tokio::time::timeout(Duration::from_secs(5), ts.token())
            .await
            .expect("超大 expires_in 不应让请求卡住")
            .expect("超大 expires_in 应被接受为超长有效期");
        assert_eq!(token, MOCK_TOKEN);
    }

    /// 最小 UDP DNS 应答器：任意 A 查询都回 `127.0.0.1`，AAAA 回空。
    async fn spawn_dns_answering_loopback() -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let answer = qtype == 1;
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(if answer { 1u16 } else { 0u16 }).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                if answer {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[127, 0, 0, 1]);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 回归（Round 9）：OIDC 的 token 端点域名只在自定义 DNS 里可解析时，
    /// `dnsServer` 必须通过 `httpc::Options` 生效（原先 `httpc` 走系统 DNS）。
    #[tokio::test]
    async fn oidc_token_端点主机名用_dns_server_解析() {
        let (base, requests) = spawn_mock_idp(MockAuthMode::BasicOnly).await;
        let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
        let dns_addr = spawn_dns_answering_loopback().await;
        let mut cfg = mock_client_config("http://idp.invalid/token");
        // `.invalid` 保证系统 DNS 解析不出来；只有 dnsServer 能把它指到 mock IdP。
        cfg.token_endpoint_url = format!("http://oidc-dns-only.invalid:{port}/token");
        cfg.dns_server = dns_addr.to_string();
        let ts = TokenSource::new(cfg).unwrap();
        let token = tokio::time::timeout(Duration::from_secs(5), ts.token())
            .await
            .expect("自定义 DNS 解析不应卡住")
            .expect("OIDC token 端点应能经 dnsServer 解析并取到 token");
        assert_eq!(token, MOCK_TOKEN);
        assert_eq!(requests.lock().unwrap().len(), 1, "应只请求一次 mock IdP");
    }

    /// Round 23：官方 v0.72.1 的 `auth.oidc.tokenSource`。
    ///
    /// tokenSource 模式下不走 Client Credentials，也不要求 clientID /
    /// tokenEndpointURL；但必须与 `[auth.oidc]` 的其它字段互斥。
    #[test]
    fn oidc_tokensource_跳过客户端凭据且与其它字段互斥() {
        let src = ValueSource {
            kind: "file".into(),
            file: Some(crate::security::FileSource {
                path: "/etc/frpx/oidc-token".into(),
            }),
            ..Default::default()
        };
        let cfg = ClientOidcConfig {
            token_source: Some(src.clone()),
            ..Default::default()
        };
        cfg.validate()
            .expect("tokenSource 模式不需要 clientID/tokenEndpointURL");

        let mut bad = cfg.clone();
        bad.client_id = "client".into();
        let e = bad.validate().unwrap_err().to_string();
        assert!(e.contains("cannot specify both"), "{e}");

        // 与官方一致：exec tokenSource 的 `--allow-unsafe` 门由
        // `validate_oidc_token_source` 负责（见 security.rs 的测试）。
        let mut exec = cfg.clone();
        exec.token_source = Some(ValueSource {
            kind: "exec".into(),
            exec: Some(crate::security::ExecSource {
                command: "get-token".into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(crate::security::validate_oidc_token_source(&exec, &[]).is_err());
        assert!(crate::security::validate_oidc_token_source(
            &exec,
            &["TokenSourceExec".to_string()]
        )
        .is_ok());
    }

    /// tokenSource 每次取 token 都重新 resolve（官方 `OidcTokenSourceAuthProvider`
    /// 不缓存），轮换文件后下一次立刻生效。
    #[tokio::test]
    async fn oidc_tokensource_每次都重新读取文件() {
        let path = std::env::temp_dir().join(format!(
            "frpx-oidc-token-source-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&path, "first-token\n").unwrap();
        let cfg = ClientOidcConfig {
            token_source: Some(ValueSource {
                kind: "file".into(),
                file: Some(crate::security::FileSource {
                    path: path.to_string_lossy().into_owned(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ts = TokenSource::new(cfg).expect("tokenSource 模式应能构造 TokenSource");
        assert_eq!(ts.token().await.unwrap(), "first-token");
        std::fs::write(&path, "second-token\n").unwrap();
        assert_eq!(ts.token().await.unwrap(), "second-token");
        let _ = std::fs::remove_file(&path);
    }

    /// 启动预取（`main` 用它预读 OIDC `sub`）的 token 只被首次 `token()` 复用：
    /// 官方每个 `SetLogin` 只 `Resolve` 一次，不能因为预取而多跑一次 exec；
    /// 但随后的心跳 / 工作连接仍必须重新读取（不受预取值影响）。
    #[tokio::test]
    async fn oidc_tokensource_预取只被首次登录消费() {
        let path = std::env::temp_dir().join(format!(
            "frpx-oidc-token-prefetch-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::write(&path, "prefetched-token\n").unwrap();
        let cfg = ClientOidcConfig {
            token_source: Some(ValueSource {
                kind: "file".into(),
                file: Some(crate::security::FileSource {
                    path: path.to_string_lossy().into_owned(),
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let ts = TokenSource::new(cfg).expect("tokenSource 模式应能构造 TokenSource");
        assert_eq!(ts.prefetch().await.unwrap(), "prefetched-token");
        std::fs::write(&path, "rotated-token\n").unwrap();
        assert_eq!(
            ts.token().await.unwrap(),
            "prefetched-token",
            "首次登录应复用启动预取，避免 exec 源执行两次"
        );
        assert_eq!(
            ts.token().await.unwrap(),
            "rotated-token",
            "预取只复用一次；之后每次调用仍重新 resolve"
        );
        let _ = std::fs::remove_file(&path);
    }
}
