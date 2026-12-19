//! Round 27/29：OIDC JWKS 必须跟随 IdP 密钥轮换，且行为对齐官方 go-oidc。
//!
//! 官方 `RemoteKeySet.verify` 在缓存里找不到 `kid`（或缓存 key 验不过）时
//! **在本次 Verify 内同步**重新拉取 JWKS，再重试验签；不是丢给后台任务让
//! 第一次登录失败。Round 27 只实现了限速后台刷新；Round 29 改成：
//!
//! * 未知 `kid` / JWKS 过期（>15 分钟）/ JWKS 尚未加载 → 本次 `verify_token`
//!   内做单飞、限速、有界的同步刷新，然后用新 keys 重试；
//! * 并发验签共享同一次刷新（一个 leader 打 IdP，其余等待同一结果）；
//! * 刷新最长 10 秒（`JWKS_SYNC_REFRESH_TIMEOUT`，低于服务端 30 秒握手闸门）；
//! * 未知 kid 刷新失败直接拒绝（错误里同时带 kid 与刷新失败原因）；仅 stale
//!   时刷新失败回退旧 keys，不误伤仍有效的旧 token；
//! * 更新同一个 `Arc<OidcVerifier>` 内的 JWKS，不替换 verifier，subject 绑定不丢。
//!
//! 测试完全离线：本机 mock IdP + 真实 ES256 密钥，模拟 IdP 轮换 `kid` / 故障 /
//! 延迟。同步刷新会阻塞调用线程等待 IdP，因此使用多线程 Tokio runtime，让 mock
//! IdP 与刷新用的 future 能在其它 worker 上运行。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nfrp_common::auth::oidc::{OidcVerifier, ServerOidcConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// 最小 HTTP IdP（discovery + JWKS；明文 http，配 allowInsecureIssuer=true）
// ---------------------------------------------------------------------------

struct IdpState {
    /// 当前 JWKS 里的 key（每项是已经序列化好的 JWK JSON）。
    keys: Vec<String>,
    jwks_fetches: usize,
    /// 下次 JWKS 响应前的人工延迟（毫秒），用于并发/超时测试。
    jwks_delay_ms: u64,
    /// JWKS 端点的 HTTP 状态码（500 模拟 IdP 故障）。
    jwks_status: u16,
    /// 拼进 discovery 文档的算法声明片段（空串 = 文档不带该字段）。
    discovery_algs_json: String,
}

struct TestIdp {
    port: u16,
    state: Arc<Mutex<IdpState>>,
    handle: JoinHandle<()>,
}

impl TestIdp {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(IdpState {
            keys: Vec::new(),
            jwks_fetches: 0,
            jwks_delay_ms: 0,
            jwks_status: 200,
            discovery_algs_json: r#","id_token_signing_alg_values_supported":["ES256"]"#
                .to_string(),
        }));
        let task_state = state.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let state = task_state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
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
                        .split('?')
                        .next()
                        .unwrap_or("/")
                        .to_string();
                    let mut delay_ms = 0u64;
                    let (status, body) = match path.as_str() {
                        "/jwks" => {
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            st.jwks_fetches += 1;
                            delay_ms = st.jwks_delay_ms;
                            if st.jwks_status == 200 {
                                (
                                    "200 OK".to_string(),
                                    format!(r#"{{"keys":[{}]}}"#, st.keys.join(",")),
                                )
                            } else {
                                let reason = if st.jwks_status == 500 {
                                    "Internal Server Error"
                                } else {
                                    "Service Unavailable"
                                };
                                (
                                    format!("{} {reason}", st.jwks_status),
                                    r#"{"error":"idp temporarily unavailable"}"#.to_string(),
                                )
                            }
                        }
                        "/.well-known/openid-configuration" => (
                            "200 OK".to_string(),
                            format!(
                                r#"{{"issuer":"http://127.0.0.1:{port}","jwks_uri":"http://127.0.0.1:{port}/jwks"{}}}"#,
                                state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .discovery_algs_json
                            ),
                        ),
                        _ => (
                            "404 Not Found".to_string(),
                            r#"{"error":"not found"}"#.to_string(),
                        ),
                    };
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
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
            state,
            handle,
        }
    }

    fn issuer(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn set_keys(&self, keys: Vec<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.keys = keys;
    }

    fn set_jwks_delay_ms(&self, delay_ms: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.jwks_delay_ms = delay_ms;
    }

    fn set_jwks_status(&self, status: u16) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.jwks_status = status;
    }

    fn set_discovery_algs_json(&self, fragment: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.discovery_algs_json = fragment.to_string();
    }

    fn jwks_fetches(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .jwks_fetches
    }
}

impl Drop for TestIdp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

// ---------------------------------------------------------------------------
// ES256 测试密钥与 JWT 签名（与 oidc_idp_e2e.rs 同一套做法）
// ---------------------------------------------------------------------------

struct SigningKey {
    kid: String,
    pair: EcdsaKeyPair,
}

impl SigningKey {
    fn generate(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("生成 P-256 私钥失败")
            .as_ref()
            .to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
            .expect("载入 P-256 私钥失败");
        Self {
            kid: kid.to_string(),
            pair,
        }
    }

    fn jwk_json(&self) -> String {
        let p = self.pair.public_key().as_ref();
        assert_eq!(p.len(), 65, "P-256 无压缩公钥必须是 65 字节");
        format!(
            r#"{{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":"{}","x":"{}","y":"{}"}}"#,
            self.kid,
            URL_SAFE_NO_PAD.encode(&p[1..33]),
            URL_SAFE_NO_PAD.encode(&p[33..65])
        )
    }

    fn sign_token(&self, issuer: &str, sub: &str) -> String {
        self.sign_token_with_kid(issuer, sub, &self.kid)
    }

    fn sign_token_with_kid(&self, issuer: &str, sub: &str, header_kid: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{header_kid}"}}"#);
        let claims = serde_json::json!({
            "iss": issuer,
            "sub": sub,
            "exp": now + 3600,
            "nbf": now - 60,
        })
        .to_string();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = self
            .pair
            .sign(&rng, signing_input.as_bytes())
            .expect("ES256 签名失败");
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

fn make_verifier(idp: &TestIdp) -> Arc<OidcVerifier> {
    OidcVerifier::new(ServerOidcConfig {
        issuer: idp.issuer(),
        allow_insecure_issuer: true,
        ..Default::default()
    })
    .expect("构造 OidcVerifier")
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

/// 未知 `kid`：**第一次** `verify_token` 就同步刷新并验签成功（不再等重试）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_kid_triggers_synchronous_jwks_refresh_and_recovers() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);

    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    assert_eq!(idp.jwks_fetches(), 1);
    let token_a = key_a.sign_token(&idp.issuer(), "alice");
    verifier.verify_token(&token_a).expect("初始密钥应能验签");

    // IdP 轮换签名密钥：旧 JWKS 里没有 kid-b。
    idp.set_keys(vec![key_b.jwk_json()]);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let payload = verifier
        .verify_token(&token_b)
        .expect("未知 kid 应在本次 verify 内同步刷新 JWKS，第一次就验签成功");
    assert_eq!(payload.get("sub").and_then(|v| v.as_str()), Some("alice"));
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "未知 kid 只应触发一次同步 JWKS 拉取（初始 1 次 + 刷新 1 次）"
    );
}

/// JWKS 超过 15 分钟：本次 verify 先同步刷新；刷新后新 key 立即生效。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_jwks_triggers_synchronous_refresh() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);

    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    let token_a = key_a.sign_token(&idp.issuer(), "alice");
    verifier.verify_token(&token_a).expect("初始密钥应能验签");

    // IdP 现在发布 A+B，但把 verifier 缓存标记为 16 分钟前（不真等 15 分钟）。
    idp.set_keys(vec![key_a.jwk_json(), key_b.jwk_json()]);
    verifier.mark_jwks_stale_for_test();
    verifier
        .verify_token(&token_a)
        .expect("过期 JWKS 里的旧 key 仍能验证当前 token");

    assert_eq!(
        idp.jwks_fetches(),
        2,
        "JWKS 过期应在 verify 返回前完成一次同步刷新"
    );
    let token_b = key_b.sign_token(&idp.issuer(), "bob");
    verifier
        .verify_token(&token_b)
        .expect("同步刷新后的新 key 应立即生效");
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "过期只应触发一次同步刷新（新 token 不需要再刷新）"
    );
}

/// 未知 kid 的高频失败会被限速：限速窗口内只打一次 JWKS 端点。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn synchronous_refresh_is_rate_limited() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    let key_unknown = SigningKey::generate("kid-unknown");
    idp.set_keys(vec![key_a.jwk_json()]);

    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    assert_eq!(idp.jwks_fetches(), 1);

    // 换成一个 JWKS 里永远没有的 kid：每次验签都失败，也都想触发刷新。
    idp.set_keys(vec![key_b.jwk_json()]);
    let token_unknown = key_unknown.sign_token(&idp.issuer(), "eve");
    assert!(verifier.verify_token(&token_unknown).is_err());
    assert_eq!(idp.jwks_fetches(), 2, "第一次未知 kid 应同步刷新一次");

    for _ in 0..25 {
        let err = verifier
            .verify_token(&token_unknown)
            .expect_err("未知 kid 仍应验签失败");
        assert!(format!("{err:#}").contains("kid-unknown"), "{err:#}");
    }
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "限速窗口内的连续未知 kid 失败不应重复请求 JWKS"
    );
}

/// 同步刷新是就地更新同一 verifier：已登录会话的 subject 绑定必须保留，
/// 且轮换后的新 token 仍能通过 `verify_post_login`（心跳 / 工作连接路径）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jwks_rotation_preserves_existing_subject_bindings() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);

    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    let token_a = key_a.sign_token(&idp.issuer(), "alice");
    assert_eq!(
        verifier
            .remember_subject(&token_a, "run-keep")
            .expect("登录时验签"),
        "alice"
    );
    assert_eq!(verifier.subject_for("run-keep").as_deref(), Some("alice"));

    // IdP 轮换 kid；旧会话仍然在线，下一次心跳/工作连接带着新 token。
    idp.set_keys(vec![key_b.jwk_json()]);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    verifier
        .verify_post_login(&token_b, "心跳", "run-keep")
        .expect("轮换后同一会话的新 token 应在第一次心跳校验时同步刷新并成功");
    assert_eq!(
        verifier.subject_for("run-keep").as_deref(),
        Some("alice"),
        "JWKS 刷新不能替换 verifier 或清空 subject 绑定表"
    );
    assert_eq!(idp.jwks_fetches(), 2);
}

/// 初始 JWKS 尚未加载（未调用 `refresh()`）：第一次 verify 也按 go-oidc 语义
/// 同步加载 JWKS 后验签，而不是直接报“JWKS 尚未加载”。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_before_initial_refresh_loads_jwks_synchronously() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    let token_a = key_a.sign_token(&idp.issuer(), "alice");

    verifier
        .verify_token(&token_a)
        .expect("JWKS 未加载时 verify 应同步拉取并验签成功");
    assert_eq!(idp.jwks_fetches(), 1);
}

/// 并发未知 kid 验签只允许一次同步刷新：所有调用共享 leader 的结果，
/// 全部成功且 JWKS 只多拉一次。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_unknown_kid_verifications_share_one_refresh() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    assert_eq!(idp.jwks_fetches(), 1);

    idp.set_keys(vec![key_b.jwk_json()]);
    // 拖慢 JWKS 响应，确保多个 verify 任务真正重叠在刷新窗口里。
    idp.set_jwks_delay_ms(300);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let verifier = verifier.clone();
        let token = token_b.clone();
        tasks.push(tokio::spawn(async move { verifier.verify_token(&token) }));
    }
    for task in tasks {
        task.await
            .expect("并发 verify 任务不应 panic")
            .expect("并发未知 kid 验签应共享一次刷新并最终成功");
    }
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "8 个并发未知 kid 验签只能触发一次同步 JWKS 刷新（初始 1 + 共享 1）"
    );
}

/// 并发未知 kid + IdP 故障：仍只尝试一次刷新；所有调用都拿到错误且不重复打 IdP。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refresh_failure_is_single_flight() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");

    idp.set_keys(vec![key_b.jwk_json()]);
    idp.set_jwks_status(500);
    idp.set_jwks_delay_ms(200);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let verifier = verifier.clone();
        let token = token_b.clone();
        tasks.push(tokio::spawn(async move { verifier.verify_token(&token) }));
    }
    for task in tasks {
        let err = task
            .await
            .expect("并发 verify 任务不应 panic")
            .expect_err("JWKS 持续 500 时验签应失败");
        let msg = format!("{err:#}");
        assert!(msg.contains("kid-b"), "错误应指出未知 kid：{msg}");
    }
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "并发失败也只应尝试一次同步刷新（等待者复用同一失败结果）"
    );
}

/// 未知 kid + 刷新失败：有界失败、带原因；限速窗口内不再打 IdP，窗口过后可恢复。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_kid_refresh_failure_is_bounded_and_rate_limited() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");

    idp.set_keys(vec![key_b.jwk_json()]);
    idp.set_jwks_status(500);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let err = verifier
        .verify_token(&token_b)
        .expect_err("刷新 JWKS 失败时未知 kid 必须被拒");
    let msg = format!("{err:#}");
    assert!(msg.contains("kid-b"), "错误应指出未知 kid：{msg}");
    assert!(
        msg.contains("同步刷新 JWKS 失败"),
        "错误应带刷新失败原因：{msg}"
    );
    assert_eq!(idp.jwks_fetches(), 2);

    // 限速窗口内：不再访问 IdP，直接失败。
    let err = verifier
        .verify_token(&token_b)
        .expect_err("限速窗口内仍应失败");
    assert!(format!("{err:#}").contains("限速窗口"), "{err:#}");
    assert_eq!(idp.jwks_fetches(), 2, "限速窗口内不应再次请求 JWKS");

    // 模拟限速窗口过去 + IdP 恢复：下一次 verify 同步刷新后成功。
    idp.set_jwks_status(200);
    verifier.clear_refresh_rate_limit_for_test();
    verifier
        .verify_token(&token_b)
        .expect("IdP 恢复且限速窗口过后应能同步刷新并验签成功");
    assert_eq!(idp.jwks_fetches(), 3);
}

/// stale 刷新失败不能误伤仍有效的旧 token：回退旧 keys 继续验签。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_refresh_failure_falls_back_to_cached_keys() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    let token_a = key_a.sign_token(&idp.issuer(), "alice");
    let token_b = key_b.sign_token(&idp.issuer(), "bob");
    verifier.verify_token(&token_a).expect("初始密钥应能验签");

    // JWKS 过期 + IdP 故障：刷新失败，但旧 key 仍有效的 token 必须通过。
    idp.set_jwks_status(500);
    verifier.mark_jwks_stale_for_test();
    verifier
        .verify_token(&token_a)
        .expect("stale 刷新失败时应回退旧 keys，不应误伤有效 token");
    assert_eq!(idp.jwks_fetches(), 2, "stale 应尝试过一次同步刷新");

    // IdP 恢复、限速窗口过去、发布新 key：下一次 stale verify 刷新成功。
    idp.set_jwks_status(200);
    idp.set_keys(vec![key_a.jwk_json(), key_b.jwk_json()]);
    verifier.clear_refresh_rate_limit_for_test();
    verifier.mark_jwks_stale_for_test();
    verifier.verify_token(&token_a).expect("刷新恢复后仍应通过");
    assert_eq!(idp.jwks_fetches(), 3);
    verifier
        .verify_token(&token_b)
        .expect("刷新恢复后的新 key 应生效");
    assert_eq!(idp.jwks_fetches(), 3);
}

/// 同步刷新超时有界：IdP 挂起时 verify 按测试超时返回错误，不会无限阻塞；
/// 超时窗口内的后续 verify 走限速快速失败，IdP 恢复后可重新刷新。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_refresh_timeout_is_bounded_and_rate_limited() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    verifier.set_sync_refresh_timeout_for_test(Duration::from_millis(250));

    idp.set_keys(vec![key_b.jwk_json()]);
    idp.set_jwks_delay_ms(2_000);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let started = Instant::now();
    let err = verifier
        .verify_token(&token_b)
        .expect_err("IdP 挂起超过同步刷新超时时必须失败");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "同步刷新必须被 250ms 超时截断，实际等待 {elapsed:?}"
    );
    let msg = format!("{err:#}");
    assert!(msg.contains("超时"), "错误应说明刷新超时：{msg}");
    assert!(msg.contains("kid-b"), "错误应保留未知 kid 信息：{msg}");
    assert_eq!(idp.jwks_fetches(), 2);

    // 刚超时过：限速窗口内直接失败，不再等待 2 秒。
    let started = Instant::now();
    let err = verifier
        .verify_token(&token_b)
        .expect_err("限速窗口内应快速失败");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "限速窗口内不应再次等待 IdP"
    );
    assert!(format!("{err:#}").contains("限速窗口"), "{err:#}");
    assert_eq!(idp.jwks_fetches(), 2);

    // IdP 恢复 + 清限速：再次 verify 成功。
    idp.set_jwks_delay_ms(0);
    verifier.clear_refresh_rate_limit_for_test();
    verifier
        .verify_token(&token_b)
        .expect("IdP 恢复后同步刷新应成功");
    assert_eq!(idp.jwks_fetches(), 3);
}

/// discovery 的 `id_token_signing_alg_values_supported` 必须像 go-oidc 一样限制
/// 允许的 JWT alg；缺失该字段时 go-oidc 默认只允许 `RS256`。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_signing_algs_restrict_token_alg() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    idp.set_keys(vec![key_a.jwk_json()]);
    idp.set_discovery_algs_json(r#","id_token_signing_alg_values_supported":["RS256"]"#);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    let token_a = key_a.sign_token(&idp.issuer(), "alice");
    let err = verifier
        .verify_token(&token_a)
        .expect_err("ES256 token 不在 discovery 声明的 RS256 中，必须拒绝");
    let msg = format!("{err:#}");
    assert!(msg.contains("alg") && msg.contains("RS256"), "{msg}");
    assert_eq!(idp.jwks_fetches(), 1, "alg 被拒不应触发 JWKS 刷新");

    // 缺失算法声明：go-oidc 的默认是只允许 RS256。
    idp.set_discovery_algs_json("");
    let verifier2 = make_verifier(&idp);
    verifier2.refresh().await.expect("第二次 discovery + JWKS");
    let err = verifier2
        .verify_token(&token_a)
        .expect_err("缺算法声明时默认只允许 RS256");
    assert!(format!("{err:#}").contains("RS256"), "{err:#}");

    // JSON null 在 Go 的 []string 里解成 nil ⇒ 同样走默认 RS256。
    idp.set_discovery_algs_json(r#","id_token_signing_alg_values_supported":null"#);
    let verifier3 = make_verifier(&idp);
    verifier3.refresh().await.expect("第三次 discovery + JWKS");
    let err = verifier3
        .verify_token(&token_a)
        .expect_err("算法声明为 null 时默认只允许 RS256");
    assert!(format!("{err:#}").contains("RS256"), "{err:#}");
}

/// go-oidc 用 `keyID == "" || key.KeyID == keyID` 选 key：header 的 `kid`
/// 缺失或为空串都视为“未指定”，应尝试全部候选 key。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_kid_header_tries_all_keys_like_go_oidc() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    let token_empty_kid = key_a.sign_token_with_kid(&idp.issuer(), "alice", "");
    verifier
        .verify_token(&token_empty_kid)
        .expect("header kid 为空串时应回退为尝试全部 JWKS key");
    assert_eq!(idp.jwks_fetches(), 1, "成功验签不应触发刷新");
}

/// 验签也可能从 `spawn_blocking` 的阻塞线程调用：同步刷新不能在其中 panic
/// （`block_in_place` 只适用于 runtime worker；这里验证实际行为）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_kid_sync_refresh_works_from_spawn_blocking() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    let key_b = SigningKey::generate("kid-b");
    idp.set_keys(vec![key_a.jwk_json()]);
    let verifier = make_verifier(&idp);
    verifier.refresh().await.expect("初始 JWKS 拉取");
    idp.set_keys(vec![key_b.jwk_json()]);
    let token_b = key_b.sign_token(&idp.issuer(), "alice");
    let result = tokio::task::spawn_blocking(move || verifier.verify_token(&token_b))
        .await
        .expect("spawn_blocking 任务不应 panic");
    assert!(
        result.is_ok(),
        "spawn_blocking 线程内同步刷新应成功：{:#}",
        result.err().unwrap()
    );
    assert_eq!(idp.jwks_fetches(), 2);
}

/// Round 30 review P2：冷启动时 `allowed_signing_algs` 初始为 `None`。
/// 首次 `verify_token` 的同步刷新刚加载 discovery（RS256-only）后必须重新
/// 检查 allowlist；ES256 token 第一次就必须被拒，不能因为刷新前读过旧
/// `None` 而放行。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_start_sync_refresh_enforces_discovery_signing_algs() {
    let idp = TestIdp::start().await;
    let key_a = SigningKey::generate("kid-a");
    idp.set_keys(vec![key_a.jwk_json()]);
    idp.set_discovery_algs_json(r#","id_token_signing_alg_values_supported":["RS256"]"#);
    let verifier = make_verifier(&idp); // 不先 refresh：没有 JWKS、allowlist 为 None
    let token_a = key_a.sign_token(&idp.issuer(), "alice"); // ES256
    let err = verifier
        .verify_token(&token_a)
        .expect_err("冷启动同步刷新加载 RS256-only discovery 后，ES256 首次验签也必须被拒");
    let msg = format!("{err:#}");
    assert!(msg.contains("ES256"), "错误应指出 token 的 alg：{msg}");
    assert!(
        msg.contains("RS256"),
        "错误应包含 discovery 声明的算法：{msg}"
    );
    assert_eq!(
        idp.jwks_fetches(),
        1,
        "首次 verify 应已同步拉取一次 JWKS（RS256-only 的 discovery 已生效）"
    );
}
