//! Round 27：OIDC JWKS 在初始加载成功后必须还能跟随 IdP 轮换刷新。
//!
//! 修复前 `OidcVerifier::refresh()` 只在启动时调一次；`verify_token` 发现未知
//! `kid` 或 JWKS 超过 15 分钟时只打一条 debug 日志，永远不会重新拉取。官方
//! go-oidc `RemoteKeySet` 在缓存里没有 `kid` 时会重新请求 JWKS（OpenID Connect
//! Core 推荐的密钥轮换策略），因此 IdP 一换签名密钥，NFRP 就只能靠重启服务端。
//!
//! 现在 `verify_token` 在以下情况触发**限速的后台刷新**：
//! * JWKS 已过期（>15 分钟）；
//! * 未知 `kid`；
//! * 候选 key 全都没验过签名（同 `kid` 换密钥材料）。
//!
//! 后台刷新更新的是同一个 `Arc<OidcVerifier>` 内的 JWKS，不替换 verifier，
//! 因此已登录会话的 subject 绑定不丢。测试完全离线：本机 mock IdP + 真实
//! ES256 密钥，模拟 IdP 轮换 `kid`。

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
                    let (status, body) = match path.as_str() {
                        "/jwks" => {
                            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                            st.jwks_fetches += 1;
                            ("200 OK", format!(r#"{{"keys":[{}]}}"#, st.keys.join(",")))
                        }
                        "/.well-known/openid-configuration" => (
                            "200 OK",
                            format!(
                                r#"{{"issuer":"http://127.0.0.1:{port}","jwks_uri":"http://127.0.0.1:{port}/jwks"}}"#
                            ),
                        ),
                        _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let header = format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{}"}}"#, self.kid);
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

/// 轮询等待条件成立（后台刷新是异步任务，不用固定 sleep 赌时序）。
async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if cond() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("等待超时：{what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

/// 未知 `kid`：本次验签失败并触发后台刷新；刷新完成后重试成功。
#[tokio::test]
async fn unknown_kid_triggers_background_jwks_refresh_and_recovers() {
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
    let err = verifier
        .verify_token(&token_b)
        .expect_err("旧 JWKS 里没有 kid-b，本次验签应失败");
    let msg = format!("{err:#}");
    assert!(msg.contains("kid-b"), "错误应指出未知 kid：{msg}");
    assert!(msg.contains("后台刷新"), "错误应说明已触发后台刷新：{msg}");

    // 后台刷新完成后，同一个 verifier 重试即可用新 kid 验签。
    wait_until("后台刷新后能验证 kid-b", || {
        verifier.verify_token(&token_b).is_ok()
    })
    .await;
    assert_eq!(idp.jwks_fetches(), 2, "未知 kid 只能触发一次后台 JWKS 拉取");
    assert_eq!(
        verifier
            .verify_token(&token_b)
            .unwrap()
            .get("sub")
            .and_then(|v| v.as_str()),
        Some("alice")
    );
}

/// JWKS 超过 15 分钟：即使当前 token 仍能用旧 key 验过，也触发后台刷新；
/// 刷新完成后新 key 立即生效。
#[tokio::test]
async fn stale_jwks_triggers_background_refresh() {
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

    wait_until("过期后后台刷新拉到新 JWKS", || {
        idp.jwks_fetches() >= 2
    })
    .await;
    let token_b = key_b.sign_token(&idp.issuer(), "bob");
    wait_until("刷新后的新 key 立即生效", || {
        verifier.verify_token(&token_b).is_ok()
    })
    .await;
    assert_eq!(
        idp.jwks_fetches(),
        2,
        "过期只应触发一次后台刷新（无未知 kid 重试）"
    );
}

/// 未知 kid 的高频失败会被限速：限速窗口内只打一次 JWKS 端点。
#[tokio::test]
async fn background_refresh_is_rate_limited() {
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
    wait_until("第一次后台刷新完成", || idp.jwks_fetches() >= 2).await;
    // 给后台任务一点时间跑完收尾（写 jwks、复位 in_flight）。
    tokio::time::sleep(Duration::from_millis(100)).await;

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

/// 后台刷新是就地更新同一 verifier：已登录会话的 subject 绑定必须保留，
/// 且轮换后的新 token 仍能通过 `verify_post_login`（心跳 / 工作连接路径）。
#[tokio::test]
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
    wait_until("轮换后同一会话的新 token 能通过校验", || {
        verifier
            .verify_post_login(&token_b, "心跳", "run-keep")
            .is_ok()
    })
    .await;
    assert_eq!(
        verifier.subject_for("run-keep").as_deref(),
        Some("alice"),
        "JWKS 刷新不能替换 verifier 或清空 subject 绑定表"
    );
}
