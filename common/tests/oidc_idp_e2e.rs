//! ★ v0.6.5：真实 IdP 的端到端 OIDC 测试。
//!
//! # 为什么需要它
//!
//! 之前的 27 条 OIDC 测试全是**纯函数级**：DER 编码、base64url、JWT 分段解析。
//! 它们证明不了"这套代码能和**真的 IdP** 说上话"—— 缺少的正是最容易出问题的部分：
//!
//! * discovery 文档的实际字段名与 URL 拼接；
//! * JWKS 里 EC 公钥的 `x`/`y` 编码与 aws-lc-rs 期望的格式是否对得上；
//! * ES256 签名验证的**端到端**链路（header.alg → kid → JWK → aws-lc-rs）；
//! * 密钥轮换后能否重新拉到新密钥；
//! * 恶意 JWKS（畸形 / 空 / 假密钥）会不会被静默接受。
//!
//! # 做法
//!
//! 在本机起一个**最小 HTTP server** 扮演 IdP：提供
//! `/.well-known/openid-configuration` 与 `/jwks`，并用真实的 ECDSA P-256
//! 密钥对签发 JWT。这样整条链路（HTTP 拉取 → JSON 解析 → JWKS → 签名验证）
//! 都被真实地跑一遍。
//!
//! 走的是 `http://127.0.0.1`，因此配置里必须开 `allowInsecureIssuer`——
//! 那正是它存在的理由（生产默认要求 https，见 `discover()` 里的 M9 修复）。

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair};
use frpx_common::auth::oidc::{OidcVerifier, ServerOidcConfig};
use frpx_common::security::AuthProvider;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// 最小 HTTP server（只回固定内容，够 OIDC discovery / JWKS 用）
// ---------------------------------------------------------------------------

/// 起一个只回 JSON 的 server。`routes` 是 (路径, body) 列表。
///
/// 返回 `(base_url, JoinHandle)`。**不用真实框架**：这里只需要"能被 httpc 拉到"，
/// 引入 axum/warp 之类只为测试反而增加依赖面。
async fn spawn_json_server(routes: Vec<(String, String)>) -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定测试 IdP 失败");
    let addr = l.local_addr().expect("local_addr");
    let routes = Arc::new(routes);

    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                // 取请求行里的路径（忽略 query）
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .split('?')
                    .next()
                    .unwrap_or("/")
                    .to_string();

                let found = routes.iter().find(|(p, _)| *p == path);
                let (code, body) = match found {
                    Some((_, b)) => (200, b.clone()),
                    None => (404, "{\"error\":\"not found\"}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {code} {}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    if code == 200 { "OK" } else { "Not Found" },
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), h)
}

// ---------------------------------------------------------------------------
// ECDSA P-256 密钥与 JWT
// ---------------------------------------------------------------------------

/// 一把 P-256 签名密钥。
struct SigningKey {
    kid: String,
    pair: EcdsaKeyPair,
}

impl SigningKey {
    /// 生成一把新密钥。用 aws-lc-rs 自己的 `generate_pkcs8`，避免额外依赖。
    fn generate(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .expect("生成 P-256 私钥失败")
        .as_ref()
        .to_vec();
        let pair = EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &pkcs8,
        )
        .expect("载入 P-256 私钥失败");
        Self {
            kid: kid.to_string(),
            pair,
        }
    }
}

fn b64u(b: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    URL_SAFE_NO_PAD.encode(b)
}

/// 把 EC 公钥的 `x`/`y` 从 aws-lc-rs 的无压缩点里拆出来。
///
/// aws-lc-rs 的 `public_key().as_ref()` 对 P-256 返回 **65 字节**：
/// `0x04 || X(32) || Y(32)`。
fn public_xy(key: &SigningKey) -> (Vec<u8>, Vec<u8>) {
    let p = key.pair.public_key().as_ref();
    assert_eq!(
        p.len(),
        65,
        "P-256 无压缩公钥必须是 65 字节，实际 {}",
        p.len()
    );
    assert_eq!(p[0], 0x04, "首字节应为未压缩点标记 0x04");
    (p[1..33].to_vec(), p[33..65].to_vec())
}

/// 构造一份 JWKS，只含给定的密钥。
fn jwks_doc(keys: &[&SigningKey]) -> String {
    let entries: Vec<String> = keys
        .iter()
        .map(|k| {
            let (x, y) = public_xy(k);
            format!(
                "{{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"sig\",\"alg\":\"ES256\",\
                 \"kid\":\"{}\",\"x\":\"{}\",\"y\":\"{}\"}}",
                k.kid,
                b64u(&x),
                b64u(&y)
            )
        })
        .collect();
    format!("{{\"keys\":[{}]}}", entries.join(","))
}

/// 用给定密钥签一个 JWT（ES256）。
///
/// aws-lc-rs 的 `ECDSA_P256_SHA256_FIXED_SIGNING` 输出 64 字节 `r||s`，
/// 而 JWS 的 ES256 签名格式**正是** `r||s`（不是 DER）—— 这也是选 FIXED 的原因。
fn sign_jwt(key: &SigningKey, claims: &str) -> String {
    let header = format!(
        "{{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"{}\"}}",
        key.kid
    );
    let signing_input = format!("{}.{}", b64u(header.as_bytes()), b64u(claims.as_bytes()));
    let rng = SystemRandom::new();
    let sig = key
        .pair
        .sign(&rng, signing_input.as_bytes())
        .expect("ES256 签名失败");
    format!("{signing_input}.{}", b64u(sig.as_ref()))
}

/// 起一个迷你 IdP，返回 `(issuer, jwks 可变内容, 关闭句柄)`。
///
/// 为了测"密钥轮换"，JWKS 内容必须能改 —— 所以用 `Arc<Mutex<...>>` 共享，
/// 但 server 那边每次请求都重新读，等价于"IdP 换了密钥"。
async fn spawn_idp(
    jwks_shared: Arc<std::sync::Mutex<String>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定测试 IdP 失败");
    let addr = l.local_addr().expect("local_addr");
    let issuer = format!("http://{addr}");
    let issuer_for_doc = issuer.clone();

    let h = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            let jwks = jwks_shared.clone();
            let issuer = issuer_for_doc.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .split('?')
                    .next()
                    .unwrap_or("/")
                    .to_string();

                let (code, body) = match path.as_str() {
                    "/.well-known/openid-configuration" => (
                        200,
                        format!(
                            "{{\"issuer\":\"{issuer}\",\"jwks_uri\":\"{issuer}/jwks\",\
                             \"authorization_endpoint\":\"{issuer}/auth\",\
                             \"token_endpoint\":\"{issuer}/token\",\
                             \"id_token_signing_alg_values_supported\":[\"ES256\"]}}"
                        ),
                    ),
                    "/jwks" => (200, jwks.lock().unwrap_or_else(|e| e.into_inner()).clone()),
                    _ => (404, "{\"error\":\"not found\"}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {code} {}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    if code == 200 { "OK" } else { "Not Found" },
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            });
        }
    });
    (issuer, h)
}

fn cfg_for(issuer: &str, audience: &str) -> ServerOidcConfig {
    ServerOidcConfig {
        issuer: issuer.to_string(),
        audience: audience.to_string(),
        // 测试里 issuer 是 http://127.0.0.1，必须显式允许明文 ——
        // 生产默认要求 https（见 discover() 的 M9 修复）
        allow_insecure_issuer: true,
        ..Default::default()
    }
}

/// 签一个带指定 `sub` 字段片段（含末尾逗号，空串表示完全不带 `sub`）的
/// access token。`issuer` / `audience` / `exp` 可由调用方改坏，用来验证
/// 缺少 `sub` 时其他 claims 校验仍然生效。
fn sign_access_token(
    key: &SigningKey,
    issuer: &str,
    audience: &str,
    sub_field: &str,
    exp: u64,
) -> String {
    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"aud\":\"{audience}\",{sub_field}\"exp\":{exp},\"iat\":{now}}}"
    );
    sign_jwt(key, &claims)
}

/// 登录必须失败；把 anyhow 的错误链展开成字符串供断言。
fn login_error(auth: &AuthProvider, token: &str, ts: i64, run_id: &str) -> String {
    match auth.verify_login_pending(token, ts, run_id, 300) {
        Ok(_) => panic!("run {run_id}: 本应被拒绝的 token 却登录成功"),
        Err(e) => format!("{e:#}"),
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

/// ★ 主干：真实 discovery + 真实 JWKS + 真 ES256 签名，验证通过。
#[tokio::test]
async fn 真实_idp_discovery_与_jwks_与_es256_端到端() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "frpx-test")).expect("构造验证器");
    v.refresh().await.expect("拉取 discovery + JWKS 失败");

    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"aud\":\"frpx-test\",\"sub\":\"alice\",\
         \"exp\":{},\"iat\":{}}}",
        now + 3600,
        now
    );
    let tok = sign_jwt(&key, &claims);

    let v2 = v.verify_token(&tok).expect("真实签名必须验证通过");
    assert_eq!(v2.get("sub").and_then(|x| x.as_str()), Some("alice"));
}

/// ★ 密钥轮换：IdP 换了密钥后，`refresh()` 必须能拉到新 key 并验证新 token。
///
/// 这是"长时间运行的进程"必须过的关：IdP 定期轮换签名密钥，
/// 如果只在启动时拉一次，几小时后就所有 token 都验不过。
#[tokio::test]
async fn 真实_idp_密钥轮换后仍能验证() {
    let k1 = SigningKey::generate("kid-old");
    let shared = Arc::new(std::sync::Mutex::new(jwks_doc(&[&k1])));
    let (issuer, _h) = spawn_idp(shared.clone()).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    v.refresh().await.expect("首次拉 JWKS");

    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"sub\":\"bob\",\"exp\":{}}}",
        now + 3600
    );
    // 旧密钥能验过
    assert!(v.verify_token(&sign_jwt(&k1, &claims)).is_ok());

    // IdP 轮换：换成一把全新密钥（旧 kid 消失）
    let k2 = SigningKey::generate("kid-new");
    *shared.lock().unwrap_or_else(|e| e.into_inner()) = jwks_doc(&[&k2]);

    // 新 token 用新 key 签，但本地缓存还只有旧 key ⇒ 现在应当失败
    let new_tok = sign_jwt(&k2, &claims);
    assert!(
        v.verify_token(&new_tok).is_err(),
        "还没刷新就不该验过新密钥签的 token（否则说明缓存没生效）"
    );

    // 刷新后就能验过
    v.refresh().await.expect("轮换后拉 JWKS 失败");
    let ok = v
        .verify_token(&new_tok)
        .expect("刷新后新密钥签的 token 必须能验过");
    assert_eq!(ok.get("sub").and_then(|x| x.as_str()), Some("bob"));
}

/// 未知 kid（签名密钥不在 JWKS 里）必须拒绝 —— 不能"找不到 key 就放行"。
#[tokio::test]
async fn 未知_kid_必须拒绝() {
    let key = SigningKey::generate("kid-known");
    let other = SigningKey::generate("kid-unknown");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    v.refresh().await.expect("拉 JWKS");

    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"sub\":\"x\",\"exp\":{}}}",
        now + 3600
    );
    let tok = sign_jwt(&other, &claims);
    assert!(
        v.verify_token(&tok).is_err(),
        "签名密钥不在 JWKS 里时必须拒绝"
    );
}

/// 签名被改一个字节必须拒绝（防止"验签算了但没比对结果"这类低级错误）。
#[tokio::test]
async fn 签名被篡改必须拒绝() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    v.refresh().await.expect("拉 JWKS");

    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"sub\":\"x\",\"exp\":{}}}",
        now + 3600
    );
    let tok = sign_jwt(&key, &claims);
    assert!(v.verify_token(&tok).is_ok(), "原签名应当通过");

    // 改签名的最后一个字符
    let mut tampered = tok.clone();
    let last = tampered.pop().expect("非空");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    assert!(v.verify_token(&tampered).is_err(), "篡改签名必须拒绝");
}

/// 恶意 JWKS：空 keys 必须**明确报错**，不能当成"没有密钥于是全放行"。
#[tokio::test]
async fn 恶意_jwks_空密钥集要报错() {
    let shared = Arc::new(std::sync::Mutex::new("{\"keys\":[]}".to_string()));
    let (issuer, _h) = spawn_idp(shared).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    let err = v.refresh().await.expect_err("空 JWKS 必须被拒");
    assert!(
        err.to_string().contains("没有任何密钥"),
        "错误信息要说清是空密钥集：{err}"
    );
}

/// 恶意 JWKS：畸形 JSON 必须报错。
#[tokio::test]
async fn 恶意_jwks_畸形_json_要报错() {
    let shared = Arc::new(std::sync::Mutex::new("this is not json".to_string()));
    let (issuer, _h) = spawn_idp(shared).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    assert!(v.refresh().await.is_err(), "畸形 JWKS 必须被拒");
}

/// 恶意 JWKS：`x`/`y` 是垃圾 base64 时，验证必须失败而不是 panic。
#[tokio::test]
async fn 恶意_jwks_垃圾坐标不崩溃() {
    let bogus = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"kid-1\",\
                  \"x\":\"!!!not-base64!!!\",\"y\":\"$$$$\"}]}";
    let shared = Arc::new(std::sync::Mutex::new(bogus.to_string()));
    let (issuer, _h) = spawn_idp(shared).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "")).expect("构造验证器");
    // refresh 可能成功（JSON 结构合法），但用该 key 验签必须失败
    let _ = v.refresh().await;
    let now = frpx_common::util::now_unix_secs();
    let claims = format!(
        "{{\"iss\":\"{issuer}\",\"sub\":\"x\",\"exp\":{}}}",
        now + 3600
    );
    let fake = SigningKey::generate("kid-1");
    let tok = sign_jwt(&fake, &claims);
    assert!(
        v.verify_token(&tok).is_err(),
        "垃圾坐标的公钥不能验过任何签名"
    );
}

/// discovery 文档缺失 `jwks_uri` 时必须报错。
#[tokio::test]
async fn discovery_缺_jwks_uri_要报错() {
    let (base, _h) = spawn_json_server(vec![(
        "/.well-known/openid-configuration".to_string(),
        "{\"issuer\":\"http://x\"}".to_string(),
    )])
    .await;
    let v = OidcVerifier::new(cfg_for(&base, "")).expect("构造验证器");
    assert!(
        v.refresh().await.is_err(),
        "没有 jwks_uri 就无从拉公钥，必须报错"
    );
}

/// 对齐 go-oidc `NewProvider`：discovery 文档的 `issuer` 必须存在且与配置值
/// **精确匹配**（尾部斜杠也算差异）；不符 / 缺失都不能继续用该文档的 jwks_uri。
#[tokio::test]
async fn discovery_issuer_必须精确匹配配置值() {
    let (base, _h) = spawn_json_server(vec![(
        "/.well-known/openid-configuration".to_string(),
        r#"{"issuer":"https://other.example","jwks_uri":"https://other.example/jwks"}"#.to_string(),
    )])
    .await;
    let v = OidcVerifier::new(cfg_for(&base, "")).expect("构造验证器");
    let err = v
        .refresh()
        .await
        .expect_err("discovery issuer 与配置不符时必须拒绝");
    let msg = format!("{err:#}");
    assert!(msg.contains("issuer"), "{msg}");
    assert!(msg.contains("other.example"), "{msg}");

    let (base, _h) = spawn_json_server(vec![(
        "/.well-known/openid-configuration".to_string(),
        r#"{"jwks_uri":"https://other.example/jwks"}"#.to_string(),
    )])
    .await;
    let v = OidcVerifier::new(cfg_for(&base, "")).expect("构造验证器");
    let err = v
        .refresh()
        .await
        .expect_err("discovery 文档缺 issuer 时必须拒绝");
    assert!(format!("{err:#}").contains("issuer"), "{err:#}");
}

/// ★ 安全：`jwks_uri` 是明文 http 时，**默认配置必须拒绝**（M9 修复的回归门）。
///
/// 这条不能漏：JWKS 是公钥，走明文被中间人替换就等于认证被完全绕过。
#[tokio::test]
async fn 明文_jwks_uri_默认必须拒绝() {
    let key = SigningKey::generate("kid-1");
    let shared = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(shared).await;

    // 注意：这里**故意不开** allow_insecure_issuer
    let mut cfg = cfg_for(&issuer, "");
    cfg.allow_insecure_issuer = false;

    let v = OidcVerifier::new(cfg).expect("构造验证器");
    let err = v.refresh().await.expect_err("明文 jwks_uri 默认必须拒绝");
    let msg = err.to_string();
    assert!(msg.contains("https"), "错误要指明要求 https：{msg}");
}

/// 回归（Round 21）：OIDC client-credentials access token 常常缺失 `sub`
/// 或把它设为 `null`；go-oidc 把两者都解成 `Subject == ""`，官方 frp 因而
/// 接受。FrpX 的登录与后续校验必须同样接受，并把空 subject 正常绑定到会话。
#[tokio::test]
async fn 缺失_null_空_sub_的_token_可登录并完成后续校验() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "frpx-test")).expect("构造验证器");
    v.refresh().await.expect("拉取 discovery + JWKS 失败");
    let auth = AuthProvider::Oidc(v.clone());
    let now = frpx_common::util::now_unix_secs();

    for (label, sub_field) in [
        ("missing", ""),
        ("null", "\"sub\":null,"),
        ("empty", "\"sub\":\"\","),
    ] {
        let tok = sign_access_token(&key, &issuer, "frpx-test", sub_field, now + 3600);
        let run_id = format!("run-{label}");
        let (subject, pending) = auth
            .verify_login_pending(&tok, now as i64, &run_id, 300)
            .unwrap_or_else(|e| panic!("{label}: 缺失/null/空 sub 的合法 token 必须能登录：{e:#}"));
        assert_eq!(subject, "", "{label}: 空 subject");
        assert_eq!(v.subject_for(&run_id), None, "{label}: commit 前不应写绑定");
        let generation = pending
            .unwrap_or_else(|| panic!("{label}: 非空 run_id 必须返回待提交绑定"))
            .commit();
        assert_eq!(
            v.subject_for(&run_id).as_deref(),
            Some(""),
            "{label}: 空 subject 也要写入会话绑定"
        );
        assert_eq!(
            v.verify_post_login(&tok, "心跳", &run_id)
                .unwrap_or_else(|e| panic!("{label}: 同一 token 的后续校验必须通过：{e:#}")),
            "",
            "{label}: 后续校验返回空 subject"
        );
        auth.verify_followup(&tok, 0, "新工作连接", &run_id, 300)
            .unwrap_or_else(|e| panic!("{label}: verify_followup 必须通过：{e:#}"));
        auth.forget_session_if(&run_id, generation);
        assert_eq!(
            v.subject_for(&run_id),
            None,
            "{label}: 会话退出后绑定必须清理"
        );
    }
}

/// 空 subject 只是把 `""` 当作普通 subject 参与绑定比较，不能放松
/// "同一会话的后续凭证必须与登录时 subject 一致"这条防线。
#[tokio::test]
async fn 空_subject_的后续校验仍严格按会话绑定匹配() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "frpx-test")).expect("构造验证器");
    v.refresh().await.expect("拉取 discovery + JWKS 失败");
    let auth = AuthProvider::Oidc(v.clone());
    let now = frpx_common::util::now_unix_secs();

    let no_sub = sign_access_token(&key, &issuer, "frpx-test", "", now + 3600);
    let null_sub = sign_access_token(&key, &issuer, "frpx-test", "\"sub\":null,", now + 3600);
    let empty_sub = sign_access_token(&key, &issuer, "frpx-test", "\"sub\":\"\",", now + 3600);
    let alice = sign_access_token(&key, &issuer, "frpx-test", "\"sub\":\"alice\",", now + 3600);

    let (subject, pending) = auth
        .verify_login_pending(&no_sub, now as i64, "run-empty", 300)
        .expect("空 subject 应能登录");
    assert_eq!(subject, "");
    pending.expect("非空 run_id 必须返回待提交绑定").commit();

    let (subject, pending) = auth
        .verify_login_pending(&alice, now as i64, "run-alice", 300)
        .expect("非空 subject 应能登录");
    assert_eq!(subject, "alice");
    pending.expect("非空 run_id 必须返回待提交绑定").commit();

    // 空 subject 会话接受所有归一为空串的后续 token（missing / null / ""）。
    for (label, tok) in [
        ("missing", &no_sub),
        ("null", &null_sub),
        ("empty", &empty_sub),
    ] {
        assert_eq!(
            v.verify_post_login(tok, "心跳", "run-empty")
                .unwrap_or_else(|e| panic!("{label}: 空 subject 会话的后续校验必须通过：{e:#}")),
            "",
            "{label}: 后续校验返回空 subject"
        );
    }

    // 空 subject token 不能冒充已绑定 alice 的会话；alice token 也不能进入空 subject 会话。
    for (label, tok) in [
        ("missing", &no_sub),
        ("null", &null_sub),
        ("empty", &empty_sub),
    ] {
        let err = v
            .verify_post_login(tok, "心跳", "run-alice")
            .expect_err("空 subject 不应匹配 alice 会话");
        assert!(
            err.to_string().contains("不一致"),
            "{label}: 应报 subject 不一致：{err}"
        );
    }
    let err = v
        .verify_post_login(&alice, "新工作连接", "run-empty")
        .expect_err("alice 不应匹配空 subject 会话");
    assert!(err.to_string().contains("不一致"), "{err}");

    // 从未登录过的 run_id 不能因为 token 没有 sub 就凭空通过。
    let err = v
        .verify_post_login(&no_sub, "心跳", "run-unknown")
        .expect_err("未登录会话必须拒绝空 subject token");
    assert!(err.to_string().contains("没有对应的已登录会话"), "{err}");

    // 非空 subject 的既有匹配语义不变。
    assert_eq!(
        v.verify_post_login(&alice, "心跳", "run-alice")
            .expect("alice token 应通过自己的会话"),
        "alice"
    );

    // 空 run_id 的旧式全局回退：只有表里仍存在空 subject 绑定才通过。
    assert_eq!(
        v.verify_post_login(&no_sub, "心跳", "")
            .expect("存在空 subject 绑定时旧式回退应通过"),
        ""
    );
    v.forget_session("run-empty");
    let err = v
        .verify_post_login(&no_sub, "心跳", "")
        .expect_err("空 subject 绑定清理后旧式回退应拒绝");
    assert!(err.to_string().contains("不一致"), "{err}");
    let err = v
        .verify_post_login(&null_sub, "心跳", "")
        .expect_err("只剩非空 subject 绑定时不匹配");
    assert!(err.to_string().contains("不一致"), "{err}");
    assert!(v.verify_post_login(&alice, "心跳", "run-alice").is_ok());
}

/// 接受缺失 / null 的 `sub` 不能绕过 `iss` / `aud` / `exp` 校验。
#[tokio::test]
async fn 缺失_sub_时_iss_aud_exp_校验仍必须生效() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "frpx-test")).expect("构造验证器");
    v.refresh().await.expect("拉取 discovery + JWKS 失败");
    let auth = AuthProvider::Oidc(v.clone());
    let now = frpx_common::util::now_unix_secs();

    let cases = [
        (
            "wrong-iss",
            sign_access_token(&key, "https://wrong.example", "frpx-test", "", now + 3600),
            "iss",
        ),
        (
            "wrong-aud",
            sign_access_token(&key, &issuer, "other-aud", "", now + 3600),
            "aud",
        ),
        (
            "expired",
            sign_access_token(&key, &issuer, "frpx-test", "", now.saturating_sub(60)),
            "过期",
        ),
    ];
    for (label, tok, needle) in cases {
        let run_id = format!("run-{label}");
        let err = login_error(&auth, &tok, now as i64, &run_id);
        assert!(
            err.contains(needle),
            "{label}: 错误应包含 {needle:?}：{err}"
        );
        assert_eq!(
            v.subject_for(&run_id),
            None,
            "{label}: 失败登录不能留下绑定"
        );
        assert!(
            v.verify_post_login(&tok, "心跳", &run_id).is_err(),
            "{label}: 后续校验也不能绕过 claims 检查"
        );
    }

    // 完全没有 exp 的 token（也没有 sub）也必须拒绝。
    let claims = format!("{{\"iss\":\"{issuer}\",\"aud\":\"frpx-test\",\"iat\":{now}}}");
    let tok = sign_jwt(&key, &claims);
    let err = login_error(&auth, &tok, now as i64, "run-no-exp");
    assert!(err.contains("exp"), "缺 exp 必须被拒并指出 exp：{err}");
    assert_eq!(v.subject_for("run-no-exp"), None);
}

/// `sub` 出现但不是字符串时仍按 go-oidc 的语义拒绝（Go 的 encoding/json
/// 把非字符串解到 string 字段会报错），不能静默当成空 subject。
#[tokio::test]
async fn 非字符串_sub_不能登录也不能作为后续凭证() {
    let key = SigningKey::generate("kid-1");
    let jwks = Arc::new(std::sync::Mutex::new(jwks_doc(&[&key])));
    let (issuer, _h) = spawn_idp(jwks).await;

    let v = OidcVerifier::new(cfg_for(&issuer, "frpx-test")).expect("构造验证器");
    v.refresh().await.expect("拉取 discovery + JWKS 失败");
    let auth = AuthProvider::Oidc(v.clone());
    let now = frpx_common::util::now_unix_secs();

    let empty_tok = sign_access_token(&key, &issuer, "frpx-test", "\"sub\":\"\",", now + 3600);
    let (subject, pending) = auth
        .verify_login_pending(&empty_tok, now as i64, "run-empty", 300)
        .expect("空串 sub 应能登录");
    assert_eq!(subject, "");
    pending.expect("非空 run_id 必须返回待提交绑定").commit();

    for (label, sub_field) in [
        ("number", "\"sub\":123,"),
        ("bool", "\"sub\":true,"),
        ("array", "\"sub\":[\"alice\"],"),
        ("object", "\"sub\":{\"name\":\"alice\"},"),
    ] {
        let tok = sign_access_token(&key, &issuer, "frpx-test", sub_field, now + 3600);
        // Round 29 对齐 go-oidc：`IDToken.Subject` 是 string，非字符串会让
        // `Verify` 在 JSON 解码阶段直接失败（不再先验签成功、到取 subject 才拒）。
        let err = v
            .verify_token(&tok)
            .expect_err("go-oidc 语义下非字符串 sub 应在 Verify 内被拒");
        assert!(
            err.to_string().contains("sub") && err.to_string().contains("不是字符串"),
            "{label}: 错误应指出 sub 不是字符串：{err}"
        );
        let run_id = format!("run-{label}");
        let err = login_error(&auth, &tok, now as i64, &run_id);
        assert!(
            err.contains("sub") && err.contains("不是字符串"),
            "{label}: 登录错误应指出 sub 不是字符串：{err}"
        );
        assert_eq!(
            v.subject_for(&run_id),
            None,
            "{label}: 类型错误的 sub 不能写绑定"
        );
        let err = v
            .verify_post_login(&tok, "心跳", "run-empty")
            .expect_err("非字符串 sub 不能按空 subject 通过后续校验");
        assert!(
            err.to_string().contains("不是字符串"),
            "{label}: 后续校验也应拒绝非字符串 sub：{err}"
        );
    }
}
