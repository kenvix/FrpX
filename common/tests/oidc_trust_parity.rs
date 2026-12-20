//! Round 27：OIDC 的 TLS 信任库必须与官方 frp 0.72.1 一致。
//!
//! 官方实现（`pkg/auth/oidc.go` 的 `createOIDCHTTPClient` + Go 默认 transport）：
//!
//! * 没配 `trustedCaFile` → 使用 Go 的系统根证书库（OS trust store），
//!   不注入任何内置公开根；
//! * 配了 `trustedCaFile` → `tls.Config.RootCAs` **只**是该文件里的 CA
//!   （替换系统根；`insecureSkipVerify` 时不读文件）；
//! * `insecureSkipVerify` → 不校验证书。
//!
//! 修复前 FrpX 的 OIDC 走共享 `httpc` 的默认策略：内置 `webpki_roots` 公开根
//! **加上** `trustedCaFile`。后果：
//!
//! * 只配一个私有 CA 时，`example.com` 等公网证书仍被信任（官方是 unknown authority）；
//! * 只被 OS 根证书库信任的私有/企业 IdP，在不配 `trustedCaFile` 时反而连不上。
//!
//! 这些测试**完全离线**：用 `SSL_CERT_FILE`（`rustls-native-certs` 与 Go
//! `crypto/x509` 在 Unix 上都会遵循）把“系统根”替换成测试私有的 CA，再通过
//! 真实 TLS 握手验证“系统根 / 文件根替换 / 文件优先 / insecure”四种语义。
//! 文件里的测试用 `Mutex` 串行，避免环境变量互相干扰。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use frpx_common::auth::oidc::{ClientOidcConfig, OidcVerifier, ServerOidcConfig, TokenSource};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// 同一进程内的测试会共享环境变量（`SSL_CERT_FILE`），必须串行。
static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn lock_env() -> tokio::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().await
}

/// 保存并恢复 `SSL_CERT_FILE` / `SSL_CERT_DIR`；Drop 时还原。
struct EnvGuard {
    ssl_cert_file: Option<OsString>,
    ssl_cert_dir: Option<OsString>,
}

impl EnvGuard {
    fn new() -> Self {
        let guard = Self {
            ssl_cert_file: std::env::var_os("SSL_CERT_FILE"),
            ssl_cert_dir: std::env::var_os("SSL_CERT_DIR"),
        };
        // 先清空，避免宿主环境的 SSL_CERT_* 影响测试。
        std::env::remove_var("SSL_CERT_FILE");
        std::env::remove_var("SSL_CERT_DIR");
        guard
    }

    /// 让“操作系统根证书库”只剩 `path` 里的那张 CA。
    fn set_native_roots(&self, path: &Path) {
        std::env::set_var("SSL_CERT_FILE", path);
        std::env::remove_var("SSL_CERT_DIR");
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.ssl_cert_file {
            Some(v) => std::env::set_var("SSL_CERT_FILE", v),
            None => std::env::remove_var("SSL_CERT_FILE"),
        }
        match &self.ssl_cert_dir {
            Some(v) => std::env::set_var("SSL_CERT_DIR", v),
            None => std::env::remove_var("SSL_CERT_DIR"),
        }
    }
}

/// 测试用临时 PEM 文件；Drop 时删除。
struct TempPem(PathBuf);

impl TempPem {
    fn new(tag: &str, pem: &str) -> Self {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "frpx-oidc-trust-{tag}-{}-{uniq}.pem",
            std::process::id()
        ));
        std::fs::write(&path, pem).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn path_string(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// 生成“临时 CA + 该 CA 签发的服务端证书（SAN=127.0.0.1）”。
///
/// 返回 `(ServerConfig, ca_pem)`。
fn tls_server_material() -> (Arc<rustls::ServerConfig>, String) {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params =
        CertificateParams::new(vec!["frpx-oidc-trust-test-ca".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    server_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let cfg = rustls::ServerConfig::builder_with_provider(frpx_common::frp::tls::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![server_cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .expect("构造测试 TLS 服务端配置失败");
    (Arc::new(cfg), ca_cert.pem())
}

/// 最小 HTTPS IdP：`/token`（换 token）、discovery、`/jwks` 都返回固定 JSON。
struct TestIdp {
    port: u16,
    handle: JoinHandle<()>,
}

impl TestIdp {
    async fn spawn(server_cfg: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(server_cfg);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        match tls.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                                if buf.len() > 64 * 1024 {
                                    return;
                                }
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .split('?')
                        .next()
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/token" => (
                            "200 OK",
                            r#"{"access_token":"oidc-trust-test-token","token_type":"Bearer","expires_in":3600}"#
                                .to_string(),
                        ),
                        "/.well-known/openid-configuration" => (
                            "200 OK",
                            format!(
                                r#"{{"issuer":"https://127.0.0.1:{port}","jwks_uri":"https://127.0.0.1:{port}/jwks"}}"#
                            ),
                        ),
                        "/jwks" => (
                            "200 OK",
                            r#"{"keys":[{"kty":"RSA","kid":"k","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#
                                .to_string(),
                        ),
                        _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self { port, handle }
    }

    fn token_url(&self) -> String {
        format!("https://127.0.0.1:{}/token", self.port)
    }

    fn issuer(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
}

impl Drop for TestIdp {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn client_cfg(token_url: &str) -> ClientOidcConfig {
    ClientOidcConfig {
        client_id: "test-client".into(),
        client_secret: "test-secret".into(),
        token_endpoint_url: token_url.into(),
        ..Default::default()
    }
}

fn assert_tls_rejected(err: anyhow::Error, what: &str) {
    let msg = format!("{err:#}");
    assert!(
        msg.contains("TLS 握手失败"),
        "{what}：应因证书不受信任而在 TLS 握手失败，实际错误：{msg}"
    );
}

/// 没有 `trustedCaFile`：只用 OS 根证书库（这里通过 `SSL_CERT_FILE` 注入）。
/// 修复前用的是 webpki 内置根，私有 CA 签发的本地 IdP 证书必然验不过。
#[tokio::test]
async fn oidc_client_without_trusted_ca_uses_os_native_roots() {
    let _lock = lock_env().await;
    let env = EnvGuard::new();
    let (good_cfg, good_ca_pem) = tls_server_material();
    let (_other_cfg, other_ca_pem) = tls_server_material();
    let good_ca = TempPem::new("client-native-good", &good_ca_pem);
    let other_ca = TempPem::new("client-native-other", &other_ca_pem);
    let idp = TestIdp::spawn(good_cfg).await;

    env.set_native_roots(good_ca.path());
    let cfg = client_cfg(&idp.token_url());
    assert!(cfg.trusted_ca_file.is_empty());
    let token = TokenSource::new(cfg)
        .unwrap()
        .token()
        .await
        .expect("未配置 trustedCaFile 时应信任 OS 根证书库里的 CA");
    assert_eq!(token, "oidc-trust-test-token");

    // 换成无关 CA 作为“系统根”：同一台 IdP 的证书必须验不过 —— 证明信任确实
    // 来自 OS 根证书库，而不是内置 webpki 公开根兜底。
    env.set_native_roots(other_ca.path());
    let err = TokenSource::new(client_cfg(&idp.token_url()))
        .unwrap()
        .token()
        .await
        .expect_err("系统根换成无关 CA 后必须 TLS 验证失败");
    assert_tls_rejected(err, "OS 根不匹配");
}

/// 配了 `trustedCaFile`：只信任该文件里的 CA，**替换**系统根，不混入内置根。
#[tokio::test]
async fn oidc_client_with_custom_ca_replaces_os_native_roots() {
    let _lock = lock_env().await;
    let env = EnvGuard::new();
    let (cfg_a, ca_a_pem) = tls_server_material();
    let (cfg_b, ca_b_pem) = tls_server_material();
    let ca_a = TempPem::new("client-custom-a", &ca_a_pem);
    let ca_b = TempPem::new("client-custom-b", &ca_b_pem);
    let idp_a = TestIdp::spawn(cfg_a).await;
    let idp_b = TestIdp::spawn(cfg_b).await;

    // 系统根信任 B。
    env.set_native_roots(ca_b.path());

    // trustedCaFile=A，系统根=B，IdP=B 的证书 → 必须失败（文件替换系统根）。
    // 若实现把系统根 + 文件合并，这里会错误地成功。
    let mut cfg = client_cfg(&idp_b.token_url());
    cfg.trusted_ca_file = ca_a.path_string();
    let err = TokenSource::new(cfg)
        .unwrap()
        .token()
        .await
        .expect_err("trustedCaFile 之外的系统根 CA 不能被合并信任");
    assert_tls_rejected(err, "系统根 B + 文件 A 访问 B");

    // trustedCaFile=B：成功。
    let mut cfg = client_cfg(&idp_b.token_url());
    cfg.trusted_ca_file = ca_b.path_string();
    assert_eq!(
        TokenSource::new(cfg).unwrap().token().await.unwrap(),
        "oidc-trust-test-token",
        "trustedCaFile 里的 CA 必须被信任"
    );

    // trustedCaFile=A，系统根=B，IdP=A → 成功（文件优先，且不依赖系统根）。
    let mut cfg = client_cfg(&idp_a.token_url());
    cfg.trusted_ca_file = ca_a.path_string();
    assert_eq!(
        TokenSource::new(cfg).unwrap().token().await.unwrap(),
        "oidc-trust-test-token",
        "trustedCaFile 里的 CA 必须能单独完成校验（不依赖系统根）"
    );
}

/// `trustedCaFile` 读不到 / 解析不出证书时必须报错（不能静默回退系统根或内置根）；
/// `insecureSkipVerify` 时则与官方一样**不读**该文件。
#[tokio::test]
async fn oidc_client_ca_file_errors_and_insecure_override() {
    let _lock = lock_env().await;
    let env = EnvGuard::new();
    let (cfg_a, ca_a_pem) = tls_server_material();
    let (_other_cfg, other_ca_pem) = tls_server_material();
    let ca_a = TempPem::new("client-errors-a", &ca_a_pem);
    let other_ca = TempPem::new("client-errors-other", &other_ca_pem);
    let idp = TestIdp::spawn(cfg_a).await;
    env.set_native_roots(ca_a.path());

    // 不存在的 CA 文件：即使系统根能通过，也必须报读取错误。
    let missing = std::env::temp_dir().join(format!(
        "frpx-oidc-trust-missing-{}.pem",
        std::process::id()
    ));
    let mut cfg = client_cfg(&idp.token_url());
    cfg.trusted_ca_file = missing.to_string_lossy().into_owned();
    let err = TokenSource::new(cfg)
        .unwrap()
        .token()
        .await
        .expect_err("不存在的 trustedCaFile 必须报错，不能回退到系统根");
    let msg = format!("{err:#}");
    assert!(msg.contains("读取 PEM 文件"), "{msg}");

    // 只有 PRIVATE KEY 块、没有 CERTIFICATE 块的文件：必须报解析错误。
    let bad_ca = TempPem::new(
        "client-errors-bad",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    );
    let mut cfg = client_cfg(&idp.token_url());
    cfg.trusted_ca_file = bad_ca.path_string();
    let err = TokenSource::new(cfg)
        .unwrap()
        .token()
        .await
        .expect_err("没有 CERTIFICATE 块的 trustedCaFile 必须报错");
    let msg = format!("{err:#}");
    assert!(msg.contains("CERTIFICATE"), "{msg}");

    // 无关的 CA 文件：系统根=A 能通过，但文件替换后只剩无关 CA → TLS 失败。
    let mut cfg = client_cfg(&idp.token_url());
    cfg.trusted_ca_file = other_ca.path_string();
    let err = TokenSource::new(cfg)
        .unwrap()
        .token()
        .await
        .expect_err("系统根能通过的证书，在 trustedCaFile 替换后应被拒绝");
    assert_tls_rejected(err, "文件替换系统根");

    // insecureSkipVerify=true + 不存在的 trustedCaFile：官方不读文件，应成功。
    let mut cfg = client_cfg(&idp.token_url());
    cfg.trusted_ca_file = missing.to_string_lossy().into_owned();
    cfg.insecure_skip_verify = true;
    assert_eq!(
        TokenSource::new(cfg).unwrap().token().await.unwrap(),
        "oidc-trust-test-token",
        "insecureSkipVerify 时不应读取 trustedCaFile（与官方分支一致）"
    );
}

/// 服务端拉 discovery / JWKS 也使用同一套 OIDC 信任库策略：没配
/// `trustedCaFile` 时走 OS 根证书库（不是 webpki 内置根）。
#[tokio::test]
async fn oidc_server_without_trusted_ca_uses_os_native_roots() {
    let _lock = lock_env().await;
    let env = EnvGuard::new();
    let (cfg_a, ca_a_pem) = tls_server_material();
    let (_other_cfg, other_ca_pem) = tls_server_material();
    let ca_a = TempPem::new("server-native-a", &ca_a_pem);
    let other_ca = TempPem::new("server-native-other", &other_ca_pem);
    let idp = TestIdp::spawn(cfg_a).await;

    env.set_native_roots(ca_a.path());
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: idp.issuer(),
        ..Default::default()
    })
    .unwrap();
    verifier
        .refresh()
        .await
        .expect("未配置 trustedCaFile 时应信任 OS 根证书库里的 IdP 证书");

    // 系统根换成无关 CA → discovery 请求 TLS 失败。
    env.set_native_roots(other_ca.path());
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: idp.issuer(),
        ..Default::default()
    })
    .unwrap();
    let err = verifier
        .refresh()
        .await
        .expect_err("系统根不匹配时 discovery / JWKS 必须 TLS 失败");
    assert_tls_rejected(err, "服务端 OS 根不匹配");
}

/// 服务端配 `trustedCaFile` 时同样“只信任该文件”：系统根 + 文件不合并。
#[tokio::test]
async fn oidc_server_custom_ca_replaces_os_native_roots() {
    let _lock = lock_env().await;
    let env = EnvGuard::new();
    let (cfg_a, ca_a_pem) = tls_server_material();
    let (cfg_b, ca_b_pem) = tls_server_material();
    let ca_a = TempPem::new("server-custom-a", &ca_a_pem);
    let ca_b = TempPem::new("server-custom-b", &ca_b_pem);
    let idp_a = TestIdp::spawn(cfg_a).await;
    let idp_b = TestIdp::spawn(cfg_b).await;

    // 系统根信任 B。
    env.set_native_roots(ca_b.path());

    // 文件=A，访问 B → 必须失败（系统根不参与合并）。
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: idp_b.issuer(),
        trusted_ca_file: ca_a.path_string(),
        ..Default::default()
    })
    .unwrap();
    let err = verifier
        .refresh()
        .await
        .expect_err("服务端 trustedCaFile 之外的系统根 CA 不能被合并信任");
    assert_tls_rejected(err, "服务端系统根 B + 文件 A 访问 B");

    // 文件=B → 成功。
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: idp_b.issuer(),
        trusted_ca_file: ca_b.path_string(),
        ..Default::default()
    })
    .unwrap();
    verifier
        .refresh()
        .await
        .expect("trustedCaFile 里的 CA 必须被服务端信任");

    // 文件=A，访问 A → 成功（不依赖系统根）。
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: idp_a.issuer(),
        trusted_ca_file: ca_a.path_string(),
        ..Default::default()
    })
    .unwrap();
    verifier
        .refresh()
        .await
        .expect("trustedCaFile 里的 CA 必须能单独完成 discovery / JWKS 校验");
}
