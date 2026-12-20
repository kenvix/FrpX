//! Round 22：服务端在 `LoginResp.user` 回显**实际生效**的登录身份。
//!
//! 背景：OIDC 下服务端用验签后的 `sub` 覆盖 `Login.user`（`resolve_login_identity`），
//! 并按 `{sub}.` 命名空间挂代理；客户端配置里的 `user` 通常为空，于是它按
//! 无前缀名字注册、按无前缀剥服务端回显的 `{sub}.{name}` —— 对不上本地表，
//! 误判成"已删除代理"并补发 `CloseProxy`，隧道一条都用不了。
//!
//! 这里走真实握手，锁死两端约定：
//! * 非空 OIDC `sub` 必须回显给客户端（即使客户端自报 `user` 为空）；
//! * 空 `sub` 回显 `Some("")`，不能和"官方 frps 没回显"的 `None` 混淆；
//! * token 模式的回显保持原有自报 `user`。

use std::collections::HashMap;
use std::sync::Arc;

use frpx_common::auth::oidc::{
    subject_from_access_token_unverified, OidcVerifier, ServerOidcConfig,
};
use frpx_common::config::ClientConfig;
use frpx_common::frp::conn::{
    client_handshake_with_run_id_user, server_handshake_authz_ext, ServerAccept,
};
use frpx_common::frp::msg::{FrpMessage, FrpxCaps, LoginResp};
use frpx_common::frp::WireVersion;
use frpx_common::security::{AuthProvider, Credential, Role};

fn verifier() -> Arc<OidcVerifier> {
    OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造 OIDC verifier")
}

fn oidc_credential(token: &str) -> Credential {
    Credential::Oidc {
        access_token: token.to_string(),
        token: String::new(),
    }
}

async fn handshake(
    auth: AuthProvider,
    cred: Credential,
    declared_user: &str,
) -> (String, Option<String>) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client_io, server_io) = (Box::pin(client_io), Box::pin(server_io));
    let client_user = declared_user.to_string();
    let client_task = tokio::spawn(async move {
        client_handshake_with_run_id_user(
            client_io,
            WireVersion::V1,
            &cred,
            "cid",
            &client_user,
            &HashMap::new(),
            0,
            FrpxCaps::default(),
            None,
            None,
        )
        .await
    });
    let accept = server_handshake_authz_ext(
        server_io,
        &auth,
        "server-run",
        |_| Ok(Role::unrestricted()),
        0,
        None,
        None,
        None,
    )
    .await
    .expect("服务端握手应成功");
    let ServerAccept::Control { login, .. } = accept else {
        panic!("期望 Control");
    };
    let (_conn, _run_id, _udp, _caps, echoed) = client_task
        .await
        .expect("客户端任务不应 panic")
        .expect("客户端握手应成功");
    (login.user, echoed)
}

#[tokio::test]
async fn oidc_nonempty_sub_is_echoed_when_client_user_is_empty() {
    let v = verifier();
    let token = v.issue_token_for_test("alice@example.com");
    let (server_user, echoed) = handshake(AuthProvider::Oidc(v), oidc_credential(&token), "").await;
    assert_eq!(
        server_user, "alice@example.com",
        "服务端以 sub 作为生效身份"
    );
    assert_eq!(
        echoed.as_deref(),
        Some("alice@example.com"),
        "客户端必须收到服务端实际生效的登录身份，才能拼出/剥掉 {{sub}}. 前缀"
    );
}

#[tokio::test]
async fn oidc_empty_sub_echoes_some_empty_not_none() {
    let v = verifier();
    let token = v.issue_token_for_test("");
    let (server_user, echoed) =
        handshake(AuthProvider::Oidc(v), oidc_credential(&token), "admin").await;
    assert_eq!(
        server_user, "",
        "空 sub 的 OIDC 身份是空串（不能回退自报 admin）"
    );
    assert_eq!(
        echoed,
        Some(String::new()),
        "空 sub 是已验证身份：必须回显 Some(\"\")，不能和未回显的 None 混为一谈"
    );
}

#[tokio::test]
async fn token_mode_echoes_declared_user() {
    let auth = AuthProvider::Token("shared-secret".into());
    let (server_user, echoed) =
        handshake(auth, Credential::Token("shared-secret".into()), "alice").await;
    assert_eq!(server_user, "alice");
    assert_eq!(echoed.as_deref(), Some("alice"));
}

#[test]
fn login_resp_user_field_distinguishes_missing_and_empty() {
    let missing: LoginResp = serde_json::from_str(r#"{"run_id":"r"}"#).expect("旧服务端报文可解析");
    assert_eq!(
        missing.user, None,
        "官方 frps 不回显 ⇒ None（客户端回退 cfg.user）"
    );

    let empty = FrpMessage::LoginResp(LoginResp {
        run_id: "r".into(),
        user: Some(String::new()),
        ..Default::default()
    });
    let body = empty.encode_body().expect("编码 LoginResp");
    assert!(
        serde_json::from_slice::<serde_json::Value>(&body)
            .unwrap()
            .get("user")
            .is_some_and(|v| v == ""),
        "Some(\"\") 必须序列化出来，才能被客户端识别为已验签的空身份：{body:?}"
    );
}

#[test]
fn wire_user_prefers_echo_then_falls_back_to_configured_user() {
    let cfg = ClientConfig {
        user: "alice".into(),
        ..Default::default()
    };
    assert_eq!(cfg.wire_user(), "alice");
    cfg.set_effective_user(Some("alice@example.com".into()));
    assert_eq!(
        cfg.wire_user(),
        "alice@example.com",
        "有服务端回显时不能再用配置里可能为空的 user"
    );
    cfg.set_effective_user(Some(String::new()));
    assert_eq!(cfg.wire_user(), "", "空 sub 必须覆盖配置里的非空 user");
    cfg.set_effective_user(None);
    assert_eq!(cfg.wire_user(), "alice", "未回显时回退配置 user");
}

#[test]
fn client_can_pre_read_sub_from_access_token() {
    let v = verifier();
    let token = v.issue_token_for_test("alice@example.com");
    assert_eq!(
        subject_from_access_token_unverified(&token).expect("JWT 可预读"),
        "alice@example.com"
    );
    let empty = v.issue_token_for_test("");
    assert_eq!(
        subject_from_access_token_unverified(&empty).expect("空 sub 归一"),
        ""
    );
    assert!(
        subject_from_access_token_unverified("not-a-jwt").is_err(),
        "非 JWT 应报错，调用方可回退到登录回显"
    );
}
