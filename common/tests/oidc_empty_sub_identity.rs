//! Round 21 x25/x44 回归：OIDC 空 `sub` 的授权身份必须是已验证的 `sub`
//! （即空串），不能回退到客户端自报的 `Login.user`。
//!
//! 背景：`1bd67ff` 按 go-oidc 的语义把缺失 / `null` 的 `sub` 归一成 `""`，
//! 让 client-credentials / M2M token 能登录。但 `common/src/frp/conn.rs` 的
//! 授权路径当时仍写着 `if subject.is_empty() { login.user }` —— 于是任何没有
//! `sub` 的合法 token 只要把 `Login.user` 设成 `admin`，就能命中 `[[roles]]`
//! 里的具名 `users` 条目（RBAC 绕过），`allowUsers` 也会按自报值判定。
//!
//! 这里走**真实握手**（`client_handshake_with_run_id` +
//! `server_handshake_authz_ext` + `CompiledRbac::role_for`），断言
//! `authorize` 收到的身份、最终 `role` 与 `Login.user`。
//!
//! 说明：`issue_token_for_test("")` 签名的是显式 `"sub": ""`；缺失 / `null`
//! 的 `sub` 会在 `subject_from_claims` 里归一成同一个 `""`
//! （`common/tests/oidc_idp_e2e.rs` 的空 subject 用例覆盖了那一步），
//! 因此对授权路径而言两者完全等价。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use frpx_common::auth::oidc::{OidcVerifier, ServerOidcConfig};
use frpx_common::frp::conn::{
    client_handshake_with_run_id, server_handshake_authz_ext, ServerAccept,
};
use frpx_common::frp::msg::FrpxCaps;
use frpx_common::frp::WireVersion;
use frpx_common::security::{AuthProvider, CompiledRbac, Credential, RbacConfig, RoleConfig};

fn verifier() -> Arc<OidcVerifier> {
    OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造 OIDC verifier")
}

fn role(name: &str, users: &[&str]) -> RoleConfig {
    RoleConfig {
        name: name.into(),
        users: users.iter().map(|u| u.to_string()).collect(),
        ..Default::default()
    }
}

fn rbac(roles: Vec<RoleConfig>, default_role: &str, deny_unknown: bool) -> CompiledRbac {
    RbacConfig {
        roles,
        default_role: default_role.into(),
        deny_unknown,
    }
    .compile()
    .expect("compile RBAC")
}

fn empty_metas() -> HashMap<String, String> {
    HashMap::new()
}

fn oidc_credential(token: &str) -> Credential {
    Credential::Oidc {
        access_token: token.to_string(),
        token: String::new(),
    }
}

/// 空 `sub` + 客户端自报 `user = "admin"`：`authorize` 只能收到已验证的空
/// subject。只配具名 `users = ["admin"]` 且 `denyUnknown = true` 时，自报
/// `admin` 不应再换来 admin 角色 —— 登录在授权阶段被拒。
#[tokio::test]
async fn oidc_empty_sub_cannot_claim_named_rbac_role_via_login_user() {
    let v = verifier();
    let token = v.issue_token_for_test("");
    let auth = AuthProvider::Oidc(v.clone());
    let rbac = rbac(vec![role("admin", &["admin"])], "", true);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move {
        client_handshake_with_run_id(
            Box::pin(client_io),
            WireVersion::V1,
            &oidc_credential(&token),
            "cid",
            "admin", // 客户端自报值，未经验签
            &empty_metas(),
            0,
            FrpxCaps::default(),
            None,
            None,
        )
        .await
    });

    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_in = seen.clone();
    let rbac_in = rbac.clone();
    let res = server_handshake_authz_ext(
        Box::pin(server_io),
        &auth,
        "server-run",
        move |user| {
            *seen_in.lock().unwrap() = Some(user.to_string());
            rbac_in.role_for(user).map_err(|e| e.to_string())
        },
        0,
        None,
        None,
        None,
    )
    .await;

    let err = res
        .err()
        .expect("空 sub 不能命中具名 admin 角色，握手应被拒");
    assert!(
        err.to_string().contains("授权失败"),
        "应在授权阶段拒绝（不是认证失败）：{err:#}"
    );
    assert_eq!(
        seen.lock().unwrap().as_deref(),
        Some(""),
        "authorize 必须收到已验证的空 subject，而不是客户端自报的 admin"
    );

    // `FrpConn` 没有实现 `Debug`，不能直接 `expect_err`（Ok 元组不可打印）。
    let client_err = match client_task.await.expect("client task 不应 panic") {
        Ok(_) => panic!("客户端应收到授权失败的 LoginResp"),
        Err(e) => e,
    };
    let text = client_err.to_string();
    assert!(
        text.contains("没有匹配到任何角色"),
        "应把 RBAC denyUnknown 的原因回给客户端：{text}"
    );
    assert!(
        !text.contains("admin"),
        "错误里不应把自报的 admin 当成已授权身份：{text}"
    );
}

/// 没配 RBAC 时空 `sub` 仍应能登录（保持 `1bd67ff` 的 go-oidc / 上游兼容性，
/// 不能一刀切拒绝所有无 `sub` token）；但 `Login.user` 必须被已验证的空
/// subject 覆盖，供后续 `allowUsers` / `{user}.` 命名空间 / 审计使用。
#[tokio::test]
async fn oidc_empty_sub_without_rbac_still_logs_in_but_clears_login_user() {
    let v = verifier();
    let token = v.issue_token_for_test("");
    let auth = AuthProvider::Oidc(v.clone());
    // 未配 RBAC：任何身份都拿 unrestricted。
    let rbac = rbac(vec![], "", false);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move {
        client_handshake_with_run_id(
            Box::pin(client_io),
            WireVersion::V1,
            &oidc_credential(&token),
            "cid",
            "admin",
            &empty_metas(),
            0,
            FrpxCaps::default(),
            None,
            None,
        )
        .await
    });

    let rbac_in = rbac.clone();
    let accept = server_handshake_authz_ext(
        Box::pin(server_io),
        &auth,
        "server-run",
        move |user| rbac_in.role_for(user).map_err(|e| e.to_string()),
        0,
        None,
        None,
        None,
    )
    .await
    .expect("无 RBAC 时空 sub 的 OIDC 登录仍应成功");

    let ServerAccept::Control {
        login,
        role,
        oidc_binding,
        ..
    } = accept
    else {
        panic!("期望 Control");
    };
    assert!(
        client_task.await.expect("client task").is_ok(),
        "客户端应登录成功"
    );
    assert_eq!(role.name, "unrestricted");
    assert_eq!(
        login.user, "",
        "即使没配 RBAC，Login.user 也必须被已验证的空 sub 覆盖（allowUsers 看的是它）"
    );
    assert_eq!(
        oidc_binding.expect("OIDC 应返回 pending 绑定").subject(),
        "",
        "会话绑定的 subject 就是空串"
    );
}

/// 空 `sub` 只能被显式放行：`users = ["*"]` 或 `defaultRole`。两种配置下
/// 命中角色都不是具名的 admin；`Login.user` 一律是已验证的空 subject。
#[tokio::test]
async fn oidc_empty_sub_only_gets_wildcard_or_default_role() {
    type Case = (&'static str, Vec<RoleConfig>, &'static str, &'static str);
    let cases: Vec<Case> = vec![
        (
            "wildcard",
            vec![role("admin", &["admin"]), role("anyone", &["*"])],
            "",
            "anyone",
        ),
        (
            "defaultRole",
            vec![role("admin", &["admin"]), role("fallback", &[])],
            "fallback",
            "fallback",
        ),
    ];
    for (label, roles, default_role, want_role) in cases {
        let v = verifier();
        let token = v.issue_token_for_test("");
        let auth = AuthProvider::Oidc(v.clone());
        let rbac = rbac(roles, default_role, true);

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let client_task = tokio::spawn(async move {
            client_handshake_with_run_id(
                Box::pin(client_io),
                WireVersion::V1,
                &oidc_credential(&token),
                "cid",
                "admin",
                &empty_metas(),
                0,
                FrpxCaps::default(),
                None,
                None,
            )
            .await
        });

        let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let seen_in = seen.clone();
        let rbac_in = rbac.clone();
        let accept = server_handshake_authz_ext(
            Box::pin(server_io),
            &auth,
            "server-run",
            move |user| {
                *seen_in.lock().unwrap() = Some(user.to_string());
                rbac_in.role_for(user).map_err(|e| e.to_string())
            },
            0,
            None,
            None,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: 空 sub 应能由显式兜底角色放行：{e:#}"));

        let ServerAccept::Control {
            login,
            role,
            oidc_binding,
            ..
        } = accept
        else {
            panic!("{label}: 期望 Control");
        };
        assert!(
            client_task.await.expect("client task").is_ok(),
            "{label}: 客户端应登录成功"
        );
        assert_eq!(
            seen.lock().unwrap().as_deref(),
            Some(""),
            "{label}: authorize 收到的是已验证的空 subject"
        );
        assert_eq!(role.name, want_role, "{label}: 应命中显式兜底角色");
        assert_ne!(role.name, "admin", "{label}: 不能命中具名 admin 角色");
        assert_eq!(
            login.user, "",
            "{label}: Login.user 必须被已验证的空 sub 覆盖"
        );
        assert_eq!(
            oidc_binding.expect("OIDC pending").subject(),
            "",
            "{label}: 绑定 subject 为空串"
        );
    }
}

/// 对照：非空 `sub` 仍必须以 subject 覆盖自报的 `Login.user`（既有行为），
/// 且能正常命中以该 subject 为 `users` 的角色。
#[tokio::test]
async fn oidc_nonempty_sub_still_overrides_login_user() {
    let v = verifier();
    let token = v.issue_token_for_test("alice");
    let auth = AuthProvider::Oidc(v.clone());
    let rbac = rbac(
        vec![role("admin", &["admin"]), role("alice-role", &["alice"])],
        "",
        true,
    );

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move {
        client_handshake_with_run_id(
            Box::pin(client_io),
            WireVersion::V1,
            &oidc_credential(&token),
            "cid",
            "admin",
            &empty_metas(),
            0,
            FrpxCaps::default(),
            None,
            None,
        )
        .await
    });

    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_in = seen.clone();
    let rbac_in = rbac.clone();
    let accept = server_handshake_authz_ext(
        Box::pin(server_io),
        &auth,
        "server-run",
        move |user| {
            *seen_in.lock().unwrap() = Some(user.to_string());
            rbac_in.role_for(user).map_err(|e| e.to_string())
        },
        0,
        None,
        None,
        None,
    )
    .await
    .expect("非空 sub=alice 应能命中 alice-role");

    let ServerAccept::Control {
        login,
        role,
        oidc_binding,
        ..
    } = accept
    else {
        panic!("期望 Control");
    };
    assert!(client_task.await.expect("client task").is_ok());
    assert_eq!(seen.lock().unwrap().as_deref(), Some("alice"));
    assert_eq!(role.name, "alice-role");
    assert_eq!(login.user, "alice");
    assert_eq!(oidc_binding.expect("OIDC pending").subject(), "alice");
}

/// 对照：token 模式没有 subject，仍按官方语义用 `Login.user` 授权
/// （否则只配具名角色的 token 模式会全部被拒）。
#[tokio::test]
async fn token_mode_still_authorizes_login_user() {
    let auth = AuthProvider::Token("shared-secret".into());
    let rbac = rbac(
        vec![role("admin", &["admin"]), role("alice-role", &["alice"])],
        "",
        true,
    );

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move {
        client_handshake_with_run_id(
            Box::pin(client_io),
            WireVersion::V1,
            &Credential::Token("shared-secret".into()),
            "cid",
            "alice",
            &empty_metas(),
            0,
            FrpxCaps::default(),
            None,
            None,
        )
        .await
    });

    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_in = seen.clone();
    let rbac_in = rbac.clone();
    let accept = server_handshake_authz_ext(
        Box::pin(server_io),
        &auth,
        "server-run",
        move |user| {
            *seen_in.lock().unwrap() = Some(user.to_string());
            rbac_in.role_for(user).map_err(|e| e.to_string())
        },
        300,
        None,
        None,
        None,
    )
    .await
    .expect("token 模式应继续按 Login.user 命中角色");

    let ServerAccept::Control {
        login,
        role,
        oidc_binding,
        ..
    } = accept
    else {
        panic!("期望 Control");
    };
    assert!(client_task.await.expect("client task").is_ok());
    assert_eq!(seen.lock().unwrap().as_deref(), Some("alice"));
    assert_eq!(role.name, "alice-role");
    assert_eq!(login.user, "alice", "token 模式保留自报的 Login.user");
    assert!(oidc_binding.is_none(), "token 模式没有 OIDC 绑定");
}
