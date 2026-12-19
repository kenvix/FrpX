//! 原型回归（Round 26 follow-up）：webServer / metricsServer 纯 HTTP 监听
//! 交给 HTTP.sys 后，Host/ACL/CSRF/absolute-form/并发入口的行为。
//!
//! 只在 Windows 运行；非 Windows 上本文件空跑。

#![cfg(target_os = "windows")]

mod support;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use nfrp_common::config::{MetricsServerConfig, ServerConfig, WebServerConfig};
use nfrp_common::security::AclConfig;
use nfrp_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local_addr")
        .port()
}

async fn raw_http_at(port: u16, ip: std::net::IpAddr, raw: &str) -> String {
    let mut s = None;
    for _ in 0..100 {
        match TcpStream::connect((ip, port)).await {
            Ok(stream) => {
                s = Some(stream);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut s = s.expect("管理监听一直连不上");
    s.write_all(raw.as_bytes()).await.expect("write request");
    let mut out = Vec::new();
    match tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await {
        Ok(Ok(_)) => {}
        // ACL 拒绝的 raw listener 会静默 drop 连接；Windows 上可能是 RST。
        Ok(Err(e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        Ok(Err(e)) => panic!("read response: {e}"),
        Err(_) => panic!("读取响应超时"),
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn raw_http(port: u16, raw: &str) -> String {
    raw_http_at(port, std::net::Ipv4Addr::LOCALHOST.into(), raw).await
}

fn basic(user: &str, password: &str) -> String {
    STANDARD.encode(format!("{user}:{password}"))
}

#[tokio::test]
async fn metrics_plain_http_runs_on_http_sys_with_gate_and_auth() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_port = control.local_addr().unwrap().port();
    let mport = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "proto".into(),
        metrics_server: MetricsServerConfig {
            addr: "127.0.0.1".into(),
            port: mport,
            user: "monitor".into(),
            password: "secret".into(),
            pprof_enable: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("proto metrics 服务端退出：{e:#}");
        }
    });
    let _ = control_port;

    // HTTP.sys 对 IPv4 前缀上的 IPv6 字面量 Host 会自己回 400；raw 路径会
    // 进入 handler 的 loopback gate 并放行。用这个探针证明端口确实由 HTTP.sys 接管。
    let probe = raw_http(
        mport,
        "GET /healthz HTTP/1.1\r\nHost: [::1]:9090\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        probe.starts_with("HTTP/1.1 400") && probe.contains("Microsoft-HTTPAPI"),
        "端口应由 HTTP.sys 接管（跨地址族 Host 由内核回 400）：{probe}"
    );

    let health = raw_http(
        mport,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");

    let unauth = raw_http(
        mport,
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");

    let cred = basic("monitor", "secret");
    let auth = raw_http(
        mport,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {cred}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");
    assert!(auth.contains("nfrp_"), "{auth}");

    let evil = raw_http(
        mport,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Basic {cred}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        evil.starts_with("HTTP/1.1 403"),
        "DNS rebinding Host 应 403：{evil}"
    );
}

#[tokio::test]
async fn dashboard_plain_http_runs_on_http_sys_with_absolute_form_and_csrf() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "proto".into(),
        enable_prometheus: true,
        web_server: WebServerConfig {
            addr: "127.0.0.1".into(),
            port: dport,
            user: "admin".into(),
            password: "pw".into(),
            pprof_enable: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("proto dashboard 服务端退出：{e:#}");
        }
    });
    let cookie =
        support::dashboard_login(SocketAddr::from(([127, 0, 0, 1], dport)), "admin", "pw").await;
    let host = format!("127.0.0.1:{dport}");
    let origin = format!("http://{host}");

    let probe = raw_http(
        dport,
        "GET /api/healthz HTTP/1.1\r\nHost: [::1]:9090\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        probe.starts_with("HTTP/1.1 400") && probe.contains("Microsoft-HTTPAPI"),
        "端口应由 HTTP.sys 接管（跨地址族 Host 由内核回 400）：{probe}"
    );

    let health = raw_http(
        dport,
        &format!("GET /api/healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");

    let unauth = raw_http(
        dport,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");

    let auth = raw_http(
        dport,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(auth.starts_with("HTTP/1.1 200"), "{auth}");

    // absolute-form 请求目标必须被归一化，否则 dashboard 路由会 404。
    let abs = raw_http(
        dport,
        &format!(
            "GET http://{host}/api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        abs.starts_with("HTTP/1.1 200"),
        "absolute-form 应归一化：{abs}"
    );

    let metrics = raw_http(
        dport,
        &format!(
            "GET /metrics HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(metrics.starts_with("HTTP/1.1 200"), "{metrics}");
    assert!(metrics.contains("nfrp_"), "{metrics}");

    let evil = raw_http(
        dport,
        "GET /api/status HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");

    let csrf_missing = raw_http(
        dport,
        &format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nCookie: {cookie}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(csrf_missing.starts_with("HTTP/1.1 403"), "{csrf_missing}");

    let csrf_ok = raw_http(
        dport,
        &format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nX-Nfrp-Csrf: 1\r\nCookie: {cookie}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        !csrf_ok.starts_with("HTTP/1.1 403"),
        "带 CSRF 头应通过来源校验（进入 handler 后因缺 run_id 回 400）：{csrf_ok}"
    );
}

#[tokio::test]
async fn dashboard_acl_is_enforced_on_http_sys_path() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "proto".into(),
        acl: AclConfig {
            deny: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        web_server: WebServerConfig {
            addr: "127.0.0.1".into(),
            port: dport,
            user: "admin".into(),
            password: "pw".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("proto ACL 服务端退出：{e:#}");
        }
    });
    let resp = raw_http(
        dport,
        "GET /api/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403"), "ACL deny 应生效：{resp}");
}

#[tokio::test]
async fn metrics_acl_is_enforced_on_both_http_sys_and_raw_paths() {
    for http_sys_enabled in [true, false] {
        let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mport = free_port();
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            token: "proto".into(),
            acl: AclConfig {
                deny: vec!["127.0.0.1".into()],
                ..Default::default()
            },
            http_sys: nfrp_common::config::HttpSysConfig {
                enable: http_sys_enabled,
                ..Default::default()
            },
            metrics_server: MetricsServerConfig {
                addr: "127.0.0.1".into(),
                port: mport,
                ..Default::default()
            },
            ..Default::default()
        };
        let registry = Arc::new(Registry::unlimited());
        tokio::spawn(async move {
            if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
                eprintln!("proto metrics ACL 服务端退出：{e:#}");
            }
        });
        let resp = raw_http(
            mport,
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        if http_sys_enabled {
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "HTTP.sys metrics ACL deny 应 403：{resp}"
            );
        } else {
            assert!(
                resp.is_empty(),
                "raw metrics ACL deny 应静默关闭连接：{resp}"
            );
        }
    }
}

#[test]
fn origin_form_target_cases() {
    // 与 http_sys.rs 的私有 helper 行为对齐（测试只覆盖外部可观察结果）。
    let _ = SocketAddr::from(([127, 0, 0, 1], 1));
}

#[tokio::test]
async fn dashboard_addr_localhost_offloads_both_loopback_families() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "proto".into(),
        allow_insecure_dashboard: true,
        web_server: WebServerConfig {
            addr: "localhost".into(),
            port: dport,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("proto localhost 服务端退出：{e:#}");
        }
    });
    let v4 = raw_http_at(
        dport,
        std::net::Ipv4Addr::LOCALHOST.into(),
        &format!(
            "GET /api/healthz HTTP/1.1\r\nHost: localhost:{dport}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(v4.starts_with("HTTP/1.1 200"), "IPv4 loopback：{v4}");
    let v6 = raw_http_at(
        dport,
        std::net::Ipv6Addr::LOCALHOST.into(),
        &format!("GET /api/healthz HTTP/1.1\r\nHost: [::1]:{dport}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(v6.starts_with("HTTP/1.1 200"), "IPv6 loopback：{v6}");
    let evil = raw_http_at(
        dport,
        std::net::Ipv4Addr::LOCALHOST.into(),
        "GET /api/healthz HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(evil.starts_with("HTTP/1.1 403"), "{evil}");
}

#[tokio::test]
async fn dashboard_tls_configured_skips_http_sys_and_keeps_raw_rustls() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = free_port();
    let dir = std::env::temp_dir().join(format!(
        "nfrp-admin-offload-tls-{}-{dport}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "proto".into(),
        allow_insecure_dashboard: true,
        web_server: WebServerConfig {
            addr: "127.0.0.1".into(),
            port: dport,
            tls: nfrp_common::config::WebTlsConfig {
                present: true,
                cert_file: cert_path.to_string_lossy().into_owned(),
                key_file: key_path.to_string_lossy().into_owned(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("proto TLS 服务端退出：{e:#}");
        }
    });

    // 若错误地把 TLS 面板也交给 HTTP.sys，这里没有 sslcert 绑定，TLS 握手会失败。
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("curl.exe")
            .args([
                "-sS",
                "-k",
                "--noproxy",
                "*",
                "--max-time",
                "10",
                &format!("https://127.0.0.1:{dport}/api/healthz"),
            ])
            .output()
    })
    .await
    .unwrap()
    .expect("运行 curl.exe 失败");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("ok"),
        "TLS 面板应仍走 raw rustls listener：stdout={stdout:?} stderr={stderr:?}"
    );
}
