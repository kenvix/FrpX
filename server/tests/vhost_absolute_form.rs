//! Absolute-form HTTP request-target parity (official frp v0.72.1).
//!
//! `GET http://host/path?x=1 HTTP/1.1` is valid HTTP/1.1 proxy-style traffic.
//! Official frps routes it by the URL authority (not the Host header), forwards
//! the absolute target (scheme lowercased, missing `/` normalized), rewrites
//! the upstream Host to the authority, and authenticates with
//! `Proxy-Authorization` (407 on failure). Origin-form requests use `Host` /
//! `Authorization` (401 on failure).
//!
//! The same raw requests are sent through both the rust listener and Windows
//! HTTP.sys (the latter is exercised when the platform has HTTP.sys enabled);
//! `handle_http` is shared, so both paths must agree.

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use nfrp_common::{
    config::ServerConfig,
    frp::{
        conn,
        msg::{FrpMessage, NewProxy, NewProxyResp},
        WireVersion,
    },
    security::Credential,
    util,
};
use nfrp_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const TOKEN: &str = "vhost-absolute-token";

fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Pick a port not already handed out in this test process. The listener is
/// released; tests bind the port themselves (same pattern as server/tests/e2e.rs).
fn free_port() -> u16 {
    for _ in 0..128 {
        let p = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("local_addr")
            .port();
        if claimed_ports().lock().expect("ports").insert(p) {
            return p;
        }
    }
    panic!("could not obtain a unique port");
}

#[derive(Clone, Debug)]
struct Captured {
    line: String,
    host: String,
    headers: Vec<(String, String)>,
}

type Captures = Arc<Mutex<Vec<Captured>>>;

/// Minimal HTTP/CONNECT backend that records the exact request line + headers.
/// It is deliberately hand-written: the point of these tests is the wire form
/// that reaches the intranet service.
async fn recording_backend() -> (SocketAddr, Captures) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    let captured: Captures = Arc::new(Mutex::new(Vec::new()));
    let captured2 = captured.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let captured = captured2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let mut lines = text.split("\r\n");
                let line = lines.next().unwrap_or("").to_string();
                let headers: Vec<(String, String)> = lines
                    .take_while(|l| !l.is_empty())
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    .collect();
                let host = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let method = line.split_ascii_whitespace().next().unwrap_or("");
                captured.lock().expect("capture").push(Captured {
                    line: line.clone(),
                    host,
                    headers,
                });
                if method.eq_ignore_ascii_case("CONNECT") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL-OK")
                        .await;
                } else {
                    let body = format!("pong\n{line}\n");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, captured)
}

async fn login(port: u16, user: &str) -> (conn::FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect control");
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &Credential::Token(TOKEN.to_string()),
        "vhost-absolute-test",
        user,
        &HashMap::new(),
        0,
        Default::default(),
    )
    .await
    .expect("frp handshake");
    (conn, run_id)
}

async fn register_proxy(conn: &mut conn::FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("send NewProxy");
    loop {
        if let FrpMessage::NewProxyResp(resp) = conn
            .recv_msg()
            .await
            .expect("read NewProxyResp")
            .expect("control open")
        {
            return resp;
        }
    }
}

fn spawn_provider(mut conn: conn::FrpConn, port: u16, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run_id = run_id.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                        let ts = util::now_unix_secs() as i64;
                        if let Ok((mut work, leftover, _start)) = conn::client_work_conn(
                            Box::pin(stream),
                            WireVersion::V2,
                            &run_id,
                            TOKEN,
                            ts,
                        )
                        .await
                        {
                            if let Ok(mut dst) = TcpStream::connect(local).await {
                                if !leftover.is_empty() {
                                    let _ = dst.write_all(&leftover).await;
                                }
                                let _ = util::relay_between(&mut work, &mut dst).await;
                            }
                        }
                    }
                });
            }
        }
    });
}

struct Env {
    http_port: u16,
    captured: Captures,
}

async fn start_backed_server(proxy: NewProxy, http_sys: bool) -> Env {
    let (backend, captured) = recording_backend().await;
    start_backed_server_on(proxy, http_sys, backend, captured).await
}

async fn start_backed_server_on(
    proxy: NewProxy,
    http_sys: bool,
    backend: SocketAddr,
    captured: Captures,
) -> Env {
    let control = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control");
    let control_port = control.local_addr().expect("control addr").port();
    let http_port = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.into(),
        vhost_http_port: Some(http_port),
        vhost_http_timeout: 1,
        http_sys: nfrp_common::config::HttpSysConfig {
            enable: http_sys,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(control, Arc::new(cfg), registry).await {
            eprintln!("test server ended: {e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let (mut conn, run_id) = login(control_port, "web").await;
    let resp = register_proxy(&mut conn, proxy).await;
    assert!(
        resp.error.is_empty(),
        "proxy registration failed: {}",
        resp.error
    );
    spawn_provider(conn, control_port, run_id, backend);

    // Wait until the vhost listener accepts connections. HTTP.sys registration
    // can take a little longer than the raw listener.
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", http_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Env {
        http_port,
        captured,
    }
}

/// One-shot backend that simulates an upstream protocol failure.
async fn error_backend(mode: &'static str) -> (SocketAddr, Captures) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind error backend");
    let addr = listener.local_addr().expect("error backend addr");
    let captured: Captures = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                match mode {
                    "stall" => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    "close" => {}
                    "malformed_status" => {
                        let _ = s.write_all(b"HELLO\r\n\r\n").await;
                    }
                    "bad_header" => {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nBad Header\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    "hint103_close" => {
                        let _ = s
                            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n")
                            .await;
                    }
                    "hint103_stall" => {
                        let _ = s
                            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n")
                            .await;
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    other => panic!("unknown error backend mode: {other}"),
                }
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, captured)
}

async fn send_raw(port: u16, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect vhost");
    stream.write_all(request).await.expect("write request");
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("vhost response timeout")
        .expect("read vhost response");
    String::from_utf8_lossy(&out).into_owned()
}

fn http_proxy(name: &str, user: &str, password: &str, route_by: &str) -> NewProxy {
    NewProxy {
        proxy_name: name.into(),
        proxy_type: "http".into(),
        custom_domains: vec!["demo.example.com".into()],
        http_user: user.into(),
        http_pwd: password.into(),
        route_by_http_user: route_by.into(),
        ..Default::default()
    }
}

fn http_proxy_with_rewrite(name: &str, rewrite_host: &str) -> NewProxy {
    let mut proxy = http_proxy(name, "", "", "");
    proxy.host_header_rewrite = rewrite_host.into();
    proxy
}

fn last_capture(captured: &Captures) -> Captured {
    captured
        .lock()
        .expect("capture")
        .last()
        .cloned()
        .expect("backend request")
}

fn header<'a>(captured: &'a Captured, name: &str) -> Option<&'a str> {
    captured
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn auth(user: &str, password: &str) -> String {
    STANDARD.encode(format!("{user}:{password}"))
}

fn request(
    _port: u16,
    target: &str,
    host: Option<&str>,
    extra_header: Option<(&str, &str)>,
) -> Vec<u8> {
    let mut s = format!("GET {target} HTTP/1.1\r\n");
    if let Some(host) = host {
        s.push_str(&format!("Host: {host}\r\n"));
    }
    if let Some((name, value)) = extra_header {
        s.push_str(&format!("{name}: {value}\r\n"));
    }
    s.push_str("Connection: close\r\n\r\n");
    s.into_bytes()
}

#[tokio::test]
async fn raw_absolute_form_routing_host_target_and_missing_host() {
    let env = start_backed_server(http_proxy("site", "", "", ""), false).await;
    let port = env.http_port;

    // absolute target: routed by authority; upstream target stays absolute and
    // the upstream Host is the target authority (not the incoming Host header).
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com/path?x=1 HTTP/1.1");
    assert_eq!(c.host, "demo.example.com");
    // Existing X-Forwarded behavior is not changed by target parsing.
    assert_eq!(header(&c, "x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(header(&c, "x-real-ip"), Some("127.0.0.1"));

    // URL authority wins over a mismatching Host header.
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("other.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com/path?x=1 HTTP/1.1");
    assert_eq!(
        c.host, "demo.example.com",
        "Host must come from target authority"
    );

    // Conversely a Host header matching the route cannot rescue a different
    // target authority.
    let before = env.captured.lock().unwrap().len();
    let r = send_raw(
        port,
        &request(
            port,
            "http://other.example.com/path",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");
    assert_eq!(env.captured.lock().unwrap().len(), before);

    // Uppercase scheme is accepted; the upstream scheme is lowercased while
    // the authority case is preserved.
    let r = send_raw(
        port,
        &request(
            port,
            "HTTP://DEMO.EXAMPLE.COM/path?x=1",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://DEMO.EXAMPLE.COM/path?x=1 HTTP/1.1");
    assert_eq!(c.host, "DEMO.EXAMPLE.COM");

    // Missing path gets "/" exactly like Go's URL.RequestURI().
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com/ HTTP/1.1");
    assert_eq!(c.host, "demo.example.com");

    // HTTP/1.1 still requires a Host header even in absolute form.
    let r = send_raw(
        port,
        &request(port, "http://demo.example.com/path", None, None),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 400 Bad Request: missing required Host header"),
        "{r}"
    );

    // Origin-form: routing, forwarding and missing-Host behavior are unchanged.
    let r = send_raw(
        port,
        &request(port, "/path?x=1", Some("demo.example.com"), None),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET /path?x=1 HTTP/1.1");
    assert_eq!(c.host, "demo.example.com");

    let r = send_raw(port, &request(port, "/path", None, None)).await;
    assert!(
        r.starts_with("HTTP/1.1 400 Bad Request: missing required Host header"),
        "{r}"
    );

    // HTTP/1.0 has no Host requirement; origin-form without Host is a 404 (no
    // route), while absolute-form without Host routes by target authority.
    let r = send_raw(port, b"GET /path HTTP/1.0\r\nConnection: close\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");
    let r = send_raw(
        port,
        b"GET http://demo.example.com/path HTTP/1.0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com/path HTTP/1.0");
    assert_eq!(c.host, "demo.example.com");

    // Empty authority falls back to origin-form + Host header (Go URL.Host=="").
    let r = send_raw(
        port,
        &request(port, "http:///path", Some("demo.example.com"), None),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET /path HTTP/1.1");
    assert_eq!(c.host, "demo.example.com");

    // Non-http schemes and userinfo are normalized exactly like official frp
    // (scheme forced to http; userinfo is not forwarded).
    let r = send_raw(
        port,
        &request(
            port,
            "ftp://alice@demo.example.com/path",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com/path HTTP/1.1");
    assert_eq!(c.host, "demo.example.com");

    // Go's URL parser only requires decimal digits for a port; :65536 is kept
    // as-is (official frps accepts and forwards it).
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com:65536/path",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://demo.example.com:65536/path HTTP/1.1");
    assert_eq!(c.host, "demo.example.com:65536");

    // Malformed absolute targets are rejected with 400 before routing.
    for target in [
        "http://demo.example.com:bad/path",
        "http://demo.example.com/%zz",
        "http://[::1/path",
        "http://[zz]/path",
    ] {
        let before = env.captured.lock().unwrap().len();
        let r = send_raw(port, &request(port, target, Some("demo.example.com"), None)).await;
        assert!(r.starts_with("HTTP/1.1 400 Bad Request"), "{target}: {r}");
        assert_eq!(env.captured.lock().unwrap().len(), before, "{target}");
    }
    // Malformed origin-form targets and duplicate Host headers also match Go's
    // 400 (existing framing rules stay intact).
    let r = send_raw(
        port,
        b"GET /%zz HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400 Bad Request"), "{r}");
    let r = send_raw(
        port,
        b"GET /path HTTP/1.1\r\nHost: demo.example.com\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400 Bad Request"), "{r}");
}

#[tokio::test]
async fn raw_absolute_form_auth_uses_proxy_authorization_and_407() {
    let env = start_backed_server(http_proxy("site", "alice", "secret", ""), false).await;
    let port = env.http_port;
    let cred = auth("alice", "secret");

    // Origin-form: Authorization is the credential; wrong header yields 401.
    let r = send_raw(
        port,
        &request(
            port,
            "/path",
            Some("demo.example.com"),
            Some(("Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let r = send_raw(
        port,
        &request(
            port,
            "/path",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 401 Unauthorized"), "{r}");
    assert!(
        r.contains("WWW-Authenticate: Basic realm=\"Restricted\""),
        "{r}"
    );

    // Absolute-form: Proxy-Authorization is required. Authorization alone is
    // not accepted and must receive 407 + Proxy-Authenticate.
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("demo.example.com"),
            Some(("Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
        "{r}"
    );
    assert!(
        r.contains("Proxy-Authenticate: Basic realm=\"Restricted\""),
        "{r}"
    );

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
        "{r}"
    );

    // CONNECT is proxy-style too: Proxy-Authorization works, Authorization
    // alone gets 407 (official behavior).
    let r = send_raw(
        port,
        format!(
            "CONNECT demo.example.com:443 HTTP/1.1\r\nHost: demo.example.com:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 Connection Established"), "{r}");
    assert!(r.contains("TUNNEL-OK"), "{r}");

    let r = send_raw(
        port,
        format!(
            "CONNECT demo.example.com:443 HTTP/1.1\r\nHost: demo.example.com:443\r\nAuthorization: Basic {cred}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
        "{r}"
    );
    assert!(r.contains("Proxy-Authenticate"), "{r}");
}

#[tokio::test]
async fn raw_absolute_form_route_by_http_user_uses_proxy_auth_user_with_fallback() {
    let env = start_backed_server(http_proxy("site", "alice", "secret", "alice"), false).await;
    let port = env.http_port;
    let cred = auth("alice", "secret");

    // Origin-form routes by the Authorization username.
    let r = send_raw(
        port,
        &request(
            port,
            "/path",
            Some("demo.example.com"),
            Some(("Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");

    // Absolute-form routes by the Proxy-Authorization username.
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");

    // Official legacy fallback: with no Proxy-Authorization, route lookup falls
    // back to the Authorization username, so the route is found and auth fails
    // with 407 (not 404).
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            Some(("Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
        "{r}"
    );

    // No credential at all -> no route-by user -> 404 before auth.
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");

    // A different proxy-auth username selects no route -> 404 (no fallback).
    let other = auth("bob", "secret");
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {other}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");

    // Origin-form only carrying Proxy-Authorization also has no route user.
    let r = send_raw(
        port,
        &request(
            port,
            "/path",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn httpsys_absolute_form_routing_and_missing_host() {
    let env = start_backed_server(http_proxy("site", "", "", ""), true).await;
    let port = env.http_port;

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path?x=1",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(
        c.line, "GET http://demo.example.com/path?x=1 HTTP/1.1",
        "HTTP.sys must preserve the absolute target on the wire"
    );
    assert_eq!(c.host, "demo.example.com");

    // Target authority wins over Host.
    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("other.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert_eq!(last_capture(&env.captured).host, "demo.example.com");

    let r = send_raw(
        port,
        &request(
            port,
            "http://other.example.com/path",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{r}");

    // Uppercase scheme/host survives HTTP.sys; output scheme lowercased.
    let r = send_raw(
        port,
        &request(
            port,
            "HTTP://DEMO.EXAMPLE.COM/path?x=1",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(c.line, "GET http://DEMO.EXAMPLE.COM/path?x=1 HTTP/1.1");
    assert_eq!(c.host, "DEMO.EXAMPLE.COM");

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com",
            Some("demo.example.com"),
            None,
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert_eq!(
        last_capture(&env.captured).line,
        "GET http://demo.example.com/ HTTP/1.1"
    );

    // HTTP.sys itself (or the shared handler) rejects a missing HTTP/1.1 Host.
    let r = send_raw(
        port,
        &request(port, "http://demo.example.com/path", None, None),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");

    // Bad port / percent are 400 on HTTP.sys too.
    for target in [
        "http://demo.example.com:bad/path",
        "http://demo.example.com/%zz",
    ] {
        let r = send_raw(port, &request(port, target, Some("demo.example.com"), None)).await;
        assert!(r.starts_with("HTTP/1.1 400"), "{target}: {r}");
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn httpsys_absolute_form_auth_uses_proxy_authorization() {
    let env = start_backed_server(http_proxy("site", "alice", "secret", ""), true).await;
    let port = env.http_port;
    let cred = auth("alice", "secret");

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            Some(("Proxy-Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");

    let r = send_raw(
        port,
        &request(
            port,
            "http://demo.example.com/path",
            Some("demo.example.com"),
            Some(("Authorization", &format!("Basic {cred}"))),
        ),
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 407 Proxy Authentication Required"),
        "{r}"
    );
    assert!(r.contains("Proxy-Authenticate"), "{r}");

    let r = send_raw(
        port,
        &request(port, "/path", Some("demo.example.com"), None),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 401 Unauthorized"), "{r}");
}

#[tokio::test]
async fn absolute_form_host_header_rewrite_also_rewrites_target_authority() {
    let modes: &[bool] = if cfg!(target_os = "windows") {
        &[false, true]
    } else {
        &[false]
    };
    for &http_sys in modes {
        let env = start_backed_server(
            http_proxy_with_rewrite("site", "internal.example"),
            http_sys,
        )
        .await;
        let port = env.http_port;

        // Official hostHeaderRewrite changes both Host and the absolute target's
        // authority; path/query stay untouched.
        let r = send_raw(
            port,
            &request(
                port,
                "http://demo.example.com/path?x=1",
                Some("demo.example.com"),
                None,
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(
            c.line, "GET http://internal.example/path?x=1 HTTP/1.1",
            "http_sys={http_sys}"
        );
        assert_eq!(c.host, "internal.example", "http_sys={http_sys}");

        // Origin-form keeps its request target and only changes Host.
        let r = send_raw(
            port,
            &request(port, "/path?x=1", Some("demo.example.com"), None),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(c.line, "GET /path?x=1 HTTP/1.1", "http_sys={http_sys}");
        assert_eq!(c.host, "internal.example", "http_sys={http_sys}");
    }
}

#[tokio::test]
async fn upstream_error_status_matches_official_raw_and_httpsys() {
    let modes: &[bool] = if cfg!(target_os = "windows") {
        &[false, true]
    } else {
        &[false]
    };
    // Probed against official frps v0.72.1:
    // * response-header timeout -> 504 with an empty body;
    // * connect/read/reset/malformed response -> 404 (not-found page);
    // * EOF/malformed after a forwarded 103 -> 103 followed by 404, and timeout
    //   after 103 -> 504.
    let cases = [
        "stall",
        "close",
        "malformed_status",
        "bad_header",
        "hint103_close",
        "hint103_stall",
    ];
    for &http_sys in modes {
        for mode in cases {
            let (backend, captured) = error_backend(mode).await;
            let env =
                start_backed_server_on(http_proxy("site", "", "", ""), http_sys, backend, captured)
                    .await;
            let r = send_raw(
                env.http_port,
                &request(env.http_port, "/probe", Some("demo.example.com"), None),
            )
            .await;
            let ctx = format!("mode={mode} http_sys={http_sys}: {r}");
            match mode {
                "stall" | "hint103_stall" => {
                    assert!(r.contains("504 Gateway Timeout"), "{ctx}");
                    assert!(!r.contains("502 Bad Gateway"), "{ctx}");
                    assert!(!r.contains("内网服务响应超时"), "{ctx}");
                }
                "hint103_close" => {
                    // HTTP.sys consumes 1xx itself; raw NFRP must forward the
                    // interim 103 exactly like official frps.
                    if !http_sys {
                        let first = r.lines().next().unwrap_or("");
                        assert_eq!(first, "HTTP/1.1 103 Early Hints", "{ctx}");
                        let pos = r.find("103 Early Hints").expect("103 present");
                        assert!(
                            r[pos..].contains("HTTP/1.1 404 Not Found"),
                            "103 must be followed by 404: {ctx}"
                        );
                    }
                    assert!(r.contains("HTTP/1.1 404 Not Found"), "{ctx}");
                    assert!(!r.contains("502 Bad Gateway"), "{ctx}");
                }
                _ => {
                    assert!(r.starts_with("HTTP/1.1 404 Not Found"), "{ctx}");
                    assert!(r.contains("找不到对应的 frp 代理"), "{ctx}");
                    assert!(!r.contains("502 Bad Gateway"), "{ctx}");
                }
            }
        }
    }
}
