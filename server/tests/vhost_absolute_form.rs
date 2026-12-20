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
use frpx_common::{
    config::ServerConfig,
    frp::{
        conn,
        msg::{FrpMessage, NewProxy, NewProxyResp},
        WireVersion,
    },
    security::Credential,
    util,
};
use frpx_server::{serve_on, Registry};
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
    #[cfg(windows)]
    body: Vec<u8>,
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
                let head_end = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4)
                    .unwrap_or(buf.len());
                let content_length = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while content_length > 0 && buf.len() < head_end + content_length {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                #[cfg(windows)]
                let body = if content_length > 0 {
                    buf[head_end..(head_end + content_length).min(buf.len())].to_vec()
                } else {
                    Vec::new()
                };
                let host = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let method = line.split_ascii_whitespace().next().unwrap_or("");
                let wants_gzip = line.starts_with("GET /gzip ")
                    && headers.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("accept-encoding") && v.eq_ignore_ascii_case("gzip")
                    });
                captured.lock().expect("capture").push(Captured {
                    line: line.clone(),
                    host,
                    headers,
                    #[cfg(windows)]
                    body,
                });
                if method.eq_ignore_ascii_case("CONNECT") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nTUNNEL-OK")
                        .await;
                } else if wants_gzip {
                    // 官方 Go Transport 自动加 `Accept-Encoding: gzip` 后，上游可以回
                    // gzip；vhost 应透明解压（Round 28 parity，见 raw 单测）。
                    const GZIP_HELLO: &[u8] = &[
                        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0a, 0xcb, 0x48,
                        0xcd, 0xc9, 0xc9, 0x57, 0x48, 0xaf, 0xca, 0x2c, 0xe0, 0x02, 0x00, 0x39,
                        0x7c, 0x63, 0x56, 0x0b, 0x00, 0x00, 0x00,
                    ];
                    let _ = s
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                GZIP_HELLO.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = s.write_all(GZIP_HELLO).await;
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
        http_sys: frpx_common::config::HttpSysConfig {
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
    if timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .is_err()
    {
        panic!(
            "vhost response timeout, got {} bytes: {:?}",
            out.len(),
            String::from_utf8_lossy(&out)
        );
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 读**一条**带 Content-Length 的响应（按 CL 定界，不等 EOF）。HTTP.sys 在
/// `Connection: content-length, close` 下可能保持连接不关，不能依赖 read_to_end。
#[cfg(windows)]
async fn send_raw_one(port: u16, request: &[u8]) -> String {
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect vhost");
        stream.write_all(request).await.expect("write request");
        let mut out = Vec::new();
        let mut tmp = [0u8; 8192];
        let head_end = loop {
            let n = stream.read(&mut tmp).await.expect("read vhost response");
            if n == 0 {
                return String::from_utf8_lossy(&out).into_owned();
            }
            out.extend_from_slice(&tmp[..n]);
            if let Some(i) = out.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&out[..head_end]).to_ascii_lowercase();
        let cl = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while out.len() < head_end + cl {
            let n = stream.read(&mut tmp).await.expect("read vhost body");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    timeout(Duration::from_secs(5), fut)
        .await
        .expect("vhost response timeout")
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
    // Official ReverseProxy.Rewrite headers: XFF, X-Forwarded-Host = authority,
    // X-Forwarded-Proto = http; X-Real-IP is not auto-added (frp v0.72.1).
    assert_eq!(header(&c, "x-forwarded-for"), Some("127.0.0.1"));
    assert_eq!(header(&c, "x-forwarded-host"), Some("demo.example.com"));
    assert_eq!(header(&c, "x-forwarded-proto"), Some("http"));
    assert_eq!(header(&c, "x-real-ip"), None);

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
    // Go replies HTTP/1.0 for an HTTP/1.0 request (Round 29).
    assert!(r.starts_with("HTTP/1.0 404 Not Found"), "{r}");
    let r = send_raw(
        port,
        b"GET http://demo.example.com/path HTTP/1.0\r\nConnection: close\r\n\r\n",
    )
    .await;
    // Go server replies HTTP/1.0 to an HTTP/1.0 request (official v0.72.1).
    assert!(r.starts_with("HTTP/1.0 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    // Go `Request.Write` always emits HTTP/1.1 to upstream (official v0.72.1
    // probe: an HTTP/1.0 client request reaches the upstream as HTTP/1.1).
    assert_eq!(c.line, "GET http://demo.example.com/path HTTP/1.1");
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
                    // HTTP.sys consumes 1xx itself; raw FrpX must forward the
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

#[cfg(target_os = "windows")]
async fn read_one_http_response(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = s.read(&mut tmp).await.expect("read response head");
        assert!(
            n > 0,
            "peer closed before response head: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end + 4]).into_owned();
    let mut body = buf[head_end + 4..].to_vec();
    let lower = head.to_ascii_lowercase();
    if lower.contains("transfer-encoding: chunked") {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = s.read(&mut tmp).await.expect("read chunked body");
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
    } else if let Some(cl) = lower.lines().find_map(|l| {
        l.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    }) {
        while body.len() < cl {
            let n = s.read(&mut tmp).await.expect("read fixed body");
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    }
    (head, body)
}

/// Round 28 HTTP.sys parity：forwarded 头、`OPTIONS *`、自动 gzip 解压、
/// 401/407 keep-alive 在 HTTP.sys offload 路径上同样成立（与 raw 单测对应）。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn httpsys_r28_forwarded_headers_options_star_gzip_and_auth_keepalive() {
    let env = start_backed_server(http_proxy("site", "", "", ""), true).await;
    let port = env.http_port;

    // 1) X-Forwarded-* / Forwarded / X-Real-IP 与官方 Rewrite 一致。
    let r = send_raw(
        port,
        b"GET /echo HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\
          X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-Host: evil.example\r\n\
          X-Forwarded-Proto: https\r\nX-Real-IP: 9.9.9.9\r\n\
          Forwarded: for=spoof\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(header(&c, "x-forwarded-for"), Some("1.1.1.1, 127.0.0.1"));
    assert_eq!(header(&c, "x-forwarded-host"), Some("demo.example.com"));
    assert_eq!(header(&c, "x-forwarded-proto"), Some("http"));
    assert_eq!(header(&c, "x-real-ip"), Some("9.9.9.9"));
    assert_eq!(header(&c, "forwarded"), None);

    let r = send_raw(
        port,
        b"GET /echo HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let c = last_capture(&env.captured);
    assert_eq!(header(&c, "x-forwarded-host"), Some("demo.example.com"));
    assert_eq!(header(&c, "x-forwarded-proto"), Some("http"));
    assert_eq!(
        header(&c, "x-real-ip"),
        None,
        "官方不自动添加 X-Real-IP（旧实现会加）"
    );

    // 2) OPTIONS *：未知 Host 也 200 CL0，且不访问上游。
    let before = env.captured.lock().expect("capture").len();
    let r = send_raw(
        port,
        b"OPTIONS * HTTP/1.1\r\nHost: unknown.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let (_, body) = r.split_once("\r\n\r\n").expect("response head");
    assert!(body.is_empty(), "OPTIONS * 必须 CL0：{r:?}");
    assert_eq!(
        env.captured.lock().expect("capture").len(),
        before,
        "OPTIONS * 不应访问上游"
    );

    // 3) 自动 gzip：上游看到 Accept-Encoding: gzip，访客拿到透明解压的明文。
    let r = send_raw(
        port,
        b"GET /gzip HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    assert!(r.contains("hello gzip\n"), "gzip 应被透明解压：{r:?}");
    assert!(
        !r.to_ascii_lowercase().contains("content-encoding:"),
        "自动解压后不应再带 Content-Encoding：{r}"
    );
    let c = last_capture(&env.captured);
    assert_eq!(header(&c, "accept-encoding"), Some("gzip"));

    // 4) 401 keep-alive：同一条 TCP 连接在 401 后继续发带凭证的请求。
    let auth_env = start_backed_server(http_proxy("site", "u", "p", ""), true).await;
    let cred = auth("u", "p");
    let mut s = TcpStream::connect(("127.0.0.1", auth_env.http_port))
        .await
        .expect("connect auth vhost");
    s.write_all(b"GET /x HTTP/1.1\r\nHost: demo.example.com\r\n\r\n")
        .await
        .unwrap();
    let (head, body) = read_one_http_response(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("www-authenticate: basic realm=\"restricted\""),
        "{head}"
    );
    assert!(
        lower.contains("content-type: text/plain; charset=utf-8"),
        "{head}"
    );
    assert_eq!(body, b"Unauthorized\n");
    assert!(
        !lower.contains("connection: close"),
        "HTTP/1.1 401 keep-alive 不应带 Connection: close：{head}"
    );

    let expected = format!("Basic {cred}");
    s.write_all(
        format!(
            "GET /x HTTP/1.1\r\nHost: demo.example.com\r\nAuthorization: {expected}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head2, body2) = read_one_http_response(&mut s).await;
    assert!(head2.starts_with("HTTP/1.1 200 OK\r\n"), "{head2}");
    assert!(
        body2.starts_with(b"pong\n"),
        "401 后复用连接的请求应到达上游：{:?}",
        String::from_utf8_lossy(&body2)
    );
    let c = last_capture(&auth_env.captured);
    assert_eq!(header(&c, "authorization"), Some(expected.as_str()));
}

/// Round 29 请求 framing parity：CL+TE 归一化、相等重复 CL 合并、非法 CL 400、
/// 非 chunked TE 501 — raw 与 HTTP.sys 两条路径都要验证。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn r29_request_framing_cl_te_duplicate_cl_and_te_status_parity() {
    for &http_sys in &[false, true] {
        let env = start_backed_server(http_proxy("site", "", "", ""), http_sys).await;
        let port = env.http_port;

        // CL+TE：按 TE chunked 转发，CL 必须被删掉。
        let r = send_raw(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(c.line, "POST /echo HTTP/1.1", "http_sys={http_sys}");
        assert_eq!(
            header(&c, "transfer-encoding").map(str::to_ascii_lowercase),
            Some("chunked".to_string()),
            "http_sys={http_sys}: {c:?}"
        );
        assert_eq!(
            header(&c, "content-length"),
            None,
            "CL+TE 必须删 CL（http_sys={http_sys}）：{c:?}"
        );

        // 相等重复 CL：合并成一个 5。
        let r = send_raw(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\n\
              Content-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(
            header(&c, "content-length"),
            Some("5"),
            "重复相等 CL 应合并（http_sys={http_sys}）：{c:?}"
        );
        assert_eq!(
            header(&c, "transfer-encoding"),
            None,
            "http_sys={http_sys}: {c:?}"
        );

        // 非法 CL：400，且不能转发给上游（HTTP.sys 由内核回 400 HTML；raw 回静态 400）。
        let before = env.captured.lock().expect("capture").len();
        let r = send_raw(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: abc\r\n\
              Connection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "http_sys={http_sys}: {r}");
        assert_eq!(
            env.captured.lock().expect("capture").len(),
            before,
            "非法 CL 不得到达上游（http_sys={http_sys}）"
        );

        // 非 chunked TE：raw 501 与官方一致；HTTP.sys 由内核回 501。
        let r = send_raw(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\nTransfer-Encoding: gzip\r\n\
              Connection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 501"), "http_sys={http_sys}: {r}");

        // `identity, chunked`：官方 501；HTTP.sys 现已保留原始 TE 值，两条路径都 501。
        let r = send_raw(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\nTransfer-Encoding: identity, chunked\r\n\
              Connection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 501"),
            "TE identity, chunked 应 501（http_sys={http_sys}）：{r}"
        );
    }
}

/// Round 30：`Connection` 点名 `content-length` / `transfer-encoding` / `host`
/// 时，Go 仍保留已解析的 framing 与 req.Host；raw 与 HTTP.sys 两条路径都要
/// 把 CL/body、chunked framing、Host 原样交给上游。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn r30_connection_nominated_framing_and_host_parity() {
    for &http_sys in &[false, true] {
        let env = start_backed_server(http_proxy("site", "", "", ""), http_sys).await;
        let port = env.http_port;

        // Connection: content-length, close + POST CL5 body
        let r = send_raw_one(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\n\
              Connection: content-length, close\r\nContent-Length: 5\r\n\r\nhello",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(c.line, "POST /echo HTTP/1.1", "http_sys={http_sys}");
        assert_eq!(
            header(&c, "content-length"),
            Some("5"),
            "Connection: content-length 后上游仍应收到 CL5（http_sys={http_sys}）：{c:?}"
        );
        assert_eq!(header(&c, "host"), Some("demo.example.com"), "{c:?}");
        assert_eq!(
            c.body, b"hello",
            "Connection: content-length 后 body 必须到达上游（http_sys={http_sys}）"
        );

        // Connection: host, close + GET
        let r = send_raw_one(
            port,
            b"GET /echo HTTP/1.1\r\nHost: demo.example.com\r\nConnection: host, close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(c.line, "GET /echo HTTP/1.1", "http_sys={http_sys}");
        assert_eq!(
            header(&c, "host"),
            Some("demo.example.com"),
            "Connection: host 后上游仍应收到 Host（http_sys={http_sys}）：{c:?}"
        );

        // Connection: transfer-encoding, close + chunked
        let r = send_raw_one(
            port,
            b"POST /echo HTTP/1.1\r\nHost: demo.example.com\r\n\
              Connection: transfer-encoding, close\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200 OK"), "http_sys={http_sys}: {r}");
        let c = last_capture(&env.captured);
        assert_eq!(c.line, "POST /echo HTTP/1.1", "http_sys={http_sys}");
        assert_eq!(
            header(&c, "transfer-encoding").map(str::to_ascii_lowercase),
            Some("chunked".to_string()),
            "Connection: transfer-encoding 后上游仍应收到 TE chunked（http_sys={http_sys}）：{c:?}"
        );
        assert_eq!(header(&c, "content-length"), None, "{c:?}");
    }
}
