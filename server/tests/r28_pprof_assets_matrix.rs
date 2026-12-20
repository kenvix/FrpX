//! Round 28：`webServer` pprof/assetsDir 与 `metricsServer` pprof 的官方
//! v0.72.1 行为矩阵（真实 `serve_on` 监听器）。
//!
//! 对应用户报告的三个 gap：
//! 1. webServer pprof 只有 index/profile；官方还注册 cmdline/symbol/trace 与
//!    6 个命名 profile（webServer 是 prefix + 匿名/任意方法；metricsServer 是
//!    精确路由 + Basic Auth，无 cmdline）。
//! 2. webServer assetsDir 布局：`/` -> 301 `/static/`、`/static/*` 从
//!    assetsDir **根**取、`/favicon.ico` 同根；`/static`、`/index.html` 404。
//! 3. pprof 的 POST 不被面板 CSRF 闸门拦住（webServer 官方 pprof 在根 router）。
//!
//! 测试还会把两个二进制 profile 写到 `%TEMP%/frpx-r28-pprof-live/`，便于用
//! `go tool pprof -raw/-top` 手工复核（不依赖测试环境有 go）。

use std::{net::SocketAddr, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use frpx_common::config::{MetricsServerConfig, ServerConfig, WebServerConfig};
use frpx_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

mod support;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local_addr")
        .port()
}

fn basic() -> String {
    format!("Basic {}", STANDARD.encode("admin:pw"))
}

async fn connect_with_retry(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "管理监听 {addr} 8s 内未就绪"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Resp {
    status: u16,
    head: String,
    body: Vec<u8>,
}

async fn send(addr: SocketAddr, raw: &[u8]) -> Resp {
    let mut s = TcpStream::connect(addr).await.expect("connect admin");
    s.write_all(raw).await.expect("write request");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out))
        .await
        .expect("read admin response timeout")
        .expect("read admin response");
    let cut = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response must have header terminator");
    let head = String::from_utf8_lossy(&out[..cut]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status line");
    Resp {
        status,
        head: head.to_ascii_lowercase(),
        body: out[cut + 4..].to_vec(),
    }
}

fn get(path: &str, auth: bool) -> Vec<u8> {
    let mut raw = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if auth {
        raw.push_str(&format!("Authorization: {}\r\n", basic()));
    }
    raw.push_str("\r\n");
    raw.into_bytes()
}

fn session_get(path: &str, cookie: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn body_text(resp: &Resp) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

#[tokio::test]
async fn web_assets_and_both_pprof_scopes_match_official_matrix() {
    let dir = std::env::temp_dir().join(format!("frpx-r28-assets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("index.html"), b"<h1>R28 CUSTOM PANEL</h1>").unwrap();
    std::fs::write(dir.join("app.js"), b"console.log('r28-asset');").unwrap();
    std::fs::write(dir.join("favicon.ico"), b"R28-FAVICON").unwrap();
    std::fs::write(dir.join("sub/file.txt"), b"R28-SUB-FILE").unwrap();

    let web_port = free_port();
    let metrics_port = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "r28-pprof-assets".into(),
        web_server: WebServerConfig {
            addr: "127.0.0.1".into(),
            port: web_port,
            user: "admin".into(),
            password: "pw".into(),
            assets_dir: dir.to_string_lossy().into_owned(),
            pprof_enable: true,
            ..Default::default()
        },
        metrics_server: MetricsServerConfig {
            addr: "127.0.0.1".into(),
            port: metrics_port,
            user: "admin".into(),
            password: "pw".into(),
            pprof_enable: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
            Arc::new(cfg),
            registry,
        )
        .await
        {
            eprintln!("r28 admin server exited: {e:#}");
        }
    });
    let web: SocketAddr = ([127, 0, 0, 1], web_port).into();
    let met: SocketAddr = ([127, 0, 0, 1], metrics_port).into();
    connect_with_retry(web).await;
    connect_with_retry(met).await;

    // ---------------- webServer: assetsDir 官方布局 ----------------
    let cookie = support::dashboard_login(web, "admin", "pw").await;
    for path in ["/", "/static/"] {
        let r = send(web, &get(path, false)).await;
        assert_eq!(r.status, 200, "{path}：{}", r.head);
        assert!(body_text(&r).contains("type=\"password\""), "{path}");
    }
    let r = send(web, &session_get("/", &cookie)).await;
    assert_eq!(r.status, 301, "{}", r.head);
    assert!(
        r.head.contains("location: /static/"),
        "Location 应为 /static/：{}",
        r.head
    );
    assert!(body_text(&r).contains("<a href=\"/static/\">Moved Permanently</a>"));

    let r = send(web, &session_get("/static/", &cookie)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("R28 CUSTOM PANEL"));
    let r = send(web, &session_get("/static/app.js", &cookie)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("r28-asset"));
    let r = send(web, &session_get("/favicon.ico", &cookie)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("R28-FAVICON"));
    let r = send(web, &session_get("/static/sub/file.txt", &cookie)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("R28-SUB-FILE"));

    let r = send(web, &session_get("/static/index.html", &cookie)).await;
    assert_eq!(r.status, 301, "/static/index.html 应 301 ./：{}", r.head);
    assert!(r.head.contains("location: ./"), "{}", r.head);
    let r = send(web, &session_get("/static/sub", &cookie)).await;
    assert_eq!(r.status, 301, "/static/sub 应 301 加斜杠：{}", r.head);
    assert!(r.head.contains("location: sub/"), "{}", r.head);
    let r = send(web, &session_get("/static/sub/", &cookie)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("file.txt"));

    for path in ["/static", "/index.html", "/app.js", "/sub/file.txt"] {
        let r = send(web, &session_get(path, &cookie)).await;
        assert_eq!(r.status, 404, "{path} 官方是 404：{}", r.head);
        assert!(body_text(&r).contains("404 page not found"), "{path}");
    }
    // static 路由 GET-only（HEAD 也是 405）。
    for path in ["/static/app.js", "/favicon.ico", "/static/"] {
        let raw = format!(
            "HEAD {path} HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        );
        let r = send(web, raw.as_bytes()).await;
        assert_eq!(r.status, 405, "HEAD {path}：{}", r.head);
    }
    // 穿越：不能读到根外。
    let parent = dir
        .parent()
        .unwrap()
        .join(format!("frpx-r28-secret-{}.txt", std::process::id()));
    std::fs::write(&parent, b"TOP-SECRET-R28").unwrap();
    // r30：官方 gorilla/mux 先 clean-path 301（不会读到根外文件）。
    for (evil, location) in [
        ("/static/../frpx-r28-secret-1.txt", "/frpx-r28-secret-1.txt"),
        ("/static/%2e%2e/x", "/x"),
    ] {
        let r = send(web, &session_get(evil, &cookie)).await;
        assert_eq!(r.status, 301, "{evil}: {}", r.head);
        assert!(
            r.head
                .to_ascii_lowercase()
                .contains(&format!("location: {location}")),
            "{evil}: {}",
            r.head
        );
        assert!(!body_text(&r).contains("TOP-SECRET-R28"));
    }
    let _ = std::fs::remove_file(&parent);

    // ---------------- webServer pprof：匿名、任意方法、官方路由矩阵 ----------------
    let r = send(web, &get("/debug/pprof", false)).await;
    assert_eq!(r.status, 404, "webServer /debug/pprof 应 404：{}", r.head);

    let r = send(web, &get("/debug/pprof/", false)).await;
    assert_eq!(r.status, 200, "webServer pprof 匿名应 200：{}", r.head);
    let index = body_text(&r);
    assert!(index.contains("<title>/debug/pprof/</title>"));
    for name in [
        "allocs",
        "block",
        "cmdline",
        "goroutine",
        "heap",
        "mutex",
        "profile",
        "symbol",
        "threadcreate",
        "trace",
    ] {
        assert!(
            index.contains(&format!("<a href='{name}?debug=1'>")),
            "{name}"
        );
    }

    let r = send(web, &get("/debug/pprof/cmdline", false)).await;
    assert_eq!(r.status, 200);
    assert!(r.head.contains("content-type: text/plain"));
    // Go `os.Args` 的等价物：`std::env::args_os()` 的 NUL 分隔；只带 exe 路径
    // （cargo 直接运行测试二进制、无 filter 参数）时没有 NUL 也正确。
    let expected_cmdline = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\0");
    assert_eq!(
        body_text(&r),
        expected_cmdline,
        "cmdline 必须是 NUL 分隔 argv"
    );

    let r = send(web, &get("/debug/pprof/symbol", false)).await;
    assert_eq!(r.status, 200);
    assert_eq!(body_text(&r), "num_symbols: 1\n");
    // POST（raw `0x..+0x..`）带同源 Origin 且**没有** X-Frpx-Csrf 也必须 200。
    for origin in ["", "Origin: http://localhost\r\n"] {
        let raw = format!(
            "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\n{origin}\
             Content-Length: 13\r\nConnection: close\r\n\r\n0x1000+0x2000"
        );
        let r = send(web, raw.as_bytes()).await;
        assert_eq!(r.status, 200, "POST symbol origin={origin:?}：{}", r.head);
        assert!(body_text(&r).contains("num_symbols: 1"));
    }

    let dump = std::env::temp_dir().join("frpx-r28-pprof-live");
    let _ = std::fs::create_dir_all(&dump);
    for (name, prefix) in [
        ("heap", "heap profile:"),
        ("allocs", "heap profile:"),
        ("goroutine", "goroutine profile:"),
        ("threadcreate", "threadcreate profile:"),
        ("block", "--- contention:"),
        ("mutex", "--- mutex:"),
    ] {
        let r = send(web, &get(&format!("/debug/pprof/{name}"), false)).await;
        assert_eq!(r.status, 200, "{name}：{}", r.head);
        assert!(
            r.head.contains("content-type: application/octet-stream"),
            "{name} 默认应是二进制 pprof：{}",
            r.head
        );
        assert!(
            r.head.contains(&format!(
                "content-disposition: attachment; filename=\"{name}\""
            )),
            "{name} 应带 attachment：{}",
            r.head
        );
        assert!(!r.body.is_empty());
        let _ = std::fs::write(dump.join(format!("web-{name}.pb")), &r.body);

        let r = send(web, &get(&format!("/debug/pprof/{name}?debug=1"), false)).await;
        assert_eq!(r.status, 200, "{name} debug=1：{}", r.head);
        assert!(r.head.contains("content-type: text/plain"), "{}", r.head);
        let text = body_text(&r);
        assert!(text.starts_with(prefix), "{name} debug 文本：{text:?}");
        let _ = std::fs::write(dump.join(format!("web-{name}.txt")), &r.body);
    }

    for path in [
        "/debug/pprof/unknown",
        "/debug/pprof/heap/",
        "/debug/pprof/profile/",
    ] {
        let r = send(web, &get(path, false)).await;
        assert_eq!(r.status, 404, "{path}：{}", r.head);
        assert_eq!(body_text(&r), "Unknown profile\n", "{path}");
    }

    // profile：Windows 走合成 CPU profile（200 octet），Unix 真采样（也是 200）。
    let r = send(web, &get("/debug/pprof/profile?seconds=1", false)).await;
    assert_eq!(r.status, 200, "webServer profile：{}", r.head);
    assert!(
        r.head.contains("content-type: application/octet-stream"),
        "{}",
        r.head
    );
    assert!(r
        .head
        .contains("content-disposition: attachment; filename=\"profile\""));
    assert!(!r.body.is_empty());
    let _ = std::fs::write(dump.join("web-profile.pb"), &r.body);

    // trace：结构合法的 Go 1.26 trace v2（go tool trace 可解析；合成 goroutine +
    // 明确标 synthetic 的 task/region）。写盘供 go tool trace 复核。
    let r = send(web, &get("/debug/pprof/trace?seconds=0.1", false)).await;
    assert_eq!(r.status, 200, "webServer trace：{}", r.head);
    assert!(
        r.head.contains("content-type: application/octet-stream"),
        "{}",
        r.head
    );
    assert!(
        r.head
            .contains("content-disposition: attachment; filename=\"trace\""),
        "{}",
        r.head
    );
    assert!(r.body.starts_with(b"go 1.26 trace\0\0\0"));
    assert_eq!(r.body.last(), Some(&52), "trace 应以 EndOfGeneration 收尾");
    let _ = std::fs::write(dump.join("web-trace.out"), &r.body);

    // PUT/OPTIONS 也进 pprof handler（官方无 Methods 限制）。
    for method in ["PUT", "OPTIONS"] {
        let raw = format!(
            "{method} /debug/pprof/heap HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let r = send(web, raw.as_bytes()).await;
        assert_eq!(r.status, 200, "{method} heap：{}", r.head);
    }

    // ---------------- metricsServer pprof：精确路由 + Basic Auth ----------------
    for path in [
        "/debug/pprof/",
        "/debug/pprof/heap",
        "/debug/pprof/symbol",
        "/debug/pprof/trace",
    ] {
        let r = send(met, &get(path, false)).await;
        assert_eq!(
            r.status, 401,
            "metricsServer {path} 无凭据应 401：{}",
            r.head
        );
    }
    let r = send(met, &get("/debug/pprof/", true)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).contains("<title>/debug/pprof/</title>"));
    let r = send(met, &get("/debug/pprof/heap", true)).await;
    assert_eq!(r.status, 200);
    assert!(r.head.contains("content-type: application/octet-stream"));
    let _ = std::fs::write(dump.join("metrics-heap.pb"), &r.body);
    let r = send(met, &get("/debug/pprof/heap?debug=1", true)).await;
    assert_eq!(r.status, 200);
    assert!(r.head.contains("content-type: text/plain"));
    assert!(body_text(&r).starts_with("heap profile:"));
    let r = send(met, &get("/debug/pprof/goroutine?debug=1", true)).await;
    assert_eq!(r.status, 200);
    assert!(body_text(&r).starts_with("goroutine profile:"));
    let r = send(met, &get("/debug/pprof/trace?seconds=0.1", true)).await;
    assert_eq!(r.status, 200, "metricsServer trace：{}", r.head);
    assert!(r.body.starts_with(b"go 1.26 trace\0\0\0"));
    let _ = std::fs::write(dump.join("metrics-trace.out"), &r.body);

    // metricsServer 精确路由：cmdline / `/debug/pprof` / unknown / 尾斜杠都是 404。
    for path in [
        "/debug/pprof",
        "/debug/pprof/cmdline",
        "/debug/pprof/unknown",
        "/debug/pprof/heap/",
    ] {
        let r = send(met, &get(path, true)).await;
        assert_eq!(r.status, 404, "metricsServer {path}：{}", r.head);
        assert!(body_text(&r).contains("404 page not found"), "{path}");
        let r = send(met, &get(path, false)).await;
        assert_eq!(
            r.status, 404,
            "metricsServer {path} 无凭据也是 404：{}",
            r.head
        );
    }
    // metricsServer POST symbol（需鉴权）。
    let raw = format!(
        "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\n\
         Content-Length: 13\r\nConnection: close\r\n\r\n0x1000+0x2000",
        basic()
    );
    let r = send(met, raw.as_bytes()).await;
    assert_eq!(r.status, 200, "metricsServer POST symbol：{}", r.head);
    assert!(body_text(&r).contains("num_symbols: 1"));

    let _ = std::fs::remove_dir_all(&dir);
}
