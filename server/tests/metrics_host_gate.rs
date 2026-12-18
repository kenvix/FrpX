//! Round 25 回归（server 层）：真实 `serve_on` 启动的 `metricsServer` 在回环
//! 监听上必须执行与 Round 24 面板同口径的 Host / Origin 闸门；显式绑定到
//! 非回环地址时保持原有行为。
//!
//! 复现的旧行为：`metricsServer` 默认 `addr = 127.0.0.1` 且默认无凭据，
//! 但 `/metrics` 与 pprof 不做任何 Host/Origin 校验 —— 攻击者页面通过 DNS
//! rebinding 把 `evil.example` 解析到 127.0.0.1 后，浏览器带
//! `Host: evil.example` 就能读走指标、触发 pprof。

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use nfrp_common::config::{MetricsServerConfig, ServerConfig};
use nfrp_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// 本测试进程已分配过的端口，避免两个用例并行时拿到同一个 ephemeral 端口。
fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn free_port() -> u16 {
    for _ in 0..128 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("local_addr")
            .port();
        if claimed_ports().lock().expect("ports poisoned").insert(port) {
            return port;
        }
    }
    panic!("拿不到空闲端口");
}

/// 用真实的 `serve_on` 起服务端（含 `metricsServer`），返回 metrics 监听端口。
async fn start_with_metrics(addr: &str) -> u16 {
    // 先绑控制端口，再挑 metrics 端口：否则 `:0` 可能又选到刚释放的 metrics
    // 端口，导致 serve_on 里 metrics bind 失败。
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control");
    let metrics_port = free_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "metrics-host-gate".into(),
        metrics_server: MetricsServerConfig {
            addr: addr.into(),
            port: metrics_port,
            pprof_enable: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), registry).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    // 等 metricsServer bind 完（连接成功即可；连上后直接 drop 只会让服务端
    // 记一条 debug 读结束日志，不影响后续请求）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(("127.0.0.1", metrics_port))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "metricsServer 5s 内未监听 {metrics_port}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    metrics_port
}

async fn raw_http(addr: SocketAddr, raw: &str) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect metrics");
    s.write_all(raw.as_bytes()).await.expect("write request");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
        .await
        .expect("读取 metrics 响应超时")
        .expect("read response");
    String::from_utf8_lossy(&out).into_owned()
}

fn get(host: &str, path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n")
}

fn post(host: &str, path: &str, extra: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    )
}

/// 默认 `metricsServer.addr = 127.0.0.1`：DNS rebinding 的 Host 在 `/healthz`、
/// `/metrics` 与 pprof 路由之前被拒；本机 Host 与同源 Origin 正常。
#[tokio::test]
async fn loopback_metrics_server_rejects_dns_rebinding_hosts() {
    let port = start_with_metrics("127.0.0.1").await;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    // DNS rebinding：Host 与 Origin 都是攻击者域名（彼此自洽），旧实现全 200。
    for path in ["/healthz", "/metrics", "/debug/pprof/"] {
        let raw = get(
            "evil.example:9090",
            path,
            "Origin: http://evil.example:9090\r\n",
        );
        let r = raw_http(addr, &raw).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{path}: {r}");
        assert!(r.contains("DNS rebinding"), "{path}: {r}");
    }

    // 本机 Host（端口可选 / 任意）可正常读取指标；默认 metricsServer 匿名。
    for host in [
        "localhost".to_string(),
        "localhost:9090".to_string(),
        "127.0.0.1".to_string(),
        format!("127.0.0.1:{port}"),
        // HTTP.sys 的 IPv4 URL 前缀会拒绝 IPv6 字面量 Host（内核 400），
        // 这与 raw 路径的 loopback gate 不同；IPv6 前缀上的 Host 由单独
        // 用例覆盖（addr = "::1"）。这里不再把 [::1] 发给 IPv4 监听。
    ] {
        let r = raw_http(addr, &get(&host, "/metrics", "")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{host}: {r}");
        assert!(r.contains("nfrp_"), "{host}: {r}");
    }
    assert!(raw_http(addr, &get("localhost", "/healthz", ""))
        .await
        .starts_with("HTTP/1.1 200"));
    assert!(raw_http(addr, &get("localhost", "/debug/pprof/", ""))
        .await
        .starts_with("HTTP/1.1 200"));

    // 缺 Host → 400；回环 Host 但跨站 Origin → 403（GET 读也拒）。
    let r = raw_http(addr, "GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 400"), "{r}");
    let r = raw_http(
        addr,
        &get(
            "localhost",
            "/metrics",
            "Origin: http://evil.example:9090\r\n",
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    // 同源 Origin 放行。
    let r = raw_http(
        addr,
        &get(
            &format!("localhost:{port}"),
            "/metrics",
            &format!("Origin: http://localhost:{port}\r\n"),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");

    // 写方法（pprof symbol 支持 POST）：无 Origin 与同源 Origin 放行；
    // 跨站 Origin / Referer / Sec-Fetch-Site 拒。
    let host = format!("localhost:{port}");
    let r = raw_http(addr, &post(&host, "/debug/pprof/symbol", "")).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let r = raw_http(
        addr,
        &post(
            &host,
            "/debug/pprof/symbol",
            &format!("Origin: http://localhost:{port}\r\n"),
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    for extra in [
        "Origin: http://evil.example:9090\r\n",
        "Referer: http://evil.example:9090/x\r\n",
        "Sec-Fetch-Site: cross-site\r\n",
    ] {
        let r = raw_http(addr, &post(&host, "/debug/pprof/symbol", extra)).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{extra:?}: {r}");
    }
}

/// 显式 `metricsServer.addr = 0.0.0.0`（非回环）：保持原有行为，自定义 Host
/// 与跨源 Origin 仍可用（反代 / 内网域名部署不受影响）。
#[tokio::test]
async fn non_loopback_metrics_server_keeps_unrestricted_hosts() {
    let port = start_with_metrics("0.0.0.0").await;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    for host in [
        "evil.example:9090".to_string(),
        "10.0.0.5:9090".to_string(),
        "0.0.0.0:9090".to_string(),
        format!("localhost:{port}"),
    ] {
        let r = raw_http(
            addr,
            &get(&host, "/metrics", "Origin: http://evil.example:9090\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "{host}: {r}");
        assert!(r.contains("nfrp_"), "{host}: {r}");
    }
    // 非回环监听不做写方法来源校验（保持原有行为）。
    let r = raw_http(
        addr,
        &post(
            "evil.example",
            "/debug/pprof/symbol",
            "Origin: http://evil.example\r\n",
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
}
