//! Round 28 回归（server 集成层）：官方 frps v0.72.1 管理 API 的字段回显、
//! 路径 / query 编码、本地时间、`proxyTypeCount` 零值与两个 `/metrics`
//! 端点的零值序列保留。
//!
//! 单元测试（`server/src/api_v2.rs` / `observability.rs`）覆盖每个纯函数；
//! 这里再起真实的 `serve_on` + 面板 + `metricsServer`，经真实控制连接注册
//! 代理，确保：
//! * 原始 `NewProxy` 字段经注册路径进入 `ClientState`，并原样出现在响应里；
//! * 面板 `/metrics` 与 `metricsServer /metrics` 在代理离线、prune 后仍都
//!   输出 0 值 `frp_server_proxy_counts*`（不是只修了其中一条路径）；
//! * `/api/%63lients`、重复 query（首次胜出）、v2 `%2B` 参数走真实 HTTP 解析；
//! * `lastStartTime` / 流量日期使用服务器本地时区。

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use nfrp_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{FrpMessage, NewProxy, NewProxyResp},
        WireVersion,
    },
};
use nfrp_server::{observability, serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

mod support;

const TOKEN: &str = "admin-api-r28-token";

fn free_port() -> u16 {
    // 与 e2e.rs 一样先绑 0 再释放；同进程内并行用例只挑一个号，冲突窗口很小。
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local_addr")
        .port()
}

async fn start_server(cfg: ServerConfig) -> (u16, std::sync::Arc<Registry>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let registry = std::sync::Arc::new(Registry::unlimited());
    let reg = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, std::sync::Arc::new(cfg), reg).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    (port, registry)
}

async fn login(port: u16, token: &str, user: &str) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let metas = HashMap::new();
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "admin-api-r28",
        user,
        &metas,
        0,
        Default::default(),
    )
    .await
    .expect("frp 握手");
    (conn, run_id)
}

async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        if let FrpMessage::NewProxyResp(r) = conn
            .recv_msg()
            .await
            .expect("读取服务端消息")
            .expect("连接未关闭")
        {
            return r;
        }
    }
}

/// 极简 HTTP 客户端：足够请求管理面板 / `/metrics`（body 均为文本）。
async fn http_request(addr: SocketAddr, method: &str, path: &str, auth: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("连接管理端口");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}\
         Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("写请求");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("读响应");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

async fn wait_metrics_both(
    web: SocketAddr,
    metrics: SocketAddr,
    web_auth: &str,
    metrics_auth: &str,
    expected: &[&str],
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (_, web_body) = http_request(web, "GET", "/metrics", web_auth).await;
        let (_, metrics_body) = http_request(metrics, "GET", "/metrics", metrics_auth).await;
        if expected
            .iter()
            .all(|needle| web_body.contains(needle) && metrics_body.contains(needle))
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "两条 /metrics 未等到 {expected:?}\nwebServer:\n{web_body}\nmetricsServer:\n{metrics_body}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test]
async fn admin_api_round28_fields_encoding_and_zero_series_on_both_metrics_endpoints() {
    let dport = free_port();
    let msport = free_port();
    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        subdomain_host: "frp.test".into(),
        vhost_http_port: Some(free_port()),
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        enable_prometheus: true,
        ..Default::default()
    };
    cfg.metrics_server.port = msport;
    cfg.metrics_server.user = "monitor".into();
    cfg.metrics_server.password = "secret".into();
    let (port, registry) = start_server(cfg).await;

    let web = SocketAddr::from(([127, 0, 0, 1], dport));
    let metrics = SocketAddr::from(([127, 0, 0, 1], msport));
    let cookie = support::dashboard_login(web, "admin", "s3cret").await;
    let admin_auth = format!("Cookie: {cookie}\r\n");
    let metrics_auth = format!(
        "Authorization: Basic {}\r\n",
        STANDARD.encode("monitor:secret")
    );

    let (mut conn, run_id) = login(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let annotations =
        HashMap::from([("annotation-key".to_string(), "annotation-value".to_string())]);
    let metas = HashMap::from([("metadata-key".to_string(), "metadata-value".to_string())]);
    let tcp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "tcp-rich".into(),
            proxy_type: "tcp".into(),
            remote_port,
            use_encryption: true,
            use_compression: true,
            bandwidth_limit: "10MB".into(),
            bandwidth_limit_mode: "server".into(),
            group: "public-group".into(),
            group_key: "secret-group-key".into(),
            annotations: annotations.clone(),
            metas: metas.clone(),
            ..Default::default()
        },
    )
    .await;
    assert!(tcp.error.is_empty(), "tcp 注册失败：{}", tcp.error);
    let http = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "http-rich".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["app.example.test".into()],
            subdomain: "app".into(),
            locations: vec!["/api".into(), "/v2".into()],
            host_header_rewrite: "backend.example.test".into(),
            http_user: "hu".into(),
            http_pwd: "hp".into(),
            route_by_http_user: "route-user".into(),
            headers: HashMap::from([("X-Req".into(), "r".into())]),
            response_headers: HashMap::from([("X-Resp".into(), "s".into())]),
            annotations,
            metas,
            ..Default::default()
        },
    )
    .await;
    assert!(http.error.is_empty(), "http 注册失败：{}", http.error);
    // 控制连接必须保持在进程里，否则代理会立刻下线。
    let _keep_conn = conn;

    // ---- v1 conf：原始字段回显 + 官方 omitempty ----
    let (status, body) = http_request(web, "GET", "/api/proxy/http", &admin_auth).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let conf = &v["proxies"][0]["conf"];
    assert_eq!(conf["name"], "alice.http-rich");
    assert_eq!(conf["subdomain"], "app");
    assert_eq!(
        conf["customDomains"],
        serde_json::json!(["app.example.test"])
    );
    assert_eq!(conf["locations"], serde_json::json!(["/api", "/v2"]));
    assert_eq!(conf["hostHeaderRewrite"], "backend.example.test");
    assert_eq!(conf["annotations"]["annotation-key"], "annotation-value");
    assert_eq!(conf["metadatas"]["metadata-key"], "metadata-value");
    for absent in [
        "httpUser",
        "httpPassword",
        "routeByHTTPUser",
        "requestHeaders",
        "responseHeaders",
    ] {
        assert!(
            conf.get(absent).is_none(),
            "v1 conf 多发了 {absent}：{conf}"
        );
    }

    let (status, body) = http_request(web, "GET", "/api/proxy/tcp", &admin_auth).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let tcp_conf = &v["proxies"][0]["conf"];
    assert_eq!(
        tcp_conf["annotations"]["annotation-key"],
        "annotation-value"
    );
    assert_eq!(tcp_conf["metadatas"]["metadata-key"], "metadata-value");
    assert_eq!(
        tcp_conf["loadBalancer"],
        serde_json::json!({"group": "public-group", "groupKey": "secret-group-key"})
    );
    assert_eq!(tcp_conf["transport"]["bandwidthLimit"], "10MB");

    // ---- v2 spec：subdomain / annotations / metadatas 回显，敏感字段不泄露 ----
    let (status, body) =
        http_request(web, "GET", "/api/v2/proxies/alice.http-rich", &admin_auth).await;
    assert_eq!(status, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let spec = &v["data"]["spec"]["http"];
    assert_eq!(spec["subdomain"], "app");
    assert_eq!(spec["annotations"]["annotation-key"], "annotation-value");
    assert_eq!(spec["metadatas"]["metadata-key"], "metadata-value");
    assert_eq!(spec["locations"], serde_json::json!(["/api", "/v2"]));
    assert_eq!(spec["hostHeaderRewrite"], "backend.example.test");
    for absent in ["httpUser", "httpPassword", "routeByHTTPUser", "secretKey"] {
        assert!(spec.get(absent).is_none(), "v2 spec 泄露 {absent}：{spec}");
    }

    // ---- 本地时间（v1 lastStartTime 与 v2 lastStartAt / history 日期） ----
    let (_, body) = http_request(web, "GET", "/api/v2/proxies/alice.tcp-rich", &admin_auth).await;
    let v2: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let last_start_at = v2["data"]["status"]["lastStartAt"]
        .as_i64()
        .expect("lastStartAt");
    assert!(last_start_at > 0);
    let (_, body) = http_request(web, "GET", "/api/proxy/tcp/alice.tcp-rich", &admin_auth).await;
    let v1: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        v1["lastStartTime"],
        observability::local_time_string(last_start_at),
        "v1 lastStartTime 必须是本地时间"
    );
    let (_, body) = http_request(
        web,
        "GET",
        "/api/v2/proxies/alice.tcp-rich/traffic",
        &admin_auth,
    )
    .await;
    let traffic: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    assert_eq!(
        traffic["data"]["history"][6]["date"],
        observability::local_date_string_for_day(observability::local_day_for(now)),
        "v2 流量历史日期必须是本地日期"
    );

    // ---- 路径 / query 编码：真实 HTTP 解析层 ----
    let (status, body) = http_request(web, "GET", "/api/%63lients", &admin_auth).await;
    assert_eq!(status, 200, "静态段百分号解码：{body}");
    let clients: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(clients.as_array().expect("array").len(), 1);
    let (status, body) =
        http_request(web, "GET", "/api/clients?user=alice&user=bob", &admin_auth).await;
    assert_eq!(status, 200, "{body}");
    let clients: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        clients.as_array().expect("array").len(),
        1,
        "重复 user 首次胜出"
    );
    assert_eq!(clients[0]["user"], "alice");
    let (_, body) = http_request(
        web,
        "GET",
        "/api/v2/proxies?type=tcp&type=http",
        &admin_auth,
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(v["data"]["total"], 1, "重复 type 首次胜出");
    assert_eq!(v["data"]["items"][0]["spec"]["type"], "tcp");

    // ---- serverinfo / system info：maxPoolCount 默认 5 ----
    let (_, body) = http_request(web, "GET", "/api/serverinfo", &admin_auth).await;
    let info: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(info["maxPoolCount"], 5, "官方 Complete 默认 maxPoolCount=5");
    assert_eq!(
        info["proxyTypeCount"],
        serde_json::json!({"http": 1, "tcp": 1})
    );
    let (_, body) = http_request(web, "GET", "/api/v2/system/info", &admin_auth).await;
    let info: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(info["data"]["config"]["maxPoolCount"], 5);

    // ---- 在线：两条 /metrics 都要有官方序列 ----
    let online_expected = [
        "frp_server_client_counts 1\n",
        "frp_server_proxy_counts{type=\"tcp\"} 1\n",
        "frp_server_proxy_counts{type=\"http\"} 1\n",
        "frp_server_proxy_counts_detailed{name=\"alice.tcp-rich\",type=\"tcp\"} 1\n",
        "frp_server_proxy_counts_detailed{name=\"alice.http-rich\",type=\"http\"} 1\n",
    ];
    wait_metrics_both(web, metrics, &admin_auth, &metrics_auth, &online_expected).await;

    // ---- 客户端离线：零值类型 + 零值序列保留（尚未 prune） ----
    assert!(registry.remove(&run_id).is_some());
    let offline_expected = [
        "frp_server_client_counts 0\n",
        "frp_server_proxy_counts{type=\"tcp\"} 0\n",
        "frp_server_proxy_counts{type=\"http\"} 0\n",
        "frp_server_proxy_counts_detailed{name=\"alice.tcp-rich\",type=\"tcp\"} 0\n",
        "frp_server_proxy_counts_detailed{name=\"alice.http-rich\",type=\"http\"} 0\n",
    ];
    wait_metrics_both(web, metrics, &admin_auth, &metrics_auth, &offline_expected).await;
    let (_, body) = http_request(web, "GET", "/api/serverinfo", &admin_auth).await;
    let info: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        info["proxyTypeCount"],
        serde_json::json!({"http": 0, "tcp": 0}),
        "类型 key 在离线后保留"
    );
    let (_, body) = http_request(web, "GET", "/api/v2/system/info", &admin_auth).await;
    let info: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        info["data"]["status"]["proxyTypeCount"],
        serde_json::json!({"http": 0, "tcp": 0})
    );

    // ---- prune：清掉 mem 统计里的离线代理，但两条 /metrics 的零值序列仍保留 ----
    let (status, body) = http_request(
        web,
        "POST",
        "/api/v2/system/prune?type=offline_proxies",
        &admin_auth,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let pruned: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(pruned["data"]["cleared"], 2);
    wait_metrics_both(web, metrics, &admin_auth, &metrics_auth, &offline_expected).await;
    let (_, body) = http_request(web, "GET", "/api/proxy/tcp", &admin_auth).await;
    let v: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        v["proxies"],
        serde_json::json!([]),
        "prune 后离线代理列表为空"
    );
    let (_, body) = http_request(web, "GET", "/api/serverinfo", &admin_auth).await;
    let info: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(
        info["proxyTypeCount"],
        serde_json::json!({"http": 0, "tcp": 0}),
        "prune 后类型 key 仍保留"
    );
}
