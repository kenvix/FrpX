//! HTTP Upgrade 传输的端到端回归：在真实 `serve_on` 主端口上完成
//! `http-upgrade` / `http-upgrade-tls` 的控制登录，并通过该传输建立工作连接、
//! 注册 TCP 代理、验证公网端口 -> 内网回显的完整往返。
//!
//! 同时覆盖：
//! * `Upgrade: frp` 与 `Upgrade: websocket` 伪装；
//! * 默认路径与自定义长路径；
//! * `bindPort == vhostHTTPPort` 时 HTTP vhost mux 共存；
//! * 同一主端口上旧 WebSocket 传输（自定义路径）仍能完成登录；
//! * 自定义路径的 `/child` 普通 HTTP 不会被误吞，错误 Upgrade 令牌回 400。

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use nfrp_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{FrpMessage, NewProxy, NewProxyResp},
        WireVersion,
    },
    http_upgrade::{self, HttpUpgradeConfig},
    security::Credential,
    util, ws,
};
use nfrp_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const TOKEN: &str = "http-upgrade-e2e-token";
const LONG_HTTP_UPGRADE_PATH: &str =
    "/custom/http-upgrade/endpoint/that/is/quite/long/for/mux/test";

fn empty_metas() -> HashMap<String, String> {
    HashMap::new()
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let port = listener.local_addr().expect("local_addr").port();
    drop(listener);
    port
}

async fn echo_service() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 建立一条 HTTP Upgrade 流（可选先做标准 TLS 握手）。
async fn open_upgrade_stream(
    port: u16,
    tls: bool,
    cfg: &HttpUpgradeConfig,
) -> anyhow::Result<nfrp_common::frp::stream::BoxStream> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let stream: nfrp_common::frp::stream::BoxStream = if tls {
        nfrp_common::frp::tls::connect_client(
            Box::pin(tcp),
            &nfrp_common::frp::tls::ClientTlsOptions {
                enable: true,
                server_name: "127.0.0.1",
                disable_custom_first_byte: true,
                verify: false,
                use_system_ca: false,
                trusted_ca_file: "",
                client_cert_file: "",
                client_key_file: "",
            },
        )
        .await?
    } else {
        Box::pin(tcp)
    };
    let host = format!("127.0.0.1:{port}");
    let upgraded = http_upgrade::connect(stream, &host, cfg, &[]).await?;
    Ok(Box::pin(upgraded))
}

async fn login_upgraded(
    port: u16,
    tls: bool,
    cfg: &HttpUpgradeConfig,
) -> anyhow::Result<(FrpConn, String)> {
    let stream = open_upgrade_stream(port, tls, cfg).await?;
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        stream,
        WireVersion::V2,
        &Credential::Token(TOKEN.to_string()),
        "e2e-http-upgrade",
        "hu-user",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await?;
    Ok((conn, run_id))
}

async fn ws_login(port: u16, path: &str) -> anyhow::Result<String> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let ws = ws::connect(tcp, "127.0.0.1", path, &[]).await?;
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(ws),
        WireVersion::V2,
        &Credential::Token(TOKEN.to_string()),
        "e2e-http-upgrade-ws",
        "ws-user",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await?;
    drop(conn);
    Ok(run_id)
}

async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn
            .recv_msg()
            .await
            .expect("读取服务端消息")
            .expect("连接未关闭")
        {
            FrpMessage::NewProxyResp(resp) => return resp,
            _ => {}
        }
    }
}

/// 工作连接同样走 HTTP Upgrade（与真实 frpc 的 `raw_connect` 路径一致）。
async fn serve_work_conn_upgraded(
    port: u16,
    tls: bool,
    cfg: HttpUpgradeConfig,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let stream = open_upgrade_stream(port, tls, &cfg).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(stream, WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

fn spawn_provider(
    mut conn: FrpConn,
    port: u16,
    tls: bool,
    cfg: HttpUpgradeConfig,
    run_id: String,
    local: SocketAddr,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_upgraded(port, tls, cfg, &run, local).await {
                        eprintln!("HTTP Upgrade 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

async fn roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("连接公网端口");
    s.write_all(payload).await.expect("写数据");
    let mut buf = vec![0u8; payload.len()];
    s.read_exact(&mut buf).await.expect("读回显");
    buf
}

async fn raw_http(port: u16, req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接主端口");
    s.write_all(req.as_bytes()).await.expect("写原始 HTTP");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .unwrap_or_else(|_| panic!("等待 HTTP 响应超时：{req:?}"))
        .unwrap();
    String::from_utf8_lossy(&raw).into_owned()
}

struct Case {
    name: &'static str,
    tls: bool,
    protocol: &'static str,
    path: &'static str,
    upgrade: &'static str,
    ws_path: &'static str,
    http_mux: bool,
}

#[tokio::test]
async fn http_upgrade_control_and_proxy_echo_through_real_server() {
    let cases = [
        Case {
            name: "plain default frp token",
            tls: false,
            protocol: "http-upgrade",
            path: "",
            upgrade: "frp",
            ws_path: "",
            http_mux: false,
        },
        Case {
            name: "plain websocket masquerade + custom paths + http mux",
            tls: false,
            protocol: "http-upgrade",
            path: LONG_HTTP_UPGRADE_PATH,
            upgrade: "websocket",
            ws_path: "/custom/ws",
            http_mux: true,
        },
        Case {
            name: "TLS default frp token",
            tls: true,
            protocol: "http-upgrade-tls",
            path: "",
            upgrade: "frp",
            ws_path: "",
            http_mux: false,
        },
        Case {
            name: "TLS websocket masquerade + custom path + http mux",
            tls: true,
            protocol: "http-upgrade-tls",
            path: "/custom/tls-http-upgrade",
            upgrade: "websocket",
            ws_path: "",
            http_mux: true,
        },
    ];

    for case in cases {
        let local = echo_service().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind main");
        let port = listener.local_addr().expect("main local_addr").port();
        let mut cfg = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(port),
            token: TOKEN.into(),
            tcp_mux: false,
            transport_protocol: case.protocol.into(),
            vhost_http_port: case.http_mux.then_some(port),
            websocket: nfrp_common::ws::WebSocketConfig {
                path: case.ws_path.into(),
                ..Default::default()
            },
            http_upgrade: HttpUpgradeConfig {
                path: case.path.into(),
                upgrade: case.upgrade.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        // 本测试只覆盖 raw 主端口嗅探；Windows 上不要被 HTTP.sys offload 接管。
        cfg.http_sys.enable = false;
        tokio::spawn(async move {
            if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await
            {
                eprintln!("HTTP Upgrade 测试服务端退出：{e:#}");
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client_cfg = HttpUpgradeConfig {
            path: case.path.into(),
            upgrade: case.upgrade.into(),
            ..Default::default()
        };
        let (mut conn, run_id) = tokio::time::timeout(
            Duration::from_secs(8),
            login_upgraded(port, case.tls, &client_cfg),
        )
        .await
        .unwrap_or_else(|_| panic!("{}: 升级登录超时", case.name))
        .unwrap_or_else(|e| panic!("{}: 升级登录失败：{e:#}", case.name));
        assert!(!run_id.is_empty(), "{}: 登录应返回 run_id", case.name);

        let remote_port = free_port();
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: "hu-echo".into(),
                proxy_type: "tcp".into(),
                remote_port,
                ..Default::default()
            },
        )
        .await;
        assert!(
            resp.error.is_empty(),
            "{}: TCP 代理注册失败：{}",
            case.name,
            resp.error
        );
        spawn_provider(conn, port, case.tls, client_cfg.clone(), run_id, local);

        let payload = b"hello-over-http-upgrade-raw-stream";
        let echoed = tokio::time::timeout(
            Duration::from_secs(8),
            roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), payload),
        )
        .await
        .unwrap_or_else(|_| panic!("{}: 经 HTTP Upgrade 的代理回显超时", case.name));
        assert_eq!(
            echoed, payload,
            "{}: 工作连接也必须走 HTTP Upgrade 并原样转发字节",
            case.name
        );

        // 同主端口上的旧 WebSocket 传输必须继续可用：默认路径与自定义路径
        // 都要能被联合嗅探器准确区分（默认 HTTP Upgrade 路径以 WS 默认路径
        // 为前缀，是最容易互相误判的一组）。
        let ws_path = if case.ws_path.is_empty() {
            ws::FRP_WS_PATH
        } else {
            case.ws_path
        };
        let ws_run = tokio::time::timeout(Duration::from_secs(8), ws_login(port, ws_path))
            .await
            .unwrap_or_else(|_| panic!("{}: 同端口 WS 登录超时（{ws_path}）", case.name))
            .unwrap_or_else(|e| panic!("{}: 同端口 WS 登录失败（{ws_path}）：{e:#}", case.name));
        assert!(
            !ws_run.is_empty(),
            "{}: 同主端口上的旧 WebSocket 传输必须继续可用",
            case.name
        );

        if case.http_mux {
            // 普通 HTTP 继续进 vhost（空路由表 ⇒ 404），包括自定义升级路径的
            // `/child` 后缀请求（不能被前缀匹配吞成升级请求）。
            let ordinary = raw_http(
                port,
                "GET /x HTTP/1.1\r\nHost: vhost.example\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(
                ordinary.starts_with("HTTP/1.1 404"),
                "{}: 普通 HTTP 应进 HTTP vhost 回 404，实际：{ordinary:?}",
                case.name
            );
            if !case.path.is_empty() {
                let child_path = format!("{}/child", case.path);
                let child = raw_http(
                    port,
                    &format!(
                        "GET {child_path} HTTP/1.1\r\nHost: vhost.example\r\nConnection: close\r\n\r\n"
                    ),
                )
                .await;
                assert!(
                    child.starts_with("HTTP/1.1 404"),
                    "{}: 自定义路径的 /child 普通 HTTP 不能被误吞，实际：{child:?}",
                    case.name
                );
            }
        }
    }
}

#[tokio::test]
async fn wrong_upgrade_token_on_configured_path_is_rejected_400() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind main");
    let port = listener.local_addr().expect("main local_addr").port();
    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(port),
        token: TOKEN.into(),
        tcp_mux: false,
        vhost_http_port: Some(port),
        http_upgrade: HttpUpgradeConfig {
            path: "/custom/upgrade".into(),
            upgrade: "frp".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.http_sys.enable = false;
    tokio::spawn(async move {
        let _ = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let resp = raw_http(
        port,
        "GET /custom/upgrade HTTP/1.1\r\nHost: upgrade.example\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request"),
        "配置路径上的错误 Upgrade 令牌必须被 HTTP Upgrade 入口拒绝（不能落到 vhost 404）：{resp:?}"
    );
}
