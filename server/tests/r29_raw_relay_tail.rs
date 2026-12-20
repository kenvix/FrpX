//! Round 29：`tcpMux=false` 的裸工作连接经 TLS 转发 1 MiB 数据不能丢尾部。
//!
//! 现场：Windows 上 `tcpMux=false` 时 1 MiB HTTP 响应约 7/10 卡在最后
//! 12–64 KiB；`tcpMux=true` 15/15 正常。根因在 epoll 中继状态机：
//! `poll_write` 收下一整块（`Ok(n)`）后没有 `poll_flush`，而 `tcpMux=false`
//! 的工作连接默认是 TLS（`tokio-rustls::TlsStream`，BufWriter 语义）——
//! 末尾一段密文留在 rustls 的发送缓冲里；HTTP keep-alive 对端不 EOF，函数
//! 末尾那次 flush 永远等不到。`tcpMux=true` 走 yamux，写泵会持续 flush。
//!
//! 这里用**真的** TLS 工作连接 + `tcpMux=false` 服务端复现：
//! * `tcp` 代理：访客 → 服务端 relay（写 TLS 工作连接）→ 客户端 relay
//!   （写 TLS 工作连接）→ echo 后端，1 MiB 双向；
//! * `http` vhost：raw 监听与 Windows HTTP.sys 两条路径，后端返回 1 MiB
//!   并保持 keep-alive（不主动 EOF），访客必须收满 `Content-Length`。
//!
//! 修复前这些用例会在 15 s 超时；修复后（`RelayPhase::Flushing`）在百毫秒级完成。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use frpx_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{FrpMessage, NewProxy, NewProxyResp},
        tls::{self, ClientTlsOptions},
        WireVersion,
    },
    security::Credential,
    util,
};
use frpx_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const TOKEN: &str = "r29-raw-relay-token";
const ONE_MIB: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// 脚手架（与 e2e.rs 的同类 helper 保持同一口径，但本文件自包含，避免改大文件）
// ---------------------------------------------------------------------------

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

/// `tcpMux=false` 的裸工作连接服务端（TLS 默认开启，与真实 frpc 一致）。
fn raw_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        tcp_mux: false,
        ..Default::default()
    }
}

async fn start_server(cfg: ServerConfig) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    port
}

async fn login(port: u16) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let (conn, run_id, _udp, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &Credential::Token(TOKEN.to_string()),
        "r29-raw-relay-tail",
        "alice",
        &HashMap::new(),
        0,
        Default::default(),
    )
    .await
    .expect("控制连接登录");
    (conn, run_id)
}

async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn.recv_msg().await.expect("读取 NewProxyResp") {
            Some(FrpMessage::NewProxyResp(resp)) => return resp,
            Some(other) => eprintln!("注册期间忽略消息：{}", other.name()),
            None => panic!("服务端在 NewProxyResp 前关闭控制连接"),
        }
    }
}

fn tls_client_options() -> ClientTlsOptions<'static> {
    ClientTlsOptions {
        enable: true,
        server_name: "127.0.0.1",
        disable_custom_first_byte: false,
        verify: false,
        use_system_ca: false,
        trusted_ca_file: "",
        client_cert_file: "",
        client_key_file: "",
    }
}

/// 真实 frpc 在 `tcpMux=false` 下的工作连接路径：新 TCP + TLS（默认开启）+
/// `NewWorkConn`/`StartWorkConn` 握手 + `relay_between(work, local)`。
async fn serve_tls_work_conn(port: u16, run_id: &str, local: SocketAddr) -> anyhow::Result<()> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let opts = tls_client_options();
    let work_stream = tls::connect_client(Box::pin(tcp), &opts).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(work_stream, WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

fn spawn_tls_provider(mut conn: FrpConn, port: u16, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_tls_work_conn(port, &run, local).await {
                        eprintln!("TLS 工作连接结束：{e:#}");
                    }
                });
            }
        }
    });
}

/// 服务端→访客方向（客户端 relay 往 TLS 写）：连上就发 1 MiB，发完保持连接。
async fn download_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind download");
    let addr = listener.local_addr().expect("download local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let body: Vec<u8> = (0..ONE_MIB).map(|i| ((i * 13 + 5) % 251) as u8).collect();
                if s.write_all(&body).await.is_err() {
                    return;
                }
                // 发完不关：模拟 keep-alive 后端 / 还没结束的上游响应。
                let mut tmp = [0u8; 1024];
                while s.read(&mut tmp).await.unwrap_or(0) != 0 {}
            });
        }
    });
    addr
}

/// 访客→服务端方向（服务端 relay 往 TLS 写）：慢读 1 MiB，读满后回 `DONE`。
async fn upload_sink_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sink");
    let addr = listener.local_addr().expect("sink local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8 * 1024];
                let mut got = 0usize;
                let mut acked = false;
                loop {
                    let n = match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    got += n;
                    if got >= ONE_MIB && !acked {
                        acked = true;
                        if s.write_all(b"DONE").await.is_err() {
                            break;
                        }
                    }
                    // 慢读：让客户端 relay→本地 TCP 的回压一路传到工作连接 TLS。
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            });
        }
    });
    addr
}

/// 返回 1 MiB body 的 HTTP/1.1 keep-alive 后端：响应后**不关连接**，等下一请求。
/// keep-alive 正是现场触发条件 —— 后端不 EOF，中继末尾那次 flush 永远等不到。
async fn big_http_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("http local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let body = vec![b'x'; ONE_MIB];
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    buf.drain(..head_end);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {ONE_MIB}\r\nConnection: keep-alive\r\n\r\n"
                    );
                    if s.write_all(resp.as_bytes()).await.is_err()
                        || s.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

async fn read_http_body_1mib(visitor: &mut TcpStream) -> Vec<u8> {
    let mut raw = Vec::new();
    // 慢读访客：让服务端 vhost 写访客的回压传到 TLS 工作连接上，制造与现场
    // Windows 回环 / HTTP.sys 一致的发送缓冲回压；否则小数据量太快，可能
    // 碰不到 rustls 留下尾部的那条路径。
    let mut tmp = [0u8; 8 * 1024];
    loop {
        let n = visitor.read(&mut tmp).await.expect("读取 HTTP 响应");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("响应里没有头部终止符");
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "应 200：{head}");
    assert!(
        raw.len() - head_end - 4 == ONE_MIB,
        "响应体应正好 1 MiB，实际 {} 字节（尾部被截断？）",
        raw.len() - head_end - 4
    );
    raw[head_end + 4..].to_vec()
}

// ---------------------------------------------------------------------------
// 用例
// ---------------------------------------------------------------------------

async fn start_tcp_proxy(local: SocketAddr) -> u16 {
    let port = start_server(raw_cfg()).await;
    let remote_port = free_port();
    let (mut conn, run_id) = login(port).await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "tcp".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "tcp 代理注册失败：{}", resp.error);
    spawn_tls_provider(conn, port, run_id, local);
    remote_port
}

/// `tcpMux=false` 的裸 TCP 代理，服务端→访客 1 MiB：客户端 relay 读到后端
/// 1 MiB 后写向 TLS 工作连接；访客慢读让服务端不再读工作连接，逼出 TLS
/// 发送缓冲尾部。旧代码（写完一块不 flush）在最后 12–64 KiB 处超时。
#[tokio::test]
async fn raw_tcp_mux_off_tls_relay_1mib_server_to_client() {
    let remote_port = start_tcp_proxy(download_backend().await).await;
    let mut visitor = TcpStream::connect(("127.0.0.1", remote_port))
        .await
        .expect("连接 tcp 代理公网端口");
    let mut got = vec![0u8; ONE_MIB];
    let read_all = async {
        // 慢读访客：让服务端 vhost 写访客的回压传到 TLS 工作连接上。
        let mut filled = 0usize;
        while filled < ONE_MIB {
            let end = (filled + 8 * 1024).min(ONE_MIB);
            let n = visitor
                .read(&mut got[filled..end])
                .await
                .expect("读取数据失败");
            assert!(n > 0, "提前 EOF：只收到 {filled} 字节");
            filled += n;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read_all)
        .await
        .expect("服务端→访客 1 MiB 超时：裸 TLS 工作连接尾部被卡住");
    let expected: Vec<u8> = (0..ONE_MIB).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    assert_eq!(got, expected, "1 MiB 必须逐字节一致");
}

/// `tcpMux=false` 的裸 TCP 代理，访客→服务端 1 MiB：服务端 relay 写向 TLS
/// 工作连接；后端慢读让客户端不再读工作连接，逼出服务端 TLS 发送缓冲尾部。
#[tokio::test]
async fn raw_tcp_mux_off_tls_relay_1mib_client_to_server() {
    let remote_port = start_tcp_proxy(upload_sink_backend().await).await;
    let visitor = TcpStream::connect(("127.0.0.1", remote_port))
        .await
        .expect("连接 tcp 代理公网端口");
    let (mut vr, mut vw) = tokio::io::split(visitor);
    let payload: Vec<u8> = (0..ONE_MIB).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let writer = tokio::spawn(async move {
        vw.write_all(&payload).await.expect("访客写 1 MiB");
        vw
    });
    let mut done = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(15), vr.read_exact(&mut done))
        .await
        .expect("访客→服务端 1 MiB 超时：裸 TLS 工作连接尾部被卡住")
        .expect("读取 DONE 失败");
    assert_eq!(&done, b"DONE", "后端应读满 1 MiB 后才回 DONE");
    let _hold_vw = writer.await.expect("writer task");
}

/// raw vhost（HTTP.sys 关闭）：TLS 工作连接 + HTTP keep-alive 后端，1 MiB 响应。
#[tokio::test]
async fn raw_vhost_tcp_mux_off_tls_1mib_response_complete() {
    let local = big_http_backend().await;
    let vhost_port = free_port();
    let mut cfg = raw_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys.enable = false;
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port).await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_tls_provider(conn, port, run_id, local);

    let mut visitor = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost");
    visitor
        .write_all(b"GET /big HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .expect("写请求");
    let body = tokio::time::timeout(Duration::from_secs(15), read_http_body_1mib(&mut visitor))
        .await
        .expect("raw vhost 1 MiB 响应超时：尾部缺失");
    assert!(body.iter().all(|&b| b == b'x'), "响应体内容被破坏");
}

/// Windows HTTP.sys offload：同样的 TLS 工作连接 + keep-alive 后端，1 MiB 响应。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_tcp_mux_off_tls_1mib_response_complete() {
    let local = big_http_backend().await;
    let vhost_port = free_port();
    let mut cfg = raw_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys.http_url_prefixes = vec![format!("http://127.0.0.1:{vhost_port}/")];
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port).await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_tls_provider(conn, port, run_id, local);

    let mut visitor = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 HTTP.sys vhost");
    visitor
        .write_all(b"GET /big HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .expect("写请求");
    let body = tokio::time::timeout(Duration::from_secs(15), read_http_body_1mib(&mut visitor))
        .await
        .expect("HTTP.sys 1 MiB 响应超时：尾部缺失");
    assert!(body.iter().all(|&b| b == b'x'), "响应体内容被破坏");
}
