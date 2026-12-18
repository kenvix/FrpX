//! tcpmux：若干条代理共用一个端口，按 HTTP `CONNECT` 的 authority 分发。
//!
//! 职责：解析 CONNECT 请求行与 `Proxy-Authorization`，按
//! `routeByHTTPUser` + `httpUser` / `httpPassword` 两级校验选路，
//! 支持 `tcpmuxPassthrough`（把 CONNECT 原样转给内网服务）与默认模式
//! （自己回 200，之后变成裸 TCP 隧道）。
//!
//! 锁顺序契约：路由查找只短暂持有 `VhostTable` 的 `Mutex`，释放后才向
//! `ClientState` 索取工作连接；指标原子量最后递增。恒为「先 VhostTable，
//! 后工作连接池」，不反向、不嵌套。
//!
//! 不变量：认证**先校验、再回 200**（只发一个 407）；凭据一律
//! `constant_time_eq` 比较；`read_head` 预读的字节必须经 `take_buffered` 补发，
//! 不能丢；与官方 `handleUserTCPConnection` 一致，访客连接在索取工作连接前
//! 必须经过 `[[httpPlugins]]` 的 `NewUserConn` 闸（插件拒绝时不回 HTTP 应答、
//! 直接关连接）；`ConnGuard` 覆盖每一条返回路径。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{anyhow, Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{constant_time_eq, FrpMessage, StartWorkConn},
};
use nfrp_common::http_relay::{HeadParts, HttpIo};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use crate::{
    pool::ConnSlot,
    registry::Registry,
    serve::{gate_new_user_conn, NewUserConnCtx},
};

use super::{
    conn::{
        canonical_host, record_bytes, wait_work_conn, wrap_work_stream, ConnGuard, WorkConnWait,
    },
    http::simple_response,
    router::{VhostKind, VhostTable},
};

// ---------------------------------------------------------------------------
// tcpmux：一个共享端口上的 HTTP CONNECT 复用器
// ---------------------------------------------------------------------------
/// 解析 `Proxy-Authorization: Basic base64(user:pass)`，返回 `(用户名, 密码)`。
fn proxy_authorization(parts: &HeadParts) -> (Option<String>, Option<String>) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Some(raw) = parts.get("proxy-authorization") else {
        return (None, None);
    };
    let Some((scheme, value)) = raw.split_once(' ') else {
        return (None, None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return (None, None);
    }
    let Ok(decoded) = STANDARD.decode(value.trim().as_bytes()) else {
        return (None, None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let (u, p) = text.split_once(':').unwrap_or((text.as_str(), ""));
    (Some(u.to_string()), Some(p.to_string()))
}

/// `HTTP/1.1 200 OK` —— 告诉 CONNECT 的发起方"隧道通了，后面就是裸字节"。
///
/// 字节形状对齐官方 `httppkg.OkResponse()` 经 Go `Response.Write` 出来的结果：
/// 状态行 + `Content-Length: 0` + 空行。带 `Content-Length: 0` 是 Go
/// `shouldSendContentLength()` 在"非 GET/HEAD 且长度已知为 0"时的行为，
/// 而且对客户端来说比"没有长度信息"更明确（后者要靠 RFC 7231 对 CONNECT 2xx
/// 的特别规定才不歧义）。
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// `407` —— 认证失败。必须带 `Proxy-Authenticate`，否则客户端不知道该怎么补凭证。
fn proxy_auth_required() -> Vec<u8> {
    const BODY: &str = "Proxy Authentication Required";
    format!(
        "HTTP/1.1 407 Proxy Authentication Required\r\n\
         Proxy-Authenticate: Basic realm=\"Restricted\"\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{BODY}",
        BODY.len()
    )
    .into_bytes()
}

/// tcpmux：从 HTTP CONNECT 请求里取域名，把这条连接接给对应的内网服务。
///
/// # 与官方 `pkg/util/tcpmux/httpconnect.go` 对齐的三点
///
/// 1. **只认 `CONNECT`**。其它方法（或者说根本不是 HTTP 的流量）官方会在
///    `readHTTPConnectRequest` 里报错然后**直接关连接**，不留任何应答 ——
///    这里保持一致：不回应答，免得一个"看起来像代理端口"的地方回出
///    非代理语义的东西让人误判。
/// 2. **域名取 CONNECT 请求行的 authority**（去端口、转小写），并做
///    `routeByHTTPUser` 一级路由、`httpUser` / `httpPassword` 二级校验。
/// 3. **`tcpmuxPassthrough`**：true 时把 CONNECT 请求**原样**转给内网服务，
///    由内网服务自己回 200（适合内网本身就是 HTTP 代理的场景）；
///    false（默认）时由我们回 200，内网服务看到的就是一条已建好的裸连接。
///
/// # 一处**有意偏离**
///
/// 官方先回 `200 OK` 再校验密码（`Muxer.handle` 里 `successHook` 在
/// `checkAuth` 之前），于是密码不对时客户端会**先收到 200**、再收到一个 407；
/// 对 curl 这类客户端来说隧道已经"建立成功"，那个 407 会被当成隧道里的数据。
/// 这里改成**先校验、再回 200**，只发一个 407 —— 协议上才是对的，客户端报的
/// 错也才是"认证失败"而不是"连上了但服务器乱发东西"。
pub(super) async fn handle_tcpmux<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    passthrough: bool,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut io = HttpIo::new(visitor);
    // 要原始字节：透传模式得把 CONNECT 请求逐字节转给内网服务
    let Some((raw_head, lines)) =
        tokio::time::timeout(std::time::Duration::from_secs(30), io.read_head_raw())
            .await
            .context("等待 tcpmux CONNECT 请求超时")??
    else {
        return Ok(());
    };
    let parts = HeadParts::parse(&lines)?;

    if !parts
        .start_token(0)
        .is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"))
    {
        debug!(%peer, method = parts.start_token(0).unwrap_or(""), "tcpmux 端口只接受 CONNECT");
        return Ok(());
    }

    let host = canonical_host(parts.start_token(1).unwrap_or(""));
    let (user, pwd) = proxy_authorization(&parts);

    let Some((route, _)) = table.lookup(&host, "", user.as_deref(), VhostKind::TcpMux) else {
        warn!(
            %peer, %host, user = user.as_deref().unwrap_or(""),
            "没有匹配的 tcpmux 代理"
        );
        io.stream
            .write_all(&simple_response(
                "404 Not Found",
                "找不到对应的 tcpmux 代理\n",
            ))
            .await?;
        return Ok(());
    };

    if !route.http_user.is_empty() || !route.http_pwd.is_empty() {
        // 常量时间比较。
        //
        // 这里原来写的是 `user.as_deref() == Some(...)` —— 与同文件 815 行那段
        // HTTP 路径的口径不一致，是上一轮「凭据一律常量时间比较」修复**唯一漏掉**的一处。
        // 如实说：跨网络的字节级耗时侧信道会被抖动淹没，工程上难以远程逐位爆破，
        // 所以它是"修复不完整"而不是可利用漏洞 —— 但没有理由留两套口径。
        let ok = match (&user, &pwd) {
            (Some(u), Some(p)) => {
                constant_time_eq(u, &route.http_user) && constant_time_eq(p, &route.http_pwd)
            }
            _ => false,
        };
        if !ok {
            debug!(%peer, %host, "tcpmux 认证失败");
            io.stream.write_all(&proxy_auth_required()).await?;
            return Ok(());
        }
    }

    // 转发配额：全局 `max_total_conns` + 单客户端 `max_conns_per_client`。
    // 路由与认证都通过后才占名额；持有到整条 CONNECT 隧道结束（drop 自动归还）。
    // 这里说 HTTP，所以配额不足时可以正常回 503（与 http 路径一致）。
    let Some(_conn_slot) = ConnSlot::acquire(&registry.conn_limit, &route.client) else {
        registry.metrics().conns_rejected.inc();
        warn!(
            %peer,
            proxy = %route.proxy_name,
            "转发连接数已达上限，拒绝 vhost tcpmux CONNECT"
        );
        io.stream
            .write_all(&simple_response(
                "503 Service Unavailable",
                "服务器繁忙：连接数已达上限\n",
            ))
            .await?;
        return Ok(());
    };

    // 官方 `[[httpPlugins]]`：NewUserConn。
    //
    // tcpmux 在官方与 HTTPS vhost 共用 `handleUserTCPConnection`
    // （`server/proxy/proxy.go:275-288`）：先跑 `NewUserConn`，被拒就关闭访客
    // 连接、不再取工作连接。NFRP 的 tcpmux 不经 `admit_user` / `spawn_bridge`，
    // 此前直接走到 `wait_work_conn`，插件策略被整条跳过。与官方一致，插件
    // 拒绝时**不回 HTTP 应答**（也不能先回 200 / 503），直接关连接。
    //
    // 放在 `ConnSlot::acquire` 之后、`wait_work_conn` 之前：被拒的连接不消耗
    // 池里的工作连接。
    let ctx = NewUserConnCtx {
        proxy: route.proxy_name.clone(),
        proxy_type: route.client.proxy_type(&route.proxy_name),
        client_user: route.client.user.clone(),
        client_run_id: route.client.run_id(),
        client_metas: route.client.login_metas(),
        peer,
    };
    if let Err(e) = gate_new_user_conn(&registry, &ctx).await {
        debug!(%peer, host = %host, proxy = %route.proxy_name, "HTTP 插件拒绝用户连接：{e:#}");
        return Ok(());
    }

    // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定，不再硬编码 15 秒。
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            io.stream
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(());
        }
        WorkConnWait::Unavailable => return Err(anyhow!("等待工作连接超时")),
    };
    let mut work_conn: FrpConn = work.conn;
    // 与 http / https 一样不下发 `dst_addr`：官方 frpc 会把它当 TCP 地址解析，
    // 域名解析失败就直接关掉工作连接。
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;
    registry.metrics().tcpmux_conns.inc();
    let _guard = ConnGuard::for_proxy(&registry, &route.proxy_name, route.kind.label());

    debug!(%peer, %host, proxy = %route.proxy_name, passthrough, "tcpmux 隧道开始");
    let (stream, leftover) = work_conn.into_stream();
    let mut upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );

    // 开场白：透传模式把 CONNECT 请求转过去（由内网服务回 200），
    // 否则我们自己回 200，客户端收到后才开始发数据。
    if passthrough {
        upstream.write_all(&raw_head).await?;
    } else {
        io.stream.write_all(CONNECT_OK).await?;
        io.stream.flush().await?;
    }
    // 关键：客户端**没等 200 就把数据发过来**时（curl 之外不少客户端会这样），
    //   这些字节已经被 `read_head` 预读进缓冲了。下一步是直接对着底层流对拷，
    //   不会再经过缓冲，所以必须显式补到上游 —— 官方在非透传模式下会丢掉它们。
    let prefetched = io.take_buffered();
    if !prefetched.is_empty() {
        upstream.write_all(&prefetched).await?;
    }
    upstream.flush().await?;

    let mut visitor = io.stream;
    let r = nfrp_common::util::relay_between(&mut visitor, &mut upstream).await;
    record_bytes(&registry, &route.proxy_name, route.kind.label(), &r);
    if let Err(e) = r {
        debug!(%peer, %host, "tcpmux 隧道中断：{e}");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    //! tcpmux 的凭据解析与按用户名路由的单元测试（选路语义在 `router` 里）。

    use super::*;
    use crate::pool::{dummy_client, ClientState};
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route, route_of, table_with};
    use nfrp_common::config::HttpPluginConfig;
    use nfrp_common::plugin::{PluginManager, OP_NEW_USER_CONN};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 起一个只回固定 JSON 的 HTTP 插件桩；返回插件 URL 与收到的完整请求。
    async fn plugin_stub(response: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&all[..pos]).to_string();
                    let want = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if all.len() >= pos + 4 + want {
                        break;
                    }
                }
            }
            let body = response.as_bytes();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                response
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            String::from_utf8_lossy(&all).to_string()
        });
        (format!("http://{addr}/handler"), handle)
    }

    /// 装上一个只订阅 `NewUserConn` 的插件；返回桩任务（输出为收到的原始请求）。
    async fn gate_plugin(
        registry: &Registry,
        response: &'static str,
    ) -> tokio::task::JoinHandle<String> {
        let (url, handle) = plugin_stub(response).await;
        let plugins = PluginManager::from_config(&[HttpPluginConfig {
            name: "gate".into(),
            addr: url,
            path: String::new(),
            ops: vec![OP_NEW_USER_CONN.into()],
            tls_verify: false,
        }])
        .expect("构造插件管理器");
        registry.set_plugins(Arc::new(plugins));
        handle
    }

    /// 构造带登录身份与已登记代理元数据的测试客户端（`NewUserConn` 要这些）。
    fn client_with_proxy(
        run_id: &str,
        user: &str,
        proxy: &str,
        proxy_type: &str,
    ) -> Arc<ClientState> {
        let mut client = dummy_client(run_id);
        Arc::get_mut(&mut client).unwrap().user = user.to_string();
        client.set_login_metas(HashMap::from([("tier".to_string(), "gold".to_string())]));
        let slot = client.reserve_proxy().expect("测试客户端代理名额");
        client.add_proxy(proxy.to_string(), None, slot);
        client.set_proxy_type(proxy, proxy_type);
        client
    }

    /// 起一条 loopback 访客连接并交给 `handle_tcpmux`。
    async fn spawn_tcpmux(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        passthrough: bool,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试 listener");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_tcpmux(stream, peer, table, passthrough, registry).await
        });
        let visitor = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试 listener");
        (visitor, task)
    }

    #[test]
    fn proxy_authorization_解析_basic() {
        fn parts(v: &[&str]) -> HeadParts {
            HeadParts::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
        }
        let p = |v: &str| parts(&["CONNECT a.b:80 HTTP/1.1", v]);
        // base64("test:test")
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dGVzdDp0ZXN0"));
        assert_eq!(u.as_deref(), Some("test"));
        assert_eq!(pw.as_deref(), Some("test"));
        // 只有用户名（cURL 的 `user:@` 写法）
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dXNlcjE6"));
        assert_eq!(u.as_deref(), Some("user1"));
        assert_eq!(pw.as_deref(), Some(""));
        // 没有头 / 不是 Basic / base64 坏了：都不能 panic，也不该凭空造出用户名
        assert_eq!(
            proxy_authorization(&parts(&["CONNECT a.b:80 HTTP/1.1"])).0,
            None
        );
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Bearer x")).0,
            None
        );
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Basic !!!")).0,
            None
        );
    }

    /// 回归：兜底路由（没配 `routeByHTTPUser`）不能盖掉精确用户名匹配的路由。
    ///
    /// 官方 tcpmux 的 "Route by HTTP user" 用例就是这个拓扑：同一个域名上挂
    /// `user1` / `user2` 两条精确路由 + 一条兜底路由。早先 `lookup` 只按
    /// "最长前缀、平手取先注册" 选，兜底路由只要先注册就会把两条精确路由全吃掉。
    ///
    /// 三条路由必须同属**一个客户端** ——
    ///   跨租户的多作用域现在一律算冲突（服务端分辨不出合法多作用域与寄生劫持）。
    #[test]
    fn tcpmux_兜底路由不能盖掉精确用户名路由() {
        let me = dummy_client("me");
        let mk = |name: &str, user: &str| {
            let mut r = route_of(&me, name, "normal.example.com", &[""]);
            Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
            Arc::get_mut(&mut r).unwrap().route_by_http_user = user.to_string();
            r
        };
        // 故意把兜底那条**先**注册，把顺序依赖暴露出来
        let t = table_with(vec![
            mk("catch-all", ""),
            mk("foo", "user1"),
            mk("bar", "user2"),
        ]);

        let pick = |u: Option<&str>| {
            t.lookup("normal.example.com", "", u, VhostKind::TcpMux)
                .map(|(r, _)| r.proxy_name.clone())
        };
        assert_eq!(pick(Some("user1")).as_deref(), Some("foo"));
        assert_eq!(pick(Some("user2")).as_deref(), Some("bar"));
        // 没带用户名 / 带一个没注册过的用户名 -> 落到兜底
        assert_eq!(pick(Some("user3")).as_deref(), Some("catch-all"));
        assert_eq!(pick(None).as_deref(), Some("catch-all"));
    }

    #[test]
    fn tcpmux_与_http_路由互不串门() {
        let t = table_with(vec![
            route("web", "x.com", &["/"], VhostKind::Http),
            route("mux", "x.com", &[""], VhostKind::TcpMux),
        ]);
        let names = |kind| {
            t.lookup("x.com", "/", None, kind)
                .map(|(r, _)| r.proxy_name.clone())
        };
        assert_eq!(names(VhostKind::Http).as_deref(), Some("web"));
        assert_eq!(names(VhostKind::TcpMux).as_deref(), Some("mux"));
    }

    /// Round 5 回归：tcpmux 的 CONNECT 隧道必须遵守用户侧转发配额
    /// （`max_total_conns` / `max_conns_per_client`）。配额不足时在认证之后
    /// 立刻回 503，而不是继续去等工作连接。
    #[tokio::test]
    async fn tcpmux_受连接上限约束时回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-tcpmux-limit");
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));
        let held = registry.conn_limit.try_acquire().expect("占住唯一全局名额");
        let before = registry.metrics().conns_rejected.get();

        // `handle_tcpmux` Round 17 起泛型化；这里仍用真实 loopback 连接走完整路径。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试 listener");
        let addr = listener.local_addr().expect("local addr");
        let reg = registry.clone();
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            handle_tcpmux(stream, peer, table, false, reg).await
        });
        let mut visitor = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试 listener");
        visitor
            .write_all(b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("配额满时必须立即回 503，不能挂起等工作连接")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "tcpmux 配额满应回 503，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "被拒的 tcpmux 连接必须计入 conns_rejected"
        );
        drop(held);
    }

    const CONNECT_HEAD: &[u8] =
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n";

    /// Round 21：tcpmux 访客连接同样必须经过 `[[httpPlugins]]` 的
    /// `NewUserConn` 闸（官方与 HTTPS vhost 共用 `handleUserTCPConnection`）。
    ///
    /// 修前 `handle_tcpmux` 认证通过后直接 `ConnSlot::acquire` + `wait_work_conn`，
    /// 插件拒绝也照样回 200 并透传。这里预放一条空闲工作连接：断言插件收到
    /// 字段完整的 `NewUserConn`、访客收到 EOF（**不能**先回 200/503）、工作
    /// 连接没有收到任何字节，拒绝计入 `conns_rejected` 且名额归还。
    #[tokio::test]
    async fn tcpmux_new_user_conn_reject_closes_without_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-tcpmux-gate", "bob", "mux", "tcpmux");
        let (up_srv, mut up_cli) = tokio::io::duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"tcpmux visitor blocked","unchange":true}"#,
        )
        .await;
        let before = registry.metrics().conns_rejected.get();

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        let peer = visitor.local_addr().expect("访客 local addr");
        visitor.write_all(CONNECT_HEAD).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("插件拒绝后应立即关闭访客连接")
            .unwrap();
        assert_eq!(
            n,
            0,
            "被拒的 tcpmux 访客不能收到任何 HTTP 应答（包括 200 / 503）：{:?}",
            String::from_utf8_lossy(&buf[..n])
        );

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("NewUserConn 插件未被调用（tcpmux 绕过了插件闸）")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "mux");
        assert_eq!(req["content"]["proxy_type"], "tcpmux");
        assert_eq!(req["content"]["user"]["user"], "bob");
        assert_eq!(req["content"]["user"]["run_id"], "run-tcpmux-gate");
        assert_eq!(req["content"]["user"]["metas"]["tier"], "gold");
        assert_eq!(
            req["content"]["remote_addr"],
            peer.to_string(),
            "NewUserConn.remote_addr 必须是访客对端地址"
        );

        // 工作连接没有被消费：既没有 StartWorkConn 帧，也没有转发的 CONNECT。
        let mut up_buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), up_cli.read(&mut up_buf))
                .await
                .is_err(),
            "插件拒绝后不应再向工作连接写任何字节"
        );

        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "插件拒绝应正常返回：{joined:?}");
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "NewUserConn 插件拒绝必须计入 conns_rejected"
        );
        assert_eq!(registry.metrics().conns_active.get(), 0);
        assert_eq!(registry.conn_limit.available(), 1, "被拒后连接名额必须归还");
    }

    /// 闸门必须在 `wait_work_conn` 之前：没有空闲工作连接时，被插件拒绝的
    /// 访客也应立刻 EOF，而不是先等完 `userConnTimeout`（测试客户端 10 秒）。
    #[tokio::test]
    async fn tcpmux_new_user_conn_runs_before_wait_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-tcpmux-early", "bob", "mux", "tcpmux");
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));
        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"blocked before wait","unchange":true}"#,
        )
        .await;

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor.write_all(CONNECT_HEAD).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), visitor.read(&mut buf))
            .await
            .expect("插件拒绝应立即关连接，不能先挂起等工作连接")
            .unwrap();
        assert_eq!(n, 0);

        let _raw = tokio::time::timeout(Duration::from_secs(2), plugin)
            .await
            .expect("NewUserConn 插件未被调用")
            .expect("插件桩任务失败");
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "插件拒绝应正常返回：{joined:?}");
        assert_eq!(registry.metrics().conns_rejected.get(), 1);
        assert_eq!(registry.conn_limit.available(), 1, "被拒后连接名额必须归还");
    }

    /// 对照：插件放行（`reject:false`）时 `NewUserConn` 被调用一次，tcpmux
    /// 仍正常回 200 并双向转发字节（闸门不能误伤正常 CONNECT）。
    #[tokio::test]
    async fn tcpmux_new_user_conn_allow_still_tunnels() {
        let registry = Arc::new(Registry::unlimited());
        let client = client_with_proxy("run-tcpmux-allow", "bob", "mux", "tcpmux");
        let (up_srv, mut up_cli) = tokio::io::duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":false,"reject_reason":"","unchange":true,"content":null}"#,
        )
        .await;

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor.write_all(CONNECT_HEAD).await.unwrap();

        // 服务端放行后应回 200（且只在闸门放行之后）。
        let mut resp = Vec::new();
        let mut tmp = [0u8; 256];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut tmp))
                .await
                .expect("放行后应收到 200")
                .unwrap();
            assert!(n > 0, "尚未收到完整 200 响应连接就断了");
            resp.extend_from_slice(&tmp[..n]);
        }
        let head = String::from_utf8_lossy(&resp).to_string();
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "放行后应回 200，实际：{head}"
        );

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("放行时插件也应收到 NewUserConn")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "mux");
        assert_eq!(req["content"]["proxy_type"], "tcpmux");

        // 之后就是裸字节隧道：上行应到达工作连接，下行应回到访客。
        visitor.write_all(b"PING-DATA").await.unwrap();
        let mut up_buf = vec![0u8; 8192];
        let mut got_up = Vec::new();
        while !got_up.windows(9).any(|w| w == b"PING-DATA") {
            let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
                .await
                .expect("上游应收到隧道上行字节")
                .unwrap();
            assert!(n > 0, "上游提前 EOF");
            got_up.extend_from_slice(&up_buf[..n]);
        }
        up_cli.write_all(b"PONG-DATA").await.unwrap();
        let mut got = Vec::new();
        let mut vbuf = vec![0u8; 4096];
        while !got.windows(9).any(|w| w == b"PONG-DATA") {
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut vbuf))
                .await
                .expect("访客应收到上游字节")
                .unwrap();
            assert!(n > 0, "访客提前 EOF");
            got.extend_from_slice(&vbuf[..n]);
        }
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
