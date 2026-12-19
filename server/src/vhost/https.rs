//! HTTPS 虚拟主机：只嗅探 TLS ClientHello 的 SNI，**不终止 TLS**。
//!
//! 职责：从访客连接读出 ClientHello，按 SNI 查路由，向客户端要一条工作连接，
//! 把 ClientHello 原始字节与后续 TLS 字节原样透传给内网服务（证书由内网
//! 服务自己出）。路由匹配复用 `router`，连接包装复用 `conn`。
//!
//! 锁顺序契约：路由查找只短暂持有 `VhostTable` 的 `Mutex`（在 `lookup` 内），
//! 之后释放；索取工作连接走 `ClientState` 的池锁，二者不重叠加锁。
//! 本模块自身不引入新的锁。
//!
//! 不变量：TLS 密文始终原样透传，绝不解密或改写；SNI 缺失 / 无匹配路由 /
//! 等待工作连接失败都不写任何应答，直接关连接。与官方
//! `handleUserTCPConnection` 一致，访客连接在索取工作连接前必须经过
//! `[[httpPlugins]]` 的 `NewUserConn` 闸；插件拒绝时同样直接关连接，
//! 不消费工作连接。`ConnGuard` 保证活跃连接数在所有返回路径上归还。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{anyhow, Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{FrpMessage, StartWorkConn},
};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use crate::{
    pool::ConnSlot,
    registry::Registry,
    serve::{gate_new_user_conn, NewUserConnCtx},
};

use super::{
    conn::{record_bytes, wait_work_conn, wrap_work_stream, ConnGuard, WorkConnWait},
    router::{VhostKind, VhostTable},
};

// ---------------------------------------------------------------------------
// HTTPS：SNI 嗅探 + 原样透传
// ---------------------------------------------------------------------------
pub(super) async fn handle_https<S>(
    mut visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    registry: Arc<Registry>,
    local_addr: Option<SocketAddr>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 读出 ClientHello（返回原始字节，之后要原样转发给内网服务）
    let (sni, hello_bytes) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        nfrp_common::frp::sni::sniff_client_hello(&mut visitor),
    )
    .await
    .context("等待 TLS ClientHello 超时")?
    .context("读取 TLS ClientHello 失败")?;
    let Some(sni) = sni else {
        debug!(%peer, "ClientHello 中没有 SNI，无法路由");
        return Ok(());
    };

    let Some((route, _)) = table.lookup_match(&sni, "/", None, VhostKind::Https) else {
        warn!(%peer, sni = %nfrp_common::util::LogSafe(&sni), "没有匹配的 https 代理");
        return Ok(());
    };

    // 转发配额：全局 `max_total_conns` + 单客户端 `max_conns_per_client`。
    // 与 http / tcpmux 一样，vhost 不经过 `admit_user`，必须在这里自己占名额；
    // 一直持有到本次 TLS 透传结束（drop 自动归还）。TLS 是原样透传的，
    // 拿不到名额时无法回一个明文 503，只能记日志后直接关闭连接。
    let Some(_conn_slot) = ConnSlot::acquire(&registry.conn_limit, &route.client) else {
        registry.metrics().conns_rejected.inc();
        warn!(
            %peer,
            proxy = %route.proxy_name,
            "转发连接数已达上限，关闭 vhost HTTPS 连接"
        );
        return Ok(());
    };

    // 官方 `[[httpPlugins]]`：NewUserConn。
    //
    // 官方 `handleUserTCPConnection`（`server/proxy/proxy.go:275-288`）先跑
    // `NewUserConn`，被拒就关闭访客连接、不再去取工作连接。HTTPS vhost 的
    // 访客连接不走 `admit_user` / `spawn_bridge`，此前从 SNI 路由直接落到
    // `wait_work_conn`，于是插件策略被整条跳过；这里补上与其它用户连接
    // 相同的闸。与官方一致，插件拒绝时不写任何明文 / TLS 应答。
    //
    // 放在 `ConnSlot::acquire` 之后、`wait_work_conn` 之前：先占转发名额，
    // 再定是否向客户端要工作连接 —— 被拒的连接不消耗池里的工作连接。
    let ctx = NewUserConnCtx {
        proxy: route.proxy_name.clone(),
        proxy_type: route.client.proxy_type(&route.proxy_name),
        client_user: route.client.user.clone(),
        client_run_id: route.client.run_id(),
        client_metas: route.client.login_metas(),
        peer,
    };
    if let Err(e) = gate_new_user_conn(&registry, &ctx).await {
        debug!(%peer, proxy = %route.proxy_name, "HTTP 插件拒绝用户连接：{e:#}");
        return Ok(());
    }

    // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定，不再硬编码 15 秒。
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            warn!(
                %peer,
                proxy = %route.proxy_name,
                "待配对队列已满，关闭 vhost HTTPS 连接"
            );
            return Ok(());
        }
        WorkConnWait::Unavailable => return Err(anyhow!("等待工作连接超时")),
    };
    let mut work_conn: FrpConn = work.conn;
    // 官方 `handleUserTCPConnection` → `GetWorkConnFromPool(userConn.RemoteAddr(),
    // userConn.LocalAddr())`：visitor 连接的本地地址要作为 `dst_addr/dst_port`
    // 下发（PROXY protocol 头的目的地址）。必须是真实 IP 字面量，不能下发域名。
    let (dst_addr, dst_port) = match local_addr {
        Some(a) => (a.ip().to_string(), a.port()),
        None => (String::new(), 0),
    };
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            dst_addr,
            src_port: peer.port(),
            dst_port,
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;

    registry.metrics().https_conns.inc();
    let _guard = ConnGuard::for_proxy(&registry, &route.proxy_name, route.kind.label());

    debug!(%peer, sni = %nfrp_common::util::LogSafe(&sni), proxy = %route.proxy_name, "HTTPS 透传开始");
    let (stream, leftover) = work_conn.into_stream();
    if !leftover.is_empty() {
        // 极少见：StartWorkConn 之后客户端已经把响应写回来了
        debug!("HTTPS 上游有 {} 字节预读数据", leftover.len());
    }
    let mut upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );
    upstream.write_all(&hello_bytes).await?;
    upstream.flush().await?;
    let mut visitor = visitor;
    let r = nfrp_common::util::relay_between(&mut visitor, &mut upstream).await;
    record_bytes(&registry, &route.proxy_name, route.kind.label(), &r);
    if let Err(e) = r {
        debug!(%peer, sni = %nfrp_common::util::LogSafe(&sni), "HTTPS 透传中断：{e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round 5 回归：HTTPS 数据面必须遵守用户侧连接配额。

    use super::*;
    use crate::pool::{dummy_client, ClientState};
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route_of, table_with};
    use nfrp_common::config::HttpPluginConfig;
    use nfrp_common::plugin::{PluginManager, OP_NEW_USER_CONN};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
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

    /// 装上一个只订阅 `NewUserConn` 的插件；返回桩任务（其输出是收到的原始请求）。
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

    /// 构造一个带 SNI 的最小 TLS ClientHello（与 `common::frp::sni` 单测同款）。
    fn build_client_hello(sni: &str) -> Vec<u8> {
        let mut name = Vec::new();
        name.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
        name.push(0); // host_name
        name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        name.extend_from_slice(sni.as_bytes());

        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
        ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        ext.extend_from_slice(&name);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // cipher suite
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        let l = body.len();
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// 起一个 loopback TCP 连接并把它交给 `handle_https`（Round 17 起与
    /// `handle_http` 一样泛型化，主端口 mux 可传入带前缀的 `PrefixedStream`）。
    async fn spawn_https(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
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
            let local_addr = stream.local_addr().ok();
            handle_https(stream, peer, table, 0, registry, local_addr).await
        });
        let visitor = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试 listener");
        (visitor, task)
    }

    /// 全局名额占满时，HTTPS 透传应立刻关闭连接并计入 `conns_rejected`。
    ///
    /// HTTPS 不终止 TLS，无法回一个明文 503；正确的拒绝就是关连接
    /// （不能继续去等工作连接 / 透传）。
    #[tokio::test]
    async fn vhost_https_受全局连接上限约束并计数() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-https-limit");
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        Arc::get_mut(&mut route).unwrap().kind = VhostKind::Https;
        let table = Arc::new(table_with(vec![route]));
        let held = registry.conn_limit.try_acquire().expect("占住唯一全局名额");
        let before = registry.metrics().conns_rejected.get();

        let (mut visitor, task) = spawn_https(table, registry.clone()).await;
        visitor
            .write_all(&build_client_hello("a.example.com"))
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("配额满时应立刻关闭连接，不能挂起等工作连接")
            .unwrap();
        assert_eq!(n, 0, "没有配额时 HTTPS 连接应被直接关闭（无明文应答）");
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "配额拒绝应正常返回：{joined:?}");
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "被拒的 HTTPS 连接必须计入 conns_rejected"
        );
        drop(held);
    }

    /// 对照：名额可用时，同一条 SNI 路由应当继续走到要工作连接（这里用
    /// 已提交的工作连接 + 上游响应验证确实发生了透传）。
    #[tokio::test]
    async fn vhost_https_配额可用时正常透传() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-https-ok");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        Arc::get_mut(&mut route).unwrap().kind = VhostKind::Https;
        let table = Arc::new(table_with(vec![route]));

        let (mut visitor, task) = spawn_https(table, registry.clone()).await;
        let hello = build_client_hello("a.example.com");
        visitor.write_all(&hello).await.unwrap();

        // 上游应收到 StartWorkConn 帧 + 原始 ClientHello
        let mut up_buf = vec![0u8; 8192];
        let mut got_up = Vec::new();
        while !got_up.ends_with(&hello) {
            let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
                .await
                .expect("上游应收到 ClientHello")
                .unwrap();
            assert!(n > 0, "上游提前 EOF");
            got_up.extend_from_slice(&up_buf[..n]);
        }
        assert_eq!(
            registry.conn_limit.available(),
            0,
            "透传期间 ConnSlot 必须持有"
        );

        up_cli.write_all(b"SERVER-HELLO").await.unwrap();
        let mut got = Vec::new();
        let mut vbuf = vec![0u8; 4096];
        while !got.windows(12).any(|w| w == b"SERVER-HELLO") {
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
        assert_eq!(registry.conn_limit.available(), 1, "透传结束后名额必须归还");
    }

    /// Round 21：HTTPS vhost 访客连接必须经过 `[[httpPlugins]]` 的
    /// `NewUserConn` 闸（与官方 `handleUserTCPConnection` 一致）。
    ///
    /// 修前 `handle_https` 从 SNI 路由直接走到 `wait_work_conn`：插件拒绝
    /// 时访客仍会拿到已提交的工作连接，ClientHello 也会被转发到内网服务。
    /// 这里预放一条空闲工作连接，断言插件收到一次字段完整的 `NewUserConn`、
    /// 访客收到 EOF（没有任何明文 / TLS 应答）、工作连接没有收到任何字节，
    /// 且拒绝计入 `conns_rejected`、转发名额归还。
    #[tokio::test]
    async fn vhost_https_new_user_conn_reject_closes_without_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-https-gate", "bob", "web", "https");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        Arc::get_mut(&mut route).unwrap().kind = VhostKind::Https;
        let table = Arc::new(table_with(vec![route]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"https visitor blocked","unchange":true}"#,
        )
        .await;
        let before = registry.metrics().conns_rejected.get();

        let (mut visitor, task) = spawn_https(table, registry.clone()).await;
        let peer = visitor.local_addr().expect("访客 local addr");
        visitor
            .write_all(&build_client_hello("a.example.com"))
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("插件拒绝后应立即关闭访客连接")
            .unwrap();
        assert_eq!(
            n,
            0,
            "被拒的 HTTPS 访客不能收到明文 / TLS 字节：{:?}",
            &buf[..n]
        );

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("NewUserConn 插件未被调用（HTTPS vhost 绕过了插件闸）")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "web");
        assert_eq!(req["content"]["proxy_type"], "https");
        assert_eq!(req["content"]["user"]["user"], "bob");
        assert_eq!(req["content"]["user"]["run_id"], "run-https-gate");
        assert_eq!(req["content"]["user"]["metas"]["tier"], "gold");
        assert_eq!(
            req["content"]["remote_addr"],
            peer.to_string(),
            "NewUserConn.remote_addr 必须是访客对端地址"
        );

        // 工作连接没有被消费：既没有 StartWorkConn 帧，也没有转发的 ClientHello。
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
    async fn vhost_https_new_user_conn_runs_before_wait_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-https-early", "bob", "web", "https");
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        Arc::get_mut(&mut route).unwrap().kind = VhostKind::Https;
        let table = Arc::new(table_with(vec![route]));
        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"blocked before wait","unchange":true}"#,
        )
        .await;

        let (mut visitor, task) = spawn_https(table, registry.clone()).await;
        visitor
            .write_all(&build_client_hello("a.example.com"))
            .await
            .unwrap();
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

    /// 对照：插件放行（`reject:false`）时 `NewUserConn` 照样被调用一次，
    /// 且 HTTPS 透传必须照旧工作 —— 闸门不能误伤正常访客。
    #[tokio::test]
    async fn vhost_https_new_user_conn_allow_still_relays() {
        let registry = Arc::new(Registry::unlimited());
        let client = client_with_proxy("run-https-allow", "bob", "web", "https");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        Arc::get_mut(&mut route).unwrap().kind = VhostKind::Https;
        let table = Arc::new(table_with(vec![route]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":false,"reject_reason":"","unchange":true,"content":null}"#,
        )
        .await;

        let (mut visitor, task) = spawn_https(table, registry.clone()).await;
        let hello = build_client_hello("a.example.com");
        visitor.write_all(&hello).await.unwrap();

        // 上游应收到 StartWorkConn 帧 + 原始 ClientHello：放行后透传照常。
        let mut up_buf = vec![0u8; 8192];
        let mut got_up = Vec::new();
        while !got_up.ends_with(&hello) {
            let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
                .await
                .expect("放行后上游应收到 ClientHello")
                .unwrap();
            assert!(n > 0, "上游提前 EOF");
            got_up.extend_from_slice(&up_buf[..n]);
        }

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("放行时插件也应收到 NewUserConn")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "web");
        assert_eq!(req["content"]["proxy_type"], "https");

        up_cli.write_all(b"SERVER-HELLO").await.unwrap();
        let mut got = Vec::new();
        let mut vbuf = vec![0u8; 4096];
        while !got.windows(12).any(|w| w == b"SERVER-HELLO") {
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
