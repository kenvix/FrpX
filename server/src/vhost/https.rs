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
//! 等待工作连接失败都不写任何应答，直接关连接。`ConnGuard` 保证活跃连接数
//! 在所有返回路径上归还。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{anyhow, Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{FrpMessage, StartWorkConn},
};
use tokio::io::AsyncWriteExt;
use tracing::{debug, warn};

use crate::{pool::ConnSlot, registry::Registry};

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

    let Some((route, _)) = table.lookup(&sni, "/", None, VhostKind::Https) else {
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
    // 注意：不能下发 dst_addr。官方 frpc 会把它当 TCP 地址去解析，
    // 域名解析失败就直接关掉工作连接（PROXY protocol 才需要它）。
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;

    registry.metrics().https_conns.inc();
    let _guard = ConnGuard::new(&registry);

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
    record_bytes(&registry, &r);
    if let Err(e) = r {
        debug!(%peer, sni = %nfrp_common::util::LogSafe(&sni), "HTTPS 透传中断：{e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round 5 回归：HTTPS 数据面必须遵守用户侧连接配额。

    use super::*;
    use crate::pool::dummy_client;
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route_of, table_with};
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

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
            handle_https(stream, peer, table, 0, registry).await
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
}
