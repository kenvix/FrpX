//! Round 29：`tcpMux=false` 的裸中继（epoll / `relay_between`）不能在尾部丢字节。
//!
//! 现场症状：Windows 上 `tcpMux=false` 时 1 MiB HTTP 响应约 7/10 在最后
//! 12–64 KiB 停住；`tcpMux=true` 15/15 正常。根因不是 epoll 就绪/半关闭，
//! 而是 epoll 中继的状态机在 `poll_write` 返回 `Ok`（整块被收下）后直接回到
//! `Reading`，没有 `poll_flush`：
//!
//! * 裸工作连接默认是 TLS（`tokio-rustls::TlsStream`，BufWriter 语义）：
//!   `poll_write` 可以把 128 KiB 全收下并返回 `Ok(128 KiB)`，但把末尾
//!   12–64 KiB 密文留在 rustls 的内部发送缓冲里；
//! * `ProxyStream` 的压缩器同理，尾部未满块要 `poll_flush` 才吐出来；
//! * 对端是 HTTP keep-alive（还会发下一条请求、不 EOF），`relay_between`
//!   末尾那次 flush 永远等不到 ⇒ 尾部永远留在本端缓冲里。
//! * `tcpMux=true` 走 yamux，yamux 自己的写泵会持续 flush，所以不受影响。
//!
//! 这里用**真的** `tokio-rustls` 流 + 8 KiB 小管道（强制触发 TLS 发送缓冲
//! 回压）在 `relay_between` 上复现：1 MiB 数据只朝 TLS 一端写，写端保持
//! 连接（不 shutdown）。修复前 `read_exact` 会在收到约 1 MiB - 尾部 时超时；
//! 修复后（`Flushing` 阶段）两个方向都完整送达。

use std::time::Duration;

use frpx_common::frp::{
    stream::BoxStream,
    tls::{self, ClientTlsOptions},
};
use frpx_common::util::relay_between;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

/// 尾部的字节数随 TLS 记录 / 内核缓冲大小浮动；1 MiB 留足余量。
const TOTAL: usize = 1024 * 1024;
/// 小管道强制 `write_io` 时不时 `WouldBlock`，把密文留在 rustls 的 64 KiB
/// 发送缓冲里 —— 与现场 Windows 回环 socket 的回压形状一致。
const PIPE: usize = 8 * 1024;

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

/// 在一条小 `duplex` 管道上做完整 TLS 握手，返回 `(服务端流, 客户端流)`。
async fn tls_pair() -> (BoxStream, BoxStream) {
    let (client_io, server_io) = duplex(PIPE);
    let opts = tls_client_options();
    let (server, client) = tokio::join!(
        tls::accept_server(server_io, true, false),
        tls::connect_client(client_io, &opts),
    );
    (
        server.expect("TLS 服务端握手失败"),
        client.expect("TLS 客户端握手失败"),
    )
}

fn payload() -> Vec<u8> {
    // 伪随机（不可压缩也无关紧要；TLS 加密后大小随记录略有膨胀）。
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    (0..TOTAL)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// `tls_is_a` 决定 TLS 端是 `a` 还是 `b`；数据总是**写向 TLS 端**：
/// `a` 是 TLS ⇒ b→a；`b` 是 TLS ⇒ a→b。对应客户端下行与服务端上行两条
/// 写 TLS 的中继方向。
async fn assert_tls_tail(tls_is_a: bool) {
    let (mut a, mut b, mut peer, mut backend): (BoxStream, BoxStream, BoxStream, BoxStream) =
        if tls_is_a {
            let (tls_server, tls_client) = tls_pair().await;
            let (b_io, backend_io) = duplex(PIPE);
            (tls_server, Box::pin(b_io), tls_client, Box::pin(backend_io))
        } else {
            let (a_io, peer_io) = duplex(PIPE);
            let (tls_server, tls_client) = tls_pair().await;
            (Box::pin(a_io), tls_server, Box::pin(peer_io), tls_client)
        };
    let relay = tokio::spawn(async move { relay_between(&mut a, &mut b).await });
    let data = payload();
    let expected = data.clone();
    let mut got = vec![0u8; TOTAL];

    if tls_is_a {
        // b→a：明文 backend 写，TLS peer 读。两边写完/读完后都保持连接。
        let writer = tokio::spawn(async move {
            backend.write_all(&data).await.unwrap();
            backend
        });
        tokio::time::timeout(Duration::from_secs(10), peer.read_exact(&mut got))
            .await
            .expect("b→a（写 TLS）1 MiB 超时：TLS 尾部留在发送缓冲没 flush")
            .expect("b→a 读取失败");
        let _hold_backend = writer.await.unwrap();
        let _hold_peer = peer;
    } else {
        // a→b：明文 peer 写，TLS backend 读。
        let writer = tokio::spawn(async move {
            peer.write_all(&data).await.unwrap();
            peer
        });
        tokio::time::timeout(Duration::from_secs(10), backend.read_exact(&mut got))
            .await
            .expect("a→b（写 TLS）1 MiB 超时：TLS 尾部留在发送缓冲没 flush")
            .expect("a→b 读取失败");
        let _hold_peer = writer.await.unwrap();
        let _hold_backend = backend;
    }
    assert_eq!(got, expected, "1 MiB 必须逐字节完整送达");
    relay.abort();
    let _ = relay.await;
}

#[tokio::test]
async fn relay_between_tls_as_a_flushes_tail_without_eof() {
    assert_tls_tail(true).await;
}

#[tokio::test]
async fn relay_between_tls_as_b_flushes_tail_without_eof() {
    assert_tls_tail(false).await;
}
