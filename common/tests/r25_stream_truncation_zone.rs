//! Round 25 回归：数据面截断不能被当成干净 EOF，带 zone 的 IPv6 UDP 地址
//! 不能在 `to_socket()` 时丢掉 `scope_id`。

use std::time::Duration;

use nfrp_common::frp::msg::UdpAddr;
use nfrp_common::frp::proxy_stream::ProxyStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn read_wire(
    wire: Vec<u8>,
    key: Option<[u8; 16]>,
    compress: bool,
) -> (Vec<u8>, Option<std::io::Error>) {
    let (a, mut b) = tokio::io::duplex(64 * 1024);
    let mut r = ProxyStream::new(a, key, compress);
    let writer = tokio::spawn(async move {
        b.write_all(&wire).await.unwrap();
        b.shutdown().await.unwrap();
    });
    let mut got = Vec::new();
    let err = loop {
        let mut buf = [0u8; 1024];
        match tokio::time::timeout(Duration::from_secs(5), r.read(&mut buf))
            .await
            .expect("read must not hang")
        {
            Ok(0) => break None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break Some(e),
        }
    };
    writer.await.unwrap();
    (got, err)
}

/// 官方 frp 用 golang/snappy.NewReader：chunk 中途 EOF 是 ErrCorrupt，
/// 不能返回干净 EOF（审计 wire：完整 stream id + 声明 12 字节但只到 3 字节）。
#[tokio::test]
async fn truncated_snappy_chunk_should_not_look_like_clean_eof() {
    let wire = vec![
        0xff, 0x06, 0x00, 0x00, b's', b'N', b'a', b'P', b'p', b'Y', 0x01, 0x0c, 0x00, 0x00, 0xaa,
        0xbb, 0xcc,
    ];
    let (got, err) = read_wire(wire, None, true).await;
    assert!(got.is_empty());
    let e = err.expect("truncated chunk returned clean EOF, want InvalidData");
    assert_eq!(
        e.kind(),
        std::io::ErrorKind::InvalidData,
        "unexpected error: {e}"
    );
}

/// golib crypto.Reader 用 io.ReadFull 读 16 字节 IV，半截 IV 返回 ErrUnexpectedEOF。
#[tokio::test]
async fn truncated_cfb_iv_should_not_look_like_clean_eof() {
    for compress in [false, true] {
        let (got, err) = read_wire(vec![1u8; 7], Some([7u8; 16]), compress).await;
        assert!(got.is_empty(), "compress={compress}");
        let e = err.expect("partial IV returned clean EOF, want UnexpectedEof");
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::UnexpectedEof,
            "compress={compress}: unexpected error: {e}"
        );
    }

    // 空流与仅完整 IV 仍是干净 EOF。
    for wire in [Vec::new(), vec![1u8; 16]] {
        for compress in [false, true] {
            let (got, err) = read_wire(wire.clone(), Some([7u8; 16]), compress).await;
            assert!(got.is_empty(), "compress={compress}");
            assert!(err.is_none(), "compress={compress}: {err:?}");
        }
    }
}

/// Zone 必须落进 SocketAddrV6::scope_id，旧实现用 SocketAddr::new 恒丢成 0。
#[test]
fn scoped_ipv6_udp_addr_keeps_scope_id() {
    let a: UdpAddr = serde_json::from_str(r#"{"IP":"fe80::1","Port":53,"Zone":"7"}"#).unwrap();
    let s = a.to_socket().expect("link-local addr should parse");
    let std::net::SocketAddr::V6(v6) = s else {
        panic!("expected IPv6 socket address, got {s:?}");
    };
    assert_eq!(v6.scope_id(), 7, "zone 7 was dropped by to_socket: {s:?}");
}
