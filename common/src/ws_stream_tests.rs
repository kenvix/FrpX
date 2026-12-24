use super::{build_frame, WsStream, OP_BINARY, OP_PING, OP_PONG};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

const MASK_KEY: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

fn frame_header(opcode: u8, payload_len: usize, mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut header = vec![0x80 | opcode];
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    if payload_len < 126 {
        header.push(mask_bit | payload_len as u8);
    } else if payload_len <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(payload_len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(payload_len as u64).to_be_bytes());
    }
    if let Some(key) = mask {
        header.extend_from_slice(&key);
    }
    header
}

fn wire_payload_chunk(payload: &[u8], offset: usize, mask: Option<[u8; 4]>) -> Vec<u8> {
    match mask {
        Some(key) => payload
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ key[(offset + i) % key.len()])
            .collect(),
        None => payload.to_vec(),
    }
}

fn payload_byte(index: usize) -> u8 {
    index.wrapping_mul(73).wrapping_add(41) as u8
}

struct ChunkedReader {
    bytes: Vec<u8>,
    offset: usize,
    max_chunk: usize,
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 || self.offset == self.bytes.len() {
            return Poll::Ready(Ok(()));
        }
        let n = self
            .max_chunk
            .min(buf.remaining())
            .min(self.bytes.len() - self.offset);
        let start = self.offset;
        buf.put_slice(&self.bytes[start..start + n]);
        self.offset += n;
        Poll::Ready(Ok(()))
    }
}

fn handshake_head_with_len(len: usize) -> Vec<u8> {
    let mut head = b"GET /~!frp HTTP/1.1\r\nX-Pad: ".to_vec();
    let suffix = b"\r\n\r\n";
    assert!(len >= head.len() + suffix.len());
    head.extend(vec![b'x'; len - head.len() - suffix.len()]);
    head.extend_from_slice(suffix);
    head
}
#[tokio::test]
async fn partial_large_payload_is_delivered_before_the_rest_arrives() {
    const LEN: usize = 70_003;
    const WRITE_STEPS: [usize; 7] = [3, 17, 2, 25, 7, 14, 31];
    const READ_STEPS: [usize; 8] = [1, 3, 9, 2, 17, 5, 23, 8];

    for masked in [false, true] {
        let payload: Vec<u8> = (0..LEN).map(payload_byte).collect();
        let (io, mut sender) = tokio::io::duplex(128 * 1024);
        let mut ws = WsStream::new(io, !masked, Vec::new());
        let mask = masked.then_some(MASK_KEY);
        sender
            .write_all(&frame_header(OP_BINARY, LEN, mask))
            .await
            .unwrap();
        sender
            .write_all(&wire_payload_chunk(&payload[..3], 0, mask))
            .await
            .unwrap();

        let mut received = vec![0; LEN];
        tokio::time::timeout(Duration::from_secs(1), ws.read_exact(&mut received[..3]))
            .await
            .expect("available payload should be delivered while sender waits")
            .unwrap();
        assert_eq!(&received[..3], &payload[..3], "masked={masked}");

        let mut written = 3;
        let mut write_step = 0;
        while written < LEN {
            let n = WRITE_STEPS[write_step % WRITE_STEPS.len()].min(LEN - written);
            let wire = wire_payload_chunk(&payload[written..written + n], written, mask);
            sender.write_all(&wire).await.unwrap();
            written += n;
            write_step += 1;
        }

        let mut read = 3;
        let mut read_step = 0;
        while read < LEN {
            let n = READ_STEPS[read_step % READ_STEPS.len()].min(LEN - read);
            ws.read_exact(&mut received[read..read + n]).await.unwrap();
            read += n;
            read_step += 1;
        }
        assert_eq!(received, payload, "masked={masked}");
    }
}

#[tokio::test]
async fn data_frames_survive_interleaved_ping_and_pong_frames() {
    let (io, mut peer) = tokio::io::duplex(1024);
    let mut wire = build_frame(OP_BINARY, b"first-", false);
    wire.extend_from_slice(&build_frame(OP_PING, b"ping", false));
    wire.extend_from_slice(&build_frame(OP_PONG, b"peer", false));
    wire.extend_from_slice(&build_frame(OP_BINARY, b"middle-", false));
    wire.extend_from_slice(&build_frame(OP_PING, b"last ping", false));
    wire.extend_from_slice(&build_frame(OP_PONG, b"pong", false));
    wire.extend_from_slice(&build_frame(OP_BINARY, b"final", false));
    let mut ws = WsStream::new(io, true, wire);

    let mut data = vec![0; b"first-middle-final".len()];
    ws.read_exact(&mut data).await.unwrap();
    assert_eq!(data, b"first-middle-final");

    for expected in [b"ping".as_slice(), b"last ping".as_slice()] {
        let mut response = vec![0; 2 + 4 + expected.len()];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut response))
            .await
            .expect("each Ping should produce a Pong")
            .unwrap();
        let (opcode, fin, payload) = super::take_frame(&mut response, false)
            .unwrap()
            .expect("Pong frame should be complete");
        assert_eq!(opcode, OP_PONG);
        assert!(fin);
        assert_eq!(payload, expected);
        assert!(response.is_empty());
    }
}

#[tokio::test]
async fn header_only_waits_and_partial_payload_ends_cleanly_at_eof() {
    let (io, mut sender) = tokio::io::duplex(64);
    let mut ws = WsStream::new(io, true, Vec::new());
    sender
        .write_all(&frame_header(OP_BINARY, 4, None))
        .await
        .unwrap();

    let mut byte = [0; 1];
    let pending = tokio::time::timeout(Duration::from_millis(150), ws.read(&mut byte)).await;
    assert!(
        pending.is_err(),
        "a frame header without payload must remain pending"
    );
    sender.write_all(b"late").await.unwrap();
    let mut payload = [0; 4];
    ws.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"late");

    let (io, mut sender) = tokio::io::duplex(64);
    let mut ws = WsStream::new(io, true, Vec::new());
    sender
        .write_all(&frame_header(OP_BINARY, 12, None))
        .await
        .unwrap();
    sender.write_all(b"abc").await.unwrap();
    let mut prefix = [0; 3];
    ws.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"abc");
    sender.shutdown().await.unwrap();
    assert_eq!(
        ws.read(&mut byte).await.unwrap(),
        0,
        "partial data must be followed by EOF"
    );

    let (io, mut sender) = tokio::io::duplex(64);
    let mut ws = WsStream::new(io, true, Vec::new());
    sender
        .write_all(&frame_header(OP_BINARY, 12, None))
        .await
        .unwrap();
    sender.shutdown().await.unwrap();
    let error = ws
        .read(&mut byte)
        .await
        .expect_err("no-payload truncated frame must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn prefilled_read_buf_appends_streaming_payload_without_overwriting_prefix() {
    // Small remaining output space selects the prefetch path.
    let payload: Vec<u8> = (0..100).map(payload_byte).collect();
    let (io, mut peer) = tokio::io::duplex(1024);
    let mut ws = WsStream::new(io, true, Vec::new());
    peer.write_all(&frame_header(OP_BINARY, payload.len(), None))
        .await
        .unwrap();
    peer.write_all(&payload[..2]).await.unwrap();

    let mut storage = [0xEE; 8];
    let mut read_buf = ReadBuf::new(&mut storage);
    read_buf.put_slice(b"pre");
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut ws).poll_read(cx, &mut read_buf)),
    )
    .await
    .expect("available frame prefix should reach the prefilled buffer")
    .unwrap();
    assert_eq!(
        &read_buf.filled()[..5],
        &[b"pre".as_slice(), &payload[..2]].concat()
    );

    let mut trailing = payload[2..].to_vec();
    trailing.extend_from_slice(&build_frame(OP_BINARY, b"next", false));
    peer.write_all(&trailing).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut ws).poll_read(cx, &mut read_buf)),
    )
    .await
    .expect("prefetch path should return current-frame data")
    .unwrap();
    assert_eq!(
        read_buf.filled(),
        &[b"pre".as_slice(), &payload[..5]].concat()
    );

    let mut rest_and_next = vec![0; payload.len() - 5 + 4];
    ws.read_exact(&mut rest_and_next).await.unwrap();
    let mut expected = payload[5..].to_vec();
    expected.extend_from_slice(b"next");
    assert_eq!(rest_and_next, expected);

    // More than 4 KiB remains, so this masked frame uses direct reads. The
    // following frame is already queued when the final bytes are read.
    const LEN: usize = 5_000;
    let payload: Vec<u8> = (0..LEN).map(payload_byte).collect();
    let (io, mut peer) = tokio::io::duplex(16 * 1024);
    let mut ws = WsStream::new(io, false, Vec::new());
    peer.write_all(&frame_header(OP_BINARY, LEN, Some(MASK_KEY)))
        .await
        .unwrap();
    peer.write_all(&wire_payload_chunk(&payload[..2], 0, Some(MASK_KEY)))
        .await
        .unwrap();

    let mut storage = vec![0xEE; LEN + 6];
    let mut read_buf = ReadBuf::new(&mut storage);
    read_buf.put_slice(b"pre");
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut ws).poll_read(cx, &mut read_buf)),
    )
    .await
    .expect("masked frame prefix should reach the prefilled buffer")
    .unwrap();
    assert_eq!(
        &read_buf.filled()[..5],
        &[b"pre".as_slice(), &payload[..2]].concat()
    );

    let mut trailing = wire_payload_chunk(&payload[2..], 2, Some(MASK_KEY));
    trailing.extend_from_slice(&build_frame(OP_BINARY, b"next", true));
    peer.write_all(&trailing).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(1),
        poll_fn(|cx| Pin::new(&mut ws).poll_read(cx, &mut read_buf)),
    )
    .await
    .expect("direct read should stop at the current frame boundary")
    .unwrap();
    assert_eq!(read_buf.remaining(), 3);
    assert_eq!(read_buf.filled(), &[b"pre".as_slice(), &payload].concat());
    assert!(read_buf
        .initialize_unfilled()
        .iter()
        .all(|&byte| byte == 0xEE));

    let mut next_payload = [0; 4];
    ws.read_exact(&mut next_payload).await.unwrap();
    assert_eq!(&next_payload, b"next");
}
#[tokio::test]
async fn multi_mebibyte_frame_keeps_raw_buffer_bounded() {
    const LEN: usize = 2 * 1024 * 1024 + 37;
    const WRITE_CHUNK: usize = 4093;
    const MAX_RETAINED_CAPACITY: usize = 32 * 1024;

    let (io, mut sender) = tokio::io::duplex(32 * 1024);
    let mut ws = WsStream::new(io, false, Vec::new());
    assert!(ws.raw.is_empty());
    let writer = tokio::spawn(async move {
        sender
            .write_all(&frame_header(OP_BINARY, LEN, Some(MASK_KEY)))
            .await
            .unwrap();
        let mut offset = 0;
        while offset < LEN {
            let n = WRITE_CHUNK.min(LEN - offset);
            let plain: Vec<u8> = (offset..offset + n).map(payload_byte).collect();
            let wire = wire_payload_chunk(&plain, offset, Some(MASK_KEY));
            sender.write_all(&wire).await.unwrap();
            offset += n;
        }
    });

    let mut offset = 0;
    let mut max_capacity = ws.raw.capacity();
    let mut received = [0; 4096];
    while offset < LEN {
        let n = received.len().min(LEN - offset);
        ws.read_exact(&mut received[..n]).await.unwrap();
        for (i, &byte) in received[..n].iter().enumerate() {
            assert_eq!(
                byte,
                payload_byte(offset + i),
                "payload offset {}",
                offset + i
            );
        }
        offset += n;
        max_capacity = max_capacity.max(ws.raw.capacity());
    }
    writer.await.unwrap();

    assert!(
        max_capacity <= MAX_RETAINED_CAPACITY,
        "raw buffer capacity reached {max_capacity} bytes, limit is {MAX_RETAINED_CAPACITY}"
    );
}

#[tokio::test]
async fn invalid_opcode_and_fragmented_control_header_are_rejected_immediately() {
    for header in [vec![0x83, 0x7e], vec![0x09, 0x05]] {
        let (io, _peer) = tokio::io::duplex(16);
        let mut ws = WsStream::new(io, true, header);
        let result = tokio::time::timeout(Duration::from_secs(1), ws.read(&mut [0; 1])).await;
        let error = result
            .expect("invalid header should be rejected without waiting for its payload")
            .expect_err("invalid frame header must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn handshake_head_finds_delimiter_split_across_reads() {
    let expected = b"GET /~!frp HTTP/1.1\r\nX-Test: yes\r\n\r\n".to_vec();
    let mut reader = ChunkedReader {
        bytes: expected.clone(),
        offset: 0,
        max_chunk: 3,
    };

    let (raw, head_len) = super::read_handshake_head(&mut reader, false)
        .await
        .unwrap();
    assert_eq!(head_len, expected.len());
    assert_eq!(raw, expected);
}

#[tokio::test]
async fn handshake_head_accepts_exact_limit_and_rejects_over_limit() {
    let limit = super::MAX_HANDSHAKE;
    let exact = handshake_head_with_len(limit);
    let mut reader = ChunkedReader {
        bytes: exact.clone(),
        offset: 0,
        max_chunk: 1024,
    };
    let (raw, head_len) = super::read_handshake_head(&mut reader, false)
        .await
        .unwrap();
    assert_eq!(head_len, limit);
    assert_eq!(raw, exact);

    let over = handshake_head_with_len(limit + 1);
    let mut reader = ChunkedReader {
        bytes: over,
        offset: 0,
        max_chunk: 1024,
    };
    assert!(super::read_handshake_head(&mut reader, false)
        .await
        .is_err());
}

#[tokio::test]
async fn accept_preserves_client_frame_sent_with_handshake() {
    let (mut client, server_io) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let mut ws = super::accept(server_io).await.unwrap();
        let mut payload = [0; 5];
        ws.read_exact(&mut payload).await.unwrap();
        payload
    });

    let request = b"GET /~!frp HTTP/1.1\r\n\
Host: example.com\r\n\
Upgrade: h2c, WebSocket\r\n\
Connection: keep-alive, Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";
    let mut same_batch = request.to_vec();
    same_batch.extend_from_slice(&build_frame(OP_BINARY, b"first", true));
    client.write_all(&same_batch).await.unwrap();

    let payload = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("accept should preserve the pipelined first frame")
        .unwrap();
    assert_eq!(&payload, b"first");
}

#[test]
fn header_contains_matches_comma_separated_tokens_exactly() {
    let head = "GET / HTTP/1.1\r\nUpgrade: h2c, WebSocket, other\r\n\r\n";
    assert!(super::header_contains(head, "upgrade", "websocket"));
    assert!(!super::header_contains(head, "upgrade", "socket"));
    assert!(!super::header_contains(
        "GET / HTTP/1.1\r\nUpgrade: websocket-proxy\r\n\r\n",
        "upgrade",
        "websocket"
    ));
}
