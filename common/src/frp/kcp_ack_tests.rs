use super::*;

const CONV: u32 = 0x1234_5678;

fn seg(conv: u32, cmd: u8, sn: u32, una: u32, frg: u8, data: &[u8]) -> Seg {
    Seg {
        conv,
        cmd,
        frg,
        wnd: IKCP_WND_RCV as u16,
        ts: 10,
        sn,
        una,
        data: data.to_vec(),
        resendts: 0,
        rto: 0,
        fastack: 0,
        xmit: 0,
    }
}

fn datagram(segs: &[Seg]) -> Vec<u8> {
    let mut packet = Vec::new();
    for seg in segs {
        seg.encode(&mut packet);
    }
    packet
}

fn push(sn: u32, frg: u8, data: &[u8]) -> Seg {
    seg(CONV, IKCP_CMD_PUSH, sn, 0, frg, data)
}

fn seed_outstanding(kcp: &mut Kcp, sn: u32) {
    let mut outstanding = seg(CONV, IKCP_CMD_PUSH, sn, 0, 0, b"payload");
    outstanding.ts = 1;
    outstanding.resendts = 500;
    outstanding.rto = 100;
    outstanding.fastack = 0;
    outstanding.xmit = 1;
    kcp.snd_buf.push_back(outstanding);
}

#[test]
fn cumulative_una_keeps_its_boundary_across_sequence_wrap() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    let first = u32::MAX - 2;
    kcp.snd_una = first;
    kcp.snd_nxt = 2;
    for sn in [first, u32::MAX - 1, u32::MAX, 0, 1] {
        seed_outstanding(&mut kcp, sn);
    }

    let mut wins = seg(CONV, IKCP_CMD_WINS, 0, 0, 0, &[]);
    wins.una = 0;
    kcp.input(&datagram(&[wins])).unwrap();

    assert_eq!(kcp.snd_una, 0);
    assert_eq!(
        kcp.snd_buf
            .iter()
            .map(|pending| pending.sn)
            .collect::<Vec<_>>(),
        [0, 1]
    );
}

#[test]
fn distinct_acks_fastack_only_earlier_gaps_and_retransmit_before_rto() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    kcp.set_nodelay(true, 10, 2);
    kcp.current = 100;
    kcp.snd_una = u32::MAX - 2;
    kcp.snd_nxt = 3;
    for sn in [u32::MAX - 2, u32::MAX - 1, u32::MAX, 0, 1, 2] {
        seed_outstanding(&mut kcp, sn);
    }

    let mut ack_zero = seg(CONV, IKCP_CMD_ACK, 0, kcp.snd_una, 0, &[]);
    ack_zero.ts = 10;
    kcp.input(&datagram(&[ack_zero])).unwrap();
    let mut ack_two = seg(CONV, IKCP_CMD_ACK, 2, kcp.snd_una, 0, &[]);
    ack_two.ts = 10;
    kcp.input(&datagram(std::slice::from_ref(&ack_two)))
        .unwrap();

    let fastacks = |kcp: &Kcp| {
        kcp.snd_buf
            .iter()
            .map(|pending| (pending.sn, pending.fastack))
            .collect::<Vec<_>>()
    };
    let after_distinct = fastacks(&kcp);
    assert_eq!(
        after_distinct,
        [(u32::MAX - 2, 2), (u32::MAX - 1, 2), (u32::MAX, 2), (1, 1),]
    );

    // Repeated ACKs for a removed segment, including an ACK behind snd_una,
    // must not make the remaining gaps look more severe.
    kcp.input(&datagram(std::slice::from_ref(&ack_two)))
        .unwrap();
    let mut stale_ack = seg(CONV, IKCP_CMD_ACK, u32::MAX - 3, kcp.snd_una, 0, &[]);
    stale_ack.ts = 10;
    kcp.input(&datagram(&[stale_ack])).unwrap();
    assert_eq!(fastacks(&kcp), after_distinct);

    // The pending resend timestamps are still in the future, so only fastack
    // can cause this flush to retransmit anything.
    kcp.flush_now(150);
    let resent = kcp
        .out
        .iter()
        .flat_map(|packet| super::tests::decode_segs(packet).unwrap())
        .map(|sent| sent.sn)
        .collect::<Vec<_>>();
    assert_eq!(resent, [u32::MAX - 2, u32::MAX - 1, u32::MAX]);
}

#[test]
fn out_of_order_duplicate_pushes_reassemble_across_sequence_wrap() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    kcp.rcv_nxt = u32::MAX - 1;

    kcp.input(&datagram(&[push(0, 0, b"c"), push(0, 0, b"duplicate")]))
        .unwrap();
    assert_eq!(kcp.rcv_buf.len(), 1);
    assert_eq!(kcp.rcv_nxt, u32::MAX - 1);

    kcp.input(&datagram(&[push(u32::MAX, 1, b"b")])).unwrap();
    kcp.input(&datagram(&[push(u32::MAX - 1, 2, b"a")]))
        .unwrap();

    assert_eq!(kcp.rcv_nxt, 1);
    assert!(kcp.rcv_buf.is_empty());
    assert_eq!(kcp.recv().as_deref(), Some(&b"abc"[..]));
    assert_eq!(kcp.recv(), None);
}

#[test]
fn truncated_later_segment_does_not_partially_mutate_receive_state() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    kcp.rmt_wnd = 17;
    let mut packet = datagram(&[push(0, 0, b"first")]);
    let mut later = datagram(&[push(1, 0, b"truncated")]);
    later.pop();
    packet.extend_from_slice(&later);

    assert!(matches!(kcp.input(&packet), Err(KcpError::Truncated)));
    assert_eq!(kcp.rmt_wnd, 17);
    assert_eq!(kcp.rcv_nxt, 0);
    assert!(kcp.acklist.is_empty());
    assert!(kcp.rcv_queue.is_empty());
    assert!(kcp.rcv_buf.is_empty());
}

#[test]
fn wrong_conv_later_segment_does_not_partially_mutate_receive_state() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    kcp.rmt_wnd = 17;
    let packet = datagram(&[
        push(0, 0, b"first"),
        seg(CONV + 1, IKCP_CMD_PUSH, 1, 0, 0, b"second"),
    ]);

    assert!(matches!(kcp.input(&packet), Err(KcpError::WrongConv)));
    assert_eq!(kcp.rmt_wnd, 17);
    assert_eq!(kcp.rcv_nxt, 0);
    assert!(kcp.acklist.is_empty());
    assert!(kcp.rcv_queue.is_empty());
    assert!(kcp.rcv_buf.is_empty());
}

#[test]
fn recv_promotes_contiguous_data_after_a_small_window_fills() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    kcp.rcv_wnd = 2;
    kcp.input(&datagram(&[
        push(0, 0, b"a"),
        push(1, 0, b"b"),
        push(2, 0, b"c"),
    ]))
    .unwrap();

    assert_eq!(kcp.rcv_queue.len(), 2);
    assert_eq!(kcp.rcv_buf.front().map(|pending| pending.sn), Some(2));
    assert_eq!(kcp.recv().as_deref(), Some(&b"a"[..]));
    assert_eq!(kcp.recv().as_deref(), Some(&b"b"[..]));
    assert_eq!(kcp.recv().as_deref(), Some(&b"c"[..]));
    assert_eq!(kcp.rcv_nxt, 3);
    assert_eq!(kcp.recv(), None);
}

#[test]
fn retransmitted_delivered_push_is_acked_again_without_redelivery() {
    let mut kcp = Kcp::new(CONV, IKCP_MTU_DEF);
    let original = push(0, 0, b"once");
    kcp.input(&datagram(std::slice::from_ref(&original)))
        .unwrap();
    assert_eq!(kcp.recv().as_deref(), Some(&b"once"[..]));
    assert!(kcp.acklist.iter().any(|(sn, _)| *sn == 0));

    kcp.acklist.clear();
    kcp.input(&datagram(std::slice::from_ref(&original)))
        .unwrap();

    assert_eq!(kcp.rcv_nxt, 1);
    assert!(kcp.rcv_queue.is_empty());
    assert!(kcp.rcv_buf.is_empty());
    assert_eq!(kcp.acklist.iter().filter(|(sn, _)| *sn == 0).count(), 1);
    assert_eq!(kcp.recv(), None);
}

#[tokio::test]
async fn loopback_preserves_delayed_many_messages_with_tiny_reads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const MESSAGE_COUNT: usize = 96;
    const RECORD_LEN: usize = 16;
    let expected_len = MESSAGE_COUNT * RECORD_LEN;
    let mut records = Vec::with_capacity(MESSAGE_COUNT);
    let mut expected = Vec::with_capacity(expected_len);
    for index in 0..MESSAGE_COUNT as u32 {
        let mut record = [0u8; RECORD_LEN];
        record[..4].copy_from_slice(&index.to_le_bytes());
        for (offset, byte) in record[4..].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(29).wrapping_add(offset as u8);
        }
        expected.extend_from_slice(&record);
        records.push(record);
    }

    let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_socket.local_addr().unwrap();
    let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let conv = conv_from_sid("kcp-backpressure-loopback");
    let server = tokio::spawn(async move {
        let mut packet = vec![0u8; READ_BUF];
        let (len, peer) = server_socket.recv_from(&mut packet).await.unwrap();
        let mut stream = KcpStream::spawn(
            Arc::new(server_socket),
            peer,
            conv,
            Some(packet[..len].to_vec()),
        );
        tokio::time::sleep(Duration::from_millis(250)).await;

        let received = tokio::time::timeout(Duration::from_secs(10), async {
            let mut bytes = Vec::with_capacity(expected_len);
            let mut small_read = [0u8; 3];
            while bytes.len() < expected_len {
                let count = stream.read(&mut small_read).await?;
                if count == 0 {
                    break;
                }
                bytes.extend_from_slice(&small_read[..count]);
            }
            Ok::<_, std::io::Error>(bytes)
        })
        .await
        .expect("KCP loopback reader timed out")
        .unwrap();
        received
    });

    let mut client = KcpStream::connect(Arc::new(client_socket), server_addr, conv).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        for record in &records {
            client.write_all(record).await.unwrap();
        }
        client.flush().await.unwrap();
    })
    .await
    .expect("KCP loopback writer timed out");

    let received = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("KCP loopback server task timed out")
        .unwrap();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn spawn_served_uses_the_supplied_packet_channel() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let server_addr = server_socket.local_addr().unwrap();
    let client_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client_addr = client_socket.local_addr().unwrap();
    let conv = conv_from_sid("kcp-spawn-served-loopback");
    let (packet_tx, packet_rx) = tokio::sync::mpsc::unbounded_channel();
    let receive_socket = Arc::clone(&server_socket);
    let forwarder = tokio::spawn(async move {
        let mut packet = vec![0u8; READ_BUF];
        loop {
            let (len, peer) = receive_socket.recv_from(&mut packet).await.unwrap();
            if packet_tx
                .send((peer, Bytes::copy_from_slice(&packet[..len])))
                .is_err()
            {
                break;
            }
        }
    });

    let mut server = KcpStream::spawn_served(
        Arc::clone(&server_socket),
        client_addr,
        conv,
        None,
        packet_rx,
        Box::new(|| {}),
    );
    let mut client = KcpStream::connect(client_socket, server_addr, conv).await;

    client.write_all(b"served ping").await.unwrap();
    let mut request = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut request))
        .await
        .expect("served KCP read timed out")
        .unwrap();
    assert_eq!(&request, b"served ping");

    server.write_all(b"served pong").await.unwrap();
    let mut response = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut response))
        .await
        .expect("served KCP response timed out")
        .unwrap();
    assert_eq!(&response, b"served pong");
    forwarder.abort();
}
