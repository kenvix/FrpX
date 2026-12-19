use super::*;

#[tokio::test]
async fn ban_validates_input_and_reports_queue_state() {
    let state = State::default();
    assert_eq!(response(&state, "BAN 192.0.2.7").await, "UNAVAILABLE\n");
    for line in [
        "",
        "BAN",
        "BAN invalid",
        "BAN 192.0.2.7 extra",
        "OTHER 192.0.2.7",
    ] {
        assert_eq!(response(&state, line).await, "INVALID\n", "{line}");
    }

    let (tx, mut rx) = mpsc::channel(1);
    *state.sender.lock().unwrap() = Some(tx);
    assert_eq!(response(&state, "BAN ::ffff:192.0.2.7").await, "QUEUED\n");
    assert_eq!(response(&state, "BAN 192.0.2.8").await, "UNAVAILABLE\n");
    assert_eq!(rx.recv().await, Some("192.0.2.7".parse().unwrap()));
    drop(rx);
    assert_eq!(response(&state, "BAN 192.0.2.8").await, "UNAVAILABLE\n");
}

#[tokio::test]
async fn lookup_rejects_invalid_arguments() {
    let state = State::default();
    for line in [
        "LOOKUP",
        "LOOKUP 192.0.2.1 65536 192.0.2.2 2",
        "LOOKUP 192.0.2.1 1 invalid 2",
        "LOOKUP 192.0.2.1 1 192.0.2.2 2 extra",
    ] {
        assert_eq!(response(&state, line).await, "INVALID\n", "{line}");
    }
    assert_eq!(
        response(&state, "LOOKUP 192.0.2.1 1 192.0.2.2 2").await,
        "UNKNOWN\n"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn windows_local_named_pipe_reports_and_tracks_connections() {
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::{windows::named_pipe::ClientOptions, TcpListener, TcpStream},
    };

    const LOCAL_KEY: [u8; 32] = [b'a'; 32];

    async fn request_with_key(path: &str, line: &str, key: &[u8]) -> std::io::Result<String> {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut pipe = ClientOptions::new().open(path)?;
            let mut challenge = [0u8; 32];
            pipe.read_exact(&mut challenge).await?;
            let request_mac = nfrp_common::report_auth::sign(key, &[&challenge, line.as_bytes()]);
            pipe.write_all(&request_mac).await?;
            pipe.write_all(line.as_bytes()).await?;
            pipe.flush().await?;

            let mut reply_mac = [0u8; 32];
            pipe.read_exact(&mut reply_mac).await?;
            let mut reply = String::new();
            BufReader::new(pipe).read_line(&mut reply).await?;
            let expected =
                nfrp_common::report_auth::sign(key, &[&challenge, &request_mac, reply.as_bytes()]);
            assert_eq!(reply_mac, expected);
            Ok(reply)
        })
        .await
        .expect("named pipe request timed out")
    }

    async fn request(path: &str, line: &str) -> String {
        request_with_key(path, line, &LOCAL_KEY).await.unwrap()
    }

    STATE.get_or_init(|| State {
        local_key: LOCAL_KEY.to_vec(),
        ..State::default()
    });
    let mut bans = subscribe().unwrap();
    let path = format!(r"\\.\pipe\frpx-report-test-{}", std::process::id());
    assert!(listen(r"\\remote\pipe\frpx-report-test".into()).is_err());
    assert!(listen("relative-pipe".into()).is_err());
    listen(path.clone().into()).unwrap();
    assert!(listen(path.clone().into()).is_err());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (stream, accepted) = tokio::try_join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    )
    .unwrap();
    let _accepted = accepted.0;
    let local = stream.local_addr().unwrap();
    let peer = stream.peer_addr().unwrap();
    let lease = track(&stream, "192.0.2.7", 4242).unwrap();
    let lookup = format!(
        "LOOKUP {} {} {} {}\n",
        local.ip(),
        local.port(),
        peer.ip(),
        peer.port()
    );
    assert_eq!(request(&path, &lookup).await, "OK 192.0.2.7 4242\n");
    drop(lease);
    assert_eq!(request(&path, &lookup).await, "UNKNOWN\n");
    assert!(request_with_key(&path, "BAN 192.0.2.8\n", &[b'b'; 32])
        .await
        .is_err());
    assert!(bans.try_recv().is_err());
    assert_eq!(request(&path, "BAN ::ffff:192.0.2.7\n").await, "QUEUED\n");
    assert_eq!(bans.recv().await, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(request(&path, "BAN invalid\n").await, "INVALID\n");
    assert!(bans.try_recv().is_err());
}
