#![cfg(target_os = "windows")]
// The process-wide `std::sync::Mutex` serialises HTTP.sys URL-prefix state
// across test threads. `#[tokio::test]` uses a current-thread runtime, so
// holding that guard across await points cannot self-deadlock.
#![allow(clippy::await_holding_lock)]
//! Real-socket integration tests for `nfrp_server::httpsys_ffi`.
//!
//! These bind loopback HTTP.sys URL prefixes on ephemeral high ports, so they
//! run as a normal (non-admin) Windows user. HTTP.sys tests are serialised with
//! a process-wide mutex because queue bindings and URL prefixes are
//! machine-wide state.
//!
//! HTTPS URL registration is attempted in one test and skipped when the host
//! has no permissive SSL/URL-ACL setup; TLS itself needs an administrator to
//! pre-bind an `sslcert`, which is outside this module's scope.

use std::io;
use std::net::TcpListener;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use nfrp_server::httpsys_ffi::{
    HttpSysDispatch, HttpSysQueue, RawHttpRequest, MAX_BIND_URLS, MAX_RECEIVE_THREADS,
    MAX_REQUEST_HEADER_BYTES,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn test_guard() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral TCP listener");
    listener.local_addr().expect("local_addr").port()
}

#[derive(Default)]
struct Capture {
    requests: Vec<RawHttpRequest>,
    errors: Vec<String>,
    slow_request_id: Option<u64>,
    slow_read: Option<usize>,
    shutdown_from_dispatch: bool,
}

fn lock_capture(capture: &Arc<Mutex<Capture>>) -> MutexGuard<'_, Capture> {
    capture
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn start_server(
    urls_for: impl Fn(u16) -> Vec<String>,
    receive_threads: usize,
) -> (Arc<HttpSysQueue>, Arc<Mutex<Capture>>, u16) {
    let mut last_error = None;
    for _ in 0..16 {
        let port = free_loopback_port();
        let urls = urls_for(port);
        match HttpSysQueue::bind(&urls) {
            Ok(queue) => {
                let capture = Arc::new(Mutex::new(Capture::default()));
                let dispatch = make_dispatch(Arc::clone(&capture));
                queue
                    .start_with_receive_threads(dispatch, receive_threads)
                    .expect("start HTTP.sys receive threads");
                return (queue, capture, port);
            }
            Err(error) => last_error = Some(error),
        }
    }
    panic!("could not bind a loopback HTTP.sys test queue: {last_error:?}");
}

fn make_dispatch(capture: Arc<Mutex<Capture>>) -> HttpSysDispatch {
    Arc::new(move |queue, request| {
        lock_capture(&capture).requests.push(request.clone());
        let path = request.raw_url.split('?').next().unwrap_or("").to_owned();
        let result = match path.as_str() {
            "/collect" => handle_collect(&queue, &request),
            "/ping" => handle_ping(&queue, &request),
            "/final" => handle_final_body(&queue, &request),
            "/chunked-resp" => handle_chunked_response(&queue, &request),
            "/eof-resp" => handle_eof_response(&queue, &request),
            "/eof-empty" => handle_eof_empty_response(&queue, &request),
            "/empty" => handle_empty_response(&queue, &request),
            "/close-empty" => handle_close_empty(&queue, &request),
            "/head" => handle_head(&queue, &request),
            "/upgrade" => handle_upgrade(&queue, &request, false),
            "/upgrade-custom" => handle_upgrade(&queue, &request, true),
            "/slow" => handle_slow(&queue, &request, &capture),
            "/shutdown" => handle_shutdown(&queue, &capture),
            _ => handle_not_found(&queue, &request),
        };
        if let Err(error) = result {
            lock_capture(&capture)
                .errors
                .push(format!("{path}: {error}"));
        }
    })
}

fn handle_not_found(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(
        request.request_id,
        404,
        "Not Found",
        &[("Content-Type", "text/plain"), ("Content-Length", "9")],
        true,
    )?;
    queue.send_response_body(request.request_id, b"not found", false)?;
    queue.finish_response(request.request_id, false)
}

fn handle_ping(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Type", "text/plain"), ("Content-Length", "4")],
        true,
    )?;
    queue.send_response_body(request.request_id, b"pong", false)?;
    queue.finish_response(request.request_id, false)
}

/// `send_response_body_final` must complete the response in the entity-body
/// call itself (flags=0) so the next keep-alive request is served without a
/// separate empty `finish_response`.
fn handle_final_body(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Type", "text/plain"), ("Content-Length", "5")],
        true,
    )?;
    queue.send_response_body_final(request.request_id, b"final", false)
}

fn handle_collect(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    // A zero-length entity read is rejected by this module (HTTP.sys itself
    // reports ERROR_MORE_DATA and consumes nothing); it must not look like EOF.
    assert!(
        queue.read_body(request.request_id, &mut []).is_err(),
        "zero-length read_body buffer must be an InvalidInput error"
    );

    let mut body = Vec::new();
    let mut buffer = [0u8; 8];
    loop {
        let read = queue.read_body(request.request_id, &mut buffer)?;
        if read == 0 {
            break;
        }
        if body.len() > MAX_REQUEST_HEADER_BYTES * 8 {
            return Err(io::Error::other("test body unexpectedly large"));
        }
        body.extend_from_slice(&buffer[..read]);
    }
    // A second read after EOF stays at EOF.
    assert_eq!(queue.read_body(request.request_id, &mut buffer)?, 0);

    let mut headers = vec![
        ("Content-Type", "application/octet-stream"),
        ("X-Dup", "one"),
        ("X-Dup", "two"),
    ];
    if body.is_empty() {
        headers.push(("Content-Length", "0"));
        queue.send_response_head(request.request_id, 200, "OK", &headers, false)?;
    } else {
        let length = body.len().to_string();
        headers.push(("Content-Length", &length));
        queue.send_response_head(request.request_id, 200, "OK", &headers, true)?;
        queue.send_response_body(request.request_id, &body, false)?;
        queue.finish_response(request.request_id, false)?;
    }
    Ok(())
}

fn handle_chunked_response(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[
            ("Transfer-Encoding", "chunked"),
            ("Content-Type", "text/plain"),
            ("X-Framing", "chunked"),
        ],
        true,
    )?;
    // HTTP.sys does not add chunk framing; the application sends it.
    queue.send_response_body(request.request_id, b"5\r\nhello\r\n", false)?;
    queue.send_response_body(request.request_id, b"6\r\n world\r\n", false)?;
    queue.send_response_body(request.request_id, b"0\r\n\r\n", false)?;
    queue.finish_response(request.request_id, false)
}

fn handle_eof_empty_response(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    // All body bytes are sent with MORE_DATA; the empty final call carries
    // DISCONNECT (the bridge's EOF-response finish path).
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Type", "text/plain")],
        true,
    )?;
    queue.send_response_body(request.request_id, b"part-a", false)?;
    queue.send_response_body(request.request_id, b"part-b", false)?;
    queue.finish_response(request.request_id, true)
}

fn handle_eof_response(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Type", "text/plain"), ("Connection", "close")],
        true,
    )?;
    queue.send_response_body(request.request_id, b"part-a", false)?;
    queue.send_response_body(request.request_id, b"part-b", true)?;
    Ok(())
}

fn handle_empty_response(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    queue.send_response_head(request.request_id, 204, "No Content", &[], false)
}

fn handle_close_empty(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    // The bridge's bodyless-close path: headers with MORE_DATA, then an empty
    // final call with DISCONNECT.
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Length", "0")],
        true,
    )?;
    queue.finish_response(request.request_id, true)
}

fn handle_head(queue: &HttpSysQueue, request: &RawHttpRequest) -> io::Result<()> {
    // HEAD carries the upstream Content-Length but no body bytes.
    queue.send_response_head(
        request.request_id,
        200,
        "OK",
        &[("Content-Type", "text/plain"), ("Content-Length", "10")],
        false,
    )
}

fn handle_upgrade(queue: &HttpSysQueue, request: &RawHttpRequest, custom: bool) -> io::Result<()> {
    let (token, extra) = if custom {
        (
            "frp-mux",
            vec![
                ("Sec-WebSocket-Accept", "frp-test-accept"),
                ("X-Mode", "custom"),
            ],
        )
    } else {
        (
            "websocket",
            vec![("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")],
        )
    };
    queue.send_101_opaque(request.request_id, token, &extra)?;
    let mut buffer = [0u8; 64];
    loop {
        let read = queue.read_body(request.request_id, &mut buffer)?;
        if read == 0 {
            break;
        }
        if custom {
            // Echo the early bytes and close with the final write.
            queue.send_response_body(request.request_id, &buffer[..read], true)?;
            return Ok(());
        }
        queue.send_response_body(request.request_id, &buffer[..read], false)?;
    }
    queue.finish_response(request.request_id, true)
}

fn handle_shutdown(queue: &HttpSysQueue, capture: &Arc<Mutex<Capture>>) -> io::Result<()> {
    // Re-entrant shutdown: the calling receive thread must not try to join
    // itself, and the other receive threads must be woken and joined.
    lock_capture(capture).shutdown_from_dispatch = true;
    queue.shutdown();
    Ok(())
}

fn handle_slow(
    queue: &HttpSysQueue,
    request: &RawHttpRequest,
    capture: &Arc<Mutex<Capture>>,
) -> io::Result<()> {
    lock_capture(capture).slow_request_id = Some(request.request_id);
    let mut buffer = [0u8; 16];
    let mut total = 0usize;
    loop {
        let read = queue.read_body(request.request_id, &mut buffer)?;
        if read == 0 {
            break;
        }
        total += read;
    }
    lock_capture(capture).slow_read = Some(total);
    Ok(())
}

// ---------------------------------------------------------------------------
// Raw HTTP client helpers
// ---------------------------------------------------------------------------

struct Head {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    /// Comma-separated tokens across all values of a header, lowercased.
    fn tokens(&self, name: &str) -> Vec<String> {
        self.header_values(name)
            .into_iter()
            .flat_map(|value| value.split(','))
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
            .collect()
    }
}

struct ClientResponse {
    head: Head,
    body: Vec<u8>,
}

const IO_TIMEOUT: Duration = Duration::from_secs(10);

async fn read_until_double_crlf(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before the end of the HTTP response head",
            ));
        }
        buffer.push(byte[0]);
        if buffer.len() >= 4 && buffer[buffer.len() - 4..] == *b"\r\n\r\n" {
            return Ok(buffer);
        }
        if buffer.len() > 128 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response head too large for test client",
            ));
        }
    }
}

fn parse_head(raw: &[u8]) -> Head {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().expect("status line");
    let mut parts = status_line.splitn(3, ' ');
    assert_eq!(
        parts.next(),
        Some("HTTP/1.1"),
        "status line: {status_line:?}"
    );
    let status: u16 = parts
        .next()
        .expect("status code")
        .parse()
        .expect("status code");
    let reason = parts.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').expect("header line with colon");
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
    }
    Head {
        status,
        reason,
        headers,
    }
}

async fn read_line(stream: &mut TcpStream) -> io::Result<String> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside chunked framing",
            ));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk line too long",
            ));
        }
    }
}

async fn read_chunked_body(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(stream).await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad chunk size {size_text:?}"),
            )
        })?;
        if size == 0 {
            loop {
                let trailer = read_line(stream).await?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
        }
        let mut chunk = vec![0u8; size];
        stream.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);
        let end = read_line(stream).await?;
        if !end.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected CRLF after chunk, got {end:?}"),
            ));
        }
    }
}

async fn read_client_response(
    stream: &mut TcpStream,
    is_head_request: bool,
) -> io::Result<ClientResponse> {
    let raw_head = read_until_double_crlf(stream).await?;
    let head = parse_head(&raw_head);
    let chunked = head
        .tokens("transfer-encoding")
        .iter()
        .any(|token| token == "chunked");
    let content_length: Option<usize> = head
        .header("content-length")
        .map(|value| value.trim().parse().expect("valid Content-Length"));
    let no_body = is_head_request
        || head.status == 101
        || head.status == 204
        || head.status == 304
        || (100..200).contains(&head.status);
    let body = if no_body {
        Vec::new()
    } else if chunked {
        read_chunked_body(stream).await?
    } else if let Some(length) = content_length {
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).await?;
        body
    } else {
        let mut body = Vec::new();
        stream.read_to_end(&mut body).await?;
        body
    };
    Ok(ClientResponse { head, body })
}

async fn open(port: u16) -> TcpStream {
    tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("connect timeout")
        .expect("connect")
}

async fn open_localhost(port: u16) -> TcpStream {
    tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("localhost", port)))
        .await
        .expect("connect timeout")
        .expect("connect localhost")
}

async fn send_raw(stream: &mut TcpStream, request: &[u8]) {
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(request))
        .await
        .expect("write timeout")
        .expect("write request");
}

async fn wait_until(mut condition: impl FnMut() -> bool, what: &str) {
    for _ in 0..1000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

fn assert_no_dispatch_errors(capture: &Arc<Mutex<Capture>>) {
    let guard = lock_capture(capture);
    assert!(
        guard.errors.is_empty(),
        "dispatch handlers reported errors: {:?}",
        guard.errors
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_headers_cl_and_chunked_request_bodies_and_keepalive() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) = start_server(
            |port| {
                vec![
                    format!("http://127.0.0.1:{port}/"),
                    format!("http://localhost:{port}/"),
                ]
            },
            2,
        );
        assert_eq!(queue.bind_outcomes().len(), 2);
        assert!(queue.bind_outcomes().iter().all(|outcome| outcome.is_bound()));

        let mut stream = open(port).await;
        let client_port = stream.local_addr().unwrap().port();
        let host = format!("127.0.0.1:{port}");

        // 1) GET with a mix of known, unknown and duplicate request headers.
        send_raw(
            &mut stream,
            format!(
                "GET /collect?x=1&y=%2F HTTP/1.1\r\nHost: {host}\r\nX-Custom: one\r\nx-lower: two\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.head.reason, "OK");
        assert_eq!(response.body, b"");
        assert_eq!(response.head.header_values("x-dup"), vec!["one", "two"]);
        assert_eq!(response.head.header("content-length"), Some("0"));

        let captured = lock_capture(&capture).requests[0].clone();
        assert_eq!(captured.method, "GET");
        assert_eq!(captured.raw_url, "/collect?x=1&y=%2F");
        assert_eq!(captured.host, host);
        assert_eq!(captured.header("host"), Some(host.as_str()));
        assert_eq!(captured.header("X-Custom"), Some("one"));
        assert_eq!(captured.header("x-lower"), Some("two"));
        // HTTP.sys folds duplicated request headers before the app sees them.
        assert_eq!(captured.header("cookie"), Some("a=1, b=2"));
        assert_eq!(captured.headers.iter().filter(|(name, _)| name == "Host").count(), 1);
        assert_eq!(captured.http_version, (1, 1));
        assert!(!captured.is_http2);
        assert!(!captured.has_body);
        assert_ne!(captured.request_id, 0);
        assert_eq!(captured.peer.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(captured.peer.port(), client_port);

        // 2) Content-Length request body on the same keep-alive socket.
        send_raw(
            &mut stream,
            format!(
                "POST /collect HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world"
            )
            .as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body, b"hello world");
        let captured = lock_capture(&capture).requests[1].clone();
        assert_eq!(captured.method, "POST");
        assert_eq!(captured.raw_url, "/collect");
        assert!(captured.has_body);
        assert_eq!(captured.header("content-length"), Some("11"));
        assert_eq!(captured.header("content-type"), Some("text/plain"));

        // 3) Chunked request body: HTTP.sys de-chunks it for read_body. The raw
        //    chunked body here decodes to 11 bytes ("hello world").
        send_raw(
            &mut stream,
            format!(
                "POST /collect HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body, b"hello world");
        let captured = lock_capture(&capture).requests[2].clone();
        assert_eq!(captured.method, "POST");
        assert!(captured.has_body);
        assert_eq!(captured.header("transfer-encoding"), Some("chunked"));

        // 4) Keep-alive still works after the de-chunked request.
        send_raw(
            &mut stream,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.body, b"pong");

        // 5) `localhost` Host routes to the host-based prefix; the URL group
        //    has both localhost and 127.0.0.1 bound without admin rights.
        let mut local = open_localhost(port).await;
        send_raw(
            &mut local,
            format!("GET /collect HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut local, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        // Index 3 is the `/ping` keep-alive request above; the localhost
        // request is the fifth one handled.
        let captured = lock_capture(&capture).requests[4].clone();
        assert_eq!(captured.host, format!("localhost:{port}"));
        assert_eq!(captured.raw_url, "/collect");

        // 6) Unknown path gets the handler's 404 response.
        send_raw(
            &mut stream,
            format!("GET /no-such-path HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 404);
        assert_eq!(response.body, b"not found");

        assert_no_dispatch_errors(&capture);
        assert_eq!(lock_capture(&capture).requests.len(), 6);

        queue.shutdown();
        assert!(queue.is_shutdown());
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn response_framing_content_length_chunked_and_close_delimited() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) =
            start_server(|port| vec![format!("http://127.0.0.1:{port}/")], 2);
        let host = format!("127.0.0.1:{port}");
        let mut stream = open(port).await;

        // Content-Length response (headers + body + finish_response(false)).
        send_raw(
            &mut stream,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.head.header("content-length"), Some("4"));
        assert!(response.head.header("transfer-encoding").is_none());
        assert_eq!(response.body, b"pong");

        // Chunked response: the handler supplies the framing itself.
        send_raw(
            &mut stream,
            format!("GET /chunked-resp HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.head.header("transfer-encoding"), Some("chunked"));
        assert!(response.head.header("content-length").is_none());
        assert_eq!(response.head.header("x-framing"), Some("chunked"));
        assert_eq!(response.body, b"hello world");

        // Keep-alive after a chunked response.
        send_raw(
            &mut stream,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert_eq!(
            read_client_response(&mut stream, false).await.unwrap().body,
            b"pong"
        );

        // 204 No Content is completed from the header-only send.
        send_raw(
            &mut stream,
            format!("GET /empty HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 204);
        assert!(response.body.is_empty());
        assert!(response.head.header("content-length").is_none());
        assert!(response.head.header("transfer-encoding").is_none());

        // Keep-alive after 204.
        send_raw(
            &mut stream,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert_eq!(
            read_client_response(&mut stream, false).await.unwrap().body,
            b"pong"
        );

        // HEAD with an upstream Content-Length: headers only, no body bytes,
        // and the keep-alive connection remains usable.
        send_raw(
            &mut stream,
            format!("HEAD /head HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, true).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.head.header("content-length"), Some("10"));
        assert!(response.body.is_empty());
        send_raw(
            &mut stream,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        assert_eq!(
            read_client_response(&mut stream, false).await.unwrap().body,
            b"pong"
        );

        // Bodyless response that also closes: headers with MORE_DATA followed
        // by finish_response(.., true) (the bridge's bodyless-close path).
        let mut close_stream = open(port).await;
        send_raw(
            &mut close_stream,
            format!("GET /close-empty HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await;
        let response = read_client_response(&mut close_stream, false)
            .await
            .unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.head.header("content-length"), Some("0"));
        assert!(response.body.is_empty());
        let mut trailing = [0u8; 1];
        assert_eq!(
            close_stream.read(&mut trailing).await.unwrap(),
            0,
            "finish_response(.., true) must close the connection"
        );

        // Close-delimited (EOF-framed) response: no CL/TE, final send uses
        // DISCONNECT. The client reads until FIN/EOF.
        send_raw(
            &mut stream,
            format!("GET /eof-resp HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert!(response.head.header("content-length").is_none());
        assert!(response.head.header("transfer-encoding").is_none());
        assert_eq!(response.body, b"part-apart-b");
        assert!(
            response
                .head
                .tokens("connection")
                .iter()
                .any(|token| token == "close"),
            "unknown Connection header should be emitted on the wire: {:?}",
            response.head.headers
        );
        // The connection is really closed after the EOF response.
        let mut trailing = [0u8; 8];
        let read = stream.read(&mut trailing).await.unwrap();
        assert_eq!(read, 0, "expected EOF after close-delimited response");

        // Same EOF framing, but all data sends use MORE_DATA and the empty
        // final `finish_response(.., true)` carries DISCONNECT (bridge path).
        let mut eof_stream = open(port).await;
        send_raw(
            &mut eof_stream,
            format!("GET /eof-empty HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut eof_stream, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert!(response.head.header("content-length").is_none());
        assert!(response.head.header("transfer-encoding").is_none());
        assert_eq!(response.body, b"part-apart-b");
        let mut trailing = [0u8; 1];
        assert_eq!(
            eof_stream.read(&mut trailing).await.unwrap(),
            0,
            "empty final DISCONNECT must close the connection"
        );

        assert_no_dispatch_errors(&capture);
        queue.shutdown();
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn final_response_body_call_completes_keepalive_response() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) =
            start_server(|port| vec![format!("http://127.0.0.1:{port}/")], 2);
        let host = format!("127.0.0.1:{port}");
        let mut stream = open(port).await;
        // Two requests on one keep-alive connection. Each response ends with
        // `send_response_body_final(.., false)` = flags 0 in the entity-body
        // call itself; no separate empty finish_response FFI call is issued.
        for (i, conn) in ["keep-alive", "close"].iter().enumerate() {
            send_raw(
                &mut stream,
                format!("GET /final HTTP/1.1\r\nHost: {host}\r\nConnection: {conn}\r\n\r\n")
                    .as_bytes(),
            )
            .await;
            let response = read_client_response(&mut stream, false).await.unwrap();
            assert_eq!(response.head.status, 200, "request {i}");
            assert_eq!(response.body, b"final", "request {i}");
            if i == 0 {
                assert!(
                    !response
                        .head
                        .tokens("connection")
                        .iter()
                        .any(|token| token == "close"),
                    "final flags=0 must keep the connection alive: {:?}",
                    response.head.headers
                );
            }
        }
        let mut trailing = [0u8; 1];
        assert_eq!(stream.read(&mut trailing).await.unwrap(), 0);
        assert_no_dispatch_errors(&capture);
        queue.shutdown();
    })
    .await
    .expect("test timed out");
}

#[test]
fn start_validates_thread_count_and_rejects_double_start() {
    let _guard = test_guard();
    let port = free_loopback_port();
    let url = format!("http://127.0.0.1:{port}/");
    let queue = HttpSysQueue::bind([url.as_str()]).expect("bind");
    let dispatch: HttpSysDispatch = Arc::new(|_, _| {});

    let error = queue
        .start_with_receive_threads(Arc::clone(&dispatch), 0)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let error = queue
        .start_with_receive_threads(Arc::clone(&dispatch), MAX_RECEIVE_THREADS + 1)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    queue.start(Arc::clone(&dispatch)).expect("first start");
    let error = queue.start(Arc::clone(&dispatch)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);

    queue.shutdown();
    assert!(queue.is_shutdown());
    let error = queue.start(dispatch).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

#[tokio::test]
async fn shutdown_can_be_called_from_dispatch_without_deadlock() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) =
            start_server(|port| vec![format!("http://127.0.0.1:{port}/")], 2);
        let host = format!("127.0.0.1:{port}");
        let mut stream = open(port).await;
        send_raw(
            &mut stream,
            format!("GET /shutdown HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
        )
        .await;

        wait_until(
            || lock_capture(&capture).shutdown_from_dispatch,
            "dispatch-triggered shutdown",
        )
        .await;
        // The receive-thread shutdown must finish without joining itself, and
        // the second receive thread must be woken and joined.
        queue.shutdown();
        assert!(queue.is_shutdown());

        // The URL prefixes are released even while the queue object is alive;
        // the request-queue handle itself is closed when the last Arc drops.
        let rebound_url = format!("http://127.0.0.1:{port}/");
        let rebound = HttpSysQueue::bind([rebound_url.as_str()])
            .expect("URL must be reusable after dispatch-triggered shutdown");
        rebound.shutdown();
        drop(rebound);
        drop(queue);
        let _ = stream.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn opaque_101_raw_exchange_including_early_bytes_and_custom_upgrade_token() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) = start_server(
            |port| vec![format!("http://127.0.0.1:{port}/")],
            2,
        );
        let host = format!("127.0.0.1:{port}");

        // --- WebSocket-token 101: handshake and first raw bytes in one write.
        let mut upgrade = open(port).await;
        let mut handshake = format!(
            "GET /upgrade HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .into_bytes();
        handshake.extend_from_slice(b"EARLY");
        send_raw(&mut upgrade, &handshake).await;

        let raw_head = read_until_double_crlf(&mut upgrade).await.unwrap();
        let head = parse_head(&raw_head);
        assert_eq!(head.status, 101);
        assert_eq!(head.reason, "Switching Protocols");
        assert!(head.tokens("upgrade").iter().any(|token| token == "websocket"));
        assert!(head.tokens("connection").iter().any(|token| token == "upgrade"));
        assert_eq!(
            head.header("sec-websocket-accept"),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        assert!(head.header("content-length").is_none());
        assert!(head.header("transfer-encoding").is_none());

        // Early bytes sent with the handshake are readable as raw opaque bytes
        // and are echoed by the handler.
        let mut early = [0u8; 5];
        tokio::time::timeout(IO_TIMEOUT, upgrade.read_exact(&mut early))
            .await
            .expect("early-byte echo timeout")
            .unwrap();
        assert_eq!(&early, b"EARLY");

        // The queue keeps serving ordinary requests while the upgrade is open.
        let mut other = open(port).await;
        send_raw(
            &mut other,
            format!("GET /ping HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await;
        let response = read_client_response(&mut other, false).await.unwrap();
        assert_eq!(response.head.status, 200);
        assert_eq!(response.body, b"pong");

        // More raw bytes after the handshake, echoed back as raw bytes.
        send_raw(&mut upgrade, b"LATE").await;
        let mut late = [0u8; 4];
        tokio::time::timeout(IO_TIMEOUT, upgrade.read_exact(&mut late))
            .await
            .expect("late-byte echo timeout")
            .unwrap();
        assert_eq!(&late, b"LATE");

        // Half-close the client write side: the handler sees read_body EOF and
        // finishes with a DISCONNECT, so the client sees EOF too.
        upgrade.shutdown().await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, upgrade.read_to_end(&mut rest))
            .await
            .expect("upgrade EOF timeout")
            .unwrap();
        assert!(rest.is_empty(), "unexpected trailing bytes: {rest:?}");

        let captured = lock_capture(&capture).requests[0].clone();
        assert_eq!(captured.raw_url, "/upgrade");
        assert!(!captured.has_body);
        assert_eq!(captured.header("upgrade"), Some("websocket"));

        // --- Custom upgrade token: HTTP.sys still needs known Upgrade:websocket,
        // so the response advertises websocket plus the configured token.
        let mut custom = open(port).await;
        let mut handshake = format!(
            "GET /upgrade-custom HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .into_bytes();
        handshake.extend_from_slice(b"HELLO");
        send_raw(&mut custom, &handshake).await;

        let raw_head = read_until_double_crlf(&mut custom).await.unwrap();
        let head = parse_head(&raw_head);
        assert_eq!(head.status, 101);
        let upgrade_tokens = head.tokens("upgrade");
        assert!(
            upgrade_tokens.iter().any(|token| token == "websocket"),
            "known websocket Upgrade required by HTTP.sys is missing: {upgrade_tokens:?}"
        );
        assert!(
            upgrade_tokens.iter().any(|token| token == "frp-mux"),
            "custom accepted_upgrade token is missing: {upgrade_tokens:?}"
        );
        assert!(head.tokens("connection").iter().any(|token| token == "upgrade"));
        assert_eq!(head.header("x-mode"), Some("custom"));
        assert_eq!(head.header("sec-websocket-accept"), Some("frp-test-accept"));

        let mut echo = [0u8; 5];
        tokio::time::timeout(IO_TIMEOUT, custom.read_exact(&mut echo))
            .await
            .expect("custom-upgrade echo timeout")
            .unwrap();
        assert_eq!(&echo, b"HELLO");
        // The handler finished this opaque stream with send_response_body(.., true).
        let mut rest = Vec::new();
        tokio::time::timeout(IO_TIMEOUT, custom.read_to_end(&mut rest))
            .await
            .expect("custom-upgrade EOF timeout")
            .unwrap();
        assert!(rest.is_empty(), "unexpected trailing bytes: {rest:?}");

        assert_no_dispatch_errors(&capture);
        assert_eq!(lock_capture(&capture).requests.len(), 3);

        queue.shutdown();
    })
    .await
    .expect("test timed out");
}

#[test]
fn bind_reports_per_url_errors_and_releases_urls_on_shutdown() {
    let _guard = test_guard();
    let port = free_loopback_port();
    let url = format!("http://127.0.0.1:{port}/");

    let queue = HttpSysQueue::bind([url.as_str()]).expect("initial bind");
    assert_eq!(queue.bind_outcomes().len(), 1);
    assert!(queue.bind_outcomes()[0].is_bound());
    assert_eq!(queue.bind_outcomes()[0].url, url);
    assert_eq!(queue.bind_outcomes()[0].error_code, None);

    // Duplicate URL registration while the first queue is alive: HTTP.sys 183.
    let (duplicate_outcomes, duplicate_result) = HttpSysQueue::bind_report([url.as_str()]);
    let duplicate_error = duplicate_result.expect_err("duplicate URL must not bind");
    assert_eq!(duplicate_outcomes.len(), 1);
    assert_eq!(duplicate_outcomes[0].error_code, Some(183));
    assert_eq!(
        duplicate_outcomes[0].error().unwrap().raw_os_error(),
        Some(183)
    );
    assert_eq!(
        duplicate_outcomes[0].error().unwrap().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(duplicate_error.kind(), io::ErrorKind::AlreadyExists);
    assert!(
        duplicate_error.to_string().contains(&url),
        "all-fail error should mention the URL: {duplicate_error}"
    );
    // The failed bind must not leak its own queue/session.
    assert!(
        HttpSysQueue::bind([url.as_str()]).is_err(),
        "original queue still owns the URL"
    );

    // Shutdown releases the URL prefixes even while the queue object is alive.
    queue.shutdown();
    assert!(queue.is_shutdown());
    assert!(queue.is_shutdown(), "shutdown must be idempotent");
    let rebound = HttpSysQueue::bind([url.as_str()])
        .expect("URL must be immediately reusable after shutdown (before drop)");
    rebound.shutdown();
    drop(rebound);
    drop(queue);

    // Drop-only cleanup: a bound but never-started queue releases its URL too.
    let queue = HttpSysQueue::bind([url.as_str()]).expect("bind after drop");
    drop(queue);
    let queue = HttpSysQueue::bind([url.as_str()]).expect("bind after drop-only cleanup");
    queue.shutdown();
    drop(queue);
    let queue = HttpSysQueue::bind([url.as_str()]).expect("bind after repeated cleanup");
    queue.shutdown();
    drop(queue);

    // Mixed success and failure: a missing trailing slash is 87
    // (ERROR_INVALID_PARAMETER), while the valid URL still binds.
    let mixed_port = free_loopback_port();
    let valid_url = format!("http://127.0.0.1:{mixed_port}/");
    let invalid_url = format!("http://localhost:{mixed_port}");
    let (mixed_outcomes, mixed_result) =
        HttpSysQueue::bind_report([valid_url.as_str(), invalid_url.as_str()]);
    let mixed = mixed_result.expect("at least one URL should bind");
    assert_eq!(mixed_outcomes.len(), 2);
    assert_eq!(mixed_outcomes[0].error_code, None);
    assert_eq!(mixed_outcomes[1].error_code, Some(87));
    assert_eq!(mixed_outcomes[1].error().unwrap().raw_os_error(), Some(87));
    assert_eq!(mixed.bind_outcomes()[1].error_code, Some(87));
    assert!(mixed.bind_outcomes()[1].url == invalid_url);
    assert_eq!(
        mixed.bind_outcomes()[1].error().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
    mixed.shutdown();
    drop(mixed);

    // All URLs invalid: `bind` errors with a message naming each URL, and all
    // resources (including HttpTerminate) are released.
    let (failed_outcomes, failed_result) =
        HttpSysQueue::bind_report([invalid_url.as_str(), "not-a-url"]);
    let failed_error = failed_result.expect_err("all-invalid URLs must fail");
    assert_eq!(failed_outcomes.len(), 2);
    assert_eq!(failed_outcomes[0].error_code, Some(87));
    assert_eq!(failed_outcomes[1].error_code, Some(87));
    assert_eq!(failed_error.kind(), io::ErrorKind::InvalidInput);
    assert!(failed_error.to_string().contains(&invalid_url));

    // A valid URL binds right after the failed attempt cleaned up.
    let after_failure = HttpSysQueue::bind([valid_url.as_str()])
        .expect("resources must be released after all URLs fail");
    after_failure.shutdown();
    drop(after_failure);

    // Empty list and over-limit list are rejected without touching HTTP.sys.
    assert_eq!(
        HttpSysQueue::bind(Vec::<String>::new()).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let too_many = vec![format!("http://127.0.0.1:{port}/"); MAX_BIND_URLS + 1];
    let error = HttpSysQueue::bind(too_many).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("too many"));

    // `bind` on an invalid URL returns the aggregate error too.
    let error = HttpSysQueue::bind(["http://localhost:12345"]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn https_url_prefix_is_accepted_when_host_environment_allows_it() {
    let _guard = test_guard();
    let port = free_loopback_port();
    let url = format!("https://127.0.0.1:{port}/");
    let (outcomes, result) = HttpSysQueue::bind_report([url.as_str()]);
    match result {
        Ok(queue) => {
            assert!(outcomes[0].is_bound(), "outcomes: {outcomes:?}");
            queue.shutdown();
            drop(queue);
            // The prefix must be reusable after cleanup.
            let queue = HttpSysQueue::bind([url.as_str()])
                .expect("HTTPS URL prefix must be reusable after shutdown");
            queue.shutdown();
            drop(queue);
        }
        Err(error) => {
            let code = outcomes.first().and_then(|outcome| outcome.error_code);
            // Without an SSL binding / URL ACL a non-admin HTTPS prefix can be
            // refused with ACCESS_DENIED (5) or NOT_SUPPORTED (50); a stale
            // binding from a concurrent test would be 183. Skip in those cases.
            assert!(
                matches!(code, Some(5) | Some(50) | Some(183)),
                "unexpected HTTPS bind failure: {error}; outcomes: {outcomes:?}"
            );
            eprintln!("skipping HTTPS prefix test on this host: {error}");
        }
    }
}

#[tokio::test]
async fn cancel_request_wakes_a_blocked_body_read() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, capture, port) =
            start_server(|port| vec![format!("http://127.0.0.1:{port}/")], 2);
        let host = format!("127.0.0.1:{port}");
        let mut stream = open(port).await;
        // Announce a 10-byte body but only send 3 bytes; the handler blocks in
        // read_body waiting for the rest.
        send_raw(
            &mut stream,
            format!("POST /slow HTTP/1.1\r\nHost: {host}\r\nContent-Length: 10\r\n\r\nabc")
                .as_bytes(),
        )
        .await;

        wait_until(
            || lock_capture(&capture).slow_request_id.is_some(),
            "slow handler to start",
        )
        .await;
        let request_id = lock_capture(&capture).slow_request_id.unwrap();
        queue.cancel_request(request_id).expect("cancel_request");

        wait_until(
            || lock_capture(&capture).slow_read.is_some(),
            "cancelled read_body to return",
        )
        .await;
        // The first read consumed the 3 buffered bytes; the second read was
        // blocked waiting for the remaining 7 and was woken by cancel_request
        // (reported as EOF), so the handler loop saw 3 bytes total.
        let read = lock_capture(&capture).slow_read.unwrap();
        assert_eq!(read, 3, "cancelled read_body should end the handler loop");

        // The cancelled connection should terminate (EOF/reset) rather than
        // leaving the test client hanging.
        let mut trailing = Vec::new();
        let _ = tokio::time::timeout(IO_TIMEOUT, stream.read_to_end(&mut trailing))
            .await
            .expect("cancelled connection should end");
        // No response was sent by the handler for this request.

        assert_no_dispatch_errors(&capture);
        queue.shutdown();
    })
    .await
    .expect("test timed out");
}
