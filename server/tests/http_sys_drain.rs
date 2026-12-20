#![cfg(target_os = "windows")]
#![allow(clippy::await_holding_lock)]
//! Round 27 regression tests for `HttpSysQueue` shutdown / drain semantics.
//!
//! `HttpShutdownRequestQueue` (called by `HttpSysQueue::shutdown`) cancels
//! requests that are already bound to the process. `begin_drain` instead only
//! disables the request queue for new dispatches, so in-flight handlers can
//! finish. These tests pin both behaviours with real HTTP.sys queues.

use std::io;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use frpx_server::httpsys_ffi::{HttpSysDispatch, HttpSysQueue};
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

type SendResults = (io::Result<()>, io::Result<()>, io::Result<()>);
type SlowQueue = (
    Arc<HttpSysQueue>,
    u16,
    Arc<AtomicBool>,
    std::sync::mpsc::Receiver<SendResults>,
);

/// Bind a queue whose handler starts a response, waits `hold` and then sends it.
/// Returns the queue, port, "handler started" flag and the send results channel.
fn start_slow_queue(hold: Duration) -> SlowQueue {
    let mut last_error = None;
    for _ in 0..16 {
        let port = free_loopback_port();
        let url = format!("http://127.0.0.1:{port}/");
        let queue = match HttpSysQueue::bind([url.as_str()]) {
            Ok(queue) => queue,
            Err(e) => {
                last_error = Some(e);
                continue;
            }
        };
        let started = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let dispatch: HttpSysDispatch = {
            let started = started.clone();
            Arc::new(move |queue, req| {
                let started = started.clone();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    started.store(true, Ordering::SeqCst);
                    std::thread::sleep(hold);
                    let r1 = queue.send_response_head(
                        req.request_id,
                        200,
                        "OK",
                        &[("Content-Length", "4")],
                        true,
                    );
                    let r2 = queue.send_response_body(req.request_id, b"slow", false);
                    let r3 = queue.finish_response(req.request_id, false);
                    let _ = tx.send((r1, r2, r3));
                });
            })
        };
        queue.start(dispatch).expect("start HTTP.sys queue");
        return (queue, port, started, rx);
    }
    panic!("could not bind a loopback HTTP.sys test queue: {last_error:?}");
}

async fn wait_started(started: &AtomicBool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !started.load(Ordering::SeqCst) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "handler never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `begin_drain` must not cancel an in-flight request; new requests are no longer
/// dispatched; a later `shutdown` still releases the URL prefix.
#[tokio::test]
async fn begin_drain_lets_inflight_finish_then_shutdown_releases_url() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, port, started, _rx) = start_slow_queue(Duration::from_millis(350));
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: drain.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        wait_started(&started).await;

        queue.begin_drain().expect("begin_drain");
        // Draining only disables dispatch; the queue/URLs are still alive.
        assert!(!queue.is_shutdown());

        // A connection opened while draining must not get a normal 200 response
        // (HTTP.sys closes it without dispatching while the queue is inactive).
        match TcpStream::connect(("127.0.0.1", port)).await {
            Ok(mut during) => {
                let _ = during
                    .write_all(b"GET /ping HTTP/1.1\r\nHost: drain.example.com\r\nConnection: close\r\n\r\n")
                    .await;
                let mut raw = Vec::new();
                let _ = tokio::time::timeout(Duration::from_secs(1), during.read_to_end(&mut raw))
                    .await;
                let text = String::from_utf8_lossy(&raw);
                assert!(
                    !text.starts_with("HTTP/1.1 200"),
                    "new request during drain must not be dispatched: {text}"
                );
            }
            Err(_) => { /* connection refused while draining is also acceptable */ }
        }

        // The in-flight request must complete with its full body.
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
            .await
            .expect("in-flight request was cut by begin_drain")
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.ends_with("slow"),
            "in-flight response must be intact after begin_drain: {text:?}"
        );

        // Now the explicit shutdown releases the URL prefix.
        queue.shutdown();
        assert!(queue.is_shutdown());
        let rebound = HttpSysQueue::bind([format!("http://127.0.0.1:{port}/").as_str()])
            .expect("URL must be reusable after shutdown");
        rebound.shutdown();
        drop(rebound);
        drop(queue);
    })
    .await
    .expect("test timed out");
}

/// Documents why the bridge drains first: `shutdown()` alone cancels requests
/// already bound to the process (client sees a reset / no response).
#[tokio::test]
async fn shutdown_alone_cancels_inflight_request() {
    let _guard = test_guard();
    tokio::time::timeout(Duration::from_secs(20), async {
        let (queue, port, started, rx) = start_slow_queue(Duration::from_millis(500));
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client
            .write_all(
                b"GET /slow HTTP/1.1\r\nHost: drain.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        wait_started(&started).await;

        let at = Instant::now();
        queue.shutdown();
        assert!(
            at.elapsed() < Duration::from_millis(400),
            "shutdown should return before the in-flight handler's sleep ends: {:?}",
            at.elapsed()
        );

        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut raw))
            .await
            .expect("cancelled client connection should terminate");
        let text = String::from_utf8_lossy(&raw);
        assert!(
            !text.ends_with("slow"),
            "shutdown must cancel the in-flight request (otherwise drain isn't needed): {text:?}"
        );

        let (r1, r2, r3) = tokio::task::spawn_blocking(move || {
            rx.recv_timeout(Duration::from_secs(3))
                .expect("handler should report its send results")
        })
        .await
        .unwrap();
        assert!(
            r1.is_err() || r2.is_err() || r3.is_err(),
            "cancelled request's sends should fail: {r1:?} {r2:?} {r3:?}"
        );
        drop(queue);
    })
    .await
    .expect("test timed out");
}
