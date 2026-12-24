use super::connect_happy_eyeballs_with;
use std::future::pending;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;

#[tokio::test]
async fn single_address_connects_with_a_borrowed_callback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let addrs = [addr];
    let mut calls = 0;

    let stream = connect_happy_eyeballs_with(&addrs, None, |addr| {
        calls += 1;
        async move { TcpStream::connect(addr).await.map_err(anyhow::Error::from) }
    })
    .await
    .unwrap();

    assert_eq!(calls, 1, "单地址应只调用一次 start");
    assert_eq!(stream.peer_addr().unwrap(), addr);
    let (_accepted, _) = listener.accept().await.unwrap();
}

#[tokio::test]
async fn expired_deadline_does_not_call_start() {
    let addrs: [SocketAddr; 2] = [
        "192.0.2.1:65000".parse().unwrap(),
        "192.0.2.2:65000".parse().unwrap(),
    ];
    let mut calls = 0;
    let deadline = Instant::now() - Duration::from_millis(1);

    let result = connect_happy_eyeballs_with(&addrs, Some(deadline), |_| {
        calls += 1;
        async { Err(anyhow::anyhow!("start must not run after the deadline")) }
    })
    .await;

    assert!(result.is_err(), "已过期的截止时间应返回错误");
    assert_eq!(calls, 0, "已过期的截止时间不应调用 start");
}

#[tokio::test(start_paused = true)]
async fn fast_failure_starts_the_next_address_without_waiting_for_stagger() {
    let first: SocketAddr = "192.0.2.1:65000".parse().unwrap();
    let second: SocketAddr = "192.0.2.2:65000".parse().unwrap();
    let addrs = [first, second];
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let sender = Arc::new(Mutex::new(Some(started_tx)));
    let sender_for_dial = sender.clone();

    let task = tokio::spawn(async move {
        connect_happy_eyeballs_with(&addrs, None, move |addr| {
            let sender = sender_for_dial.clone();
            async move {
                if addr == first {
                    Err(anyhow::anyhow!("immediate connection failure"))
                } else {
                    if let Some(tx) = sender.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    pending::<anyhow::Result<TcpStream>>().await
                }
            }
        })
        .await
    });

    let started_before_stagger = tokio::time::timeout(Duration::from_millis(100), started_rx)
        .await
        .is_ok();
    task.abort();
    let _ = task.await;

    assert!(
        started_before_stagger,
        "快速失败后应立即启动下一个地址，不应等待 250ms 错峰间隔"
    );
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn successful_local_connection_cancels_other_inflight_attempts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = listener.local_addr().unwrap();
    let pending_addr: SocketAddr = "192.0.2.1:65000".parse().unwrap();
    let addrs = [pending_addr, live_addr];
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_for_dial = cancelled.clone();

    let server = tokio::spawn(async move { listener.accept().await.unwrap() });
    let stream = tokio::time::timeout(
        Duration::from_secs(3),
        connect_happy_eyeballs_with(&addrs, None, move |addr| {
            let cancelled = cancelled_for_dial.clone();
            async move {
                if addr == pending_addr {
                    let _guard = DropFlag(cancelled);
                    pending::<anyhow::Result<TcpStream>>().await
                } else {
                    TcpStream::connect(addr).await.map_err(anyhow::Error::from)
                }
            }
        }),
    )
    .await
    .expect("本地连接应在超时前成功")
    .expect("本地连接应成功");

    assert_eq!(stream.peer_addr().unwrap(), live_addr);
    assert!(
        cancelled.load(Ordering::SeqCst),
        "成功返回时应丢弃尚未完成的受控 future"
    );
    let (_accepted, _) = server.await.unwrap();
}
