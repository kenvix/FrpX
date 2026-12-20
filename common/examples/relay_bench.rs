//! Round 24 默认 epoll 中继微基准（不依赖 criterion）。
//!
//! 比较当前 [`frpx_common::util::relay_between`] 与旧形状（每次双向中继
//! 新建 2 × `buf` 缓冲 + `tokio::io::split` 的 Arc/锁）在回环 TCP 上的表现：
//!
//! * `roundtrip`：每条流先上行 `--mib` MiB、再下行同样字节（半关闭往返），
//!   报告总吞吐；`--streams` 可并发多流（用于观察缓冲池在并发下的表现）。
//! * `short`：连续 `--count` 次小请求 / 小响应，每次新建一条代理连接；
//!   短连接的固定成本（2 × 128 KiB 分配在这里占主导）。
//! * `sweep`：用旧形状逐档扫 `--bufs`，回答 “128 KiB 是否值得”的缓冲
//!   大小 A/B 问题。
//! * `hot`：即时就绪的内存流上连续跑 `--count` 次 64 B 双向中继，测每条
//!   中继的固定开销（分配 / 清零 2 × 128 KiB 在这里占主导；不含 TCP）。
//!
//! 只测本机回环，不能当作 WAN 或裸机 Linux 的绝对吞吐。请固定主机、参数、
//! 运行次数再看中位数；同一轮内 current / legacy 交替执行以抵消漂移。
//!
//! 用法：
//!
//! ```text
//! cargo run --release -p frpx-common --example relay_bench -- \
//!     --mode=roundtrip --mib=64 --runs=5
//! cargo run --release -p frpx-common --example relay_bench -- \
//!     --mode=short --count=500 --runs=5
//! cargo run --release -p frpx-common --example relay_bench -- \
//!     --mode=sweep --mib=64 --runs=3
//! cargo run --release -p frpx-common --example relay_bench -- \
//!     --mode=hot --count=500 --runs=7
//! ```

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use frpx_common::util::relay_between;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MIB: usize = 1024 * 1024;
const PAYLOAD_LEN: usize = 1024 * 1024;
const SHORT_REQ: usize = 64;
const DEFAULT_BUF: usize = 128 * 1024;

fn main() -> io::Result<()> {
    let opts = match Options::parse() {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("relay_bench: {e}");
            std::process::exit(2);
        }
    };

    let payload: Arc<[u8]> = (0..PAYLOAD_LEN)
        .map(|i| (i.wrapping_mul(37).wrapping_add(11) % 251) as u8)
        .collect::<Vec<_>>()
        .into();
    let short_req: Arc<[u8]> = (0..SHORT_REQ)
        .map(|i| (i as u8).wrapping_mul(3))
        .collect::<Vec<_>>()
        .into();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(opts.workers.max(1))
        .enable_all()
        .build()?;

    match opts.mode {
        Mode::Roundtrip => {
            for _ in 0..opts.warmup {
                for arm in [Arm::current(), Arm::legacy(DEFAULT_BUF)] {
                    rt.block_on(run_roundtrip(arm, opts.mib, opts.streams, payload.clone()))?;
                }
            }
            let mut current = Vec::with_capacity(opts.runs);
            let mut legacy = Vec::with_capacity(opts.runs);
            for round in 0..opts.runs {
                let arms = if round % 2 == 0 {
                    [Arm::current(), Arm::legacy(DEFAULT_BUF)]
                } else {
                    [Arm::legacy(DEFAULT_BUF), Arm::current()]
                };
                for arm in arms {
                    let elapsed =
                        rt.block_on(run_roundtrip(arm, opts.mib, opts.streams, payload.clone()))?;
                    let mibps = throughput_mibps(opts.mib, opts.streams, elapsed);
                    match arm {
                        Arm::Current => current.push(mibps),
                        Arm::Legacy(_) => legacy.push(mibps),
                    }
                    println!(
                        "RESULT mode=roundtrip arm={} streams={} mib_per_direction={} seconds={:.6} moved_mibps={mibps:.2}",
                        arm.name(),
                        opts.streams,
                        opts.mib,
                        elapsed.as_secs_f64(),
                    );
                }
            }
            print_summary("roundtrip", "current", "moved_mibps", &current);
            print_summary("roundtrip", "legacy", "moved_mibps", &legacy);
        }
        Mode::Short => {
            let count = opts.count.max(1);
            for _ in 0..opts.warmup {
                rt.block_on(run_short_mixed(count, short_req.clone()))?;
            }
            let mut current = Vec::with_capacity(opts.runs);
            let mut legacy = Vec::with_capacity(opts.runs);
            for _ in 0..opts.runs {
                // 逐对交替 current / legacy（并交换先后），相邻两次采样共享
                // 同一时刻的机器负载，避免“谁先跑谁快”的漂移。
                let (current_samples, legacy_samples) =
                    rt.block_on(run_short_mixed(count, short_req.clone()))?;
                for (arm, samples, out) in [
                    ("current", &current_samples, &mut current),
                    ("legacy", &legacy_samples, &mut legacy),
                ] {
                    let total: Duration = samples.iter().sum();
                    let median = percentile(samples, 0.5);
                    let p95 = percentile(samples, 0.95);
                    let mean_us = total.as_secs_f64() * 1e6 / samples.len() as f64;
                    println!(
                        "RESULT mode=short arm={arm} count={} total_seconds={:.6} mean_us={mean_us:.2} median_us={:.2} p95_us={:.2}",
                        samples.len(),
                        total.as_secs_f64(),
                        median.as_secs_f64() * 1e6,
                        p95.as_secs_f64() * 1e6,
                    );
                    out.push(mean_us);
                }
            }
            print_summary("short", "current", "mean_us", &current);
            print_summary("short", "legacy", "mean_us", &legacy);
        }
        Mode::Sweep => {
            let sizes = opts.bufs.clone();
            let mut results: Vec<(usize, Vec<f64>)> =
                sizes.iter().map(|&s| (s, Vec::new())).collect();
            for _ in 0..opts.warmup {
                for &size in &sizes {
                    rt.block_on(run_roundtrip(
                        Arm::legacy(size),
                        opts.mib,
                        opts.streams,
                        payload.clone(),
                    ))?;
                }
            }
            for round in 0..opts.runs {
                let order: Vec<usize> = if round % 2 == 0 {
                    (0..sizes.len()).collect()
                } else {
                    (0..sizes.len()).rev().collect()
                };
                for idx in order {
                    let size = sizes[idx];
                    let elapsed = rt.block_on(run_roundtrip(
                        Arm::legacy(size),
                        opts.mib,
                        opts.streams,
                        payload.clone(),
                    ))?;
                    let mibps = throughput_mibps(opts.mib, opts.streams, elapsed);
                    results[idx].1.push(mibps);
                    println!(
                        "RESULT mode=sweep arm=legacy_buf buf_bytes={size} streams={} mib_per_direction={} seconds={:.6} moved_mibps={mibps:.2}",
                        opts.streams,
                        opts.mib,
                        elapsed.as_secs_f64(),
                    );
                }
            }
            for (size, values) in results {
                print_summary(
                    "sweep",
                    &format!("legacy_buf_{size}"),
                    "moved_mibps",
                    &values,
                );
            }
        }
        Mode::Hot => {
            let count = opts.count.max(1);
            let hot_payload: Arc<[u8]> = (0..64)
                .map(|i| (i as u8).wrapping_mul(7))
                .collect::<Vec<_>>()
                .into();
            for _ in 0..opts.warmup {
                for arm in [Arm::current(), Arm::legacy(DEFAULT_BUF)] {
                    rt.block_on(run_hot_batch(arm, count, hot_payload.clone()))?;
                }
            }
            let mut current = Vec::with_capacity(opts.runs);
            let mut legacy = Vec::with_capacity(opts.runs);
            for round in 0..opts.runs {
                let arms = if round % 2 == 0 {
                    [Arm::current(), Arm::legacy(DEFAULT_BUF)]
                } else {
                    [Arm::legacy(DEFAULT_BUF), Arm::current()]
                };
                for arm in arms {
                    let elapsed = rt.block_on(run_hot_batch(arm, count, hot_payload.clone()))?;
                    let per_relay_us = elapsed.as_secs_f64() * 1e6 / count as f64;
                    println!(
                        "RESULT mode=hot arm={} count={count} total_seconds={:.6} per_relay_us={per_relay_us:.3}",
                        arm.name(),
                        elapsed.as_secs_f64(),
                    );
                    match arm {
                        Arm::Current => current.push(per_relay_us),
                        Arm::Legacy(_) => legacy.push(per_relay_us),
                    }
                }
            }
            print_summary("hot", "current", "per_relay_us", &current);
            print_summary("hot", "legacy", "per_relay_us", &legacy);
        }
    }
    Ok(())
}

fn throughput_mibps(mib_per_direction: usize, streams: usize, elapsed: Duration) -> f64 {
    let moved_mib = (mib_per_direction * streams * 2) as f64;
    moved_mib / elapsed.as_secs_f64()
}

fn percentile(samples: &[Duration], q: f64) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
    sorted[idx]
}

fn print_summary(mode: &str, arm: &str, metric: &str, values: &[f64]) {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = sorted[sorted.len() / 2];
    println!(
        "SUMMARY mode={mode} arm={arm} runs={} {metric}_median={median:.3} {metric}_min={:.3} {metric}_max={:.3}",
        sorted.len(),
        sorted.first().copied().unwrap_or(f64::NAN),
        sorted.last().copied().unwrap_or(f64::NAN),
    );
}

#[derive(Clone, Copy, Debug)]
enum Arm {
    Current,
    Legacy(usize),
}

impl Arm {
    fn current() -> Self {
        Self::Current
    }

    fn legacy(buf_size: usize) -> Self {
        Self::Legacy(buf_size)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Legacy(_) => "legacy",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Roundtrip,
    Short,
    Sweep,
    Hot,
}

struct Options {
    mode: Mode,
    mib: usize,
    runs: usize,
    streams: usize,
    count: usize,
    workers: usize,
    warmup: usize,
    bufs: Vec<usize>,
}

impl Options {
    fn parse() -> Result<Self, String> {
        let mut opts = Self {
            mode: Mode::Roundtrip,
            mib: 64,
            runs: 5,
            streams: 1,
            count: 500,
            workers: 2,
            warmup: 1,
            bufs: vec![
                8 * 1024,
                16 * 1024,
                32 * 1024,
                64 * 1024,
                128 * 1024,
                256 * 1024,
            ],
        };
        for arg in std::env::args().skip(1) {
            let (key, value) = arg
                .split_once('=')
                .ok_or_else(|| format!("参数应为 --key=value：{arg}"))?;
            match key {
                "--mode" => {
                    opts.mode = match value {
                        "roundtrip" => Mode::Roundtrip,
                        "short" => Mode::Short,
                        "sweep" => Mode::Sweep,
                        "hot" => Mode::Hot,
                        other => return Err(format!("未知 mode：{other}")),
                    }
                }
                "--mib" => opts.mib = parse_usize(key, value)?.max(1),
                "--runs" => opts.runs = parse_usize(key, value)?.max(1),
                "--warmup" => opts.warmup = parse_usize(key, value)?,
                "--streams" => opts.streams = parse_usize(key, value)?.max(1),
                "--count" => opts.count = parse_usize(key, value)?.max(1),
                "--workers" => opts.workers = parse_usize(key, value)?.max(1),
                "--bufs" => {
                    opts.bufs = value
                        .split(',')
                        .map(|s| parse_usize("--bufs", s.trim()))
                        .collect::<Result<_, _>>()?;
                    if opts.bufs.is_empty() {
                        return Err("--bufs 至少需要一个大小".into());
                    }
                }
                other => return Err(format!("未知参数：{other}")),
            }
        }
        Ok(opts)
    }
}

fn parse_usize(key: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|e| format!("{key} 需要非负整数：{e}"))
}

/// 旧形状的单方向中继（Round 23 前的 `util.rs`）：独立 `Vec` + `write_all`，
/// 读到 EOF 后 shutdown 写端。
async fn legacy_one_direction<R, W>(
    mut reader: R,
    mut writer: W,
    buf_size: usize,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buf_size];
    let mut copied = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        copied += n as u64;
    }
    writer.shutdown().await?;
    Ok(copied)
}

/// 旧形状的双向中继：每次调用两个方向各分配一块 `buf_size`（默认 128 KiB）
/// 缓冲，和 `tokio::io::split` 的两个 `Arc`。错误后的 250 ms drain 宽限与
/// 正常半关闭语义与当前实现一致。
async fn legacy_relay<A, B>(a: &mut A, b: &mut B, buf_size: usize) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    const GRACE: Duration = Duration::from_millis(250);
    let (mut a_r, mut a_w) = tokio::io::split(&mut *a);
    let (mut b_r, mut b_w) = tokio::io::split(&mut *b);
    let a_to_b = legacy_one_direction(&mut a_r, &mut b_w, buf_size);
    let b_to_a = legacy_one_direction(&mut b_r, &mut a_w, buf_size);
    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);

    let mut a_done: Option<io::Result<u64>> = None;
    let mut b_done: Option<io::Result<u64>> = None;
    let mut drain_until: Option<tokio::time::Instant> = None;
    loop {
        if a_done.is_some() && b_done.is_some() {
            break;
        }
        let deadline = drain_until;
        tokio::select! {
            r = &mut a_to_b, if a_done.is_none() => {
                if r.is_err() {
                    drain_until.get_or_insert_with(|| tokio::time::Instant::now() + GRACE);
                }
                a_done = Some(r);
            }
            r = &mut b_to_a, if b_done.is_none() => {
                if r.is_err() {
                    drain_until.get_or_insert_with(|| tokio::time::Instant::now() + GRACE);
                }
                b_done = Some(r);
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                break;
            }
        }
    }
    match (a_done, b_done) {
        (Some(Ok(a)), Some(Ok(b))) => Ok((a, b)),
        (Some(Err(e)), _) | (None, Some(Err(e))) => Err(e),
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "relay drain grace expired while one direction was still pending",
        )),
    }
}

async fn run_roundtrip(
    arm: Arm,
    mib: usize,
    streams: usize,
    payload: Arc<[u8]>,
) -> io::Result<Duration> {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend_listener.local_addr()?;
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_addr = relay_listener.local_addr()?;
    let bytes = mib * MIB;

    let backend_payload = payload.clone();
    let backend = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..streams {
            let (stream, _) = backend_listener.accept().await?;
            let payload = backend_payload.clone();
            tasks.push(tokio::spawn(echo_connection(stream, bytes as u64, payload)));
        }
        for task in tasks {
            task.await.map_err(io::Error::other)??;
        }
        Ok::<(), io::Error>(())
    });

    let relay = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..streams {
            let (mut a, _) = relay_listener.accept().await?;
            let mut b = TcpStream::connect(backend_addr).await?;
            let _ = b.set_nodelay(true);
            tasks.push(tokio::spawn(async move {
                match arm {
                    Arm::Current => relay_between(&mut a, &mut b).await,
                    Arm::Legacy(buf_size) => legacy_relay(&mut a, &mut b, buf_size).await,
                }
            }));
        }
        for task in tasks {
            task.await.map_err(io::Error::other)??;
        }
        Ok::<(), io::Error>(())
    });

    let start = Instant::now();
    let mut clients = Vec::new();
    for _ in 0..streams {
        let payload = payload.clone();
        clients.push(tokio::spawn(client_roundtrip(relay_addr, bytes, payload)));
    }
    for client in clients {
        client.await.map_err(io::Error::other)??;
    }
    let elapsed = start.elapsed();
    relay.await.map_err(io::Error::other)??;
    backend.await.map_err(io::Error::other)??;
    Ok(elapsed)
}

async fn echo_connection(
    mut stream: TcpStream,
    expected: u64,
    payload: Arc<[u8]>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0u64;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got += n as u64;
    }
    if got != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backend 收到 {got} 字节，预期 {expected}"),
        ));
    }
    let mut left = expected as usize;
    while left > 0 {
        let n = left.min(payload.len());
        stream.write_all(&payload[..n]).await?;
        left -= n;
    }
    stream.shutdown().await?;
    Ok(())
}

async fn client_roundtrip(addr: SocketAddr, bytes: usize, payload: Arc<[u8]>) -> io::Result<u64> {
    let mut stream = TcpStream::connect(addr).await?;
    let _ = stream.set_nodelay(true);
    let mut left = bytes;
    while left > 0 {
        let n = left.min(payload.len());
        stream.write_all(&payload[..n]).await?;
        left -= n;
    }
    stream.shutdown().await?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if got != bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("client 收到 {got} 字节，预期 {bytes}"),
        ));
    }
    Ok(got as u64)
}

async fn run_short_mixed(
    count: usize,
    request: Arc<[u8]>,
) -> io::Result<(Vec<Duration>, Vec<Duration>)> {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend_listener.local_addr()?;
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_addr = relay_listener.local_addr()?;
    let req_len = request.len();
    let mut arms = Vec::with_capacity(count * 2);
    for pair in 0..count {
        if pair % 2 == 0 {
            arms.push(Arm::Current);
            arms.push(Arm::Legacy(DEFAULT_BUF));
        } else {
            arms.push(Arm::Legacy(DEFAULT_BUF));
            arms.push(Arm::Current);
        }
    }

    let backend_request = request.clone();
    let total_conns = arms.len();
    let backend = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(total_conns);
        for _ in 0..total_conns {
            let (stream, _) = backend_listener.accept().await?;
            let request = backend_request.clone();
            tasks.push(tokio::spawn(async move {
                short_echo_connection(stream, request).await
            }));
        }
        for task in tasks {
            task.await.map_err(io::Error::other)??;
        }
        Ok::<(), io::Error>(())
    });

    let relay_arms = arms.clone();
    let relay = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(total_conns);
        for arm in relay_arms {
            let (mut a, _) = relay_listener.accept().await?;
            let mut b = TcpStream::connect(backend_addr).await?;
            let _ = b.set_nodelay(true);
            tasks.push(tokio::spawn(async move {
                match arm {
                    Arm::Current => relay_between(&mut a, &mut b).await,
                    Arm::Legacy(buf_size) => legacy_relay(&mut a, &mut b, buf_size).await,
                }
            }));
        }
        for task in tasks {
            task.await.map_err(io::Error::other)??;
        }
        Ok::<(), io::Error>(())
    });

    let mut current_samples = Vec::with_capacity(count);
    let mut legacy_samples = Vec::with_capacity(count);
    for arm in arms {
        let started = Instant::now();
        let mut stream = TcpStream::connect(relay_addr).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        let mut got = Vec::with_capacity(req_len);
        stream.read_to_end(&mut got).await?;
        if got != request[..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "短连接响应字节与请求不一致",
            ));
        }
        let elapsed = started.elapsed();
        match arm {
            Arm::Current => current_samples.push(elapsed),
            Arm::Legacy(_) => legacy_samples.push(elapsed),
        }
    }
    relay.await.map_err(io::Error::other)??;
    backend.await.map_err(io::Error::other)??;
    Ok((current_samples, legacy_samples))
}

async fn short_echo_connection(mut stream: TcpStream, expected: Arc<[u8]>) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut got = vec![0u8; expected.len()];
    stream.read_exact(&mut got).await?;
    if got != expected[..] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "短连接请求字节不一致",
        ));
    }
    stream.write_all(&got).await?;
    stream.shutdown().await?;
    Ok(())
}

/// 即时就绪的内存流：读侧一次性吐完 `incoming`，写侧逐字节核对 `expected`。
/// 没有 TCP / 调度等待，只用来看每条中继的固定 CPU 成本。
struct MemStream {
    incoming: Arc<[u8]>,
    read_pos: usize,
    expected: Arc<[u8]>,
    write_pos: usize,
}

impl MemStream {
    fn new(incoming: Arc<[u8]>, expected: Arc<[u8]>) -> Self {
        Self {
            incoming,
            read_pos: 0,
            expected,
            write_pos: 0,
        }
    }
}

impl AsyncRead for MemStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let n = (this.incoming.len() - this.read_pos).min(buf.remaining());
        if n > 0 {
            buf.put_slice(&this.incoming[this.read_pos..this.read_pos + n]);
            this.read_pos += n;
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let end = this.write_pos + buf.len();
        assert_eq!(this.expected.get(this.write_pos..end), Some(buf));
        this.write_pos = end;
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

async fn run_hot_batch(arm: Arm, count: usize, payload: Arc<[u8]>) -> io::Result<Duration> {
    let payload = std::hint::black_box(payload);
    let started = Instant::now();
    for _ in 0..count {
        let mut a = MemStream::new(payload.clone(), payload.clone());
        let mut b = MemStream::new(payload.clone(), payload.clone());
        let counts = std::hint::black_box(match arm {
            Arm::Current => relay_between(&mut a, &mut b).await?,
            Arm::Legacy(buf_size) => legacy_relay(&mut a, &mut b, buf_size).await?,
        });
        assert_eq!(counts, (payload.len() as u64, payload.len() as u64));
        assert_eq!(a.read_pos, payload.len());
        assert_eq!(a.write_pos, payload.len());
        assert_eq!(b.read_pos, payload.len());
        assert_eq!(b.write_pos, payload.len());
    }
    Ok(started.elapsed())
}
