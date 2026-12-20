//! Linux io_uring 原始 TCP 中继吞吐对照（不依赖 criterion）。
//!
//! 用法（Linux + feature）：
//!
//! ```text
//! cargo run --release -p frpx-common --example io_uring_relay_bench --features io-uring -- \
//!     --mib=256 --runs=3 --slots=2 --buf=131072
//! ```
//!
//! 拓扑：source TcpStream -> relay TcpStream(a) | TcpStream(b) -> sink TcpStream。
//! 单向搬运 `--mib` MiB；同时比较：
//! * `epoll`：`relay_between` 在 `FRPX_IO_URING=off` 下的原路径；
//! * `uring-fixed`：`relay_tcp_io_uring_with_stats`（READ_FIXED/WRITE_FIXED + 注册缓冲）；
//! * `uring-rw`：同上但 `fixed_buffers=false`（普通 READ/WRITE）；
//! * `uring-splice`：`IORING_OP_SPLICE` 零拷贝路径（socket → pipe → socket，
//!   不经过用户态缓冲；内核不支持时自动退回 READ/WRITE）。
//!
//! 输出是逐行 `RESULT ...`，方便脚本/报告直接引用；每行都带原始字节、耗时、
//! 吞吐、进程 CPU 时间与 io_uring 统计。测量环境若为 WSL2 回环，只代表虚拟化
//! 环境，不能当作裸机 Linux 的绝对吞吐。

#[cfg(all(target_os = "linux", feature = "io-uring"))]
mod bench {
    use frpx_common::io_uring_relay::{relay_tcp_io_uring_with_stats, IoUringConfig, IoUringStats};
    use std::io;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Debug, Clone, Copy)]
    struct Options {
        mib: usize,
        runs: usize,
        slots: usize,
        buf: usize,
        backends: Backends,
        worker_threads: usize,
    }

    #[derive(Debug, Clone, Copy)]
    struct Backends {
        epoll: bool,
        uring_fixed: bool,
        uring_rw: bool,
        uring_splice: bool,
    }

    fn parse_args() -> Result<Options, String> {
        let mut opts = Options {
            mib: 128,
            runs: 3,
            slots: 2,
            buf: 128 * 1024,
            backends: Backends {
                epoll: true,
                uring_fixed: true,
                uring_rw: true,
                uring_splice: true,
            },
            worker_threads: 2,
        };
        for arg in std::env::args().skip(1) {
            let (key, value) = arg
                .split_once('=')
                .ok_or_else(|| format!("参数应为 --key=value：{arg}"))?;
            match key {
                "--mib" => opts.mib = parse_usize(key, value)?,
                "--runs" => opts.runs = parse_usize(key, value)?.max(1),
                "--slots" => opts.slots = parse_usize(key, value)?,
                "--buf" => opts.buf = parse_usize(key, value)?,
                "--worker-threads" => opts.worker_threads = parse_usize(key, value)?.max(1),
                "--backends" => {
                    let mut b = Backends {
                        epoll: false,
                        uring_fixed: false,
                        uring_rw: false,
                        uring_splice: false,
                    };
                    for name in value.split(',') {
                        match name {
                            "epoll" => b.epoll = true,
                            "uring-fixed" => b.uring_fixed = true,
                            "uring-rw" => b.uring_rw = true,
                            "uring-splice" => b.uring_splice = true,
                            other => return Err(format!("未知 backend：{other}")),
                        }
                    }
                    opts.backends = b;
                }
                other => return Err(format!("未知参数：{other}")),
            }
        }
        Ok(opts)
    }

    fn parse_usize(key: &str, value: &str) -> Result<usize, String> {
        value
            .parse::<usize>()
            .map_err(|e| format!("{key} 需要非负整数：{e}"))
    }

    #[derive(Debug, Default, Clone, Copy)]
    struct Cpu {
        user_us: i64,
        sys_us: i64,
    }

    impl Cpu {
        fn now() -> Self {
            // SAFETY: getrusage 写入我们提供的结构体。
            let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
            if rc != 0 {
                return Self::default();
            }
            Self {
                user_us: usage.ru_utime.tv_sec as i64 * 1_000_000 + usage.ru_utime.tv_usec as i64,
                sys_us: usage.ru_stime.tv_sec as i64 * 1_000_000 + usage.ru_stime.tv_usec as i64,
            }
        }

        fn delta(self, later: Self) -> Duration {
            let us = (later.user_us - self.user_us) + (later.sys_us - self.sys_us);
            Duration::from_micros(us.max(0) as u64)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Backend {
        Epoll,
        UringFixed,
        UringRw,
        UringSplice,
    }

    impl Backend {
        fn name(self) -> &'static str {
            match self {
                Self::Epoll => "epoll",
                Self::UringFixed => "uring-fixed",
                Self::UringRw => "uring-rw",
                Self::UringSplice => "uring-splice",
            }
        }
    }

    struct Sample {
        elapsed: Duration,
        cpu: Duration,
        bytes: u64,
        stats: IoUringStats,
    }

    fn pattern() -> Vec<u8> {
        // 256 KiB 伪随机模式，避免全零被压缩/特殊优化影响，且能验证末尾字节。
        let mut x = 0x243f_6a88_85a3_08d3u64;
        let mut buf = vec![0u8; 256 * 1024];
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        buf
    }

    async fn one_run(backend: Backend, opts: Options) -> io::Result<Sample> {
        let total = (opts.mib as u64) * 1024 * 1024;
        let listener_in = TcpListener::bind("127.0.0.1:0").await?;
        let listener_out = TcpListener::bind("127.0.0.1:0").await?;
        let addr_in = listener_in.local_addr()?;
        let addr_out = listener_out.local_addr()?;

        // 先把四条 socket 都连好，计时只覆盖实际搬运阶段。
        let mut source = TcpStream::connect(addr_in).await?;
        let (mut relay_a, _) = listener_in.accept().await?;
        let mut relay_b = TcpStream::connect(addr_out).await?;
        let (mut sink, _) = listener_out.accept().await?;
        for s in [&source, &relay_a, &relay_b, &sink] {
            s.set_nodelay(true)?;
        }

        let pat = pattern();
        let expected_tail = pat[(total as usize - 1) % pat.len()];
        let cpu_before = Cpu::now();
        let start = Instant::now();

        let sink_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 256 * 1024];
            let mut got = 0u64;
            let mut last = 0u8;
            loop {
                let n = sink.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                got += n as u64;
                last = buf[n - 1];
            }
            Ok::<_, io::Error>((got, last))
        });

        let source_task = tokio::spawn(async move {
            let mut left = total;
            while left > 0 {
                let chunk = left.min(pat.len() as u64) as usize;
                source.write_all(&pat[..chunk]).await?;
                left -= chunk as u64;
            }
            source.shutdown().await?;
            Ok::<_, io::Error>(())
        });

        let relay_task = tokio::spawn(async move {
            match backend {
                Backend::Epoll => {
                    // 显式关掉 io_uring，确保测的是原 epoll 路径。
                    std::env::set_var("FRPX_IO_URING", "off");
                    let r = frpx_common::util::relay_between(&mut relay_a, &mut relay_b).await;
                    Ok::<_, io::Error>((r?, IoUringStats::default()))
                }
                Backend::UringFixed | Backend::UringRw | Backend::UringSplice => {
                    let config = IoUringConfig {
                        slots_per_direction: opts.slots,
                        buffer_size: opts.buf,
                        fixed_buffers: backend == Backend::UringFixed,
                        splice: backend == Backend::UringSplice,
                    };
                    let mut stats = IoUringStats::default();
                    let r = relay_tcp_io_uring_with_stats(&relay_a, &relay_b, config, &mut stats)
                        .await?;
                    Ok::<_, io::Error>((r, stats))
                }
            }
        });

        source_task
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        let (got, last) = sink_task
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        let ((forward, _backward), stats) = relay_task
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
        let elapsed = start.elapsed();
        let cpu = cpu_before.delta(Cpu::now());

        if got != total || forward != total || (stats.read_ops > 0 && stats.read_bytes != total) {
            return Err(io::Error::other(format!(
                "字节数不一致：sink={got} relay_forward={forward} uring_read={} 期望={total}",
                stats.read_bytes
            )));
        }
        if last != expected_tail {
            return Err(io::Error::other("末尾校验字节不一致"));
        }
        Ok(Sample {
            elapsed,
            cpu,
            bytes: total,
            stats,
        })
    }

    pub fn main() -> Result<(), Box<dyn std::error::Error>> {
        let opts = parse_args()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(opts.worker_threads)
            .enable_all()
            .build()?;

        let mut backends = Vec::new();
        if opts.backends.epoll {
            backends.push(Backend::Epoll);
        }
        if opts.backends.uring_fixed {
            backends.push(Backend::UringFixed);
        }
        if opts.backends.uring_rw {
            backends.push(Backend::UringRw);
        }
        if opts.backends.uring_splice {
            backends.push(Backend::UringSplice);
        }

        println!(
            "# io_uring relay bench: mib={} runs={} slots={} buf={} worker_threads={}",
            opts.mib, opts.runs, opts.slots, opts.buf, opts.worker_threads
        );
        for run in 0..opts.runs {
            for &backend in &backends {
                match rt.block_on(one_run(backend, opts)) {
                    Ok(sample) => {
                        let secs = sample.elapsed.as_secs_f64();
                        let mib_s = sample.bytes as f64 / (1024.0 * 1024.0) / secs;
                        let cpu_ms = sample.cpu.as_secs_f64() * 1000.0;
                        let s = sample.stats;
                        println!(
                            "RESULT run={run} backend={} slots={} buf={} bytes={} secs={secs:.6} \
                             mib_s={mib_s:.1} cpu_ms={cpu_ms:.1} read_ops={} write_ops={} \
                             submits={} cqes={} waits={} splice={} \
                             splice_fallbacks={} splice_in_ops={} splice_out_ops={} \
                             splice_poll_ops={}",
                            backend.name(),
                            opts.slots,
                            opts.buf,
                            sample.bytes,
                            s.read_ops,
                            s.write_ops,
                            s.submits,
                            s.cqes,
                            s.wait_ready,
                            s.splice_used,
                            s.splice_fallbacks,
                            s.splice_in_ops,
                            s.splice_out_ops,
                            s.splice_poll_ops,
                        );
                    }
                    Err(e) => {
                        println!(
                            "ERROR run={run} backend={} slots={} buf={} error={e}",
                            backend.name(),
                            opts.slots,
                            opts.buf
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn main() {
    if let Err(e) = bench::main() {
        eprintln!("io_uring_relay_bench failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
fn main() {
    eprintln!("io_uring_relay_bench 需要 Linux 并开启 --features io-uring");
    std::process::exit(2);
}
