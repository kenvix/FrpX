use super::{poll_relay_direction, RelayBuf, RelayDirection, RelayPhase, RELAY_BUF};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const THROUGHPUT_CHUNKS: usize = 256;

#[derive(Debug)]
enum ReadStep {
    Pending,
    Data(Vec<u8>),
    Eof,
}

struct ScriptedReader {
    steps: VecDeque<ReadStep>,
}

impl ScriptedReader {
    fn new(steps: impl IntoIterator<Item = ReadStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
        }
    }
}

impl AsyncRead for ScriptedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.steps.pop_front() {
            Some(ReadStep::Pending) | None => Poll::Pending,
            Some(ReadStep::Data(data)) => {
                assert!(data.len() <= buf.remaining());
                buf.put_slice(&data);
                Poll::Ready(Ok(()))
            }
            Some(ReadStep::Eof) => Poll::Ready(Ok(())),
        }
    }
}

#[derive(Clone, Copy)]
enum WriteStep {
    Pending,
    Limit(usize),
    All,
}

#[derive(Clone, Copy)]
enum ControlStep {
    Pending,
    Ready,
}

#[derive(Default)]
struct ScriptedWriter {
    writes: VecDeque<WriteStep>,
    flushes: VecDeque<ControlStep>,
    shutdowns: VecDeque<ControlStep>,
    output: Vec<u8>,
}

impl AsyncWrite for ScriptedWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.writes.pop_front().unwrap_or(WriteStep::All) {
            WriteStep::Pending => Poll::Pending,
            WriteStep::Limit(limit) => {
                let n = limit.min(buf.len());
                self.output.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }
            WriteStep::All => {
                self.output.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flushes.pop_front().unwrap_or(ControlStep::Ready) {
            ControlStep::Pending => Poll::Pending,
            ControlStep::Ready => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.shutdowns.pop_front().unwrap_or(ControlStep::Ready) {
            ControlStep::Pending => Poll::Pending,
            ControlStep::Ready => Poll::Ready(Ok(())),
        }
    }
}

fn poll_once<R, W>(
    reader: &mut R,
    writer: &mut W,
    dir: &mut RelayDirection,
) -> Poll<io::Result<u64>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut cx = Context::from_waker(Waker::noop());
    poll_relay_direction("test", reader, writer, dir, &mut cx)
}

#[test]
fn relay_buffers_are_lazy_preserved_during_partial_writes_and_reused_safely() {
    let idle = (0..512).map(|_| RelayDirection::new()).collect::<Vec<_>>();
    assert!(idle.iter().all(|dir| dir.buf.is_none()));
    assert!(idle
        .iter()
        .all(|dir| matches!(dir.phase, RelayPhase::Reading)));
    drop(idle);

    let mut dir = RelayDirection::new();
    let mut reader = ScriptedReader::new([ReadStep::Pending]);
    let mut writer = ScriptedWriter::default();
    assert!(poll_once(&mut reader, &mut writer, &mut dir).is_pending());
    assert!(dir.buf.is_none(), "a pending read must not retain a buffer");

    let mut dir = RelayDirection::new();
    let mut reader =
        ScriptedReader::new([ReadStep::Data(b"flush pending".to_vec()), ReadStep::Pending]);
    let mut writer = ScriptedWriter {
        flushes: [ControlStep::Pending].into(),
        ..ScriptedWriter::default()
    };
    assert!(poll_once(&mut reader, &mut writer, &mut dir).is_pending());
    assert!(matches!(dir.phase, RelayPhase::Flushing));
    assert!(
        dir.buf.is_none(),
        "a pending flush must not retain a buffer"
    );

    let mut dir = RelayDirection::new();
    let mut reader = ScriptedReader::new([ReadStep::Eof]);
    let mut writer = ScriptedWriter {
        shutdowns: [ControlStep::Pending].into(),
        ..ScriptedWriter::default()
    };
    assert!(poll_once(&mut reader, &mut writer, &mut dir).is_pending());
    assert!(matches!(dir.phase, RelayPhase::ShuttingDown));
    assert!(
        dir.buf.is_none(),
        "a pending shutdown must not retain a buffer"
    );

    let payload = b"partial write contents";
    let mut dir = RelayDirection::new();
    let mut reader = ScriptedReader::new([ReadStep::Data(payload.to_vec()), ReadStep::Pending]);
    let mut writer = ScriptedWriter {
        writes: [WriteStep::Limit(5), WriteStep::Pending].into(),
        ..ScriptedWriter::default()
    };
    assert!(poll_once(&mut reader, &mut writer, &mut dir).is_pending());
    assert!(matches!(dir.phase, RelayPhase::Writing));
    assert_eq!(dir.filled, payload.len());
    assert_eq!(dir.written, 5);
    assert_eq!(&writer.output, &payload[..5]);
    assert_eq!(
        &dir.buf
            .as_ref()
            .expect("partial write retains its buffer")
            .0[..payload.len()],
        payload,
    );

    assert!(poll_once(&mut reader, &mut writer, &mut dir).is_pending());
    assert_eq!(writer.output, payload);
    assert!(
        dir.buf.is_none(),
        "after flush, a pending read releases the buffer"
    );

    let mut previous = RelayDirection::new();
    let mut previous_reader = ScriptedReader::new([ReadStep::Data(
        b"previous connection has a longer payload".to_vec(),
    )]);
    let mut previous_writer = ScriptedWriter {
        writes: [WriteStep::Limit(4), WriteStep::Pending].into(),
        ..ScriptedWriter::default()
    };
    assert!(poll_once(&mut previous_reader, &mut previous_writer, &mut previous).is_pending());
    assert!(previous.buf.is_some());
    drop(previous);

    let mut next = RelayDirection::new();
    assert!(next.buf.is_none());
    let mut next_reader = ScriptedReader::new([ReadStep::Data(b"new".to_vec()), ReadStep::Eof]);
    let mut next_writer = ScriptedWriter::default();
    assert!(matches!(
        poll_once(&mut next_reader, &mut next_writer, &mut next),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(next_writer.output, b"new");
    assert!(next.buf.is_none());
}

#[test]
#[ignore = "manual comparison of eager HEAD-style and lazy relay buffers; run with --ignored --nocapture"]
fn benchmark_relay_buffer_idle_memory_and_sustained_throughput() {
    const IDLE_DIRECTIONS: usize = 512;
    const SAMPLES: usize = 5;

    let started = Instant::now();
    let eager_idle = (0..IDLE_DIRECTIONS)
        .map(|_| RelayDirection {
            // FrpX 1.4.3 HEAD called RelayBuf::acquire from RelayDirection::new.
            buf: Some(RelayBuf::acquire()),
            filled: 0,
            written: 0,
            copied: 0,
            phase: RelayPhase::Reading,
        })
        .collect::<Vec<_>>();
    let eager_construct = started.elapsed();
    let eager_bytes = eager_idle
        .iter()
        .filter_map(|dir| dir.buf.as_ref())
        .map(|buf| buf.0.capacity())
        .sum::<usize>();

    let started = Instant::now();
    let lazy_idle = (0..IDLE_DIRECTIONS)
        .map(|_| RelayDirection::new())
        .collect::<Vec<_>>();
    let lazy_construct = started.elapsed();
    let lazy_bytes = lazy_idle
        .iter()
        .filter_map(|dir| dir.buf.as_ref())
        .map(|buf| buf.0.capacity())
        .sum::<usize>();
    assert_eq!(eager_bytes, IDLE_DIRECTIONS * RELAY_BUF);
    assert_eq!(lazy_bytes, 0);
    drop(eager_idle);
    drop(lazy_idle);

    let active_dirs = (0..IDLE_DIRECTIONS)
        .map(|_| RelayDirection {
            buf: Some(RelayBuf::acquire()),
            filled: RELAY_BUF,
            written: 0,
            copied: 0,
            phase: RelayPhase::Writing,
        })
        .collect::<Vec<_>>();
    let active_bytes = active_dirs
        .iter()
        .filter_map(|dir| dir.buf.as_ref())
        .map(|buf| buf.0.capacity())
        .sum::<usize>();
    assert_eq!(active_bytes, IDLE_DIRECTIONS * RELAY_BUF);
    drop(active_dirs);

    let eager_rate = median_mib_per_second(SAMPLES, || throughput_sample(true));
    let lazy_rate = median_mib_per_second(SAMPLES, || throughput_sample(false));

    println!("directions | eager HEAD payload buffers | lazy optimized payload buffers");
    println!(
        "512 idle  | {eager_bytes} bytes ({eager_mib} MiB) | {lazy_bytes} bytes",
        eager_mib = eager_bytes / (1024 * 1024)
    );
    println!(
        "512 active| {active_bytes} bytes ({active_mib} MiB) | {active_bytes} bytes (same live-buffer workload)",
        active_mib = active_bytes / (1024 * 1024)
    );
    println!(
        "construction time for 512 idle directions: eager={eager_construct:?}, lazy={lazy_construct:?}"
    );
    println!(
        "sustained in-memory relay throughput (256 × {RELAY_BUF}-byte chunks, median of {SAMPLES}): eager={eager_rate:.1} MiB/s, lazy={lazy_rate:.1} MiB/s"
    );
}
fn throughput_sample(eager: bool) -> f64 {
    let chunks = (0..THROUGHPUT_CHUNKS)
        .map(|i| ReadStep::Data(vec![i as u8; RELAY_BUF]))
        .chain(std::iter::once(ReadStep::Eof))
        .collect::<VecDeque<_>>();
    let mut reader = ScriptedReader { steps: chunks };
    let mut writer = ScriptedWriter {
        output: Vec::with_capacity(THROUGHPUT_CHUNKS * RELAY_BUF),
        ..ScriptedWriter::default()
    };
    let mut dir = RelayDirection::new();
    if eager {
        // The old constructor eagerly acquired its buffer before the first read.
        dir.buf = Some(RelayBuf::acquire());
    }

    let mut cx = Context::from_waker(Waker::noop());
    let started = Instant::now();
    let result = poll_relay_direction("bench", &mut reader, &mut writer, &mut dir, &mut cx);
    let elapsed = started.elapsed().as_secs_f64();
    assert!(
        matches!(result, Poll::Ready(Ok(bytes)) if bytes == (THROUGHPUT_CHUNKS * RELAY_BUF) as u64)
    );
    assert_eq!(writer.output.len(), THROUGHPUT_CHUNKS * RELAY_BUF);
    THROUGHPUT_CHUNKS as f64 * RELAY_BUF as f64 / (1024.0 * 1024.0) / elapsed
}

fn median_mib_per_second(samples: usize, mut sample: impl FnMut() -> f64) -> f64 {
    let mut rates = (0..samples).map(|_| sample()).collect::<Vec<_>>();
    rates.sort_by(f64::total_cmp);
    rates[samples / 2]
}
