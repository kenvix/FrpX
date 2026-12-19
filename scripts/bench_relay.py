#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Loopback TCP relay throughput benchmark (nfrp, optionally against official frp).

Measures one TCP proxy end to end on 127.0.0.1:

    Python peer <-> remote_port (frps) <-> work connection <-> frpc <-> Python backend

The backend is a plain sink (``--direction up``) or source (``--direction down``)
running in this process; the Python peer sends or receives ``--mib`` MiB through
the proxy.  The timer covers bytes on the wire only: process startup, login, the
port-readiness probes and the RSS baseline are all excluded.

Defaults match the normal TCP-proxy path: frp wire protocol v1, tcpMux enabled,
transport TLS enabled (the client defaults to ``tls_enable=true``), no data-plane
encryption/compression.  ``--no-tls`` disables transport TLS (needed to reach the
Linux io_uring fast path, which only accepts bare TcpStreams); ``--encrypt`` turns
on the data-plane AES-128-CFB layer (``useEncryption``), ``--compress`` turns on
Snappy, and ``--no-tcp-mux`` disables yamux.  Those are the knobs the round-11
opt-level profile measurements care about.

Both Windows and Linux are supported (stdlib Python only).  ``--rss`` additionally
samples the server's VmRSS while the transfer runs, but is Linux-only
(``/proc/<pid>/status``); on other platforms it prints a warning and is skipped.

This is a loopback probe, not a WAN guarantee and not a CI gate: absolute numbers
depend on CPU count, OS, Python, and whether tcpMux/encryption are on.  Always
quote the host and the options with a result.  For stable comparisons pin the
same host, binaries, options and repeat count; the median is more useful than a
single run.

Usage:
    # nfrp only (nfrp-server / nfrp-client in the directory)
    python3 scripts/bench_relay.py --nfrp-bin-dir target/release

    # nfrp vs official frps + frpc on the same host
    python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
        --official-bin-dir /opt/frp_0.72.1_linux_amd64

    # Compare a release-profile change on the encrypted path
    python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
        --encrypt --mib 256 --repeat 3 --json bench-encrypt.json

    # Active-transfer server RSS (Linux), 10 concurrent streams
    python3 scripts/bench_relay.py --nfrp-bin-dir target/release \
        --streams 10 --mib 32 --rss

Exit codes: 0 success / 2 platform, argument or binary problem / 3 runtime failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "bench-relay-token"
MIB = 1024 * 1024
CHUNK_SIZE = 64 * 1024
SETTLE_SECONDS = 0.3
# Fixed pseudo-random payload: incompressible, and identical across trials.
PAYLOAD = random.Random(0x4E465250).randbytes(CHUNK_SIZE)


# ---------------------------------------------------------------------------
# paths, ports, processes
# ---------------------------------------------------------------------------
@dataclass
class Impl:
    name: str
    server: Path
    client: Path
    official: bool


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


class Proc:
    def __init__(self, args: list, log: Path):
        log.parent.mkdir(parents=True, exist_ok=True)
        self.log = log
        self.fh = open(log, "wb")
        self.p = subprocess.Popen(
            [str(a) for a in args],
            stdin=subprocess.DEVNULL,
            stdout=self.fh,
            stderr=subprocess.STDOUT,
        )

    def stop(self) -> None:
        try:
            self.p.terminate()
            self.p.wait(timeout=8)
        except Exception:  # noqa: BLE001
            try:
                self.p.kill()
                self.p.wait(timeout=5)
            except Exception:  # noqa: BLE001
                pass
        try:
            self.fh.close()
        except Exception:  # noqa: BLE001
            pass

    def text(self) -> str:
        try:
            self.fh.flush()
        except Exception:  # noqa: BLE001
            pass
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return ""


def resolve_pair(bin_dir: Path, official: bool, label: str) -> tuple[Path, Path]:
    ext = ".exe" if os.name == "nt" else ""
    if official:
        server, client = bin_dir / f"frps{ext}", bin_dir / f"frpc{ext}"
        if not (server.is_file() and client.is_file()):
            raise ValueError(f"{label} 目录里找不到 frps{ext} / frpc{ext}：{bin_dir}")
        return server, client
    for server_name, client_name in (("nfrp-server", "nfrp-client"), ("frps", "frpc")):
        server = bin_dir / f"{server_name}{ext}"
        client = bin_dir / f"{client_name}{ext}"
        if server.is_file() and client.is_file():
            return server, client
    raise ValueError(
        f"目录里找不到 nfrp-server/nfrp-client（或 frps/frpc）：{bin_dir}"
    )


# ---------------------------------------------------------------------------
# configs
# ---------------------------------------------------------------------------
def write_server_config(path: Path, bind_port: int, official: bool, tcp_mux: bool) -> None:
    if official:
        lines = [
            'bindAddr = "127.0.0.1"',
            f"bindPort = {bind_port}",
            'auth.method = "token"',
            f'auth.token = "{TOKEN}"',
            'log.level = "warn"',
            'log.to = "console"',
        ]
        if not tcp_mux:
            lines.append("transport.tcpMux = false")
    else:
        lines = [
            'bind_addr = "127.0.0.1"',
            f"bind_port = {bind_port}",
            f'token = "{TOKEN}"',
            'log_level = "warn"',
        ]
        if not tcp_mux:
            lines.append("tcp_mux = false")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def write_client_config(
    path: Path,
    bind_port: int,
    backend_port: int,
    remote_port: int,
    official: bool,
    tcp_mux: bool,
    tls: bool,
    encrypt: bool,
    compress: bool,
) -> None:
    if official:
        lines = [
            'serverAddr = "127.0.0.1"',
            f"serverPort = {bind_port}",
            'auth.method = "token"',
            f'auth.token = "{TOKEN}"',
            'log.level = "warn"',
            "loginFailExit = true",
        ]
        if not tls:
            lines.append("transport.tls.enable = false")
        if not tcp_mux:
            lines += ["", "[transport]", "tcpMux = false"]
        lines += [
            "",
            "[[proxies]]",
            'name = "bench-tcp"',
            'type = "tcp"',
            'localIP = "127.0.0.1"',
            f"localPort = {backend_port}",
            f"remotePort = {remote_port}",
        ]
        if encrypt or compress:
            lines += ["", "[proxies.transport]"]
            if encrypt:
                lines.append("useEncryption = true")
            if compress:
                lines.append("useCompression = true")
    else:
        lines = [
            'server_addr = "127.0.0.1"',
            f"server_port = {bind_port}",
            f'token = "{TOKEN}"',
            "login_fail_exit = true",
            'log_level = "warn"',
        ]
        if not tls:
            lines.append("tls_enable = false")
        if not tcp_mux:
            lines.append("tcp_mux = false")
        lines += [
            "",
            "[[proxies]]",
            'name = "bench-tcp"',
            'type = "tcp"',
            'local_ip = "127.0.0.1"',
            f"local_port = {backend_port}",
            f"remote_port = {remote_port}",
        ]
        if encrypt or compress:
            # FrpX's normalizer expects the official camelCase keys inside
            # [proxies.transport]; it hoists them to the flat proxy fields.
            lines += ["", "[proxies.transport]"]
            if encrypt:
                lines.append("useEncryption = true")
            if compress:
                lines.append("useCompression = true")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


# ---------------------------------------------------------------------------
# traffic backend
# ---------------------------------------------------------------------------
def start_backend(
    direction: str, expected: int, start_event: threading.Event
) -> tuple[int, socket.socket, list[str]]:
    """Accept proxy connections.

    up   : drain ``expected`` bytes, then send a one-byte ack.
    down : wait for start_event, then send ``expected`` bytes.

    Readiness probes (bare connect+close) also hit this backend; their errors
    are expected and are only recorded for debugging.
    """
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    errors: list[str] = []

    def handle(conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if direction == "up":
                left = expected
                while left:
                    data = conn.recv(min(CHUNK_SIZE, left))
                    if not data:
                        raise RuntimeError(f"backend EOF with {left} bytes left")
                    left -= len(data)
                conn.sendall(b"K")
            else:
                start_event.wait(timeout=120)
                left = expected
                while left:
                    n = min(CHUNK_SIZE, left)
                    conn.sendall(PAYLOAD if n == CHUNK_SIZE else PAYLOAD[:n])
                    left -= n
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        except Exception as e:  # noqa: BLE001
            errors.append(f"{type(e).__name__}: {e}")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def loop() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port, srv, errors


def client_worker(
    index: int,
    remote_port: int,
    direction: str,
    expected: int,
    timeout: float,
    ready: threading.Barrier,
    start_event: threading.Event,
    errors: list[str | None],
) -> None:
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", remote_port), timeout=10)
        sock.settimeout(timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ready.wait(timeout=20)
        start_event.wait(timeout=20)
        if direction == "up":
            left = expected
            while left:
                n = min(CHUNK_SIZE, left)
                sock.sendall(PAYLOAD if n == CHUNK_SIZE else PAYLOAD[:n])
                left -= n
            # No SHUT_WR: official frp closes both directions on a half-close, so
            # wait for the backend's ack while the connection is still open.
            ack = sock.recv(1)
            if ack != b"K":
                raise RuntimeError(f"backend ack missing (got {ack!r})")
        else:
            got = 0
            while got < expected:
                data = sock.recv(CHUNK_SIZE)
                if not data:
                    break
                got += len(data)
            if got != expected:
                raise RuntimeError(f"short read: {got}/{expected} bytes")
    except Exception as e:  # noqa: BLE001
        errors[index] = f"{type(e).__name__}: {e}"
        try:
            ready.abort()
        except Exception:  # noqa: BLE001
            pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# optional RSS sampling (Linux)
# ---------------------------------------------------------------------------
def read_vmrss(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


class RssSampler:
    def __init__(self, pid: int, interval: float = 0.025):
        self.pid = pid
        self.interval = interval
        self.samples: list[int] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            sample = read_vmrss(self.pid)
            if sample is not None:
                self.samples.append(sample)
            self._stop.wait(self.interval)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)

    def summary(self) -> dict[str, int | None]:
        return {
            "peak_kib": max(self.samples) if self.samples else None,
            "last_kib": self.samples[-1] if self.samples else None,
            "samples": len(self.samples),
        }


# ---------------------------------------------------------------------------
# one trial
# ---------------------------------------------------------------------------
def run_trial(
    impl: Impl,
    args: argparse.Namespace,
    work: Path,
    tag: str,
    want_rss: bool,
) -> dict:
    expected = args.mib * MIB
    direction = args.direction
    start_event = threading.Event()
    backend_port, backend_sock, backend_errors = start_backend(
        direction, expected, start_event
    )
    bind_port = free_port()
    remote_port = free_port()
    d = work / tag
    d.mkdir(parents=True, exist_ok=True)
    write_server_config(
        d / "frps.toml", bind_port, impl.official, tcp_mux=not args.no_tcp_mux
    )
    write_client_config(
        d / "frpc.toml",
        bind_port,
        backend_port,
        remote_port,
        impl.official,
        tcp_mux=not args.no_tcp_mux,
        tls=not args.no_tls,
        encrypt=args.encrypt,
        compress=args.compress,
    )
    server = Proc([impl.server, "-c", d / "frps.toml"], d / "frps.log")
    client = None
    sampler = None
    idle_rss = None
    try:
        if not wait_port(bind_port, 20):
            raise RuntimeError(
                "server did not listen on bind_port="
                f"{bind_port} ({impl.server})\n" + server.text()[-2000:]
            )
        client = Proc([impl.client, "-c", d / "frpc.toml"], d / "frpc.log")
        if not wait_port(remote_port, 30):
            raise RuntimeError(
                f"proxy port {remote_port} not ready ({impl.client})\n"
                + client.text()[-2000:]
            )
        time.sleep(SETTLE_SECONDS)

        if want_rss:
            idle_rss = read_vmrss(server.p.pid)
            sampler = RssSampler(server.p.pid)
            sampler.start()

        ready = threading.Barrier(args.streams + 1)
        worker_errors: list[str | None] = [None] * args.streams
        workers = []
        for i in range(args.streams):
            t = threading.Thread(
                target=client_worker,
                args=(
                    i,
                    remote_port,
                    direction,
                    expected,
                    args.timeout,
                    ready,
                    start_event,
                    worker_errors,
                ),
                daemon=True,
            )
            t.start()
            workers.append(t)

        try:
            ready.wait(timeout=25)
        except threading.BrokenBarrierError:
            start_event.set()
            raise RuntimeError(
                "stream setup failed: "
                + "; ".join(e for e in worker_errors if e)
            )

        t0 = time.perf_counter()
        start_event.set()
        for t in workers:
            t.join(timeout=args.timeout + 5)
        dt = time.perf_counter() - t0

        alive = [t for t in workers if t.is_alive()]
        if alive:
            raise RuntimeError(f"{len(alive)} stream(s) timed out after {args.timeout}s")
        failed = [e for e in worker_errors if e]
        if failed:
            raise RuntimeError("; ".join(failed))

        total = expected * args.streams
        result = {
            "impl": impl.name,
            "seconds": round(dt, 4),
            "bytes": total,
            "mibps": round(total / dt / MIB, 2),
            "direction": direction,
            "streams": args.streams,
            "encrypt": args.encrypt,
            "compress": args.compress,
            "tcp_mux": not args.no_tcp_mux,
            "tls": not args.no_tls,
        }
        if sampler is not None:
            rss = sampler.summary()
            result["server_rss_idle_kib"] = idle_rss
            result["server_rss_peak_kib"] = rss["peak_kib"]
            result["server_rss_samples"] = rss["samples"]
        if backend_errors:
            result["backend_probe_errors"] = len(backend_errors)
        return result
    finally:
        if sampler is not None:
            sampler.stop()
        if client is not None:
            client.stop()
        server.stop()
        try:
            backend_sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(
        description="Loopback TCP relay throughput benchmark (nfrp vs official frp)"
    )
    ap.add_argument("--nfrp-bin-dir", required=True,
                    help="directory containing nfrp-server/nfrp-client (or frps/frpc)")
    ap.add_argument("--official-bin-dir",
                    help="optional directory containing official frps/frpc for comparison")
    ap.add_argument("--mib", type=int, default=256,
                    help="MiB transferred per stream per direction (default 256)")
    ap.add_argument("--repeat", type=int, default=3,
                    help="measured repeats per implementation (default 3)")
    ap.add_argument("--warmup", type=int, default=1,
                    help="unrecorded warm-up trials per implementation (default 1)")
    ap.add_argument("--streams", type=int, default=1,
                    help="concurrent proxy connections (default 1)")
    ap.add_argument("--direction", choices=["up", "down"], default="up",
                    help="up = local peer -> backend; down = backend -> local peer")
    ap.add_argument("--encrypt", action="store_true",
                    help="enable the AES-128-CFB data-plane encryption layer")
    ap.add_argument("--compress", action="store_true",
                    help="enable Snappy data-plane compression")
    ap.add_argument("--no-tcp-mux", action="store_true",
                    help="disable yamux (tcpMux=false on both ends)")
    ap.add_argument("--no-tls", action="store_true",
                    help="disable transport TLS (tls_enable=false; required for bare-TcpStream io_uring)")
    ap.add_argument("--rss", action="store_true",
                    help="Linux only: sample the server's VmRSS during transfer")
    ap.add_argument("--timeout", type=float, default=120.0,
                    help="per-trial transfer timeout in seconds (default 120)")
    ap.add_argument("--json", type=Path, help="also write raw results as JSON")
    ap.add_argument("--keep", action="store_true",
                    help="keep the temporary work directory with logs and configs")
    args = ap.parse_args()

    if args.mib <= 0 or args.repeat < 1 or args.warmup < 0 or args.streams < 1:
        print("--mib/--repeat/--streams 必须 >= 1，--warmup 必须 >= 0", file=sys.stderr)
        return 2
    if args.timeout <= 0:
        print("--timeout 必须 > 0", file=sys.stderr)
        return 2

    try:
        nfrp_server, nfrp_client = resolve_pair(
            Path(args.nfrp_bin_dir), official=False, label="--nfrp-bin-dir"
        )
        impls = [
            Impl("nfrp", nfrp_server, nfrp_client, official=False),
        ]
        if args.official_bin_dir:
            official_server, official_client = resolve_pair(
                Path(args.official_bin_dir), official=True, label="--official-bin-dir"
            )
            impls.append(
                Impl("official", official_server, official_client, official=True)
            )
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2

    want_rss = args.rss
    if want_rss and not sys.platform.startswith("linux"):
        print("注意：--rss 仅支持 Linux（/proc/<pid>/status），本平台跳过 RSS 采样",
              file=sys.stderr)
        want_rss = False

    work = Path(tempfile.mkdtemp(prefix="nfrp-bench-relay-"))
    host = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
    }
    try:
        commit = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
    except Exception:  # noqa: BLE001
        commit = ""

    print(f"nfrp 服务端：{nfrp_server} ({nfrp_server.stat().st_size} B)")
    print(f"nfrp 客户端：{nfrp_client} ({nfrp_client.stat().st_size} B)")
    if len(impls) > 1:
        print(f"官方服务端：{impls[1].server} ({impls[1].server.stat().st_size} B)")
        print(f"官方客户端：{impls[1].client} ({impls[1].client.stat().st_size} B)")
    print(f"主机：{host['platform']} / {host['machine']} / {host['cpu_count']} logical CPUs"
          f" / Python {host['python']}")
    print(f"选项：direction={args.direction} streams={args.streams} mib={args.mib} "
          f"encrypt={args.encrypt} compress={args.compress} "
          f"tcp_mux={not args.no_tcp_mux} rss={want_rss}")
    print(f"重复：warmup {args.warmup} + measured {args.repeat}；工作目录：{work}\n")

    trial_results: dict[str, list[dict]] = {impl.name: [] for impl in impls}
    try:
        # Warm-up (unrecorded).  Alternate implementation order each round so
        # slow drift does not systematically favour one side.
        for w in range(args.warmup):
            order = impls if w % 2 == 0 else list(reversed(impls))
            for impl in order:
                run_trial(impl, args, work, f"{impl.name}-warmup-{w}", want_rss)
            print(f"warm-up {w + 1}/{args.warmup} 完成", flush=True)

        for r in range(args.repeat):
            order = impls if r % 2 == 0 else list(reversed(impls))
            for impl in order:
                res = run_trial(impl, args, work, f"{impl.name}-run-{r}", want_rss)
                trial_results[impl.name].append(res)
                extra = ""
                if "server_rss_peak_kib" in res:
                    extra = f"  rss_peak={res['server_rss_peak_kib']} KiB"
                print(
                    f"[{impl.name}] run {r + 1}/{args.repeat}: "
                    f"{res['bytes'] / MIB:.1f} MiB in {res['seconds']:.3f}s "
                    f"= {res['mibps']:.1f} MiB/s{extra}",
                    flush=True,
                )
    except Exception as e:  # noqa: BLE001
        print(f"\n失败：{e}", file=sys.stderr)
        traceback.print_exc()
        if args.keep:
            print(f"日志保留在：{work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
        return 3

    summary: dict[str, dict] = {}
    for impl in impls:
        runs = trial_results[impl.name]
        values = [r["mibps"] for r in runs]
        item = {
            "runs_mibps": values,
            "median_mibps": round(statistics.median(values), 2),
            "min_mibps": min(values),
            "max_mibps": max(values),
        }
        if any("server_rss_peak_kib" in r for r in runs):
            peaks = [r["server_rss_peak_kib"] for r in runs if r.get("server_rss_peak_kib") is not None]
            idles = [r["server_rss_idle_kib"] for r in runs if r.get("server_rss_idle_kib") is not None]
            item["server_rss_peak_kib_max"] = max(peaks) if peaks else None
            item["server_rss_idle_kib_median"] = int(statistics.median(idles)) if idles else None
        summary[impl.name] = item

    print("\n## loopback TCP relay throughput\n")
    if want_rss:
        print("| impl | runs (MiB/s) | median MiB/s | min | max | server idle RSS (KiB) | server peak RSS (KiB) |")
        print("|---|---:|---:|---:|---:|---:|---:|")
    else:
        print("| impl | runs (MiB/s) | median MiB/s | min | max |")
        print("|---|---:|---:|---:|---:|")
    for impl in impls:
        item = summary[impl.name]
        runs = ", ".join(f"{v:.1f}" for v in item["runs_mibps"])
        if want_rss:
            print(
                f"| {impl.name} | {runs} | {item['median_mibps']:.2f} | "
                f"{item['min_mibps']:.2f} | {item['max_mibps']:.2f} | "
                f"{item.get('server_rss_idle_kib_median')} | "
                f"{item.get('server_rss_peak_kib_max')} |"
            )
        else:
            print(
                f"| {impl.name} | {runs} | {item['median_mibps']:.2f} | "
                f"{item['min_mibps']:.2f} | {item['max_mibps']:.2f} |"
            )
    if len(impls) == 2:
        ratio = summary["nfrp"]["median_mibps"] / summary["official"]["median_mibps"]
        print(f"\nnfrp / official median throughput ratio: {ratio:.2f}x")

    print(
        "\n口径：回环 TCP、Python 对端/后端、默认 v1 协议；耗时只算传输阶段，"
        "不含进程启动与登录。绝对数值随主机、CPU 数与选项变化，"
        "比较时请固定同一主机、同一二进制与同一选项。"
    )

    if args.json:
        payload = {
            "schema": 1,
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "git_commit": commit,
            "host": host,
            "argv": sys.argv,
            "options": {
                "mib": args.mib,
                "repeat": args.repeat,
                "warmup": args.warmup,
                "streams": args.streams,
                "direction": args.direction,
                "encrypt": args.encrypt,
                "compress": args.compress,
                "tcp_mux": not args.no_tcp_mux,
                "rss": want_rss,
                "timeout": args.timeout,
            },
            "binaries": {
                impl.name: {
                    "server": str(impl.server),
                    "server_size": impl.server.stat().st_size,
                    "server_sha256": sha256_file(impl.server),
                    "client": str(impl.client),
                    "client_size": impl.client.stat().st_size,
                    "client_sha256": sha256_file(impl.client),
                }
                for impl in impls
            },
            "trials": trial_results,
            "summary": summary,
        }
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"JSON 已写入：{args.json}")

    if args.keep:
        print(f"日志保留在：{work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        sys.exit(3)
