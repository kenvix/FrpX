#!/usr/bin/env python3
"""Exercise FrpX report handling on Linux using only local TCP and Unix sockets."""

import argparse
import contextlib
import hmac
import ipaddress
import mmap
import os
from pathlib import Path
import queue
import socket
import struct
import subprocess
import tempfile
import threading
import time


def free_port(address):
    with socket.socket() as sock:
        sock.bind((address, 0))
        return sock.getsockname()[1]


def receive_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("connection closed")
        data.extend(part)
    return bytes(data)


def request(path, line, key):
    message = (line + "\n").encode()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect(str(path))
        challenge = receive_exact(sock, 32)
        tag = hmac.digest(key, challenge + message, "sha256")
        sock.sendall(tag + message)
        reply_tag = receive_exact(sock, 32)
        reply = bytearray()
        while not reply.endswith(b"\n"):
            data = sock.recv(192)
            if not data:
                raise ConnectionError("reply closed")
            reply.extend(data)
        expected = hmac.digest(key, challenge + tag + reply, "sha256")
        assert hmac.compare_digest(reply_tag, expected), "invalid response authentication"
        return reply.decode().strip()


def rejected_key(path, key):
    try:
        request(path, "BAN 192.0.2.2", key)
    except ConnectionError:
        return True
    return False


def wait_for(check, processes, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for process in processes:
            if process.poll() is not None:
                raise RuntimeError(f"process exited with {process.returncode}")
        try:
            result = check()
            if result:
                return result
        except (OSError, TimeoutError):
            pass
        time.sleep(0.1)
    raise TimeoutError("condition did not become true")


def create_table(path):
    heads, rows, capacity = 262228, 4456536, 32
    with path.open("xb") as f:
        f.truncate(rows + (capacity + 4097) * 32 + (capacity + 1) * 32)
        f.seek(0)
        f.write(struct.pack("<Q", 0x48504F540006))
        f.seek(52)
        f.write(struct.pack("<I", capacity))
    return heads, rows


def insert_table(path, ip):
    heads, rows = 262228, 4456536
    key = ipaddress.ip_address(ip).packed
    if len(key) == 4:
        key = b"\0" * 10 + b"\xff\xff" + key
    a, b = struct.unpack("<QQ", key)
    mask = (1 << 64) - 1
    value = a ^ ((b * 0x9E3779B97F4A7C15) & mask)
    value = ((value ^ (value >> 32)) * 0xD6E8FEB86659FD93) & mask
    bucket = (value ^ (value >> 32)) & ((1 << 20) - 1)
    with path.open("r+b") as f, mmap.mmap(f.fileno(), 0) as table:
        struct.pack_into("<I", table, 48, 1)
        row = bytearray(32)
        row[:16] = key
        struct.pack_into("<I", row, 24, 1)
        table[rows + 32:rows + 64] = row
        struct.pack_into("<I", table, heads + bucket * 4, 1)
        struct.pack_into("<I", table, 48, 2)


class Backend:
    def __init__(self, report_socket, key):
        self.key = key
        self.report_socket = report_socket
        self.results = queue.Queue()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.listener.settimeout(0.2)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try:
                conn, peer = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn, peer), daemon=True).start()

    def handle(self, conn, peer):
        with conn:
            try:
                conn.settimeout(3)
                data = conn.recv(1)
                if not data:
                    return
                local = conn.getsockname()
                reply = request(self.report_socket, f"LOOKUP {peer[0]} {peer[1]} {local[0]} {local[1]}", self.key)
                self.results.put(reply)
                conn.sendall(data)
            except OSError:
                return

    def close(self):
        self.stop.set()
        self.listener.close()
        self.thread.join(timeout=1)


def exchange(ip, port, backend):
    with socket.create_connection((ip, port), timeout=2) as conn:
        source = conn.getsockname()
        conn.settimeout(2)
        conn.sendall(b"x")
        if conn.recv(1) != b"x":
            raise OSError("forwarding closed")
        reply = backend.results.get(timeout=2)
        assert reply == f"OK {source[0]} {source[1]}", (reply, source)
        return source


def denied(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.5) as conn:
            conn.settimeout(0.5)
            conn.sendall(b"x")
            return conn.recv(1) == b""
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return True
    except (TimeoutError, OSError):
        return False


def run_mode(args, root, shared, wrong_report=False, real_hp=False):
    root.mkdir()
    report_socket = root / "ban.sock"
    hp_socket = root / "hp.sock"
    table = root / "table"
    control = free_port("127.0.0.1")
    secondary_port = free_port(args.ip)
    primary_port = free_port(args.ip)
    while primary_port == secondary_port:
        primary_port = free_port(args.ip)
    local_key = b"L" * 32
    report_key = b"R" * 32
    local_key_file = root / "local.key"
    report_key_file = root / "report.key"
    local_key_file.write_bytes(local_key + b"\n")
    report_key_file.write_bytes(report_key + b"\n")
    os.chmod(local_key_file, 0o600)
    os.chmod(report_key_file, 0o600)
    client_report_file = report_key_file
    if wrong_report:
        client_report_file = root / "wrong-report.key"
        client_report_file.write_bytes(b"X" * 32)
        os.chmod(client_report_file, 0o600)
    backend = Backend(report_socket, local_key)
    processes = []
    sink = None
    try:
        with contextlib.ExitStack() as stack:
            if real_hp:
                hp_env = dict(os.environ, HP_TABLE=str(table), HP_DB=str(root / "bans.db"),
                              HP_CAP="64", HP_REPORT_SOCKET=str(hp_socket))
                hp_env.pop("NOTIFY_SOCKET", None)
                subprocess.run([args.honeypotctl, "init"], env=hp_env, check=True,
                               stdout=subprocess.DEVNULL)
                hp_log = stack.enter_context((root / "honeypot.log").open("xb"))
                processes.append(subprocess.Popen([args.honeypotctl, "serve"], env=hp_env,
                                                  stdout=hp_log, stderr=subprocess.STDOUT))
                wait_for(lambda: hp_socket.exists(), processes)
            elif shared:
                create_table(table)
                sink = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
                sink.bind(str(hp_socket))
                sink.settimeout(3)
            server_cfg = root / "server.toml"
            client_cfg = root / "client.toml"
            server_cfg.write_text(
                f'bind_addr = "127.0.0.1"\nproxy_bind_addr = "{args.ip}"\n'
                f'bind_port = {control}\ntoken = "local-report-test"\n'
                + (f'honeypotEnabled = true\nhoneypotTable = "{table}"\n' if shared else ""),
                encoding="utf-8",
            )
            client_cfg.write_text(
                f'server_addr = "127.0.0.1"\nserver_port = {control}\ntoken = "local-report-test"\n'
                f'[[proxies]]\nname = "primary"\ntype = "tcp"\nlocal_addr = "127.0.0.1:{backend.port}"\nremote_port = {primary_port}\n'
                f'[[proxies]]\nname = "secondary"\ntype = "tcp"\nlocal_addr = "127.0.0.1:{backend.port}"\nremote_port = {secondary_port}\n',
                encoding="utf-8",
            )
            server_env = dict(os.environ)
            server_env.pop("FRPX_LOCAL_KEY_FILE", None)
            server_env["FRPX_REPORT_KEY_FILE"] = str(report_key_file)
            server_env.pop("FRPX_HP_SOCKET", None)
            if shared:
                server_env["FRPX_HP_SOCKET"] = str(hp_socket)
            client_env = dict(os.environ, FRPX_BAN_SOCKET=str(report_socket),
                              FRPX_LOCAL_KEY_FILE=str(local_key_file),
                              FRPX_REPORT_KEY_FILE=str(client_report_file))
            for binary, config, env, log_name in (
                (args.server, server_cfg, server_env, "server.log"),
                (args.client, client_cfg, client_env, "client.log"),
            ):
                log = stack.enter_context((root / log_name).open("xb"))
                processes.append(subprocess.Popen([binary, "-c", str(config)], env=env, stdout=log, stderr=subprocess.STDOUT))
                if log_name == "server.log":
                    def ready():
                        with socket.create_connection(("127.0.0.1", control), timeout=0.3):
                            return True
                    wait_for(ready, processes)
            wait_for(lambda: report_socket.exists(), processes)
            source = wait_for(lambda: exchange(args.ip, secondary_port, backend), processes)
            assert source[0] == args.ip, source
            assert request(report_socket, "LOOKUP 127.0.0.1 1 127.0.0.1 2", local_key) == "UNKNOWN"
            assert request(report_socket, "BAN invalid", local_key) == "INVALID"
            assert rejected_key(report_socket, b"X" * 32)
            exchange(args.ip, secondary_port, backend)
            if wrong_report:
                assert request(report_socket, f"BAN {args.ip}", local_key) == "QUEUED"
                sink.settimeout(0.7)
                try:
                    payload = sink.recv(32)
                    raise AssertionError(f"wrong report key accepted: {payload!r}")
                except socket.timeout:
                    pass
                exchange(args.ip, secondary_port, backend)
                print("PASS wrong report key rejected")
                for process in reversed(processes):
                    process.terminate()
                    process.wait(timeout=5)
                processes.clear()
                return
            if real_hp:
                assert request(report_socket, "BAN 192.0.2.1", local_key) == "QUEUED"
                def blocked_in_honeypot(ip):
                    return subprocess.check_output([args.honeypotctl, "check", ip],
                                                   env=hp_env, text=True).strip() == "1"
                wait_for(lambda: blocked_in_honeypot("192.0.2.1"), processes, 8)
            if sink:
                assert request(report_socket, "BAN 192.0.2.1", local_key) == "QUEUED"
                payload = sink.recv(32)
                assert payload == ipaddress.IPv6Address("::ffff:192.0.2.1").packed, payload
            source = exchange(args.ip, primary_port, backend)
            assert request(report_socket, f"BAN {args.ip}", local_key) == "QUEUED"
            if sink:
                payload = sink.recv(32)
                expected = ipaddress.IPv6Address("::ffff:" + args.ip).packed
                assert payload == expected, (payload, expected)
                exchange(args.ip, primary_port, backend)
                insert_table(table, args.ip)
            if real_hp:
                wait_for(lambda: blocked_in_honeypot(args.ip), processes, 8)
            wait_for(lambda: denied(args.ip, primary_port), processes, 8)
            assert denied(args.ip, secondary_port)
            mode = "real HoneyPot" if real_hp else ("shared table" if shared else "local ban")
            print(f"PASS {mode}: forwarding, authenticated lookup, rejected key and ban")
            for process in reversed(processes):
                process.terminate()
                process.wait(timeout=5)
            processes.clear()
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        backend.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", required=True)
    parser.add_argument("--server", required=True)
    parser.add_argument("--ip", required=True, help="local non-loopback IPv4 address")
    parser.add_argument("--honeypotctl", help="optional path to the real honeypotctl executable")
    args = parser.parse_args()
    address = ipaddress.IPv4Address(args.ip)
    if address.is_loopback or address.is_unspecified or address.is_multicast:
        parser.error("--ip must be a local non-loopback unicast IPv4 address")
    root = Path(tempfile.mkdtemp(prefix="frpx-reports-"))
    print(f"Test files: {root}", flush=True)
    run_mode(args, root / "local", False)
    run_mode(args, root / "shared", True)
    run_mode(args, root / "wrong-report", True, wrong_report=True)
    if args.honeypotctl:
        run_mode(args, root / "real-honeypot", True, real_hp=True)


if __name__ == "__main__":
    main()
