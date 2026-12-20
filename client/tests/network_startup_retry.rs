//! Round 32：首次登录**网络失败**不得退出进程，必须按退避持续重试。
//!
//! 用户要求："FRPC 因网络问题启动失败不要退出，每隔一段时间反复尝试一次"。
//! `client/tests/boot_retry.rs` 已经覆盖了「端口不可达」与「服务端明确拒绝」
//! 两条边界；本文件补齐**其它网络失败类别**，全部使用真实二进制 + 本地假
//! 服务端，且显式写 `login_fail_exit = true` —— 证明这些失败不触发
//! `loginFailExit` 退出，只有服务端明确拒绝才会走退出分支。
//!
//! 场景：
//! * 自定义 DNS 返回 NXDOMAIN（域名解析失败）；
//! * `proxyURL` 代理拒绝 CONNECT（502，且 `serverAddr` 故意写成不可解析域名，
//!   证明走代理时不会先在本地解析目标主机名）；
//! * TLS 握手收到垃圾（明文 HTTP 错误页）；
//! * Login 发出后、LoginResp 之前对端 EOF；
//! * 连上但从不回 LoginResp（`dialServerTimeout = 1` 秒 → 等待登录应答超时）；
//! * KCP/UDP 黑洞（UDP 端口被占用但无响应；`kcp` feature）；
//! * QUIC 黑洞（QUIC 握手超时；`quic` 始终编入客户端）；
//! * NLink 已发 preamble 后对端 EOF → 回退标准模式也 EOF（`nlink` feature）。
//!
//! 断言方式：轮询真实进程的日志，直到出现至少 [`MIN_ATTEMPTS`] 次「首次登录
//! 失败」且每次都排了下一次重连（1、2、4 秒退避；见 `startup_retry_delay`），
//! 再确认进程仍然存活、没有打印 `loginFailExit` 退出信息。所有等待都有
//! [`WAIT_LIMIT`] 上界；满足条件立即 kill 子进程，不等完整退避。
//!
//! 说明：`reconnect_interval = 1` 用于「登录成功过之后」的断线重连间隔
//! （以及 `login_fail_exit = false` 的明确拒绝重试）；**首次登录连不上**走
//! 的是 1、2、4、8、10、10… 秒的启动退避，与 `login_fail_exit` 文档一致。

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 工作区里真实构建出来的客户端二进制（Cargo 保证 build 先于测试）。
const BIN: &str = env!("CARGO_BIN_EXE_frpx-client");

/// 至少观察到 3 次登录失败（= 首次尝试 + 至少 2 次重试）。
const MIN_ATTEMPTS: usize = 3;

/// 单个用例等待重试日志的上界（有界，失败时不会无限挂住）。
/// 最慢的 QUIC 用例约 5 秒就能打印 3 次失败，30 秒给慢 CI / 高负载留足余量。
const WAIT_LIMIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// 临时目录 / 子进程
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "frpx-r32-startup-retry-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建测试临时目录");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 一个真实客户端进程；stdout / stderr 一起落到临时日志文件，供轮询断言。
struct Client {
    child: Child,
    log_path: PathBuf,
    dir: TempDir,
}

impl Client {
    fn spawn(dir: TempDir, config: &str) -> Self {
        let config_path = dir.path().join("frpc.toml");
        std::fs::write(&config_path, config).expect("写测试配置");
        let log_path = dir.path().join("client.log");
        let log_file = std::fs::File::create(&log_path).expect("创建日志文件");
        let stderr_file = log_file.try_clone().expect("复制日志文件句柄");

        let mut command = Command::new(BIN);
        command
            .arg("-c")
            .arg(&config_path)
            // 开发机 / CI 常全局设置代理；`proxyURL` 为空时客户端会按官方语义
            // 回落到 `http_proxy`，会把直连用例带到未知代理上。统一清掉。
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .stdin(Stdio::null())
            // 不用管道：日志文件不会被 4 KiB 管道缓冲写满而卡住客户端。
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr_file));
        let child = command.spawn().expect("启动 frpx-client");
        Self {
            child,
            log_path,
            dir,
        }
    }

    fn snapshot(&self) -> String {
        // 子进程可能正在写：读失败就当下一次轮询再读。
        std::fs::read(&self.log_path)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default()
    }

    fn try_exit(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().expect("try_wait")
    }

    fn kill_and_wait(&mut self) {
        if self.try_exit().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// 轮询到至少 [`MIN_ATTEMPTS`] 次失败且每次都已安排重连；期间任何提前
    /// 退出都立即失败。返回当时的完整日志。
    fn wait_for_attempts(&mut self, label: &str) -> String {
        let deadline = Instant::now() + WAIT_LIMIT;
        loop {
            let text = self.snapshot();
            if count_attempts(&text) >= MIN_ATTEMPTS
                && text.matches("秒后重连").count() >= MIN_ATTEMPTS
            {
                // 日志已显示重试，再多观察一小段时间，确认进程没有刚打印完
                // 就退出（例如跑到第 N 次失败才误走退出分支）。
                std::thread::sleep(Duration::from_millis(350));
                if let Some(status) = self.try_exit() {
                    panic!(
                        "{label}: 进程在打印 {} 次重试后仍退出了（{status}），\
                         网络错误不应退出。\n{}",
                        count_attempts(&text),
                        self.snapshot()
                    );
                }
                return self.snapshot();
            }
            if let Some(status) = self.try_exit() {
                panic!("{label}: 进程提前退出（{status}），网络错误不应导致退出。\n{text}");
            }
            if Instant::now() >= deadline {
                panic!(
                    "{label}: {WAIT_LIMIT:?} 内没有观察到 {MIN_ATTEMPTS} 次重试\
                     （实际 attempt={} 次）。\n{text}",
                    count_attempts(&text)
                );
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// 收尾：kill + wait，返回最终日志（临时目录随 `TempDir` 一起回收）。
    fn stop(mut self) -> String {
        self.kill_and_wait();
        self.snapshot()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // 断言失败 panic 时也不能留下后台客户端进程。
        self.kill_and_wait();
        let _ = self.dir.path();
    }
}

/// 日志里「首次登录失败 / 首次登录连续失败」的尝试次数计数（tracing 的
/// `attempt=N` 字段，每次失败恰好一条）。
fn count_attempts(text: &str) -> usize {
    text.matches("attempt=").count()
}

/// 生成测试配置：短登录阶段预算、`login_fail_exit = true`、`reconnect_interval = 1`。
fn client_config(server_addr: &str, port: u16, tls: bool, extra: &str) -> String {
    format!(
        "server_addr = \"{server_addr}\"\n\
         server_port = {port}\n\
         login_fail_exit = true\n\
         tls_enable = {tls}\n\
         tcp_mux = false\n\
         dial_server_timeout = 1\n\
         reconnect_interval = 1\n\
         log_level = \"info\"\n\
         {extra}"
    )
}

/// 单个网络失败场景的统一断言：进程不退出、至少 3 次失败 / 3 次重连日志、
/// 没走 `loginFailExit` 退出分支、且错误内容确实是预期类别。
fn run_retry_case(tag: &str, label: &str, config: &str, expected: &[&str]) -> String {
    let dir = TempDir::new(tag);
    let mut client = Client::spawn(dir, config);
    let text = client.wait_for_attempts(label);
    let final_text = client.stop();
    let all = format!("{text}\n{final_text}");

    let attempts = count_attempts(&all);
    assert!(
        attempts >= MIN_ATTEMPTS,
        "{label}: 应至少观察到 {MIN_ATTEMPTS} 次失败尝试，实际 {attempts}。\n{all}"
    );
    assert!(
        all.matches("秒后重连").count() >= MIN_ATTEMPTS,
        "{label}: 每次失败都应安排下一次重连。\n{all}"
    );
    assert!(
        !all.contains("loginFailExit") && !all.contains("不再重试"),
        "{label}: 网络失败不得走 loginFailExit 退出分支。\n{all}"
    );
    for needle in expected {
        assert!(
            all.contains(needle),
            "{label}: 日志中应包含 {needle:?}，证明命中的是预期失败类别。\n{all}"
        );
    }
    all
}

// ---------------------------------------------------------------------------
// 假服务端：TCP（EOF / TLS 垃圾 / 代理 502 / 只收不回）与 UDP（DNS NXDOMAIN）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum TcpBehavior {
    /// 读完客户端请求后直接关闭：模拟 LoginResp 前的 EOF / 连接重置。
    Eof,
    /// 对 TLS ClientHello 回一个明文 HTTP 错误页：模拟握手垃圾 / 中间设备。
    TlsGarbage,
    /// 读 CONNECT 请求后回 502：模拟 `proxyURL` 代理拒绝建隧道。
    Proxy502,
    /// 读完 Login 后一直不回包，直到客户端超时关闭：模拟 LoginResp 超时。
    Hold,
}

struct TcpFake {
    port: u16,
    accepted: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl TcpFake {
    fn start(behavior: TcpBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 假服务端");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("假服务端地址").port();
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));
        let stop_worker = stop.clone();
        let accepted_worker = accepted.clone();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_worker.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        accepted_worker.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                        match behavior {
                            TcpBehavior::Eof => {
                                // 读到首帧（Login / preamble）再关，确保失败发生在
                                // 登录前而不是拨号阶段。
                                let _ = stream.read(&mut buf);
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            TcpBehavior::TlsGarbage => {
                                let _ = stream.read(&mut buf);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
                                );
                                let _ = stream.flush();
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            TcpBehavior::Proxy502 => {
                                let _ = stream.read(&mut buf);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                                );
                                let _ = stream.flush();
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            TcpBehavior::Hold => {
                                // 把 Login 收掉；之后只读不回，直到客户端 1 秒超时
                                // 关闭连接（读到 0 / 错误）才处理下一个 accept。
                                let _ = stream.read(&mut buf);
                                loop {
                                    match stream.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(_) => {}
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                                            ) =>
                                        {
                                            if stop_worker.load(Ordering::SeqCst) {
                                                break;
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            accepted,
            stop,
            worker: Some(worker),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn accepted(&self) -> Arc<AtomicUsize> {
        self.accepted.clone()
    }
}

impl Drop for TcpFake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// 最小 UDP DNS 应答器：对每个查询回 NXDOMAIN（rcode=3，回显 question）。
struct FakeDns {
    port: u16,
    queries: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FakeDns {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind 假 DNS");
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set DNS read timeout");
        let port = socket.local_addr().expect("假 DNS 地址").port();
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let queries_worker = queries.clone();
        let stop_worker = stop.clone();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_worker.load(Ordering::SeqCst) {
                let (n, peer) = match socket.recv_from(&mut buf) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                if n < 12 {
                    continue;
                }
                // 头部：ID 原样回显；flags=0x8183（QR=1, RD=1, RA=1, rcode=3
                // NXDOMAIN）；QDCOUNT 沿用查询；AN/NS/AR = 0；回显整个 question。
                let mut reply = Vec::with_capacity(n);
                reply.extend_from_slice(&buf[0..2]);
                reply.extend_from_slice(&[0x81, 0x83]);
                reply.extend_from_slice(&buf[4..6]);
                reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                reply.extend_from_slice(&buf[12..n]);
                let _ = socket.send_to(&reply, peer);
                queries_worker.fetch_add(1, Ordering::SeqCst);
            }
        });
        Self {
            port,
            queries,
            stop,
            worker: Some(worker),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn queries(&self) -> Arc<AtomicUsize> {
        self.queries.clone()
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// 在退避期间反复调用 `GET /api/reload`（配置无变化）的测试辅助。
///
/// 控制连接没建立时 `webServer` 仍会起（启动顺序：webServer 先于重连循环），
/// 因此可以稳定地在退避窗口里打热重载；每次请求都读完整响应，只统计 HTTP 200。
struct ReloadSpammer {
    stop: Arc<AtomicBool>,
    ok: Arc<AtomicUsize>,
    worker: Option<JoinHandle<()>>,
}

impl ReloadSpammer {
    fn start(port: u16) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let ok = Arc::new(AtomicUsize::new(0));
        let stop_worker = stop.clone();
        let ok_worker = ok.clone();
        let worker = std::thread::spawn(move || {
            // 回环面板要求 Host 与监听地址一致；CLI 风格 GET（不带 Origin /
            // Referer / Sec-Fetch-Site）在 `reload_source_check` 里是允许的。
            let request = format!(
                "GET /api/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            let addr: std::net::SocketAddr = format!("127.0.0.1:{port}")
                .parse()
                .expect("webServer 回环地址");
            while !stop_worker.load(Ordering::SeqCst) {
                // webServer 可能还没绑定：用短 connect 超时，停止时 worker 也能及时退出。
                if let Ok(mut stream) =
                    TcpStream::connect_timeout(&addr, Duration::from_millis(200))
                {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let sent = stream.write_all(request.as_bytes()).is_ok();
                    let mut response = String::new();
                    let _ = stream.read_to_string(&mut response);
                    if sent && response.starts_with("HTTP/1.1 200") {
                        ok_worker.fetch_add(1, Ordering::SeqCst);
                    }
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        });
        Self {
            stop,
            ok,
            worker: Some(worker),
        }
    }

    fn stop(mut self) -> usize {
        self.stop_inner();
        self.ok.load(Ordering::SeqCst)
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for ReloadSpammer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// 同时拿两个当前空闲的本地 TCP 端口（一个给假服务端/关闭端口，一个给 webServer）。
/// 两个 listener 同时存在保证端口不相同，返回前一起释放。
fn two_free_ports() -> (u16, u16) {
    let first = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口 1");
    let second = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口 2");
    let a = first.local_addr().expect("临时端口 1 地址").port();
    let b = second.local_addr().expect("临时端口 2 地址").port();
    (a, b)
}

// ---------------------------------------------------------------------------
// 测试用例
// ---------------------------------------------------------------------------

/// DNS 解析失败（NXDOMAIN）：`server_addr` 是域名，`dns_server` 指向本地假
/// DNS。失败发生在拨号解析阶段，绝不能因 `loginFailExit = true` 退出。
#[test]
fn dns_nxdomain_startup_failure_keeps_retrying() {
    let dns = FakeDns::start();
    let queries = dns.queries();
    let config = client_config(
        "no-such-host.invalid",
        7000,
        false,
        &format!("dns_server = \"127.0.0.1:{}\"\n", dns.port()),
    );
    let log = run_retry_case(
        "dns-nxdomain",
        "DNS NXDOMAIN",
        &config,
        &["NXDOMAIN", "解析服务端地址 no-such-host.invalid:7000 失败"],
    );
    let queries = queries.load(Ordering::SeqCst);
    assert!(
        queries >= 2 * MIN_ATTEMPTS,
        "每次尝试都应查询 A + AAAA，3 次尝试至少 6 个 DNS 查询，实际 {queries}。\n{log}"
    );
}

/// `proxyURL` 代理拒绝 CONNECT（HTTP 502）。`serverAddr` 故意写成不可解析
/// 域名：走代理时目标主机由代理解析，客户端本地不做 DNS；失败后必须重试。
#[test]
fn proxy_url_connect_failure_keeps_retrying() {
    let proxy = TcpFake::start(TcpBehavior::Proxy502);
    let accepted = proxy.accepted();
    let config = client_config(
        "frp.invalid",
        7000,
        false,
        &format!(
            "[transport]\nproxyURL = \"http://127.0.0.1:{}\"\n",
            proxy.port()
        ),
    );
    let log = run_retry_case("proxy-502", "proxyURL 502", &config, &["经代理", "502"]);
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= MIN_ATTEMPTS,
        "代理路径应至少被尝试 {MIN_ATTEMPTS} 次，实际 {accepted}。\n{log}"
    );
}

/// TLS 握手收到垃圾（明文 HTTP 400）：这是网络 / 中间设备问题，不是服务端
/// 明确的登录拒绝；必须重试而不是退出。
#[test]
fn tls_garbage_handshake_failure_keeps_retrying() {
    let server = TcpFake::start(TcpBehavior::TlsGarbage);
    let accepted = server.accepted();
    let config = client_config("127.0.0.1", server.port(), true, "");
    let log = run_retry_case("tls-garbage", "TLS garbage", &config, &["TLS", "握手"]);
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= MIN_ATTEMPTS,
        "TLS 握手应至少被尝试 {MIN_ATTEMPTS} 次，实际 {accepted}。\n{log}"
    );
}

/// Login 已发出但 LoginResp 之前对端 EOF：不是 `LoginResp.error`，必须重试。
#[test]
fn pre_login_eof_keeps_retrying() {
    let server = TcpFake::start(TcpBehavior::Eof);
    let accepted = server.accepted();
    let config = client_config("127.0.0.1", server.port(), false, "");
    let log = run_retry_case(
        "pre-login-eof",
        "pre-login EOF",
        &config,
        &["LoginResp 之前断开"],
    );
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= MIN_ATTEMPTS,
        "登录连接应至少被尝试 {MIN_ATTEMPTS} 次，实际 {accepted}。\n{log}"
    );
}

/// 接通但服务端一直不回 LoginResp：`dialServerTimeout = 1` 应把等待变成
/// 有界失败并重试（否则进程会永久挂住，同样不满足"反复尝试"）。
#[test]
fn login_resp_timeout_keeps_retrying() {
    let server = TcpFake::start(TcpBehavior::Hold);
    let accepted = server.accepted();
    let config = client_config("127.0.0.1", server.port(), false, "");
    let log = run_retry_case(
        "login-resp-timeout",
        "LoginResp timeout",
        &config,
        &["等待登录应答超时（1 秒）", "LoginResp"],
    );
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= MIN_ATTEMPTS,
        "每次重试都应重新连上假服务端，实际只接受 {accepted} 次。\n{log}"
    );
}

/// 退避期间反复触发「配置无变化」的热重载，不能把整段重试退避重新计时：
/// 否则持续 reload 可以把重连无限往后推。真实二进制 + `webServer`
/// `/api/reload` 场景下仍应观察到 1、2、4 秒退避的多次重试。
///
/// 回归的是 `client/src/main.rs` 退避循环里的 `sleep_until(retry_at)`：
/// 旧写法每轮 `tokio::time::sleep(retry_delay)` 会在 reload 分支返回后重建，
/// 本用例每 ~80ms 发一次 no-op reload，旧实现会在 30 秒内等不到第二次重试。
#[test]
fn noop_reload_during_backoff_does_not_postpone_retry() {
    let (server_port, web_port) = two_free_ports();
    let config = format!(
        "{}[webServer]\naddr = \"127.0.0.1\"\nport = {web_port}\n",
        client_config("127.0.0.1", server_port, false, "")
    );
    let spammer = ReloadSpammer::start(web_port);
    let log = run_retry_case(
        "reload-during-backoff",
        "noop reload during backoff",
        &config,
        &["配置热重载完成"],
    );
    let ok = spammer.stop();
    assert!(
        ok >= 5,
        "退避期间应真的成功执行了多次热重载（否则测不到计时被重置的场景），\
         实际 HTTP 200 只有 {ok} 次。\n{log}"
    );
}

/// KCP/UDP 初始握手无响应（UDP 端口有人占着但不回包）：拨号阶段不会报错，
/// 只能靠登录阶段死线变成可重试失败。
#[cfg(feature = "kcp")]
#[test]
fn kcp_udp_blackhole_keeps_retrying() {
    // 绑定但不读不回：客户端发 UDP 不会收到 ICMP port unreachable（那会让
    // 内核立即报错，测不到"无响应靠超时"的路径）。
    let blackhole = UdpSocket::bind("127.0.0.1:0").expect("bind UDP 黑洞");
    let port = blackhole.local_addr().expect("UDP 黑洞地址").port();
    let config = client_config(
        "127.0.0.1",
        port,
        false,
        "[transport]\nprotocol = \"kcp\"\n",
    );
    let log = run_retry_case(
        "kcp-blackhole",
        "KCP UDP blackhole",
        &config,
        &["KCP", "等待登录应答超时（1 秒）"],
    );
    drop(blackhole);
    drop(log);
}

/// QUIC 黑洞：QUIC 握手拿不到响应，必须在登录预算内超时并重试。
#[test]
fn quic_udp_blackhole_keeps_retrying() {
    let blackhole = UdpSocket::bind("127.0.0.1:0").expect("bind UDP 黑洞");
    let port = blackhole.local_addr().expect("UDP 黑洞地址").port();
    let config = client_config(
        "127.0.0.1",
        port,
        false,
        "[transport]\nprotocol = \"quic\"\n",
    );
    let log = run_retry_case(
        "quic-blackhole",
        "QUIC UDP blackhole",
        &config,
        &["QUIC", "握手"],
    );
    drop(blackhole);
    drop(log);
}

/// NLink 已发 preamble 后对端 EOF：先自动回退标准模式，标准模式也失败后
/// 仍必须回到外层重试，不能因为 NLink 扩展失败直接退出。
#[cfg(feature = "nlink")]
#[test]
fn nlink_preamble_fallback_eof_keeps_retrying() {
    let server = TcpFake::start(TcpBehavior::Eof);
    let accepted = server.accepted();
    let config = client_config(
        "127.0.0.1",
        server.port(),
        false,
        "[nlink]\nenable = true\nfeatures = [\"trace\"]\n",
    );
    let log = run_retry_case(
        "nlink-fallback-eof",
        "NLink fallback EOF",
        &config,
        &["NLink 握手未成功", "LoginResp 之前断开"],
    );
    let accepted = accepted.load(Ordering::SeqCst);
    assert!(
        accepted >= 2 * MIN_ATTEMPTS,
        "每次尝试应先试 preamble、再回退标准模式（至少 {} 个连接），实际 {accepted}。\n{log}",
        2 * MIN_ATTEMPTS
    );
}
