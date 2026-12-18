//! `webServer` / `metricsServer` 的 pprof 端点（官方 `pprofEnable`）。
//!
//! # 官方语义（v0.72.1，真实探测）
//!
//! 两个监听器的路由集合**不同**，不是同一个前缀表：
//!
//! | 路径 | `webServer.pprofEnable` | `metricsServer.pprofEnable` |
//! |---|---|---|
//! | `/debug/pprof`（无斜杠） | 404 | 404 |
//! | `/debug/pprof/` | 200 Go 索引页 | 200 Go 索引页（需 Basic Auth） |
//! | `/debug/pprof/cmdline` | 200 NUL 分隔 argv | 404（未注册） |
//! | `/debug/pprof/profile` | 200 CPU profile | 200 CPU profile |
//! | `/debug/pprof/symbol` | 200 `num_symbols: 1` | 200 `num_symbols: 1` |
//! | `/debug/pprof/trace` | Go execution trace | 同左 |
//! | `/debug/pprof/{allocs,block,goroutine,heap,mutex,threadcreate}` | 200 | 200 |
//! | `/debug/pprof/anything-else` | 404 `Unknown profile` | 404 `404 page not found` |
//!
//! 路由注册还有两个关键差异（`pkg/util/http/server.go` /
//! `metrics_server.go`）：
//!
//! * `webServer` 的 pprof 挂在**根 router** 上（在带 Basic Auth 的 subrouter
//!   之外）⇒ 匿名可访问、任意方法、没有 CSRF 要求；`metricsServer` 的 pprof
//!   在 authed subrouter 里 ⇒ 需要它的 Basic Auth。
//! * `webServer` 用 `PathPrefix("/debug/pprof/")` 挂 `pprof.Index`，未知名字
//!   由 Index 回 `Unknown profile`；`metricsServer` 用精确路由，未知名字只是
//!   普通 404，`cmdline` 也没注册。
//!
//! # Rust 侧能做什么、不能做什么
//!
//! * `profile`：64 位 Unix 用 `pprof-rs` 做逐栈 CPU 采样（Go protobuf 格式）；
//!   其它平台（Windows/Android/32 位等）没有 perf 采样器 ⇒ 等 `seconds` 秒，
//!   用进程 CPU 时间生成**结构合法的单样本合成 CPU profile**（comment 里写明
//!   不是逐栈采样），与官方 Windows 一样回 200 + protobuf。
//! * `cmdline`：`os.Args` 的等价物（NUL 分隔）—— 完整实现。
//! * `symbol`：按 Go 的格式回 `num_symbols: 1` 并接受 GET raw query / POST
//!   raw body 里 `+` 分隔的地址（Rust 侧没有运行期 Go 符号表，不伪造映射）。
//! * `trace`：Go 1.26 的 trace 二进制格式是 Go runtime 专属的，Rust 无法伪造
//!   `go tool trace` 能读的数据 ⇒ **501** 明文说明（不返回 200 的假二进制）。
//! * `heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate`：
//!   Rust 没有 Go runtime 那套采样器，但 pprof 协议本身是通用的。这里返回
//!   **结构合法的 pprof protobuf**（`debug=0`/缺省）或 Go legacy 文本
//!   （`debug!=0`）：把整个进程近似成一个合成样本 `nfrp_rust_runtime`
//!   （heap/allocs 用进程常驻内存；block/mutex 为空采样）。`go tool pprof`
//!   能解析（`-top` / `-raw` 均可），不再是 200 + 一段它读不懂的说明文字。
//! * 全部 pprof 处理器都接受任意 HTTP 方法（Go 1.26 `pprof` 仍然如此；官方
//!   frp 也没有包 `Methods("GET")`）；`seconds` / `debug` 走 `r.FormValue` 的
//!   等价语义（POST/PUT/PATCH 的 urlencoded body 优先，query 兜底）。
//!
//! 端点仍受 `pprof_enable` 控制（默认关闭）；关闭时回调方必须返回 404，
//! 且 `webServer` 的 pprof 要在 Basic Auth 之前处理（官方匿名）。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::http1;

#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::{sync::Mutex, time::Duration as StdDuration};

#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use anyhow::Context;
use anyhow::Result;
// `Profile` 的 `encode` 来自 prost 的 `Message` trait；pprof 在启用
// `prost-codec` 时把它 re-export 到 crate 根。Windows 上 pprof 依赖不编译，
// 因此这个 import 也必须跟着 `cfg(unix)`。
#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use pprof::protos::Message as _;

/// `parse_seconds` 的默认采样时长（旧版辅助函数，保留兼容）。
const DEFAULT_SECS: u64 = 10;
/// `parse_seconds` 的夹取上限（旧版辅助函数）。
const MAX_SECS: u64 = 60;

/// Go `net/http/pprof.Profile` 缺省采样时长。
const PROFILE_DEFAULT_SECS: i64 = 30;
/// Go `net/http/pprof.Trace` 缺省采样时长（秒，可为小数）。
const TRACE_DEFAULT_SECS: f64 = 1.0;

/// pprof 路由集合所属的监听器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PprofScope {
    /// `webServer`：`PathPrefix("/debug/pprof/")` 的 Index 兜底 + 4 个精确路由；
    /// cmdline 已注册；未知子路径由 Index 回 `Unknown profile`。
    WebServer,
    /// `metricsServer`：`/debug/pprof/` 与 profile/symbol/trace 及 6 个采样
    /// profile 的**精确**路由；不注册 cmdline；未知子路径是普通 404。
    MetricsServer,
}

/// 一条请求命中的 pprof 处理器。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PprofRoute {
    Index,
    Cmdline,
    Profile,
    Symbol,
    Trace,
    /// `allocs` / `block` / `goroutine` / `heap` / `mutex` / `threadcreate`。
    Named(&'static str),
    /// 只出现在 `WebServer` 前缀兜底：`/debug/pprof/<未知名字>`。
    UnknownProfile,
}

/// 六个有名字的 runtime profile。
pub const NAMED_PROFILES: [&str; 6] = [
    "allocs",
    "block",
    "goroutine",
    "heap",
    "mutex",
    "threadcreate",
];

/// 把请求路径映射到该 scope 的 pprof 处理器。
///
/// 返回 `None` 表示「这个 scope 没有为它注册 pprof 路由」——调用方应按普通
/// 404 处理。`/debug/pprof`（无尾斜杠）在两个 scope 里都是 `None`（官方 404）。
pub fn route(scope: PprofScope, path: &str) -> Option<PprofRoute> {
    match scope {
        PprofScope::WebServer => match path {
            "/debug/pprof/" => Some(PprofRoute::Index),
            "/debug/pprof/cmdline" => Some(PprofRoute::Cmdline),
            "/debug/pprof/profile" => Some(PprofRoute::Profile),
            "/debug/pprof/symbol" => Some(PprofRoute::Symbol),
            "/debug/pprof/trace" => Some(PprofRoute::Trace),
            _ => {
                let rest = path.strip_prefix("/debug/pprof/")?;
                match NAMED_PROFILES.iter().find(|name| **name == rest) {
                    Some(name) => Some(PprofRoute::Named(name)),
                    None => Some(PprofRoute::UnknownProfile),
                }
            }
        },
        PprofScope::MetricsServer => match path {
            "/debug/pprof/" => Some(PprofRoute::Index),
            "/debug/pprof/profile" => Some(PprofRoute::Profile),
            "/debug/pprof/symbol" => Some(PprofRoute::Symbol),
            "/debug/pprof/trace" => Some(PprofRoute::Trace),
            _ => NAMED_PROFILES
                .iter()
                .find(|name| path.strip_prefix("/debug/pprof/") == Some(**name))
                .map(|name| PprofRoute::Named(name)),
        },
    }
}

/// 该路径是否属于这个监听器上「pprof 会接管」的空间（含关闭时应当 404 的
/// 那些路径）。`webServer` 用前缀（`/debug/pprof` 也算，因为关闭时应回 404
/// 提示而不是被 Basic Auth 挡成 401 / 落到其它路由）；`metricsServer` 只
/// 认精确注册的那几个。
pub fn owns_path(scope: PprofScope, path: &str) -> bool {
    match scope {
        PprofScope::WebServer => path == "/debug/pprof" || path.starts_with("/debug/pprof/"),
        PprofScope::MetricsServer => route(scope, path).is_some() || path == "/debug/pprof",
    }
}

/// 一个 pprof 响应。
///
/// `headers` 里带 Go pprof 会附的 `X-Content-Type-Options` / `X-Go-Pprof` /
/// `Content-Disposition`；调用方把它们和自身的通用响应头合并后写出。
#[derive(Debug)]
pub struct PprofReply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'static str, &'static str)>,
}

impl PprofReply {
    fn text(status: u16, body: impl Into<String>) -> Self {
        let mut headers = vec![("X-Content-Type-Options", "nosniff")];
        if status >= 400 {
            headers.push(("X-Go-Pprof", "1"));
        }
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into().into_bytes(),
            headers,
        }
    }

    fn octet(body: Vec<u8>, disposition: Option<&'static str>) -> Self {
        let mut headers = vec![("X-Content-Type-Options", "nosniff")];
        if let Some(filename) = disposition {
            // Go：`Content-Disposition: attachment; filename="heap"`（delta 加 -delta）。
            // 这里全是静态名字，避免运行时拼接漏掉引号。
            let value = match filename {
                "profile" => "attachment; filename=\"profile\"",
                "trace" => "attachment; filename=\"trace\"",
                "heap" => "attachment; filename=\"heap\"",
                "heap-delta" => "attachment; filename=\"heap-delta\"",
                "allocs" => "attachment; filename=\"allocs\"",
                "allocs-delta" => "attachment; filename=\"allocs-delta\"",
                "goroutine" => "attachment; filename=\"goroutine\"",
                "goroutine-delta" => "attachment; filename=\"goroutine-delta\"",
                "block" => "attachment; filename=\"block\"",
                "block-delta" => "attachment; filename=\"block-delta\"",
                "mutex" => "attachment; filename=\"mutex\"",
                "mutex-delta" => "attachment; filename=\"mutex-delta\"",
                "threadcreate" => "attachment; filename=\"threadcreate\"",
                "threadcreate-delta" => "attachment; filename=\"threadcreate-delta\"",
                _ => "attachment; filename=\"pprof\"",
            };
            headers.push(("Content-Disposition", value));
        }
        Self {
            status: 200,
            content_type: "application/octet-stream",
            body,
            headers,
        }
    }
}

/// 处理一条命中 pprof 路由的请求（`route` 返回 `Some` 时调用）。
///
/// 返回 `None` 表示它不是这个 scope 的 pprof 路径（调用方走普通 404）。
/// 这里**不检查** `pprof_enable` 与 Basic Auth：两个监听器的鉴权顺序不同
/// （`webServer` 匿名、`metricsServer` 需要鉴权），由调用方决定。
pub async fn reply(scope: PprofScope, req: &http1::Request) -> Option<PprofReply> {
    let route = route(scope, req.path.as_str())?;
    Some(match route {
        PprofRoute::Index => PprofReply {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: pprof_index_html().into_bytes(),
            headers: vec![("X-Content-Type-Options", "nosniff")],
        },
        PprofRoute::Cmdline => PprofReply::text(200, cmdline_body()),
        PprofRoute::Profile => profile_reply(req).await,
        PprofRoute::Symbol => symbol_reply(req),
        PprofRoute::Trace => trace_reply(req),
        PprofRoute::Named(name) => named_profile_reply(name, req).await,
        PprofRoute::UnknownProfile => PprofReply::text(404, "Unknown profile\n"),
    })
}

// ---------------------------------------------------------------------------
// 参数解析（Go `r.FormValue` 语义）
// ---------------------------------------------------------------------------

/// URL query / `application/x-www-form-urlencoded` body 的解码：`+` → 空格，
/// `%HH` → 字节。非法转义保留字面 `%`（Go 会报 error 并丢掉该条；影响极小）。
fn form_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 从一段 `k=v&k=v` 里取 `key` 的第一个值。
fn form_value_in(raw: &str, key: &str) -> Option<String> {
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if form_decode(k) == key {
            return Some(form_decode(v));
        }
    }
    None
}

/// Go `r.FormValue(key)` 的等价物：
///
/// 对 `POST` / `PUT` / `PATCH` 且 `Content-Type` 是
/// `application/x-www-form-urlencoded` 的请求，**body 里的值优先**（Go 的
/// `ParseForm` 先放 `PostForm`，再 append query）；body 没这个键时回退 query。
fn form_value(req: &http1::Request, key: &str) -> Option<String> {
    if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        let is_urlencoded = req
            .header("content-type")
            .map(|ct| {
                ct.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
            .unwrap_or(false);
        if is_urlencoded {
            if let Some(v) = form_value_in(&req.body, key) {
                return Some(v);
            }
        }
    }
    form_value_in(&req.query, key)
}

/// 解析 `seconds`（profile / named profile 用整数）。
fn form_seconds_i64(req: &http1::Request) -> Option<i64> {
    form_value(req, "seconds").and_then(|v| v.parse::<i64>().ok())
}

/// 解析 `debug`（非零 = legacy 文本；与 Go 的 `strconv.Atoi` 同口径，非法为 0）。
fn form_debug(req: &http1::Request) -> i64 {
    form_value(req, "debug")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
}

/// 解析 `?seconds=N`（旧接口，保留给 client / 旧调用方）。
///
/// 缺省 / 非法 / <=0 → 30 秒（Go 1.26 `pprof.Profile` 语义）。Go 1.26 给
/// `WriteTimeout` 加了 `seconds` 的宽限，不再有「>=60 秒返回 400」的限制；
/// 因此这里始终 `Ok`（保留 `Result` 形状以兼容旧调用方）。
pub fn parse_profile_seconds(query: &str) -> std::result::Result<u64, String> {
    let secs = form_value_in(query, "seconds")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(PROFILE_DEFAULT_SECS);
    Ok(secs as u64)
}

/// 旧版 `parse_seconds`（夹到 `[1, 60]`，默认 10）：保留兼容。
pub fn parse_seconds(query: &str) -> u64 {
    let raw = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("seconds="))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SECS);
    raw.clamp(1, MAX_SECS)
}

/// 把 `/debug/pprof/cmdline` 的 NUL 分隔命令行拼出来（`os.Args` 的等价物）。
fn cmdline_body() -> String {
    let mut out = String::new();
    for (i, arg) in std::env::args_os().enumerate() {
        if i > 0 {
            out.push('\0');
        }
        out.push_str(&arg.to_string_lossy());
    }
    out
}

/// `/debug/pprof/symbol`：Go 只在乎 `num_symbols` 是否非 0；地址可以放在
/// GET 的 raw query 或 POST 的 raw body 里，用 `+` 分隔（**不是** `addr=`）。
///
/// 两个方法都走同一套解析：`0x123+0x456`。Rust 没有 Go runtime 的
/// `runtime.FuncForPC`，也没有运行期符号表，所以不输出伪造的映射行
/// （与 Go 对无法解析的地址直接跳过完全同形：只有第一行）。
fn symbol_reply(req: &http1::Request) -> PprofReply {
    let source = if req.method == "POST" {
        req.body.as_str()
    } else {
        req.query.as_str()
    };
    let mut body = String::from("num_symbols: 1\n");
    for word in source.split('+') {
        let Some(pc) = parse_go_uint(word) else {
            continue;
        };
        if pc == 0 {
            continue;
        }
        // 无运行期符号表：不回映射行（Go 在 FuncForPC 返回 nil 时也不回）。
        let _ = pc;
    }
    body.shrink_to_fit();
    PprofReply::text(200, body)
}

/// `strconv.ParseUint(s, 0, 64)` 的小等价物（十进制 / `0x` / `0b` / `0o` / 前导 0 八进制）。
fn parse_go_uint(s: &str) -> Option<u64> {
    let (radix, digits) = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, rest)
    } else if let Some(rest) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, rest)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

// ---------------------------------------------------------------------------
// CPU profile / trace
// ---------------------------------------------------------------------------

async fn profile_reply(req: &http1::Request) -> PprofReply {
    let secs = form_seconds_i64(req)
        .filter(|v| *v > 0)
        .unwrap_or(PROFILE_DEFAULT_SECS);
    match tokio::task::spawn_blocking(move || capture_cpu_profile(secs as u64)).await {
        Ok(Ok(body)) => PprofReply::octet(body, Some("profile")),
        Ok(Err(e)) => {
            let text = format!("Could not enable CPU profiling: {e:#}\n");
            let code = if text.contains("only supported on") {
                501
            } else {
                500
            };
            PprofReply::text(code, text)
        }
        Err(e) => PprofReply::text(500, format!("Could not enable CPU profiling: {e}\n")),
    }
}

/// Go execution trace 是 Go runtime 专属格式（`go 1.26 trace`）。Rust 侧没有
/// 等价物；如实 501，而不是返回 200 的假二进制让 `go tool trace` 报错。
fn trace_reply(req: &http1::Request) -> PprofReply {
    let secs = form_value(req, "seconds")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| *v > 0.0 && v.is_finite())
        .unwrap_or(TRACE_DEFAULT_SECS);
    let _ = secs;
    PprofReply::text(
        501,
        "Could not enable tracing: Go execution trace is not supported on this build \
         (NFRP has no Go runtime tracer); use /debug/pprof/profile for CPU profiles\n",
    )
}

/// 一次 pprof `Profile` 采集（阻塞）。
///
/// # 平台支持
///
/// 64 位 Unix（linux/macos x86_64/aarch64）且启用 `pprof` feature 时，用
/// `pprof-rs` 的真实 perf 栈采样；其余平台（Windows / Android / 32 位等）
/// 没有可用的采样器，但官方在 Windows 上同样返回 200 + pprof protobuf。
/// 这里改为等待 `seconds` 秒、用 OS 的进程 CPU 时间（`GetProcessTimes` /
/// `getrusage`）生成一个**结构合法的单样本 CPU profile**（`samples/count`,
/// `cpu/nanoseconds`，`nfrp_rust_runtime` 一个合成栈帧），并在 profile 的
/// `comment` 里写明它不是逐栈采样。`go tool pprof` 能正常解析；不会返回 501
/// 或让工具读不懂的文本。
#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn capture_cpu_profile(seconds: u64) -> Result<Vec<u8>> {
    let seconds = seconds.max(1);
    let _one_at_a_time = PROFILE_LOCK
        .try_lock()
        .map_err(|_| anyhow::anyhow!("another CPU profile is already running"))?;

    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(SAMPLE_HZ)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .context("启动 CPU profiler 失败（内核不支持 perf 事件？）")?;

    std::thread::sleep(StdDuration::from_secs(seconds));

    let report = guard
        .report()
        .build()
        .context("生成 CPU profile 报告失败")?;

    let mut body = Vec::new();
    report
        .pprof()
        .context("把报告转成 pprof 格式失败")?
        .encode(&mut body)
        .context("序列化 pprof 数据失败")?;
    Ok(body)
}

/// 不支持的平台：Windows（没有 perf 信号 / `ucontext_t`）、Android、
/// 以及 32 位 ARM / MIPS（pprof 0.15 的 frame-pointer 采样路径只在
/// x86_64/aarch64/riscv64/loongarch64 上实现）。
///
/// 退化为「进程级 CPU 时间的单样本合成 profile」（见函数文档）；等 `seconds`
/// 秒再采样，保持与官方相同的持续时间语义。
#[cfg(not(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn capture_cpu_profile(seconds: u64) -> Result<Vec<u8>> {
    let seconds = seconds.max(1);
    let start = process_cpu_nanos();
    std::thread::sleep(Duration::from_secs(seconds));
    let end = process_cpu_nanos();
    // 空闲进程的 CPU 时间差可能为 0（getrusage 是微秒级）；给个下限
    // （每秒至少 1ms）避免 profile 里出现 1ns 这种不像 CPU 采样的数字。
    let cpu_nanos = end
        .saturating_sub(start)
        .max(seconds.saturating_mul(1_000_000));
    Ok(synthesize_cpu_profile(cpu_nanos, seconds))
}

/// 同一时刻只允许一个 CPU 采集。
///
/// pprof-rs 的 perf 采样是进程级的；两个请求同时采会把同一个 perf fd 关掉
/// 再开，结果是两个 profile 都不完整。这里用 `try_lock` 而不是排队：
/// 面板并发上限 128，若允许排队，128 个请求各等 60 秒会长期占满闸门。
#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static PROFILE_LOCK: Mutex<()> = Mutex::new(());

/// 采样频率（Hz）。99 是 Linux perf 常用的值，避开与 `HZ=100` 的整数倍共振。
#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const SAMPLE_HZ: i32 = 99;

// ---------------------------------------------------------------------------
// 命名 runtime profile 的合成实现（heap/allocs/goroutine/block/mutex/threadcreate）
// ---------------------------------------------------------------------------

async fn named_profile_reply(name: &'static str, req: &http1::Request) -> PprofReply {
    // `seconds` 参数：delta profile（Go 1.26 的 serveDeltaProfile 语义）。
    if let Some(raw) = form_value(req, "seconds").filter(|s| !s.is_empty()) {
        let Some(secs) = raw.parse::<i64>().ok().filter(|v| *v > 0) else {
            return PprofReply::text(
                400,
                "invalid value for \"seconds\" - must be a positive integer\n",
            );
        };
        if form_debug(req) != 0 {
            return PprofReply::text(400, "seconds and debug params are incompatible\n");
        }
        // 与官方一致：等待 N 秒再返回（合成 profile 本身是瞬时快照）。
        tokio::time::sleep(Duration::from_secs(secs as u64)).await;
        return PprofReply::octet(
            synthesize_profile(name, Some(secs as u64)),
            Some(match name {
                "allocs" => "allocs-delta",
                "goroutine" => "goroutine-delta",
                "block" => "block-delta",
                "mutex" => "mutex-delta",
                "threadcreate" => "threadcreate-delta",
                _ => "heap-delta",
            }),
        );
    }

    let debug = form_debug(req);
    if debug != 0 {
        PprofReply::text(200, synthesize_profile_text(name, debug))
    } else {
        PprofReply::octet(
            synthesize_profile(name, None),
            Some(match name {
                "allocs" => "allocs",
                "goroutine" => "goroutine",
                "block" => "block",
                "mutex" => "mutex",
                "threadcreate" => "threadcreate",
                _ => "heap",
            }),
        )
    }
}

/// 进程当前常驻内存（字节）的近似值；用于 heap/allocs 合成样本的 `inuse_space`。
///
/// 取不到（权限 / 不支持的平台）时返回 0；**不编造**内存数字。
#[cfg(target_os = "linux")]
fn process_memory_bytes() -> u64 {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages) = statm
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<u64>().ok())
        {
            let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page = if page > 0 { page as u64 } else { 4096 };
            return pages.saturating_mul(page);
        }
    }
    unix_getrusage_bytes(1024)
}

#[cfg(target_os = "macos")]
fn process_memory_bytes() -> u64 {
    // macOS 的 ru_maxrss 单位是字节。
    unix_getrusage_bytes(1)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn process_memory_bytes() -> u64 {
    // 其余 Unix（*BSD 等）ru_maxrss 一般是 KiB。
    unix_getrusage_bytes(1024)
}

#[cfg(windows)]
fn process_memory_bytes() -> u64 {
    windows_working_set_bytes()
}

#[cfg(not(any(unix, windows)))]
fn process_memory_bytes() -> u64 {
    0
}

#[cfg(unix)]
fn unix_getrusage_bytes(scale: u64) -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
        u64::try_from(usage.ru_maxrss)
            .unwrap_or(0)
            .saturating_mul(scale)
    } else {
        0
    }
}

#[cfg(windows)]
fn windows_working_set_bytes() -> u64 {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
    }
    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok != 0 {
        counters.working_set_size as u64
    } else {
        0
    }
}

/// 进程累计 CPU 时间（user + system，纳秒）。用于没有 perf 采样器的平台合成
/// CPU profile 的 `cpu/nanoseconds` 样本值；取不到时返回 0。
#[cfg(unix)]
fn process_cpu_nanos() -> u64 {
    // getrusage 精度是微秒级，但足够（CPU profile 的 period 是 10ms）。
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    let secs = (usage.ru_utime.tv_sec as u64).saturating_add(usage.ru_stime.tv_sec as u64);
    let usecs = (usage.ru_utime.tv_usec as u64).saturating_add(usage.ru_stime.tv_usec as u64);
    secs.saturating_mul(1_000_000_000)
        .saturating_add(usecs.saturating_mul(1_000))
}

#[cfg(windows)]
fn process_cpu_nanos() -> u64 {
    windows_process_cpu_nanos()
}

#[cfg(not(any(unix, windows)))]
fn process_cpu_nanos() -> u64 {
    0
}

#[cfg(windows)]
fn windows_process_cpu_nanos() -> u64 {
    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    impl FileTime {
        /// FILETIME 的单位是 100ns。
        fn nanos(&self) -> u64 {
            (((self.high as u64) << 32) | self.low as u64).saturating_mul(100)
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetProcessTimes(
            process: *mut core::ffi::c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }

    let mut creation: FileTime = unsafe { std::mem::zeroed() };
    let mut exit: FileTime = unsafe { std::mem::zeroed() };
    let mut kernel: FileTime = unsafe { std::mem::zeroed() };
    let mut user: FileTime = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return 0;
    }
    kernel.nanos().saturating_add(user.nanos())
}

/// 合成 profile 的全部可变参数（`types`/`period_type`/`default_type` 都是静态串）。
struct SynthSpec {
    types: &'static [(&'static str, &'static str)],
    values: Vec<i64>,
    period_type: (&'static str, &'static str),
    period: i64,
    default_type: &'static str,
    comment: Option<&'static str>,
    duration_seconds: Option<u64>,
}

/// 没有 perf 采样器的平台（Windows / Android / 32 位等）的 CPU profile：
/// 一个样本聚合请求时段内的进程 CPU 时间，栈帧是 `nfrp_rust_runtime`。
/// `comment` 明确写明这是合成/进程级数据，`go tool pprof -top` 会显示它。
fn synthesize_cpu_profile(cpu_nanos: u64, seconds: u64) -> Vec<u8> {
    encode_synthetic_profile(SynthSpec {
        types: &[("samples", "count"), ("cpu", "nanoseconds")],
        values: vec![1, cpu_nanos.min(i64::MAX as u64) as i64],
        period_type: ("cpu", "nanoseconds"),
        period: 10_000_000,
        default_type: "cpu",
        comment: Some(
            "NFRP synthetic process-level CPU profile: no stack sampler is available on this \
             platform; one sample aggregates process CPU time over the requested duration",
        ),
        duration_seconds: Some(seconds),
    })
}

/// 把合成的单样本 profile 编码成 Go 的 `profile.proto`（未 gzip；`pprof`
/// 和 `go tool pprof` 都接受未压缩的 protobuf）。
///
/// 字段号来自 `github.com/google/pprof/proto/profile.proto`：
/// `Profile.sample_type=1, sample=2, location=4, function=5, string_table=6,
/// time_nanos=9, duration_nanos=10, period_type=11, period=12, comment=13,
/// default_sample_type=14`；`ValueType.type=1, unit=2`；
/// `Sample.location_id=1, value=2`；`Location.id=1, address=3, line=4`；
/// `Line.function_id=1, line=2`；`Function.id=1, name=2, system_name=3,
/// filename=4, start_line=5`。
fn encode_synthetic_profile(spec: SynthSpec) -> Vec<u8> {
    let mut strings: Vec<&'static str> = vec![""];
    let add_string = |s: &'static str, strings: &mut Vec<&'static str>| -> u64 {
        if let Some(i) = strings.iter().position(|existing| *existing == s) {
            return i as u64;
        }
        strings.push(s);
        (strings.len() - 1) as u64
    };

    // 先登记所有字符串（string_table 必须最后统一写，且 index 0 是空串）。
    let mut type_ids: Vec<(u64, u64)> = Vec::new();
    for (t, u) in spec.types {
        type_ids.push((add_string(t, &mut strings), add_string(u, &mut strings)));
    }
    let period_type_ids = (
        add_string(spec.period_type.0, &mut strings),
        add_string(spec.period_type.1, &mut strings),
    );
    let default_type_id = add_string(spec.default_type, &mut strings);
    let comment_id = spec
        .comment
        .map(|comment| add_string(comment, &mut strings));
    let fn_name = add_string("nfrp_rust_runtime", &mut strings);
    let fn_file = add_string("<nfrp-rust-runtime>", &mut strings);

    let mut out = Vec::new();
    for (t, u) in type_ids {
        let mut vt = Vec::new();
        put_u64_field(&mut vt, 1, t);
        put_u64_field(&mut vt, 2, u);
        put_bytes_field(&mut out, 1, &vt);
    }
    // Sample：location_id=1；value 用非 packed 的 repeated varint（proto 解码器两者都收）。
    let mut sample = Vec::new();
    put_u64_field(&mut sample, 1, 1);
    for v in &spec.values {
        put_u64_field(&mut sample, 2, *v as u64);
    }
    put_bytes_field(&mut out, 2, &sample);
    // Location：id=1, address=0x1000, line={function_id:1, line:1}。
    let mut line = Vec::new();
    put_u64_field(&mut line, 1, 1);
    put_u64_field(&mut line, 2, 1);
    let mut location = Vec::new();
    put_u64_field(&mut location, 1, 1);
    put_u64_field(&mut location, 3, 0x1000);
    put_bytes_field(&mut location, 4, &line);
    put_bytes_field(&mut out, 4, &location);
    // Function：id=1, name, system_name, filename, start_line=1。
    let mut function = Vec::new();
    put_u64_field(&mut function, 1, 1);
    put_u64_field(&mut function, 2, fn_name);
    put_u64_field(&mut function, 3, fn_name);
    put_u64_field(&mut function, 4, fn_file);
    put_u64_field(&mut function, 5, 1);
    put_bytes_field(&mut out, 5, &function);
    // string_table (6)
    for s in &strings {
        put_bytes_field(&mut out, 6, s.as_bytes());
    }
    // time_nanos (9) / duration_nanos (10)
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    put_u64_field(&mut out, 9, now);
    if let Some(secs) = spec.duration_seconds {
        put_u64_field(&mut out, 10, secs.saturating_mul(1_000_000_000));
    }
    // period_type (11) / period (12) / comment (13) / default_sample_type (14)
    let mut period_type_msg = Vec::new();
    put_u64_field(&mut period_type_msg, 1, period_type_ids.0);
    put_u64_field(&mut period_type_msg, 2, period_type_ids.1);
    put_bytes_field(&mut out, 11, &period_type_msg);
    put_u64_field(&mut out, 12, spec.period as u64);
    if let Some(comment_id) = comment_id {
        put_u64_field(&mut out, 13, comment_id);
    }
    put_u64_field(&mut out, 14, default_type_id);
    out
}

/// `(sample_types, sample_values, period_type, period, default_sample_type)`。
type SynthProfileParts = (
    &'static [(&'static str, &'static str)],
    Vec<i64>,
    (&'static str, &'static str),
    i64,
    &'static str,
);

fn synthesize_profile(name: &str, delta_seconds: Option<u64>) -> Vec<u8> {
    let mem = if matches!(name, "heap" | "allocs") {
        process_memory_bytes()
    } else {
        0
    };

    // (sample_type, value)；与 Go runtime 的 sample_type 顺序保持一致。
    let (types, values, period_type, period, default_type): SynthProfileParts = match name {
        "heap" => (
            &[
                ("alloc_objects", "count"),
                ("alloc_space", "bytes"),
                ("inuse_objects", "count"),
                ("inuse_space", "bytes"),
            ],
            vec![1, mem as i64, 1, mem as i64],
            ("space", "bytes"),
            1_048_576,
            "inuse_space",
        ),
        "allocs" => (
            &[
                ("alloc_objects", "count"),
                ("alloc_space", "bytes"),
                ("inuse_objects", "count"),
                ("inuse_space", "bytes"),
            ],
            vec![1, mem as i64, 1, mem as i64],
            ("space", "bytes"),
            1_048_576,
            "alloc_space",
        ),
        "goroutine" => (
            &[("goroutine", "count")],
            vec![1],
            ("goroutine", "count"),
            1,
            "goroutine",
        ),
        "threadcreate" => (
            &[("threadcreate", "count")],
            vec![1],
            ("threadcreate", "count"),
            1,
            "threadcreate",
        ),
        // block / mutex：Rust 侧未做竞争采样 ⇒ 空样本（delay=0）。
        "block" => (
            &[("contentions", "count"), ("delay", "nanoseconds")],
            vec![0, 0],
            ("contentions", "count"),
            1,
            "delay",
        ),
        _ => (
            &[("contentions", "count"), ("delay", "nanoseconds")],
            vec![0, 0],
            ("contentions", "count"),
            1,
            "delay",
        ),
    };

    encode_synthetic_profile(SynthSpec {
        types,
        values,
        period_type,
        period,
        default_type,
        comment: None,
        duration_seconds: delta_seconds,
    })
}

/// 把合成 profile 写成 Go legacy 文本（`?debug=1`）——与官方 `pprof` handler
/// 在 `debug != 0` 时返回的 `text/plain` 形状一致，`go tool pprof` 也能解析。
fn synthesize_profile_text(name: &str, debug: i64) -> String {
    let mem = if matches!(name, "heap" | "allocs") {
        process_memory_bytes()
    } else {
        0
    };
    match name {
        "heap" | "allocs" => format!(
            "heap profile: 1: {mem} [1: {mem}] @ heap/1048576\n\
             1: {mem} [1: {mem}] @ 0x1000\n\
             #\t0x1000\tnfrp_rust_runtime\t<nfrp-rust-runtime>:1\n"
        ),
        "goroutine" if debug >= 2 => "goroutine 1 [running]:\n\
             nfrp_rust_runtime()\n\
             \t<nfrp-rust-runtime>:1 +0x0\n"
            .to_string(),
        "goroutine" => "goroutine profile: total 1\n\
             1 @ 0x1000\n\
             #\t0x1000\tnfrp_rust_runtime\t<nfrp-rust-runtime>:1\n"
            .to_string(),
        "threadcreate" => "threadcreate profile: total 1\n\
             1 @ 0x1000\n\
             #\t0x1000\tnfrp_rust_runtime\t<nfrp-rust-runtime>:1\n"
            .to_string(),
        "mutex" => "--- mutex:\ncycles/second=1000000000\nsampling period=0\n".to_string(),
        // block（以及任何未知的兜底）：
        _ => "--- contention:\ncycles/second=1000000000\n".to_string(),
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_u64_field(out: &mut Vec<u8>, field: u32, v: u64) {
    put_varint(out, (field as u64) << 3);
    put_varint(out, v);
}

fn put_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_varint(out, ((field as u64) << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// Index 页
// ---------------------------------------------------------------------------

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// 与 Go 1.26 `pprof.Index` 同样的索引页（含 Go 1.26 新加的 `symbol` 条目）。
/// 计数是合成的：goroutine/heap/allocs/threadcreate 各 1 个合成样本，其余 0。
fn pprof_index_html() -> String {
    const ENTRIES: &[(&str, &str, usize)] = &[
        ("allocs", "A sampling of all past memory allocations", 1),
        (
            "block",
            "Stack traces that led to blocking on synchronization primitives",
            0,
        ),
        (
            "cmdline",
            "The command line invocation of the current program",
            0,
        ),
        (
            "goroutine",
            "Stack traces of all current goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.",
            1,
        ),
        (
            "heap",
            "A sampling of memory allocations of live objects. You can specify the gc GET parameter to run GC before taking the heap sample.",
            1,
        ),
        ("mutex", "Stack traces of holders of contended mutexes", 0),
        (
            "profile",
            "CPU profile. You can specify the duration in the seconds GET parameter. After you get the profile file, use the go tool pprof command to investigate the profile.",
            0,
        ),
        (
            "symbol",
            "Maps given program counters to function names. Counters can be specified in a GET raw query or POST body, multiple counters are separated by '+'.",
            0,
        ),
        (
            "threadcreate",
            "Stack traces that led to the creation of new OS threads",
            1,
        ),
        (
            "trace",
            "A trace of execution of the current program. You can specify the duration in the seconds GET parameter. After you get the trace file, use the go tool trace command to investigate the trace.",
            0,
        ),
    ];

    let mut out = String::from(
        "<html>\n<head>\n<title>/debug/pprof/</title>\n<style>\n.profile-name{\n\tdisplay:inline-block;\n\twidth:6rem;\n}\n</style>\n</head>\n<body>\n/debug/pprof/\n<br>\n<p>Set debug=1 as a query parameter to export in legacy text format</p>\n<br>\nTypes of profiles available:\n<table>\n<thead><td>Count</td><td>Profile</td></thead>\n",
    );
    for (name, _, count) in ENTRIES {
        out.push_str(&format!(
            "<tr><td>{count}</td><td><a href='{name}?debug=1'>{}</a></td></tr>\n",
            html_escape(name)
        ));
    }
    out.push_str(
        "</table>\n<a href=\"goroutine?debug=2\">full goroutine stack dump</a>\n<br>\n<p>\nProfile Descriptions:\n<ul>\n",
    );
    for (name, desc, _) in ENTRIES {
        out.push_str(&format!(
            "<li><div class=profile-name>{}: </div> {}</li>\n",
            html_escape(name),
            html_escape(desc)
        ));
    }
    out.push_str("</ul>\n</p>\n</body>\n</html>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 解析_seconds_参数() {
        assert_eq!(parse_seconds(""), DEFAULT_SECS);
        assert_eq!(parse_seconds("seconds=5"), 5);
        assert_eq!(parse_seconds("a=1&seconds=7"), 7);
        assert_eq!(parse_seconds("seconds=0"), 1);
        assert_eq!(parse_seconds("seconds=9999"), MAX_SECS);
        assert_eq!(parse_seconds("seconds=abc"), DEFAULT_SECS);
    }

    /// Go 1.26：缺省/非法/<=0 → 30；不再有 >=60 的 400。
    #[test]
    fn profile_seconds_follow_go_1_26() {
        assert_eq!(parse_profile_seconds("").unwrap(), 30);
        assert_eq!(parse_profile_seconds("seconds=1").unwrap(), 1);
        assert_eq!(parse_profile_seconds("seconds=0").unwrap(), 30);
        assert_eq!(parse_profile_seconds("seconds=-3").unwrap(), 30);
        assert_eq!(parse_profile_seconds("seconds=abc").unwrap(), 30);
        assert_eq!(parse_profile_seconds("seconds=60").unwrap(), 60);
        assert_eq!(parse_profile_seconds("seconds=61").unwrap(), 61);
    }

    /// 两个监听器的路由集合不同：webServer 前缀 + cmdline；metricsServer 精确、
    /// 无 cmdline、未知名字不是 pprof 路由。
    #[test]
    fn route_matrix_matches_official_scopes() {
        use PprofRoute::*;
        for (scope, path, want) in [
            (PprofScope::WebServer, "/debug/pprof/", Some(Index)),
            (PprofScope::WebServer, "/debug/pprof", None),
            (PprofScope::WebServer, "/debug/pprof/cmdline", Some(Cmdline)),
            (PprofScope::WebServer, "/debug/pprof/profile", Some(Profile)),
            (PprofScope::WebServer, "/debug/pprof/symbol", Some(Symbol)),
            (PprofScope::WebServer, "/debug/pprof/trace", Some(Trace)),
            (
                PprofScope::WebServer,
                "/debug/pprof/heap",
                Some(Named("heap")),
            ),
            (
                PprofScope::WebServer,
                "/debug/pprof/threadcreate",
                Some(Named("threadcreate")),
            ),
            (
                PprofScope::WebServer,
                "/debug/pprof/unknown",
                Some(UnknownProfile),
            ),
            (
                PprofScope::WebServer,
                "/debug/pprof/heap/",
                Some(UnknownProfile),
            ),
            (
                PprofScope::WebServer,
                "/debug/pprof/profile/",
                Some(UnknownProfile),
            ),
            (PprofScope::MetricsServer, "/debug/pprof/", Some(Index)),
            (PprofScope::MetricsServer, "/debug/pprof", None),
            (PprofScope::MetricsServer, "/debug/pprof/cmdline", None),
            (
                PprofScope::MetricsServer,
                "/debug/pprof/profile",
                Some(Profile),
            ),
            (
                PprofScope::MetricsServer,
                "/debug/pprof/symbol",
                Some(Symbol),
            ),
            (PprofScope::MetricsServer, "/debug/pprof/trace", Some(Trace)),
            (
                PprofScope::MetricsServer,
                "/debug/pprof/goroutine",
                Some(Named("goroutine")),
            ),
            (PprofScope::MetricsServer, "/debug/pprof/unknown", None),
            (PprofScope::MetricsServer, "/debug/pprof/heap/", None),
            (PprofScope::MetricsServer, "/debug/pprof/", Some(Index)),
            (PprofScope::MetricsServer, "/debug/pprof//", None),
            (
                PprofScope::WebServer,
                "/debug/pprof//",
                Some(UnknownProfile),
            ),
            (
                PprofScope::WebServer,
                "/debug/pprof//heap",
                Some(UnknownProfile),
            ),
        ] {
            assert_eq!(route(scope, path), want, "{scope:?} {path}");
        }
        for p in [
            "/debug/pprof",
            "/debug/pprof/",
            "/debug/pprof/cmdline",
            "/debug/pprof/heap",
            "/debug/pprof/unknown",
        ] {
            assert!(owns_path(PprofScope::WebServer, p), "web owns {p}");
        }
        assert!(owns_path(
            PprofScope::WebServer,
            "/debug/pprof/anything/else"
        ));
        assert!(!owns_path(PprofScope::WebServer, "/debug/pprofx"));
        assert!(owns_path(PprofScope::MetricsServer, "/debug/pprof/heap"));
        assert!(!owns_path(
            PprofScope::MetricsServer,
            "/debug/pprof/cmdline"
        ));
        assert!(!owns_path(
            PprofScope::MetricsServer,
            "/debug/pprof/unknown"
        ));
        assert!(owns_path(PprofScope::MetricsServer, "/debug/pprof"));
    }

    fn req(raw: &str) -> http1::Request {
        http1::parse_str(raw)
    }

    /// FormValue 语义：POST/PUT/PATCH + urlencoded body **优先**；query 兜底
    /// （实测官方：`POST ?seconds=0` + body `seconds=1` 会走 delta 1 秒，而不是 400）。
    #[test]
    fn form_value_prefers_post_body_and_falls_back_to_query() {
        let r = req("GET /debug/pprof/heap?seconds=2 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(form_value(&r, "seconds").as_deref(), Some("2"));
        let r = req(
            "POST /debug/pprof/heap HTTP/1.1\r\nHost: x\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nseconds=3",
        );
        assert_eq!(form_value(&r, "seconds").as_deref(), Some("3"));
        // body 优先于 query（Go r.Form 的顺序：PostForm 先放、query append）。
        let r = req(
            "POST /debug/pprof/heap?seconds=2 HTTP/1.1\r\nHost: x\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\nseconds=3",
        );
        assert_eq!(form_value(&r, "seconds").as_deref(), Some("3"));
        // body 没有这个键 → 回退 query。
        let r = req("POST /debug/pprof/heap?seconds=2 HTTP/1.1\r\nHost: x\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\ndebug=1");
        assert_eq!(form_value(&r, "seconds").as_deref(), Some("2"));
        // 非 urlencoded body 不解析。
        let r = req("POST /debug/pprof/heap HTTP/1.1\r\nHost: x\r\n\
             Content-Type: text/plain\r\nContent-Length: 9\r\n\r\nseconds=3");
        assert_eq!(form_value(&r, "seconds"), None);
        // URL 解码：+ 是空格，%2B 是加号。
        let r = req("GET /debug/pprof/heap?debug=%31&seconds=1%2B1 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(form_value(&r, "debug").as_deref(), Some("1"));
        assert_eq!(form_value(&r, "seconds").as_deref(), Some("1+1"));
    }

    #[test]
    fn go_uint_parsing() {
        assert_eq!(parse_go_uint("0x10"), Some(16));
        assert_eq!(parse_go_uint("16"), Some(16));
        assert_eq!(parse_go_uint("0b101"), Some(5));
        assert_eq!(parse_go_uint("0o17"), Some(15));
        assert_eq!(parse_go_uint("010"), Some(8));
        assert_eq!(parse_go_uint("0"), Some(0));
        assert_eq!(parse_go_uint("addr=0x10"), None);
        assert_eq!(parse_go_uint(""), None);
    }

    #[tokio::test]
    async fn symbol_accepts_get_query_and_post_raw_body() {
        let r = req("GET /debug/pprof/symbol HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "text/plain; charset=utf-8");
        assert_eq!(rep.body, b"num_symbols: 1\n");

        // `addr=` 前缀在官方也是解析不出来的（Symbol 用 raw query 按 '+' 切）。
        let r = req("GET /debug/pprof/symbol?addr=0x1000 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(
            reply(PprofScope::WebServer, &r).await.unwrap().body,
            b"num_symbols: 1\n"
        );

        // POST：raw body `0x1000+0x2000`（不是 addr=...）。
        let r = req(
            "POST /debug/pprof/symbol HTTP/1.1\r\nHost: x\r\nContent-Length: 13\r\n\r\n0x1000+0x2000",
        );
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert!(rep.body.starts_with(b"num_symbols: 1\n"));

        let r = req("POST /debug/pprof/symbol HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
        let rep = reply(PprofScope::MetricsServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert!(rep.body.starts_with(b"num_symbols: 1\n"));
    }

    #[tokio::test]
    async fn unknown_profile_and_trace_and_cmdline_shapes() {
        let r = req("GET /debug/pprof/unknown HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 404);
        assert_eq!(rep.body, b"Unknown profile\n");
        assert!(rep
            .headers
            .iter()
            .any(|(k, v)| *k == "X-Go-Pprof" && *v == "1"));
        // metricsServer 的未知子路径不是 pprof 路由（普通 404）。
        assert!(reply(PprofScope::MetricsServer, &r).await.is_none());

        let r = req("GET /debug/pprof/cmdline HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        // cargo test 下 argv 可能只有测试二进制自身一个元素，此时没有 NUL
        // 分隔符；多个参数时必须与 Go 的 `strings.Join(os.Args, "\x00")` 一致。
        let expected = std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            rep.body,
            expected.join("\0").into_bytes(),
            "argv 必须是 NUL 分隔"
        );
        assert_eq!(rep.body.contains(&0), expected.len() > 1);
        assert!(reply(
            PprofScope::MetricsServer,
            &req("GET /debug/pprof/cmdline HTTP/1.1\r\nHost: x\r\n\r\n")
        )
        .await
        .is_none());

        let r = req("GET /debug/pprof/trace?seconds=1 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 501);
        assert_eq!(rep.content_type, "text/plain; charset=utf-8");
        assert!(String::from_utf8_lossy(&rep.body).contains("not supported"));
        assert!(rep.headers.iter().any(|(k, _)| *k == "X-Go-Pprof"));
    }

    #[tokio::test]
    async fn index_is_go_like_html() {
        let r = req("GET /debug/pprof/ HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "text/html; charset=utf-8");
        let html = String::from_utf8(rep.body).unwrap();
        assert!(html.contains("<title>/debug/pprof/</title>"));
        for name in [
            "allocs",
            "block",
            "cmdline",
            "goroutine",
            "heap",
            "mutex",
            "profile",
            "symbol",
            "threadcreate",
            "trace",
        ] {
            assert!(
                html.contains(&format!("<a href='{name}?debug=1'>")),
                "{name}"
            );
        }
        // 与官方 metricsServer 一样，索引页也列 symbol / cmdline（cmdline 只是链接 404）。
        let rep = reply(
            PprofScope::MetricsServer,
            &req("GET /debug/pprof/ HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await
        .unwrap();
        assert_eq!(rep.status, 200);
    }

    #[tokio::test]
    async fn named_profiles_default_binary_and_debug_text() {
        for name in NAMED_PROFILES {
            let r = req(&format!(
                "GET /debug/pprof/{name} HTTP/1.1\r\nHost: x\r\n\r\n"
            ));
            let rep = reply(PprofScope::WebServer, &r).await.unwrap();
            assert_eq!(rep.status, 200, "{name}");
            assert_eq!(rep.content_type, "application/octet-stream", "{name}");
            assert!(!rep.body.is_empty(), "{name}");
            assert!(
                rep.headers.iter().any(|(k, v)| *k == "Content-Disposition"
                    && *v == format!("attachment; filename=\"{name}\"")),
                "{name}: {:?}",
                rep.headers
            );

            let r = req(&format!(
                "GET /debug/pprof/{name}?debug=1 HTTP/1.1\r\nHost: x\r\n\r\n"
            ));
            let rep = reply(PprofScope::WebServer, &r).await.unwrap();
            assert_eq!(rep.status, 200, "{name}");
            assert_eq!(rep.content_type, "text/plain; charset=utf-8", "{name}");
            let text = String::from_utf8(rep.body).unwrap();
            match name {
                "heap" | "allocs" => assert!(text.starts_with("heap profile: 1:"), "{text}"),
                "goroutine" => assert!(text.starts_with("goroutine profile: total 1"), "{text}"),
                "threadcreate" => {
                    assert!(text.starts_with("threadcreate profile: total 1"), "{text}")
                }
                "block" => assert!(text.starts_with("--- contention:"), "{text}"),
                "mutex" => assert!(text.starts_with("--- mutex:"), "{text}"),
                _ => unreachable!(),
            }
        }
    }

    /// `?seconds=`（delta）：非法值 400、与 debug 互斥 400。
    #[tokio::test]
    async fn delta_profile_errors_match_go() {
        for q in ["seconds=0", "seconds=abc", "seconds=-1", "seconds=1.5"] {
            let r = req(&format!(
                "GET /debug/pprof/heap?{q} HTTP/1.1\r\nHost: x\r\n\r\n"
            ));
            let rep = reply(PprofScope::WebServer, &r).await.unwrap();
            assert_eq!(rep.status, 400, "{q}");
            assert_eq!(
                rep.body, b"invalid value for \"seconds\" - must be a positive integer\n",
                "{q}"
            );
        }
        let r = req("GET /debug/pprof/heap?seconds=1&debug=1 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 400);
        assert_eq!(rep.body, b"seconds and debug params are incompatible\n");
    }

    /// 合成 protobuf 必须能被 `go tool pprof` 解析（这里用最小的 protobuf
    /// 字段扫描断言关键字段；外部验证见交付说明）。
    #[test]
    fn synthesized_profiles_have_valid_protobuf_shape() {
        // 最小 protobuf 扫描：把 (field, wire, payload) 收集出来。
        fn scan(mut data: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
            fn varint(data: &mut &[u8]) -> u64 {
                let mut out = 0u64;
                let mut shift = 0;
                loop {
                    let b = data[0];
                    *data = &data[1..];
                    out |= ((b & 0x7f) as u64) << shift;
                    if b & 0x80 == 0 {
                        return out;
                    }
                    shift += 7;
                }
            }
            let mut out = Vec::new();
            while !data.is_empty() {
                let key = varint(&mut data);
                let field = (key >> 3) as u32;
                let wire = (key & 7) as u32;
                match wire {
                    0 => {
                        let v = varint(&mut data);
                        out.push((field, wire, v.to_le_bytes().to_vec()));
                    }
                    2 => {
                        let len = varint(&mut data) as usize;
                        out.push((field, wire, data[..len].to_vec()));
                        data = &data[len..];
                    }
                    other => panic!("unexpected wire type {other}"),
                }
            }
            out
        }

        for (name, want_type, unit) in [
            ("heap", "inuse_space", "bytes"),
            ("allocs", "alloc_space", "bytes"),
            ("goroutine", "goroutine", "count"),
            ("threadcreate", "threadcreate", "count"),
            // period_type 是 contentions/count（delay/nanoseconds 仍是
            // sample_type 之一，由 default_sample_type 选中）。
            ("block", "delay", "count"),
            ("mutex", "delay", "count"),
        ] {
            let body = synthesize_profile(name, None);
            let fields = scan(&body);
            // 字符串表 index 0 必须为空串；所有 sample_type 都在表里。
            let strings: Vec<Vec<u8>> = fields
                .iter()
                .filter(|(f, w, _)| *f == 6 && *w == 2)
                .map(|(_, _, p)| p.clone())
                .collect();
            assert_eq!(strings.first().map(Vec::as_slice), Some(&b""[..]), "{name}");
            let sample_types: Vec<u64> = fields
                .iter()
                .filter(|(f, _, _)| *f == 1)
                .flat_map(|(_, _, p)| {
                    scan(p)
                        .into_iter()
                        .filter(|(f, w, _)| *f == 1 && *w == 0)
                        .map(|(_, _, v)| u64::from_le_bytes(v.try_into().unwrap()))
                })
                .collect();
            let has_type = sample_types
                .iter()
                .any(|i| strings.get(*i as usize).map(Vec::as_slice) == Some(want_type.as_bytes()));
            assert!(has_type, "{name} 缺少 sample_type {want_type}");
            let periods: Vec<(u32, u32, Vec<u8>)> = fields
                .iter()
                .filter(|(f, _, _)| *f == 11)
                .cloned()
                .collect();
            assert_eq!(periods.len(), 1, "{name}");
            let period_fields = scan(&periods[0].2);
            let unit_idx = period_fields
                .iter()
                .find(|(f, _, _)| *f == 2)
                .map(|(_, _, p)| u64::from_le_bytes(p.clone().try_into().unwrap()))
                .unwrap();
            assert_eq!(
                strings.get(unit_idx as usize).map(Vec::as_slice),
                Some(unit.as_bytes()),
                "{name}"
            );
            // 样本存在且 location_id=1；default_sample_type 指向字符串表。
            let samples: Vec<_> = fields.iter().filter(|(f, _, _)| *f == 2).collect();
            assert_eq!(samples.len(), 1, "{name}");
            let default_idx = fields
                .iter()
                .find(|(f, _, _)| *f == 14)
                .map(|(_, _, p)| u64::from_le_bytes(p.clone().try_into().unwrap()))
                .unwrap();
            assert_eq!(
                strings.get(default_idx as usize).map(Vec::as_slice),
                Some(want_type.as_bytes()),
                "{name}"
            );
        }
    }

    #[cfg(not(all(
        feature = "pprof",
        unix,
        not(target_os = "android"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[tokio::test]
    async fn profile_on_unsupported_platforms_is_synthetic_but_valid_pprof() {
        let r = req("GET /debug/pprof/profile?seconds=1 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "application/octet-stream");
        assert!(rep
            .headers
            .iter()
            .any(|(k, v)| *k == "Content-Disposition" && *v == "attachment; filename=\"profile\""));
        assert!(!rep.body.is_empty());
        // 合成 CPU profile 的 sample_type 是 samples/count + cpu/nanoseconds，
        // 并在 comment 里如实说明它不是逐栈采样。
        let body = String::from_utf8_lossy(&rep.body);
        assert!(body.contains("samples"), "缺少 samples sample_type");
        assert!(body.contains("cpu"), "缺少 cpu sample_type");
        assert!(
            body.contains("NFRP synthetic process-level CPU profile"),
            "缺失合成 profile 的说明 comment"
        );
    }
}
