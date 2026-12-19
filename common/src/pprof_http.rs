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
//! * `trace`：返回**结构合法的 Go 1.26 execution trace v2**（`go tool trace`
//!   可解析并打开）：一个合成 goroutine `nfrp_rust_runtime` 在请求时段内
//!   Running，挂在一个明确标了 synthetic 的 user task/region 下，并以进程
//!   工作集作为 Heap 指标；不是 Go runtime 的真实调度 trace。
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

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::http1;
use tokio::sync::{watch, Semaphore};

#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use std::sync::Mutex;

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
/// 合成 profile / trace 里唯一栈帧的地址（`nfrp_rust_runtime`）。
/// `/debug/pprof/symbol` 能把这个地址解析回同一个名字（其它地址不回映射行，
/// 与 Go 在 `runtime.FuncForPC` 返回 nil 时一致）。
const SYNTH_FRAME_PC: u64 = 0x1000;

/// 真实 sleep 的安全上限（Go 的 `time.Duration` 可表示 ~292 年；一个匿名
/// pprof 请求不该把连接挂那么久）。Go 的溢出语义先算（见
/// [`go_duration_for_seconds`]），正数再夹到这个上限。默认 30s profile、
/// 典型 1–60s 请求不受影响。
const MAX_PROFILE_WAIT: Duration = Duration::from_secs(300);

/// 同时处于 pprof「长等待」（profile / trace / 命名 profile delta）的请求上限。
///
/// 面板的共享连接闸门是 128；如果 128 个匿名 pprof 请求都在 sleep，普通
/// 面板请求会被挡在闸门外。这里给长等待单独限流（满了立即 503，不 sleep），
/// 即使客户端不守规矩也只占 16 个共享连接；其余请求快速返回。
const MAX_CONCURRENT_PPROF_WAITS: usize = 16;
static PPROF_WAIT_GATE: Semaphore = Semaphore::const_new(MAX_CONCURRENT_PPROF_WAITS);

/// Go runtime 的 `trace.Start` 是进程级单例：已有一个 trace 在采时，第二个
/// `/debug/pprof/trace` 立刻 500 `Could not enable tracing: execution tracer
/// already enabled`（官方实测）。这里用 tokio Mutex 模拟；drop 即释放，
/// 客户端取消/断开也会释放。
static TRACE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 客户端断开 / 请求作废的取消信号。
///
/// 连接层（raw TCP / TLS）在监听连接 EOF 时调用 [`PprofCancel::cancel`]；
/// pprof 的等待（以及后台 CPU 采集线程的 sleep）会立即结束，连接并发许可
/// 随之释放。HTTP.sys 路径拿不到可轮询的 EOF：它仍受 [`MAX_PROFILE_WAIT`]
/// 与 [`MAX_CONCURRENT_PPROF_WAITS`] 约束（见 dashboard / metrics 注释）。
#[derive(Clone, Default)]
pub struct PprofCancel {
    tx: Arc<watch::Sender<bool>>,
}

impl PprofCancel {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx: Arc::new(tx) }
    }

    /// 触发取消（幂等；可在任意线程调用）。
    pub fn cancel(&self) {
        self.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    /// 等待取消；已经取消则立即返回。
    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        // sender 在 Arc 里活着；`changed` 只会因 true 或 sender 关闭返回。
        let _ = rx.changed().await;
    }
}

/// Go `time.Duration(sec) * time.Second` 的 int64 溢出语义：
/// `(sec as i64).wrapping_mul(1_000_000_000)`；结果 <= 0（包括 `sec =
/// i64::MAX` → -1s）时 Go 的 `time.After` 立即触发 ⇒ 返回零等待。
/// 正数夹到 [`MAX_PROFILE_WAIT`]（安全上限）。
fn go_duration_for_seconds(sec: i64) -> Duration {
    let nanos = sec.wrapping_mul(1_000_000_000);
    if nanos <= 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(nanos as u64).min(MAX_PROFILE_WAIT)
    }
}

/// Go `time.Duration(sec * float64(time.Second))`（`trace` 的 float seconds）。
/// 越界 / NaN 的 float→int64 转换按 amd64 的行为得到 i64::MIN（负数 ⇒ 立即）；
/// 正数同样夹到 [`MAX_PROFILE_WAIT`]。
fn go_duration_for_seconds_f64(sec: f64) -> Duration {
    let nanos = sec * 1_000_000_000.0;
    let as_i64 = if !nanos.is_finite() || nanos >= 9_223_372_036_854_775_807.0 {
        i64::MIN
    } else {
        nanos as i64
    };
    if as_i64 <= 0 {
        Duration::ZERO
    } else {
        Duration::from_nanos(as_i64 as u64).min(MAX_PROFILE_WAIT)
    }
}

/// Go 1.26 `configureWriteDeadline`：`timeout := WriteTimeout + time.Duration(sec*1e9)`。
/// float→int64 越界（或 NaN/±Inf）在 amd64 上得到 `i64::MIN` ⇒ deadline 落到过去
/// ⇒ handler 写出的任何字节都失败，客户端看到的是**空连接关闭**（不是 HTTP 响应）。
/// 官方实测：trace 的 `NaN`/`Inf`/`1e10`、profile / 命名 delta 的 `i64::MAX` /
/// `1e10` 都是 0.00s 空响应；`1e309` 因 `ParseFloat` 返回 ErrRange（且 +Inf）
/// 被 `Trace` 回退到 1s（正常 200）。
fn go_write_deadline_overflow(sec: f64) -> bool {
    let nanos = sec * 1_000_000_000.0;
    !nanos.is_finite() || nanos >= 9_223_372_036_854_775_808.0
}

/// 去掉 Go 浮点字面量里的下划线：只能夹在数字之间（`1_0` / `1_000.5` 合法，
/// `1__0` / `_1` / `1_` 非法）。
fn strip_go_underscores(s: &str, is_digit: impl Fn(char) -> bool) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    for (i, c) in chars.iter().enumerate() {
        if *c == '_' {
            let prev = i.checked_sub(1).and_then(|j| chars.get(j)).copied();
            let next = chars.get(i + 1).copied();
            if !prev.is_some_and(&is_digit) || !next.is_some_and(&is_digit) {
                return None;
            }
        } else {
            out.push(*c);
        }
    }
    Some(out)
}

/// Go `strconv.ParseFloat` 的十六进制浮点分支（`0x1.8p1`、`0x.8p1` 等；
/// Go 要求必须有 `p`/`P` 指数）。
fn parse_go_hex_float(rest: &str) -> Option<f64> {
    let (mant, exp_part) = rest
        .find(['p', 'P'])
        .map(|i| (&rest[..i], Some(&rest[i + 1..])))
        .unwrap_or((rest, None));
    let exp_part = exp_part?;
    let exp_clean = strip_go_underscores(exp_part, |c| c.is_ascii_digit())?;
    let exp: i32 = exp_clean.parse().ok()?;
    let (ip, fp) = mant.split_once('.').unwrap_or((mant, ""));
    let ip = strip_go_underscores(ip, |c| c.is_ascii_hexdigit())?;
    let fp = strip_go_underscores(fp, |c| c.is_ascii_hexdigit())?;
    if ip.is_empty() && fp.is_empty() {
        return None;
    }
    let mut value = 0f64;
    for c in ip.chars().chain(fp.chars()) {
        value = value * 16.0 + f64::from(c.to_digit(16)?);
    }
    if !value.is_finite() {
        return None;
    }
    let value = value * 2f64.powi(exp - 4 * fp.len() as i32);
    // 有限字面量溢出到 Inf：Go 返回 ErrRange（Trace 会回退 1s）。
    if value.is_infinite() {
        None
    } else {
        Some(value)
    }
}

/// Go `strconv.ParseFloat` 的小等价物（`trace` 的 `seconds` 用）：
/// 支持十进制 / 十六进制浮点、数字间下划线、`NaN`（不带符号）、
/// `±Inf` / `±Infinity`（大小写不敏感）。有限字面量溢出到 `±Inf` 时返回
/// `None`（Go `ErrRange` → `Trace` 回退 1s）。
fn parse_go_float(raw: &str) -> Option<f64> {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "nan" => return Some(f64::NAN),
        "inf" | "+inf" | "infinity" | "+infinity" => return Some(f64::INFINITY),
        "-inf" | "-infinity" => return Some(f64::NEG_INFINITY),
        _ => {}
    }
    let (neg, body) = if let Some(r) = raw.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = raw.strip_prefix('+') {
        (false, r)
    } else {
        (false, raw)
    };
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let value = parse_go_hex_float(hex)?;
        return Some(if neg { -value } else { value });
    }
    let clean = strip_go_underscores(body, |c| c.is_ascii_digit())?;
    let text = if neg { format!("-{clean}") } else { clean };
    let value = text.parse::<f64>().ok()?;
    if value.is_infinite() || value.is_nan() {
        return None;
    }
    Some(value)
}

/// Go `path.Clean`（gorilla/mux `cleanPath` 的语义：折叠 `//`、去掉 `.`、
/// 解析 `..`；保留末尾 `/`，根永远 `/`）。
fn go_clean_path(path: &str) -> String {
    let trailing = path.ends_with('/') && path != "/";
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut cleaned = String::from("/");
    cleaned.push_str(&segments.join("/"));
    if trailing && cleaned != "/" {
        cleaned.push('/');
    }
    cleaned
}

/// 按 Go `url.URL.String()` 的 path 转义近似（RFC 3986 path 允许的字符原样，
/// 其余 `%XX` 大写）。用于 301 `Location`。
fn encode_location_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let allowed = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            );
        if allowed {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// gorilla/mux 的 clean-path 301：解码后的 `URL.Path` 若含 `//` / `.` / `..`
/// 就返回应当 301 的 `Location`（保留原始 query），否则 `None`。
///
/// 官方实测（mux 默认 `SkipClean=false`，在鉴权之前）：
/// `/api//serverinfo` → `/api/serverinfo`；`/api/v2//clients` →
/// `/api/v2/clients`；`/api/v2/clients/..%2F..%2Fusers?x=1` → `/api/users?x=1`；
/// `/debug/pprof//` → `/debug/pprof/`；`/static//app.js` → `/static/app.js`。
/// 301 响应为空 body、无 Content-Type（不是 `http.Redirect` 的 HTML body）。
pub fn clean_path_redirect(path: &str, query: &str) -> Option<String> {
    let decoded = http1::percent_decode_path(path);
    if !decoded.starts_with('/') {
        return None;
    }
    let cleaned = go_clean_path(&decoded);
    if cleaned == decoded {
        return None;
    }
    let mut location = encode_location_path(&cleaned);
    if !query.is_empty() {
        location.push('?');
        location.push_str(query);
    }
    Some(location)
}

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
    /// Go 1.26 的 `configureWriteDeadline` 溢出：write deadline 落到过去，
    /// 响应一个字都写不出去，客户端看到的是**空连接关闭**（不是 HTTP 响应）。
    /// 由调用方决定如何实现（raw 流直接关闭；HTTP.sys 用 200 空 body 近似）。
    pub silent: bool,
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
            silent: false,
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
            silent: false,
        }
    }

    /// 无 HTTP 响应（close connection without bytes）。见 [`Self::silent`]。
    fn silent_reply() -> Self {
        Self {
            status: 0,
            content_type: "",
            body: Vec::new(),
            headers: Vec::new(),
            silent: true,
        }
    }

    pub fn is_silent(&self) -> bool {
        self.silent
    }
}

/// 处理一条命中 pprof 路由的请求（`route` 返回 `Some` 时调用）。
///
/// 返回 `None` 表示它不是这个 scope 的 pprof 路径（调用方走普通 404）。
/// 这里**不检查** `pprof_enable` 与 Basic Auth：两个监听器的鉴权顺序不同
/// （`webServer` 匿名、`metricsServer` 需要鉴权），由调用方决定。
pub async fn reply(scope: PprofScope, req: &http1::Request) -> Option<PprofReply> {
    reply_cancellable(scope, req, None).await
}

/// 带取消信号的 [`reply`]：等待型处理器（profile / trace / named delta）在
/// `cancel` 被触发后立即返回 499，不再占着连接。
pub async fn reply_cancellable(
    scope: PprofScope,
    req: &http1::Request,
    cancel: Option<PprofCancel>,
) -> Option<PprofReply> {
    let route = route(scope, req.path.as_str())?;
    Some(match route {
        PprofRoute::Index => PprofReply {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: pprof_index_html().into_bytes(),
            headers: vec![("X-Content-Type-Options", "nosniff")],
            silent: false,
        },
        PprofRoute::Cmdline => PprofReply::text(200, cmdline_body()),
        PprofRoute::Profile => profile_reply(req, cancel.as_ref()).await,
        PprofRoute::Symbol => symbol_reply(req),
        PprofRoute::Trace => trace_reply(req, cancel.as_ref()).await,
        PprofRoute::Named(name) => named_profile_reply(name, req, cancel.as_ref()).await,
        PprofRoute::UnknownProfile => PprofReply::text(404, "Unknown profile\n"),
    })
}

/// 一边等待 pprof 响应，一边监视 raw TCP / TLS 连接是否已被客户端关闭。
///
/// **只用于 raw 流**（`dashboard::run_with_tls` / `metrics_http::run*`）：
/// HTTP.sys 的 `HttpSysVisitor::poll_read` 在请求体读完后会立刻返回 0，无法
/// 用来区分「客户端断开」和「正常无更多数据」，所以 HTTP.sys 路径仍用
/// [`reply`]（由 [`MAX_PROFILE_WAIT`] 与 [`MAX_CONCURRENT_PPROF_WAITS`] 兜底）。
///
/// 客户端关闭连接后（与 Go 的 request context 取消同口径），取消信号会中止
/// sleep / CPU 采集等待并回 499；调用方随后写响应失败也无妨，连接任务的
/// permit 会立即释放。
pub async fn reply_watching_disconnect<S>(
    scope: PprofScope,
    req: &http1::Request,
    stream: &mut S,
) -> Option<PprofReply>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;

    let cancel = PprofCancel::new();
    let mut fut = Box::pin(reply_cancellable(scope, req, Some(cancel.clone())));
    let mut probe = [0u8; 1];
    loop {
        tokio::select! {
            // 先轮询 handler：立即完成的 index/symbol/heap 等在客户端半关写
            // （EOF 同时 ready）时仍应回 200，而不是误判为取消。
            biased;
            reply = &mut fut => return reply,
            read = stream.read(&mut probe) => match read {
                Ok(0) | Err(_) => {
                    cancel.cancel();
                    // 与 Go request context 取消同口径：handler 仍会写回最终
                    // 响应（trace/profile = 更短的 200；命名 delta = 500
                    // `context canceled\n`）。等它收尾（最多 1s），超时才 499。
                    return match tokio::time::timeout(Duration::from_secs(1), &mut fut).await {
                        Ok(reply) => reply,
                        Err(_) => Some(cancelled_reply()),
                    };
                }
                // 期望之外的多余字节（例如未声明的尾随数据）：忽略它继续等响应。
                Ok(_) => {}
            },
        }
    }
}

fn cancelled_reply() -> PprofReply {
    PprofReply::text(499, "client disconnected\n")
}

fn busy_reply() -> PprofReply {
    PprofReply::text(
        503,
        "pprof busy: too many concurrent profile/trace requests; retry later\n",
    )
}

/// 等待 `duration`；`None` 时就是普通 sleep；有取消信号时立即返回 `false`。
/// `duration == 0`（Go duration 溢出 ⇒ 立即）时甚至不创建 timer。
async fn sleep_or_cancel(duration: Duration, cancel: Option<&PprofCancel>) -> bool {
    if cancel.is_some_and(PprofCancel::is_cancelled) {
        return false;
    }
    if duration.is_zero() {
        return true;
    }
    match cancel {
        Some(cancel) => tokio::select! {
            _ = tokio::time::sleep(duration) => true,
            _ = cancel.cancelled() => false,
        },
        None => {
            tokio::time::sleep(duration).await;
            true
        }
    }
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
/// `runtime.FuncForPC`，也没有运行期符号表；唯一能解析的是合成 profile /
/// trace 使用的栈帧地址 `0x1000` → `nfrp_rust_runtime`。其它非零地址不输出
/// 映射行（与 Go 对 `FuncForPC == nil` 的地址直接跳过完全同形）。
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
        if pc == SYNTH_FRAME_PC {
            body.push_str(&format!("{pc:#x} nfrp_rust_runtime\n"));
        }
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

async fn profile_reply(req: &http1::Request, cancel: Option<&PprofCancel>) -> PprofReply {
    let secs = form_seconds_i64(req)
        .filter(|v| *v > 0)
        .unwrap_or(PROFILE_DEFAULT_SECS);
    // Go `configureWriteDeadline` 溢出（例如 seconds=i64::MAX 或 1e10）：
    // deadline 落到过去，官方返回空连接关闭（不是 200/500）。
    if go_write_deadline_overflow(secs as f64) {
        return PprofReply::silent_reply();
    }
    // Go 的 `time.Duration(sec)*time.Second` 溢出语义：`i64::MAX` 秒会绕成
    // -1s ⇒ 立即返回；正数再夹到安全上限。长等待另有独立闸门，避免占满
    // 面板的 128 连接并发额度。
    let wait = go_duration_for_seconds(secs);
    let _wait_permit = if wait.is_zero() {
        None
    } else {
        match PPROF_WAIT_GATE.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return busy_reply(),
        }
    };
    let cancel_for_task = cancel.cloned();
    let mut task = tokio::task::spawn_blocking(move || capture_for_duration(wait, cancel_for_task));
    let joined = match cancel {
        Some(cancel) => {
            tokio::select! {
                joined = &mut task => joined,
                _ = cancel.cancelled() => {
                    // 官方在 request context 取消后仍会写回一个更短的 200
                    // profile（不是 499）。等阻塞采集线程按 50ms 粒度收尾
                    // （最多 500ms），同时避免 PROFILE_LOCK 仍被占着时释放
                    // 等待闸门导致下一个 profile 撞 500。
                    match tokio::time::timeout(Duration::from_millis(500), &mut task).await {
                        Ok(joined) => joined,
                        Err(_) => return cancelled_reply(),
                    }
                }
            }
        }
        None => task.await,
    };
    match joined {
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

/// `/debug/pprof/trace`：等待 `seconds`（默认 1s，官方 `time.Duration` 语义），
/// 然后返回一份**结构合法、`go tool trace` 能打开的 Go 1.26 trace v2**。
///
/// Rust 进程没有 Go runtime 的调度器事件。这里不返回 501，也不伪造随机字节，
/// 而是把 NFRP 进程如实建模为一个合成 goroutine（`nfrp_rust_runtime`）：
/// 在请求时段内它一直 Running，挂在一个 user task + region 下（名字里写明
/// synthetic），并在几个时间点记录进程工作集（`/memory/classes/heap/objects:bytes`）。
/// `go tool trace` 的 Goroutines / User Tasks / User Regions / Heap 视图都能
/// 展示这些事件；但它们不是 Go runtime 的真实调度 / 阻塞 / GC 事件。
///
/// 线格式见 Go 1.26 `internal/trace/tracev2`：`go 1.26 trace\0\0\0` 头 +
/// `EventBatch`（gen/M/时间戳/长度）+ 事件；generation 以 `EvEndOfGeneration`
/// 结束，必须带 `EvFrequency` 与 `EvClockSnapshot`。时间戳单位是 ns（freq=1e9）。
async fn trace_reply(req: &http1::Request, cancel: Option<&PprofCancel>) -> PprofReply {
    // Go `strconv.ParseFloat` + `if sec <= 0 || err != nil { sec = 1 }`：
    // NaN 不满足 `<= 0`；`1e309` 是 ErrRange（回退 1s）；`1_0` / `0x1p2`
    // 是合法 Go 浮点字面量。
    let secs = form_value(req, "seconds")
        .and_then(|v| parse_go_float(&v))
        .unwrap_or(TRACE_DEFAULT_SECS);
    let secs = if secs <= 0.0 {
        TRACE_DEFAULT_SECS
    } else {
        secs
    };
    // 官方 `configureWriteDeadline`: float→int64 溢出 ⇒ deadline 落在过去，
    // 写出的字节全部失败 ⇒ 客户端看到空连接关闭（NaN/Inf/1e10 等）。
    if go_write_deadline_overflow(secs) {
        return PprofReply::silent_reply();
    }
    // Go `trace.Start` 是进程级单例：第二个并发 trace 立刻 500。
    let Ok(_trace_guard) = TRACE_LOCK.try_lock() else {
        return PprofReply::text(
            500,
            "Could not enable tracing: execution tracer already enabled\n",
        );
    };
    let wait = go_duration_for_seconds_f64(secs);
    let _wait_permit = if wait.is_zero() {
        None
    } else {
        match PPROF_WAIT_GATE.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => return busy_reply(),
        }
    };
    let wall_start = SystemTime::now();
    let rss_start = process_memory_bytes();
    let started = std::time::Instant::now();
    let completed = sleep_or_cancel(wait, cancel).await;
    let elapsed = started.elapsed();
    let rss_end = process_memory_bytes();
    // 客户端提前关闭（EOF）时像 Go 的 request context 取消一样立即收尾：
    // 官方此时仍写回一个**更短的 200 trace**（不是 499/错误）。1ms 下限避免
    // 0 长度；正常路径用请求的 wait（上限 300s）。
    let trace_duration = if completed { wait } else { elapsed };
    let trace = synthesize_execution_trace(
        trace_duration.max(Duration::from_millis(1)),
        wall_start,
        rss_start,
        rss_end,
    );
    PprofReply::octet(trace, Some("trace"))
}

// ---------------------------------------------------------------------------
// Go 1.26 execution trace v2（`internal/trace/tracev2`）合成器
// ---------------------------------------------------------------------------
//
// 线格式（Go 1.26 `internal/trace/version` + `raw/writer.go`）：
//   `go 1.26 trace\0\0\0` 头
//   EventBatch = 0x01, gen(uvarint), M ID(uvarint), 批次基准时间戳(uvarint),
//                data 长度(uvarint), data
//   data 里是「事件类型字节 + 参数 uvarint…」；timed 事件的第一个参数是相对
//   上一个同 M 事件时间戳的 **dt**（不是绝对时间）。
//   generation 以独立的 0x34（`EvEndOfGeneration`）字节结束。
// 一个 generation 必须带 `EvFrequency` + `EvClockSnapshot`（Go 1.25+），
// 否则 `internal/trace.readGeneration` 直接报错。
//
// 事件号/参数顺序来自 `internal/trace/tracev2/events.go` 的 `specs` 表。
// 这里只发合成 trace 需要的最小集合（proc/goroutine/task/region/heap metric）。

const GO_TRACE_HEADER: &[u8] = b"go 1.26 trace\0\0\0";

const TR_EV_EVENT_BATCH: u8 = 1;
const TR_EV_STACKS: u8 = 2;
const TR_EV_STACK: u8 = 3;
const TR_EV_STRINGS: u8 = 4;
const TR_EV_STRING: u8 = 5;
const TR_EV_FREQUENCY: u8 = 8;
const TR_EV_PROC_START: u8 = 10;
const TR_EV_PROC_STOP: u8 = 11;
const TR_EV_PROC_STATUS: u8 = 13;
const TR_EV_GO_CREATE: u8 = 14;
const TR_EV_GO_START: u8 = 16;
const TR_EV_GO_DESTROY: u8 = 17;
const TR_EV_HEAP_ALLOC: u8 = 37;
const TR_EV_USER_TASK_BEGIN: u8 = 40;
const TR_EV_USER_TASK_END: u8 = 41;
const TR_EV_USER_REGION_BEGIN: u8 = 42;
const TR_EV_USER_REGION_END: u8 = 43;
const TR_EV_SYNC: u8 = 50;
const TR_EV_CLOCK_SNAPSHOT: u8 = 51;
const TR_EV_END_OF_GENERATION: u8 = 52;

/// 结构批次（sync/strings/stacks）用的 M ID（`NoThread = ^uint64(0)`）。
const TR_NO_THREAD: u64 = u64::MAX;
/// 合成 trace 的时间戳频率：每秒 1e9 个 tick ⇒ 时间戳就是纳秒。
const TR_FREQUENCY: u64 = 1_000_000_000;
/// trace 起始时间戳（1ms，避免 0 被当成 "未设置"）。
const TR_BASE_TS: u64 = 1_000_000;
/// 合成 goroutine / P / M 的 ID。
const TR_G: u64 = 1;
const TR_P: u64 = 1;
const TR_M: u64 = 1;

fn trace_event(out: &mut Vec<u8>, typ: u8, args: &[u64]) {
    out.push(typ);
    for arg in args {
        put_varint(out, *arg);
    }
}

/// 写一个 timed 事件：第一个参数是相对 `last` 的 dt；随后把 `last` 前进到 `at`。
fn trace_timed_event(out: &mut Vec<u8>, typ: u8, at: u64, last: &mut u64, args: &[u64]) {
    out.push(typ);
    put_varint(out, at.saturating_sub(*last));
    for arg in args {
        put_varint(out, *arg);
    }
    *last = at;
}

fn trace_batch(out: &mut Vec<u8>, generation: u64, m: u64, ts: u64, data: &[u8]) {
    out.push(TR_EV_EVENT_BATCH);
    put_varint(out, generation);
    put_varint(out, m);
    put_varint(out, ts);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// 构造一份 Go 1.26 trace v2（`go tool trace` 可解析、可打开）。
///
/// 模型：一个 synthetic goroutine（G1/M1/P1，`nfrp_rust_runtime`）在
/// `duration` 内一直 Running，并挂在一个 user task + region（名字含 synthetic）
/// 下；在时段内 5 个时间点写入进程工作集作为 Heap 指标（首尾是实测值，中间
/// 线性插值）。这不是 Go runtime 的真实调度 trace —— 没有 Go 的 GC/阻塞/系统
/// 调用事件；但它是**合法**的 trace，且明确标了 synthetic。
fn synthesize_execution_trace(
    duration: Duration,
    wall_start: SystemTime,
    rss_start: u64,
    rss_end: u64,
) -> Vec<u8> {
    let mut out = GO_TRACE_HEADER.to_vec();
    let wall = wall_start.duration_since(UNIX_EPOCH).unwrap_or_default();

    // --- generation 1：同步批次（freq + clock snapshot）---
    let mut sync_data = Vec::new();
    trace_event(&mut sync_data, TR_EV_SYNC, &[]);
    trace_event(&mut sync_data, TR_EV_FREQUENCY, &[TR_FREQUENCY]);
    trace_event(
        &mut sync_data,
        TR_EV_CLOCK_SNAPSHOT,
        &[
            0,
            TR_BASE_TS,
            wall.as_secs(),
            u64::from(wall.subsec_nanos()),
        ],
    );
    trace_batch(&mut out, 1, TR_NO_THREAD, TR_BASE_TS, &sync_data);

    // --- 字符串表（ID 0 保留为空串；这里只发 1..=4）---
    const TASK_NAME: &[u8] =
        b"NFRP synthetic execution trace: no Go runtime; one synthetic goroutine models the NFRP process";
    const REGION_NAME: &[u8] = b"trace capture (synthetic, Go 1.26 wire format)";
    let mut strings_data = vec![TR_EV_STRINGS];
    for (id, s) in [
        (1u64, &b"nfrp_rust_runtime"[..]),
        (2u64, &b"<nfrp-rust-runtime>"[..]),
        (3u64, TASK_NAME),
        (4u64, REGION_NAME),
    ] {
        strings_data.push(TR_EV_STRING);
        put_varint(&mut strings_data, id);
        put_varint(&mut strings_data, s.len() as u64);
        strings_data.extend_from_slice(s);
    }
    trace_batch(&mut out, 1, TR_NO_THREAD, TR_BASE_TS, &strings_data);

    // --- 栈表：栈 1 = 一帧 nfrp_rust_runtime（PC=0x1000，与合成 pprof 一致）---
    let mut stacks_data = vec![TR_EV_STACKS, TR_EV_STACK];
    for v in [1u64, 1, SYNTH_FRAME_PC, 1, 2, 1] {
        put_varint(&mut stacks_data, v);
    }
    trace_batch(&mut out, 1, TR_NO_THREAD, TR_BASE_TS, &stacks_data);

    // --- 事件批次（M=1）：初始化 P/G、task/region、heap 指标、收尾 ---
    let mut ev = Vec::new();
    let mut last = TR_BASE_TS;
    let mut at = last + 1;

    trace_timed_event(&mut ev, TR_EV_PROC_STATUS, at, &mut last, &[TR_P, 2]); // ProcIdle
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_PROC_START, at, &mut last, &[TR_P, 1]);
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_GO_CREATE, at, &mut last, &[TR_G, 1, 1]);
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_GO_START, at, &mut last, &[TR_G, 1]);
    at = last + 1;
    trace_timed_event(
        &mut ev,
        TR_EV_USER_TASK_BEGIN,
        at,
        &mut last,
        &[1, 0, 3, 1], // task=1, parent=NoTask, name=string 3, stack=1
    );
    at = last + 1;
    trace_timed_event(
        &mut ev,
        TR_EV_USER_REGION_BEGIN,
        at,
        &mut last,
        &[1, 4, 1], // task=1, name=string 4, stack=1
    );

    // 请求时段：region 覆盖 duration；heap 指标取 5 个点（首尾实测，中间线性）。
    let duration_ns = u64::try_from(duration.as_nanos())
        .unwrap_or(u64::MAX)
        .max(1);
    let region_start = last;
    let region_end = region_start.saturating_add(duration_ns);
    let delta = rss_end.saturating_sub(rss_start);
    for (num, value) in [
        (0u64, rss_start),
        (1, rss_start.saturating_add(delta / 4)),
        (2, rss_start.saturating_add(delta / 2)),
        (3, rss_start.saturating_add(delta.saturating_mul(3) / 4)),
        (4, rss_end),
    ] {
        // 时间点按 duration 的 0/4, 1/4 … 4/4；值按同比例插值。
        let ts = region_start.saturating_add(duration_ns.saturating_mul(num) / 4);
        trace_timed_event(&mut ev, TR_EV_HEAP_ALLOC, ts, &mut last, &[value]);
    }
    trace_timed_event(
        &mut ev,
        TR_EV_USER_REGION_END,
        region_end,
        &mut last,
        &[1, 4, 1],
    );
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_USER_TASK_END, at, &mut last, &[1, 1]);
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_GO_DESTROY, at, &mut last, &[]);
    at = last + 1;
    trace_timed_event(&mut ev, TR_EV_PROC_STOP, at, &mut last, &[]);

    trace_batch(&mut out, 1, TR_M, TR_BASE_TS, &ev);
    out.push(TR_EV_END_OF_GENERATION);
    out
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
    capture_for_duration(
        go_duration_for_seconds(seconds.min(i64::MAX as u64) as i64),
        None,
    )
}

/// 与 [`capture_cpu_profile`] 相同，但等待时间已按 Go duration 语义算好，
/// 且每 50ms 检查一次取消信号（客户端断开时尽快结束，释放 PROFILE_LOCK）。
#[cfg(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn capture_for_duration(duration: Duration, cancel: Option<PprofCancel>) -> Result<Vec<u8>> {
    let _one_at_a_time = PROFILE_LOCK
        .try_lock()
        .map_err(|_| anyhow::anyhow!("another CPU profile is already running"))?;

    let guard = pprof::ProfilerGuardBuilder::default()
        .frequency(SAMPLE_HZ)
        .blocklist(&["libc", "libgcc", "pthread", "vdso"])
        .build()
        .context("启动 CPU profiler 失败（内核不支持 perf 事件？）")?;

    let _ = blocking_sleep_or_cancel(duration, cancel.as_ref());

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
    capture_for_duration(
        go_duration_for_seconds(seconds.min(i64::MAX as u64) as i64),
        None,
    )
}

/// 与 [`capture_cpu_profile`] 相同，但等待时间已按 Go duration 语义算好，
/// 且每 50ms 检查一次取消信号（客户端断开时尽快结束）。
#[cfg(not(all(
    feature = "pprof",
    unix,
    not(target_os = "android"),
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn capture_for_duration(duration: Duration, cancel: Option<PprofCancel>) -> Result<Vec<u8>> {
    let start = process_cpu_nanos();
    let _ = blocking_sleep_or_cancel(duration, cancel.as_ref());
    let end = process_cpu_nanos();
    // 空闲进程的 CPU 时间差可能为 0（getrusage 是微秒级）；给个下限
    // （至少 1ms）避免 profile 里出现 1ns 这种不像 CPU 采样的数字。
    let floor = duration.as_secs().saturating_mul(1_000_000).max(1_000_000);
    let cpu_nanos = end.saturating_sub(start).max(floor);
    Ok(synthesize_cpu_profile(cpu_nanos, duration.as_secs()))
}

/// 阻塞线程里的取消感知 sleep（50ms 粒度）；返回是否等满。
fn blocking_sleep_or_cancel(duration: Duration, cancel: Option<&PprofCancel>) -> bool {
    let deadline = std::time::Instant::now() + duration;
    loop {
        if cancel.is_some_and(PprofCancel::is_cancelled) {
            return false;
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        std::thread::sleep((deadline - now).min(Duration::from_millis(50)));
    }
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

async fn named_profile_reply(
    name: &'static str,
    req: &http1::Request,
    cancel: Option<&PprofCancel>,
) -> PprofReply {
    // `seconds` 参数：delta profile（Go 1.26 的 serveDeltaProfile 语义）。
    if let Some(raw) = form_value(req, "seconds").filter(|s| !s.is_empty()) {
        let Some(secs) = raw.parse::<i64>().ok().filter(|v| *v > 0) else {
            return PprofReply::text(
                400,
                "invalid value for \"seconds\" - must be a positive integer\n",
            );
        };
        // 官方 `configureWriteDeadline` 在 debug 兼容性检查**之前**；溢出时
        // 连 400 错误都写不出去 → 空连接关闭。
        if go_write_deadline_overflow(secs as f64) {
            return PprofReply::silent_reply();
        }
        if form_debug(req) != 0 {
            return PprofReply::text(400, "seconds and debug params are incompatible\n");
        }
        // 与官方一致：`time.Duration(sec)*time.Second`（有符号溢出语义）；
        // `i64::MAX` 秒绕成负数 ⇒ 立即；正数夹到安全上限，长等待另过独立
        // 闸门，客户端断开时立即取消（不占着共享连接额度）。
        let wait = go_duration_for_seconds(secs);
        let _wait_permit = if wait.is_zero() {
            None
        } else {
            match PPROF_WAIT_GATE.try_acquire() {
                Ok(permit) => Some(permit),
                Err(_) => return busy_reply(),
            }
        };
        if !sleep_or_cancel(wait, cancel).await {
            // 官方 `serveDeltaProfile` 在 `r.Context().Done()` 分支
            // `serveError(500, "context canceled")`（body 17 字节）。
            return PprofReply::text(500, "context canceled\n");
        }
        return PprofReply::octet(
            synthesize_profile(name, Some(wait.as_secs())),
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

/// 当前进程的 OS 线程数：作为 Rust 侧没有 Go scheduler 时的“goroutine 数”
/// 与“已创建线程数”的近似（取不到时退回 1）。样本里会带 comment 说明。
#[cfg(target_os = "linux")]
fn process_thread_count() -> u64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                if let Ok(n) = rest.trim().parse::<u64>() {
                    return n.max(1);
                }
            }
        }
    }
    1
}

#[cfg(windows)]
fn process_thread_count() -> u64 {
    windows_thread_count()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn process_thread_count() -> u64 {
    1
}

#[cfg(windows)]
fn windows_thread_count() -> u64 {
    #[repr(C)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> *mut core::ffi::c_void;
        fn Thread32First(snapshot: *mut core::ffi::c_void, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: *mut core::ffi::c_void, entry: *mut ThreadEntry32) -> i32;
        fn GetCurrentProcessId() -> u32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        // INVALID_HANDLE_VALUE 是 (HANDLE)-1。
        if snapshot.is_null() || snapshot == usize::MAX as *mut core::ffi::c_void {
            return 1;
        }
        let mut entry: ThreadEntry32 = std::mem::zeroed();
        entry.dw_size = std::mem::size_of::<ThreadEntry32>() as u32;
        let pid = GetCurrentProcessId();
        let mut count = 0u64;
        let mut more = Thread32First(snapshot, &mut entry) != 0;
        while more {
            if entry.th32_owner_process_id == pid {
                count += 1;
            }
            more = Thread32Next(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
        count.max(1)
    }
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
    put_u64_field(&mut location, 3, SYNTH_FRAME_PC);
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
    let threads = process_thread_count();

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
            vec![threads as i64],
            ("goroutine", "count"),
            1,
            "goroutine",
        ),
        "threadcreate" => (
            &[("threadcreate", "count")],
            vec![threads as i64],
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

    // Go 的 `go tool pprof -top` 会把 comment 打印在头部；明确说明这些数据是
    // 合成的、以及近似值的来源（避免把 OS 线程数 / 工作集误当作 Go runtime 数据）。
    let comment = match name {
        "heap" => Some(
            "NFRP synthetic heap profile: no Rust heap sampler; inuse/alloc size approximates \
             the process working set",
        ),
        "allocs" => Some(
            "NFRP synthetic alloc profile: no Rust heap sampler; alloc/inuse size approximates \
             the process working set",
        ),
        "goroutine" => Some(
            "NFRP synthetic goroutine profile: no Go scheduler; one sample models the process, \
             value = current OS thread count",
        ),
        "threadcreate" => Some(
            "NFRP synthetic threadcreate profile: value = current OS thread count \
             (no thread-creation sampling)",
        ),
        "block" => Some(
            "NFRP synthetic block profile: Rust runtime has no block contention sampler; \
             empty sample",
        ),
        _ => Some(
            "NFRP synthetic mutex profile: Rust runtime has no mutex contention sampler; \
             empty sample",
        ),
    };

    encode_synthetic_profile(SynthSpec {
        types,
        values,
        period_type,
        period,
        default_type,
        comment,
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
    let threads = process_thread_count();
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
        "goroutine" => format!(
            "goroutine profile: total {threads}\n\
             {threads} @ 0x1000\n\
             #\t0x1000\tnfrp_rust_runtime\t<nfrp-rust-runtime>:1\n"
        ),
        "threadcreate" => format!(
            "threadcreate profile: total {threads}\n\
             {threads} @ 0x1000\n\
             #\t0x1000\tnfrp_rust_runtime\t<nfrp-rust-runtime>:1\n"
        ),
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

    /// TRACE_LOCK 是进程级单例（官方 trace.Start 语义）；并行测试里多个
    /// trace 用例会互相撞 500，这里把它们串行化。
    static TEST_TRACE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
        assert_eq!(rep.body, b"num_symbols: 1\n0x1000 nfrp_rust_runtime\n");

        // GET raw query（不带 `addr=`）同样按 `+` 切：0x1000 能解析，未知地址跳过。
        let r = req("GET /debug/pprof/symbol?0x1000+0xdead+0 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.body, b"num_symbols: 1\n0x1000 nfrp_rust_runtime\n");

        let r = req("POST /debug/pprof/symbol HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
        let rep = reply(PprofScope::MetricsServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert!(rep.body.starts_with(b"num_symbols: 1\n"));
    }

    #[tokio::test]
    async fn unknown_profile_and_trace_and_cmdline_shapes() {
        let _trace_serial = TEST_TRACE_SERIAL.lock().await;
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

        let r = req("GET /debug/pprof/trace?seconds=0.05 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "application/octet-stream");
        assert!(rep
            .headers
            .iter()
            .any(|(k, v)| *k == "Content-Disposition" && *v == "attachment; filename=\"trace\""));
        assert!(!rep.headers.iter().any(|(k, _)| *k == "X-Go-Pprof"));
        assert!(rep.body.starts_with(b"go 1.26 trace\0\0\0"));
        assert!(rep.body.ends_with(&[TR_EV_END_OF_GENERATION]));
    }

    /// 合成的 execution trace 必须是合法的 Go 1.26 trace v2 线格式：
    /// 头、EventBatch 分帧、sync/strings/stacks/事件批次、EndOfGeneration，
    /// 以及 region 时长 = 请求的 `seconds`（这里 250ms）。
    #[test]
    fn execution_trace_is_valid_go_1_26_wire_format() {
        fn rd(data: &mut &[u8]) -> u64 {
            let mut out = 0u64;
            let mut shift = 0u32;
            loop {
                let b = data[0];
                *data = &data[1..];
                out |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    return out;
                }
                shift += 7;
            }
        }

        const HDR: &[u8] = b"go 1.26 trace\0\0\0";
        let duration_ns = 250_000_000u64;
        let body = synthesize_execution_trace(
            Duration::from_millis(250),
            SystemTime::now(),
            12_000_000,
            12_400_000,
        );
        assert!(body.starts_with(HDR), "trace 必须带 go 1.26 头");
        let mut rest = &body[HDR.len()..];

        let mut saw_sync = false;
        let mut saw_strings = false;
        let mut saw_stacks = false;
        let mut saw_eog = false;
        let mut strings = Vec::<u8>::new();
        let mut timed: Vec<(u8, u64, Vec<u64>)> = Vec::new();

        while !rest.is_empty() {
            if rest[0] == TR_EV_END_OF_GENERATION {
                assert_eq!(rest.len(), 1, "EndOfGeneration 必须单独结尾");
                saw_eog = true;
                rest = &rest[1..];
                break;
            }
            assert_eq!(rest[0], TR_EV_EVENT_BATCH, "批次必须以 EventBatch 开头");
            rest = &rest[1..];
            let generation = rd(&mut rest);
            let m = rd(&mut rest);
            let batch_ts = rd(&mut rest);
            let len = rd(&mut rest) as usize;
            assert_eq!(generation, 1);
            assert!(len <= 64 << 10, "batch 超过 Go 的 MaxBatchSize");
            let data = &rest[..len];
            rest = &rest[len..];

            match data[0] {
                TR_EV_SYNC => {
                    saw_sync = true;
                    assert_eq!(m, TR_NO_THREAD);
                    let mut p = &data[1..];
                    assert_eq!(p[0], TR_EV_FREQUENCY);
                    p = &p[1..];
                    assert_eq!(rd(&mut p), TR_FREQUENCY, "frequency 必须 1e9");
                    assert_eq!(p[0], TR_EV_CLOCK_SNAPSHOT);
                    p = &p[1..];
                    let _dt = rd(&mut p);
                    assert_eq!(rd(&mut p), TR_BASE_TS, "mono 基准");
                    let _sec = rd(&mut p);
                    let _nsec = rd(&mut p);
                    assert!(p.is_empty());
                }
                TR_EV_STRINGS => {
                    saw_strings = true;
                    let mut p = &data[1..];
                    while !p.is_empty() {
                        assert_eq!(p[0], TR_EV_STRING);
                        p = &p[1..];
                        let _id = rd(&mut p);
                        let n = rd(&mut p) as usize;
                        strings.extend_from_slice(&p[..n]);
                        strings.push(0);
                        p = &p[n..];
                    }
                }
                TR_EV_STACKS => {
                    saw_stacks = true;
                    assert_eq!(m, TR_NO_THREAD);
                    let mut p = &data[1..];
                    assert_eq!(p[0], TR_EV_STACK);
                    p = &p[1..];
                    assert_eq!(rd(&mut p), 1, "stack id");
                    assert_eq!(rd(&mut p), 1, "frame count");
                    assert_eq!(rd(&mut p), 0x1000, "pc");
                    assert_eq!(rd(&mut p), 1, "func string id");
                    assert_eq!(rd(&mut p), 2, "file string id");
                    assert_eq!(rd(&mut p), 1, "line");
                    assert!(p.is_empty());
                }
                _ => {
                    // 普通事件批次（M=1）：按 events.go 的 spec 读取 dt + args。
                    assert_eq!(m, TR_M);
                    let mut p = data;
                    let mut ts = batch_ts;
                    while !p.is_empty() {
                        let typ = p[0];
                        p = &p[1..];
                        let nargs = match typ {
                            TR_EV_PROC_STATUS | TR_EV_PROC_START | TR_EV_GO_START => 2,
                            TR_EV_GO_CREATE | TR_EV_USER_REGION_BEGIN | TR_EV_USER_REGION_END => 3,
                            TR_EV_USER_TASK_BEGIN => 4,
                            TR_EV_HEAP_ALLOC => 1,
                            TR_EV_USER_TASK_END => 2,
                            TR_EV_GO_DESTROY | TR_EV_PROC_STOP => 0,
                            other => panic!("unexpected trace event {other}"),
                        };
                        let dt = rd(&mut p);
                        ts = ts.saturating_add(dt);
                        let mut args = Vec::with_capacity(nargs);
                        for _ in 0..nargs {
                            args.push(rd(&mut p));
                        }
                        timed.push((typ, ts, args));
                    }
                }
            }
        }

        assert!(saw_eog && rest.is_empty(), "必须以 EndOfGeneration 收尾");
        assert!(saw_sync && saw_strings && saw_stacks);
        let text = String::from_utf8_lossy(&strings);
        for needle in [
            "nfrp_rust_runtime",
            "<nfrp-rust-runtime>",
            "NFRP synthetic execution trace",
            "trace capture (synthetic",
        ] {
            assert!(text.contains(needle), "strings 缺 {needle}");
        }

        // 事件序列：P 初始化 → GoCreate/GoStart → task/region → 5×heap →
        // region/task 结束 → GoDestroy/ProcStop。
        let types: Vec<u8> = timed.iter().map(|(t, _, _)| *t).collect();
        assert_eq!(
            types,
            vec![
                TR_EV_PROC_STATUS,
                TR_EV_PROC_START,
                TR_EV_GO_CREATE,
                TR_EV_GO_START,
                TR_EV_USER_TASK_BEGIN,
                TR_EV_USER_REGION_BEGIN,
                TR_EV_HEAP_ALLOC,
                TR_EV_HEAP_ALLOC,
                TR_EV_HEAP_ALLOC,
                TR_EV_HEAP_ALLOC,
                TR_EV_HEAP_ALLOC,
                TR_EV_USER_REGION_END,
                TR_EV_USER_TASK_END,
                TR_EV_GO_DESTROY,
                TR_EV_PROC_STOP,
            ]
        );
        let region_begin = timed
            .iter()
            .find(|(t, _, _)| *t == TR_EV_USER_REGION_BEGIN)
            .unwrap();
        let region_end = timed
            .iter()
            .find(|(t, _, _)| *t == TR_EV_USER_REGION_END)
            .unwrap();
        assert_eq!(
            region_end.1 - region_begin.1,
            duration_ns,
            "region 时长必须等于请求的 seconds"
        );
        let heap: Vec<u64> = timed
            .iter()
            .filter(|(t, _, _)| *t == TR_EV_HEAP_ALLOC)
            .map(|(_, _, a)| a[0])
            .collect();
        assert_eq!(heap.first(), Some(&12_000_000));
        assert_eq!(heap.last(), Some(&12_400_000));
        assert!(heap.windows(2).all(|w| w[0] <= w[1]), "heap 应单调");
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
                "goroutine" => assert!(text.starts_with("goroutine profile: total "), "{text}"),
                "threadcreate" => {
                    assert!(text.starts_with("threadcreate profile: total "), "{text}")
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
        let _serial = TEST_TRACE_SERIAL.lock().await;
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

    /// Go `time.Duration` 的有符号溢出语义 + 真实 sleep 上限。
    #[test]
    fn go_duration_wraps_like_go_and_caps_real_sleep() {
        assert_eq!(go_duration_for_seconds(0), Duration::ZERO);
        assert_eq!(go_duration_for_seconds(-1), Duration::ZERO);
        // (2^63-1) * 1e9 mod 2^64 = -1e9 ns ⇒ Go 的 time.After 立即触发。
        assert_eq!(go_duration_for_seconds(i64::MAX), Duration::ZERO);
        assert_eq!(go_duration_for_seconds(1), Duration::from_secs(1));
        assert_eq!(go_duration_for_seconds(300), Duration::from_secs(300));
        assert_eq!(go_duration_for_seconds(1_000_000_000), MAX_PROFILE_WAIT);

        assert_eq!(go_duration_for_seconds_f64(0.5), Duration::from_millis(500));
        assert_eq!(go_duration_for_seconds_f64(0.0), Duration::ZERO);
        // 越界 / NaN / Inf：float→int64（amd64）得负数 ⇒ 立即。
        assert_eq!(go_duration_for_seconds_f64(f64::NAN), Duration::ZERO);
        assert_eq!(go_duration_for_seconds_f64(f64::INFINITY), Duration::ZERO);
        assert_eq!(go_duration_for_seconds_f64(1e300), Duration::ZERO);
        assert_eq!(
            go_duration_for_seconds_f64(9_223_372_036_854_775_807.0),
            Duration::ZERO
        );
        assert_eq!(
            go_duration_for_seconds_f64(1_000_000_000.0),
            MAX_PROFILE_WAIT
        );
    }

    /// r30：`seconds=i64::MAX`（以及 `1e10`）会让 Go 1.26 的
    /// `configureWriteDeadline` 溢出成过去时间 ⇒ 官方 0.00s 空连接关闭
    /// （实测 profile/delta i64::MAX、trace 1e10 都没有 HTTP 响应）。
    /// NFRP 返回 silent 标记（raw 由调用方零字节关闭），绝不再睡 30 年。
    #[tokio::test]
    async fn max_int64_seconds_returns_immediately() {
        let started = std::time::Instant::now();
        let r =
            req("GET /debug/pprof/heap?seconds=9223372036854775807 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert!(rep.is_silent(), "i64::MAX 的 delta profile 应为空响应");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "i64::MAX 的 delta profile 必须立即返回：{:?}",
            started.elapsed()
        );

        let r =
            req("GET /debug/pprof/profile?seconds=9223372036854775807 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert!(rep.is_silent(), "i64::MAX 的 CPU profile 应为空响应");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "i64::MAX 的 CPU profile 必须立即返回：{:?}",
            started.elapsed()
        );

        let r =
            req("GET /debug/pprof/trace?seconds=9223372036854775807 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert!(rep.is_silent(), "i64::MAX 的 trace 应为空响应");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// r30：Go `strconv.ParseFloat` 的边界（NaN/Inf/下划线/十六进制）与
    /// write-deadline 溢出判定。
    #[test]
    fn trace_seconds_go_float_semantics_and_deadline_overflow() {
        assert!(parse_go_float("NaN").unwrap().is_nan());
        assert!(parse_go_float("nan").unwrap().is_nan());
        assert_eq!(parse_go_float("Inf"), Some(f64::INFINITY));
        assert_eq!(parse_go_float("+Infinity"), Some(f64::INFINITY));
        assert_eq!(parse_go_float("-INF"), Some(f64::NEG_INFINITY));
        assert!(parse_go_float("+NaN").is_none(), "Go 的 +NaN 非法");
        assert!(
            parse_go_float("1e309").is_none(),
            "溢出是 ErrRange（回退 1s）"
        );
        assert_eq!(parse_go_float("1_0"), Some(10.0));
        assert_eq!(parse_go_float("1_000.5"), Some(1000.5));
        assert!(parse_go_float("1__0").is_none());
        assert!(parse_go_float("_1").is_none());
        assert_eq!(parse_go_float("0x1p2"), Some(4.0));
        assert_eq!(parse_go_float("0x1.8p1"), Some(3.0));
        assert_eq!(parse_go_float("0x.8p1"), Some(1.0));
        assert!((parse_go_float("0x1p-10").unwrap() - 0.0009765625).abs() < 1e-15);
        assert!(parse_go_float("0x1").is_none(), "十六进制浮点必须有 p 指数");
        assert!(go_write_deadline_overflow(f64::NAN));
        assert!(go_write_deadline_overflow(f64::INFINITY));
        assert!(go_write_deadline_overflow(1e10));
        assert!(!go_write_deadline_overflow(1e-9));
        assert!(!go_write_deadline_overflow(9_223_372_036.0));
        assert!(go_write_deadline_overflow(9_223_372_037.0));
    }

    /// r30：trace 的 NaN / ±Inf / 1e10 与官方一样是空响应（write deadline
    /// 溢出），而不是回退到默认 1s。
    #[tokio::test]
    async fn trace_nan_inf_and_huge_are_silent() {
        let _trace_serial = TEST_TRACE_SERIAL.lock().await;
        for secs in [
            "NaN",
            "nan",
            "Inf",
            "%2BInf",
            "infinity",
            "1e10",
            "10000000000",
        ] {
            let r = req(&format!(
                "GET /debug/pprof/trace?seconds={secs} HTTP/1.1\r\nHost: x\r\n\r\n"
            ));
            let started = std::time::Instant::now();
            let rep = reply(PprofScope::WebServer, &r).await.unwrap();
            assert!(rep.is_silent(), "{secs} 应是空响应");
            assert!(started.elapsed() < Duration::from_millis(500), "{secs}");
        }
    }

    /// r30：客户端半关写（EOF）时，立即处理器仍回 200（biased select）；
    /// 命名 delta 等待被取消后回官方同款 500 `context canceled\n`（不是 499）。
    #[tokio::test]
    async fn half_close_immediate_wins_and_delta_returns_context_canceled() {
        let _serial = TEST_TRACE_SERIAL.lock().await;
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::shutdown(&mut client)
            .await
            .unwrap();
        let r = req("GET /debug/pprof/ HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_watching_disconnect(PprofScope::WebServer, &r, &mut server)
            .await
            .unwrap();
        assert_eq!(rep.status, 200, "半关写的 index 仍应 200，不能误判取消");

        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::shutdown(&mut client)
            .await
            .unwrap();
        let r = req("GET /debug/pprof/heap?seconds=30 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_watching_disconnect(PprofScope::WebServer, &r, &mut server)
            .await
            .unwrap();
        assert_eq!(rep.status, 500);
        assert_eq!(rep.body, b"context canceled\n");
    }

    /// r30：取消语义对齐 Go request context 取消（官方半关写实测）：
    /// trace/profile 立即回**更短的 200**；命名 delta 回 500
    /// `context canceled\n`；等待立刻结束，CPU 采集锁很快释放。
    #[tokio::test]
    async fn cancellation_aborts_waits_promptly() {
        let _trace_serial = TEST_TRACE_SERIAL.lock().await;
        // named delta：30s 的等待在 ~30ms 被取消。
        let cancel = PprofCancel::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            c.cancel();
        });
        let started = std::time::Instant::now();
        let r = req("GET /debug/pprof/heap?seconds=30 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_cancellable(PprofScope::WebServer, &r, Some(cancel))
            .await
            .unwrap();
        assert_eq!(rep.status, 500);
        assert_eq!(rep.body, b"context canceled\n");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "delta 取消没生效：{:?}",
            started.elapsed()
        );

        // trace：同上。
        let cancel = PprofCancel::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            c.cancel();
        });
        let started = std::time::Instant::now();
        let r = req("GET /debug/pprof/trace?seconds=30 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_cancellable(PprofScope::WebServer, &r, Some(cancel))
            .await
            .unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "application/octet-stream");
        assert!(rep.body.starts_with(b"go 1.26 trace"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "trace 取消没生效：{:?}",
            started.elapsed()
        );

        // profile：取消后等阻塞采集线程按 50ms 粒度收尾，仍回更短的 200；
        // PROFILE_LOCK 必须已经释放（随后 seconds=1 的 profile 必须 200，不能 500）。
        let cancel = PprofCancel::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            c.cancel();
        });
        let started = std::time::Instant::now();
        let r = req("GET /debug/pprof/profile?seconds=30 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_cancellable(PprofScope::WebServer, &r, Some(cancel))
            .await
            .unwrap();
        assert_eq!(rep.status, 200);
        assert_eq!(rep.content_type, "application/octet-stream");
        assert!(!rep.body.is_empty(), "取消后仍应返回已采集到的 profile");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "profile 取消没生效：{:?}",
            started.elapsed()
        );
        let mut released = false;
        for _ in 0..40 {
            let r = req("GET /debug/pprof/profile?seconds=1 HTTP/1.1\r\nHost: x\r\n\r\n");
            if reply(PprofScope::WebServer, &r).await.unwrap().status == 200 {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(released, "取消后 CPU 采集锁没有释放");

        // 已取消的信号立即生效（不进入任何 sleep）。
        let cancel = PprofCancel::new();
        cancel.cancel();
        let started = std::time::Instant::now();
        let r = req("GET /debug/pprof/heap?seconds=30 HTTP/1.1\r\nHost: x\r\n\r\n");
        let rep = reply_cancellable(PprofScope::WebServer, &r, Some(cancel))
            .await
            .unwrap();
        assert_eq!(rep.status, 500);
        assert_eq!(rep.body, b"context canceled\n");
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    /// 长等待独立闸门：占满 16 个槽后，新长请求立即 503（不 sleep / 不占共享
    /// 连接闸门）；释放后恢复。
    #[tokio::test]
    async fn long_waits_have_their_own_gate() {
        let _serial = TEST_TRACE_SERIAL.lock().await;
        let mut permits = Vec::new();
        while let Ok(permit) = PPROF_WAIT_GATE.try_acquire() {
            permits.push(permit);
        }
        assert!(!permits.is_empty());
        // 用命名 delta（不占全局 TRACE_LOCK；等待被本测试持有的闸门 503）。
        let r = req("GET /debug/pprof/heap?seconds=1 HTTP/1.1\r\nHost: x\r\n\r\n");
        let started = std::time::Instant::now();
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 503);
        assert!(rep.body.starts_with(b"pprof busy"));
        assert!(started.elapsed() < Duration::from_millis(500));
        drop(permits);
        let rep = reply(PprofScope::WebServer, &r).await.unwrap();
        assert_eq!(rep.status, 200);
    }
}
