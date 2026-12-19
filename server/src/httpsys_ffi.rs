//! Low-level Windows HTTP.sys request-queue FFI (`httpapi.dll`).
//!
//! This module is a thin, blocking, `std`-thread wrapper around the HTTP.sys
//! v2 request-queue API. It is intentionally *not* wired into server startup or
//! the vhost bridge yet: it exposes a small ownership/threading surface that the
//! bridge can build on.
//!
//! # Shape of the API
//!
//! * [`HttpSysQueue::bind`] initialises HTTP.sys, creates a request queue, a
//!   server session and a URL group bound to that queue, then registers each
//!   URL prefix (`http://…` and `https://…` are both accepted; HTTPS needs an
//!   administratively pre-provisioned SSL certificate binding, this module only
//!   registers the URL prefix).
//! * [`HttpSysQueue::start`] spawns blocking receive threads. Each received
//!   request is decoded into an owned [`RawHttpRequest`] and passed to the
//!   dispatch callback with an `Arc` to the queue. Dispatch runs **on the
//!   receive thread**, so long-running work (or reading an upgraded stream)
//!   should be handed off to a worker by the callback.
//! * [`HttpSysQueue::read_body`], [`HttpSysQueue::send_response_head`],
//!   [`HttpSysQueue::send_response_body`], [`HttpSysQueue::finish_response`],
//!   [`HttpSysQueue::send_101_opaque`] and [`HttpSysQueue::cancel_request`]
//!   are the request-handling primitives; all are safe to call from any
//!   thread (HTTP.sys allows one reader and one writer per request; concurrent
//!   *sends* for one request must be serialised by the caller).
//! * [`HttpSysQueue::begin_drain`] temporarily disables the request queue
//!   (`HttpServerStateProperty` = inactive): new requests are no longer
//!   dispatched, while requests HTTP.sys has already handed to this process
//!   (and their responses) are left alone. Wait for your handlers to finish,
//!   then call [`HttpSysQueue::shutdown`].
//! * [`HttpSysQueue::shutdown`] stops receives, joins the receive threads and
//!   releases the URL group / server session (so the URL prefixes can be
//!   rebound immediately). `HttpShutdownRequestQueue` cancels requests already
//!   bound to this process, so use `begin_drain` first when in-flight requests
//!   should be allowed to complete. The request-queue handle itself stays open
//!   until the last `Arc<HttpSysQueue>` is dropped, so workers that already
//!   hold the `Arc` can finish in-flight responses; the handle and the HTTP.sys
//!   initialisation are released in `Drop`.
//!
//! # Lifetime and safety notes
//!
//! * The receive buffer is owned for the duration of a receive. Every pointer
//!   from `HTTP_REQUEST_V2` (raw URL, headers, unknown verb, cooked URL) is
//!   bounds-checked against that buffer and copied into owned `String`s before
//!   the buffer is reused or resized. No HTTP.sys pointer escapes the receive
//!   thread.
//! * The request buffer starts at [`INITIAL_REQUEST_BUFFER_BYTES`] and grows on
//!   `ERROR_MORE_DATA` / `ERROR_INSUFFICIENT_BUFFER` up to
//!   [`MAX_REQUEST_HEADER_BYTES`]; an over-sized request is cancelled instead
//!   of growing without bound.
//! * Response headers/reason/body pointers only live for the duration of the
//!   synchronous `HttpSendHttpResponse` / `HttpSendResponseEntityBody` call.
//! * HTTP.sys de-chunks *request* bodies for [`HttpSysQueue::read_body`], but it
//!   does **not** add *response* chunk framing. To send a chunked response, put
//!   `Transfer-Encoding: chunked` in [`HttpSysQueue::send_response_head`] and
//!   pass pre-framed chunks (including the terminating `0\r\n\r\n`) to
//!   [`HttpSysQueue::send_response_body`]. `Content-Length` and close-delimited
//!   responses likewise follow HTTP.sys' normal rules (send a matching number
//!   of bytes; use `disconnect`/`finish_response(…, true)` for close-delimited
//!   bodies).
//! * `Expect: 100-continue` is handled by HTTP.sys itself; the `Expect` header
//!   is still reported in [`RawHttpRequest::headers`].
//! * Request trailers are not exposed by this wrapper (HTTP.sys reports them in
//!   `Headers.TrailerCount`, which has been observed to be zero for ordinary
//!   chunked requests); the decoded body is returned by `read_body` as usual.
//! * Known request headers are reported under their canonical names from the
//!   41-entry HTTP.sys table; unknown headers keep their original casing and
//!   order after the known ones. HTTP.sys folds duplicate `Cookie` and unknown
//!   headers with `", "` before this module sees them.
//!
//! # 101 `Upgrade` / opaque mode
//!
//! HTTP.sys only accepts `HTTP_SEND_RESPONSE_FLAG_OPAQUE` for status `101` when
//! the *known* `Upgrade` header is `websocket`. [`HttpSysQueue::send_101_opaque`]
//! therefore always emits `Upgrade: websocket` as the known header and
//! `Connection: Upgrade` as an *unknown* header (HTTP.sys drops the known
//! `Connection` header on 101). If the accepted protocol token is not
//! `websocket`, the token is additionally sent as an unknown `Upgrade` header
//! so the wire response carries both `Upgrade: websocket` and
//! `Upgrade: <token>`; `Connection`/`Upgrade` entries in `extra_headers` are
//! ignored (they are emitted by the method itself).
//!
//! After the 101, raw bytes are read with [`HttpSysQueue::read_body`] and
//! written with [`HttpSysQueue::send_response_body`]. Use
//! `send_response_body(…, disconnect = true)` for the last write, or send all
//! data with `disconnect = false` and finish with
//! `finish_response(request_id, true)`; either way HTTP.sys closes the
//! connection. Do not send a second HTTP request on an upgraded connection.

use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::mem::{align_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr::{self, null_mut};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_CONNECTION_INVALID, ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_HANDLE, ERROR_MORE_DATA, ERROR_OPERATION_ABORTED, ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::Networking::HttpServer::{
    HttpAddUrlToUrlGroup, HttpCancelHttpRequest, HttpCloseRequestQueue, HttpCloseServerSession,
    HttpCloseUrlGroup, HttpCreateRequestQueue, HttpCreateServerSession, HttpCreateUrlGroup,
    HttpDataChunkFromMemory, HttpEnabledStateInactive, HttpHeaderUpgrade, HttpInitialize,
    HttpReceiveHttpRequest, HttpReceiveRequestEntityBody, HttpRemoveUrlFromUrlGroup,
    HttpSendHttpResponse, HttpSendResponseEntityBody, HttpServerBindingProperty,
    HttpServerStateProperty, HttpSetRequestQueueProperty, HttpSetUrlGroupProperty,
    HttpShutdownRequestQueue, HttpTerminate, HttpVerbCONNECT, HttpVerbCOPY, HttpVerbDELETE,
    HttpVerbGET, HttpVerbHEAD, HttpVerbLOCK, HttpVerbMKCOL, HttpVerbMOVE, HttpVerbOPTIONS,
    HttpVerbPOST, HttpVerbPROPFIND, HttpVerbPROPPATCH, HttpVerbPUT, HttpVerbSEARCH, HttpVerbTRACE,
    HttpVerbTRACK, HttpVerbUNLOCK, HTTPAPI_VERSION, HTTP_BINDING_INFO, HTTP_DATA_CHUNK,
    HTTP_DATA_CHUNK_0, HTTP_DATA_CHUNK_0_0, HTTP_ENABLED_STATE, HTTP_INITIALIZE_SERVER,
    HTTP_KNOWN_HEADER, HTTP_PROPERTY_FLAGS, HTTP_REQUEST_FLAG_HTTP2,
    HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS, HTTP_REQUEST_V2, HTTP_RESPONSE_V2,
    HTTP_SEND_RESPONSE_FLAG_BUFFER_DATA, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
    HTTP_SEND_RESPONSE_FLAG_MORE_DATA, HTTP_SEND_RESPONSE_FLAG_OPAQUE, HTTP_UNKNOWN_HEADER,
    HTTP_URL_FLAG_REMOVE_ALL,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

/// Canonical names of the 41 known HTTP.sys request headers (`HttpHeader*` ids
/// 0..=40). Index order matches `HTTP_REQUEST_HEADERS::KnownHeaders`.
const REQUEST_KNOWN_HEADER_NAMES: [&str; 41] = [
    "Cache-Control",
    "Connection",
    "Date",
    "Keep-Alive",
    "Pragma",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
    "Via",
    "Warning",
    "Allow",
    "Content-Length",
    "Content-Type",
    "Content-Encoding",
    "Content-Language",
    "Content-Location",
    "Content-MD5",
    "Content-Range",
    "Expires",
    "Last-Modified",
    "Accept",
    "Accept-Charset",
    "Accept-Encoding",
    "Accept-Language",
    "Authorization",
    "Cookie",
    "Expect",
    "From",
    "Host",
    "If-Match",
    "If-Modified-Since",
    "If-None-Match",
    "If-Range",
    "If-Unmodified-Since",
    "Max-Forwards",
    "Proxy-Authorization",
    "Referer",
    "Range",
    "TE",
    "Translate",
    "User-Agent",
];

/// Canonical names of the 30 known HTTP.sys response headers (`HttpHeader*`
/// ids 0..=29). Index order matches `HTTP_RESPONSE_HEADERS::KnownHeaders`.
const RESPONSE_KNOWN_HEADER_NAMES: [&str; 30] = [
    "Cache-Control",
    "Connection",
    "Date",
    "Keep-Alive",
    "Pragma",
    "Trailer",
    "Transfer-Encoding",
    "Upgrade",
    "Via",
    "Warning",
    "Allow",
    "Content-Length",
    "Content-Type",
    "Content-Encoding",
    "Content-Language",
    "Content-Location",
    "Content-MD5",
    "Content-Range",
    "Expires",
    "Last-Modified",
    "Accept-Ranges",
    "Age",
    "ETag",
    "Location",
    "Proxy-Authenticate",
    "Retry-After",
    "Server",
    "Set-Cookie",
    "Vary",
    "WWW-Authenticate",
];

/// Default number of blocking receive threads spawned by [`HttpSysQueue::start`].
pub const DEFAULT_RECEIVE_THREADS: usize = 2;
/// Upper bound accepted by [`HttpSysQueue::start_with_receive_threads`].
pub const MAX_RECEIVE_THREADS: usize = 16;
/// Initial request-header buffer size (`HTTP_REQUEST_V2` + variable data).
pub const INITIAL_REQUEST_BUFFER_BYTES: usize = 64 * 1024;
/// Upper bound for a single request-header buffer grown on `ERROR_MORE_DATA`.
pub const MAX_REQUEST_HEADER_BYTES: usize = 1024 * 1024;
/// Upper bound for URL prefixes passed to one `bind` call.
pub const MAX_BIND_URLS: usize = 64;
/// Upper bound for response headers passed to one send call.
/// HTTP.sys response header cap. Keep this at the kernel's practical limit
/// (1000) instead of an artificial 256; the raw vhost path can already forward
/// responses with several hundred headers (e.g. many Set-Cookie fields).
pub const MAX_RESPONSE_HEADERS: usize = 1000;
/// Upper bound for the total (`name + value + 2`) response header bytes.
pub const MAX_RESPONSE_HEADER_BYTES: usize = 256 * 1024;

const MAX_RECEIVE_ATTEMPTS: usize = 8;
const MAX_URL_CHARS: usize = 4096;
const HTTP_API_VERSION: HTTPAPI_VERSION = HTTPAPI_VERSION {
    HttpApiMajorVersion: 2,
    HttpApiMinorVersion: 0,
};

/// Callback invoked for every received request.
///
/// It runs on one of the HTTP.sys receive threads; perform long-running work
/// (including `read_body` of an upgraded stream) on a separate worker.
pub type HttpSysDispatch = Arc<dyn Fn(Arc<HttpSysQueue>, RawHttpRequest) + Send + Sync>;

/// Result of registering one URL prefix with HTTP.sys.
///
/// Kept `Clone` so callers can retain a bind report separately from the queue.
#[derive(Debug, Clone)]
pub struct UrlBindOutcome {
    /// The URL prefix as supplied by the caller.
    pub url: String,
    /// `None` when the prefix was registered; otherwise the Win32/HTTP.sys
    /// error code (`ERROR_ALREADY_EXISTS` 183, `ERROR_ACCESS_DENIED` 5,
    /// `ERROR_INVALID_PARAMETER` 87, ...). Inputs that cannot be encoded as a
    /// URL prefix report the synthesized code 87.
    pub error_code: Option<u32>,
}

impl UrlBindOutcome {
    /// Whether this URL prefix was successfully registered.
    pub fn is_bound(&self) -> bool {
        self.error_code.is_none()
    }

    /// Win32 error for a failed registration, if any.
    pub fn error(&self) -> Option<io::Error> {
        self.error_code
            .map(|code| io::Error::from_raw_os_error(code as i32))
    }
}

/// One request as decoded by the receive thread.
///
/// All fields are owned copies; the HTTP.sys request buffer may be reused as
/// soon as dispatch starts.
#[derive(Debug, Clone)]
pub struct RawHttpRequest {
    /// HTTP.sys request id, for `read_body` / response / cancel calls.
    pub request_id: u64,
    /// Request method (`GET`, `POST`, or the exact unknown verb token).
    pub method: String,
    /// Exact request target from HTTP.sys (`pRawUrl`): may be absolute-form
    /// (`http://host/path`), may retain `%2F`/`#fragment`, etc.
    pub raw_url: String,
    /// Raw `Host` header value (which may include `:port`); falls back to the
    /// cooked URL host when the header is absent.
    pub host: String,
    /// Known headers first (canonical names, HTTP.sys order), then unknown
    /// headers in their original casing/order. `Host` is included when sent.
    pub headers: Vec<(String, String)>,
    /// Peer address from `HTTP_TRANSPORT_ADDRESS`; `0.0.0.0:0` when HTTP.sys
    /// reports an unsupported address family.
    pub peer: SocketAddr,
    /// Request HTTP version, e.g. `(1, 1)` or `(2, 0)`.
    pub http_version: (u16, u16),
    /// `HTTP_REQUEST_FLAG_HTTP2` (`0x4`) was set.
    pub is_http2: bool,
    /// `HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS` (`0x1`) was set.
    /// `read_body` is safe to call even when this is false; it returns `0`.
    pub has_body: bool,
}

impl RawHttpRequest {
    /// Case-insensitive lookup in [`Self::headers`].
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Reusable outgoing-header staging area for one synchronous send call.
///
/// The `HTTP_KNOWN_HEADER` / `HTTP_UNKNOWN_HEADER` entries contain raw pointers
/// into the caller's `&str`s (and the `'static` `"websocket"` token); they are
/// only valid while this value and the input slices live.
struct OutgoingHeaders {
    known: [HTTP_KNOWN_HEADER; 30],
    known_used: [bool; 30],
    unknown: Vec<HTTP_UNKNOWN_HEADER>,
    total_bytes: usize,
}

impl OutgoingHeaders {
    fn new() -> Self {
        Self {
            known: [HTTP_KNOWN_HEADER::default(); 30],
            known_used: [false; 30],
            unknown: Vec::new(),
            total_bytes: 0,
        }
    }

    fn check_component(part: &str, what: &str) -> io::Result<()> {
        if part.len() > u16::MAX as usize {
            return Err(invalid_input(format!(
                "HTTP response {what} is too long for HTTP.sys ({} bytes, max {})",
                part.len(),
                u16::MAX
            )));
        }
        if part
            .as_bytes()
            .iter()
            .any(|b| *b == b'\r' || *b == b'\n' || *b == 0)
        {
            return Err(invalid_input(format!(
                "HTTP response {what} contains CR, LF, or NUL"
            )));
        }
        Ok(())
    }

    fn charge(&mut self, name_len: usize, value_len: usize) -> io::Result<()> {
        self.total_bytes = self
            .total_bytes
            .saturating_add(name_len)
            .saturating_add(value_len)
            .saturating_add(2);
        if self.total_bytes > MAX_RESPONSE_HEADER_BYTES {
            return Err(invalid_input(format!(
                "HTTP response headers exceed {MAX_RESPONSE_HEADER_BYTES} bytes"
            )));
        }
        Ok(())
    }

    fn set_known(&mut self, index: usize, value: &str) -> io::Result<()> {
        Self::check_component(value, "header value")?;
        self.charge(RESPONSE_KNOWN_HEADER_NAMES[index].len(), value.len())?;
        self.known[index] = HTTP_KNOWN_HEADER {
            RawValueLength: value.len() as u16,
            pRawValue: value.as_ptr(),
        };
        self.known_used[index] = true;
        Ok(())
    }

    fn add_unknown(&mut self, name: &str, value: &str) -> io::Result<()> {
        if name.is_empty() {
            return Err(invalid_input("HTTP response header name is empty"));
        }
        Self::check_component(name, "header name")?;
        Self::check_component(value, "header value")?;
        if self.unknown.len() >= MAX_RESPONSE_HEADERS {
            return Err(invalid_input(format!(
                "too many HTTP response headers (max {MAX_RESPONSE_HEADERS})"
            )));
        }
        self.charge(name.len(), value.len())?;
        self.unknown.push(HTTP_UNKNOWN_HEADER {
            NameLength: name.len() as u16,
            RawValueLength: value.len() as u16,
            pName: name.as_ptr(),
            pRawValue: value.as_ptr(),
        });
        Ok(())
    }

    /// Add a header, mapping known names to the known-header table so
    /// HTTP.sys' framing logic (`Content-Length`, `Transfer-Encoding`,
    /// `Upgrade`, ...) sees them. `Connection` is always sent as an unknown
    /// header because HTTP.sys drops the known form on 101 responses.
    /// Duplicate known headers degrade to unknown headers so both survive.
    fn add(&mut self, name: &str, value: &str, connection_as_unknown: bool) -> io::Result<()> {
        if name.is_empty() {
            return Err(invalid_input("HTTP response header name is empty"));
        }
        Self::check_component(name, "header name")?;
        Self::check_component(value, "header value")?;
        let lookup = if connection_as_unknown && name.eq_ignore_ascii_case("Connection") {
            None
        } else {
            RESPONSE_KNOWN_HEADER_NAMES
                .iter()
                .position(|known| name.eq_ignore_ascii_case(known))
        };
        match lookup {
            Some(index) if !self.known_used[index] => self.set_known(index, value),
            _ => self.add_unknown(name, value),
        }
    }
}

/// Owned HTTP.sys queue, URL group and server session.
///
/// Receive threads keep an `Arc<HttpSysQueue>` alive. Call
/// [`HttpSysQueue::shutdown`] to stop them; dropping the last `Arc` without
/// calling `shutdown` while receive threads are blocked would leave those
/// threads waiting for HTTP.sys (their `Arc` keeps the queue alive). A queue
/// that was never started, or whose receive threads have already terminated,
/// cleans itself up in `Drop`.
pub struct HttpSysQueue {
    resources: Mutex<QueueResources>,
    stop: AtomicBool,
    started: AtomicBool,
    shutdown_gate: Mutex<ShutdownGate>,
    shutdown_cv: Condvar,
    threads: Mutex<Vec<JoinHandle<()>>>,
    dispatch: Mutex<Option<HttpSysDispatch>>,
    bind_outcomes: Vec<UrlBindOutcome>,
}

// SAFETY: `HANDLE` is a raw pointer and therefore not `Send`/`Sync` by itself.
// The HTTP.sys request-queue handle is documented to be usable from multiple
// threads; all access to the handle (including close in `Drop`) is serialised
// by `resources: Mutex<QueueResources>`, and the session/group ids are only
// touched by the shutdown/Drop path. `HttpSysQueue` never exposes these raw
// values outside the module.
unsafe impl Send for HttpSysQueue {}
unsafe impl Sync for HttpSysQueue {}

impl std::fmt::Debug for HttpSysQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSysQueue")
            .field("urls", &self.bind_outcomes)
            .field("started", &self.started.load(Ordering::Relaxed))
            .field("shutdown", &self.stop.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

struct ShutdownGate {
    phase: ShutdownPhase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownPhase {
    Idle,
    Closing,
    Closed,
}

struct QueueResources {
    queue: HANDLE,
    group: u64,
    session: u64,
    initialized: bool,
    terminated: bool,
}

impl QueueResources {
    /// Close the URL group and server session, unregistering all URL prefixes.
    /// Safe to call more than once and with zero/partial handles.
    unsafe fn close_urls(&mut self) {
        if self.group != 0 {
            // `REMOVE_ALL` makes the unregistration explicit (and also works
            // when the group cannot be closed for some reason).
            let _ = HttpRemoveUrlFromUrlGroup(self.group, ptr::null(), HTTP_URL_FLAG_REMOVE_ALL);
            let _ = HttpCloseUrlGroup(self.group);
            self.group = 0;
        }
        if self.session != 0 {
            let _ = HttpCloseServerSession(self.session);
            self.session = 0;
        }
    }

    /// Close the request queue handle and terminate this queue's
    /// `HttpInitialize` reference. Safe to call more than once.
    unsafe fn close_queue_and_terminate(&mut self) {
        if !self.queue.is_null() {
            let _ = HttpCloseRequestQueue(self.queue);
            self.queue = null_mut();
        }
        if self.initialized && !self.terminated {
            let _ = HttpTerminate(HTTP_INITIALIZE_SERVER, null_mut());
            self.terminated = true;
        }
    }
}

impl Drop for QueueResources {
    fn drop(&mut self) {
        unsafe {
            self.close_urls();
            self.close_queue_and_terminate();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn error_from_win32(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

thread_local! {
    static IS_RECEIVE_THREAD: Cell<bool> = const { Cell::new(false) };
}

fn is_receive_thread() -> bool {
    IS_RECEIVE_THREAD.with(Cell::get)
}

/// Sets the thread-local marker used to let `shutdown()` avoid joining itself
/// when called from inside a dispatch callback.
struct ReceiveThreadMarker;

impl ReceiveThreadMarker {
    fn enter() -> Self {
        IS_RECEIVE_THREAD.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for ReceiveThreadMarker {
    fn drop(&mut self) {
        IS_RECEIVE_THREAD.with(|flag| flag.set(false));
    }
}

impl HttpSysQueue {
    /// Create a queue and register `urls` on a URL group bound to it.
    ///
    /// Registration is per URL: failures are recorded but do not abort the
    /// remaining URLs. The call succeeds when **at least one** URL prefix was
    /// registered; examine [`Self::bind_outcomes`] (or use [`Self::bind_report`]
    /// to keep the structured report even when everything fails) to see which
    /// prefixes are usable. If no URL could be registered (or queue/session/URL
    /// group setup failed), all resources are released and an `io::Error` is
    /// returned whose message lists the per-URL Win32 errors.
    ///
    /// Accepted prefixes are whatever `HttpAddUrlToUrlGroup` accepts, e.g.
    /// `http://127.0.0.1:8080/`, `http://localhost:8080/`,
    /// `http://[::1]:8080/`, `https://localhost:8443/`. Non-admin processes can
    /// bind loopback prefixes such as `http://127.0.0.1:<port>/` and
    /// `http://localhost:<port>/`; wildcard/`+` prefixes need a URL ACL.
    pub fn bind<I, S>(urls: I) -> io::Result<Arc<HttpSysQueue>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (_outcomes, result) = Self::bind_report(urls);
        result
    }

    /// Like [`Self::bind`], but always returns the per-URL report, including
    /// when every prefix failed. On failure the queue in the `Err` variant has
    /// already been torn down, so the report is the only useful result.
    pub fn bind_report<I, S>(urls: I) -> (Vec<UrlBindOutcome>, io::Result<Arc<HttpSysQueue>>)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let urls: Vec<String> = urls
            .into_iter()
            .map(|url| url.as_ref().to_owned())
            .collect();
        let mut outcomes: Vec<UrlBindOutcome> = Vec::with_capacity(urls.len());
        if urls.is_empty() {
            return (
                outcomes,
                Err(invalid_input("no HTTP.sys URL prefixes were provided")),
            );
        }
        if urls.len() > MAX_BIND_URLS {
            return (
                outcomes,
                Err(invalid_input(format!(
                    "too many HTTP.sys URL prefixes: {} (max {MAX_BIND_URLS})",
                    urls.len()
                ))),
            );
        }

        let rc = unsafe { HttpInitialize(HTTP_API_VERSION, HTTP_INITIALIZE_SERVER, null_mut()) };
        if rc != ERROR_SUCCESS {
            return (outcomes, Err(error_from_win32(rc)));
        }
        let mut resources = QueueResources {
            queue: null_mut(),
            group: 0,
            session: 0,
            initialized: true,
            terminated: false,
        };

        let mut queue: HANDLE = null_mut();
        let rc = unsafe {
            HttpCreateRequestQueue(HTTP_API_VERSION, ptr::null(), ptr::null(), 0, &mut queue)
        };
        if rc != ERROR_SUCCESS {
            return (outcomes, Err(error_from_win32(rc)));
        }
        resources.queue = queue;

        let mut session = 0u64;
        let rc = unsafe { HttpCreateServerSession(HTTP_API_VERSION, &mut session, 0) };
        if rc != ERROR_SUCCESS {
            return (outcomes, Err(error_from_win32(rc)));
        }
        resources.session = session;

        let mut group = 0u64;
        let rc = unsafe { HttpCreateUrlGroup(session, &mut group, 0) };
        if rc != ERROR_SUCCESS {
            return (outcomes, Err(error_from_win32(rc)));
        }
        resources.group = group;

        // `Present` is bit 0 of HTTP_PROPERTY_FLAGS; it must be set for the
        // binding property to take effect (otherwise the URL group has no
        // request queue and receives fail).
        let binding = HTTP_BINDING_INFO {
            Flags: HTTP_PROPERTY_FLAGS { _bitfield: 1 },
            RequestQueueHandle: resources.queue,
        };
        let rc = unsafe {
            HttpSetUrlGroupProperty(
                resources.group,
                HttpServerBindingProperty,
                &binding as *const HTTP_BINDING_INFO as *const c_void,
                size_of::<HTTP_BINDING_INFO>() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return (outcomes, Err(error_from_win32(rc)));
        }

        for url in &urls {
            let result = match encode_url_prefix(url) {
                Ok(wide) => unsafe { HttpAddUrlToUrlGroup(resources.group, wide.as_ptr(), 0, 0) },
                Err(code) => code,
            };
            outcomes.push(UrlBindOutcome {
                url: url.clone(),
                error_code: (result != ERROR_SUCCESS).then_some(result),
            });
        }

        let bound = outcomes.iter().filter(|outcome| outcome.is_bound()).count();
        if bound == 0 {
            let detail = outcomes
                .iter()
                .filter_map(|outcome| {
                    outcome
                        .error()
                        .map(|error| format!("{}: {error}", outcome.url))
                })
                .collect::<Vec<_>>()
                .join("; ");
            let kind = outcomes
                .iter()
                .find_map(|outcome| outcome.error().map(|error| error.kind()))
                .unwrap_or(io::ErrorKind::Other);
            // `resources` drops at the end of the scope, closing group/session/
            // queue and calling HttpTerminate.
            return (
                outcomes,
                Err(io::Error::new(
                    kind,
                    format!("failed to bind any HTTP.sys URL prefix: {detail}"),
                )),
            );
        }

        let queue_outcomes = outcomes.clone();
        let queue = Arc::new(HttpSysQueue {
            resources: Mutex::new(resources),
            stop: AtomicBool::new(false),
            started: AtomicBool::new(false),
            shutdown_gate: Mutex::new(ShutdownGate {
                phase: ShutdownPhase::Idle,
            }),
            shutdown_cv: Condvar::new(),
            threads: Mutex::new(Vec::new()),
            dispatch: Mutex::new(None),
            bind_outcomes: queue_outcomes,
        });
        (outcomes, Ok(queue))
    }

    /// Per-URL outcomes from [`Self::bind`]/[`Self::bind_report`], in input
    /// order. Failed URLs have `error_code: Some(..)`; usable ones are `None`.
    pub fn bind_outcomes(&self) -> &[UrlBindOutcome] {
        &self.bind_outcomes
    }

    /// Spawn [`DEFAULT_RECEIVE_THREADS`] blocking receive threads and deliver
    /// every request to `dispatch`.
    ///
    /// Fails with `AlreadyExists` if `start` was already called, and with
    /// `NotConnected` if the queue has already been shut down.
    pub fn start(self: &Arc<Self>, dispatch: HttpSysDispatch) -> io::Result<()> {
        self.start_with_receive_threads(dispatch, DEFAULT_RECEIVE_THREADS)
    }

    /// Like [`Self::start`], with an explicit number of receive threads
    /// (`1..=MAX_RECEIVE_THREADS`). Each request callback runs on one of these
    /// threads; HTTP.sys permits several concurrent `HttpReceiveHttpRequest`
    /// calls on one queue. A blocking dispatch callback occupies one receive
    /// thread until it returns.
    pub fn start_with_receive_threads(
        self: &Arc<Self>,
        dispatch: HttpSysDispatch,
        receive_threads: usize,
    ) -> io::Result<()> {
        if receive_threads == 0 || receive_threads > MAX_RECEIVE_THREADS {
            return Err(invalid_input(format!(
                "receive thread count must be in 1..={MAX_RECEIVE_THREADS}, got {receive_threads}"
            )));
        }
        if self.stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "HTTP.sys request queue has been shut down",
            ));
        }
        if self.started.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "HTTP.sys receive threads were already started",
            ));
        }
        *lock(&self.dispatch) = Some(dispatch);

        let mut handles = Vec::with_capacity(receive_threads);
        for index in 0..receive_threads {
            let queue = Arc::clone(self);
            let spawned = thread::Builder::new()
                .name(format!("httpsys-recv-{index}"))
                .spawn(move || receive_thread_main(queue));
            match spawned {
                Ok(handle) => handles.push(handle),
                Err(error) => {
                    // Stop the threads already spawned and leave the queue in
                    // a shut-down state; the caller is expected to drop it.
                    self.stop.store(true, Ordering::Release);
                    self.signal_request_queue_shutdown();
                    for handle in handles {
                        let _ = handle.join();
                    }
                    *lock(&self.dispatch) = None;
                    self.started.store(false, Ordering::Release);
                    return Err(error);
                }
            }
        }
        *lock(&self.threads) = handles;
        Ok(())
    }

    /// Whether [`Self::shutdown`] has been requested.
    pub fn is_shutdown(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Stop receiving, join receive threads, and unregister all URL prefixes.
    ///
    /// Idempotent and safe to call from any thread, including from inside a
    /// dispatch callback (the calling receive thread is not joined with
    /// itself; the remaining receive threads are). After this returns from a
    /// non-receive thread, the URL prefixes are free to bind again even while
    /// this queue object is still alive. The request-queue handle is closed
    /// and `HttpTerminate` is called when the last `Arc<HttpSysQueue>` drops.
    ///
    /// **In-flight requests are cancelled.** `HttpShutdownRequestQueue` cancels
    /// requests that are already bound to the calling process (documented
    /// behaviour of the API), so a handler that is still building its response
    /// when `shutdown` is called will see its `send_*` calls fail and its client
    /// connection reset. For a graceful shutdown call [`Self::begin_drain`],
    /// wait for your handlers to finish (bounded by your own grace period),
    /// and only then call `shutdown`.
    pub fn shutdown(&self) {
        if self.begin_shutdown() {
            self.finish_shutdown();
        }
    }

    /// Stop dispatching new requests to this queue without cancelling requests
    /// that HTTP.sys has already delivered to this process.
    ///
    /// Sets the request queue's `HttpServerStateProperty` to
    /// `HttpEnabledStateInactive` (the documented "temporarily disable a
    /// request queue" mechanism). Requests that were already received (and
    /// their responses), including requests on keep-alive connections, are not
    /// cancelled — unlike [`Self::shutdown`], which calls
    /// `HttpShutdownRequestQueue` and cancels requests already bound to this
    /// process. The URL prefixes stay registered until `shutdown`, so the port
    /// does not fall back to another listener while draining.
    ///
    /// Call [`Self::shutdown`] after the in-flight handlers have finished to
    /// wake and join the receive threads and release the URL registration /
    /// queue handle. Idempotent; safe to call concurrently with `shutdown`.
    pub fn begin_drain(&self) -> io::Result<()> {
        let handle = self.queue_handle()?;
        let state: HTTP_ENABLED_STATE = HttpEnabledStateInactive;
        let rc = unsafe {
            HttpSetRequestQueueProperty(
                handle,
                HttpServerStateProperty,
                &state as *const HTTP_ENABLED_STATE as *const c_void,
                size_of::<HTTP_ENABLED_STATE>() as u32,
                0,
                ptr::null(),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(error_from_win32(rc))
        }
    }

    /// Read a chunk of the decoded request entity body (or, after a 101 opaque
    /// upgrade, raw bytes from the peer).
    ///
    /// Blocks until some bytes are available or EOF. `Ok(0)` means EOF (peer
    /// closed, connection became invalid, request was cancelled, or the queue
    /// was shut down): HTTP.sys' `ERROR_HANDLE_EOF` (38),
    /// `ERROR_CONNECTION_INVALID` (1229), `ERROR_OPERATION_ABORTED` (995) and
    /// `ERROR_INVALID_HANDLE` (6) are all normalised to `Ok(0)`.
    ///
    /// `buf` must be non-empty: HTTP.sys rejects zero-length entity reads with
    /// `ERROR_MORE_DATA` and does not consume any data, so an empty buffer is
    /// reported as `InvalidInput` instead of being confused with EOF. Request
    /// bodies are de-chunked by HTTP.sys; `has_body`/`Content-Length` are not
    /// required to call this (a bodyless request simply returns 0).
    pub fn read_body(&self, request_id: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_body_with_flags(request_id, buf, 0)
    }

    /// Like [`Self::read_body`], but uses `HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER`.
    ///
    /// For request bodies (especially HTTP/2 requests without Content-Length) this
    /// lets HTTP.sys wait for a full buffer or the request END_STREAM, so the caller
    /// gets `Ok(0)` at the body boundary instead of blocking forever on a partial
    /// chunk. Do not use it for opaque upgraded streams, where data can legitimately
    /// stay shorter than the buffer until the peer closes.
    pub fn read_body_fill(&self, request_id: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_body_with_flags(
            request_id,
            buf,
            windows_sys::Win32::Networking::HttpServer::HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER,
        )
    }

    fn read_body_with_flags(
        &self,
        request_id: u64,
        buf: &mut [u8],
        flags: u32,
    ) -> io::Result<usize> {
        let handle = self.queue_handle()?;
        if buf.is_empty() {
            return Err(invalid_input(
                "read_body requires a non-empty buffer (HTTP.sys rejects zero-length entity reads)",
            ));
        }
        let len = buf.len().min(u32::MAX as usize) as u32;
        let mut received = 0u32;
        let rc = unsafe {
            HttpReceiveRequestEntityBody(
                handle,
                request_id,
                flags,
                buf.as_mut_ptr() as *mut c_void,
                len,
                &mut received,
                null_mut(),
            )
        };
        match rc {
            ERROR_SUCCESS => Ok(received as usize),
            ERROR_HANDLE_EOF
            | ERROR_CONNECTION_INVALID
            | ERROR_OPERATION_ABORTED
            | ERROR_INVALID_HANDLE => Ok(0),
            ERROR_MORE_DATA if received > 0 => Ok(received as usize),
            other => Err(error_from_win32(other)),
        }
    }

    /// Send the response status line and headers.
    ///
    /// `headers` are sent as unknown headers unless their name maps to one of
    /// the 30 known HTTP.sys response headers (`Content-Length`,
    /// `Transfer-Encoding`, `Content-Type`, `Upgrade`, ...), in which case the
    /// known header slot is used so HTTP.sys' framing logic sees it. Duplicate
    /// known names after the first are emitted as unknown headers. `Connection`
    /// is always emitted as an unknown header (HTTP.sys drops the known form on
    /// 101), so callers may pass `Connection: close` etc. for the wire while
    /// actually closing via the `disconnect` flag of the body/finish calls.
    ///
    /// Set `more_body = true` to stream a body (the head is flushed with
    /// `HTTP_SEND_RESPONSE_FLAG_MORE_DATA`), then send body chunks with
    /// [`Self::send_response_body`] and terminate with
    /// [`Self::finish_response`]. With `more_body = false` HTTP.sys completes
    /// the response immediately after the headers: use it only for responses
    /// without a body (`HEAD`, `204`, `304`, or a `Content-Length: 0` reply).
    /// To send a bodyless response and also close the connection, use
    /// `more_body = true` followed by `finish_response(request_id, true)`.
    ///
    /// Header names/values must not contain CR, LF or NUL, and must fit
    /// HTTP.sys' 16-bit length fields. `reason` is sent verbatim.
    pub fn send_response_head(
        &self,
        request_id: u64,
        status: u16,
        reason: &str,
        headers: &[(&str, &str)],
        more_body: bool,
    ) -> io::Result<()> {
        if headers.len() > MAX_RESPONSE_HEADERS {
            return Err(invalid_input(format!(
                "too many HTTP response headers: {} (max {MAX_RESPONSE_HEADERS})",
                headers.len()
            )));
        }
        let mut outgoing = OutgoingHeaders::new();
        for &(name, value) in headers {
            outgoing.add(name, value, true)?;
        }
        let flags = if more_body {
            HTTP_SEND_RESPONSE_FLAG_MORE_DATA
        } else {
            0
        };
        self.send_response(request_id, status, reason, outgoing, flags)
    }

    /// Send the 101 `Switching Protocols` response in HTTP.sys opaque mode.
    ///
    /// HTTP.sys only accepts `HTTP_SEND_RESPONSE_FLAG_OPAQUE` for a 101 whose
    /// known `Upgrade` header is `websocket`, so that header is always emitted.
    /// `Connection: Upgrade` is emitted as an unknown header. When
    /// `accepted_upgrade` is not `websocket` (case-insensitive), it is also
    /// emitted as an additional unknown `Upgrade` header; callers can then
    /// speak an arbitrary byte protocol on the connection. `extra_headers`
    /// should carry `Sec-WebSocket-Accept` and any other application headers;
    /// its `Connection` / `Upgrade` entries are ignored because this method
    /// emits both.
    ///
    /// After this returns `Ok`, use [`Self::read_body`] for raw client bytes
    /// (including bytes that arrived in the same TCP segment as the handshake)
    /// and [`Self::send_response_body`] for raw server bytes. Finish with
    /// `send_response_body(request_id, last_bytes, true)` or
    /// `finish_response(request_id, true)`; do not call `send_response_head`
    /// again for the upgraded request.
    pub fn send_101_opaque(
        &self,
        request_id: u64,
        accepted_upgrade: &str,
        extra_headers: &[(&str, &str)],
    ) -> io::Result<()> {
        if extra_headers.len() > MAX_RESPONSE_HEADERS {
            return Err(invalid_input(format!(
                "too many HTTP response headers: {} (max {MAX_RESPONSE_HEADERS})",
                extra_headers.len()
            )));
        }
        let trimmed = accepted_upgrade.trim();
        let token = if trimmed.is_empty() {
            "websocket"
        } else {
            trimmed
        };
        if token.len() > u16::MAX as usize
            || token
                .as_bytes()
                .iter()
                .any(|b| *b == b'\r' || *b == b'\n' || *b == 0)
        {
            return Err(invalid_input(
                "accepted_upgrade must not contain CR, LF, or NUL",
            ));
        }

        let mut outgoing = OutgoingHeaders::new();
        // Known Upgrade is required to be "websocket" for OPAQUE 101.
        outgoing.set_known(HttpHeaderUpgrade as usize, "websocket")?;
        outgoing.add_unknown("Connection", "Upgrade")?;
        if !token.eq_ignore_ascii_case("websocket") {
            outgoing.add_unknown("Upgrade", token)?;
        }
        for &(name, value) in extra_headers {
            if name.eq_ignore_ascii_case("Connection") || name.eq_ignore_ascii_case("Upgrade") {
                continue;
            }
            outgoing.add(name, value, true)?;
        }
        let flags = HTTP_SEND_RESPONSE_FLAG_OPAQUE
            | HTTP_SEND_RESPONSE_FLAG_MORE_DATA
            | HTTP_SEND_RESPONSE_FLAG_BUFFER_DATA;
        self.send_response(request_id, 101, "Switching Protocols", outgoing, flags)
    }

    /// Send one response entity-body chunk.
    ///
    /// With `disconnect = false` the chunk is flagged `MORE_DATA`; finish a
    /// keep-alive response with [`Self::finish_response`]. With
    /// `disconnect = true` the chunk is the final write and HTTP.sys closes the
    /// connection after it (`HTTP_SEND_RESPONSE_FLAG_DISCONNECT`), which is the
    /// right choice for close-delimited bodies and for the final raw bytes of
    /// an opaque 101 stream. For an empty `data` slice this delegates to
    /// [`Self::finish_response`] when `disconnect` is true and is a no-op when
    /// `disconnect` is false.
    ///
    /// HTTP.sys writes the bytes verbatim: it does not add chunk framing, and
    /// it does not suppress body bytes for `HEAD`/`204`/`304` — the caller must
    /// omit body writes for those.
    pub fn send_response_body(
        &self,
        request_id: u64,
        data: &[u8],
        disconnect: bool,
    ) -> io::Result<()> {
        if data.is_empty() {
            return if disconnect {
                self.finish_response(request_id, true)
            } else {
                Ok(())
            };
        }
        let handle = self.queue_handle()?;
        let len = u32::try_from(data.len())
            .map_err(|_| invalid_input("response body chunk exceeds u32::MAX bytes"))?;
        let chunk = HTTP_DATA_CHUNK {
            DataChunkType: HttpDataChunkFromMemory,
            Anonymous: HTTP_DATA_CHUNK_0 {
                FromMemory: HTTP_DATA_CHUNK_0_0 {
                    pBuffer: data.as_ptr() as *mut c_void,
                    BufferLength: len,
                },
            },
        };
        let flags = if disconnect {
            HTTP_SEND_RESPONSE_FLAG_DISCONNECT
        } else {
            HTTP_SEND_RESPONSE_FLAG_MORE_DATA
        };
        let mut chunks = [chunk];
        self.send_entity_body(handle, request_id, flags, &mut chunks)
    }

    /// Send the **final** response entity-body chunk in one call.
    ///
    /// Like [`Self::send_response_body`] but the entity-body call is made with
    /// flags `0` (or `HTTP_SEND_RESPONSE_FLAG_DISCONNECT`) instead of
    /// `MORE_DATA`, so HTTP.sys completes the response in this call. This
    /// removes the separate empty [`Self::finish_response`] kernel call for
    /// fixed-length keep-alive responses. `data` must be non-empty; for an
    /// empty final write use [`Self::finish_response`] directly.
    pub fn send_response_body_final(
        &self,
        request_id: u64,
        data: &[u8],
        disconnect: bool,
    ) -> io::Result<()> {
        if data.is_empty() {
            return self.finish_response(request_id, disconnect);
        }
        let handle = self.queue_handle()?;
        let len = u32::try_from(data.len())
            .map_err(|_| invalid_input("response body chunk exceeds u32::MAX bytes"))?;
        let chunk = HTTP_DATA_CHUNK {
            DataChunkType: HttpDataChunkFromMemory,
            Anonymous: HTTP_DATA_CHUNK_0 {
                FromMemory: HTTP_DATA_CHUNK_0_0 {
                    pBuffer: data.as_ptr() as *mut c_void,
                    BufferLength: len,
                },
            },
        };
        let flags = if disconnect {
            HTTP_SEND_RESPONSE_FLAG_DISCONNECT
        } else {
            0
        };
        let mut chunks = [chunk];
        self.send_entity_body(handle, request_id, flags, &mut chunks)
    }

    /// Finish a response previously started with `more_body = true`.
    ///
    /// Sends an empty `HttpSendResponseEntityBody` call with
    /// `HTTP_SEND_RESPONSE_FLAG_DISCONNECT` when `disconnect` is true, or with
    /// flags `0` otherwise. Use the non-disconnecting form after a
    /// `Content-Length` body of exactly the advertised size (HTTP.sys completes
    /// the response) or after the final pre-framed `0\r\n\r\n` chunk of a
    /// `Transfer-Encoding: chunked` response; for a close-delimited body pass
    /// `disconnect = true`.
    ///
    /// If the last data write was already sent with `disconnect = true`
    /// (including an opaque 101's final raw bytes), the response is already
    /// finished: call [`Self::finish_response`] with `disconnect = true` only
    /// as the final write, not after another disconnecting write.
    pub fn finish_response(&self, request_id: u64, disconnect: bool) -> io::Result<()> {
        let handle = self.queue_handle()?;
        let flags = if disconnect {
            HTTP_SEND_RESPONSE_FLAG_DISCONNECT
        } else {
            0
        };
        self.send_entity_body(handle, request_id, flags, &mut [])
    }

    /// Cancel a request (for example one whose headers exceeded the module's
    /// size cap, or an in-flight body read that should be abandoned).
    ///
    /// A thread blocked in [`Self::read_body`] for this request is woken and
    /// observes EOF. HTTP.sys returns `ERROR_NOT_FOUND` if the request is
    /// already gone; that is reported as an `io::Error`, so cleanup paths may
    /// ignore the result.
    pub fn cancel_request(&self, request_id: u64) -> io::Result<()> {
        let handle = self.queue_handle()?;
        let rc = unsafe { HttpCancelHttpRequest(handle, request_id, null_mut()) };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(error_from_win32(rc))
        }
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn queue_handle(&self) -> io::Result<HANDLE> {
        let resources = lock(&self.resources);
        if resources.queue.is_null() {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "HTTP.sys request queue is closed",
            ))
        } else {
            Ok(resources.queue)
        }
    }

    fn send_response(
        &self,
        request_id: u64,
        status: u16,
        reason: &str,
        outgoing: OutgoingHeaders,
        flags: u32,
    ) -> io::Result<()> {
        let handle = self.queue_handle()?;
        OutgoingHeaders::check_component(reason, "reason phrase")?;

        let mut response = HTTP_RESPONSE_V2::default();
        // HTTP.sys does not let the application choose the response protocol
        // version; ASP.NET Core's HTTP.sys server likewise always sets 1.1,
        // including for HTTP/2 requests (HTTP.sys translates on the wire).
        response.Base.Version.MajorVersion = 1;
        response.Base.Version.MinorVersion = 1;
        response.Base.StatusCode = status;
        response.Base.ReasonLength = reason.len() as u16;
        response.Base.pReason = reason.as_ptr();
        response.Base.Headers.KnownHeaders = outgoing.known;
        response.Base.Headers.UnknownHeaderCount = outgoing.unknown.len() as u16;
        response.Base.Headers.pUnknownHeaders = if outgoing.unknown.is_empty() {
            null_mut()
        } else {
            outgoing.unknown.as_ptr() as *mut HTTP_UNKNOWN_HEADER
        };
        // Entity chunks are always sent separately; a non-empty body follows a
        // head call with `more_body = true`.
        response.Base.EntityChunkCount = 0;
        response.Base.pEntityChunks = null_mut();
        response.ResponseInfoCount = 0;
        response.pResponseInfo = null_mut();

        let mut bytes_sent = 0u32;
        let rc = unsafe {
            HttpSendHttpResponse(
                handle,
                request_id,
                flags,
                &response,
                ptr::null(),
                &mut bytes_sent,
                ptr::null(),
                0,
                null_mut(),
                ptr::null(),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(error_from_win32(rc))
        }
    }

    fn send_entity_body(
        &self,
        handle: HANDLE,
        request_id: u64,
        flags: u32,
        chunks: &mut [HTTP_DATA_CHUNK],
    ) -> io::Result<()> {
        let chunk_count = u16::try_from(chunks.len())
            .map_err(|_| invalid_input("too many HTTP.sys entity chunks"))?;
        let chunks_ptr = if chunks.is_empty() {
            ptr::null()
        } else {
            chunks.as_ptr()
        };
        let mut bytes_sent = 0u32;
        let rc = unsafe {
            HttpSendResponseEntityBody(
                handle,
                request_id,
                flags,
                chunk_count,
                chunks_ptr,
                &mut bytes_sent,
                ptr::null(),
                0,
                null_mut(),
                ptr::null(),
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(error_from_win32(rc))
        }
    }

    fn signal_request_queue_shutdown(&self) {
        let handle = {
            let resources = lock(&self.resources);
            if resources.queue.is_null() {
                None
            } else {
                Some(resources.queue)
            }
        };
        if let Some(handle) = handle {
            unsafe {
                HttpShutdownRequestQueue(handle);
            }
        }
    }

    /// Signal shutdown and become the cleanup owner if nobody else is.
    ///
    /// Returns `true` when the caller must run [`Self::finish_shutdown`].
    /// Non-receive callers wait until another cleanup owner reaches `Closed`.
    fn begin_shutdown(&self) -> bool {
        self.stop.store(true, Ordering::Release);
        self.signal_request_queue_shutdown();
        let mut gate = lock(&self.shutdown_gate);
        loop {
            match gate.phase {
                ShutdownPhase::Closed => return false,
                ShutdownPhase::Closing => {
                    if is_receive_thread() {
                        // The cleanup owner may be joining this thread; do not
                        // block it on the condvar.
                        return false;
                    }
                    gate = self
                        .shutdown_cv
                        .wait(gate)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                ShutdownPhase::Idle => {
                    gate.phase = ShutdownPhase::Closing;
                    return true;
                }
            }
        }
    }

    fn finish_shutdown(&self) {
        self.join_receive_threads();
        *lock(&self.dispatch) = None;
        {
            let mut resources = lock(&self.resources);
            unsafe {
                resources.close_urls();
            }
        }
        let mut gate = lock(&self.shutdown_gate);
        gate.phase = ShutdownPhase::Closed;
        self.shutdown_cv.notify_all();
    }

    fn join_receive_threads(&self) {
        let current = thread::current().id();
        let handles = std::mem::take(&mut *lock(&self.threads));
        for handle in handles {
            if handle.thread().id() == current {
                // `shutdown()` was called from this receive thread's dispatch
                // callback. Its JoinHandle is detached; the thread exits as
                // soon as the callback returns because `stop` is set.
                continue;
            }
            let _ = handle.join();
        }
    }
}

impl Drop for HttpSysQueue {
    fn drop(&mut self) {
        // Normal callers call `shutdown()` first. This also covers a queue that
        // was bound but never started, and the last `Arc` dropped by a receive
        // thread that exited because of a terminal receive error or a
        // dispatch-triggered shutdown.
        if self.begin_shutdown() {
            self.join_receive_threads();
            *lock(&self.dispatch) = None;
            {
                let mut resources = lock(&self.resources);
                unsafe {
                    resources.close_urls();
                }
            }
            let mut gate = lock(&self.shutdown_gate);
            gate.phase = ShutdownPhase::Closed;
            self.shutdown_cv.notify_all();
        }
        // No other `Arc` exists here (or, at worst, only a detached reference
        // that is no longer using FFI), so closing the queue handle and calling
        // HttpTerminate is safe. Idempotent with the shutdown path above.
        let mut resources = lock(&self.resources);
        unsafe {
            resources.close_queue_and_terminate();
        }
    }
}

fn receive_thread_main(queue: Arc<HttpSysQueue>) {
    let _marker = ReceiveThreadMarker::enter();
    let initial_words = INITIAL_REQUEST_BUFFER_BYTES / size_of::<u64>();
    let max_words = (MAX_REQUEST_HEADER_BYTES / size_of::<u64>()).max(initial_words);
    let mut buffer: Vec<u64> = vec![0u64; initial_words];
    let mut pending_request_id: u64 = 0;
    let mut attempts: usize = 0;

    loop {
        if queue.stop.load(Ordering::Acquire) {
            break;
        }
        let handle = match queue.queue_handle() {
            Ok(handle) => handle,
            Err(_) => break,
        };
        let buffer_bytes = buffer.len().saturating_mul(size_of::<u64>());
        let mut bytes_returned = 0u32;
        let rc = unsafe {
            HttpReceiveHttpRequest(
                handle,
                pending_request_id,
                0,
                buffer.as_mut_ptr() as *mut HTTP_REQUEST_V2,
                buffer_bytes.min(u32::MAX as usize) as u32,
                &mut bytes_returned,
                null_mut(),
            )
        };

        if rc == ERROR_SUCCESS {
            pending_request_id = 0;
            attempts = 0;
            match unsafe { parse_request(&buffer) } {
                Ok(request) => dispatch_request(&queue, request),
                Err(error) => {
                    tracing::warn!(error = %error, "HTTP.sys request headers could not be decoded; cancelling request");
                    let request_id = unsafe {
                        (*(buffer.as_ptr() as *const HTTP_REQUEST_V2))
                            .Base
                            .RequestId
                    };
                    if request_id != 0 {
                        let _ = unsafe { HttpCancelHttpRequest(handle, request_id, null_mut()) };
                    }
                }
            }
            if queue.stop.load(Ordering::Acquire) {
                break;
            }
            continue;
        }

        if rc == ERROR_MORE_DATA || rc == ERROR_INSUFFICIENT_BUFFER {
            attempts += 1;
            let current_bytes = buffer_bytes;
            // Once a request has been checked out with ERROR_MORE_DATA, every
            // retry must use that same RequestId. Keep it if a retry reports
            // ERROR_INSUFFICIENT_BUFFER instead (HTTP.sys populates RequestId
            // on ERROR_MORE_DATA; zero-length probes are avoided).
            let request_id = if pending_request_id != 0 {
                pending_request_id
            } else if rc == ERROR_MORE_DATA {
                unsafe {
                    (*(buffer.as_ptr() as *const HTTP_REQUEST_V2))
                        .Base
                        .RequestId
                }
            } else {
                0
            };
            let limit_bytes = (max_words * size_of::<u64>()).min(u32::MAX as usize) & !7usize;
            // Prefer what HTTP.sys says it needs; at least double our buffer so
            // a bogus/small `bytes_returned` cannot produce an unbounded retry
            // loop at the same size. `bytes_returned` is the required size for
            // ERROR_MORE_DATA on the synchronous API (observed: 1592 for a
            // 1024-byte initial buffer).
            let wanted = (bytes_returned as usize)
                .max(current_bytes.saturating_mul(2))
                .saturating_add(7)
                & !7usize;
            let new_bytes = wanted.min(limit_bytes);

            if attempts > MAX_RECEIVE_ATTEMPTS || new_bytes <= current_bytes {
                tracing::warn!(
                    rc,
                    attempts,
                    request_id,
                    current_bytes,
                    limit_bytes,
                    "HTTP.sys request headers exceed the configured bounds; cancelling request"
                );
                if request_id != 0 {
                    let _ = unsafe { HttpCancelHttpRequest(handle, request_id, null_mut()) };
                }
                pending_request_id = 0;
                attempts = 0;
                buffer.resize(initial_words, 0);
                continue;
            }
            buffer.resize(new_bytes / size_of::<u64>(), 0);
            pending_request_id = request_id;
            continue;
        }

        if rc == ERROR_INVALID_HANDLE || rc == ERROR_OPERATION_ABORTED || rc == ERROR_CANCELLED {
            break;
        }
        if rc == ERROR_CONNECTION_INVALID {
            // Connection-level failure (e.g. peer reset while headers were
            // arriving): the receive itself can continue unless shutting down.
            if queue.stop.load(Ordering::Acquire) {
                break;
            }
            pending_request_id = 0;
            attempts = 0;
            continue;
        }
        tracing::warn!(rc, "HttpReceiveHttpRequest failed; stopping receive thread");
        break;
    }
}

fn dispatch_request(queue: &Arc<HttpSysQueue>, request: RawHttpRequest) {
    let dispatch = lock(&queue.dispatch).clone();
    let Some(dispatch) = dispatch else {
        tracing::warn!(
            request_id = request.request_id,
            "HTTP.sys request arrived without a dispatch callback"
        );
        return;
    };
    let queue_for_callback = Arc::clone(queue);
    // A panicking callback must not kill the receive thread or leak its
    // request; keep serving after logging. `AssertUnwindSafe` is appropriate:
    // `RawHttpRequest` is owned and the queue's interior is mutex/atomic based.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatch(queue_for_callback, request)
    }));
    if result.is_err() {
        tracing::error!("HTTP.sys dispatch callback panicked");
    }
}

/// Errors returned by `encode_url_prefix` are Win32 codes (`ERROR_INVALID_PARAMETER`).
fn encode_url_prefix(url: &str) -> Result<Vec<u16>, u32> {
    if url.is_empty() || url.contains('\0') {
        return Err(87); // ERROR_INVALID_PARAMETER
    }
    let mut wide: Vec<u16> = url.encode_utf16().collect();
    if wide.len() > MAX_URL_CHARS {
        return Err(87);
    }
    wide.push(0);
    Ok(wide)
}

/// Validate and decode an HTTP.sys UTF-16 field whose length is in bytes.
fn checked_bytes(buffer: &[u64], ptr: *const c_void, len: usize) -> io::Result<&[u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(invalid_data(
            "HTTP.sys returned a null pointer with non-zero length",
        ));
    }
    let buffer_bytes = buffer
        .len()
        .checked_mul(size_of::<u64>())
        .ok_or_else(|| invalid_data("HTTP.sys request buffer size overflow"))?;
    let start = buffer.as_ptr() as usize;
    let end = start
        .checked_add(buffer_bytes)
        .ok_or_else(|| invalid_data("HTTP.sys request buffer address overflow"))?;
    let ptr_addr = ptr as usize;
    let ptr_end = ptr_addr
        .checked_add(len)
        .ok_or_else(|| invalid_data("HTTP.sys request field address overflow"))?;
    if ptr_addr < start || ptr_end > end {
        return Err(invalid_data(
            "HTTP.sys request field points outside the request buffer",
        ));
    }
    Ok(unsafe { slice::from_raw_parts(ptr as *const u8, len) })
}

fn checked_utf16(buffer: &[u64], ptr: *const u16, byte_len: usize) -> io::Result<String> {
    if byte_len == 0 {
        return Ok(String::new());
    }
    let raw = checked_bytes(buffer, ptr as *const c_void, byte_len)?;
    if raw.len() % 2 != 0 {
        return Err(invalid_data("HTTP.sys returned an odd UTF-16 byte length"));
    }
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_ne_bytes(*pair))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

fn checked_string(buffer: &[u64], ptr: *const c_void, len: usize) -> io::Result<String> {
    Ok(String::from_utf8_lossy(checked_bytes(buffer, ptr, len)?).into_owned())
}

#[allow(non_upper_case_globals)] // windows-sys' HttpVerb* constants are lower-camel-case
fn request_method(
    buffer: &[u64],
    verb: i32,
    unknown: *const c_void,
    unknown_len: usize,
) -> io::Result<String> {
    let known = match verb {
        HttpVerbOPTIONS => Some("OPTIONS"),
        HttpVerbGET => Some("GET"),
        HttpVerbHEAD => Some("HEAD"),
        HttpVerbPOST => Some("POST"),
        HttpVerbPUT => Some("PUT"),
        HttpVerbDELETE => Some("DELETE"),
        HttpVerbTRACE => Some("TRACE"),
        HttpVerbCONNECT => Some("CONNECT"),
        HttpVerbTRACK => Some("TRACK"),
        HttpVerbMOVE => Some("MOVE"),
        HttpVerbCOPY => Some("COPY"),
        HttpVerbPROPFIND => Some("PROPFIND"),
        HttpVerbPROPPATCH => Some("PROPPATCH"),
        HttpVerbMKCOL => Some("MKCOL"),
        HttpVerbLOCK => Some("LOCK"),
        HttpVerbUNLOCK => Some("UNLOCK"),
        HttpVerbSEARCH => Some("SEARCH"),
        _ => None,
    };
    if let Some(known) = known {
        return Ok(known.to_owned());
    }
    // Unknown verbs carry their exact token; `Unparsed`/`Invalid` are defensive
    // fallbacks that normally still carry a token.
    if unknown_len == 0 {
        return Ok(String::new());
    }
    checked_string(buffer, unknown, unknown_len)
}

/// Convert an `HTTP_TRANSPORT_ADDRESS` `SOCKADDR` into a `std::net::SocketAddr`.
///
/// IPv4/IPv6 are decoded by hand to avoid pulling additional WinSock features;
/// the port and address bytes are in network byte order. Unsupported families
/// yield `None`.
unsafe fn sockaddr_to_socket_addr(ptr: *const SOCKADDR) -> Option<SocketAddr> {
    if ptr.is_null() {
        return None;
    }
    let family = (*ptr).sa_family;
    if family == AF_INET {
        let addr = &*(ptr as *const SOCKADDR_IN);
        // `S_addr` holds the address bytes in network order; its in-memory
        // representation is the dotted-quad octets.
        let ip = Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes());
        Some(SocketAddr::V4(SocketAddrV4::new(
            ip,
            u16::from_be(addr.sin_port),
        )))
    } else if family == AF_INET6 {
        let addr = &*(ptr as *const SOCKADDR_IN6);
        let ip = Ipv6Addr::from(addr.sin6_addr.u.Byte);
        Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            u16::from_be(addr.sin6_port),
            addr.sin6_flowinfo,
            addr.Anonymous.sin6_scope_id,
        )))
    } else {
        None
    }
}

/// Decode an `HTTP_REQUEST_V2` out of a receive buffer.
///
/// # Safety
///
/// `buffer` must start with a valid, fully received `HTTP_REQUEST_V2` written
/// by `HttpReceiveHttpRequest` (headers-only mode) and every pointer field must
/// either be null/empty or point inside `buffer`.
unsafe fn parse_request(buffer: &[u64]) -> io::Result<RawHttpRequest> {
    let buffer_bytes = buffer
        .len()
        .checked_mul(size_of::<u64>())
        .ok_or_else(|| invalid_data("HTTP.sys request buffer size overflow"))?;
    if buffer_bytes < size_of::<HTTP_REQUEST_V2>() {
        return Err(invalid_data(
            "HTTP.sys request buffer is smaller than HTTP_REQUEST_V2",
        ));
    }
    let request = &*(buffer.as_ptr() as *const HTTP_REQUEST_V2);
    let base = &request.Base;

    let method = request_method(
        buffer,
        base.Verb,
        base.pUnknownVerb as *const c_void,
        base.UnknownVerbLength as usize,
    )?;
    let raw_url = checked_string(
        buffer,
        base.pRawUrl as *const c_void,
        base.RawUrlLength as usize,
    )?;

    let mut headers: Vec<(String, String)> =
        Vec::with_capacity(41 + usize::from(base.Headers.UnknownHeaderCount).min(1024));
    for (index, name) in REQUEST_KNOWN_HEADER_NAMES.iter().enumerate() {
        let known = &base.Headers.KnownHeaders[index];
        if known.RawValueLength == 0 {
            continue;
        }
        let value = checked_string(
            buffer,
            known.pRawValue as *const c_void,
            known.RawValueLength as usize,
        )?;
        headers.push(((*name).to_owned(), value));
    }

    let unknown_count = usize::from(base.Headers.UnknownHeaderCount);
    if unknown_count > 0 {
        let unknown_bytes = unknown_count
            .checked_mul(size_of::<HTTP_UNKNOWN_HEADER>())
            .ok_or_else(|| invalid_data("HTTP.sys unknown header count overflow"))?;
        let unknown_raw = checked_bytes(
            buffer,
            base.Headers.pUnknownHeaders as *const c_void,
            unknown_bytes,
        )?;
        if !(unknown_raw.as_ptr() as usize).is_multiple_of(align_of::<HTTP_UNKNOWN_HEADER>()) {
            return Err(invalid_data(
                "HTTP.sys unknown header array is not properly aligned",
            ));
        }
        let unknown = slice::from_raw_parts(
            base.Headers.pUnknownHeaders as *const HTTP_UNKNOWN_HEADER,
            unknown_count,
        );
        for header in unknown {
            let name = checked_string(
                buffer,
                header.pName as *const c_void,
                header.NameLength as usize,
            )?;
            let value = checked_string(
                buffer,
                header.pRawValue as *const c_void,
                header.RawValueLength as usize,
            )?;
            headers.push((name, value));
        }
    }

    // `Host` is the convenience field; fall back to the canonical cooked URL
    // host (e.g. if HTTP.sys ever delivers a request without the header).
    let host = match headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Host"))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty())
    {
        Some(host) => host,
        None => checked_utf16(
            buffer,
            base.CookedUrl.pHost,
            base.CookedUrl.HostLength as usize,
        )
        .unwrap_or_default(),
    };

    let peer = sockaddr_to_socket_addr(base.Address.pRemoteAddress)
        .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));

    Ok(RawHttpRequest {
        request_id: base.RequestId,
        method,
        raw_url,
        host,
        headers,
        peer,
        http_version: (base.Version.MajorVersion, base.Version.MinorVersion),
        is_http2: (base.Flags & HTTP_REQUEST_FLAG_HTTP2) != 0,
        has_body: (base.Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS) != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::zeroed;
    use windows_sys::Win32::Networking::WinSock::{IN_ADDR, IN_ADDR_0, IN_ADDR_0_0};

    #[test]
    fn known_header_tables_match_http_sys_indices() {
        assert_eq!(REQUEST_KNOWN_HEADER_NAMES.len(), 41);
        assert_eq!(REQUEST_KNOWN_HEADER_NAMES[6], "Transfer-Encoding");
        assert_eq!(REQUEST_KNOWN_HEADER_NAMES[11], "Content-Length");
        assert_eq!(REQUEST_KNOWN_HEADER_NAMES[28], "Host");
        assert_eq!(REQUEST_KNOWN_HEADER_NAMES[40], "User-Agent");

        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES.len(), 30);
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[6], "Transfer-Encoding");
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[7], "Upgrade");
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[11], "Content-Length");
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[12], "Content-Type");
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[27], "Set-Cookie");
        assert_eq!(RESPONSE_KNOWN_HEADER_NAMES[29], "WWW-Authenticate");
        assert_eq!(HttpHeaderUpgrade, 7);
    }

    #[test]
    fn outgoing_headers_map_framing_headers_and_keep_connection_unknown() {
        let mut headers = OutgoingHeaders::new();
        headers.add("content-length", "5", true).unwrap();
        headers.add("Transfer-Encoding", "chunked", true).unwrap();
        headers.add("Connection", "close", true).unwrap();
        headers.add("X-Custom", "one", true).unwrap();
        headers.add("x-custom", "two", true).unwrap();
        headers.add("Set-Cookie", "a=1", true).unwrap();
        headers.add("Set-Cookie", "b=2", true).unwrap();

        assert!(
            headers.known_used[11],
            "Content-Length must use the known slot"
        );
        assert!(
            headers.known_used[6],
            "Transfer-Encoding must use the known slot"
        );
        assert!(
            !headers.known_used[1],
            "Connection must stay unknown for 101"
        );
        assert!(
            headers.known_used[27],
            "first Set-Cookie uses the known slot"
        );
        // Connection, X-Custom, x-custom and the duplicate Set-Cookie are unknown.
        assert_eq!(headers.unknown.len(), 4);
    }

    #[test]
    fn outgoing_headers_reject_injection_and_oversized_inputs() {
        let mut headers = OutgoingHeaders::new();
        assert!(headers.add("X-Test", "ok\r\nInjected: 1", true).is_err());
        assert!(headers.add("X-Test", "ok\nInjected: 1", true).is_err());
        assert!(headers.add("X-Test", "ok\0bad", true).is_err());
        assert!(headers.add("X-Test", "line\rbreak", true).is_err());
        assert!(headers.add("", "value", true).is_err());
        let long = "a".repeat(u16::MAX as usize + 1);
        assert!(headers.add("X-Long", &long, true).is_err());
        let ok = "a".repeat(u16::MAX as usize);
        let mut headers = OutgoingHeaders::new();
        headers.add("X-Long", &ok, true).unwrap();
    }

    #[test]
    fn url_prefix_encoding_rejects_bad_inputs() {
        let good = encode_url_prefix("http://127.0.0.1:8080/").unwrap();
        assert_eq!(good.last(), Some(&0));
        assert_eq!(good[..good.len() - 1].len(), "http://127.0.0.1:8080/".len());
        assert_eq!(encode_url_prefix(""), Err(87));
        assert_eq!(encode_url_prefix("http://localhost:1/\0x"), Err(87));
        let too_long = format!("http://localhost:1/{}", "a".repeat(MAX_URL_CHARS));
        assert_eq!(encode_url_prefix(&too_long), Err(87));
    }

    #[test]
    fn sockaddr_ipv4_is_decoded_from_network_order_bytes() {
        let mut addr: SOCKADDR_IN = unsafe { zeroed() };
        addr.sin_family = AF_INET;
        addr.sin_port = 8080u16.to_be();
        addr.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_un_b: IN_ADDR_0_0 {
                    s_b1: 127,
                    s_b2: 0,
                    s_b3: 0,
                    s_b4: 1,
                },
            },
        };
        let parsed =
            unsafe { sockaddr_to_socket_addr(&addr as *const SOCKADDR_IN as *const SOCKADDR) };
        assert_eq!(parsed, Some("127.0.0.1:8080".parse().unwrap()));
    }

    #[test]
    fn sockaddr_ipv6_is_decoded_with_port_and_scope() {
        let mut addr: SOCKADDR_IN6 = unsafe { zeroed() };
        addr.sin6_family = AF_INET6;
        addr.sin6_port = 443u16.to_be();
        addr.sin6_flowinfo = 0x1234;
        addr.sin6_addr.u.Byte = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        addr.Anonymous.sin6_scope_id = 7;
        let parsed =
            unsafe { sockaddr_to_socket_addr(&addr as *const SOCKADDR_IN6 as *const SOCKADDR) }
                .expect("IPv6 sockaddr must decode");
        match parsed {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.ip(), &Ipv6Addr::LOCALHOST);
                assert_eq!(v6.port(), 443);
                assert_eq!(v6.scope_id(), 7);
                assert_eq!(v6.flowinfo(), 0x1234);
            }
            SocketAddr::V4(_) => panic!("expected IPv6"),
        }
    }

    #[test]
    fn sockaddr_null_or_unknown_family_yields_none() {
        assert_eq!(unsafe { sockaddr_to_socket_addr(ptr::null()) }, None);
        let mut addr: SOCKADDR = unsafe { zeroed() };
        addr.sa_family = 0xdead;
        assert_eq!(
            unsafe { sockaddr_to_socket_addr(&addr as *const SOCKADDR) },
            None
        );
    }

    #[test]
    fn checked_bytes_rejects_pointers_outside_the_buffer() {
        let buffer = vec![0u64; 8];
        let inside = buffer.as_ptr() as *const c_void;
        assert_eq!(checked_bytes(&buffer, inside, 16).unwrap().len(), 16);
        assert!(checked_bytes(&buffer, inside, 65).is_err());
        assert!(checked_bytes(&buffer, ptr::null(), 1).is_err());
        assert!(checked_bytes(&buffer, inside.wrapping_add(4096), 1).is_err());
        // zero length is allowed even with a null pointer
        assert!(checked_bytes(&buffer, ptr::null(), 0).unwrap().is_empty());
    }

    #[test]
    fn checked_utf16_decodes_host_lengths_in_bytes() {
        let text: Vec<u16> = "localhost:8080".encode_utf16().collect();
        let mut buffer = vec![0u64; 8];
        let bytes =
            unsafe { slice::from_raw_parts_mut(buffer.as_mut_ptr() as *mut u8, buffer.len() * 8) };
        for (index, unit) in text.iter().enumerate() {
            let pair = unit.to_ne_bytes();
            bytes[index * 2] = pair[0];
            bytes[index * 2 + 1] = pair[1];
        }
        let decoded =
            checked_utf16(&buffer, buffer.as_ptr() as *const u16, text.len() * 2).unwrap();
        assert_eq!(decoded, "localhost:8080");
        assert!(checked_utf16(&buffer, buffer.as_ptr() as *const u16, text.len() * 2 - 1).is_err());
    }
}
