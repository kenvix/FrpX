//! 官方 `metricsServer` 的 HTTP 监听器实现（v0.72.x）。
//!
//! 只提供 `/healthz`、可选 `/metrics` 与可选 pprof 路由；它**不是**管理
//! 面板，也没有 `/`、`/api/*` 或静态资源。健康检查始终匿名；其余端点仅当
//! `user`/`password` 都为空时匿名，否则使用 Basic Auth。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::MetricsServerConfig;
use crate::http1;

/// 返回 Prometheus 文本的闭包；server 用它导出业务指标，client 用它导出运行时指标。
pub type MetricsHandler = Arc<dyn Fn() -> String + Send + Sync>;

const MAX_CONNS: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_FAIL_DELAY: Duration = Duration::from_millis(200);
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// 启动 metricsServer（明文 HTTP）。
pub async fn run(
    listener: TcpListener,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
) {
    run_with_tls(listener, cfg, metrics, None).await;
}

/// 启动 metricsServer；`tls = Some(..)` 时只接受 HTTPS。
pub async fn run_with_tls(
    listener: TcpListener,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
    tls: Option<TlsAcceptor>,
) {
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| format!("{}:{}", cfg.addr, cfg.port));
    tracing::info!(
        %addr,
        https = tls.is_some(),
        pprof = cfg.pprof_enable,
        "指标服务已启动（/healthz、/metrics）"
    );
    let gate = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    debug!(%peer, limit = MAX_CONNS, "指标服务并发连接已满，直接关闭");
                    drop(stream);
                    continue;
                };
                let cfg = cfg.clone();
                let metrics = metrics.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = match tls {
                        Some(acceptor) => match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => handle_connection(stream, cfg, metrics).await,
                            Ok(Err(e)) => Err(anyhow::anyhow!("指标服务 TLS 握手失败：{e}")),
                            Err(_) => Err(anyhow::anyhow!("指标服务 TLS 握手超时")),
                        },
                        None => handle_connection(stream, cfg, metrics).await,
                    };
                    if let Err(e) = result {
                        debug!(%peer, "指标服务连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("指标服务 accept 失败：{e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle_connection<S>(
    mut stream: S,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = match tokio::time::timeout(READ_TIMEOUT, http1::read_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        // 分帧非法：明确回 4xx 而不是直接断连。
        Ok(Err(http1::ReadError::BadRequest { status, message })) => {
            let body = format!("{message}\n");
            respond(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                body.as_bytes(),
                &[],
            )
            .await?;
            return Ok(());
        }
        Ok(Err(http1::ReadError::Io(e))) => return Err(e.into()),
        Err(_) => {
            respond(
                &mut stream,
                408,
                "text/plain; charset=utf-8",
                b"Request Timeout\n",
                &[],
            )
            .await?;
            return Ok(());
        }
    };
    let head_only = req.method == "HEAD";
    let path = req.path.as_str();

    if path == "/healthz" {
        return respond(&mut stream, 200, "text/plain; charset=utf-8", b"", &[]).await;
    }

    if path == "/metrics" {
        let Some(handler) = metrics else {
            return respond(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                b"Not Found\n",
                &[],
            )
            .await;
        };
        if !authorized(&cfg, &req) {
            return unauthorized(&mut stream).await;
        }
        let body = handler();
        let body = if head_only { "" } else { body.as_str() };
        return respond(&mut stream, 200, METRICS_CONTENT_TYPE, body.as_bytes(), &[]).await;
    }

    if cfg.pprof_enable && is_enabled_pprof_path(path) {
        if !authorized(&cfg, &req) {
            return unauthorized(&mut stream).await;
        }
        return handle_pprof(&mut stream, &req).await;
    }

    respond(
        &mut stream,
        404,
        "text/plain; charset=utf-8",
        b"Not Found\n",
        &[],
    )
    .await
}

fn authorized(cfg: &MetricsServerConfig, req: &http1::Request) -> bool {
    // 与官方 NewHTTPAuthMiddleware 一致：**两项都空**才关闭鉴权；只配了
    // 用户名或只配密码时仍要求完整的 `user:password`（空的那一半按空串）。
    if cfg.user.is_empty() && cfg.password.is_empty() {
        return true;
    }
    let Some(provided) = http1::basic_auth(req.authorization().as_deref()) else {
        return false;
    };
    let expected = format!("{}:{}", cfg.user, cfg.password);
    http1::constant_time_eq(&provided, &expected)
}

async fn unauthorized<S>(stream: &mut S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::sleep(AUTH_FAIL_DELAY).await;
    respond(
        stream,
        401,
        "text/plain; charset=utf-8",
        b"Unauthorized\n",
        &[("WWW-Authenticate", "Basic realm=\"Restricted\"")],
    )
    .await
}

async fn respond<S>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    http1::send(stream, code, content_type, body, extra).await?;
    // 每条响应都要收尾，而不只是 4xx：2xx 之后同样可能还有字节进到接收队列
    // （未声明的尾随 body、响应写出后才到的流水线下一条请求）。带着未读数据
    // close 会触发 Windows RST，把已经写出的 2xx 冲掉（v03-http1-framing：
    // 旧实现只在 code>=400 时 drain，`/healthz` 的 200 会丢成 10053/0 字节）。
    //
    // 响应已由 send 写完并 flush；先 shutdown 写方向，让按 EOF 收尾的客户端
    // 立刻看到响应末尾，不必等满 drain_briefly 的 300ms 空闲窗口；对端正常
    // 关闭时 drain 的下一次 read 直接 EOF，也会马上返回。本服务仍是
    // `Connection: close` 的一请求一连接。
    let _ = stream.shutdown().await;
    http1::drain_briefly(stream).await;
    Ok(())
}

fn is_enabled_pprof_path(path: &str) -> bool {
    matches!(
        path,
        "/debug/pprof/"
            | "/debug/pprof/profile"
            | "/debug/pprof/symbol"
            | "/debug/pprof/trace"
            | "/debug/pprof/allocs"
            | "/debug/pprof/block"
            | "/debug/pprof/goroutine"
            | "/debug/pprof/heap"
            | "/debug/pprof/mutex"
            | "/debug/pprof/threadcreate"
    )
}

async fn handle_pprof<S>(stream: &mut S, req: &http1::Request) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match req.path.as_str() {
        "/debug/pprof/" => {
            respond(
                stream,
                200,
                "text/html; charset=utf-8",
                b"<html><body><h1>/debug/pprof/</h1><a href=\"profile\">profile</a></body></html>\n",
                &[],
            )
            .await
        }
        "/debug/pprof/profile" => {
            let secs = match crate::pprof_http::parse_profile_seconds(&req.query) {
                Ok(secs) => secs,
                Err(e) => {
                    let text = format!("{e}\n");
                    return respond(stream, 400, "text/plain; charset=utf-8", text.as_bytes(), &[]).await;
                }
            };
            match tokio::task::spawn_blocking(move || crate::pprof_http::capture_cpu_profile(secs)).await {
                Ok(Ok(body)) => {
                    respond(stream, 200, "application/octet-stream", &body, &[]).await
                }
                Ok(Err(e)) => {
                    let text = format!("pprof failed: {e:#}\n");
                    let code = if text.contains("only supported on") { 501 } else { 500 };
                    respond(stream, code, "text/plain; charset=utf-8", text.as_bytes(), &[]).await
                }
                Err(e) => {
                    let text = format!("pprof task failed: {e}\n");
                    respond(stream, 500, "text/plain; charset=utf-8", text.as_bytes(), &[]).await
                }
            }
        }
        "/debug/pprof/symbol" => {
            respond(stream, 200, "text/plain; charset=utf-8", b"num_symbols: 0\n", &[]).await
        }
        "/debug/pprof/trace" => {
            respond(
                stream,
                200,
                "text/plain; charset=utf-8",
                b"Rust runtime tracing is not available on this build; use /debug/pprof/profile for CPU profiles.\n",
                &[],
            )
            .await
        }
        // 其余注册名在官方由 pprof.Index 提供。Rust/pprof-rs 没有等价的
        // 堆、goroutine、block/mutex 采样器；返回 200 + 可读说明，保证工具
        // 能发现端点，而不是误报 404。
        _ => {
            respond(
                stream,
                200,
                "text/plain; charset=utf-8",
                b"Rust runtime: only CPU profile is sampled. Use /debug/pprof/profile?seconds=N.\n",
                &[],
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cfg(user: &str, password: &str, pprof: bool) -> Arc<MetricsServerConfig> {
        Arc::new(MetricsServerConfig {
            addr: "127.0.0.1".into(),
            port: 1,
            user: user.into(),
            password: password.into(),
            pprof_enable: pprof,
            ..Default::default()
        })
    }

    fn basic(user: &str, password: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
    }

    async fn call(cfg: Arc<MetricsServerConfig>, req: &str) -> String {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        let cfg2 = cfg.clone();
        let task = tokio::spawn(async move {
            let _ =
                handle_connection(&mut b, cfg2, Some(Arc::new(|| "# HELP test ok\n".into()))).await;
        });
        a.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        a.read_to_end(&mut out).await.unwrap();
        // 客户端读到 EOF 后关掉自己这一端，服务端 drain 才能立刻看到 EOF。
        drop(a);
        task.await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn request(path: &str, auth: Option<&str>) -> String {
        let auth = auth
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n")
    }

    #[tokio::test]
    async fn healthz_is_anonymous_but_metrics_requires_auth() {
        let c = cfg("monitor", "secret", false);
        let r = call(c.clone(), &request("/healthz", None)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let r = call(c.clone(), &request("/metrics", None)).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        assert!(
            r.contains("WWW-Authenticate: Basic realm=\"Restricted\""),
            "{r}"
        );
        let ok = basic("monitor", "secret");
        let r = call(c.clone(), &request("/metrics", Some(&ok))).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("version=0.0.4"), "{r}");
        assert!(r.ends_with("# HELP test ok\n"), "{r}");
        // 只配密码也必须鉴权。
        let c2 = cfg("", "secret", false);
        assert!(call(c2.clone(), &request("/metrics", None))
            .await
            .starts_with("HTTP/1.1 401"));
        let onlypw = basic("", "secret");
        assert!(call(c2, &request("/metrics", Some(&onlypw)))
            .await
            .starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn pprof_routes_are_exact_and_opt_in() {
        let c = cfg("", "", true);
        assert!(call(c.clone(), &request("/debug/pprof/", None))
            .await
            .starts_with("HTTP/1.1 200"));
        assert!(call(c.clone(), &request("/debug/pprof/goroutine", None))
            .await
            .starts_with("HTTP/1.1 200"));
        // 官方 metricsServer **不**注册 cmdline / unknown。
        assert!(call(c.clone(), &request("/debug/pprof/cmdline", None))
            .await
            .starts_with("HTTP/1.1 404"));
        assert!(call(c.clone(), &request("/debug/pprof/unknown", None))
            .await
            .starts_with("HTTP/1.1 404"));
        // 未开启 pprof 时 /debug/pprof/ 返回 404。
        let off = cfg("", "", false);
        assert!(call(off, &request("/debug/pprof/", None))
            .await
            .starts_with("HTTP/1.1 404"));
        assert!(call(c, &request("/", None))
            .await
            .starts_with("HTTP/1.1 404"));
    }

    /// 回归（v03-http1-framing）：2xx 之后迟到的尾随字节不能把响应冲掉。
    ///
    /// 旧实现只在 `code >= 400` 时 drain；`/healthz` 的 200 在声明
    /// `Content-Length: 0` 之后才收到多余字节时会直接 close → Windows RST
    /// → 客户端只看到 10053 / 0 字节。
    #[tokio::test]
    async fn success_response_survives_late_trailing_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = cfg("", "", false);
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = handle_connection(&mut stream, c, None).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // 等 200 写出（旧实现此时已 close），再发声明之外迟到的 body 字节。
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = client.write_all(b"late").await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut out))
            .await
            .expect("读取指标服务响应超时");
        let text = String::from_utf8_lossy(&out);
        assert!(
            read.is_ok(),
            "读取响应失败（Windows 上旧行为是 10053/0 字节）：{read:?}，已收 {} 字节：{text:?}",
            out.len()
        );
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("服务端任务应结束")
            .unwrap();
    }
}
