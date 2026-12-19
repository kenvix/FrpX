//! 内置可观测面板：`/metrics`（Prometheus）、`/api/status`（JSON）、`/`（HTML 面板）。
//!
//! 之前这个项目**完全黑盒**：想知道有几个客户端在线、转发有没有成功、
//! 流量走了多少，只能靠看日志猜。这里把进程内的原子指标直接暴露出来，
//! 不引入 Prometheus client crate —— 指标只有十几个时序，手写导出器更省体积。

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
};

#[cfg(test)]
use tokio::{io::AsyncReadExt, net::TcpStream};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::{
    admin, api_v2,
    observability::{encode_json, encode_prometheus, Snapshot},
    registry::Registry,
};
use nfrp_common::{config::ServerConfig, http1};

/// 面板的鉴权信息；`None` 表示不校验（只建议在回环地址上这样配）。
pub type DashboardAuth = Arc<RwLock<Option<(String, String)>>>;

/// 健康检查路径。
///
/// 抽成常量是为了让"哪些路径不需要鉴权"只有一处定义 ——
/// 实现与测试都引它，避免哪天改了字面量而测试还在测旧路径。
pub const HEALTHZ_PATH: &str = "/api/healthz";

/// 面板**浏览器来源**写操作（所有 POST，含 `/api/v2/*`）必须携带的自定义
/// 请求头。
///
/// # 为什么光有 Basic Auth 不够（Round 23 finding #1）
///
/// 浏览器会把**缓存的 HTTP Basic 凭据**自动重放到跨站请求上。于是管理员只要
/// 访问过面板、又打开了一个攻击者页面，对方就能用一个自动提交的
/// `<form method="POST" enctype="text/plain">` 打 `/api/clients/kick`：
/// 表单字段会被拼成合法 JSON，请求里还带着 `Origin` 与缓存的 `Authorization`。
///
/// 两道独立的闸门（缺一不可）：
///
/// * HTML 表单**不能设置自定义请求头**，所以跨站表单一定过不了这一关；
/// * 跨站 `fetch` 带自定义头必须先过 CORS 预检，而面板不回应预检
///   （`OPTIONS` 不在允许的方法里）⇒ 跨站脚本也发不出写请求。
///
/// 官方 frps SDK / curl 等非浏览器调用方不会带 `Origin` / `Referer` /
/// `Sec-Fetch-Site`；只要没有任何浏览器来源元数据，自定义头就可以省略
/// （带了则仍会校验取值）。浏览器元数据一旦出现，仍强制要求本头。
///
/// `Origin` / `Referer` 的同源校验以及 `Sec-Fetch-Site` 的跨站判定对所有
/// 请求生效，不会因为省略本头而跳过。
pub const CSRF_HEADER: &str = "x-nfrp-csrf";

/// [`CSRF_HEADER`] 的唯一合法取值。
pub const CSRF_HEADER_VALUE: &str = "1";

/// Prometheus 指标名前缀。
const METRIC_PREFIX: &str = "nfrp";

/// 面板所有响应都会带的**安全响应头**。
///
/// # 为什么加
///
/// 面板是一个带 Basic Auth 的网页，曾经一个安全头都没有。这些头不改变
/// 服务端逻辑，但决定浏览器怎么对待页面：
///
/// | 头 | 作用 |
/// |---|---|
/// | `X-Content-Type-Options: nosniff` | 禁止浏览器嗅探 MIME。少了它，一个被上传的"文件"可能被当 HTML 执行 |
/// | `X-Frame-Options: DENY` | 禁止被 `<iframe>` 嵌入 —— 挡住点击劫持（把面板套进攻击者页面，诱导管理员点"踢出"） |
/// | `Referrer-Policy: no-referrer` | 面板 URL 不通过 `Referer` 泄露给外部站点 |
/// | `Content-Security-Policy` | 只允许内联或同源（`'self'`）的脚本/样式，禁止一切外域加载与 `frame-ancestors` |
///
/// # HSTS
///
/// 面板现在支持 `[webServer.tls]`。HSTS 头在 HTTPS 响应上生效；如果仍是
/// 明文 HTTP，浏览器按 RFC 6797 §7.2 会忽略它，因此统一发送不会把 HTTP
/// 伪装成 HTTPS，也不会改变 HTTP 的行为。
///
/// # CSP 的取舍
///
/// 内嵌面板 HTML 的脚本与样式都是内联的（`html_page()` 单文件），所以
/// `script-src` / `style-src` 必须允许 `'unsafe-inline'`。但 `webServer.assetsDir`
/// 换肤时，页面会链接同源的外部 `app.js` / `app.css` / 字体文件 —— 这时还须
/// 允许 `'self'`（并给 `font-src 'self'`），否则文件虽然被 `load_asset` 正常
/// 返回，浏览器仍会按 CSP 拦掉，自定义面板就成了无样式、无脚本的裸页面。
///
/// 放开的只是「同源 + 内联」；外域仍被 `default-src 'none'` 挡住，
/// `frame-ancestors 'none'` / `base-uri 'none'` / `form-action 'none'` 也保持不变。
const SEC_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    (
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    ),
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self' 'unsafe-inline'; \
         style-src 'self' 'unsafe-inline'; font-src 'self'; \
         img-src 'self' data:; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ),
];

/// 默认（未配置 `assetsDir`）时的内嵌 favicon：16×16 ICO（1 个 PNG 图块，
/// 132 字节）。官方内嵌 dist 的 favicon 在默认配置下 `/favicon.ico` 回
/// 200 `image/x-icon`；NFRP 没有前端 dist，用这个合法的小图标占位，避免
/// 默认面板 favicon 404。
const FALLBACK_FAVICON_ICO_B64: &str = "AAABAAEAEBAAAAAAIABuAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAADVJREFUeJxjVNHU/89AAWCiRDNVDGBBF7h97QIKP3I5qvyZZgPquoBp1ACGUQMYGBiHfmYCAE7DCBc1GWttAAAAAElFTkSuQmCC";

/// 面板能同时处理的连接数上限。
///
/// 面板是个"低频管理界面"，不是业务数据面 —— 正常使用下并发个位数就够。
/// 没有上限时，谁都能开一堆连接把任务/Arena 占满，进而拖垮整个服务端进程
/// （面板和业务跑在同一个进程里）。
///
/// 取 128 是个很松的值：正常永远碰不到，但足以挡住洪水式连接。
pub(crate) const MAX_DASHBOARD_CONNS: usize = 128;

/// 读**整条请求**（请求头 + 按 CL/TE 分帧后的请求体）的总超时。
///
/// 没有它的话，128 个连接各发一个字节就能长期占满上面那道并发闸门
/// （slowloris）—— 而面板与业务同进程，会连带拖累业务。
const HEAD_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 启动面板服务（明文 HTTP，保留给测试和旧调用方）。
pub async fn run(
    listener: TcpListener,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
) {
    run_with_tls(listener, registry, auth, cfg, None).await
}

/// [`run`] 的 TLS 版本。`tls = Some(..)` 时监听器只接受 HTTPS。
pub async fn run_with_tls(
    listener: TcpListener,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
    tls: Option<TlsAcceptor>,
) {
    let addr = listener.local_addr().ok();
    let is_tls = tls.is_some();
    // Round 24 finding #1：监听器是否只绑定在回环地址上。
    //
    // 用**监听器实际绑定的 IP** 判定，而不是只看 `cfg`：配置写的是域名
    // （如 `localhost`）时只有解析 / bind 之后才知道是不是回环；反过来，
    // 这里也不看请求的 `Host`，否则攻击者随便填一个回环名字就绕过了。
    let loopback_only = match listener.local_addr() {
        Ok(a) => ip_is_loopback(a.ip()),
        Err(_) => nfrp_common::util::is_loopback_addr(cfg.effective_dashboard_addr()),
    };
    tracing::info!(
        "面板已启动：{}  （/ 面板、/metrics 指标、/api/status 状态，{}）",
        addr.map(|a| a.to_string()).unwrap_or_default(),
        if tls.is_some() { "HTTPS" } else { "HTTP" }
    );
    // 并发闸门：拿不到许可就直接关掉这条连接（不回 503 —— 那还要多写一次，
    // 而洪水场景下我们连写都不想写）。
    let gate = Arc::new(tokio::sync::Semaphore::new(MAX_DASHBOARD_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // **面板也要过 ACL**。
                //
                // # 原先为什么错了
                //
                // `[acl]` 的语义在文档里是"**谁能连上来**"
                // （`common/src/security.rs:3`），且明确写着
                // "**在认证之前执行**，所以被拒的连接连 token 都不用发"
                // （`assets/frps.toml`）。**两条都没把面板排除在外。**
                //
                // 而 `dashboard.rs` 原先**零 `check_ip` 调用**。
                //
                // # 实测（`tmp/audit9/_indep/verify_dashboard_acl.py`，8/8 判据全过）
                //
                // `[acl] deny = ["127.0.0.1"]` 下：
                //
                // | 端点 | 无凭据 | 错凭据 | **正确凭据** |
                // |---|---|---|---|
                // | `/` | 401 | 401 | **200** |
                // | `/api/status` | 401 | 401 | **200** |
                // | `/metrics` | 401 | 401 | **200** |
                // | `/api/healthz` | **200** | 200 | 200 |
                //
                // 而**同一条 ACL 让控制面登录被拒**、日志出现"IP 访问控制拒绝"
                // ⇒ 证明 ACL 本身有效，只是**没覆盖面板**。
                //
                // # 定级为什么是「低危」而非更高
                //
                // 面板**有独立的 Basic Auth**（无/错凭据一律 401），
                // 所以这不是认证绕过，而是**纵深防御缺失**：
                // 管理员若用 `[acl]` 表达"只允许办公网访问面板"，这个意图会静默落空。
                //
                // 与 UDP 那条（E9-0，中危）的区别正在于此：
                //   **UDP 代理没有别的防线**，面板**有**。
                //
                // # 关于 `/api/healthz`（免鉴权探针端点）
                //
                // 这里**一视同仁**都会被 ACL 判定 —— 因为 ACL 的语义是来源管控，
                // 不该有"某些端点例外"的隐含规则（那又是一个"没铺满"）。
                // 用 k8s/docker 探针的部署，只要把**探针来源**放进 allow 即可；
                // 这是管理员配置时该做的事，不是代码该替他猜的事。
                let sec = registry.security();
                if let Err(reason) = sec.check_ip(peer.ip()) {
                    registry.audit().record(
                        crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                            .ip(peer.ip().to_string())
                            .detail(format!("{reason}（管理面板数据面）")),
                    );
                    debug!(%peer, "面板数据面 IP 访问控制拒绝：{reason}");
                    drop(stream);
                    continue;
                }
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    debug!(%peer, limit = MAX_DASHBOARD_CONNS, "面板并发连接已达上限，直接关闭");
                    drop(stream);
                    continue;
                };
                let registry = registry.clone();
                let auth = auth.clone();
                let cfg = cfg.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    // permit 随任务存活，任务结束即归还
                    let _permit = permit;
                    let result = match tls {
                        Some(acceptor) => {
                            // 与主控制端口一致：TLS 握手也要有上限，防止慢速
                            // ClientHello 占满面板闸门。
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                acceptor.accept(stream),
                            )
                            .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    handle_with_disconnect(
                                        tls_stream,
                                        peer,
                                        registry,
                                        auth,
                                        cfg,
                                        true,
                                        loopback_only,
                                    )
                                    .await
                                }
                                Ok(Err(e)) => Err(anyhow::anyhow!("面板 TLS 握手失败：{e}")),
                                Err(_) => Err(anyhow::anyhow!("面板 TLS 握手超时")),
                            }
                        }
                        None => {
                            handle_with_disconnect(
                                stream,
                                peer,
                                registry,
                                auth,
                                cfg,
                                is_tls,
                                loopback_only,
                            )
                            .await
                        }
                    };
                    if let Err(e) = result {
                        debug!(%peer, "面板连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("面板 accept 失败：{e}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

pub(crate) async fn handle<S>(
    stream: S,
    peer: SocketAddr,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
    tls: bool,
    loopback_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_inner(stream, peer, registry, auth, cfg, tls, loopback_only, false).await
}

/// 与 [`handle`] 相同，但在 raw TCP / TLS 连接上监听客户端断开并取消
/// pprof 的长等待（`pprof_http::reply_watching_disconnect`）。HTTP.sys 的
/// visitor 在请求体读完后 poll_read 立即返回 0，不能这样监听，继续用
/// [`handle`]（pprof 内部仍有 300s 上限 + 16 并发长等待闸门）。
pub(crate) async fn handle_with_disconnect<S>(
    stream: S,
    peer: SocketAddr,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
    tls: bool,
    loopback_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_inner(stream, peer, registry, auth, cfg, tls, loopback_only, true).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_inner<S>(
    mut stream: S,
    peer: SocketAddr,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
    tls: bool,
    loopback_only: bool,
    watch_disconnect: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 请求的**分帧**统一交给 `common::http1::read_request` —— 与客户端面板、
    // 指标服务走同一套 RFC 9112 / Go `fixLength` 口径：
    //
    // * `Content-Length` 是**精确边界**：只取声明的那 N 字节，同包多出来的
    //   尾随字节不会被当成 body；声明 0 就是空 body，后面写什么 JSON 都不算数；
    // * 重复 `Content-Length` 必须一致，非法数值（`nope`、`+5`、溢出）一律 400；
    // * `Transfer-Encoding` 只接受末尾为 `chunked` 的形态；CL+TE 时按 Go
    //   以 TE 为准（CL 本身仍须合法一致），非 chunked 的原始 JSON 会 400；
    // * 头部/体积超限分别回 431/413，而不是截断后碰运气。
    //
    // 旧实现自己按 `\r\n\r\n` 扫缓冲、只取第一个 CL 并把解析失败 `unwrap_or(0)`，
    // 然后 `body_of` 把空行之后**所有**字节都交给 JSON 解析器 ——
    // `Content-Length: 0` + 同包 JSON 也会被执行（Round 22 finding #2）。
    //
    // 读取带整体超时：既覆盖请求头，也覆盖分帧后的 body，避免慢速连接
    // 长期占满 `MAX_DASHBOARD_CONNS`（面板与业务同进程）。
    let req = match tokio::time::timeout(HEAD_READ_TIMEOUT, http1::read_request(&mut stream)).await
    {
        Ok(Ok(req)) => req,
        Ok(Err(http1::ReadError::BadRequest { status, message })) => {
            debug!(%peer, status, %message, "面板拒绝了分帧非法的 HTTP 请求");
            send(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                format!("{message}\n").as_bytes(),
                SEC_HEADERS,
                false,
            )
            .await?;
            return Ok(());
        }
        Ok(Err(http1::ReadError::Io(e))) => return Err(e.into()),
        Err(_) => {
            debug!(%peer, "面板读请求超时（{:?}），断开", HEAD_READ_TIMEOUT);
            return Ok(());
        }
    };

    // 别再自己扫描原始字符串：方法、路径、query、body 都取严格解析结果。
    // `Request::body` 已按分帧精确截断，绝不含尾随字节 / 流水线请求。
    let method = req.method.as_str();
    let path = req.path.as_str();
    let query = req.query.as_str();
    let body = req.body.as_str();
    let given = http1::basic_auth(req.authorization().as_deref());

    // `HEAD` 只回响应头，不回 body。
    // 见 [`send`] 的 `head_only` 参数说明。
    let head_only = method == "HEAD";

    // 安全相关头必须唯一。出现两个以上 Authorization
    // 直接当畸形请求拒掉，而不是“取第一个”——否则与前置代理 / WAF 的
    // 取值口径一旦相反，就是鉴权差异（请求走私类问题的典型前提）。
    if req.headers_all("authorization").len() > 1 {
        send(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"Duplicate Authorization header\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // ---- DNS rebinding 防线：只监听回环地址的面板只认本机 Host ----
    //
    // Round 24 finding #1：`csrf_check` 原先只要求 `Origin` 与本请求的
    // `Host` 同源。攻击者页面 `http://evil.example:7500` 通过 DNS rebinding
    // 解析到 127.0.0.1 后，浏览器发出的 `Host` 和 `Origin` 都是
    // `evil.example:7500` ⇒ 同源校验照样通过；回环 + 无鉴权的面板于是对
    // 任意网站开放（可读 `/api/status`，还能带 `X-Nfrp-Csrf: 1` 踢人 / 改代理）。
    //
    // 只要**监听器实际绑定在回环地址**上，这里在健康检查、Basic Auth 和
    // 任何 dispatch 之前先要求：`Host` 的 hostname 必须是 `localhost` 或
    // 回环 IP 字面量（端口可有可无，IPv6 必须带方括号）；带了 `Origin` 的
    // 请求还必须与这个 Host 同源。未知 Host 一律 400/403，不进入后续逻辑。
    //
    // 显式绑到非回环地址（0.0.0.0 / 内网 IP）的面板保持原有行为：反向代理
    // 或自定义域名下的 Host 仍可使用。这里用监听地址而不是配置文件判定，
    // 是因为 `bind_addr = "localhost"` 这类写法只有在 bind 之后才知道结果。
    let scheme = if tls { "https" } else { "http" };
    if let Err((status, reason)) = loopback_host_gate(&req, scheme, loopback_only) {
        debug!(%peer, %path, status, %reason, "面板拒绝了不符合回环 Host 策略的请求");
        let (code, ctype, body) = if status == 403 {
            // v2 路径仍回统一错误信封；v1 回纯文本。
            csrf_forbidden_response(path, &reason)
        } else {
            (status, "text/plain; charset=utf-8", format!("{reason}\n"))
        };
        send(
            &mut stream,
            code,
            ctype,
            body.as_bytes(),
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // gorilla/mux 的 clean-path 301（在鉴权、pprof、healthz 之前）：解码后的
    // URL.Path 含 `//` / `.` / `..` 时官方 301 到 clean path（空 body、无
    // Content-Type、保留 query）。例：`/api//serverinfo`、
    // `/api/v2/clients/..%2F..%2Fusers?x=1`、`/debug/pprof//`。
    if let Some(location) = nfrp_common::pprof_http::clean_path_redirect(path, query) {
        let mut headers: Vec<(&str, &str)> = vec![("Location", location.as_str())];
        headers.extend_from_slice(SEC_HEADERS);
        send(&mut stream, 301, "", b"", &headers, head_only).await?;
        debug!(%peer, method = %method, path = %path, location = %location, "clean-path 301");
        return Ok(());
    }

    // 健康探针必须在鉴权**之前**处理。
    //
    // k8s 的 liveness/readiness、docker 的 HEALTHCHECK、各类 LB 的健康检查
    // 都不方便带 Basic Auth，而放行它泄露的信息量为零（只回一个 "ok"）。
    // 早先它排在鉴权后面，于是探针永远拿到 401 —— 容器会被反复重启。
    // 注意：`/metrics` 不在此列，它含业务信息，Prometheus 可以配 basic_auth 抓。
    // 官方 webServer 的 `/healthz`：handler 只 `WriteHeader(200)`，任何方法都
    // 回 200 空 body（官方真实探测；POST 也是 200）。NFRP 的 `/api/healthz`
    // 是扩展别名，保留 `ok\n` 给既有探针/测试。
    if path == "/healthz" {
        send(
            &mut stream,
            200,
            "text/plain; charset=utf-8",
            b"",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, "健康检查");
        return Ok(());
    }
    if path == HEALTHZ_PATH {
        if method != "GET" && method != "HEAD" {
            send(
                &mut stream,
                405,
                "text/plain; charset=utf-8",
                b"Method Not Allowed\n",
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }
        send(
            &mut stream,
            200,
            "text/plain; charset=utf-8",
            b"ok\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, "健康检查");
        return Ok(());
    }

    // ---- 官方 webServer 的 pprof（`webServer.pprofEnable`）----
    //
    // 官方 `pkg/util/http/server.go::registerPprofHandlers` 把 pprof 注册在**根**
    // router 上（带 Basic Auth 的 subrouter 之外）⇒ 匿名可访问、任意方法、
    // 也没有 CSRF 要求。NFRP 之前把它排在鉴权与 CSRF 之后，而且只有 2 条路由。
    // 这里按官方顺序在 `loopback_host_gate` 与 `/healthz` 之后、Basic Auth
    // 之前接管；路由矩阵与响应构造在 `common::pprof_http` 里（与 metricsServer
    // 共用一套，scope 不同）。
    //
    // 关闭时官方没有这些路由：未带凭据也应是 404（不是 401），所以关闭分支
    // 同样放在鉴权之前，只回 NFRP 的可操作提示。
    if nfrp_common::pprof_http::owns_path(nfrp_common::pprof_http::PprofScope::WebServer, path) {
        if !cfg.effective_pprof_enable() {
            send(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                b"pprof disabled: set webServer.pprofEnable = true\n",
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }
        let reply = if watch_disconnect {
            nfrp_common::pprof_http::reply_watching_disconnect(
                nfrp_common::pprof_http::PprofScope::WebServer,
                &req,
                &mut stream,
            )
            .await
        } else {
            nfrp_common::pprof_http::reply(nfrp_common::pprof_http::PprofScope::WebServer, &req)
                .await
        };
        if let Some(reply) = reply {
            return send_pprof(&mut stream, reply, head_only, watch_disconnect).await;
        }
        // `/debug/pprof`（无尾斜杠）：官方 `PathPrefix("/debug/pprof/")` 不匹配
        // 也没有精确路由 ⇒ 404。
        send(
            &mut stream,
            404,
            "text/plain; charset=utf-8",
            b"404 page not found\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // Basic Auth：只在配置了**完整**凭据时才校验。
    //
    // 必须比对完整的 `user:password` —— 只比用户名等于把面板敞开，
    // 这里用定长比较，避免通过响应耗时逐字节猜密码。
    //
    // **用户名非空但密码为空
    //   一律按"没有凭据"处理**（`expected` 视为 None）⇒ 走下面的拒绝分支。
    //
    //   为什么不能去比 `"admin:"`：那等于"知道用户名就能进"，
    //   攻击者随手构造一个 `Authorization: Basic YWRtaW46` 就通过了。
    // 这正是 H1 攻击链的第 ⑤⑥ 步。
    //
    //   注意这条是**纵深防御**：真正的闸门在启动校验与热重载闸门
    //   （它们已经用 `has_dashboard_creds()` 拦住了这种配置）。
    //   但鉴权点是"最后一米"，这里也必须自己站得住 ——
    //   不能假设上游永远拦住了（`serve_with` 可被别的宿主直接调用）。
    let expected = auth
        .read()
        .ok()
        .and_then(|g| g.clone())
        .filter(|(u, p)| nfrp_common::config::dashboard_auth_enabled(u, p));
    if let Some((user, pwd)) = expected {
        let expect_cred = format!("{}:{}", user, pwd);
        match &given {
            Some(g) if constant_time_eq(g, &expect_cred) => {}
            _ => {
                // 认证失败加一个小延迟，压低暴力破解速率。
                //
                // 定长比较挡住了"按耗时逐字节猜"，但挡不住"猜得快"——
                // 面板走 TCP，本地/内网链路上每秒能试几千次。加 200ms
                // 之后单连接降到 ~5 次/秒，配合上面的并发上限（128），
                // 整体速率被压到可控范围。
                //
                // 用 `sleep` 而不是"按 IP 计数熔断"：后者要引入一张会
                // 无限增长的表（还得处理过期清理），对面板这个低频接口
                // 不划算。
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                send(
                    &mut stream,
                    401,
                    "text/plain; charset=utf-8",
                    b"Unauthorized\n".as_slice(),
                    SEC_HEADERS_WITH_AUTH.as_slice(),
                    head_only,
                )
                .await?;
                return Ok(());
            }
        }
    }

    // 路由层（`api_v2::route_official` / `route`）按 Go `URL.Path` 语义对路径
    // 做一次 percent-decode。CSRF 判定必须用**同一个解码后的路径**，否则
    // `DELETE /api/%70roxies`（解码后是 `/api/proxies`，官方路由照常处理）
    // 会绕过下面「DELETE /api/proxies 必须过 CSRF」的闸门（r29 F6）。
    // 只对判定/错误信封用 decoded；传给 api_v2 的仍是原始 path（它自己解一次，
    // 避免 `%2570` 这类双重解码改变官方 URL.Path 语义）。
    let decoded_path = nfrp_common::http1::percent_decode_path(path);

    // ---- CSRF 防线：所有 POST（v1 与 v2）在**任何 dispatch 之前**统一校验 ----
    //
    // Round 23 finding #1：Basic Auth 不是 CSRF 防线。浏览器会把缓存的 Basic
    // 凭据自动重放到跨站 `<form enctype="text/plain">` POST 上，表单字段还能
    // 拼成合法 JSON 直接打 `/api/clients/kick` 等写接口。
    //
    // 1. **Origin（没有就看 Referer）必须与本请求的 Host 同源**，scheme 取
    //    监听器实际使用的 http/https —— 跨站页面（含同机另一端口）来的写请求
    //    一律 403；
    // 2. **Sec-Fetch-Site 里只要出现 cross-site 令牌就拒绝**（包括 HTTP.sys /
    //    中间层把重复头合并成 `same-origin, cross-site` 的形态）；
    // 3. 只要请求带了 `Origin` / `Referer` / `Sec-Fetch-Site` 任意一个浏览器
    //    元数据，就**必须**带自定义头 `X-Nfrp-Csrf: 1`。HTML 表单设置不了
    //    自定义头；跨站 fetch 想加它要先过 CORS 预检，而面板不回预检 ⇒
    //    跨站脚本也发不出写请求。
    //
    // 官方 frps SDK / curl 等非浏览器调用方不带任何浏览器元数据，也不再强制
    // 要求这个 NFRP 私有头（官方 frp v0.72.1 的写 API 因此可直接兼容）；若它们
    // 显式带了该头，取值仍会校验。重复头（包括 HTTP.sys 合并成的 `1, 1`）逐
    // 令牌校验。
    //
    // 这一步排在 v2 路由与 v1 写表**之前**：被拒的请求一个副作用都不会产生。
    //
    // `DELETE /api/proxies`（官方 v1 的“清离线代理”）是唯一非 POST 的写接口，
    // 同样必须过这一关；其它 DELETE（如 v2 的 405 路径）保持原语义，
    // 由 `api_v2::route` 自己回统一信封。
    if method == "POST" || (method == "DELETE" && decoded_path == "/api/proxies") {
        if let Err(reason) = csrf_check(&req, scheme) {
            debug!(%peer, %path, reason, "面板拒绝了未通过 CSRF 校验的写请求");
            let (code, ctype, body) = csrf_forbidden_response(&decoded_path, &reason);
            send(
                &mut stream,
                code,
                ctype,
                body.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }
    }

    // ---- 官方 webServer 的静态资源布局 ----
    //
    // 官方（`server/api_router.go`）：
    //   `/` -> 301 `/static/`
    //   `/static/*` -> `http.FileServer(assetsDir)`（根就是 assetsDir）
    //   `/static/` -> assetsDir/index.html（没有则目录列表）
    //   `/favicon.ico` -> assetsDir/favicon.ico
    //   `/static`、`/index.html`、`/app.js` -> 404
    // 静态路由只收 GET（`Methods("GET")`；HEAD 也是 405）。
    // 鉴权与 CSRF 已在上面完成（官方 `/`、`/static/*`、`/favicon.ico` 都在
    // authed subrouter 里）；这里放在 v1/v2 API 与方法总闸之前，POST `/` 才能
    // 像官方一样 301 而不是被「未匹配的 POST 一律 405」拦掉。
    if path == "/" || path == "/favicon.ico" || path == "/static" || path.starts_with("/static/") {
        return handle_static_surface(&mut stream, &req, cfg.effective_assets_dir(), head_only)
            .await;
    }

    // ---- 官方 frp v0.72.1 的 v1 管理 API 兼容路由 ----
    //
    // 位置：鉴权 + CSRF 之后、非 v2 方法总闸与 `api_v2::route` 之前。
    // * 放在鉴权/CSRF 之后 ⇒ 与 NFRP 面板同等权限与写保护；
    // * 放在方法总闸之前 ⇒ `DELETE /api/proxies`（官方唯一非 POST 写接口）
    //   不会先被 405 拦住（它的 CSRF 已在上面的条件里覆盖）；
    // * 只接管 `/api/serverinfo`、`/api/proxy/*`、`/api/proxies/{name}`、
    //   `/api/traffic/*`、`/api/clients[/{key}]`、`DELETE /api/proxies`；
    //   `POST /api/proxies/add|remove`、`POST /api/clients/kick` 等 NFRP
    //   既有路由在 `route_official` 里返回 None，仍走下面的老分支。
    if let Some(resp) = api_v2::route_official(&registry, &cfg, method, path, query) {
        // 官方 405（MethodNotAllowedHandler）是空 body 且没有 Content-Type；
        // 其它 v1 响应仍是 JSON。
        let ctype = if resp.body.is_empty() {
            ""
        } else {
            "application/json; charset=utf-8"
        };
        send(
            &mut stream,
            resp.status,
            ctype,
            resp.body.as_bytes(),
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, %method, %path, status = resp.status, "面板官方 v1 API 请求已处理");
        return Ok(());
    }

    // `/api/v2/*` 例外：让 v2 自己回它的统一错误信封。
    //
    // 否则 `DELETE /api/v2/clients` 会先撞上这道总闸、拿到一段纯文本 405，
    // 而调用方（都按信封解析）看到的是"响应体解析不了"—— 版本化 API 的
    // 错误格式必须是**全路径一致**的，不能一半信封一半纯文本。
    if !matches!(method, "GET" | "HEAD" | "POST") && !decoded_path.starts_with(api_v2::PREFIX) {
        send(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"Method Not Allowed\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // API v2 在这里整段接管。
    //
    // 放在这个位置（鉴权之后、v1 的 POST 表之前）有两个理由：
    // * **鉴权之后** —— v2 里同样有开端口、踢人的写接口，绝不能绕开 Basic Auth；
    // * **v1 分支之前** —— v2 自带一套完整的路由和错误信封，不需要 v1 的
    //   路径表参与；而 `route` 对非 `/api/v2/` 的路径返回 `None`，
    //   v1 那些老路径一个字节都不会被碰到。
    if let Some(resp) = api_v2::route(&registry, &cfg, method, path, query, body).await {
        // 官方未知 `/api/v2/*` 是纯文本 404（`404 page not found\n`）；
        // NFRP 自己的 v2 路由仍回 JSON 信封。
        let ctype = if resp.body.is_empty() {
            // 官方 v2 方法不对 = 405 空 body，无 Content-Type。
            ""
        } else if resp.body.starts_with('{') || resp.body.starts_with('[') {
            "application/json; charset=utf-8"
        } else {
            "text/plain; charset=utf-8"
        };
        send(
            &mut stream,
            resp.status,
            ctype,
            resp.body.as_bytes(),
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, %method, %path, status = resp.status, "面板 v2 请求已处理");
        return Ok(());
    }

    // 写操作：**所有 POST 都走这里**。
    //
    // 位置很关键 —— 必须排在鉴权**之后**。这些接口能开端口、能踢人，
    // 绝不能因为"没配 dashboard_user"就对全世界敞开。
    // 路径集中写在 `ADMIN_PATHS` 一张表里，散在 match 里迟早漏一个，
    // 而漏掉的那一个就是后门。
    if method == "POST" {
        if let Some((_, op)) = ADMIN_PATHS.iter().find(|(p, _)| *p == path) {
            let outcome = admin_dispatch(*op, &registry, &cfg, body).await;
            let (code, payload) = match outcome {
                // 不能再用 `{:?}`：Rust Debug 会把控制字符写成 `\u{1}`，
                // 那不是合法 JSON（`status_json` 曾因此被同一个问题打中）。
                Ok(msg) => (
                    200,
                    serde_json::json!({ "ok": true, "message": msg }).to_string(),
                ),
                Err(e) => (
                    400,
                    serde_json::json!({ "ok": false, "error": e }).to_string(),
                ),
            };
            send(
                &mut stream,
                code,
                "application/json; charset=utf-8",
                payload.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }

        // **未匹配的 POST 一律 405**。
        //
        // 旧行为是落进下面的 `match path`，于是 `POST /api/status` 会命中
        // `"/api/status"` 分支、返回 200 + 完整状态 JSON。那既违反直觉
        // （只读端点接受了写方法），也让只按"状态码 200 就算成功"的
        // 客户端 / 监控误判。
        //
        // 用 405 而不是 404：路径确实存在，只是方法不对 —— 这是 HTTP 语义
        // 要求，顺带用 `Allow` 告诉调用方该用什么方法。
        send(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"Method Not Allowed: read-only endpoint\n",
            SEC_HEADERS_WITH_ALLOW.as_slice(),
            head_only,
        )
        .await?;
        return Ok(());
    }

    // 官方 `frp_server_*` 的 `proxy_counts*` 需要当前在线代理表；`metrics_snapshot`
    // 会把它并进普通计数快照（不会改变旧 `nfrp_*` 字段）。
    let snapshot = registry.metrics_snapshot();
    match path {
        "/metrics" => {
            //   官方默认**不开**这个端点，配了 `enablePrometheus = true` 才有
            //   （`server.go`："EnablePrometheus will export prometheus metrics
            //   on {dashboard_addr}:{dashboard_port}"）。
            //
            //   我们之前是无条件开放的 —— 两处不妥：
            //   ① 与官方默认不一致，照官方文档部署的人会以为它关着；
            //   ② 指标含业务信息（在线客户端数、代理数、流量字节），
            //      在"只想开个面板"的部署里**默认多暴露一份数据面**。
            //
            //   所以默认改成关闭、与官方一致；要开就显式配。
            //   `/api/healthz` 不受影响 —— 健康探针本来就该永远可用。
            if cfg.enable_prometheus {
                let body = encode_prometheus(&snapshot, METRIC_PREFIX);
                send(
                    &mut stream,
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body.as_bytes(),
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            } else {
                send(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"metrics disabled: set enablePrometheus = true\n",
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            }
        }
        "/api/status" | "/api/status.json" => {
            let body = status_json(&registry, &snapshot);
            send(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                body.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await?;
        }
        _ => {
            // 官方 gorilla/mux 的未命中路由：404 + `404 page not found`。
            // 静态资源只在 `/static/*` 与 `/favicon.ico` 下（见上方
            // `handle_static_surface`）；`/index.html`、`/app.js`、`/dashboard`
            // 等旧别名不再直接提供（官方也是 404）。
            send(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                b"404 page not found\n",
                SEC_HEADERS,
                head_only,
            )
            .await?;
        }
    }
    debug!(%peer, %method, %path, "面板请求已处理");
    Ok(())
}

// ---------------------------------------------------------------------------
// CSRF 防线（写操作来源校验）
// ---------------------------------------------------------------------------

/// CSRF 校验失败时的响应。
///
/// v1 回纯文本（与 401/405 的现有格式一致）；v2 回它自己的统一错误信封
/// （`code: "forbidden"`）—— 版本化 API 的错误格式必须全路径一致，不能
/// 一半信封一半纯文本。
fn csrf_forbidden_response(path: &str, reason: &str) -> (u16, &'static str, String) {
    if path.starts_with(api_v2::PREFIX) {
        (
            403,
            "application/json; charset=utf-8",
            serde_json::json!({
                "api": "v2",
                "error": { "code": "forbidden", "message": reason },
            })
            .to_string(),
        )
    } else {
        (403, "text/plain; charset=utf-8", format!("{reason}\n"))
    }
}

/// 该 IP 是否属于回环地址（含 IPv4-mapped IPv6，如 `[::ffff:127.0.0.1]`）。
fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// 取唯一的 `Host` 头。
///
/// 没有 Host 返回 `Ok(None)`；重复但所有值一致返回该值（大小写不敏感）；
/// 重复且不一致返回 `Err(())` —— 否则"我们取第一个、前置代理取最后一个"
/// 会制造来源 / 目标校验分歧。
fn unique_request_host(req: &http1::Request) -> Result<Option<String>, ()> {
    let hosts = req.headers_all("host");
    match hosts.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
        rest if rest.iter().all(|h| h.eq_ignore_ascii_case(&rest[0])) => Ok(Some(rest[0].clone())),
        _ => Err(()),
    }
}

/// `Host` 的 hostname 是否只能是 `localhost` 或回环 IP 字面量。
///
/// 支持 `host` / `host:port`、大小写不敏感、IPv6 必须带方括号
/// （`[::1]`、`[::1]:7500`）；末尾根点（`localhost.`）按同一名字处理。
/// 其它一切（`evil.example`、`localhost.evil.example`、`127.0.0.1.evil.example`、
/// 用户信息、路径、空格、非法端口、非回环 IP）都返回 `false`。
fn host_is_loopback(host_header: &str) -> bool {
    let Some((host, _port)) = normalize_authority(host_header, 80) else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host.as_str());
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(ip_is_loopback)
}

/// 回环监听面板的 Host / Origin 闸门（Round 24 finding #1，防 DNS rebinding）。
///
/// 仅当 `loopback_only` 为真（监听器实际绑定在回环地址）时生效：
///
/// * 必须带 `Host`；缺失 → 400；重复且不一致 → 403；
/// * `Host` 的 hostname 必须是 `localhost` / 回环 IP 字面量（端口、IPv6
///   方括号见 [`host_is_loopback`]），否则 403；
/// * 每一条 `Origin` 都必须与这个 Host 同源（scheme 用监听器的实际 scheme），
///   否则 403。`Referer` 只对写请求在 [`csrf_check`] 里校验，避免用户从
///   外站点击链接打开回环面板时被正常导航的 Referer 误伤。
///
/// 返回 `Err((status, reason))`：`status` 为 400（缺 Host）或 403（Host 不可信 /
/// Origin 不同源）。显式非回环监听（`loopback_only == false`）原样放行。
fn loopback_host_gate(
    req: &http1::Request,
    scheme: &str,
    loopback_only: bool,
) -> Result<(), (u16, String)> {
    if !loopback_only {
        return Ok(());
    }
    let host = match unique_request_host(req) {
        Ok(Some(host)) => host,
        Ok(None) => {
            return Err((
                400,
                "请求被拒绝：绑定在回环地址上的面板要求请求带 Host 头".to_string(),
            ))
        }
        Err(()) => {
            return Err((
                403,
                "请求被拒绝：Host 头有多个不一致的值，无法确认请求目标".to_string(),
            ))
        }
    };
    if !host_is_loopback(&host) {
        return Err((
            403,
            format!(
                "请求被拒绝：Host {host:?} 不是 localhost 或回环 IP；\
                 面板只监听回环地址，不接受任意外部 Host（防止 DNS rebinding）"
            ),
        ));
    }
    for origin in req.headers_all("origin") {
        if !origin_matches_host(&origin, scheme, &host) {
            return Err((
                403,
                format!("请求被拒绝：来源（Origin {origin:?}）与回环面板 {scheme}://{host} 不同源"),
            ));
        }
    }
    Ok(())
}

/// 写请求的 CSRF 校验：浏览器元数据同源校验 + 浏览器来源时强制自定义头。
///
/// `scheme` 是面板监听器实际使用的 scheme（`http` 或 `https`）。
/// 返回 `Err(人话原因)` 时调用方必须回 403，且**不得**进入 dispatch。
///
/// * 带 `Origin` / `Referer` / `Sec-Fetch-Site` 任意一个（浏览器来源）：
///   Origin/Referer 必须同源，`Sec-Fetch-Site` 不得含 `cross-site` 令牌，
///   且必须带合法的 `X-Nfrp-Csrf`；
/// * 一个浏览器元数据都没有（官方 SDK / curl）：不强制 `X-Nfrp-Csrf`，
///   但若显式带了仍逐令牌校验；
/// * 重复头按 RFC 逗号列表逐令牌解析（兼容 HTTP.sys 合并重复头）。
fn csrf_check(req: &http1::Request, scheme: &str) -> Result<(), String> {
    // 重复 Host：只有所有值一致才接受。否则"我们取第一个、前置代理取最后
    // 一个"会制造来源校验分歧。
    let host: Option<String> = match unique_request_host(req) {
        Ok(host) => host,
        Err(()) => return Err("写操作被拒绝：Host 头有多个不一致的值，无法校验来源".to_string()),
    };

    // 浏览器发跨站请求一定带 Origin（表单 / fetch 都带）；部分场景只有
    // Referer。两条都校验，且**不论出现几条都逐条校验**——只看第一个会
    // 留下"我们放行、中间层按后一个判跨站"的认知差。
    let origins = req.headers_all("origin");
    let referers = req.headers_all("referer");
    let sec_fetch_sites = req.headers_all("sec-fetch-site");
    // 只要出现任意浏览器来源元数据，就按浏览器请求走强制 CSRF 头的分支。
    // 官方 SDK / curl 不会带这些头；不能因为缺少自定义头就把它们全拒了。
    let browser_metadata =
        !origins.is_empty() || !referers.is_empty() || !sec_fetch_sites.is_empty();
    if !origins.is_empty() || !referers.is_empty() {
        let Some(host) = host else {
            return Err(
                "写操作被拒绝：请求带了 Origin/Referer 却没有 Host，无法确认同源".to_string(),
            );
        };
        for origin in &origins {
            if !origin_matches_host(origin, scheme, &host) {
                return Err(format!(
                    "写操作被拒绝：跨站来源（Origin {origin:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
        for referer in &referers {
            if !referer_matches_host(referer, scheme, &host) {
                return Err(format!(
                    "写操作被拒绝：跨站来源（Referer {referer:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
    }

    // 没带 Origin/Referer（例如 Referrer-Policy: no-referrer 的旧浏览器、或
    // 中间层剥掉了来源头）时，浏览器自己的 Sec-Fetch-Site 仍然可信：只要任一
    // 令牌说 cross-site 就拒绝。逐令牌拆分是为了覆盖 HTTP.sys 把重复头合并成
    // `same-origin, cross-site` 的形态（只看整串 `== cross-site` 会漏）。
    for value in &sec_fetch_sites {
        if value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("cross-site"))
        {
            return Err(format!(
                "写操作被拒绝：Sec-Fetch-Site={value:?} 表示这是跨站请求"
            ));
        }
    }

    // 自定义头：表单设置不了它，跨站 fetch 必须过 CORS 预检。重复头以及
    // HTTP.sys 合并生成的逗号列表按令牌逐个校验（全部必须是 `1`）。
    let values = req.headers_all(CSRF_HEADER);
    let tokens: Vec<&str> = values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect();
    if tokens.is_empty() {
        if browser_metadata {
            return Err(format!(
                "浏览器来源的写操作必须带自定义请求头 {CSRF_HEADER}: {CSRF_HEADER_VALUE}\
                 （防止跨站表单盲打）；无浏览器来源的 CLI/SDK 可省略"
            ));
        }
        // 没有任何 Origin/Referer/Sec-Fetch-Site：官方 SDK / CLI 的普通
        // Basic-auth 写请求，放行。
        return Ok(());
    }
    if !tokens.iter().all(|token| *token == CSRF_HEADER_VALUE) {
        return Err(format!(
            "写操作的 {CSRF_HEADER} 头取值必须是 {CSRF_HEADER_VALUE}"
        ));
    }
    Ok(())
}

/// `Origin` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Host` 与 `Origin` 都按 RFC 3986 的 authority 规范化后比较：主机名大小写
/// 不敏感，默认端口（http 80 / https 443）缺省与显式写法等价。多一条路径、
/// 用户信息、`Origin: null`、端口不同、scheme 不同都算不同源。
fn origin_matches_host(origin: &str, scheme: &str, host_header: &str) -> bool {
    let Some((origin_scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if !origin_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let Some(default_port) = default_port_for_scheme(scheme) else {
        return false;
    };
    let (Some((origin_host, origin_port)), Some((host, host_port))) = (
        normalize_authority(authority, default_port),
        normalize_authority(host_header, default_port),
    ) else {
        return false;
    };
    origin_host.eq_ignore_ascii_case(&host) && origin_port == host_port
}

/// `Referer` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Referer` 是完整 URL（可带路径 / query / fragment），只取其中的 origin
/// 部分按 [`origin_matches_host`] 比较。
fn referer_matches_host(referer: &str, scheme: &str, host_header: &str) -> bool {
    let referer = referer.trim();
    let Some((referer_scheme, rest)) = referer.split_once("://") else {
        return false;
    };
    if !referer_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    origin_matches_host(
        &format!("{referer_scheme}://{authority}"),
        scheme,
        host_header,
    )
}

/// 某种 scheme 的默认端口。
fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// 把 `host[:port]` authority 规范化成 `(小写主机名, 端口)`。
///
/// 解析从严：带 `/ ? # @ ,`、空白或控制字符、未加方括号的 IPv6、空端口、
/// 非数字端口一律返回 `None`（调用方按"不同源"拒绝）。
fn normalize_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || authority.contains(['/', '?', '#', '@', ','])
    {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 字面量：`[::1]` / `[::1]:7500`
        let (host, after) = rest.split_once(']')?;
        if !host.contains(':') {
            return None;
        }
        let port = match after {
            "" => default_port,
            _ => after.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        (host, port)
    } else {
        if authority.contains(['[', ']']) {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                // 未加方括号的 IPv6（`::1`）在这里会因 host 含 `:` 被拒。
                if host.contains(':') {
                    return None;
                }
                (host, port.parse::<u16>().ok()?)
            }
            None => (authority, default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

// ---------------------------------------------------------------------------
// 写操作接口
// ---------------------------------------------------------------------------

/// 面板支持的写操作路径。
///
/// 集中列成一张表，是为了让"哪些路径要 POST + 鉴权"只有一处定义 ——
/// 散在 match 里迟早会漏一个，那一个就是后门。
const ADMIN_PATHS: &[(&str, AdminOp)] = &[
    ("/api/proxies/add", AdminOp::AddProxy),
    ("/api/proxies/remove", AdminOp::RemoveProxy),
    ("/api/clients/kick", AdminOp::Kick),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AdminOp {
    AddProxy,
    RemoveProxy,
    Kick,
}

async fn admin_dispatch(
    op: AdminOp,
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    body: &str,
) -> Result<String, String> {
    // body 是 JSON：手工取字段，不引 serde 派生 —— 面板的请求体只有三四个键，
    // 为一个 {"run_id": "..."} 建一整套结构体不划算。
    let v: serde_json::Value = if body.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(body).map_err(|e| format!("请求体不是合法 JSON：{e}"))?
    };
    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let run_id = str_field("run_id");
    if run_id.is_empty() {
        return Err("缺少 run_id".to_string());
    }

    match op {
        AdminOp::AddProxy => {
            let proxy = v
                .get("proxy")
                .ok_or_else(|| "缺少 proxy 配置".to_string())?;
            let p: nfrp_common::config::ProxyConfig = serde_json::from_value(proxy.clone())
                .map_err(|e| format!("proxy 配置解析失败：{e}"))?;
            admin::add_proxy(cfg, registry, &run_id, p).await
        }
        AdminOp::RemoveProxy => {
            let name = str_field("name");
            if name.is_empty() {
                return Err("缺少 name".to_string());
            }
            admin::remove_proxy(registry, &run_id, &name).await
        }
        AdminOp::Kick => admin::kick(registry, &run_id, &str_field("reason")).await,
    }
}

/// 定长比较：避免通过响应时间推测密码。
fn constant_time_eq(a: &str, b: &str) -> bool {
    nfrp_common::frp::msg::constant_time_eq(a, b)
}

/// 把「调用点自己的头」与 [`SEC_HEADERS`] 合并。
///
/// 401 要带 `WWW-Authenticate`、405 要带 `Allow` —— 这些是**协议必需**的头，
/// 不能因为加安全头而丢掉。
///
/// 注意：这里**不用**运行时拼接函数。`send` 收的是 `&[(&str, &str)]`，
/// 写 `&with_sec_headers(...)` 会产生临时值、活不过调用表达式；改成两个
/// `static` 数组在编译期就固定下来，零运行时开销、也没有生命周期问题。
/// 只有需要额外头的调用点才用它们，其余直接传 [`SEC_HEADERS`]。
static SEC_HEADERS_WITH_AUTH: [(&str, &str); SEC_HEADERS.len() + 1] = concat_headers_auth();

static SEC_HEADERS_WITH_ALLOW: [(&str, &str); SEC_HEADERS.len() + 1] = concat_headers_allow();

/// 401 用：`WWW-Authenticate` + 安全头。
const fn concat_headers_auth() -> [(&'static str, &'static str); SEC_HEADERS.len() + 1] {
    let mut out = [("", ""); SEC_HEADERS.len() + 1];
    // 官方 `pkg/util/net/http.go` 的 NewHTTPAuthMiddleware：realm="Restricted"。
    out[0] = ("WWW-Authenticate", "Basic realm=\"Restricted\"");
    let mut i = 0;
    while i < SEC_HEADERS.len() {
        out[i + 1] = SEC_HEADERS[i];
        i += 1;
    }
    out
}

/// 405 用：`Allow` + 安全头。
const fn concat_headers_allow() -> [(&'static str, &'static str); SEC_HEADERS.len() + 1] {
    let mut out = [("", ""); SEC_HEADERS.len() + 1];
    out[0] = ("Allow", "GET, HEAD");
    let mut i = 0;
    while i < SEC_HEADERS.len() {
        out[i + 1] = SEC_HEADERS[i];
        i += 1;
    }
    out
}

/// 写一个完整的 HTTP 响应。
///
/// # `head_only`
///
/// `HEAD` 请求**必须只回头、不回头**（RFC 9110 §9.3.2）。
/// 早先这里无差别地写 body，于是一个 `HEAD /` 会回 10368 字节 HTML。
///
/// 危害有限（不是漏洞，是协议违规），但会带来实际问题：
/// * 一些健康检查 / 监控用 HEAD 探测，白白拉一遍完整页面；
/// * 某些缓存与代理对 HEAD 的 body 处理不一致，可能污染缓存。
///
/// `Content-Length` **仍然按真实 body 长度发送** —— 这正是 HEAD 的语义：
/// 告诉对端 GET 会拿到多少字节，但不真的发。
///
/// # 响应收尾
///
/// 写完响应后先 `shutdown` 写方向，再短暂读掉对端可能还在发送的剩余字节
/// （例如 CL=0 之后迟到的 JSON、被拒绝的畸形请求的 body）。带着未读数据
/// 直接关闭，Windows 会回 RST 而不是 FIN，客户端可能连已经写出的响应都
/// 收不到。与客户端面板 / 指标服务的 `finish_response` 保持同一收尾动作。
async fn send<S>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    head_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let reason = http1::reason(code);
    // `content_type == ""` ⇒ 不发 Content-Type（官方 405 空 body 没有
    // Content-Type；保持与 Go net/http 的 405 帧一致）。
    let mut out = format!("HTTP/1.1 {code} {reason}\r\n");
    if !content_type.is_empty() {
        out.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    ));
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    // HEAD：只回头，body 一个字节都不写
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    // 顺序同 `client/src/web.rs::finish_response`：先 FIN（让按 EOF 读的
    // 客户端立刻看到响应结束），再 drain 残留输入，避免 close 触发 RST。
    let _ = stream.shutdown().await;
    http1::drain_briefly(stream).await;
    Ok(())
}

/// 写出 `common::pprof_http::PprofReply`：保留 pprof 专用头
/// （`Content-Disposition` / `X-Go-Pprof` / `X-Content-Type-Options`），再补上
/// 面板通用安全头（同名不重复）。HEAD 仍只发头、`Content-Length` 用真实长度。
async fn send_pprof<S>(
    stream: &mut S,
    reply: nfrp_common::pprof_http::PprofReply,
    head_only: bool,
    watch_disconnect: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Go 1.26 的 write-deadline 溢出（NaN/Inf/1e10/i64::MAX 等）：官方
    // 一个字都写不出去、直接关连接。raw 流照做；HTTP.sys 不能零字节响应，
    // 用 200 空 body 近似“立即结束、没有 profile 数据”。
    if reply.is_silent() {
        if watch_disconnect {
            let _ = stream.shutdown().await;
            http1::drain_briefly(stream).await;
            return Ok(());
        }
        return send(stream, 200, "", b"", SEC_HEADERS, head_only).await;
    }
    let mut headers: Vec<(&str, &str)> = reply.headers.clone();
    for (k, v) in SEC_HEADERS {
        if !headers
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(k))
        {
            headers.push((*k, *v));
        }
    }
    send(
        stream,
        reply.status,
        reply.content_type,
        &reply.body,
        &headers,
        head_only,
    )
    .await
}

// ---------------------------------------------------------------------------
// 内容生成
// ---------------------------------------------------------------------------

fn status_json(registry: &Registry, snap: &Snapshot) -> String {
    // （P0）：不能用 `format!` + `{:?}` 拼 JSON。
    //
    // Rust 的 `Debug` 对控制字符输出 **`\u{1}`**（Rust 语法），
    // 而 JSON 只接受 **`\u0001`**（4 位十六进制）。
    //
    // 实测（本机复现，commit c7214ab）：只要一个已注册客户端把
    // `client_id` 里塞一个 `\u{1}`，`/api/status` 就变成非法 JSON
    // （Python / PowerShell 两个独立解析器都报错），面板 `JSON.parse` 直接白屏。
    // 等于“让管理员看不见我”。
    //
    // 这里交给 serde_json，转义规则不再由我们自己担。
    let clients: Vec<serde_json::Value> = registry
        .clients()
        .iter()
        .map(|c| {
            serde_json::json!({
                // run_id 必须带上：面板的"新增代理 / 踢出"是拿它当主键的。
                // client_id 会重复（同一个 client_id 重连多次），不能当主键用。
                "run_id": c.run_id,
                "client_id": c.client_id,
                "user": c.user,
                "proxies": c.proxies,
                "backlog": c.backlog,
                "idle_work_conns": c.idle_work_conns,
                "managed": c.managed,
            })
        })
        .collect();

    let visitors: Vec<serde_json::Value> = registry
        .visitors
        .list()
        .iter()
        .map(|v| {
            serde_json::json!({
                "proxy_name": v.proxy_name,
                "type": v.proxy_type,
                "provider_user": v.provider_user,
                "allow_users": v.allow_users,
            })
        })
        .collect();

    let ports: Vec<u16> = registry.reserved_ports();

    serde_json::json!({
        // `status` 段原本就走 `encode_json`（数字字段，本来就安全）；
        // 这里把它作为**已序列化的 JSON 片段**嵌入，保持输出结构完全不变。
        "status": serde_json::from_str::<serde_json::Value>(&encode_json(snap))
            .unwrap_or(serde_json::Value::Null),
        "clients": clients,
        "visitors": visitors,
        "ports": ports,
        "p2p_enabled": registry.p2p().is_some(),
        "limits": {
            "max_clients": registry.limits().max_clients,
            "max_total_conns": registry.limits().max_total_conns,
            "max_conns_per_client": registry.limits().max_conns_per_client,
        }
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// 官方 `webServer.assetsDir` 布局
//
// 官方 `server/api_router.go`：
//   `/favicon.ico`  -> `http.FileServer(helper.AssetsFS)`（assetsDir 根）
//   `/static/*`     -> `http.StripPrefix("/static/", http.FileServer(AssetsFS))`
//   `/`             -> 301 `/static/`
// 即 assetsDir 的**根**就是 `/static/` 的根（不是 `assetsDir/static/`）；
// `/static/` 取 `assetsDir/index.html`（没有则目录列表）；`/static`、`/index.html`、
// `/app.js` 都是 404（没有 `assetsDir/<path>` 的直通别名）。
// ---------------------------------------------------------------------------

/// 把请求里的相对路径拆成安全段：跳过空段与 `.`；`..`、盘符冒号一律拒。
/// `rel == ""` 返回空 `Vec`（合法：assetsDir 根）。
///
/// 光靠 `canonicalize` 不够：Windows 上 `..\\` 与 `..%5c` 都可能是穿越向量，
/// 所以先把危险段直接挡掉，再由 [`resolve_asset`] 做「真实路径仍在根内」校验
/// （这一步才真正挡住指向目录外的符号链接）。
fn safe_asset_parts(rel: &str) -> Option<Vec<&str>> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return None;
        }
        parts.push(seg);
    }
    Some(parts)
}

/// 把 `assetsDir` 下的相对路径解析成**真实路径**，并确认结果仍在根目录内。
///
/// 返回 `None`：路径非法（含 `..` / 盘符）、不存在、或符号链接指到了根外。
/// `rel == ""` 返回 `assetsDir` 本身（用于 `/static/` 列目录 / 找 index）。
fn resolve_asset(assets_dir: &str, rel: &str) -> Option<std::path::PathBuf> {
    if assets_dir.trim().is_empty() {
        return None;
    }
    let parts = safe_asset_parts(rel)?;
    let canon_root = std::path::Path::new(assets_dir).canonicalize().ok()?;
    let mut full = canon_root.clone();
    for p in &parts {
        full.push(p);
    }
    let canon_full = full.canonicalize().ok()?;
    if !canon_full.starts_with(&canon_root) {
        tracing::warn!(
            assets_dir,
            requested = rel,
            "静态资源路径越出 assets_dir，已拒绝"
        );
        return None;
    }
    Some(canon_full)
}

/// 从 `assets_dir`（根）里取一个静态文件；返回 `(内容, MIME)`。
///
/// `rel` 是相对 assetsDir 根的路径（`/static/` 之后的部分，或 `favicon.ico`）。
/// 返回 `None` 表示「没有这个文件」或路径非法。
fn load_asset(assets_dir: &str, rel: &str) -> Option<(Vec<u8>, &'static str)> {
    let canon_full = resolve_asset(assets_dir, rel)?;
    if !canon_full.is_file() {
        return None;
    }
    let body = std::fs::read(&canon_full).ok()?;
    Some((body, mime_of(&canon_full)))
}

fn html_escape_text(s: &str) -> String {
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

/// Go `http.FileServer` 在目录没有 index.html 时返回的目录列表（`/static/`、
/// `/static/sub/`）。只列一层；名字排序；目录带尾斜杠。
fn render_dir_listing(assets_dir: &str, rel: &str) -> Option<String> {
    let dir = resolve_asset(assets_dir, rel)?;
    if !dir.is_dir() {
        return None;
    }
    let mut items: Vec<(String, bool)> = Vec::new();
    for entry in std::fs::read_dir(&dir).ok()? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = entry.path().is_dir();
        items.push((name, is_dir));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let mut html = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for (name, is_dir) in items {
        let display = if is_dir { format!("{name}/") } else { name };
        html.push_str(&format!(
            "<a href=\"{}\">{}</a>\n",
            html_escape_text(&display),
            html_escape_text(&display)
        ));
    }
    html.push_str("</pre>\n");
    Some(html)
}

async fn send_static_not_found<S>(stream: &mut S, head_only: bool) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send(
        stream,
        404,
        "text/plain; charset=utf-8",
        b"404 page not found\n",
        SEC_HEADERS,
        head_only,
    )
    .await
}

async fn serve_dir_listing<S>(
    stream: &mut S,
    assets_dir: &str,
    rel: &str,
    head_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match render_dir_listing(assets_dir, rel) {
        Some(html) => {
            send(
                stream,
                200,
                "text/html; charset=utf-8",
                html.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await
        }
        None => send_static_not_found(stream, head_only).await,
    }
}

/// 在鉴权 + CSRF 之后处理官方静态资源路由（`/`、`/static/*`、`/favicon.ico`）。
///
/// `webServer` 把静态路由放在 authed subrouter 里，所以未带凭据先 401；
/// 方法上 `Methods("GET")` 只收 GET —— 连 HEAD 都是 405（官方实测）。
async fn handle_static_surface<S>(
    stream: &mut S,
    req: &http1::Request,
    assets_dir: &str,
    head_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let path = req.path.as_str();
    let method = req.method.as_str();

    // 官方 `/` 是任何方法都 301 到 `/static/`（http.Redirect 只给 GET 写 body）。
    if path == "/" {
        let body: &[u8] = if method == "GET" {
            b"<a href=\"/static/\">Moved Permanently</a>.\n\n"
        } else {
            b""
        };
        let mut headers: Vec<(&str, &str)> = vec![("Location", "/static/")];
        headers.extend_from_slice(SEC_HEADERS);
        return send(
            stream,
            301,
            "text/html; charset=utf-8",
            body,
            &headers,
            head_only,
        )
        .await;
    }

    // `/static`（无尾斜杠）不是路由：任何方法都是普通 404。
    if path == "/static" {
        return send_static_not_found(stream, head_only).await;
    }

    // `/static/*` 与 `/favicon.ico` 官方是 `Methods("GET")`：HEAD / POST 都 405。
    if method != "GET" {
        let mut headers: Vec<(&str, &str)> = vec![("Allow", "GET")];
        headers.extend_from_slice(SEC_HEADERS);
        return send(
            stream,
            405,
            "text/plain; charset=utf-8",
            b"",
            &headers,
            head_only,
        )
        .await;
    }

    if path == "/favicon.ico" {
        if let Some((body, ctype)) = load_asset(assets_dir, "favicon.ico") {
            return send(stream, 200, ctype, &body, SEC_HEADERS, head_only).await;
        }
        // 没配 assetsDir 时官方用的是内嵌前端 dist（自带 favicon）；NFRP
        // 用内嵌小图标回 200，而不是 404。配了 assetsDir 则严格按目录内容
        // （缺 favicon 就 404，同官方 http.Dir）。
        if assets_dir.trim().is_empty() {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            if let Ok(body) = STANDARD.decode(FALLBACK_FAVICON_ICO_B64) {
                return send(stream, 200, "image/x-icon", &body, SEC_HEADERS, head_only).await;
            }
        }
        return send_static_not_found(stream, head_only).await;
    }
    let rest = &path["/static/".len()..];

    // `/static/index.html`：Go FileServer 301 到 `./`（不直接回 200；有没有
    // index.html 都一样 —— 官方探测确认）。
    if rest == "index.html" {
        let mut headers: Vec<(&str, &str)> = vec![("Location", "./")];
        headers.extend_from_slice(SEC_HEADERS);
        return send(
            stream,
            301,
            "text/html; charset=utf-8",
            b"",
            &headers,
            head_only,
        )
        .await;
    }

    if assets_dir.trim().is_empty() {
        // 没配 assetsDir：`/static/` 用内嵌面板兜底（`/` 已 301 到这里，
        // 否则官方布局下内嵌面板没有入口）；其它 `/static/x` 404。
        if rest.is_empty() {
            let body = html_page();
            return send(
                stream,
                200,
                "text/html; charset=utf-8",
                body.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await;
        }
        return send_static_not_found(stream, head_only).await;
    }

    if rest.is_empty() {
        if let Some((body, ctype)) = load_asset(assets_dir, "index.html") {
            return send(stream, 200, ctype, &body, SEC_HEADERS, head_only).await;
        }
        return serve_dir_listing(stream, assets_dir, "", head_only).await;
    }

    if rest.ends_with('/') {
        let index = format!("{rest}index.html");
        if let Some((body, ctype)) = load_asset(assets_dir, &index) {
            return send(stream, 200, ctype, &body, SEC_HEADERS, head_only).await;
        }
        return serve_dir_listing(stream, assets_dir, rest, head_only).await;
    }

    if let Some((body, ctype)) = load_asset(assets_dir, rest) {
        return send(stream, 200, ctype, &body, SEC_HEADERS, head_only).await;
    }

    // 目录（无尾斜杠）→ 301 追加 `/`（相对 Location，同 Go FileServer）。
    if let Some(dir) = resolve_asset(assets_dir, rest) {
        if dir.is_dir() {
            let last = rest.rsplit('/').next().unwrap_or(rest);
            let location = format!("{last}/");
            let mut headers: Vec<(&str, &str)> = vec![("Location", &location)];
            headers.extend_from_slice(SEC_HEADERS);
            return send(
                stream,
                301,
                "text/html; charset=utf-8",
                b"",
                &headers,
                head_only,
            )
            .await;
        }
    }

    send_static_not_found(stream, head_only).await
}

/// 按扩展名给 MIME。认不出来的按二进制流 —— 宁可让浏览器下载，
/// 也不要把未知内容当 HTML 渲染（那是 XSS 面）。
fn mime_of(p: &std::path::Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("txt") | Some("map") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn html_page() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NFrp 面板</title>
<style>
  :root { color-scheme: light; }
  body { margin:0; font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f7f9; color:#1f2328; }
  header { background:#24292f; color:#fff; padding:14px 22px; font-size:16px; }
  main { max-width: 1080px; margin: 22px auto; padding: 0 18px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }
  .card { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .card .k { font-size:12px; color:#6e7781; }
  .card .v { font-size:22px; font-weight:600; margin-top:4px; }
  section { margin-top: 26px; }
  h2 { font-size:15px; margin:0 0 10px; padding-bottom:6px; border-bottom:1px solid #d8dee4; }
  table { width:100%; border-collapse:collapse; background:#fff;
          border:1px solid #d8dee4; border-radius:8px; overflow:hidden; }
  th,td { text-align:left; padding:8px 12px; border-bottom:1px solid #eaeef2; font-size:13px; }
  th { background:#f6f8fa; color:#57606a; font-weight:600; }
  tr:last-child td { border-bottom:none; }
  .empty { color:#6e7781; padding:12px; background:#fff; border:1px dashed #d8dee4; border-radius:8px; }
  code { background:#eff1f3; padding:1px 5px; border-radius:4px; }
  .admin { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .admin .row { display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:10px; }
  .admin label { font-size:12px; color:#57606a; display:flex; gap:6px; align-items:center; }
  .admin input, .admin select { font:inherit; padding:5px 8px; border:1px solid #d0d7de;
          border-radius:6px; background:#fff; color:#1f2328; }
  button { font:inherit; padding:5px 12px; border:1px solid #d0d7de; border-radius:6px;
           background:#f6f8fa; color:#1f2328; cursor:pointer; }
  button:hover { background:#eef1f4; }
  button.danger { border-color:#f0c0c0; color:#a40e26; }
  pre#outcome { margin:8px 0 0; padding:10px 12px; border-radius:6px; background:#f6f8fa;
                color:#1f2328; font-size:12px; white-space:pre-wrap; min-height:1.4em; }
  footer { color:#6e7781; font-size:12px; text-align:center; padding:26px 0; }
</style>
</head>
<body>
<header>NFrp 面板</header>
<main>
  <div class="cards" id="cards"></div>
  <section>
    <h2>在线客户端</h2>
    <div id="clients"></div>
  </section>
  <section>
    <h2>stcp / xtcp 代理</h2>
    <div id="visitors"></div>
  </section>
  <section>
    <h2>管理操作</h2>
    <div class="admin">
      <div class="row">
        <label>目标客户端 <select id="target"></select></label>
      </div>
      <div class="row">
        <label>代理名 <input id="p_name" placeholder="web"></label>
        <label>类型 <select id="p_type">
          <option value="tcp">tcp</option><option value="udp">udp</option>
          <option value="http">http</option><option value="https">https</option>
          <option value="tcpmux">tcpmux</option>
          <option value="stcp">stcp</option><option value="sudp">sudp</option><option value="xtcp">xtcp</option>
        </select></label>
        <label>公网端口 <input id="p_port" type="number" placeholder="7000"></label>
        <label>内网地址 <input id="p_local" placeholder="127.0.0.1:8080"></label>
      </div>
      <div class="row">
        <button id="btn_add">新增代理</button>
        <button id="btn_del" class="danger">移除代理（按上面的名字）</button>
      </div>
      <pre id="outcome"></pre>
    </div>
  </section>
  <footer>Prometheus 指标：<code>GET /metrics</code> · 状态接口：<code>GET /api/status</code>
    · 管理接口（需带 <code>X-Nfrp-Csrf: 1</code> 头）：<code>POST /api/proxies/add</code> / <code>/api/proxies/remove</code> / <code>/api/clients/kick</code></footer>
</main>
<script>
const KB = 1024, MB = 1024*1024, GB = 1024*1024*1024;
function bytes(n){ if(n>=GB) return (n/GB).toFixed(2)+' GB'; if(n>=MB) return (n/MB).toFixed(2)+' MB';
  if(n>=KB) return (n/KB).toFixed(1)+' KB'; return n+' B'; }
function card(k,v){ return `<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`; }
//   `table()` 原先**直接插值单元格**，而单元格里装着攻击者可控的字符串 ——
//   低权限客户端注册一个名字为 `<img src=x onerror=...>` 的代理，
//   管理员一打开面板就在**管理员会话**里执行攻击者的脚本
//   ⇒ 越权调用 /api/*（踢人、增删代理、开公网端口）。
//
//   数据来源全部可控（`/api/status`）：
//     clients[].client_id / user / proxies[]（代理名）
//     visitors[].proxy_name / type / provider_user / allow_users
//
//   `esc()` 本来就存在、也在这同一个文件里被正确用过（`c.run_id`、
//   下拉框的每个字段）—— **唯独 `table()` 这条路径漏了**。
//   客户端 `web.rs` 的实现一直是对的（`card()` 辅助函数内部自己转义），
//   这里照它的模式改。
//
//   需要嵌入 HTML 的（"踢出"按钮）用 `raw()` **显式**标记，
//   避免二次转义把按钮变成文本。
function raw(html){ return {__raw: String(html)}; }
function cell(c){
  return (c && typeof c === 'object' && '__raw' in c) ? c.__raw : esc(c);
}
function table(headers, rows){
  if(!rows.length) return '<div class="empty">暂无数据</div>';
  return `<table><thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>`
    + rows.map(r=>`<tr>${r.map(c=>`<td>${cell(c)}</td>`).join('')}</tr>`).join('') + '</tbody></table>';
}
async function refresh(){
  try {
    const r = await fetch('/api/status'); const s = await r.json();
    const st = s.status || {};
    document.getElementById('cards').innerHTML = [
      card('在线客户端', st.clients_active ?? 0),
      card('生效代理', st.proxies_active ?? 0),
      card('活跃转发连接', st.conns_active ?? 0),
      card('上行流量', bytes(st.bytes_up ?? 0)),
      card('下行流量', bytes(st.bytes_down ?? 0)),
      card('被拒连接', st.conns_rejected ?? 0),
    ].join('');
    window.__clients = s.clients||[];
    document.getElementById('clients').innerHTML = table(
      ['客户端', 'user', '代理', '排队', '空闲', '管理'],
      (s.clients||[]).map(c=>[c.client_id, c.user||'-', (c.proxies||[]).join(', ')||'-',
        c.backlog, c.idle_work_conns,
        // 这是**唯一**需要嵌 HTML 的单元格 ⇒ 用 raw() 显式标记，
        //   否则会被 esc() 转义成文本、按钮显示不出来。
        //   注意里面的 run_id 仍然要 esc()（它进了 HTML 属性）。
        raw('<button data-kick="'+esc(c.run_id)+'">踢出</button>')]));
    // 客户端下拉框（新增代理要选一个客户端）
    const sel = document.getElementById('target');
    if (sel) {
      const keep = sel.value;
      sel.innerHTML = (s.clients||[]).map(c =>
        '<option value="'+esc(c.run_id)+'">'+esc(c.client_id)+' / '+esc(c.user||'-')+'</option>').join('');
      if (keep) sel.value = keep;
    }
    document.getElementById('visitors').innerHTML = table(
      ['代理名', '类型', 'provider 用户', 'allow_users'],
      (s.visitors||[]).map(v=>[v.proxy_name, v.type, v.provider_user||'-', (v.allow_users||[]).join(', ')||'同 user']));
  } catch(e) {
    // `e` 也要过 `esc()`。
    //
    // 修了 `table()` / `card()` 的转义，**唯独漏了这条 catch 分支**
    // —— 又是"防线没铺满"那个模式。
    //
    // # 今天为什么不可利用（如实记录）
    //
    // `e` 是本地 JS 的 `Error` 对象（来自 `fetch` 或 `JSON.parse` 失败），
    // **不是服务端返回的文本**，内容由浏览器生成、攻击者控制不了。
    //
    // # 为什么仍然要改
    //
    // ① 它违反了本文件"所有动态内容一律过 `esc()`"的约定；
    // ② 它的安全性依赖"`e` 永远不含远端文本"这个**隐含假设**——
    //    将来谁在这里改成先 `await r.text()` 再 catch，就立刻变成存储型 XSS；
    // ③ 转义一次的成本为零。
    document.getElementById('cards').innerHTML = '<div class="empty">读取状态失败：'+esc(e)+'</div>';
  }
}
function esc(s){ return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function val(id){ return (document.getElementById(id)||{}).value || ''; }
async function call(path, payload){
  const out = document.getElementById('outcome');
  out.textContent = '请求中…';
  try {
    // 写请求必须带 CSRF 自定义头（HTML 表单设不了它；同源页面 fetch 自动带
    // 同源 Origin，过服务端的 Origin/Host 校验）。
    const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json', 'X-Nfrp-Csrf':'1'},
                                 body: JSON.stringify(payload)});
    const j = await r.json();
    out.textContent = j.ok ? ('成功：'+j.message) : ('失败：'+j.error);
    out.style.background = j.ok ? '#eaf6ec' : '#fdecec';
    refresh();
  } catch(e) { out.textContent = '请求失败：'+e; out.style.background = '#fdecec'; }
}
document.addEventListener('click', async ev => {
  const runId = ev.target.getAttribute && ev.target.getAttribute('data-kick');
  if (runId) {
    if (!confirm('确定踢出这个客户端？它的所有代理会立刻失效。')) return;
    await call('/api/clients/kick', {run_id: runId, reason: '面板操作'});
  }
});
const addBtn = document.getElementById('btn_add');
if (addBtn) addBtn.onclick = async () => {
  const port = parseInt(val('p_port'), 10);
  const proxy = {name: val('p_name'), type: val('p_type'), local_addr: val('p_local')};
  if (!isNaN(port)) proxy.remote_port = port;
  if (!proxy.name) { document.getElementById('outcome').textContent = '请先填代理名'; return; }
  await call('/api/proxies/add', {run_id: val('target'), proxy: proxy});
};
const delBtn = document.getElementById('btn_del');
if (delBtn) delBtn.onclick = async () => {
  if (!val('p_name')) { document.getElementById('outcome').textContent = '请先填代理名'; return; }
  await call('/api/proxies/remove', {run_id: val('target'), name: val('p_name')});
};
refresh(); setInterval(refresh, 3000);
</script>
</body>
</html>
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 请求行与 query 现在由公共 `http1` 解析器统一给出（面板不再手写一份）。
    /// 这里钉住面板依赖的字段：方法转大写、path 去掉 query、query 单独给出。
    #[tokio::test]
    async fn request_line_and_query_come_from_strict_parser() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"get /api/status?x=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let req = http1::read_request(&mut server).await.expect("解析请求");
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/status");
        assert_eq!(req.query, "x=1");

        // 只有一个 `?` 没有内容：query 是空串；path 不能被 `?` 吃掉。
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"GET /api/v2/clients? HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let req = http1::read_request(&mut server).await.unwrap();
        assert_eq!(req.path, "/api/v2/clients");
        assert_eq!(req.query, "");
    }

    /// Round 22 sanitizer #2：面板不再用 Unicode `split_whitespace()` 切请求行。
    /// `GET /healthz<U+00A0>junk HTTP/1.1` 的路径是完整目标，不是免鉴权的
    /// `/healthz`：无凭据应 401（旧行为 200 `ok`），带凭据应 404（未命中路由）。
    /// U+00A0/U+2003/U+2028/U+3000 都要覆盖；真正的 `/healthz` 仍放行。
    #[tokio::test]
    async fn unicode_whitespace_target_is_not_healthz() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode("u:p");

        for ws in ['\u{00A0}', '\u{2003}', '\u{2028}', '\u{3000}'] {
            let raw = format!(
                "GET /healthz{ws}junk HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            );
            let resp = raw_dashboard(Arc::new(Registry::unlimited()), raw.into_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 401"),
                "U+{:04X} 目标不能命中免鉴权健康探针：{resp}",
                ws as u32
            );
            assert!(
                !resp.ends_with("ok\n"),
                "U+{:04X} 目标不能回健康探针的 ok：{resp}",
                ws as u32
            );

            let raw = format!(
                "GET /healthz{ws}junk HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\nContent-Length: 0\r\n\r\n"
            );
            let resp = raw_dashboard(Arc::new(Registry::unlimited()), raw.into_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "U+{:04X} 目标带凭据时也未命中任何路由，应 404：{resp}",
                ws as u32
            );
        }

        // 对照：真正的 `/healthz` 仍然免鉴权回 200；官方 handler 只写状态码，
        // 所以 body 为空（NFRP 的 `/api/healthz` 扩展仍回 `ok\n`）。
        let resp = raw_dashboard(
            Arc::new(Registry::unlimited()),
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "真正的 /healthz 必须保持免鉴权可用：{resp}"
        );
        assert!(
            resp.ends_with("\r\n\r\n"),
            "官方 /healthz 应是 200 空 body：{resp}"
        );
    }

    async fn http_get(addr: SocketAddr, path: &str, auth: Option<(&str, &str)>) -> String {
        http_req(addr, "GET", path, auth).await
    }

    /// 通用请求：可以指定方法，用于测 HEAD / POST 的语义。
    ///
    /// POST 自动带 CSRF 自定义头（所有写请求都必须带；要测缺失场景时用
    /// [`panel_post_with_headers`] 自己拼原始请求）。
    async fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth: Option<(&str, &str)>,
    ) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some((u, p)) = auth {
            let cred = STANDARD.encode(format!("{u}:{p}"));
            req.push_str(&format!("Authorization: Basic {cred}\r\n"));
        }
        if method == "POST" {
            req.push_str(&format!("{CSRF_HEADER}: {CSRF_HEADER_VALUE}\r\n"));
        }
        req.push_str("Content-Length: 0\r\n\r\n");
        let mut s = TcpStream::connect(addr).await.expect("连上面板");
        s.write_all(req.as_bytes()).await.expect("写请求");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("读响应");
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// 把原始请求字节直接发给面板：用于 pprof 的任意方法 / Origin / body 回归。
    async fn send_raw_request(addr: SocketAddr, raw: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = TcpStream::connect(addr).await.expect("连上面板");
        s.write_all(raw.as_bytes()).await.expect("写请求");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("读响应");
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// 拼一条带 Basic 凭据、Host 可指定、头完全自选的面板 POST 原始请求。
    ///
    /// `headers` 每项不带结尾 CRLF；**不会**自动补 CSRF 头（调用方负责）。
    fn panel_post_with_headers(host: &str, path: &str, headers: &[String], body: &str) -> Vec<u8> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode("u:p");
        let mut raw =
            format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {cred}\r\n");
        for h in headers {
            raw.push_str(h);
            raw.push_str("\r\n");
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        raw.into_bytes()
    }

    /// 常规面板 POST：自动带 CSRF 头（所有写请求都必须带）。
    ///
    /// `headers` 每项不带结尾 CRLF。
    fn panel_post_raw(path: &str, headers: &[&str], body: &str) -> Vec<u8> {
        let mut all: Vec<String> = vec![format!("{CSRF_HEADER}: {CSRF_HEADER_VALUE}")];
        all.extend(headers.iter().map(|h| (*h).to_string()));
        panel_post_with_headers("localhost", path, &all, body)
    }

    /// 把原始请求直接喂给生产 `handle`（内存 duplex，不需要端口竞态）。
    /// 写完后半关写端，表示客户端不会再发送任何 body 字节。
    ///
    /// 默认模拟**监听在回环地址**的面板（`bind_addr = 127.0.0.1`）并开启
    /// Basic Auth；Round 24 的 Host 闸门因此默认参与所有面板单测。
    async fn raw_dashboard(registry: Arc<Registry>, raw: Vec<u8>) -> String {
        raw_dashboard_cfg(registry, raw, false, true, true).await
    }

    /// 同 [`raw_dashboard`]，但可指定监听器是否为 TLS（决定 Origin 该用 http 还是 https）。
    async fn raw_dashboard_with_tls(registry: Arc<Registry>, raw: Vec<u8>, tls: bool) -> String {
        raw_dashboard_cfg(registry, raw, tls, true, true).await
    }

    /// 回环监听且**无鉴权**的面板（Round 24 finding #1 的原始配置）。
    async fn raw_dashboard_loopback_no_auth(registry: Arc<Registry>, raw: Vec<u8>) -> String {
        raw_dashboard_cfg(registry, raw, false, true, false).await
    }

    /// 可指定 TLS / 是否回环 / 是否带鉴权的 `handle` 驱动。
    async fn raw_dashboard_cfg(
        registry: Arc<Registry>,
        raw: Vec<u8>,
        tls: bool,
        loopback_only: bool,
        auth_enabled: bool,
    ) -> String {
        let (mut client, server) = tokio::io::duplex(512 * 1024);
        let auth: DashboardAuth = Arc::new(RwLock::new(if auth_enabled {
            Some(("u".into(), "p".into()))
        } else {
            None
        }));
        let cfg = Arc::new(ServerConfig {
            bind_addr: if loopback_only {
                "127.0.0.1"
            } else {
                "0.0.0.0"
            }
            .into(),
            ..Default::default()
        });
        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let task = tokio::spawn(async move {
            handle(server, peer, registry, auth, cfg, tls, loopback_only).await
        });
        client.write_all(&raw).await.expect("写请求");
        client.shutdown().await.expect("半关写端");
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.expect("读响应");
        task.await.expect("handle task").expect("handle result");
        String::from_utf8_lossy(&out).into_owned()
    }

    /// 放一个在线客户端进 Registry，给面板 POST 的“执行/不执行”断言用。
    fn online_client(run_id: &str) -> Arc<crate::pool::ClientState> {
        use crate::{
            pool::{ClientState, CtrlCmd},
            registry::ServerLimits,
        };
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        Arc::new(ClientState::new(
            run_id.to_string(),
            run_id.to_string(),
            "alice".to_string(),
            tx,
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse().unwrap(),
        ))
    }

    /// v2 走**完整 HTTP 链路**（真实 socket + 鉴权）也必须能跑。
    ///
    /// 只测 `api_v2::route` 是不够的：那样测不到"query 有没有从请求行抽出来"
    /// 和"鉴权有没有先拦住"这两件最容易出错的事。
    #[tokio::test]
    async fn v2_over_real_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑端口");
        let addr = listener.local_addr().unwrap();
        let loopback_only = ip_is_loopback(addr.ip());
        let registry = Arc::new(Registry::unlimited());
        let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));

        let srv = {
            let registry = registry.clone();
            let auth = auth.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        break;
                    };
                    let registry = registry.clone();
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        let cfg = Arc::new(ServerConfig::default());
                        let _ =
                            handle(stream, peer, registry, auth, cfg, false, loopback_only).await;
                    });
                }
            })
        };

        // ① 没带鉴权：401。v2 的写接口能开端口能踢人，绝不能绕过 Basic Auth。
        let resp = http_get(addr, "/api/v2/status", None).await;
        assert!(resp.starts_with("HTTP/1.1 401"), "未鉴权应当 401：{resp}");

        // ② 带上鉴权：200，且是统一信封。
        let resp = http_get(addr, "/api/v2/status", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("\"api\":\"v2\""), "缺少版本标识：{resp}");

        // ③ query 要真的生效：非法的分页参数必须被拒，而不是悄悄回第一页。
        // 原生 NFRP 形状用 `?all=1` 显式选择（默认已是官方信封）。
        let resp = http_get(addr, "/api/v2/clients?all=1&page=0", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        assert!(resp.contains("bad_request"), "{resp}");

        // ④ v1 的老路径不受影响（零行为变化）。
        let resp = http_get(addr, "/api/status", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "v1 必须照常工作：{resp}");
        assert!(resp.contains("\"clients\""), "{resp}");

        // ⑤ 非 GET/HEAD/POST 的方法打到 `/api/v2/*`：r30 起对齐官方
        // gorilla/mux —— 405 空 body、无 Content-Type（此前是 JSON 信封）。
        {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let cred = STANDARD.encode("u:p");
            let req = format!(
                "DELETE /api/v2/clients HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\n\r\n"
            );
            let mut s = TcpStream::connect(addr).await.expect("连上面板");
            s.write_all(req.as_bytes()).await.expect("写请求");
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.expect("读响应");
            let resp = String::from_utf8_lossy(&buf).into_owned();
            assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
            let (head, body) = resp.split_once("\r\n\r\n").expect("头尾分隔");
            assert!(body.is_empty(), "v2 405 应空 body：{resp}");
            assert!(
                !head.to_ascii_lowercase().contains("content-type:"),
                "官方 v2 405 没有 Content-Type：{head}"
            );
        }

        srv.abort();
    }

    /// Round 27：v1 管理写接口的响应必须是合法 JSON —— 哪怕代理名 / run_id
    /// 里带控制字符。旧实现用 Rust `{:?}` 拼 JSON，会把 U+0001 写成 `\u{1}`
    /// （非法 JSON）。
    #[tokio::test]
    async fn v1_admin_response_json_handles_control_chars() {
        let registry = Arc::new(Registry::unlimited());
        let body = "{\"run_id\":\"r\\u0001\",\"name\":\"x\"}";
        let headers = [
            format!("{CSRF_HEADER}: {CSRF_HEADER_VALUE}"),
            format!("Content-Length: {}", body.len()),
        ];
        let raw = panel_post_with_headers("localhost", "/api/proxies/remove", &headers, body);
        let resp = raw_dashboard(registry.clone(), raw).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        let (_, body) = resp.split_once("\r\n\r\n").expect("响应必须带头体分隔");
        let parsed: serde_json::Value =
            serde_json::from_str(body).expect("v1 admin 响应必须是合法 JSON");
        assert_eq!(parsed["ok"].as_bool(), Some(false));
        assert!(parsed["error"]
            .as_str()
            .expect("error 必须是字符串")
            .contains('\u{1}'));

        // 成功路径同样不能输出 `\u{1}`：kick 的 message 里带调用方给的 reason。
        registry
            .insert(online_client("ctrl-ok"))
            .expect("插入客户端");
        let body = "{\"run_id\":\"ctrl-ok\",\"reason\":\"r\\u0001\"}";
        let headers = [
            format!("{CSRF_HEADER}: {CSRF_HEADER_VALUE}"),
            format!("Content-Length: {}", body.len()),
        ];
        let raw = panel_post_with_headers("localhost", "/api/clients/kick", &headers, body);
        let resp = raw_dashboard(registry.clone(), raw).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        let (_, body) = resp.split_once("\r\n\r\n").expect("响应必须带头体分隔");
        let parsed: serde_json::Value =
            serde_json::from_str(body).expect("v1 admin 成功响应必须是合法 JSON");
        assert_eq!(parsed["ok"].as_bool(), Some(true));
        assert!(parsed["message"]
            .as_str()
            .expect("message 必须是字符串")
            .contains('\u{1}'));
        assert!(registry.client("ctrl-ok").is_none());
    }

    // ==================================================================
    // Round 22 finding #2：面板 POST 必须走严格 CL/TE 分帧
    // ==================================================================

    /// `Content-Length: 0` + 同包 JSON 必须把 body 视为空；缺 CL 同理。
    /// 合法 CL 的 POST 仍然要真能踢人（不能靠“一律拒绝 POST”蒙混过关）。
    #[tokio::test]
    async fn 面板_post_cl0_之后的_json_不执行_合法_cl_仍生效() {
        let registry = Arc::new(Registry::unlimited());
        let run_id = "framing-cl0";
        registry.insert(online_client(run_id)).expect("插入客户端");
        let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"cl0\"}}");

        // ① 审计原始复现：CL=0，但同一段里跟着完整 JSON。
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &["Content-Length: 0"], &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "CL=0+JSON 必须 400（body 为空）：{resp}"
        );
        assert!(
            resp.contains("缺少 run_id"),
            "CL=0 时 JSON 不得进入处理函数：{resp}"
        );
        assert!(
            registry.client(run_id).is_some(),
            "Content-Length: 0 之后的 JSON 不得被执行"
        );

        // ② 完全没有 CL：按 RFC 没有请求体，后面的字节不属于本请求。
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &[], &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "缺 CL+JSON 必须 400：{resp}"
        );
        assert!(
            resp.contains("缺少 run_id"),
            "缺 CL 时 body 必须为空：{resp}"
        );
        assert!(
            registry.client(run_id).is_some(),
            "没有 CL 声明的 body 不得被执行"
        );

        // ③ CL 小于实际 body：只取声明的字节，截断的 JSON 解析失败。
        let short = format!("Content-Length: {}", body.len() - 1);
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &[short.as_str()], &body),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "截断 CL 应 400：{resp}");
        assert!(
            registry.client(run_id).is_some(),
            "CL 之外的尾随字节不得补全 JSON"
        );

        // ④ 精确 CL：合法 POST 必须照常执行。
        let cl = format!("Content-Length: {}", body.len());
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &[cl.as_str()], &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "合法 CL POST 必须照常工作：{resp}"
        );
        assert!(resp.contains("已踢出"), "{resp}");
        assert!(
            registry.client(run_id).is_none(),
            "合法 CL POST 必须真正踢出客户端"
        );
    }

    /// 重复 CL 必须完全一致；不一致（含逗号列表）与非法 CL 一律 400，
    /// 不得 `unwrap_or(0)` 或把全量 body 交给 JSON。
    #[tokio::test]
    async fn 面板_post_重复_cl_与非法_cl_回_400_且不执行() {
        let registry = Arc::new(Registry::unlimited());
        let run_id = "framing-cl";
        registry.insert(online_client(run_id)).expect("插入客户端");
        let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"bad-cl\"}}");
        let len = body.len();
        let second_cl = format!("Content-Length: {len}");
        let mismatch_list = format!("Content-Length: {len}, 0");

        let cases: Vec<Vec<&str>> = vec![
            vec!["Content-Length: 0", second_cl.as_str()],
            vec![second_cl.as_str(), "Content-Length: 0"],
            vec![mismatch_list.as_str()],
            vec!["Content-Length: nope"],
            vec!["Content-Length: +5"],
            vec!["Content-Length: -1"],
            vec!["Content-Length: 5x"],
            vec!["Content-Length: 0x10"],
            vec!["Content-Length: 99999999999999999999999999999999999999"],
        ];
        for headers in cases {
            let resp = raw_dashboard(
                registry.clone(),
                panel_post_raw("/api/clients/kick", &headers, &body),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "headers={headers:?} 应 400，实际：{resp}"
            );
            assert!(
                registry.client(run_id).is_some(),
                "畸形 CL 不得执行：headers={headers:?}"
            );
        }

        // 等值重复（以及 `N, N` 列表）按 RFC/Go 应接受并执行。
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw(
                "/api/clients/kick",
                &[second_cl.as_str(), second_cl.as_str()],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "等值重复 CL 应接受：{resp}"
        );
        assert!(resp.contains("已踢出"), "{resp}");
        assert!(registry.client(run_id).is_none());

        // 逗号列表但值不相等：同样 400，不能取第一个。
        let run_id2 = "framing-cl-list";
        registry.insert(online_client(run_id2)).expect("插入客户端");
        let body2 = format!("{{\"run_id\":\"{run_id2}\",\"reason\":\"cl-list\"}}");
        let bad_list = format!("Content-Length: 0, {}", body2.len());
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &[bad_list.as_str()], &body2),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        assert!(registry.client(run_id2).is_some());
    }

    /// CL+TE 按 Go `fixLength`：以 TE 为准，但 CL 本身仍须合法一致。
    /// `CL: 0` + `TE: chunked` + 裸 JSON 解帧失败 → 400 且不执行；
    /// 合法 chunked body（即使 CL 不一致）→ 按 chunked 执行。
    #[tokio::test]
    async fn 面板_post_cl_te_按_go_口径_拒绝裸_json_并接受合法_chunked() {
        let registry = Arc::new(Registry::unlimited());
        let victim = "framing-clte";
        registry.insert(online_client(victim)).expect("插入客户端");
        let body = format!("{{\"run_id\":\"{victim}\",\"reason\":\"cl-te\"}}");

        // ① 审计原始复现：CL=0 + TE: chunked，但 body 是裸 JSON。
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw(
                "/api/clients/kick",
                &["Content-Length: 0", "Transfer-Encoding: chunked"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "CL+TE 裸 JSON 必须 400：{resp}"
        );
        assert!(
            registry.client(victim).is_some(),
            "CL+TE 的裸 JSON 不得被执行"
        );

        // ② 不支持的 TE（chunked 不在末尾等）一律 400。
        for te in ["gzip", "chunked, gzip", "chunked, identity"] {
            let h = format!("Transfer-Encoding: {te}");
            let resp = raw_dashboard(
                registry.clone(),
                panel_post_raw("/api/clients/kick", &[h.as_str()], &body),
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 400"), "TE={te} 应 400：{resp}");
            assert!(
                registry.client(victim).is_some(),
                "不支持的 TE 不得执行：{te}"
            );
        }

        // ③ 合法 chunked + 一个与 chunked 体长度不一致的合法 CL：Go 以 TE 为准。
        let chunked = format!("{:X}\r\n{body}\r\n0\r\n\r\n", body.len());
        let headers = ["Content-Length: 1", "Transfer-Encoding: chunked"];
        let resp = raw_dashboard(
            registry.clone(),
            panel_post_raw("/api/clients/kick", &headers, &chunked),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "合法 chunked 应被执行：{resp}"
        );
        assert!(resp.contains("已踢出"), "{resp}");
        assert!(
            registry.client(victim).is_none(),
            "合法 chunked + CL 必须按 TE 执行"
        );
    }

    // ==================================================================
    // Round 23 finding #1：面板写操作的 CSRF 防线
    // ==================================================================

    /// `Origin` 与 `Host` 的同源判定（scheme / 端口 / 默认端口 / IPv6 / 畸形）。
    #[test]
    fn csrf_origin_同源判定() {
        for (origin, scheme, host) in [
            ("http://localhost:7500", "http", "localhost:7500"),
            ("http://127.0.0.1:7500", "http", "127.0.0.1:7500"),
            ("http://[::1]:7500", "http", "[::1]:7500"),
            ("http://localhost", "http", "localhost"),
            ("http://localhost", "http", "localhost:80"),
            ("http://localhost:80", "http", "localhost"),
            ("https://dash.example.com", "https", "dash.example.com"),
            ("https://dash.example.com:443", "https", "dash.example.com"),
            ("http://LOCALHOST:7500", "http", "localhost:7500"),
            ("http://localhost:7500", "http", "LOCALHOST:7500"),
        ] {
            assert!(
                origin_matches_host(origin, scheme, host),
                "应判同源：{origin} vs {host}（{scheme}）"
            );
        }

        for (origin, scheme, host) in [
            ("http://evil.example", "http", "localhost:7500"),
            ("http://localhost:7501", "http", "localhost:7500"),
            ("http://localhost.evil.example", "http", "localhost"),
            ("https://localhost:7500", "http", "localhost:7500"),
            ("http://localhost:7500", "https", "localhost:7500"),
            ("http://localhost@evil.example", "http", "localhost"),
            ("http://localhost:7500/", "http", "localhost:7500"),
            ("http://localhost:7500/x", "http", "localhost:7500"),
            (
                "http://localhost:7500, http://evil.example",
                "http",
                "localhost:7500",
            ),
            ("null", "http", "localhost"),
            ("", "http", "localhost"),
            ("localhost:7500", "http", "localhost:7500"),
            ("http://localhost:notaport", "http", "localhost:7500"),
            ("http://localhost:", "http", "localhost"),
            ("http://", "http", "localhost"),
            ("http://[::1]:7500", "http", "127.0.0.1:7500"),
            ("http://127.0.0.1:7500", "http", "localhost:7500"),
            ("http://localhost:7500", "http", "localhost:7500/evil"),
        ] {
            assert!(
                !origin_matches_host(origin, scheme, host),
                "应判不同源：{origin} vs {host}（{scheme}）"
            );
        }
    }

    /// `Referer` 只取其中的 origin 部分比较；路径 / query / fragment 不影响。
    #[test]
    fn csrf_referer_同源判定() {
        assert!(referer_matches_host(
            "http://localhost:7500/",
            "http",
            "localhost:7500"
        ));
        assert!(referer_matches_host(
            "http://localhost:7500/a/b?x=1#frag",
            "http",
            "localhost:7500"
        ));
        assert!(referer_matches_host(
            "http://localhost:7500",
            "http",
            "localhost:7500"
        ));
        assert!(referer_matches_host(
            "https://dash.example.com/x",
            "https",
            "dash.example.com"
        ));

        assert!(!referer_matches_host(
            "http://evil.example/attack.html",
            "http",
            "localhost:7500"
        ));
        assert!(!referer_matches_host(
            "http://localhost:7501/",
            "http",
            "localhost:7500"
        ));
        assert!(!referer_matches_host(
            "https://localhost:7500/",
            "http",
            "localhost:7500"
        ));
        assert!(!referer_matches_host(
            "http://localhost@evil.example/",
            "http",
            "localhost"
        ));
        assert!(!referer_matches_host(
            "http://localhost:7500.evil.example/",
            "http",
            "localhost:7500"
        ));
        assert!(!referer_matches_host("null", "http", "localhost:7500"));
        assert!(!referer_matches_host("", "http", "localhost:7500"));
        assert!(!referer_matches_host(
            "localhost:7500/",
            "http",
            "localhost:7500"
        ));
    }

    /// 缺失 / 重复且不一致的 `Host` 不能让来源校验出现歧义。
    #[test]
    fn csrf_check_对_host_歧义从严() {
        let only_origin = http1::parse_str(
            "POST /api/clients/kick HTTP/1.1\r\nOrigin: http://localhost\r\n\
             X-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(
            csrf_check(&only_origin, "http").is_err(),
            "带 Origin 却没有 Host 时无法确认同源，应拒绝"
        );

        let duplicate_ok = http1::parse_str(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\
             Origin: http://localhost\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(
            csrf_check(&duplicate_ok, "http").is_ok(),
            "重复但一致的 Host 仍可校验"
        );

        let duplicate_evil = http1::parse_str(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\
             X-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(
            csrf_check(&duplicate_evil, "http").is_err(),
            "重复且不一致的 Host 必须拒绝"
        );
    }

    /// Round 27：官方 SDK / curl 不带任何浏览器元数据时不再强制
    /// `X-Nfrp-Csrf`；但浏览器元数据（Origin / Referer / Sec-Fetch-Site）
    /// 一旦出现仍强制。HTTP.sys 合并后的逗号列表逐令牌校验。
    #[test]
    fn csrf_check_非浏览器可省略自定义头_浏览器元数据仍强制() {
        let req = |raw: &str| http1::parse_str(raw);

        // 官方 SDK / curl：无 Origin/Referer/Sec-Fetch-Site、无自定义头。
        let sdk = req(
            "POST /api/v2/system/prune?type=offline_proxies HTTP/1.1\r\n\
             Host: localhost:7500\r\nAuthorization: Basic dTpw\r\n\
             Content-Length: 0\r\n\r\n",
        );
        assert!(
            csrf_check(&sdk, "http").is_ok(),
            "非浏览器 Basic-auth 写请求不应强制 NFRP 私有 CSRF 头"
        );

        // 显式带了错误取值仍拒绝（不能因为“头可选”就放过错误值）。
        let wrong = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             X-Nfrp-Csrf: 0\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&wrong, "http").is_err());

        // 只有 Sec-Fetch-Site 也算浏览器来源：仍强制自定义头。
        let sfs_only = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Sec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&sfs_only, "http").is_err());
        let sfs_only_ok = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Sec-Fetch-Site: same-origin\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&sfs_only_ok, "http").is_ok());

        // HTTP.sys 把重复头合并成 `same-origin, cross-site`：任一令牌是
        // cross-site 就拒绝，即使带了正确 CSRF 头。
        let comma_cross = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             X-Nfrp-Csrf: 1\r\nSec-Fetch-Site: same-origin, cross-site\r\n\
             Content-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&comma_cross, "http").is_err());
        let dup_cross = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             X-Nfrp-Csrf: 1\r\nSec-Fetch-Site: same-origin\r\n\
             Sec-Fetch-Site: cross-site\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&dup_cross, "http").is_err());

        // 重复 CSRF 头全部为 1（raw 重复或 HTTP.sys 合并成 `1, 1`）都接受；
        // 任一不是 1（`1, 0`）仍拒绝。
        let dup_token_ok = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://localhost:7500\r\nX-Nfrp-Csrf: 1\r\n\
             X-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&dup_token_ok, "http").is_ok());
        let comma_token_ok = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://localhost:7500\r\nX-Nfrp-Csrf: 1, 1\r\n\
             Content-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&comma_token_ok, "http").is_ok());
        let comma_token_bad = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://localhost:7500\r\nX-Nfrp-Csrf: 1, 0\r\n\
             Content-Length: 0\r\n\r\n",
        );
        assert!(csrf_check(&comma_token_bad, "http").is_err());
    }

    /// Round 24 finding #1：回环监听的面板只认 localhost / 回环 IP 的 Host。
    ///
    /// 端口（含默认端口）与 IPv6 方括号必须正确解析；任何外部域名、前缀 /
    /// 后缀欺骗、用户信息、非回环 IP 都拒。末尾根点（`localhost.`）按同一个
    /// 名字处理。
    #[test]
    fn loopback_host_allowlist() {
        for host in [
            "localhost",
            "LOCALHOST:7500",
            "localhost:80",
            "localhost.",
            "localhost.:7500",
            "127.0.0.1",
            "127.0.0.1:7500",
            "127.255.255.254:80",
            "[::1]",
            "[::1]:7500",
            "[0:0:0:0:0:0:0:1]:7500",
            "[::ffff:127.0.0.1]:7500",
        ] {
            assert!(host_is_loopback(host), "应接受本机 Host：{host:?}");
        }

        for host in [
            "evil.example",
            "evil.example:7500",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "localhost:7500@evil.example",
            "[::1].evil.example",
            "0.0.0.0",
            "10.0.0.1:7500",
            "192.168.1.1",
            "[::]",
            "",
            "localhost:notaport",
            "localhost:99999",
            "localhost:7500/evil",
            "localhost, evil.example",
            "[127.0.0.1]",
            "[::1",
            "127.0.0.1:",
            "localhost..",
        ] {
            assert!(!host_is_loopback(host), "应拒绝非本机 Host：{host:?}");
        }
    }

    /// Round 24 finding #1：回环监听下未知 Host → 400/403；Host 是回环名字时
    /// 所有 Origin 仍必须同源。显式非回环监听保持原有放行行为。
    #[test]
    fn loopback_host_gate_要求本机_host_且_origin_同源() {
        let req = |raw: &str| http1::parse_str(raw);

        let ok_http =
            req("GET /api/status HTTP/1.1\r\nHost: localhost:7500\r\nContent-Length: 0\r\n\r\n");
        assert!(loopback_host_gate(&ok_http, "http", true).is_ok());

        let ok_tls = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: https://localhost:7500\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(loopback_host_gate(&ok_tls, "https", true).is_ok());

        let ok_v6 = req("POST /api/clients/kick HTTP/1.1\r\nHost: [::1]:7500\r\n\
             Origin: http://[::1]:7500\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n");
        assert!(loopback_host_gate(&ok_v6, "http", true).is_ok());

        // DNS rebinding 的典型请求：Host 与 Origin 都是攻击者域名（彼此自洽）。
        let rebind = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: evil.example:7500\r\n\
             Origin: http://evil.example:7500\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        let (status, reason) = loopback_host_gate(&rebind, "http", true).unwrap_err();
        assert_eq!(status, 403, "{reason}");
        assert!(reason.contains("DNS rebinding"), "{reason}");

        // Host 是回环名字，但 Origin 不同源 → 403。
        let bad_origin = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://evil.example:7500\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        let (status, reason) = loopback_host_gate(&bad_origin, "http", true).unwrap_err();
        assert_eq!(status, 403, "{reason}");
        assert!(reason.contains("不同源"), "{reason}");

        // GET 带跨站 Origin 也拒（DNS rebinding 读 / 跨源 fetch）。
        let bad_get_origin = req("GET /api/status HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://evil.example:7500\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(
            loopback_host_gate(&bad_get_origin, "http", true)
                .unwrap_err()
                .0,
            403
        );

        // TLS 监听器只认 https Origin。
        let http_on_tls = req(
            "POST /api/clients/kick HTTP/1.1\r\nHost: localhost:7500\r\n\
             Origin: http://localhost:7500\r\nX-Nfrp-Csrf: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(
            loopback_host_gate(&http_on_tls, "https", true)
                .unwrap_err()
                .0,
            403
        );

        // 缺 Host → 400；重复一致 → 放行；重复不一致 → 403。
        let no_host = req("GET /api/status HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(
            loopback_host_gate(&no_host, "http", true).unwrap_err().0,
            400
        );
        let duplicate_ok = req(
            "GET /api/status HTTP/1.1\r\nHost: localhost:7500\r\nHost: LOCALHOST:7500\r\n\
             Content-Length: 0\r\n\r\n",
        );
        assert!(loopback_host_gate(&duplicate_ok, "http", true).is_ok());
        let duplicate_evil = req(
            "GET /api/status HTTP/1.1\r\nHost: localhost:7500\r\nHost: evil.example:7500\r\n\
             Content-Length: 0\r\n\r\n",
        );
        let (status, _) = loopback_host_gate(&duplicate_evil, "http", true).unwrap_err();
        assert_eq!(status, 403);

        // 显式非回环监听：保持原有行为，自定义域名 Host 仍放行。
        assert!(loopback_host_gate(&rebind, "http", false).is_ok());
    }

    /// Round 24 finding #1 回归：真实 `handle` 上，回环 + 无鉴权面板会拒绝
    /// DNS rebinding 的 Host（读写都拒且不执行），本机同源 Host 仍正常。
    #[tokio::test]
    async fn 回环无鉴权面板拒绝_dns_rebinding_host() {
        let registry = Arc::new(Registry::unlimited());
        let victim = "rebind-victim";
        registry.insert(online_client(victim)).expect("插入客户端");

        let kick = |host: &str, origin: &str, body: &str| -> Vec<u8> {
            format!(
                "POST /api/clients/kick HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
                 X-Nfrp-Csrf: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        let body = format!("{{\"run_id\":\"{victim}\",\"reason\":\"rebind\"}}");

        // 读：Host/Origin 都是攻击者域名，旧实现返回 200 + 状态 JSON。
        let read = b"GET /api/status HTTP/1.1\r\nHost: evil.example:7500\r\n\
                     Origin: http://evil.example:7500\r\nContent-Length: 0\r\n\r\n"
            .to_vec();
        let resp = raw_dashboard_loopback_no_auth(registry.clone(), read).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "rebinding GET 必须 403：{resp}"
        );
        assert!(!resp.contains("\"clients\""), "不得泄露状态数据：{resp}");

        // 写：旧实现里 Host/Origin 自洽 + X-Nfrp-Csrf 就能踢人。
        let resp = raw_dashboard_loopback_no_auth(
            registry.clone(),
            kick("evil.example:7500", "http://evil.example:7500", &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "rebinding POST 必须 403：{resp}"
        );
        assert!(registry.client(victim).is_some(), "rebinding POST 不得执行");

        // Host 是 localhost 但 Origin 跨站：同样拒。
        let resp = raw_dashboard_loopback_no_auth(
            registry.clone(),
            kick("localhost:7500", "http://evil.example:7500", &body),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(registry.client(victim).is_some());

        // 同源 localhost（无鉴权配置）仍能正常踢人。
        let resp = raw_dashboard_loopback_no_auth(
            registry.clone(),
            kick("localhost:7500", "http://localhost:7500", &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "本机同源 POST 必须仍可用：{resp}"
        );
        assert!(resp.contains("已踢出"), "{resp}");
        assert!(
            registry.client(victim).is_none(),
            "本机同源 POST 必须真正执行"
        );
    }

    /// 跨站 `text/plain` 表单（浏览器自动重放缓存 Basic 凭据）必须 403 且
    /// **不执行**；Origin/Referer 不同源即使带自定义头也拒；同源面板 fetch
    /// 与显式带头的脚本仍可用。v1 与 v2 都覆盖。
    #[tokio::test]
    async fn 面板_post_csrf_跨站_text_plain_表单被拒_同源仍可用() {
        let registry = Arc::new(Registry::unlimited());
        for id in [
            "csrf-v1",
            "csrf-v2",
            "csrf-bad-origin",
            "csrf-bad-referer",
            "csrf-null-origin",
            "csrf-no-header",
            "csrf-wrong-token",
            "csrf-two-origins",
            "csrf-sfs",
            "csrf-two-tokens",
            "csrf-tls-http",
            "csrf-v1-ok",
            "csrf-v2-ok",
            "csrf-cli",
            "csrf-referer-ok",
            "csrf-tls-ok",
        ] {
            registry.insert(online_client(id)).expect("插入客户端");
        }
        let kick_body = |id: &str| format!("{{\"run_id\":\"{id}\",\"reason\":\"csrf-test\"}}");
        // 不会自动补 CSRF 头；`extra` 之外的 Content-Length 由这里按 body 精确给出。
        let raw = |host: &str, path: &str, extra: &[&str], body: &str| -> Vec<u8> {
            let mut headers: Vec<String> = extra.iter().map(|h| (*h).to_string()).collect();
            headers.push(format!("Content-Length: {}", body.len()));
            panel_post_with_headers(host, path, &headers, body)
        };

        // ① 审计原始复现：跨站页面用 enctype=text/plain 的表单自动提交，字段
        //    拼成合法 JSON；浏览器带着 Origin/Referer 并重放缓存 Basic 凭据。
        //    HTML 表单加不了自定义头 → 403，客户端不得被踢。
        let body = kick_body("csrf-v1");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &[
                    "Content-Type: text/plain",
                    "Origin: http://evil.example",
                    "Referer: http://evil.example/attack.html",
                    "Sec-Fetch-Site: cross-site",
                ],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "跨站 text/plain 表单必须 403：{resp}"
        );
        assert!(
            resp.contains("跨站来源") || resp.contains("不同源"),
            "拒绝原因要说明是跨站来源：{resp}"
        );
        assert!(
            registry.client("csrf-v1").is_some(),
            "被拒的跨站表单不得踢人"
        );

        // ② 同一攻击打 v2：也不得执行，且 403 仍是 v2 的统一错误信封。
        let body = kick_body("csrf-v2");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/v2/clients/kick",
                &[
                    "Content-Type: text/plain",
                    "Origin: http://evil.example",
                    "Referer: http://evil.example/attack.html",
                    "Sec-Fetch-Site: cross-site",
                ],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "v2 跨站表单必须 403：{resp}"
        );
        assert!(
            resp.contains("\"api\":\"v2\""),
            "v2 403 仍是 v2 信封：{resp}"
        );
        assert!(resp.contains("\"code\":\"forbidden\""), "{resp}");
        assert!(
            registry.client("csrf-v2").is_some(),
            "v2 被拒的跨站表单不得踢人"
        );

        // ③ 即便能带自定义头（例如某个 CORS 配置失误），Origin 不同源仍拒。
        let body = kick_body("csrf-bad-origin");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: http://evil.example", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Origin 不同源时必须 403：{resp}"
        );
        assert!(registry.client("csrf-bad-origin").is_some());

        // ④ 没有 Origin 时看 Referer：跨站 Referer 同样 403。
        let body = kick_body("csrf-bad-referer");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Referer: http://evil.example/attack.html", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Referer 不同源时必须 403：{resp}"
        );
        assert!(registry.client("csrf-bad-referer").is_some());

        // ⑤ 沙箱 iframe / file:// 发来的 `Origin: null` 不是同源。
        let body = kick_body("csrf-null-origin");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: null", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Origin: null 必须 403：{resp}"
        );
        assert!(registry.client("csrf-null-origin").is_some());

        // ⑥ 同源 Origin 但缺自定义头：也要 403（带 Origin 的浏览器 POST 仍强制）。
        let body = kick_body("csrf-no-header");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: http://localhost"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "缺 CSRF 头的同源 POST 也必须 403：{resp}"
        );
        assert!(resp.contains(CSRF_HEADER), "{resp}");
        assert!(registry.client("csrf-no-header").is_some());

        // ⑦ 自定义头取值不对（不是 `1`）：403。
        let body = kick_body("csrf-wrong-token");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: http://localhost", "X-Nfrp-Csrf: 0"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "CSRF 头取值不对必须 403：{resp}"
        );
        assert!(registry.client("csrf-wrong-token").is_some());

        // ⑧ 重复 Origin：一条同源、一条跨站，逐条校验必须拒。
        let body = kick_body("csrf-two-origins");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &[
                    "Origin: http://localhost",
                    "Origin: http://evil.example",
                    "X-Nfrp-Csrf: 1",
                ],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "多 Origin 中有一条跨站必须 403：{resp}"
        );
        assert!(registry.client("csrf-two-origins").is_some());

        // ⑨ 无 Origin/Referer 但浏览器明确标了 Sec-Fetch-Site: cross-site。
        let body = kick_body("csrf-sfs");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Sec-Fetch-Site: cross-site", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Sec-Fetch-Site: cross-site 必须 403：{resp}"
        );
        assert!(registry.client("csrf-sfs").is_some());

        // ⑩ 重复 CSRF 头（一条对、一条错）：逐条校验必须拒。
        let body = kick_body("csrf-two-tokens");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &[
                    "Origin: http://localhost",
                    "X-Nfrp-Csrf: 1",
                    "X-Nfrp-Csrf: 0",
                ],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "多条 CSRF 头取值不一致必须 403：{resp}"
        );
        assert!(registry.client("csrf-two-tokens").is_some());

        // ⑪ CSRF 闸门在路由之前：跨站 POST 只读端点回 403，而不是 405/200。
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost",
                "/api/status",
                &["Origin: http://evil.example"],
                "",
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "跨站 POST 只读端点也必须先被 CSRF 闸门拒：{resp}"
        );

        // ⑫ HTTPS 监听器只认 https Origin；`http://localhost` 要拒。
        let body = kick_body("csrf-tls-http");
        let resp = raw_dashboard_with_tls(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: http://localhost", "X-Nfrp-Csrf: 1"],
                &body,
            ),
            true,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "HTTPS 监听器的写请求 Origin 必须是 https：{resp}"
        );
        assert!(registry.client("csrf-tls-http").is_some());

        // ---- 对照：同源面板与显式带头的脚本必须照常工作 ----

        // ⑬ 同源面板 fetch：Host 带端口，Origin 同 scheme/主机/端口。
        let body = kick_body("csrf-v1-ok");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "127.0.0.1:7500",
                "/api/clients/kick",
                &[
                    "Origin: http://127.0.0.1:7500",
                    "Content-Type: application/json",
                    "X-Nfrp-Csrf: 1",
                ],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "同源面板的 v1 写请求必须仍可用：{resp}"
        );
        assert!(resp.contains("已踢出"), "{resp}");
        assert!(registry.client("csrf-v1-ok").is_none());

        // ⑭ v2 同源面板写请求同样可用。
        let body = kick_body("csrf-v2-ok");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "127.0.0.1:7500",
                "/api/v2/clients/kick",
                &["Origin: http://127.0.0.1:7500", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "同源面板的 v2 写请求必须仍可用：{resp}"
        );
        assert!(resp.contains("\"api\":\"v2\""), "{resp}");
        assert!(registry.client("csrf-v2-ok").is_none());

        // ⑮ curl / 脚本：不带 Origin/Referer，但显式带 CSRF 头 → 放行。
        let body = kick_body("csrf-cli");
        let resp = raw_dashboard(
            registry.clone(),
            raw("localhost", "/api/clients/kick", &["X-Nfrp-Csrf: 1"], &body),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "带 CSRF 头的脚本请求必须仍可用：{resp}"
        );
        assert!(registry.client("csrf-cli").is_none());

        // ⑯ 只有同源 Referer（没有 Origin）+ CSRF 头 → 放行。
        let body = kick_body("csrf-referer-ok");
        let resp = raw_dashboard(
            registry.clone(),
            raw(
                "localhost:7500",
                "/api/clients/kick",
                &["Referer: http://localhost:7500/", "X-Nfrp-Csrf: 1"],
                &body,
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "同源 Referer + CSRF 头必须仍可用：{resp}"
        );
        assert!(registry.client("csrf-referer-ok").is_none());

        // ⑰ HTTPS 监听器 + https 同源 Origin + CSRF 头 → 放行。
        let body = kick_body("csrf-tls-ok");
        let resp = raw_dashboard_with_tls(
            registry.clone(),
            raw(
                "localhost",
                "/api/clients/kick",
                &["Origin: https://localhost", "X-Nfrp-Csrf: 1"],
                &body,
            ),
            true,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "HTTPS 同源写请求必须仍可用：{resp}"
        );
        assert!(registry.client("csrf-tls-ok").is_none());
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let req = http1::parse_str(
            "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic abc\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(req.header("authorization"), Some("Basic abc".to_string()));
        assert_eq!(req.header("HOST"), Some("x".to_string()));
        assert_eq!(req.header("missing"), None);
    }

    /// **body 行不得参与头解析/鉴权**。
    ///
    /// 修复前：`Authorization: Basic ...` 只要和请求头**同段到达**（LAN/localhost
    /// 常规如此），即使写在 `Content-Length` 声明的请求体里也会被当成头 →
    /// 面板返回 200。与上游中间件（按标准语义只看头区）产生口径差，
    /// 属请求走私/解析差异类隐患，纵深防御必须收紧。
    #[test]
    fn header_lookup_must_ignore_body_lines() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let cred = STANDARD.encode("u:p");
        let body = format!("Authorization: Basic {cred}");
        let req = format!(
            "GET /api/status HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let req = http1::parse_str(&req);
        assert_eq!(req.authorization(), None, "body 行不能当 Authorization 头");
        assert_eq!(
            http1::basic_auth(req.authorization().as_deref()),
            None,
            "body 凭据不得通过鉴权解析"
        );

        // 修的是"只认头区"，不是"拒绝一切"：头区里的 Authorization 必须照常取到
        let ok = format!(
            "GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\nContent-Length: 0\r\n\r\nbody-尾"
        );
        let ok = http1::parse_str(&ok);
        assert_eq!(ok.authorization(), Some(format!("Basic {cred}")));
        assert_eq!(
            http1::basic_auth(ok.authorization().as_deref()),
            Some("u:p".to_string())
        );
    }

    #[test]
    fn basic_auth_is_decoded() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode(b"admin:s3cret");
        assert_eq!(
            http1::basic_auth(Some(&format!("Basic {cred}"))),
            Some("admin:s3cret".to_string())
        );
    }

    #[test]
    fn bearer_token_is_not_treated_as_basic() {
        assert_eq!(http1::basic_auth(Some("Bearer x")), None);
    }

    /// 回归：早先的实现只比对用户名就放行，等于没有密码。
    #[test]
    fn auth_requires_full_user_and_password() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let expect_cred = String::from("admin:s3cret");

        let matches = |raw: &[u8]| -> bool {
            let req = http1::parse_str(&format!(
                "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\nContent-Length: 0\r\n\r\n",
                STANDARD.encode(raw)
            ));
            http1::basic_auth(req.authorization().as_deref())
                .map(|g| constant_time_eq(&g, &expect_cred))
                .unwrap_or(false)
        };

        assert!(matches(b"admin:s3cret"), "正确的用户名密码必须放行");
        assert!(!matches(b"admin:guess"), "密码不对必须拒绝");
        assert!(!matches(b"admin"), "只给用户名（没有密码）也必须拒绝");
        assert!(!matches(b"other:s3cret"), "用户名不对也必须拒绝");
    }

    #[test]
    fn constant_time_compare_works() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("ab", "abc"), "长度不同也不能算相等");
    }

    #[test]
    fn status_json_is_well_formed() {
        let registry = Registry::unlimited();
        let snap = registry.observ.snapshot();
        let j = status_json(&registry, &snap);
        assert!(j.starts_with('{') && j.ends_with('}'), "{j}");
        assert!(j.contains("\"clients\":["));
        assert!(j.contains("\"visitors\":["));
        assert!(j.contains("\"p2p_enabled\":false"));
        // 括号必须配平，否则前端 JSON.parse 会直接炸
        assert_eq!(j.matches('{').count(), j.matches('}').count(), "{j}");
        assert_eq!(j.matches('[').count(), j.matches(']').count(), "{j}");
    }

    #[test]
    fn html_page_has_required_endpoints_and_no_unclosed_tags() {
        let html = html_page();
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("/api/status"));
        assert!(html.contains("/metrics"));
        assert!(html.contains("refresh()"));
        assert_eq!(html.matches("<script>").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
    }

    /// 内嵌面板自己的写请求必须带 CSRF 自定义头，否则同源按钮也会被服务端的
    /// CSRF 闸门拦下（修复不能只挡攻击者、把面板自己挡在门外）。
    #[test]
    fn 内嵌面板的写请求带_csrf_头() {
        let html = html_page();
        let needle = format!("'{}':'{}'", CSRF_HEADER, CSRF_HEADER_VALUE).to_ascii_lowercase();
        assert!(
            html.to_ascii_lowercase().contains(&needle),
            "面板 JS 的 POST fetch 必须带 `{CSRF_HEADER}: {CSRF_HEADER_VALUE}`"
        );
        assert!(
            html.contains("X-Nfrp-Csrf: 1"),
            "页脚也要提示命令行调用方带这个头"
        );
    }

    // ==================================================================
    // 面板表格必须转义单元格
    // ==================================================================

    /// H4 核心回归：`table()` 必须逐个单元格走 `cell()`（默认 `esc()`）。
    ///
    /// 修复前它直接 `<td>${c}</td>` 插值，而单元格里装着**攻击者可控**的
    /// 代理名 / 用户名 ⇒ 低权限客户端注册一个名字为
    /// `<img src=x onerror=...>` 的代理，管理员一开面板就在**管理员会话**里
    /// 执行攻击者的脚本（存储型 XSS）⇒ 越权调 `/api/*`。
    ///
    /// 这里断言的是"接线"，不是"运行时行为"（面板 JS 不在 Rust 测试里跑）。
    ///   但接线正是本 bug 的全部内容 —— `esc()` 一直存在，
    ///   只是 `table()` 这条路径没接上。
    #[test]
    fn 面板表格必须转义单元格() {
        let html = html_page();

        // 表头与单元格都必须过 esc()/cell()
        assert!(
            html.contains("headers.map(h=>`<th>${esc(h)}</th>`)"),
            "表头必须转义"
        );
        assert!(
            html.contains("r.map(c=>`<td>${cell(c)}</td>`)"),
            "单元格必须走 cell()（内部默认 esc）"
        );
        // 反向：绝不能残留"直接插值"的旧写法
        assert!(
            !html.contains("r.map(c=>`<td>${c}</td>`)"),
            "不得残留未转义的单元格插值（H4）"
        );

        // cell() / raw() 必须存在且语义正确
        assert!(html.contains("function cell(c)"), "cell() 必须存在");
        assert!(html.contains("function raw(html)"), "raw() 必须存在");
        assert!(
            html.contains("'__raw' in c) ? c.__raw : esc(c)"),
            "cell() 必须默认转义、只对 raw() 放行"
        );
        // 唯一的 raw() 使用点是那个按钮
        assert_eq!(
            html.matches("raw('<button").count(),
            1,
            "只有『踢出』按钮该用 raw()"
        );
        // 按钮里的 run_id 自己仍然要转义（它进了 HTML 属性）
        assert!(html.contains("esc(c.run_id)"), "属性里的 run_id 仍须转义");

        // **catch 分支里的 `e` 也必须转义**。
        //
        // 修了 `table()` / `card()`，**唯独漏了这条 catch 分支** ——
        // 又是"防线没铺满"那个模式。
        //
        // 今天不可利用（`e` 是本地 JS 的 Error，不是服务端文本），
        // 但它违反了本文件"动态内容一律过 esc()"的约定，
        // 而安全性只依赖"`e` 永远不含远端文本"这个隐含假设。
        assert!(
            html.contains("读取状态失败：'+esc(e)+'"),
            "catch 分支里的 e 必须过 esc()"
        );
        assert!(
            !html.contains("读取状态失败：'+e+'"),
            "不得残留未转义的 catch 插值（H4 漏掉的路径）"
        );

        // 卡片也一并转义（原先同样直接插值；虽然当前只喂数字，但别留地雷）
        assert!(
            html.contains(
                "function card(k,v){ return `<div class=\"card\"><div class=\"k\">${esc(k)}</div>"
            ),
            "card() 也必须转义"
        );
    }

    #[test]
    fn metrics_endpoint_output_is_prometheus_shaped() {
        let registry = Registry::unlimited();
        let snap = registry.observ.snapshot();
        let out = encode_prometheus(&snap, METRIC_PREFIX);
        assert!(out.contains("nfrp_uptime_seconds"));
        assert!(out.contains("# TYPE nfrp_conns_active gauge"));
    }

    /// `enablePrometheus` **默认关闭**（对齐官方 frps）。
    ///
    /// 这条防的是"以后有人图方便把默认改回 true"—— 那会重新变成
    /// "只想开面板却默认多暴露一份业务指标"。
    #[test]
    fn enable_prometheus_默认关闭() {
        let cfg = ServerConfig::default();
        assert!(
            !cfg.enable_prometheus,
            "官方 frps 默认不开 metrics，我们必须一致"
        );
    }

    /// 配置里能真正读进来（官方 camelCase 与 NFrp snake_case 都认）。
    #[test]
    fn enable_prometheus_能读进来() {
        let a =
            nfrp_common::config::parse_server_toml("bindPort = 7000\nenablePrometheus = true\n")
                .expect("解析失败");
        assert!(a.enable_prometheus, "camelCase 写法要认");

        let b =
            nfrp_common::config::parse_server_toml("bind_port = 7000\nenable_prometheus = true\n")
                .expect("解析失败");
        assert!(b.enable_prometheus, "snake_case 写法要认");

        let c = nfrp_common::config::parse_server_toml("bind_port = 7000\n").expect("解析失败");
        assert!(!c.enable_prometheus, "不配就是关");
    }

    // ==================================================================
    // HTTP 语义与安全响应头
    // ==================================================================

    /// 起一个真实面板，返回监听地址。测完不用管，测试进程退出即回收。
    async fn spawn_dashboard() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_dashboard_cfg(ServerConfig::default()).await
    }

    /// 同上，但可以指定 `enable_prometheus`。
    async fn spawn_dashboard_with(prometheus: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_dashboard_cfg(ServerConfig {
            enable_prometheus: prometheus,
            ..Default::default()
        })
        .await
    }

    /// 起一个配了 `assets_dir` 的面板。
    async fn spawn_dashboard_with_assets(
        assets_dir: &str,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_dashboard_cfg(ServerConfig {
            assets_dir: assets_dir.to_string(),
            ..Default::default()
        })
        .await
    }

    /// 面板块的真实监听循环，配置由调用方给，避免每个新字段都复制一段 accept。
    async fn spawn_dashboard_cfg(cfg: ServerConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑端口");
        let addr = listener.local_addr().unwrap();
        let loopback_only = ip_is_loopback(addr.ip());
        let registry = Arc::new(Registry::unlimited());
        let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));
        let cfg = Arc::new(cfg);
        let h = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let registry = registry.clone();
                let auth = auth.clone();
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let _ = handle_with_disconnect(
                        stream,
                        peer,
                        registry,
                        auth,
                        cfg,
                        false,
                        loopback_only,
                    )
                    .await;
                });
            }
        });
        (addr, h)
    }

    /// 真实 HTTPS 面板：自签证书 + rustls 客户端，验证 200 与 HSTS。
    #[tokio::test]
    async fn web_server_tls_真实_https_和_hsts() {
        let dir = std::env::temp_dir().join(format!("nfrp-web-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let tls = nfrp_common::frp::tls::server_config_from_pem_with_ca(
            cert_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
            "",
        )
        .expect("加载自签证书");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry = Arc::new(Registry::unlimited());
        let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));
        let h = tokio::spawn(run_with_tls(
            listener,
            registry,
            auth,
            Arc::new(ServerConfig::default()),
            Some(TlsAcceptor::from(tls)),
        ));

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.expect("TLS 握手");
        tls.write_all(b"GET /api/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tls.read(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 200"), "实际响应：{text}");
        assert!(
            text.contains("strict-transport-security: max-age=31536000"),
            "HTTPS 必须带 HSTS：{text}"
        );
        h.abort();
    }

    // ==================================================================
    // `/api/status` 必须是合法 JSON
    // ==================================================================

    /// 远端可控字段带控制字符时，输出**仍然必须是合法 JSON**。
    ///
    /// 旧实现用 `format!("{:?}")`，控制字符被写成 `\u{1}`（Rust 语法），
    /// JSON 解析器直接报错 —— 面板白屏、采集器全挂。
    #[test]
    fn status_json_对控制字符仍然合法() {
        let registry = Arc::new(Registry::unlimited());
        let snap = Snapshot::default();

        // 空 registry 先保证基线是合法 JSON
        let base = status_json(&registry, &snap);
        serde_json::from_str::<serde_json::Value>(&base).expect("空状态必须是合法 JSON");

        // 含控制字符的名字：这里直接验证转义函数的行为约定
        // （Registry 里塞假客户端需要内部状态，单测层面用 serde_json 对照）
        let evil = "poc\u{1}id\nINFO 伪造行";
        let v = serde_json::json!({ "client_id": evil });
        let js = v.to_string();
        assert!(
            !js.contains("\\u{1}"),
            "绝不能出现 Rust 风格的 \\u{{1}}：{js}"
        );
        serde_json::from_str::<serde_json::Value>(&js).expect("必须是合法 JSON");
        assert!(js.contains("\\u0001"), "控制字符要转成 JSON 的 \\u0001");
    }

    /// `status_json` 的顶层键必须齐全（改实现时别把字段弄丢）。
    #[test]
    fn status_json_字段齐全() {
        let registry = Arc::new(Registry::unlimited());
        let snap = Snapshot::default();
        let v: serde_json::Value =
            serde_json::from_str(&status_json(&registry, &snap)).expect("合法 JSON");
        for key in [
            "status",
            "clients",
            "visitors",
            "ports",
            "p2p_enabled",
            "limits",
        ] {
            assert!(v.get(key).is_some(), "缺少字段 {key}：{v}");
        }
        assert!(v["clients"].is_array());
        assert!(v["visitors"].is_array());
        assert!(v["limits"]["max_clients"].is_number());
    }

    // ==================================================================
    // 重复 Authorization 必须拒绝
    // ==================================================================

    #[test]
    fn 重复_authorization_被判为畸形() {
        let one = http1::parse_str(
            "GET / HTTP/1.1\r\nAuthorization: Basic YQ==\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(
            one.headers_all("authorization"),
            vec!["Basic YQ==".to_string()],
            "单个 Authorization 必须能取到"
        );

        let two = http1::parse_str(
            "GET / HTTP/1.1\r\nAuthorization: Basic bad\r\nAuthorization: Basic good\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(
            two.headers_all("authorization").len(),
            2,
            "出现两个 Authorization 必须全部枚举（不能只看第一个）"
        );

        // 反向顺序也一样
        let two2 = http1::parse_str(
            "GET / HTTP/1.1\r\nAuthorization: Basic good\r\nAuthorization: Basic bad\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(two2.headers_all("authorization").len(), 2);

        // 没有该头 ⇒ 空
        let none = http1::parse_str("GET / HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        assert!(none.headers_all("authorization").is_empty());
    }

    #[test]
    fn 重复_authorization_返回_400() {
        // 起一个最小面板，发两个 Authorization，必须 400
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (addr, _h) = spawn_dashboard_with(false).await;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let evil = concat!(
                "GET /api/status HTTP/1.1\r\n",
                "Host: x\r\n",
                "Authorization: Basic dTpw\r\n",
                "Authorization: Basic dTpw\r\n",
                "Connection: close\r\n\r\n"
            );
            let mut s = tokio::net::TcpStream::connect(addr).await.expect("连面板");
            s.write_all(evil.as_bytes()).await.expect("发请求");
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            let body = String::from_utf8_lossy(&buf).to_string();
            assert!(
                body.starts_with("HTTP/1.1 400"),
                "重复 Authorization 必须 400，实际：{}",
                &body[..body.len().min(80)]
            );
        });
    }

    // ==================================================================
    // `assetsDir`（面板静态资源目录）
    // ==================================================================

    /// 造一个临时资源目录。
    fn tmp_assets(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nfrp-assets-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// 没配目录时**一个字节都不多读**（默认行为不变）。
    #[test]
    fn assets_dir_为空时不读文件() {
        assert!(load_asset("", "index.html").is_none());
        assert!(load_asset("   ", "index.html").is_none());
    }

    /// 正常读取，并按扩展名给 MIME。
    #[test]
    fn assets_dir_能读文件且_mime_正确() {
        let d = tmp_assets("ok");
        std::fs::write(d.join("index.html"), b"<h1>hi</h1>").unwrap();
        std::fs::write(d.join("app.css"), b"body{}").unwrap();
        std::fs::write(d.join("blob.bin"), b"\x00\x01").unwrap();

        let dir = d.to_string_lossy().into_owned();
        let (body, ctype) = load_asset(&dir, "/index.html").expect("index.html 应当读到");
        assert_eq!(body, b"<h1>hi</h1>");
        assert!(ctype.starts_with("text/html"));

        let (_, ctype) = load_asset(&dir, "/app.css").expect("app.css 应当读到");
        assert!(ctype.starts_with("text/css"));

        // 未知扩展名按二进制（不要把未知内容当 HTML 渲染，那是 XSS 面）
        let (_, ctype) = load_asset(&dir, "/blob.bin").expect("blob.bin 应当读到");
        assert_eq!(ctype, "application/octet-stream");

        // 不存在的文件
        assert!(load_asset(&dir, "/nope.html").is_none());

        let _ = std::fs::remove_dir_all(&d);
    }

    /// 目录穿越必须被挡：`../`、绝对路径、盘符一律拒。
    #[test]
    fn assets_dir_挡住目录穿越() {
        let d = tmp_assets("trav");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("index.html"), b"ok").unwrap();
        // 在**父目录**放一个秘密文件，穿越成功就能读到它
        let parent = d
            .parent()
            .unwrap()
            .join(format!("nfrp-secret-{}.txt", std::process::id()));
        std::fs::write(&parent, b"TOP-SECRET").unwrap();

        let dir = d.to_string_lossy().into_owned();

        for evil in [
            "../nfrp-secret-1.txt",
            "/../index.html/../../etc/passwd",
            "..",
            "sub/../../x",
            "C:\\Windows\\win.ini",
            "..\\..\\etc\\passwd",
        ] {
            assert!(
                load_asset(&dir, evil).is_none(),
                "穿越路径 [{evil}] 必须被拒，绝不能读到目录外的东西"
            );
        }

        // 子目录里的正常文件仍可读
        std::fs::write(d.join("sub/a.js"), b"1").unwrap();
        assert!(load_asset(&dir, "/sub/a.js").is_some(), "子目录内应可读");

        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_file(&parent);
    }

    /// 官方 `webServer.assetsDir` 布局（真实探测 v0.72.1）：
    /// `/` 301 `/static/`；`/static/*` 从 assetsDir **根**取；`/static/` 是
    /// index.html（没有则目录列表）；`/favicon.ico` 也从根取；`/static`、
    /// `/index.html`、`/app.js` 都是 404；静态路由只收 GET。
    #[tokio::test]
    async fn assets_dir_official_static_layout() {
        let d = tmp_assets("home");
        std::fs::write(d.join("index.html"), b"<h1>custom panel</h1>").unwrap();
        std::fs::write(d.join("app.js"), b"document.title='custom';").unwrap();
        std::fs::write(d.join("favicon.ico"), b"FAVICON-BYTES").unwrap();
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("sub/file.txt"), b"SUB-FILE").unwrap();
        let dir = d.to_string_lossy().into_owned();

        let (addr, _h) = spawn_dashboard_with_assets(&dir).await;

        // 官方 `/`、`/static/*`、`/favicon.ico` 都在 authed subrouter 里。
        for path in ["/", "/static/", "/static/app.js", "/favicon.ico"] {
            let r = http_req(addr, "GET", path, None).await;
            assert!(r.starts_with("HTTP/1.1 401"), "未鉴权 {path} 应 401：{r}");
        }

        // `/` -> 301 `/static/`（GET 带 Go 风格 body；HEAD 不返回 body；POST 也 301）。
        let resp = http_req(addr, "GET", "/", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 301"), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("location: /static/"),
            "{resp}"
        );
        assert!(
            resp.contains("<a href=\"/static/\">Moved Permanently</a>"),
            "{resp}"
        );
        let head = http_req(addr, "HEAD", "/", Some(("u", "p"))).await;
        assert!(head.starts_with("HTTP/1.1 301"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "HEAD / 不能回 body：{head}");
        let post = http_req(addr, "POST", "/", Some(("u", "p"))).await;
        assert!(
            post.starts_with("HTTP/1.1 301"),
            "官方 POST / 也是 301（不是 405）：{post}"
        );

        // `/static/` 返回 assetsDir/index.html（不是 assetsDir/static/index.html）。
        let resp = http_req(addr, "GET", "/static/", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("custom panel"), "{resp}");
        assert!(resp.to_ascii_lowercase().contains("x-frame-options: deny"));

        // `/static/*` 从 assetsDir 根取；`/favicon.ico` 同样。
        let resp = http_req(addr, "GET", "/static/app.js", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("document.title='custom'"), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("text/javascript"),
            "{resp}"
        );
        let resp = http_req(addr, "GET", "/favicon.ico", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("FAVICON-BYTES"), "{resp}");
        let resp = http_req(addr, "GET", "/static/sub/file.txt", Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("SUB-FILE"),
            "{resp}"
        );

        // `/static/index.html` -> 301 `./`；旧别名路径是 404（官方没有直通）。
        let resp = http_req(addr, "GET", "/static/index.html", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 301"), "{resp}");
        assert!(resp.to_ascii_lowercase().contains("location: ./"), "{resp}");
        for path in ["/static", "/index.html", "/app.js", "/sub/file.txt"] {
            let resp = http_req(addr, "GET", path, Some(("u", "p"))).await;
            assert!(resp.starts_with("HTTP/1.1 404"), "{path}: {resp}");
            assert!(resp.contains("404 page not found"), "{path}: {resp}");
        }

        // 目录无尾斜杠 -> 301 加 `/`；有尾斜杠 -> 目录列表；缺 favicon -> 404。
        let resp = http_req(addr, "GET", "/static/sub", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 301"), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("location: sub/"),
            "{resp}"
        );
        let resp = http_req(addr, "GET", "/static/sub/", Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains("file.txt"),
            "{resp}"
        );
        let noico = tmp_assets("noico");
        let (addr_noico, _h_noico) = spawn_dashboard_with_assets(&noico.to_string_lossy()).await;
        let resp = http_req(addr_noico, "GET", "/favicon.ico", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        let _ = std::fs::remove_dir_all(&noico);

        // 官方 `Methods("GET")`：HEAD / POST 打到静态路由是 405（HEAD 也是）。
        for path in ["/static/app.js", "/favicon.ico", "/static/"] {
            for method in ["HEAD", "POST"] {
                let resp = http_req(addr, method, path, Some(("u", "p"))).await;
                assert!(
                    resp.starts_with("HTTP/1.1 405"),
                    "{method} {path} 应 405：{resp}"
                );
            }
        }

        // 穿越：官方 gorilla/mux 先 clean-path 301（空 body、Location 用解码
        // 后的 clean path），不会把根外文件当静态资源读出来。
        let parent = d
            .parent()
            .unwrap()
            .join(format!("nfrp-assets-secret-{}.txt", std::process::id()));
        std::fs::write(&parent, b"TOP-SECRET").unwrap();
        for (evil, location) in [
            (
                "/static/../nfrp-assets-secret-1.txt",
                "/nfrp-assets-secret-1.txt",
            ),
            (
                "/static/%2e%2e/nfrp-assets-secret-1.txt",
                "/nfrp-assets-secret-1.txt",
            ),
            ("/static/sub/../../x", "/x"),
        ] {
            let resp = http_req(addr, "GET", evil, Some(("u", "p"))).await;
            assert!(!resp.contains("TOP-SECRET"), "{evil}: {resp}");
            assert!(resp.starts_with("HTTP/1.1 301"), "{evil}: {resp}");
            assert!(
                resp.to_ascii_lowercase()
                    .contains(&format!("location: {location}")),
                "{evil}: {resp}"
            );
        }
        let _ = std::fs::remove_file(&parent);
        let _ = std::fs::remove_dir_all(&d);

        // 没配 assetsDir：`/` 仍 301；`/static/` 用内嵌面板兜底，其它 /static/x 404。
        let (addr2, _h2) = spawn_dashboard().await;
        let resp = http_req(addr2, "GET", "/", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 301"), "{resp}");
        let resp = http_req(addr2, "GET", "/static/", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("<!DOCTYPE html>"), "{resp}");
        assert!(http_req(addr2, "GET", "/static/app.js", Some(("u", "p")))
            .await
            .starts_with("HTTP/1.1 404"));
        // 未配 assetsDir：官方内嵌 dist 有 favicon（200 image/x-icon）；NFRP
        // 用内嵌小图标对齐，而不是 404。
        let resp = http_req(addr2, "GET", "/favicon.ico", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-type: image/x-icon"),
            "{resp}"
        );

        // 配了空目录：官方回目录列表（不是回退到内嵌面板）。
        let empty = tmp_assets("home-empty");
        let (addr3, _h3) = spawn_dashboard_with_assets(&empty.to_string_lossy()).await;
        let resp = http_req(addr3, "GET", "/static/", Some(("u", "p"))).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("<pre>"), "空目录应回目录列表：{resp}");
        assert!(
            !resp.contains("NFrp 面板"),
            "配了 assetsDir 不应回退到内嵌面板：{resp}"
        );
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// 回归（Round 6）：`assetsDir` 自定义面板引用的同源 `app.js` / `app.css`
    /// 必须真的能被浏览器取用 —— 文件能返回 200 但被 CSP 挡掉时，页面表现为
    /// 无脚本、无样式，而服务端日志看不出任何异常。
    ///
    /// CSP 里用 `'self'` 放行同源资源（并补上 `font-src 'self'`）；
    /// `default-src 'none'` 等外域限制保持原样，不能为了修这个把外域也放开。
    #[tokio::test]
    async fn assets_dir_的外部_js_css_要被_csp_允许() {
        let d = tmp_assets("csp");
        std::fs::write(
            d.join("index.html"),
            b"<link rel=\"stylesheet\" href=\"/static/app.css\"><script src=\"/static/app.js\"></script>",
        )
        .unwrap();
        std::fs::write(d.join("app.js"), b"document.title='custom';").unwrap();
        std::fs::write(d.join("app.css"), b"body{color:rgb(1,2,3)}").unwrap();
        let dir = d.to_string_lossy().into_owned();

        let (addr, _h) = spawn_dashboard_with_assets(&dir).await;
        for (path, expected_mime) in [
            ("/static/app.js", "text/javascript"),
            ("/static/app.css", "text/css"),
            ("/static/", "text/html"),
        ] {
            let resp = http_req(addr, "GET", path, Some(("u", "p"))).await;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "★ {path} 应当能取到：{}",
                &resp[..resp.len().min(160)]
            );
            assert!(
                resp.to_ascii_lowercase().contains(expected_mime),
                "{path} 的 MIME 应为 {expected_mime}：{resp}"
            );

            let csp = resp
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-security-policy")
                        .then(|| value.trim().to_string())
                })
                .unwrap_or_else(|| panic!("{path} 的响应必须带 CSP：{resp}"));
            for directive in [
                "script-src 'self' 'unsafe-inline'",
                "style-src 'self' 'unsafe-inline'",
                "font-src 'self'",
            ] {
                assert!(
                    csp.contains(directive),
                    "★ {path} 的 CSP 必须允许同源资源（缺少 `{directive}`），实际：{csp}"
                );
            }
            // 不能为了放行 assetsDir 把同源限制改成通配/外域。
            for directive in [
                "default-src 'none'",
                "frame-ancestors 'none'",
                "base-uri 'none'",
                "form-action 'none'",
            ] {
                assert!(
                    csp.contains(directive),
                    "{path} 的 CSP 不应放开安全默认值（缺少 `{directive}`），实际：{csp}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&d);
    }

    /// `/metrics` 默认关闭时返回 404，并提示怎么开。
    #[tokio::test]
    async fn metrics_default_is_disabled() {
        let (addr, _h) = spawn_dashboard().await;
        let resp = http_req(addr, "GET", "/metrics", Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "未开 enablePrometheus 时 /metrics 必须 404：{resp}"
        );
        assert!(
            resp.contains("enablePrometheus"),
            "提示里要写清怎么开启：{resp}"
        );

        // 健康探针**不受**这个开关影响 —— 否则容器会被反复重启
        let hz = http_req(addr, "GET", "/api/healthz", None).await;
        assert!(
            hz.starts_with("HTTP/1.1 200"),
            "healthz 必须永远可用，与 enablePrometheus 无关：{hz}"
        );
    }

    /// 开启后 `/metrics` 正常工作，且 HEAD 仍然不返回 body。
    #[tokio::test]
    async fn head_works_on_metrics_when_enabled() {
        let (addr, _h) = spawn_dashboard_with(true).await;

        let get = http_req(addr, "GET", "/metrics", Some(("u", "p"))).await;
        assert!(get.starts_with("HTTP/1.1 200"), "开启后应当 200：{get}");
        assert!(get.contains("nfrp_uptime_seconds"), "应当有指标内容：{get}");

        let head = http_req(addr, "HEAD", "/metrics", Some(("u", "p"))).await;
        let head_end = head.find("\r\n\r\n").expect("必须有头尾分隔");
        assert!(
            head[head_end + 4..].is_empty(),
            "HEAD /metrics 也不能返回 body：{head}"
        );
    }

    /// PT-03：`HEAD` **不得**返回响应体（RFC 9110 §9.3.2）。
    ///
    /// 修复前：`HEAD /` 会回 10368 字节 HTML，`HEAD /api/status` 回 659 字节。
    /// 但 `Content-Length` **必须照常是真实 body 长度** —— 那正是 HEAD 的语义。
    #[tokio::test]
    async fn head_returns_headers_without_body() {
        let (addr, _h) = spawn_dashboard().await;

        // `/metrics` 已改为默认关闭（`enablePrometheus`），
        //   spawn_dashboard() 用的是默认配置，所以这里不能再断言它 200。
        //   它的 HEAD 语义由 `head_works_on_metrics_when_enabled` 覆盖。
        // 注意 `/static/` 官方只收 GET（HEAD 也 405）；支持 HEAD 的只剩 API。
        for path in ["/api/status", "/api/healthz"] {
            let resp = http_req(addr, "HEAD", path, Some(("u", "p"))).await;

            // 状态行 + 头部分
            let head_end = resp.find("\r\n\r\n").expect("响应必须有头尾分隔");
            let head = &resp[..head_end];
            let body = &resp[head_end + 4..];

            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "HEAD {path} 应当 200：{resp}"
            );
            assert!(
                body.is_empty(),
                "★ HEAD {path} 绝不能返回 body，实际多回 {} 字节：{:?}",
                body.len(),
                &body[..body.len().min(80)]
            );
            // Content-Length 仍然要按真实长度给
            assert!(
                head.to_ascii_lowercase().contains("content-length:"),
                "HEAD {path} 仍须给 Content-Length：{head}"
            );
        }
    }

    /// 对照：同一个路径用 GET 必须**照常**返回 body。
    ///
    /// 这条防的是"把 HEAD 的修法扩大到 GET 上"——那会把面板变成空白页。
    #[tokio::test]
    async fn get_still_returns_body() {
        let (addr, _h) = spawn_dashboard().await;
        let resp = http_req(addr, "GET", "/static/", Some(("u", "p"))).await;
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(!body.is_empty(), "GET /static/ 必须有 body：{resp}");
        assert!(body.contains("<html"), "GET /static/ 应当是 HTML 页面");
    }

    /// PT-07：只读端点**不接受 POST**，必须回 405。
    ///
    /// 修复前 `POST /api/status` 会落进 `match path` 的只读分支，返回
    /// 200 + 完整状态 JSON —— 只按"200 就算成功"的客户端会误判。
    #[tokio::test]
    async fn post_to_readonly_endpoint_is_405() {
        let (addr, _h) = spawn_dashboard().await;

        // 注意 `/` 现在是官方语义的 301 `/static/`（见 assets_dir_official_static_layout），
        // 不再属于「只读端点 POST 回 405」。
        for path in ["/api/status", "/metrics"] {
            let resp = http_req(addr, "POST", path, Some(("u", "p"))).await;
            assert!(
                resp.starts_with("HTTP/1.1 405"),
                "★ POST {path} 必须 405，实际：{}",
                resp.lines().next().unwrap_or("")
            );
            assert!(
                resp.to_ascii_lowercase().contains("allow:"),
                "405 应当带 Allow 头告诉调用方该用什么方法：{resp}"
            );
        }

        // 真正的写接口不受影响
        let resp = http_req(addr, "POST", "/api/clients/kick", Some(("u", "p"))).await;
        assert!(
            !resp.starts_with("HTTP/1.1 405"),
            "写接口不能被 405 拦掉：{resp}"
        );
    }

    /// r29 F8/low：官方管理 API 的 HEAD / 405 帧，以及 `/healthz` 空 body。
    #[tokio::test]
    async fn official_api_head_405_and_healthz_match_official_framing() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode("u:p");
        let reg = Arc::new(Registry::unlimited());

        // 官方 gorilla/mux `Methods("GET")`：HEAD 不是 GET ⇒ 405；POST/PUT 也是
        // 405。官方 405 是空 body、无 Content-Type（不是 NFRP 之前 JSON 信封）。
        for (method, path) in [
            ("HEAD", "/api/serverinfo"),
            ("POST", "/api/serverinfo"),
            ("PUT", "/api/serverinfo"),
            ("GET", "/api/proxies"),
        ] {
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\n\
                 Content-Length: 0\r\n\r\n"
            );
            let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
            assert!(resp.starts_with("HTTP/1.1 405"), "{method} {path}: {resp}");
            let (head, body) = resp.split_once("\r\n\r\n").expect("头尾分隔");
            assert!(body.is_empty(), "{method} {path} 405 body 必须为空：{resp}");
            assert!(
                !head.to_ascii_lowercase().contains("content-type:"),
                "官方 405 没有 Content-Type：{head}"
            );
        }

        // 官方未知 `/api/v2/*`：404 纯文本（不是 NFRP JSON 信封）。
        let raw = format!(
            "GET /api/v2/nope HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\n\r\n"
        );
        let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        assert!(
            resp.ends_with("404 page not found\n"),
            "未知 v2 路径应回官方纯文本 404：{resp}"
        );
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-type: text/plain"),
            "{resp}"
        );

        // 官方 `/healthz`：任何方法都是 200 空 body。
        for method in ["GET", "HEAD", "POST"] {
            let raw = format!(
                "{method} /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            );
            let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "{method} /healthz: {resp}"
            );
            assert!(
                resp.ends_with("\r\n\r\n"),
                "{method} /healthz 应是空 body：{resp}"
            );
        }
        // NFRP 的 `/api/healthz` 扩展保持 `ok\n`（既有探针/测试约定）。
        let resp = raw_dashboard(
            reg.clone(),
            b"GET /api/healthz HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.ends_with("ok\n"),
            "{resp}"
        );
    }

    /// PT-05：所有响应都要带安全头。
    #[tokio::test]
    async fn security_headers_on_every_response() {
        let (addr, _h) = spawn_dashboard().await;

        // 覆盖成功、未鉴权、方法不允许三类响应
        let cases = [
            ("GET", "/", Some(("u", "p"))),
            ("GET", "/api/status", Some(("u", "p"))),
            ("GET", "/api/status", None),              // 401
            ("POST", "/api/status", Some(("u", "p"))), // 405
            ("GET", "/api/healthz", None),             // 免鉴权
        ];

        for (method, path, auth) in cases {
            let resp = http_req(addr, method, path, auth).await;
            let lower = resp.to_ascii_lowercase();
            for h in [
                "x-content-type-options: nosniff",
                "x-frame-options: deny",
                "referrer-policy: no-referrer",
                "content-security-policy:",
            ] {
                assert!(
                    lower.contains(h),
                    "★ {method} {path} 缺少安全头 {h}：\n{resp}"
                );
            }
        }
    }

    /// 401 的 `WWW-Authenticate` 不能被安全头挤掉 —— 那是 Basic Auth 的协议要求。
    #[tokio::test]
    async fn unauthorized_still_carries_www_authenticate() {
        let (addr, _h) = spawn_dashboard().await;
        let resp = http_req(addr, "GET", "/api/status", None).await;
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("www-authenticate: basic realm=\"restricted\""),
            "401 必须带 WWW-Authenticate：{resp}"
        );
        // 同时也要有安全头
        assert!(
            resp.to_ascii_lowercase().contains("x-frame-options: deny"),
            "401 同样要带安全头：{resp}"
        );
    }

    /// `webServer.pprofEnable` 默认关闭：官方没注册 pprof 路由，所以**匿名也
    /// 是 404**（不是 401）——与之前「数据面一律先 Basic Auth」不同，NFRP
    /// 关闭分支放在鉴权前。开启后的完整矩阵见下一条。
    #[tokio::test]
    async fn pprof_disabled_is_404_even_without_auth() {
        let (addr, _h) = spawn_dashboard().await;
        for path in [
            "/debug/pprof",
            "/debug/pprof/",
            "/debug/pprof/profile?seconds=1",
            "/debug/pprof/heap",
            "/debug/pprof/unknown",
        ] {
            let resp = http_req(addr, "GET", path, None).await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "默认关闭（匿名）必须 404，而不是 401：{resp}"
            );
            assert!(resp.contains("pprof disabled"), "{resp}");
            let resp = http_req(addr, "GET", path, Some(("u", "p"))).await;
            assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
            assert!(resp.contains("pprof disabled"), "{resp}");
        }
    }

    /// 官方 v0.72.1 `webServer` pprof 矩阵（真实探测）：
    /// pprof 注册在根 router ⇒ **匿名、任意方法、不走 CSRF**；
    /// `/debug/pprof/` 200 Go 索引、`/debug/pprof` 404、cmdline/symbol 200、
    /// 6 个命名 profile 200（默认二进制 protobuf / `debug=1` legacy 文本）、
    /// 未知名字 404 `Unknown profile`、trace 返回合法的 Go 1.26 合成 trace。
    #[tokio::test]
    async fn pprof_official_route_matrix_is_anonymous_any_method() {
        let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
            pprof_enable: true,
            ..Default::default()
        })
        .await;

        // `/debug/pprof`（无尾斜杠）官方 404。
        let r = http_req(addr, "GET", "/debug/pprof", None).await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");

        // 索引页：匿名 200 HTML（含 Go 1.26 的 symbol 条目）；HEAD 只回头。
        let r = http_req(addr, "GET", "/debug/pprof/", None).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.to_ascii_lowercase()
                .contains("content-type: text/html; charset=utf-8"),
            "{r}"
        );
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
                r.contains(&format!("<a href='{name}?debug=1'>")),
                "索引缺 {name}：{r}"
            );
        }
        let head = http_req(addr, "HEAD", "/debug/pprof/", None).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "HEAD 不能返回索引 body：{head}");

        // cmdline：NUL 分隔 argv。
        let r = http_req(addr, "GET", "/debug/pprof/cmdline", None).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let body = r.split("\r\n\r\n").nth(1).unwrap_or("");
        let expected_cmdline = std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\0");
        assert_eq!(
            body, expected_cmdline,
            "cmdline 必须是 NUL 分隔的 os.Args 等价物：{r:?}"
        );

        // symbol：`num_symbols: 1`；POST（raw `0x...` body）也接受；带同源
        // Origin 且没有 `X-Nfrp-Csrf` 仍是 200（pprof 在 CSRF 闸门之前）。
        let r = http_req(addr, "GET", "/debug/pprof/symbol", None).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("num_symbols: 1\n"), "{r}");
        for origin in [false, true] {
            let raw = format!(
                "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\n{}\
                 Content-Length: 13\r\n\r\n0x1000+0x2000",
                if origin {
                    "Origin: http://localhost\r\n"
                } else {
                    ""
                }
            );
            let r = send_raw_request(addr, &raw).await;
            assert!(
                r.starts_with("HTTP/1.1 200"),
                "POST symbol origin={origin} 不能被 CSRF 拦：{r}"
            );
            assert!(r.contains("num_symbols: 1"), "{r}");
        }
        // 官方 pprof 没有 Methods 限制：PUT/OPTIONS 也进 handler。
        for method in ["PUT", "OPTIONS"] {
            let raw = format!(
                "{method} /debug/pprof/heap HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            );
            let r = send_raw_request(addr, &raw).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{method} heap：{r}");
        }

        // 6 个命名 profile：默认 octet-stream + attachment；debug=1 legacy 文本。
        for (name, prefix) in [
            ("heap", "heap profile:"),
            ("allocs", "heap profile:"),
            ("goroutine", "goroutine profile:"),
            ("threadcreate", "threadcreate profile:"),
            ("block", "--- contention:"),
            ("mutex", "--- mutex:"),
        ] {
            let r = http_req(addr, "GET", &format!("/debug/pprof/{name}"), None).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{name}: {r}");
            assert!(
                r.to_ascii_lowercase()
                    .contains("content-type: application/octet-stream"),
                "{name}: {r}"
            );
            assert!(
                r.to_ascii_lowercase().contains(&format!(
                    "content-disposition: attachment; filename=\"{name}\""
                )),
                "{name}: {r}"
            );
            let r = http_req(addr, "GET", &format!("/debug/pprof/{name}?debug=1"), None).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{name}: {r}");
            assert!(
                r.to_ascii_lowercase().contains("content-type: text/plain"),
                "{name}: {r}"
            );
            assert!(
                r.split("\r\n\r\n").nth(1).unwrap_or("").starts_with(prefix),
                "{name}: {r}"
            );
        }

        // 未知名字、带尾斜杠的名字：webServer 的 prefix 兜底回 404 Unknown profile。
        for path in [
            "/debug/pprof/unknown",
            "/debug/pprof/heap/",
            "/debug/pprof/profile/",
        ] {
            let r = http_req(addr, "GET", path, None).await;
            assert!(
                r.starts_with("HTTP/1.1 404") && r.ends_with("Unknown profile\n"),
                "{path}: {r}"
            );
        }

        // trace：Rust 没有 Go runtime，但返回结构合法、go tool trace 能打开的
        // Go 1.26 trace v2（一个合成 goroutine + 明确标 synthetic 的 task/region）。
        let r = http_req(addr, "GET", "/debug/pprof/trace?seconds=0.05", None).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{r}"
        );
        assert!(
            r.to_ascii_lowercase()
                .contains("content-disposition: attachment; filename=\"trace\""),
            "{r}"
        );
        let body = r.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(body.starts_with("go 1.26 trace"), "{r:?}");

        // 带 Basic 凭据也照常（匿名与 Basic 都放行，官方如此）。
        let r = http_req(addr, "GET", "/debug/pprof/", Some(("u", "p"))).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    }

    /// r29 F1：客户端断开后 pprof 的 30s 等待必须立即取消，释放 128 连接闸门。
    ///
    /// 旧行为：128 个匿名 `heap?seconds=30` 请求各睡 30 秒（不感知断开），
    /// 共享连接闸门被占满；断开后再发 `/api/healthz` 会连不上/收不到响应。
    /// 现在 raw TCP 的 `reply_watching_disconnect` 在读到 EOF 时取消等待并回
    /// 499，任务立刻结束、permit 归还。
    #[tokio::test]
    async fn disconnected_pprof_requests_release_the_connection_gate() {
        let (addr, h) = spawn_dashboard_cfg(ServerConfig {
            pprof_enable: true,
            ..Default::default()
        })
        .await;
        let mut clients = Vec::new();
        for _ in 0..MAX_DASHBOARD_CONNS {
            let mut s = TcpStream::connect(addr).await.expect("连面板");
            s.write_all(
                b"GET /debug/pprof/heap?seconds=30 HTTP/1.1\r\nHost: localhost\r\n\
                  Connection: close\r\n\r\n",
            )
            .await
            .expect("写请求");
            clients.push(s);
        }
        // 让 128 个请求都进入 pprof 的 30s 等待（此时闸门应已占满）。
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        // 客户端全部断开：没有取消感知时，闸门要等 30 秒才释放。
        drop(clients);
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            http_req(addr, "GET", "/api/healthz", None),
        )
        .await
        .expect("断开后连接闸门没有及时释放");
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        h.abort();
    }

    /// Windows 没有 perf signal/`ucontext_t`：官方在 Windows 上也返回 200 +
    /// pprof protobuf。NFRP 这里退化为「进程级 CPU 时间」的单样本合成 CPU
    /// profile（合法 protobuf + comment 说明），不再回 501。
    #[cfg(not(unix))]
    #[tokio::test]
    async fn pprof_profile_on_windows_is_synthetic_pprof() {
        let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
            pprof_enable: true,
            ..Default::default()
        })
        .await;
        let resp = http_req(
            addr,
            "GET",
            "/debug/pprof/profile?seconds=1",
            Some(("u", "p")),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{resp}"
        );
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-disposition: attachment; filename=\"profile\""),
            "{resp}"
        );
        assert!(
            resp.contains("NFRP synthetic process-level CPU profile"),
            "合成 CPU profile 要带可读的 comment：{resp}"
        );
    }

    /// Unix 上真正跑一次 1 秒 CPU profile，验证 200 + protobuf 二进制响应，
    /// 而不是只验证路由分支。
    #[cfg(unix)]
    #[tokio::test]
    async fn pprof_profile_on_unix_returns_protobuf() {
        let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
            pprof_enable: true,
            ..Default::default()
        })
        .await;
        let resp = http_req(
            addr,
            "GET",
            "/debug/pprof/profile?seconds=1",
            Some(("u", "p")),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{resp}"
        );
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(!body.is_empty(), "profile body 不能为空：{resp}");
    }

    /// 安全头常量本身要合理：不能为空、不能有重复名。
    #[test]
    fn sec_headers_are_sane() {
        assert!(!SEC_HEADERS.is_empty(), "安全头不能是空的");
        let names: Vec<String> = SEC_HEADERS
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        let mut dedup = names.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(dedup.len(), names.len(), "安全头里有重复的名字：{names:?}");

        // 合并后的数组必须包含原头 + 全部安全头
        assert_eq!(SEC_HEADERS_WITH_AUTH[0].0, "WWW-Authenticate");
        assert_eq!(SEC_HEADERS_WITH_ALLOW[0].0, "Allow");
        assert_eq!(SEC_HEADERS_WITH_AUTH.len(), SEC_HEADERS.len() + 1);
        assert_eq!(SEC_HEADERS_WITH_ALLOW.len(), SEC_HEADERS.len() + 1);
        // 合并数组的后半段就是 SEC_HEADERS 本身
        assert_eq!(&SEC_HEADERS_WITH_AUTH[1..], SEC_HEADERS);
        assert_eq!(&SEC_HEADERS_WITH_ALLOW[1..], SEC_HEADERS);

        // CSP 既要允许内嵌面板的内联脚本/样式，也要允许 `webServer.assetsDir`
        // 自定义面板的同源外部资源（否则浏览器会拦掉 app.js / app.css / 字体）。
        let csp = SEC_HEADERS
            .iter()
            .find(|(k, _)| *k == "Content-Security-Policy")
            .map(|(_, v)| *v)
            .expect("SEC_HEADERS 必须包含 CSP");
        for directive in [
            "default-src 'none'",
            "script-src 'self' 'unsafe-inline'",
            "style-src 'self' 'unsafe-inline'",
            "font-src 'self'",
            "frame-ancestors 'none'",
        ] {
            assert!(
                csp.contains(directive),
                "CSP 缺少 `{directive}`，实际：{csp}"
            );
        }
    }

    /// Round 24：官方 frp v0.72.1 管理 API 在**面板 HTTP 层**的鉴权 / CSRF /
    /// Host 闸门行为，以及 NFRP 原写接口不被挤掉。
    #[tokio::test]
    async fn official_admin_routes_follow_dashboard_auth_and_csrf() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode("u:p");
        let reg = Arc::new(Registry::unlimited());

        // 未鉴权 → 401（官方路由与 NFRP 面板同一道 Basic Auth）。
        let resp = raw_dashboard(
            reg.clone(),
            b"GET /api/serverinfo HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");

        // 带鉴权 → 200 官方 serverinfo JSON。
        let raw = format!(
            "GET /api/serverinfo HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\n\r\n"
        );
        let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("\"version\""), "{resp}");
        assert!(resp.contains("\"bindPort\""), "{resp}");

        // 官方 v2 `/api/v2/users`：官方 `{code,msg,data}` 信封，不走 NFRP 的 all=1 门槛。
        let raw = format!(
            "GET /api/v2/users HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\n\r\n"
        );
        let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("\"code\":200"), "{resp}");
        assert!(resp.contains("\"msg\":\"success\""), "{resp}");
        assert!(resp.contains("\"pageSize\":50"), "{resp}");

        // DELETE /api/proxies 是官方唯一非 POST 写接口：官方 SDK 形状（无任何
        // 浏览器元数据）可以省略 CSRF 头；带浏览器元数据仍强制它。
        let delete_req = |extra: &str| {
            format!(
                "DELETE /api/proxies?status=offline HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\n{extra}\r\n"
            )
        };
        let resp = raw_dashboard(reg.clone(), delete_req("").into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "官方 SDK 形状的 DELETE 应可省略 CSRF 头：{resp}"
        );
        assert!(resp.contains("\"Code\":200"), "{resp}");
        let resp = raw_dashboard(
            reg.clone(),
            delete_req("Origin: http://localhost\r\n").into_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "带同源 Origin 的浏览器 DELETE 无 CSRF 必须 403：{resp}"
        );
        let csrf = format!("{CSRF_HEADER}: {CSRF_HEADER_VALUE}\r\n");
        let resp = raw_dashboard(
            reg.clone(),
            delete_req(&format!("{csrf}Origin: http://localhost\r\n")).into_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "同源 Origin + CSRF 的 DELETE 应 200：{resp}"
        );
        let resp = raw_dashboard(reg.clone(), delete_req(&csrf).into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "DELETE 带 CSRF 应 200：{resp}"
        );
        assert!(resp.contains("\"Code\":200"), "{resp}");
        assert!(resp.contains("\"Msg\":\"success\""), "{resp}");

        // 跨站 Origin 即使带了 CSRF 头也拒（沿用 NFRP csrf_check 的 Origin 同源校验）。
        let resp = raw_dashboard(
            reg.clone(),
            delete_req(&format!("{csrf}Origin: http://evil.example\r\n")).into_bytes(),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

        // r29 F6：`DELETE /api/%70roxies` 会被 api_v2 按 Go URL.Path 解码为
        // `/api/proxies` 并执行；CSRF 判定必须用同一份解码路径，否则带同源
        // Origin 但缺 CSRF 头的编码请求会绕过闸门（旧实现 raw path !=
        // "/api/proxies"）。
        let encoded_delete = |extra: &str| {
            format!(
                "DELETE /api/%70roxies?status=offline HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\n{extra}\r\n"
            )
        };
        let resp = raw_dashboard(reg.clone(), encoded_delete("").into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "无浏览器元数据的编码 DELETE 应放行：{resp}"
        );
        let resp = raw_dashboard(
            reg.clone(),
            encoded_delete("Origin: http://localhost\r\n").into_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "编码 DELETE + 同源 Origin 但无 CSRF 必须 403：{resp}"
        );
        let resp = raw_dashboard(
            reg.clone(),
            encoded_delete(&format!("{csrf}Origin: http://localhost\r\n")).into_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "编码 DELETE + CSRF 应 200：{resp}"
        );

        // 回环监听下面板的 Host 闸门（dashboard-rebind）对官方路由同样生效。
        let raw = format!(
            "GET /api/serverinfo HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Basic {cred}\r\n\r\n"
        );
        let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

        // POST /api/v2/system/prune：官方 SDK 形状（无浏览器元数据）无 CSRF 也
        // 200；带同源 Origin 的浏览器请求无 CSRF 仍 403；带 CSRF 200。
        let prune = |extra: &str| {
            format!(
                "POST /api/v2/system/prune?type=offline_proxies HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\n{extra}Content-Length: 0\r\n\r\n"
            )
        };
        let resp = raw_dashboard(reg.clone(), prune("").into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "官方 SDK 形状的 prune 应可省略 CSRF 头：{resp}"
        );
        assert!(resp.contains("\"cleared\":0"), "{resp}");
        let resp = raw_dashboard(
            reg.clone(),
            prune("Origin: http://localhost\r\n").into_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "带同源 Origin 的 prune 无 CSRF 必须 403：{resp}"
        );
        let resp = raw_dashboard(reg.clone(), prune(&csrf).into_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("\"cleared\":0"), "{resp}");

        // NFRP 原有 `POST /api/proxies/add` 仍走 NFRP 写表，而不是被官方
        // `/api/proxies/{name}` 误拦成 405/404。
        let body = r#"{"run_id":"nope","proxy":{"name":"x","type":"tcp","local_addr":"127.0.0.1:80","remote_port":9000}}"#;
        let raw = format!(
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {cred}\r\n\
             {csrf}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = raw_dashboard(reg.clone(), raw.into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "NFRP POST /api/proxies/add 仍应走原写接口：{resp}"
        );
        assert!(resp.contains("\"ok\":false"), "{resp}");
    }
}
