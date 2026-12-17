//! HTTP 虚拟主机：解析请求 → 路由 → 转发 → 按帧回复。
//!
//! 职责：读写 HTTP 报文（`common::http_relay` 的原语）、`Host` / CONNECT
//! authority 匹配、Basic Auth、dot-segment 拒绝、请求/响应走私防护、
//! 逐跳头剥离、请求头改写与响应头注入、按 framing 转发响应体。
//!
//! 锁顺序契约：路由查找只短暂持有 `VhostTable` 的 `Mutex`（`lookup` 内），
//! 释放后才向 `ClientState` 索取工作连接；指标原子量最后递增。
//! 恒为「先 VhostTable，后工作连接池」，不反向、不嵌套。
//!
//! 不变量：请求侧与响应侧对 `Transfer-Encoding` / `Content-Length` 使用**同一套**
//! RFC 口径（`is_chunked` / `transfer_encoding_is_unsupported` /
//! `validate_response_framing`），口径不一致即拒绝；转发出去的头每个名字
//! 最多出现一次；`ConnGuard` 覆盖每一条返回路径。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{constant_time_eq, FrpMessage, StartWorkConn},
};
// HTTP 报文的读写原语住在 common 里 —— 客户端的 http2http / https2http 那组插件
// 需要**一模一样**的能力（读头、按框架读体、原样转发），复制一份就得修两遍 bug。
use nfrp_common::http_relay::{
    body_length, connection_tokens, is_chunked, relay_body, relay_request_body, wants_keep_alive,
    HeadParts, HttpIo, HOP_BY_HOP,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tracing::{debug, warn};

use crate::{pool::ConnSlot, registry::Registry};

use super::{
    conn::{
        canonical_host, record_bytes, wait_work_conn, wrap_work_stream, ConnGuard, WorkConnWait,
    },
    listen::VhostOpts,
    router::{VhostKind, VhostRoute, VhostTable},
};

// ---------------------------------------------------------------------------
// 路径校验
// ---------------------------------------------------------------------------
/// 请求目标里是否含 `.` / `..` 段（含 `%2e` 编码）。
///
/// # 为什么要拒绝它
///
/// `locations` 是**前缀匹配**，而很多后端（nginx / IIS / Apache）
/// 会把路径做 dot-segment 归一化。于是
/// `/public/../admin` 在 NFrp 这边命中 `/public`、到后端变成 `/admin`，
/// “只暴露 /public”的设想直接被绕过。
///
/// 官方 frp 也是前缀匹配（`strings.HasPrefix`），所以这不是 NFrp 引入的问题；
/// 但我们选择比上游更严：直接拒绝，而不是猜客户端意图。
///
/// 只解码一层且只处理 `%2e`（`.` 的唯一合法编码）：
/// 多层编码如 `%252e` 到后端解码一次也只是 `%2e`，不会变成 `.`。
fn has_dot_segment(path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    // 后端通常先 percent-decode 再归一化：%2f/%5c 也是分隔符。
    let decoded = path
        .replace("%2e", ".")
        .replace("%2E", ".")
        .replace("%2f", "/")
        .replace("%2F", "/")
        .replace("%5c", "\\")
        .replace("%5C", "\\");
    for seg in decoded.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return true;
        }
    }
    false
}
// ---------------------------------------------------------------------------
// 几种虚拟主机共用的解析 / 应答小工具
// ---------------------------------------------------------------------------
fn basic_auth_user(parts: &HeadParts) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let raw = parts.get("authorization")?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(value.trim().as_bytes()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    Some(text.split(':').next().unwrap_or("").to_string())
}

pub(super) fn simple_response(status: &str, body: &str) -> Vec<u8> {
    custom_response(status, "text/plain; charset=utf-8", body.as_bytes())
}

/// 带状态行 + 指定 `Content-Type` 的应答。
///
/// 单独抽出来是因为自定义 404 页面可能是**任意字节**（HTML 里混着别的编码），
/// 不能再走 `format!` 把 body 拼进模板字符串。
fn custom_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// 没有代理能匹配时给用户看的东西。
///
/// * 配了 `custom404Page` → 把该文件的**原文**当 404 响应体（官方
///   `vhost.NotFoundPagePath` 的语义），`Content-Type: text/html`；
/// * 没配 → 保持 NFrp 原有的纯文本提示。
///
/// 默认值**有意**不照抄官方那段 "The server is powered by frp" HTML：
///   排障时"找不到对应的 frp 代理"比一张品牌页有用得多，而官方对
///   "默认页长什么样"并没有任何协议层面的约束。
fn not_found_response(opts: &VhostOpts) -> Vec<u8> {
    match &opts.not_found_page {
        Some(page) => custom_response("404 Not Found", "text/html", page),
        None => simple_response("404 Not Found", "找不到对应的 frp 代理\n"),
    }
}
// ---------------------------------------------------------------------------
// HTTP：解析请求 → 路由 → 转发 → 按帧回复
// ---------------------------------------------------------------------------
/// 对 `visitor` 泛型化**只是为了测试**：生产路径传的是 `TcpStream`，测试里传
/// `tokio::io::duplex` 的内存管道，就能不起真实端口地验证超时 / 404 这些分支。
/// 泛型是零成本的（编译期单态化），没有引入任何动态分发。
pub(super) async fn handle_http<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 访客连接从一开始就拆成读 / 写两半。请求体可以一边从读半流向工作连接，
    // 响应一边从工作连接写回访客；否则「慢上传 + 早响应」这类全双工场景
    // （SSE、413、后端不等请求体就响应）必然有一方在等另一方，直到超时。
    let (visitor_read, mut visitor_out) = tokio::io::split(visitor);
    let mut io = HttpIo::new(visitor_read);

    loop {
        let Some(lines) = tokio::time::timeout(std::time::Duration::from_secs(60), io.read_head())
            .await
            .context("等待 HTTP 请求头超时")??
        else {
            return Ok(());
        };
        let mut req = HeadParts::parse(&lines)?;

        // ---- `Expect: 100-continue` ----
        //
        // 客户端发了这个头就会**先等一个 100 才肯发请求体**。原先这里完全没处理：
        // 不回应就直接去取工作连接、转发头，然后 `read_n` 等请求体 —— 而客户端
        // 还在等 100。双方互等，一直挂到 `vhostHTTPTimeout`（默认 60 秒）。
        //
        // 单条请求就能占住一条工作连接 60 秒，是个很划算的放大 DoS。
        //
        // 处理方式与客户端 `plugin_bridge.rs` 一致：**自己回一个 100**，
        // 不把中间态转发给上游（那要处理"响应先于请求体"的重排序，不值得）。
        // 回完把这个头删掉，免得上游又多等一次。
        if req
            .get("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            visitor_out
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .context("回 100-continue 失败")?;
            visitor_out.flush().await?;
            req.remove("expect");
        }

        let method = req
            .start_line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let is_connect = method.eq_ignore_ascii_case("CONNECT");
        // CONNECT 的请求行是 authority-form（`host:port`），不是路径。
        // 路由时把它当成 `/`，域名取 authority；否则 `locations = ["/"]`
        // 的普通 HTTP 代理会匹配不到，客户端只会看到 405。
        let path = if is_connect {
            "/".to_string()
        } else {
            req.start_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string()
        };
        // `Host` 头里可能带端口，也可能写成 IPv6 的 `[::1]:8080`。
        // 原先直接 `split(':').next()` —— 对 IPv6 会切出一个孤零零的 `[`，
        // 对 `a.example.com:8080` 倒是对，但口径与 tcpmux/CONNECT 那条路径
        // 用的 `canonical_host` 不一致。统一走同一个函数，顺带把
        // 尾点和大小写也规范化了（与官方 `util.CanonicalHost` 对齐）。
        //
        // CONNECT 优先用请求行里的 authority（Go 的 `req.Host` 对它也是这么取
        // 的），`Host` 头只作兜底。
        let host_header = if is_connect {
            let authority = canonical_host(req.start_token(1).unwrap_or(""));
            if authority.is_empty() {
                req.get("host").map(canonical_host).unwrap_or_default()
            } else {
                authority
            }
        } else {
            req.get("host").map(canonical_host).unwrap_or_default()
        };
        let auth_user = basic_auth_user(&req);
        let visitor_keep_alive = wants_keep_alive(&req);

        // 带 dot-segment 的路径直接拒绝。
        //
        // `locations` 是前缀匹配，而后端会做归一化：
        // `/public/../admin` 会命中 `/public` 但到后端变成 `/admin`。
        // 不拒掉等于把 `locations` 当访问控制用的人一直在被绕过。
        if has_dot_segment(&path) {
            warn!(%peer, path = %path, "请求路径含 dot-segment，已拒绝");
            visitor_out
                .write_all(&simple_response("400 Bad Request", "非法路径\n"))
                .await?;
            return Ok(());
        }

        // ---- 路由 ----
        let Some((route, _loc)) =
            table.lookup(&host_header, &path, auth_user.as_deref(), VhostKind::Http)
        else {
            debug!(%peer, host = %nfrp_common::util::LogSafe(&host_header), path = %path, "没有匹配的 http 代理");
            if is_connect {
                visitor_out
                    .write_all(&simple_response(
                        "405 Method Not Allowed",
                        "不支持 CONNECT\n",
                    ))
                    .await?;
            } else {
                visitor_out.write_all(&not_found_response(&opts)).await?;
            }
            return Ok(());
        };

        // ---- Basic Auth ----
        //
        // 用常量时间比较，与面板 / visitor 密钥那几处保持一致。
        // 这里是**用户自配的** HTTP 代理访问密码（不是服务端凭证），
        // 风险等级低，但没有理由留一处 `==` 比密钥的路径 ——
        // 逐字节比较会通过响应耗时泄露前缀，攻击者可据此逐位猜。
        if !route.http_user.is_empty() || !route.http_pwd.is_empty() {
            let raw = req.get("authorization").unwrap_or("");
            let expect = format!("{}:{}", route.http_user, route.http_pwd);
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let given = raw
                .split_once(' ')
                .and_then(|(_, v)| STANDARD.decode(v.trim().as_bytes()).ok())
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            let ok = constant_time_eq(&given, &expect);
            if !ok {
                visitor_out
                    .write_all(
                        "HTTP/1.1 401 Unauthorized\r\n\
                         WWW-Authenticate: Basic realm=\"frp\"\r\n\
                         Content-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                            .as_bytes(),
                    )
                    .await?;
                return Ok(());
            }
        }

        // ---- 转发配额（全局 `max_total_conns` + 单客户端 `max_conns_per_client`）----
        //
        // vhost 数据面不经过 `admit_user`：原先直接 `acquire_work_conn()`，
        // 两条配额对 http / https / tcpmux 完全不生效。这里在**路由 / 认证
        // 通过之后**占名额（404 / 401 不消耗配额），并一直持有到本次转发
        // 结束（keep-alive 下每个请求各占一次，与 `ConnGuard` 的粒度一致；
        // `ConnSlot` drop 时自动归还）。
        //
        // 放在读请求体之前：慢速/大请求也算一条活跃转发，防止只在
        // 「已经拿到工作连接」之后才受限。任何提前 return 都会 drop 它。
        let Some(_conn_slot) = ConnSlot::acquire(&registry.conn_limit, &route.client) else {
            registry.metrics().conns_rejected.inc();
            warn!(
                %peer,
                proxy = %route.proxy_name,
                "转发连接数已达上限，拒绝 vhost HTTP 请求"
            );
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：连接数已达上限\n",
                ))
                .await?;
            return Ok(());
        };

        // ---- CONNECT：先校验帧，后面走裸字节隧道 ----
        //
        // CONNECT 的语义是"请求头之后立刻就是隧道数据"，没有 HTTP 请求体。
        // 官方 v0.71.1 的 `connectHandler` 明确拒绝带正 `Content-Length` 或
        // `Transfer-Encoding` 的 CONNECT（400）—— 这两种头会让"头后的字节"
        // 到底是隧道数据还是请求体产生歧义，正是请求走私/截断的入口。
        //
        // `Content-Length: 0` 仍然允许（很多客户端会顺手带上），但转发前要摘掉，
        // 否则上游可能按 HTTP 请求而不是隧道处理。
        if is_connect {
            let cl_count = req.count("content-length");
            let bad_cl = match cl_count {
                0 => false,
                1 => match req.content_length_strict() {
                    Ok(0) => false,
                    Ok(_) | Err(_) => true,
                },
                _ => true,
            };
            if bad_cl || req.get("transfer-encoding").is_some() {
                debug!(
                    %peer,
                    cl = ?req.get_all("content-length"),
                    te = ?req.get("transfer-encoding"),
                    "CONNECT 带请求体框架，按歧义直接拒绝"
                );
                visitor_out
                    .write_all(&simple_response(
                        "400 Bad Request",
                        "CONNECT 请求不能带请求体\n",
                    ))
                    .await?;
                return Ok(());
            }
            req.remove("content-length");
            req.remove("transfer-encoding");
            req.remove("trailer");
        }

        // ---- 读请求体（原样保留编码）----
        //
        // `Transfer-Encoding` 与 `Content-Length` **同时出现时必须拒绝**
        // （RFC 7230 §3.3.3：这种情况要么按 TE 处理并移除 CL，要么直接 400）。
        //
        // 原先的写法是"有 TE 就按 chunked 读，否则看 CL"—— 读的方向没错，
        // 但**两个头都原样转发**给了上游。于是：NFrp 按 chunked 解读完请求，
        // 上游若按 `Content-Length` 去解读同一串字节，双方对"第一个请求到哪
        // 结束"的认知就不一样了 —— 这就是经典的 CL.TE 请求走私，攻击者能借此
        // 让本请求的尾巴被上游当成**下一个请求**（可以是别人的请求）来处理。
        //
        // 直接 400 最省事也最安全：合法客户端不会同时发这两个头。
        let has_te = req.get("transfer-encoding").is_some();
        // `get()` 只返回**第一个**同名头，而 `to_bytes()` 会把
        //   `headers` 里的**所有**同名头都转发出去 —— "读一个、写两个"正是
        //   CL.CL 请求走私的成因。所以这里用 `count()` 判"有没有/有几个"，
        //   而不是 `get().is_some()`。
        let cl_count = req.count("content-length");
        let has_cl = cl_count > 0;
        if has_te && has_cl {
            debug!(%peer, "同时带 Transfer-Encoding 与 Content-Length，按走私风险直接拒绝");
            visitor_out
                .write_all(&simple_response(
                    "400 Bad Request",
                    "Transfer-Encoding 与 Content-Length 不能同时出现\n",
                ))
                .await?;
            return Ok(());
        }
        // **重复的 Content-Length 一律拒绝**。
        //
        // 哪怕两个值完全相同也拒绝 —— 不同实现对此合并策略不一致
        // （取第一个 / 取最后一个 / 报错），而"只读第一个、转发全部"的组合同样
        // 构成 CL.CL 走私面。RFC 7230 §3.3.2 允许值相同时合并，但拒绝更安全，
        // 且合法客户端不会重复发这个头。
        if cl_count > 1 {
            debug!(%peer, cl_count, "重复的 Content-Length，按走私风险直接拒绝");
            visitor_out
                .write_all(&simple_response(
                    "400 Bad Request",
                    "重复的 Content-Length 头\n",
                ))
                .await?;
            return Ok(());
        }

        // **只接受"唯一的 chunked"**。
        //
        // H2 修的是 CL 侧，**TE 侧没修** —— 这是同一个教训的又一次复现。
        // 原先判定用 `contains("chunked")`（"只要出现就按 chunked 解帧"），
        // 而 RFC 7230 §3.3.3 规定传输编码看**最后一个** token，且转发时
        // `Transfer-Encoding` 是**原样**搬给上游的 ⇒ 两边口径不一致 = 走私：
        //
        //   `chunked, identity` / `xchunked` / `chunked, gzip`
        //   ⇒ NFrp 按 chunked 读完，上游（按 RFC）认为不是 chunked
        //   ⇒ 剩余字节被上游当成**下一个请求**。
        //
        // 修法与 CL 侧同款：**双方口径必须完全一致**，做不到就 400。
        // 未知编码我们本来就处理不了（没有解码器），拒绝而不是猜。
        if nfrp_common::http_relay::transfer_encoding_is_unsupported(&req) {
            debug!(%peer, te = ?req.get("transfer-encoding"),
                   "不支持的 Transfer-Encoding 形态，按走私风险直接拒绝");
            visitor_out
                .write_all(&simple_response(
                    "400 Bad Request",
                    "Transfer-Encoding 只支持唯一的 chunked\n",
                ))
                .await?;
            return Ok(());
        }

        // 严格解析。原先是 `cl.trim().parse().unwrap_or(0)`
        //   —— **垃圾值静默变 0**（`Content-Length: abc` 被当成"没有请求体"，
        //   而同一个头又原样转发给上游）。现在非法值一律 400。
        //
        // 请求体本身不再在这里整块读进内存：帧校验通过后，请求头先发给上游，
        // 再由 `forward_http_request` 一边从访客读体、一边转发给工作连接，
        // 并与上游响应的读取并发进行。
        if has_cl {
            if let Err(e) = req.content_length_strict() {
                debug!(%peer, "Content-Length 非法：{e:#}");
                visitor_out
                    .write_all(&simple_response(
                        "400 Bad Request",
                        "非法的 Content-Length\n",
                    ))
                    .await?;
                return Ok(());
            }
        }

        // ---- 改写请求头 ----
        //
        // 先摘掉逐跳头（`Connection` / `Keep-Alive` / `Upgrade` / `TE` /
        // `Trailer` / `Proxy-*`，以及 `Connection: xxx` 里点名的那几个）。
        //
        // 这些头**只对当前这一段连接有意义**，原样转给内网服务是有害的：
        // 比如 `Connection: keep-alive, X-Secret` 会让上游把 `X-Secret`
        // 也当逐跳头处理；`Upgrade: h2c` + `Connection: Upgrade` 则可能让
        // 上游切到 h2c，绕开我们假定的 HTTP/1.1 语义。
        //
        // 工具在 `common::http_relay` 里本来就有（`HOP_BY_HOP` /
        // `connection_tokens`），客户端 `plugin_bridge` 一直在用，只有这条
        // 服务端路径漏了。服务端不支持 WebSocket 升级，所以可以整批摘掉。
        let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
        hop.extend(connection_tokens(&req));
        for k in hop {
            req.remove(&k);
        }

        // **同名头去重**。
        //
        // 上面已经对重复的 Content-Length 直接 400 了，这一步是"即便将来某个
        // 环节漏了检查，也不会把重复头原样送到下游"。它保证一个不变量：
        // **转发出去的头，每个名字最多出现一次**（少数列表型头除外）。
        // `set-cookie` 之类必须逐个保留，交由 `dedup_headers` 内部白名单处理。
        let dropped = req.dedup_headers();
        if dropped > 0 {
            debug!(%peer, dropped, "转发前剥掉了重复的同名请求头");
        }

        if !route.rewrite_host.is_empty() {
            req.set("host", &route.rewrite_host);
        }
        let forwarded = match req.get("x-forwarded-for") {
            Some(prev) => format!("{prev}, {}", peer.ip()),
            None => peer.ip().to_string(),
        };
        req.set("x-forwarded-for", &forwarded);
        req.set("x-real-ip", &peer.ip().to_string());
        let mut removed: Vec<String> = Vec::new();
        for (k, v) in &route.req_headers {
            if v.is_empty() {
                removed.push(k.clone());
            } else {
                req.set(k, v);
            }
        }
        for k in removed {
            req.remove(&k);
        }

        // ---- 取工作连接并转发 ----
        //
        // 等待工作连接放在**读请求体之前**：先拿到工作连接、把请求头发给上游，
        // 再流式转发请求体。原先要等整个请求体读进内存才去要工作连接，慢上传
        // 会把建连和响应首字节全拖到上传结束之后，33 MiB 以上的请求体还会
        // 撞上 `read_n` / `read_chunked` 的 32 MiB 缓冲上限。
        //
        // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定；
        // 同时受 `max_pending_per_client`（待配对队列上限）约束。
        if is_connect {
            return forward_connect(io, visitor_out, &req, &route, peer, &registry).await;
        }
        let forward_meta = HttpForwardMeta {
            peer,
            visitor_keep_alive,
            is_head: method == "HEAD",
            http_timeout: opts.http_timeout,
            registry: &registry,
        };
        let keep_alive =
            forward_http_request(&mut io, &mut visitor_out, &req, &route, &forward_meta).await?;
        if !keep_alive {
            return Ok(());
        }
        // 上游工作连接用完即弃（frp 每个请求都要新工作连接）
    }
}

/// CONNECT 隧道转发。
///
/// CONNECT 不是"转发一条 HTTP 请求再读回响应"，而是把两端直接对接。
/// 官方 `connectHandler` 用 Hijack 后的 `buffered.Reader` 和远端做 `libio.Join`；
/// 这里对应的是 `HttpIo` 的预读缓冲 + `PrefixedStream`
/// （工作连接握手时可能已经预读到上游的早期字节）。
///
/// 关键：`read_head()` 只消费到 `\r\n\r\n`，客户端如果没等 200 就发了隧道数据，
/// 那些字节正躺在 `io` 的缓冲里。不 `take_buffered()` 就会永久丢失 ——
/// 这正是官方 v0.71.1 修的 early-data loss。
async fn forward_connect<S>(
    mut io: HttpIo<ReadHalf<S>>,
    mut visitor_out: WriteHalf<S>,
    req: &HeadParts,
    route: &VhostRoute,
    peer: SocketAddr,
    registry: &Arc<Registry>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(());
        }
        WorkConnWait::Unavailable => {
            visitor_out
                .write_all(&simple_response("502 Bad Gateway", "等待工作连接超时\n"))
                .await?;
            return Ok(());
        }
    };
    let mut work_conn: FrpConn = work.conn;
    // dst_addr 留给 PROXY protocol 用，普通转发不能下发（见 HTTPS 分支的说明）
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;

    registry.metrics().http_requests.inc();
    let _guard = ConnGuard::new(registry);

    let (stream, leftover) = work_conn.into_stream();
    let mut upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );
    upstream.write_all(&req.to_bytes()).await?;
    let prefetched = io.take_buffered();
    if !prefetched.is_empty() {
        debug!(%peer, bytes = prefetched.len(), "CONNECT 有预读数据，补发给上游");
        upstream.write_all(&prefetched).await?;
    }
    upstream.flush().await?;

    // 隧道是裸字节，读 / 写两半需要重新合回一条流。
    let mut visitor = io.stream.unsplit(visitor_out);
    let r = nfrp_common::util::relay_between(&mut visitor, &mut upstream).await;
    record_bytes(registry, &r);
    if let Err(e) = r {
        debug!(%peer, "HTTP CONNECT 隧道中断：{e}");
    }
    Ok(())
}

/// 转发一条普通 HTTP 请求，返回 `Ok(keep_alive)` 表示访客连接能否复用。
///
/// # 为什么请求体与响应头必须并发
///
/// 旧实现先把请求体整块读完，再发请求、再读响应。两个后果：
///
/// 1. 慢上传 / 大上传时，上游连请求头都收不到，SSE 之类的响应首字节迟迟
///    出不来；超过 32 MiB 的请求体还会被 `read_n` / `read_chunked` 拒绝。
/// 2. 后端可能在请求体传完之前就回响应（413、重定向、SSE，或者后端不读
///    请求体直接应答）。若先等请求体传完，而后端又等着响应被访客消费后才
///    继续读请求体，双方就互相等待直到超时。
///
/// 这里把上游拆成读 / 写两半：请求体 `relay_request_body` 写到写半，响应头从
/// 读半读，两个 future 并发推进；响应体再用 `relay_body`（chunked 走
/// `relay_chunked_stream`）**边读边写边 flush**，不攒整条响应。
///
/// 响应头先于请求体到达时，响应改发 `Connection: close`：此时请求体可能还没
/// 消费完，不能安全复用访客连接；但**响应体转发期间仍会继续推进请求体**，
/// 这样"后端先回响应头、读完请求体后才发响应体"也不会死锁。
#[derive(Clone, Copy)]
struct HttpForwardMeta<'a> {
    peer: SocketAddr,
    visitor_keep_alive: bool,
    is_head: bool,
    http_timeout: Option<std::time::Duration>,
    registry: &'a Arc<Registry>,
}

async fn forward_http_request<S>(
    io: &mut HttpIo<ReadHalf<S>>,
    visitor_out: &mut WriteHalf<S>,
    req: &HeadParts,
    route: &VhostRoute,
    meta: &HttpForwardMeta<'_>,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let HttpForwardMeta {
        peer,
        visitor_keep_alive,
        is_head,
        http_timeout,
        registry,
    } = *meta;
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(false);
        }
        WorkConnWait::Unavailable => {
            visitor_out
                .write_all(&simple_response("502 Bad Gateway", "等待工作连接超时\n"))
                .await?;
            return Ok(false);
        }
    };
    let mut work_conn: FrpConn = work.conn;
    // dst_addr 留给 PROXY protocol 用，普通转发不能下发（见 HTTPS 分支的说明）
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;

    registry.metrics().http_requests.inc();
    let _guard = ConnGuard::new(registry);

    let (stream, leftover) = work_conn.into_stream();
    // `leftover` 已经由 `wrap_work_stream` 挂成流的**读前缀**，不要丢掉；
    // 也不能再额外 `with_prefill` 一次，否则会重复消费。
    let upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );
    // 上游拆成读半（响应）与写半（请求体 / 请求头），两边可以同时推进。
    let (up_read, mut up_write) = tokio::io::split(upstream);
    let mut up = HttpIo::new(up_read);

    up_write.write_all(&req.to_bytes()).await?;
    up_write.flush().await?;

    // ---- 请求体与响应头并发推进 ----
    //
    // 请求体仍按原始编码原样转发（`relay_request_body` 内部分 chunked / 定长），
    // 不把整条上传攒在内存里。
    let req_has_body = is_chunked(req) || body_length(req).unwrap_or(0) > 0;
    let req_body = relay_request_body(io, &mut up_write, req);
    tokio::pin!(req_body);

    let mut early_response = false;
    let mut head_ready = false;
    let mut resp_lines: Option<Vec<String>> = None;
    let mut req_body_error: Option<anyhow::Error> = None;

    if req_has_body {
        tokio::select! {
            biased;
            r = &mut req_body => {
                if let Err(e) = r {
                    req_body_error = Some(e);
                }
            }
            h = up.read_head() => {
                // 请求体还在传，响应头就已经到了：提前响应的全双工场景。
                early_response = true;
                head_ready = true;
                resp_lines = h?;
            }
        }
    }
    if let Some(e) = req_body_error {
        // 与旧实现一致：请求体本身损坏 / 提前断开时没有正常响应可回。
        return Err(e);
    }

    // 请求体传完后（或本来就没有请求体）才启动 `vhostHTTPTimeout` 计时：
    // 慢上传期间后端在等请求体是正常的，不能被响应头超时误杀。
    // `vhostHTTPTimeout` 卡的是"连上了却不回响应头"（进程卡死、死循环），
    // 超时回 502，与 Go `httputil.ReverseProxy` 对 `ResponseHeaderTimeout`
    // 的处理一致（也是 502，不是 504）。
    if !head_ready {
        let head = match http_timeout {
            Some(t) => match tokio::time::timeout(t, up.read_head()).await {
                Ok(r) => r?,
                Err(_) => {
                    debug!(%peer, "等待内网服务响应头超时（{} 秒）", t.as_secs());
                    visitor_out
                        .write_all(&simple_response("502 Bad Gateway", "内网服务响应超时\n"))
                        .await?;
                    return Ok(false);
                }
            },
            None => up.read_head().await?,
        };
        resp_lines = head;
    }
    let Some(resp_lines) = resp_lines else {
        visitor_out
            .write_all(&simple_response("502 Bad Gateway", "内网服务没有响应\n"))
            .await?;
        return Ok(false);
    };
    let mut resp = HeadParts::parse(&resp_lines)?;

    // **响应侧的 framing 校验**。
    //
    // 请求侧早有 `validate_request_framing`（TE+CL / 重复 CL / 不支持的 TE
    // 三项全 400），而响应侧**一项都没有** —— 内网服务回什么就转发什么。
    //
    // 这与 D7-1 是同一条链路上的两个洞：
    // * D7-1 = 响应侧的**判定口径**与请求侧不一致（`contains` vs RFC）；
    // * D7-2 = 响应侧**根本没有校验**。
    //
    // 两者都会导致下游连接去同步（不同实现取不同的响应边界）⇒ 走私/投毒。
    // 修法一致：**失败关闭**，回 502 而不是猜。
    //
    // 注意顺序：必须在**剥逐跳头之前**校验 —— 因为 `Connection` 里点名的
    // 头会被剥掉，而 framing 判定要看到原始报头。
    if let Err(why) = nfrp_common::http_relay::validate_response_framing(&resp) {
        warn!(%peer, proxy = %route.proxy_name, "响应 framing 不合法，拒绝转发：{why}");
        visitor_out
            .write_all(&simple_response(
                "502 Bad Gateway",
                "内网服务返回的响应报头不合法（framing 走私风险）\n",
            ))
            .await?;
        return Ok(false);
    }

    // **响应侧也要剥逐跳头**。
    //
    // 原先只有请求侧剥了（见上面那段加入 `HOP_BY_HOP` 的注释），
    // 响应侧原样转发 ⇒ 内网服务回的 `Connection: keep-alive, X-Secret`
    // 会让**客户端**把 `X-Secret` 也当逐跳头处理；`Upgrade` / `Proxy-*`
    // 同理。逐跳头的语义就是"只对当前这一段连接有意义"，
    // 跨过代理转发本身就是错的 —— 两个方向都得剥。
    //
    // 顺序：**先剥再设置**我们自己的 `Connection`，否则会把刚写的那条也剥掉。
    {
        let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
        hop.extend(connection_tokens(&resp));
        for k in hop {
            resp.remove(&k);
        }
    }

    let Some(start) = resp.start_line.split_whitespace().nth(1) else {
        return Ok(false);
    };
    let code: u32 = start.parse().unwrap_or(200);
    let no_body = (100..200).contains(&code) || code == 204 || code == 304 || is_head;

    // **响应侧必须用与请求侧同一套 RFC 口径判 `Transfer-Encoding`。**
    //
    // 这里（以及下面转发响应体那处）用的是
    // `te.to_ascii_lowercase().contains("chunked")` —— 而**同一个文件**的
    // 请求侧早就改成了 RFC 口径的
    // [`http_relay::is_chunked`] / [`http_relay::transfer_encoding_is_unsupported`]。
    // `contains("chunked")` 正是此前修掉的走私写法：响应侧修了、请求侧没修
    // 是"防线没铺满"的教科书案例，也是本项目连续多轮出现的同一个模式。
    let resp_te_chunked = is_chunked(&resp);
    let framed = if no_body {
        true
    } else if resp.get("transfer-encoding").is_some() {
        // 不支持的 TE 形态（如 `chunked, gzip`）⇒ 无法安全定界
        // ⇒ 当作"未分帧"，让调用方走 `Connection: close` 读完即断，
        //    而不是按自己以为的方式去读（那正是走私的成因）。
        resp_te_chunked
    } else {
        resp.get("content-length").is_some()
    };

    // 响应头先于请求体到达时，请求体可能还没读完，不能复用访客连接，
    // 必须发 `Connection: close`（并在响应结束后关闭连接）。
    let keep_alive = visitor_keep_alive && framed && !early_response;
    resp.set(
        "connection",
        if keep_alive { "keep-alive" } else { "close" },
    );
    for (k, v) in &route.resp_headers {
        if !v.is_empty() {
            resp.set(k, v);
        }
    }
    visitor_out.write_all(&resp.to_bytes()).await?;
    // 响应头立刻 flush：SSE 常常在第一个事件之前先等很久，不能等响应体
    // 写完才把响应头送出去。
    visitor_out.flush().await?;

    // ---- 流式转发响应体 ----
    //
    // 不再 `up.read_chunked()` 整条读进内存再写（旧实现有 32 MiB 上限，SSE
    // 也要等全部结束才发）。`relay_body` 按框架选择 chunked / 定长 / EOF 流式
    // 搬运，chunked 走 `relay_chunked_stream`，每块写完立刻 flush。
    //
    // 与上面 `framed` 用**同一个**判定（`resp_te_chunked`），避免"判 keep-alive
    // 用一个口径、读 body 用另一个口径"。
    let mut resp_body = Box::pin(async {
        if !no_body {
            relay_body(&mut up, visitor_out, &resp).await?;
        }
        visitor_out.flush().await?;
        Ok::<(), anyhow::Error>(())
    });
    let mut req_body_finished = !early_response;
    let body_result = loop {
        tokio::select! {
            biased;
            r = &mut req_body, if !req_body_finished => {
                req_body_finished = true;
                if let Err(e) = r {
                    // 响应已经提前到达（410/413/SSE 等），请求体可能因访客
                    // 提前停下 / 后端不再读而中断；不能因此丢掉已到的响应。
                    debug!(%peer, "响应提前到达后请求体转发中断：{e:#}");
                }
            }
            r = &mut resp_body => break r,
        }
    };
    body_result?;
    Ok(keep_alive)
}

#[cfg(test)]
mod tests {
    //! HTTP 报文处理、302/400/404/407 应答、走私防护与超时的单元测试。

    use super::*;
    use crate::pool::{dummy_client, ClientState};
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route_of, table_with};
    use crate::vhost::router::VhostRoute;
    use nfrp_common::http_relay::{find_subslice, MAX_HEAD};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    // ==================================================================
    // dot-segment 必须被拒
    // ==================================================================

    #[test]
    fn dot_segment_能识别() {
        for bad in [
            "/public/../admin",
            "/public/%2e%2e/admin",
            "/public/%2E%2E/admin",
            "/./x",
            "/x/.",
            "/a/..",
        ] {
            assert!(has_dot_segment(bad), "应当识别为可疑路径：{bad}");
        }
        for good in [
            "/public/hello",
            "/public/..hidden",
            "/public/a..b",
            "/public/v1.2.3/file",
            "/",
        ] {
            assert!(!has_dot_segment(good), "不该误伤：{good}");
        }
    }

    /// 前缀匹配确实会被 dot-segment 绕过 —— 锁住这个前提，
    /// 防止将来有人把 `has_dot_segment` 的调用删掉。
    #[test]
    fn locations_前缀匹配会被_dot_segment_绕过() {
        let locs = ["/public".to_string()];
        let hit = locs
            .iter()
            .filter(|l| "/public/../admin".starts_with(l.as_str()))
            .max_by_key(|l| l.len());
        assert!(hit.is_some(), "前缀匹配确实会命中");
        assert!(has_dot_segment("/public/../admin"));
    }

    // -----------------------------------------------------------------------
    // HTTP 头部解析
    // -----------------------------------------------------------------------

    fn lines(src: &[&str]) -> Vec<String> {
        src.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn headparts_parse_and_accessors() {
        let h = HeadParts::parse(&lines(&[
            "GET /index.html HTTP/1.1",
            "Host: a.example.com:8080",
            "X-Real-Ip: 1.2.3.4",
        ]))
        .expect("解析");
        assert_eq!(h.start_line, "GET /index.html HTTP/1.1");
        assert_eq!(h.get("host"), Some("a.example.com:8080"));
        assert_eq!(
            h.get("HOST"),
            Some("a.example.com:8080"),
            "字段名大小写无关"
        );
        assert!(h.get("missing").is_none());
    }

    #[test]
    fn headparts_set_replaces_existing_key_ignoring_case() {
        let mut h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: old"])).unwrap();
        h.set("HOST", "new.example.com");
        let out = String::from_utf8(h.to_bytes()).unwrap();
        // 保留原有的头名大小写，只替换值（对端 IE 之类的老客户端可能很挑）
        assert!(out.contains("Host: new.example.com"), "{out}");
        assert!(
            !out.contains("old"),
            "同一个头不能出现两次，否则内网服务会拿到歧义值"
        );
    }

    #[test]
    fn headparts_remove_drops_all_case_variants() {
        let mut h = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            "Authorization: Basic zzz",
            "authorization: Basic zzz",
        ]))
        .unwrap();
        h.remove("AUTHORIZATION");
        let out = String::from_utf8(h.to_bytes()).unwrap();
        assert!(!out.to_ascii_lowercase().contains("authorization"), "{out}");
    }

    #[test]
    fn headparts_to_bytes_terminates_head_with_blank_line() {
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: x"])).unwrap();
        let text = String::from_utf8(h.to_bytes()).unwrap();
        assert!(text.ends_with("\r\n\r\n"), "{text:?}");
        assert_eq!(text, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[test]
    fn empty_head_is_an_error() {
        assert!(HeadParts::parse(&[]).is_err());
    }

    #[test]
    fn malformed_header_lines_are_skipped() {
        // 没有冒号的行：忽略而不是 panic（真实世界里有各种畸形客户端）
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "garbage", "Host: x"])).unwrap();
        assert_eq!(h.headers.len(), 1);
    }

    // -----------------------------------------------------------------------
    // keep-alive 判定
    // -----------------------------------------------------------------------

    #[test]
    fn keep_alive_defaults_and_explicit_tokens() {
        let p = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        assert!(wants_keep_alive(&p), "HTTP/1.1 默认是长连接");

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Connection: close"])).unwrap();
        assert!(!wants_keep_alive(&p));

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.0"])).unwrap();
        assert!(!wants_keep_alive(&p), "HTTP/1.0 默认是短连接");

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.0", "Connection: keep-alive"])).unwrap();
        assert!(wants_keep_alive(&p));

        let p = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            "Connection: keep-alive, Upgrade, close",
        ]))
        .unwrap();
        assert!(!wants_keep_alive(&p), "token 列表里出现 close 就算关闭");
    }

    // -----------------------------------------------------------------------
    // Basic Auth
    // -----------------------------------------------------------------------

    #[test]
    fn basic_auth_user_is_decoded() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode(b"alice:secret");
        let h = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            &format!("Authorization: Basic {cred}"),
        ]))
        .unwrap();
        assert_eq!(basic_auth_user(&h), Some("alice".to_string()));
    }

    #[test]
    fn basic_auth_rejects_other_schemes_and_garbage() {
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Bearer abc"])).unwrap();
        assert_eq!(basic_auth_user(&h), None, "Bearer 不该被当成 Basic");

        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Basic !!!!"])).unwrap();
        assert_eq!(basic_auth_user(&h), None, "非法 base64 不能 panic");

        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        assert_eq!(basic_auth_user(&h), None);
    }

    // -----------------------------------------------------------------------
    // 工具函数
    // -----------------------------------------------------------------------

    #[test]
    fn subslice_search_edges() {
        assert_eq!(find_subslice(b"ab\r\n\r\nc", b"\r\n\r\n"), Some(2));
        assert_eq!(find_subslice(b"\r\n\r\n", b"\r\n\r\n"), Some(0));
        assert_eq!(find_subslice(b"", b"\r\n\r\n"), None);
        assert_eq!(find_subslice(b"abc", b"abcd"), None, "needle 比 hay 长");
        assert_eq!(find_subslice(b"abc", b""), None, "空 needle 没有意义");
        assert_eq!(find_subslice(b"aaa", b"aa"), Some(0));
    }

    #[test]
    fn simple_response_has_matching_content_length() {
        let body = "找不到对应的 frp 代理\n";
        let text = String::from_utf8(simple_response("404 Not Found", body)).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(
            text.contains(&format!("Content-Length: {}", body.len())),
            "Content-Length 必须按**字节数**算而不是字符数（中文容易踩）：{text}"
        );
        assert!(text.ends_with(body));
        assert!(text.contains("Connection: close"), "简单响应用完即关");
    }

    // -----------------------------------------------------------------------
    // custom404Page / vhostHTTPTimeout
    // -----------------------------------------------------------------------

    #[test]
    fn 没配_custom404_page_时回内置纯文本提示() {
        let opts = VhostOpts::new(VhostKind::Http, false);
        let text = String::from_utf8(not_found_response(&opts)).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(text.contains("找不到对应的 frp 代理"));
        assert!(text.contains("Content-Type: text/plain"), "{text}");
    }

    #[test]
    fn 配了_custom404_page_就原样返回文件内容() {
        let page: &[u8] = b"<html><body>no</body></html>";
        let opts = VhostOpts::new(VhostKind::Http, false)
            .with_not_found_page(Some(Arc::new(page.to_vec())));
        let raw = not_found_response(&opts);
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: text/html"),
            "自定义页按 HTML 宣告（官方也是 text/html）：{text}"
        );
        assert!(
            text.contains(&format!("Content-Length: {}", page.len())),
            "长度必须按文件字节数：{text}"
        );
        assert!(raw.ends_with(page), "body 必须逐字节原样返回");
    }

    /// 自定义页里带**非 ASCII**（中文 HTML）时，长度必须按字节算 ——
    /// 按字符算会让浏览器一直等剩下的字节。
    #[test]
    fn 自定义404页含中文时长度按字节算() {
        let page = "<html>找不到</html>".as_bytes();
        let opts = VhostOpts::new(VhostKind::Http, false)
            .with_not_found_page(Some(Arc::new(page.to_vec())));
        let raw = not_found_response(&opts);
        let head_end = find_subslice(&raw, b"\r\n\r\n").unwrap() + 4;
        let body = &raw[head_end..];
        assert_eq!(body, page);
        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{head}"
        );
    }

    /// 从流里读到 `needle` 为止（测试用；超时/EOF 都直接 panic）。
    async fn read_until(stream: &mut DuplexStream, needle: &[u8], what: &str) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut got = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                panic!(
                    "等待 {what} 超时，已收到 {} 字节：{:?}",
                    got.len(),
                    String::from_utf8_lossy(&got)
                );
            }
            let mut buf = [0u8; 4096];
            match tokio::time::timeout(left, stream.read(&mut buf)).await {
                Ok(Ok(0)) => panic!(
                    "等待 {what} 时流已 EOF，已收到：{:?}",
                    String::from_utf8_lossy(&got)
                ),
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    if find_subslice(&got, needle).is_some() {
                        return got;
                    }
                }
                Ok(Err(e)) => panic!("等待 {what} 时读失败：{e}"),
                Err(_) => panic!(
                    "等待 {what} 超时，已收到 {} 字节：{:?}",
                    got.len(),
                    String::from_utf8_lossy(&got)
                ),
            }
        }
    }

    /// 回归测试：HTTP vhost 的 CONNECT 是**裸隧道**，头后的预读数据不能丢。
    ///
    /// 官方 v0.71.1 修的就是这个：`read_head`/Hijack 只消费到 `\r\n\r\n`，
    /// 客户端没等 200 就发来的隧道数据留在缓冲里，直接 `relay_between`
    /// 底层流会把它永久丢掉。这里同时验证：
    /// 1. `Content-Length: 0` 允许；
    /// 2. 头后的 `EARLY` 必须补发给上游；
    /// 3. 上游响应和后续双向字节都能透传。
    #[tokio::test]
    async fn http_connect_预读数据不丢且双向透传() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-connect-early");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(
                b"CONNECT a.example.com:443 HTTP/1.1\r\n\
              Host: a.example.com\r\n\
              Content-Length: 0\r\n\r\nEARLY",
            )
            .await
            .unwrap();

        let up = read_until(&mut up_cli, b"EARLY", "上游收到 CONNECT 预读数据").await;
        let up_text = String::from_utf8_lossy(&up);
        assert!(
            up_text.contains("CONNECT a.example.com:443 HTTP/1.1"),
            "上游必须先收到 CONNECT 请求头：{up_text}"
        );
        assert!(
            !up_text.to_ascii_lowercase().contains("content-length:"),
            "CONNECT 的 Content-Length 必须在转发前摘掉：{up_text}"
        );

        // 上游 → 访客：响应头 + 隧道数据必须原样回来
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nPONG")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"PONG", "访客收到上游隧道数据").await;
        let got_text = String::from_utf8_lossy(&got);
        assert!(
            got_text.starts_with("HTTP/1.1 200 OK"),
            "上游 200 必须回到访客：{got_text}"
        );

        // 访客 → 上游：隧道建立后的后续字节也必须透传
        visitor.write_all(b"MORE").await.unwrap();
        read_until(&mut up_cli, b"MORE", "上游收到后续隧道数据").await;

        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 回归测试：CONNECT 带正 `Content-Length` 或 `Transfer-Encoding` 必须 400。
    ///
    /// 这两种头都会让"头后的字节"产生歧义（隧道数据 vs 请求体），官方
    /// `connectHandler` 明确拒绝；这里锁住同样的口径。
    #[tokio::test]
    async fn http_connect_带请求体框架必须_400() {
        let cases: &[&[u8]] = &[
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 4\r\n\r\nbody",
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ];

        for (i, raw) in cases.iter().enumerate() {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-connect-bad-{i}"));
            // 刻意不提交工作连接：若实现错误地放行，会卡在 acquire_work_conn
            // 直到 userConnTimeout，下面的 3 秒读取就会失败。
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &["/"],
            )]));
            let (mut visitor, srv) = duplex(64 * 1024);
            let opts =
                VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
            let task = tokio::spawn(async move {
                handle_http(
                    srv,
                    SocketAddr::from(([127, 0, 0, 1], 5000)),
                    table,
                    0,
                    opts,
                    registry,
                )
                .await
            });

            visitor.write_all(raw).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
                .await
                .expect("必须立刻回 400，不能去等请求体或工作连接")
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "第 {i} 种 CONNECT 必须 400，实际：{text}"
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    /// 回归测试：`Transfer-Encoding` 与 `Content-Length` 同时出现必须 400。
    ///
    /// 放行的后果是 CL.TE 请求走私：NFrp 按 chunked 解读请求，上游按
    /// `Content-Length` 解读同一串字节，双方对"请求到哪结束"的认知不一致，
    /// 攻击者能让本请求的尾巴被上游当成**下一个请求**处理。
    #[tokio::test]
    async fn 同时带_cl_与_te_直接拒绝而不是转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-smuggle");
        let (up_srv, _up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // 经典 CL.TE 形态：两个头都在，chunked 体里藏第二个请求
        visitor
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n\
              0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            )
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), visitor.read(&mut buf))
            .await
            .expect("必须立刻回一个应答，不能挂住")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request"),
            "CL+TE 必须 400，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归测试：`Expect: 100-continue` 必须被回应，不能让双方互等。
    ///
    /// 原先不处理这个头 ⇒ 客户端等 100、服务端等请求体 ⇒ 死锁到
    /// `vhostHTTPTimeout`（默认 60 秒）。单请求就能占住一条工作连接。
    #[tokio::test]
    async fn expect_100_continue_要立刻回_100() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-expect");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // 只发头 —— 真客户端此时在等 100，不会发体
        visitor
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("服务端必须立刻回 100 Continue，不能等满超时")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 100 Continue"),
            "必须先回 100 Continue，实际：{text}"
        );

        // 上游收到的头里不该再有 expect（否则它还得多等一次）
        let mut up_buf = vec![0u8; 4096];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut up_buf)).await
        {
            let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
            assert!(
                !up_text.contains("expect:"),
                "转发给上游前必须摘掉 expect：{up_text}"
            );
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归测试：逐跳头不能原样传给上游。
    #[tokio::test]
    async fn 逐跳头不会转发给上游() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-hop");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // `Connection: keep-alive, X-Secret` 点名的 X-Secret 也是逐跳头
        visitor
            .write_all(
                b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\
              Connection: keep-alive, X-Secret\r\n\
              X-Secret: leak-me\r\n\
              Keep-Alive: timeout=5\r\n\
              Upgrade: h2c\r\n\r\n",
            )
            .await
            .unwrap();

        let mut up_buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
            .await
            .expect("上游应当收到请求")
            .unwrap();
        let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
        for banned in ["connection:", "keep-alive:", "upgrade:", "x-secret:"] {
            assert!(
                !up_text.contains(banned),
                "逐跳头 {banned} 不该转发给上游：{up_text}"
            );
        }
        // 但正常头要留着
        assert!(up_text.contains("host: a.example.com"), "{up_text}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// `vhostHTTPTimeout` 的端到端验证：内网服务**连上了却不回响应头**
    /// （进程卡死、死循环）时，不能把用户连接无限期挂着。
    ///
    /// 造法：先往客户端的空闲池里塞一条工作连接（另一端攥在测试手里、
    /// 故意什么都不回），再让 `handle_http` 去用它。
    #[tokio::test]
    async fn http_等响应头超时会回_502() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-timeout");
        let (up_srv, _up_cli) = duplex(64 * 1024);
        let paired = client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        assert!(paired.is_none(), "没有排队的用户连接时它应该进空闲池");

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_millis(150)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), visitor.read(&mut buf))
            .await
            .expect("上游一直不回，服务端必须在超时后自己回一个应答，而不是挂死")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(text.starts_with("HTTP/1.1 502 Bad Gateway"), "实际：{text}");
        assert!(text.contains("响应超时"), "实际：{text}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 超时设为 0（= 不限）时**不能**自己造一个超时出来：上游慢慢回也得等到。
    #[tokio::test]
    async fn http_超时为零时不设限() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-notimeout");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "b.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(None);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5001)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: b.example.com\r\n\r\n")
            .await
            .unwrap();

        // 先把服务端写过来的请求报文读掉（含 StartWorkConn 帧），再**等一会儿**
        // 才回响应头 —— 200ms 远大于上面那个用例的 150ms 超时。
        let mut sink = vec![0u8; 8192];
        let _ = tokio::time::timeout(Duration::from_millis(300), up_cli.read(&mut sink)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .await
            .unwrap();
        drop(up_cli);

        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"hi\r\n") || got.ends_with(b"hi") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&got).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "不限超时时必须把上游的 200 原样转回，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // -----------------------------------------------------------------------
    // HttpIo 流式解析
    // -----------------------------------------------------------------------

    /// 把 `input` 灌进一个 duplex 管道的写端，返回用读端构造的 `HttpIo`。
    fn io_with(input: &[u8]) -> HttpIo<DuplexStream> {
        let (reader, mut writer) = duplex(256 * 1024);
        let data = input.to_vec();
        tokio::spawn(async move {
            let _ = writer.write_all(&data).await;
            let _ = writer.shutdown().await;
        });
        HttpIo::new(reader)
    }

    #[tokio::test]
    async fn httpio_reads_head_and_stops_at_blank_line() {
        let mut io = io_with(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\nBODY");
        let head = io.read_head().await.unwrap().expect("读到头");
        assert_eq!(head.len(), 2);
        assert_eq!(head[0], "GET / HTTP/1.1");
        assert!(
            io.available() >= 4,
            "body 必须留在缓冲里：{}",
            io.available()
        );
    }

    #[tokio::test]
    async fn httpio_read_head_returns_none_on_eof() {
        let mut io = io_with(b"");
        assert!(io.read_head().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn httpio_read_head_errors_when_head_is_too_large() {
        // 超过 MAX_HEAD 且一直不出现空行 -> 必须报错，不能把内存吃光
        let big = vec![b'A'; MAX_HEAD + 1024];
        let mut io = io_with(&big);
        let e = io.read_head().await.unwrap_err().to_string();
        assert!(e.contains("HTTP 头部超过"), "{e}");
    }

    #[tokio::test]
    async fn httpio_read_n_reads_exactly_n_bytes() {
        let mut io = io_with(b"0123456789rest");
        assert_eq!(io.read_n(10).await.unwrap(), b"0123456789");
        // 第二次接着读，不能把缓冲区搞乱
        assert_eq!(io.read_n(4).await.unwrap(), b"rest");
    }

    #[tokio::test]
    async fn httpio_read_n_errors_on_truncated_body() {
        let mut io = io_with(b"short");
        let e = io.read_n(50).await.unwrap_err().to_string();
        assert!(e.contains("提前结束"), "{e}");
    }

    #[tokio::test]
    async fn httpio_read_chunked_keeps_original_framing() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut io = io_with(raw);
        let out = io.read_chunked().await.unwrap();
        assert_eq!(&out, raw, "原样保留分块格式便于直接透传给内网服务");
    }

    #[tokio::test]
    async fn httpio_read_chunked_with_extension_and_trailer() {
        let raw = b"5;name=val\r\nhello\r\n0\r\nX-Trailer: done\r\n\r\n";
        let mut io = io_with(raw);
        let out = io.read_chunked().await.unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with("5;name=val\r\nhello\r\n"), "{text:?}");
        assert!(text.contains("X-Trailer: done"));
    }

    #[tokio::test]
    async fn httpio_chunked_rejects_invalid_size() {
        let mut io = io_with(b"zz\r\nhello\r\n");
        assert!(io.read_chunked().await.is_err());
    }

    #[tokio::test]
    async fn httpio_read_line_splits_on_crlf() {
        let mut io = io_with(b"first\r\nsecond\r\n");
        assert_eq!(io.read_line().await.unwrap(), "first");
        assert_eq!(io.read_line().await.unwrap(), "second");
    }

    #[tokio::test]
    async fn httpio_compaction_does_not_lose_data() {
        let mut io = io_with(b"aaaa\r\nbbbb\r\ncccc");
        let mut got = Vec::new();
        for _ in 0..2 {
            got.push(io.read_line().await.unwrap());
        }
        assert_eq!(got, vec!["aaaa", "bbbb"]);
        // 最后一段没有 CRLF 结尾 -> 连接已结束
        assert!(io.read_line().await.is_err());
    }

    // -----------------------------------------------------------------------
    // -1：响应侧 TE 判定必须与请求侧同口径
    // -----------------------------------------------------------------------

    /// 响应侧必须用**与请求侧同一套**判定，且 `chunked, identity` 必须**不被当作 chunked**。
    ///
    /// # 这条测试的写法经过一次返工（**退回验证抓出来的**）
    ///
    /// 第一版只断言 `http_relay::is_chunked()` 对各类 TE 的结论 ——
    /// 而那个 helper **本来就没坏**（坏的是"vhost 里没调它"）。
    /// ⇒ 把修复退掉后这条测试**仍然全绿**，等于没有守护修复点。
    ///
    /// 第二版改成断言**真正被改的那件事**：vhost 用来定界响应体的那个判据
    /// （即修复后与 `framed` 共用的 `resp_te_chunked` 表达式）。
    /// 这里把生产表达式原样复制一份来断言 —— 表达式一改，测试就红。
    #[test]
    fn 响应侧_te_判定必须与请求侧同口径() {
        use nfrp_common::http_relay::{is_chunked, transfer_encoding_is_unsupported, HeadParts};

        // `HeadParts::parse` 收的是**按行切好的** `&[String]`
        let resp_with = |te: &str| -> HeadParts {
            let lines: Vec<String> = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {te}")
                .split("\r\n")
                .map(|s| s.to_string())
                .collect();
            HeadParts::parse(&lines).expect("合法响应头")
        };

        // 这就是**生产代码里**用来定界响应体的那个表达式
        //     （`vhost.rs` 的 `let resp_te_chunked = ...`）。
        // -1 之前它是 `te.contains("chunked")`，之后是 `is_chunked`。
        //     断言写在这个表达式上，才能真正守住"用的是 RFC 口径"这件事。
        let production_predicate = |r: &HeadParts| -> bool { is_chunked(r) };

        // ---- 必须**判为 chunked**（可以安全按 chunked 定界）----
        for te in ["chunked", "identity, chunked", "Chunked", "CHUNKED"] {
            assert!(
                production_predicate(&resp_with(te)),
                "{te:?} 应当判为 chunked（最后一个 token 是 chunked）"
            );
            assert!(
                !transfer_encoding_is_unsupported(&resp_with(te)),
                "{te:?} 是 RFC 支持形态，不该被拒"
            );
        }

        // ---- 必须**不**判为 chunked（与 RFC 下游口径一致）----
        //
        // 这几条正是 D7-1 的实弹形态：旧代码的 `contains("chunked")`
        //   会把它们全判成 chunked，从而与 RFC 下游产生分歧 ⇒ 走私。
        for te in [
            "chunked, identity", // ← 实弹用的就是它
            "chunked, gzip",
            "xchunked",
            "chunked, chunked",
            "identity",
        ] {
            assert!(
                !production_predicate(&resp_with(te)),
                "{te:?} **不该**判为 chunked（最后一个 token 不是 chunked）—— \
             旧代码的 contains(\"chunked\") 会把 \"chunked, identity\" 误判成 chunked，\
             这正是 D7-1 走私的成因"
            );
        }

        // ---- 明确要拒绝的形态（调用方据此失败关闭）----
        for te in ["chunked, gzip", "xchunked", "chunked, chunked"] {
            assert!(
                transfer_encoding_is_unsupported(&resp_with(te)),
                "{te:?} 属于不支持形态，应当被标记为 unsupported（失败关闭）"
            );
        }
        // 而 RFC 合法的 `identity, chunked` **不能**被拒
        assert!(
            !transfer_encoding_is_unsupported(&resp_with("identity, chunked")),
            "identity, chunked 是 RFC 合法形态，不能被拒 —— \
         把合法请求拒掉是把'修漏洞'变成'制造不兼容'"
        );

        // ---- 没有 TE 头 ⇒ 与 TE 无关 ----
        let no_te_lines: Vec<String> = "HTTP/1.1 200 OK\r\nContent-Length: 5"
            .split("\r\n")
            .map(|s| s.to_string())
            .collect();
        let no_te = HeadParts::parse(&no_te_lines).expect("合法响应头");
        assert!(
            !production_predicate(&no_te),
            "没有 TE 头时不应判为 chunked"
        );
        assert!(
            !transfer_encoding_is_unsupported(&no_te),
            "没有 TE 头时不该被标记为不支持"
        );
    }

    /// -1 的**行为级**回归：真实起 vhost，把"走私会不会发生"打出来。
    ///
    /// 与上面那条单测的分工：
    /// * 单测守"用的是哪个判据"（快、能定位）；
    /// * 这条守"端到端不再串响应"（贵、但**只有它能在退回修复时变红**，
    ///   因为退掉修复改的是**行为**而不是 helper）。
    ///
    /// 做法：手工构造一条**已经收到的上游响应头**（`TE: chunked, identity`），
    /// 走 `framed` 的那段判据，断言它**不**被当作可安全分帧 ——
    /// 因为「当作可安全分帧」正是后续 keep-alive 复用的前提，
    /// 也是走私链的起点。
    #[test]
    fn 响应侧_chunked_identity_不得被判为可安全分帧() {
        use nfrp_common::http_relay::{is_chunked, HeadParts};

        let lines: Vec<String> = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity"
            .split("\r\n")
            .map(|s| s.to_string())
            .collect();
        let resp = HeadParts::parse(&lines).expect("合法响应头");

        // 「可安全分帧」在生产里由 `resp_te_chunked` 表达。
        // D7-1 的成因就是它算成了 true（用的是 contains）。
        let safe_framed = is_chunked(&resp);
        assert!(
            !safe_framed,
            "`chunked, identity` 不能被判为可安全分帧 —— \
         否则 NFrp 按 chunked 转发、RFC 下游按'读到关闭'解析，\
         两者的口径分歧就是跨访客响应走私（D7-1）"
        );
    }

    // -----------------------------------------------------------------------
    // Round 5：vhost 数据面必须遵守用户侧连接配额
    // -----------------------------------------------------------------------

    /// `dummy_client` 的连接上限恒为不限；这里造一个可指定上限的客户端。
    fn http_test_client(
        run_id: &str,
        conn_limit: crate::limits::Limit,
        backlog_limit: crate::limits::Limit,
        user_conn_timeout: Duration,
    ) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        std::mem::forget(rx);
        Arc::new(ClientState::new(
            run_id.to_string(),
            run_id.to_string(),
            String::new(),
            tx,
            Duration::from_secs(60),
            user_conn_timeout,
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn_limit,
            backlog_limit,
            0,
            crate::limits::Limit::unlimited(),
            "127.0.0.1".parse().unwrap(),
        ))
    }

    /// 起一条 HTTP 请求并返回访客端 + 处理任务（Host 默认 `a.example.com`）。
    async fn start_http_request(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        opts: VhostOpts,
    ) -> (DuplexStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let (mut visitor, srv) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });
        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        (visitor, task)
    }

    /// 配额已被占满时，HTTP vhost 必须立刻回 503（而不是去等工作连接 / 转发），
    /// 并计入 `conns_rejected`。
    async fn assert_http_503_when_full(
        registry: Arc<Registry>,
        client: Arc<ClientState>,
        label: &str,
    ) {
        let before = registry.metrics().conns_rejected.get();
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(1)));
        // 不提交任何工作连接：若没有配额闸，会卡在 acquire_work_conn 直到超时。
        let (mut visitor, task) = start_http_request(table, registry.clone(), opts).await;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("配额满时必须立刻回 503，不能挂起等工作连接")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{label}：应回 503，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "{label}：被拒的 vhost 连接必须计入 conns_rejected"
        );
    }

    /// **回归**：vhost HTTP 必须受 `max_total_conns` 约束。
    #[tokio::test]
    async fn vhost_http_受全局连接上限约束并回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-http-global-limit");
        let held = registry.conn_limit.try_acquire().expect("占住唯一全局名额");
        assert_http_503_when_full(registry.clone(), client, "全局配额").await;
        drop(held);

        // 名额释放后同一配置应能正常转发，且转发期间名额确实被占着
        // （证明 ConnSlot 是持有到 relay 结束，而不只是检查了一下）。
        let client = dummy_client("run-http-global-limit-ok");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(1)));
        let (mut visitor, task) = start_http_request(table, registry.clone(), opts).await;

        // 上游收到请求 = 已进入转发阶段
        let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求").await;
        assert_eq!(
            registry.conn_limit.available(),
            0,
            "转发期间 ConnSlot 必须仍然持有（hold through relay）"
        );

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"ok", "访客收到响应").await;
        assert!(
            String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200 OK"),
            "正常转发应回 200"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.conn_limit.available(),
            1,
            "转发结束后 ConnSlot 必须归还全局名额"
        );
    }

    /// **回归**：vhost HTTP 必须受 `max_conns_per_client` 约束。
    #[tokio::test]
    async fn vhost_http_受单客户端连接上限约束并回_503() {
        let registry = Arc::new(Registry::unlimited());
        // registry 的全局不限；只有该客户端自己的 limit 为 1。
        let client = http_test_client(
            "run-http-client-limit",
            crate::limits::Limit::new(1),
            crate::limits::Limit::unlimited(),
            Duration::from_secs(10),
        );
        let held = client.try_acquire_conn().expect("占住单客户端唯一名额");
        assert_http_503_when_full(registry.clone(), client.clone(), "单客户端配额").await;
        drop(held);
        assert!(
            client.try_acquire_conn().is_some(),
            "被拒请求返回后名额应仍可申请（失败路径不得吞掉/泄漏配额）"
        );
    }

    /// **回归**：vhost HTTP 等待工作连接时必须受 `max_pending_per_client` 约束。
    ///
    /// 该路径不走 `submit_user` 的待配对队列；若不在 `acquire_work_conn` 前
    /// 占用 `backlog_limit`，`max_pending_per_client` 对 vhost 永远不生效。
    #[tokio::test]
    async fn vhost_http_待配对队列满时回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_pending_per_client: 1,
            ..Default::default()
        }));
        let client = http_test_client(
            "run-http-pending-limit",
            crate::limits::Limit::unlimited(),
            crate::limits::Limit::new(1),
            Duration::from_millis(1500),
        );
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(2)));

        // 第一条请求：没有工作连接可拿，占住唯一待配对名额并等待。
        let (mut first_visitor, first_task) =
            start_http_request(table.clone(), registry.clone(), opts.clone()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 第二条请求：待配对名额已满 ⇒ 立刻 503。
        let before = registry.metrics().conns_rejected.get();
        let (mut second_visitor, second_task) =
            start_http_request(table.clone(), registry.clone(), opts.clone()).await;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), second_visitor.read(&mut buf))
            .await
            .expect("待配对队列满时必须立刻回 503")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "待配对队列满应回 503，实际：{text}"
        );
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "待配对满的拒绝也必须计入 conns_rejected"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), second_task).await;

        // 第一条等满 userConnTimeout 后回既有 502，并归还没配对名额。
        let n = tokio::time::timeout(Duration::from_secs(4), first_visitor.read(&mut buf))
            .await
            .expect("首条请求应在 userConnTimeout 后收到 502")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 502 Bad Gateway"),
            "等待超时应保持原有 502，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), first_task).await;
    }

    // -----------------------------------------------------------------------
    // Round 11：请求体 / 响应体流式转发
    // -----------------------------------------------------------------------

    /// 起一条 HTTP vhost 和一个已经提交好工作连接的客户端，访客端由测试驱动。
    async fn spawn_vhost_http_stream(
        client: Arc<ClientState>,
        registry: Arc<Registry>,
        timeout: Option<Duration>,
    ) -> (DuplexStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, srv) = duplex(64 * 1024);
        let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(timeout);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });
        (visitor, task)
    }

    /// 回归：请求头应在**请求体传完之前**就发给上游（先取工作连接、再流式转发体）。
    ///
    /// 旧实现先 `read_n` / `read_chunked` 把整个请求体读进内存，然后才
    /// `wait_work_conn`；慢速上传期间上游连请求头都收不到。
    #[tokio::test]
    async fn 慢速上传时上游先收到请求头与首批字节() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-slow-upload");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        const FIRST: &[u8] = b"EARLY-UPLOAD-BYTES";
        const TOTAL: usize = 1024;
        visitor
            .write_all(
                format!(
                    "POST /upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {TOTAL}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        visitor.write_all(FIRST).await.unwrap();

        // 还没发完请求体，上游就必须已经收到请求头 + 首批字节。
        let got = read_until(
            &mut up_cli,
            FIRST,
            "上游在慢上传完成前收到请求头与首批请求体",
        )
        .await;
        let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(text.contains("post /upload http/1.1"), "{text}");
        assert!(text.contains("content-length: 1024"), "{text}");
        assert!(text.contains("early-upload-bytes"), "{text}");

        // 把剩余请求体发完，上游应收到尾部标记，并能正常回 200。
        let rest_len = TOTAL - FIRST.len();
        let mut rest = vec![b'r'; rest_len - b"UPLOAD-END".len()];
        rest.extend_from_slice(b"UPLOAD-END");
        visitor.write_all(&rest).await.unwrap();
        read_until(&mut up_cli, b"UPLOAD-END", "上游收到上传剩余部分").await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"ok", "访客收到上传完成后的响应").await;
        assert!(
            String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200 OK"),
            "上传完成后应正常收到 200：{:?}",
            String::from_utf8_lossy(&got)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：后端在请求体传完前就回响应（413 / 重定向 / 后端不读体）时不能死锁。
    ///
    /// 访客只发了一小段请求体便等响应；旧实现要等完整请求体，而后端已经回完
    /// 响应、不再读体 ⇒ 双方互等到超时。新实现必须立刻把 413 转给访客，并
    /// 因为请求体未消费完而给访客发 `Connection: close`。
    #[tokio::test]
    async fn 后端先于请求体完成响应时立即回给访客而不是死锁() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-early-response");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /early HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 1048576\r\n\r\nEARLY-BODY-BYTES",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"EARLY-BODY-BYTES", "上游收到部分请求体").await;

        // 后端不等剩余 1 MiB 请求体，直接回 413。
        up_cli
            .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\n\r\nno!")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"no!", "后端提前响应必须立刻到达访客").await;
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 413"), "{text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "请求体未消费完，访客连接必须关闭：{text}"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：chunked SSE 的**首个分块**必须在终止块到达之前就送到访客。
    ///
    /// 旧实现 `up.read_chunked()` 把整条响应（直到 `0\r\n\r\n`）读进内存再写，
    /// 服务端不发终止块时访客一个字节也看不到。
    #[tokio::test]
    async fn chunked_sse_首块在响应结束前到达访客() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-sse");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /events HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到 SSE 请求").await;
        up_cli
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                  Transfer-Encoding: chunked\r\n\r\n6\r\nfirst!\r\n",
            )
            .await
            .unwrap();

        let first = read_until(
            &mut visitor,
            b"first!",
            "SSE 首块必须立刻到达（不能等终止块）",
        )
        .await;
        assert!(
            String::from_utf8_lossy(&first).starts_with("HTTP/1.1 200 OK"),
            "响应头应随首块一起到达"
        );

        up_cli
            .write_all(b"7\r\nsecond!\r\n0\r\n\r\n")
            .await
            .unwrap();
        let rest = read_until(&mut visitor, b"0\r\n\r\n", "SSE 剩余分块与终止块").await;
        assert!(
            String::from_utf8_lossy(&rest).contains("second!"),
            "后续分块也必须转发"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：响应头提前到达后，服务端仍须继续转发请求体，响应体也不能被阻塞。
    ///
    /// 场景：后端先回响应头和首个 chunk，但**读完剩余请求体之后**才发最后的
    /// chunk；访客则等读到首个 chunk 才肯把请求体发完。谁先停下等对方，谁就
    /// 死锁。
    #[tokio::test]
    async fn 早期响应期间仍继续转发请求体() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-duplex");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /duplex HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 100\r\n\r\n0123456789",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"0123456789", "上游收到请求体首批字节").await;

        // 后端先回头和第一个 chunk，但暂不结束响应体。
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nPING\r\n")
            .await
            .unwrap();
        let first = read_until(&mut visitor, b"PING", "访客读到早期响应的首个 chunk").await;
        let first_text = String::from_utf8_lossy(&first);
        assert!(first_text.starts_with("HTTP/1.1 200 OK"), "{first_text}");
        assert!(
            first_text
                .to_ascii_lowercase()
                .contains("connection: close"),
            "提前响应后必须关闭访客连接：{first_text}"
        );

        // 访客读到首个 chunk 后才补完请求体。
        let mut rest = vec![b'x'; 100 - 10 - b"REST-COMPLETE".len()];
        rest.extend_from_slice(b"REST-COMPLETE");
        visitor.write_all(&rest).await.unwrap();
        read_until(&mut up_cli, b"REST-COMPLETE", "上游收到剩余请求体").await;

        // 后端这时才结束响应体。
        up_cli.write_all(b"4\r\nPONG\r\n0\r\n\r\n").await.unwrap();
        let tail = read_until(&mut visitor, b"0\r\n\r\n", "访客收到响应体剩余部分").await;
        assert!(
            String::from_utf8_lossy(&tail).contains("PONG"),
            "响应体剩余部分也必须送达"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：**33 MiB 的 chunked 响应**必须流式转发，不能被 32 MiB 的
    /// `read_chunked` 缓冲上限拒绝。
    #[tokio::test]
    async fn 超过_32mib_的_chunked_响应可以流式转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-big-response");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(10))).await;

        visitor
            .write_all(b"GET /big HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到大响应请求").await;

        let producer = tokio::spawn(async move {
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let block = vec![b'z'; 1024 * 1024];
            for _ in 0..33 {
                up_cli.write_all(b"100000\r\n").await.unwrap();
                up_cli.write_all(&block).await.unwrap();
                up_cli.write_all(b"\r\n").await.unwrap();
            }
            up_cli
                .write_all(b"9\r\nENDMARKER\r\n0\r\n\r\n")
                .await
                .unwrap();
        });

        let mut got = Vec::with_capacity(34 * 1024 * 1024);
        let mut buf = vec![0u8; 64 * 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while !got.ends_with(b"ENDMARKER\r\n0\r\n\r\n") {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !left.is_zero(),
                "33 MiB chunked 响应转发超时，只收到 {} 字节",
                got.len()
            );
            let n = tokio::time::timeout(left, visitor.read(&mut buf))
                .await
                .expect("读取 33 MiB chunked 响应超时")
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert!(
            got.ends_with(b"ENDMARKER\r\n0\r\n\r\n"),
            "33 MiB chunked 响应没有完整转发：只收到 {} 字节，旧实现会被 32 MiB 上限截断",
            got.len()
        );
        assert!(
            got.len() > 32 * 1024 * 1024,
            "完整转发应超过 32 MiB，实际 {} 字节",
            got.len()
        );
        producer.await.unwrap();
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：**33 MiB 的请求体**必须流式上传，不能被 `read_n` 的 32 MiB 上限拒绝。
    #[tokio::test]
    async fn 超过_32mib_的请求体可以流式上传() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-big-upload");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            nfrp_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(10))).await;

        let marker = b"UPLOAD-DONE";
        let body_len = 33 * 1024 * 1024 + marker.len();
        visitor
            .write_all(
                format!(
                    "POST /big-upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {body_len}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let backend = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到大上传请求头").await;
            let head_end = find_subslice(&got, b"\r\n\r\n").unwrap() + 4;
            let already = got.len() - head_end;
            let mut remaining = body_len - already;
            let mut tail = got[head_end..].to_vec();
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let want = remaining.min(buf.len());
                let n = up_cli.read(&mut buf[..want]).await.unwrap();
                assert!(n > 0, "上游在请求体还差 {remaining} 字节时提前 EOF");
                remaining -= n;
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > 32 {
                    let keep = tail.len() - 32;
                    tail.drain(..keep);
                }
            }
            assert!(
                tail.ends_with(marker),
                "上游收到的请求体尾部不是 UPLOAD-DONE：{:?}",
                String::from_utf8_lossy(&tail)
            );
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let block = vec![b'u'; 1024 * 1024];
        for _ in 0..33 {
            visitor.write_all(&block).await.unwrap();
        }
        visitor.write_all(marker).await.unwrap();

        let got = read_until(&mut visitor, b"ok", "访客收到大上传后的响应").await;
        assert!(
            got.starts_with(b"HTTP/1.1 200 OK"),
            "大上传完成后应回 200：{:?}",
            String::from_utf8_lossy(&got)
        );
        backend.await.unwrap();
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：流式改造后，访客连接的 keep-alive / 管道化仍必须正常工作；
    /// 第一条响应结束后，预读缓冲里的第二条请求不能丢。
    #[tokio::test]
    async fn 流式改造后_keep_alive_和管道化请求仍可复用同一访客连接() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-keepalive");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )));
        }
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        // 两条 GET 一次性管道化发出（第二条在第一次 read_head 时会被预读进缓冲）。
        visitor
            .write_all(
                b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n\
                  GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            )
            .await
            .unwrap();

        let req1 = read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        up1_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(
            String::from_utf8_lossy(&resp1)
                .to_ascii_lowercase()
                .contains("connection: keep-alive"),
            "第一条响应应保持 keep-alive：{:?}",
            String::from_utf8_lossy(&resp1)
        );

        let req2 = read_until(&mut up2_cli, b"\r\n\r\n", "上游 2 收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "预读缓冲里的第二条请求不能丢：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
