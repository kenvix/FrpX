//! 客户端**插件**：让 frpc 自己就能当正向代理、静态文件服务器用。
//!
//! 配了插件之后，工作连接不再转发到 `local_addr`，而是接到插件上：
//!
//! ```text
//! 用户 -> frps -> [工作连接] -> frpc -> plugin（而不是内网服务）
//! ```
//!
//! 这是官方 frp 的 `plugin = "..."`。已实现官方 0.71 的 **9 个普通插件**：
//!
//! * 正向代理类：`http_proxy`、`socks5`
//! * 静态资源类：`static_file`、`unix_domain_socket`（Unix / Windows AF_UNIX）
//! * HTTP 桥接类：`http2http`、`http2https`、`https2http`、`https2https`、`tls2raw`
//!   （见 [`crate::plugin_bridge`]）
//! * 官方 0.72 的 `virtual_net` 插件由 **NFrp 原生 VirtualNet** 承载
//!   （`[virtualNet]` + 独立 `vnet_port` 连接）。它不是一个工作连接插件：
//!   数据面走 `client/src/vnet.rs` 的 TUN ↔ vnet_port 通道，因此
//!   [`Plugin::VirtualNet`] 只负责在误收到 stcp 工作连接时给出明确说明。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use anyhow::{anyhow, bail, Context, Result};
use nfrp_common::{config::ProxyConfig, frp::stream::BoxStream, util};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

/// 一次插件调用的上下文。
pub struct Ctx<'a> {
    /// 服务端下发的代理**线上全名**（带 `{user}.` 前缀）。
    pub proxy_name: &'a str,
    /// 真实客户端的地址，来自服务端下发的 `StartWorkConn.src_addr` / `src_port`。
    ///
    /// 只有它才配写进 `X-Forwarded-For`。工作连接的对端是 **frps 自己**，
    /// 拿它当客户端 IP 会让后端看到一屋子 `127.0.0.1`，按 IP 做的限流 / 风控全失效。
    /// 服务端没下发（比如老版本）时为 `None`。
    pub src: Option<SocketAddr>,
    /// 本次工作连接应使用的 DNS 服务器（客户端 `dnsServer`；空 = 系统 resolver）。
    ///
    /// 插件不是"只连本机"：`http_proxy` / `socks5` 会拨访客指定的目标主机，
    /// 桥接插件会拨 `localAddr` 里的主机名。上游把 `dnsServer` 装成进程级
    /// resolver，这些查找同样生效；这里必须一路传到插件内部，否则只在
    /// 自定义 DNS 里可解析的插件上游会连接失败。
    pub dns_server: &'a str,
    /// 已经按 `proxyProtocolVersion` 构造好的 PROXY 头（v1 / v2）。
    ///
    /// 对应官方 `connInfo.ProxyProtocolHeader`：`unix_domain_socket` 与
    /// `tls2raw` 在拨通自己的本地上游后、转发业务字节之前，把这个头写给
    /// **上游**（而不是工作连接）。没有配置 `proxyProtocolVersion`、或服务端
    /// 没下发来源地址时为 `None`。普通 TCP 转发不用这个字段（`work_conn`
    /// 自己调用 `build_proxy_header`）。
    pub proxy_header: Option<Vec<u8>>,
}

/// 一个客户端插件。
#[derive(Clone)]
pub enum Plugin {
    /// HTTP 正向代理：支持 `CONNECT` 隧道与绝对 URI 请求。
    HttpProxy { user: String, passwd: String },
    /// SOCKS5 代理：支持 no-auth 与用户名密码两种方式，仅 CONNECT。
    Socks5 { user: String, passwd: String },
    /// 静态文件服务器。
    StaticFile {
        root: PathBuf,
        strip_prefix: String,
        user: String,
        passwd: String,
    },
    /// HTTP 桥接：`http2http` / `http2https` / `https2http` / `https2https` / `tls2raw`。
    Bridge(crate::plugin_bridge::Bridge),
    /// Unix 域套接字。Unix 走 `tokio::net::UnixStream`，Windows 10+ 走
    /// socket2 的 AF_UNIX（见 [`connect_unix_socket_windows`]）。
    UnixSocket(PathBuf),
    /// 官方 `virtual_net` 插件。数据面由原生 VirtualNet 承载（见模块注释）；
    /// 命中普通 stcp 工作连接时给出清晰的错误，而不是静默转发或报“未知插件”。
    VirtualNet,
}

impl Plugin {
    /// 按配置构造插件；`plugin` 字段为空时返回 `None`（表示走普通转发）。
    ///
    /// 返回 `Err` 表示**用户配了插件但配错了**（比如 static_file 没给目录），
    /// 这种情况必须明确报错，而不是悄悄退回普通转发 —— 否则用户会一脸茫然。
    pub fn from_proxy(p: &ProxyConfig) -> Option<Result<Self>> {
        let kind = p.plugin.trim().to_ascii_lowercase();
        if kind.is_empty() {
            return None;
        }
        Some(match kind.as_str() {
            "http_proxy" | "httpproxy" => Ok(Plugin::HttpProxy {
                user: p.plugin_user.clone(),
                passwd: p.plugin_passwd.clone(),
            }),
            "socks5" => Ok(Plugin::Socks5 {
                user: p.plugin_user.clone(),
                passwd: p.plugin_passwd.clone(),
            }),
            "static_file" | "staticfile" => {
                if p.plugin_local_path.is_empty() {
                    return Some(Err(anyhow!(
                        "插件 static_file 必须配置 plugin_local_path（要服务的目录）"
                    )));
                }
                Ok(Plugin::StaticFile {
                    root: PathBuf::from(&p.plugin_local_path),
                    strip_prefix: p.plugin_strip_prefix.clone(),
                    user: p.plugin_user.clone(),
                    passwd: p.plugin_passwd.clone(),
                })
            }
            "unix_domain_socket" | "unixdomainsocket" => {
                if p.plugin_local_path.is_empty() {
                    return Some(Err(anyhow!(
                        "插件 unix_domain_socket 必须配置 plugin_local_path（套接字路径）"
                    )));
                }
                // 官方 frpc 的 `unix_domain_socket` 插件没有 OS 构建约束：
                // Go 1.20+ 的 `net.DialUnix` 在 Windows 10+ 上同样走 AF_UNIX。
                // 所以这里不再按平台拒绝；连接实现在 `serve` 里按平台分流。
                Ok(Plugin::UnixSocket(PathBuf::from(&p.plugin_local_path)))
            }
            "http2http" | "http2https" | "https2http" | "https2https" | "tls2raw" => {
                cached_bridge_plugin(kind.as_str(), p)
            }
            // 官方 0.72.1 的 `plugin = "virtual_net"`：NFrp 把它的数据面映射到
            // 原生 VirtualNet（`[virtualNet]` + 独立 `vnet_port`），visitor 的
            // `virtual_net` 插件也不会再建 stcp 工作连接。这里返回一个已识别
            // 的插件类型，避免启动预检误报“该代理将无法工作”；真正收到工作连接
            // 时在 `serve` 里说明该走哪条通道。
            "virtual_net" | "virtualnet" => Ok(Plugin::VirtualNet),
            other => Err(anyhow!(
                "未知插件 [{other}]，支持：http_proxy / socks5 / static_file / unix_domain_socket \
                 / http2http / http2https / https2http / https2https / tls2raw / virtual_net"
            )),
        })
    }

    /// 在这条工作连接上跑插件。
    pub async fn serve(self, stream: BoxStream, leftover: Vec<u8>, ctx: &Ctx<'_>) -> Result<()> {
        match self {
            Plugin::HttpProxy { user, passwd } => {
                http_proxy::serve(stream, leftover, &user, &passwd, ctx.dns_server).await
            }
            Plugin::Socks5 { user, passwd } => {
                socks5::serve(stream, leftover, &user, &passwd, ctx.dns_server).await
            }
            Plugin::StaticFile {
                root,
                strip_prefix,
                user,
                passwd,
            } => {
                static_file::serve(
                    stream,
                    leftover,
                    &root,
                    &strip_prefix,
                    &user,
                    &passwd,
                    ctx.proxy_name,
                )
                .await
            }
            // 桥接类插件（http2*/https2*/tls2raw）失败多半是**用户配错了**：
            // 拿明文 HTTP 去连 https2http、或上游没起。工作连接收尾只按 debug
            // 记一笔，默认看不见，所以这里额外补一条 warn。
            Plugin::Bridge(b) => b.serve(stream, leftover, ctx).await.inspect_err(|e| {
                crate::plugin_bridge::log_failure(ctx.proxy_name, e);
            }),
            Plugin::UnixSocket(path) => {
                // Unix 保持 `tokio::net::UnixStream`；Windows 没有 tokio 的
                // UnixStream，用 socket2 连上 AF_UNIX 后包成 Tokio TcpStream。
                #[cfg(unix)]
                let mut sock = tokio::net::UnixStream::connect(unix_socket_target(&path).as_ref())
                    .await
                    .with_context(|| format!("连接 Unix 套接字 {} 失败", path.display()))?;
                #[cfg(windows)]
                let mut sock = connect_unix_socket_windows(&path)
                    .await
                    .with_context(|| format!("连接 Unix 套接字 {} 失败", path.display()))?;
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = &path;
                    return Err(anyhow!(
                        "当前平台既不是 Unix 也不是 Windows，无法使用 AF_UNIX 套接字"
                    ));
                }
                // 官方 `UnixDomainSocketPlugin.Handle` 在 `net.DialUnix` 成功
                // 之后立刻写 `connInfo.ProxyProtocolHeader`，再开始对拷；头由
                // 上层按 `proxyProtocolVersion` + `StartWorkConn.src/dst` 构造
                // （见 `work_conn` 的 PROXY 分支与 p2p 的 `meta`）。PROXY 头必须
                // 写给**本地上游**（UDS 这一侧），不能写给工作连接。
                // 先写头还是先拼 leftover 不影响顺序：leftover 只会由后续
                // `relay_between` 读出来，排在头之后。
                if let Some(head) = ctx.proxy_header.as_deref() {
                    sock.write_all(head)
                        .await
                        .context("向 Unix 套接字写 PROXY 头失败")?;
                    debug!(
                        proxy = %ctx.proxy_name,
                        bytes = head.len(),
                        "已向 Unix 套接字发送 PROXY 协议头"
                    );
                }
                // `StartWorkConn` 的读取可能把用户首包一起读进 `leftover`；直接
                // relay 裸流会把它丢掉（TLS ClientHello / HTTP 请求头 / SSH banner
                // 都会被截断）。先把它拼回工作流的最前面，与其他插件分支保持一致。
                let mut stream = with_leftover(stream, leftover);
                util::relay_between(&mut stream, &mut sock).await?;
                Ok(())
            }
            Plugin::VirtualNet => {
                // `mode = "official"` 时进程内已有官方线协议运行时：这条
                // STCP 工作连接就是 visitor 的 `virtual_net` 通道，直接进入
                // 官方 controller 的 provider 读循环（`readLoopServer`）。
                #[cfg(feature = "vnet")]
                if let Some(runtime) = crate::vnet_wire::current() {
                    runtime.serve_provider(stream).await.with_context(|| {
                        format!(
                            "代理 [{}] 的 VirtualNet(official) provider 转发失败",
                            ctx.proxy_name
                        )
                    })?;
                    return Ok(());
                }
                // 默认 native 模式：virtual_net 插件的数据面走独立 vnet_port，
                // 收到 stcp 工作连接说明配置/对端不匹配，给出明确提示。
                Err(anyhow!(
                    "代理 [{}] 配了 virtual_net 插件，但收到了一条 stcp 工作连接。\
                     NFrp 的 virtual_net 插件数据面走原生 VirtualNet：\
                     请启用 featureGates.VirtualNet + virtualNet.address（服务端 vnet_port / [vnet] subnet），\
                     并让访客端也用 virtual_net 插件（它由原生 VirtualNet 路由，不再向此代理建 stcp 连接）。\
                     若要使用官方 frp 的 STCP VirtualNet 线协议，请在两端客户端设置 \
                     `[virtualNet] mode = \"official\"`。\
                     若要继续使用普通 stcp 访客，请去掉本代理的 virtual_net 插件并改为普通后端。",
                    ctx.proxy_name
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 桥接插件缓存的 TLS 配置
// ---------------------------------------------------------------------------
//
// `Plugin::from_proxy` 会在**每条**工作连接 / P2P 流上被调用（见 work_conn.rs、
// p2p.rs）。桥接插件如果每次都重新读 `crtPath` / `keyPath` 并重建 rustls
// `ServerConfig`，会有两个后果：高连接 churn 时每次都在 Tokio 任务里做同步
// 文件 I/O + 私钥解析；更隐蔽的是 rustls 的 TLS 1.3 session ticket 密钥
// 随 `ServerConfig` 一起重建，会话复用（resumption）实际上被关掉了。
//
// 这里按「代理 + 桥接配置 + 证书文件元数据」缓存构造好的 `Plugin`（其
// `Bridge` 里持有 `Arc<ServerConfig>`），后续连接只克隆一份轻量句柄。
// - 连接路径上证书文件元数据（mtime / 大小）变化会按需重建；
// - **配置 reload 不依赖 mtime / size**：`reload_bridge_certificates` 会强制
//   重读 `crtPath` / `keyPath` 的**内容**（与官方 v0.72.1
//   `httpsserver.Server.Reload` 同语义），即使文件同大小且 mtime 被恢复也照常
//   刷新；内容与上次成功加载的 PEM 完全一致时保留原 `ServerConfig`（不无谓
//   重建，TLS session ticket 密钥与会话复用不受影响）；
// - 新证书临时读不出来 / 解析失败时回退到上一次成功加载的配置（与上游
//   `httpsserver` 的 `Reload` 保留 last usable pair 一致），首次启动仍会照常
//   报错（precheck）；reload 时由 `reload.rs` 把错误写进代理状态并记 warn，
//   reload 本身仍成功；之后 reload 读到合法内容（或恢复成旧内容）会清掉错误；
// - 缓存有界，避免动态增删代理导致无界增长。
//
// 关键点：**不要**在每条连接上都重读证书内容 —— 那正是这个缓存要避免的；
// 只有 `Plugin::from_proxy` 缓存未命中与配置 reload 才会读证书文件。

type FileStamp = ((u128, u64), (u128, u64));

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BridgeFingerprint {
    proxy: String,
    kind: String,
    local_addr: String,
    host_rewrite: String,
    extra_headers: Vec<(String, String)>,
    crt_path: String,
    key_path: String,
    /// `enableHTTP2` 决定入站 TLS 的 ALPN 列表，因此同一代理的 `true` / `false`
    /// 必须各自缓存一份 `ServerConfig`（否则会把上一份的 ALPN 复用错）。
    enable_http2: bool,
}

#[derive(Default)]
struct BridgeCache {
    /// (配置指纹, 证书文件时间戳) -> 已构造插件
    built: HashMap<(BridgeFingerprint, Option<FileStamp>), Plugin>,
    /// 每个配置指纹最近一次成功构造的插件（新证书加载失败时回退）
    last_good: HashMap<BridgeFingerprint, Plugin>,
    /// 每个配置指纹上一次成功加载的证书 / 私钥 PEM 字节。
    ///
    /// reload 时按**内容**判断是否要重建（对齐官方 `httpsserver.Server.Reload`
    /// 的 `bytes.Equal`）：内容相同就复用旧 `ServerConfig`，不换 session ticket
    /// 密钥；失败时保留的是上一次成功加载的字节，因此之后恢复旧内容也能清错误。
    loaded_pem: HashMap<BridgeFingerprint, (Vec<u8>, Vec<u8>)>,
}

fn bridge_cache() -> &'static Mutex<BridgeCache> {
    static CACHE: OnceLock<Mutex<BridgeCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BridgeCache::default()))
}

fn file_stamp(path: &str) -> Option<(u128, u64)> {
    let meta = std::fs::metadata(path.trim()).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((modified, meta.len()))
}

/// 入站终止 TLS 的三个桥接插件（证书字段只对它们有意义）。
fn has_inbound_tls(kind: &str) -> bool {
    matches!(kind, "https2http" | "https2https" | "tls2raw")
}

/// 入站 TLS 两个证书路径都非空时才读文件；任一为空按官方语义走进程级自签证书
/// （`load_inbound_tls`），reload 时也没有文件可重读。
fn pinned_cert_paths(p: &ProxyConfig) -> Option<(&str, &str)> {
    let crt = p.plugin_crt_path.trim();
    let key = p.plugin_key_path.trim();
    (!crt.is_empty() && !key.is_empty()).then_some((crt, key))
}

fn cert_stamp(crt: &str, key: &str) -> Option<FileStamp> {
    match (file_stamp(crt), file_stamp(key)) {
        (Some(crt), Some(key)) => Some((crt, key)),
        _ => None,
    }
}

/// 读一对 PEM 文件的原始字节；任一读失败返回 `None`。
fn read_pem_pair(crt: &str, key: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    Some((std::fs::read(crt).ok()?, std::fs::read(key).ok()?))
}

/// 带错误上下文的 PEM 读取（reload 失败文案用；官方是 `read certificate: ...` /
/// `read private key: ...`）。
fn read_pem_pair_detailed(crt: &str, key: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let crt_bytes = std::fs::read(crt).with_context(|| format!("read certificate {crt}"))?;
    let key_bytes = std::fs::read(key).with_context(|| format!("read private key {key}"))?;
    Ok((crt_bytes, key_bytes))
}

fn bridge_fingerprint(kind: &str, p: &ProxyConfig) -> BridgeFingerprint {
    let mut extra_headers: Vec<(String, String)> = p
        .plugin_request_headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    extra_headers.sort();
    BridgeFingerprint {
        proxy: p.name.clone(),
        kind: kind.to_string(),
        local_addr: p.plugin_local_addr.clone(),
        host_rewrite: p.plugin_host_header_rewrite.clone(),
        extra_headers,
        crt_path: p.plugin_crt_path.trim().to_string(),
        key_path: p.plugin_key_path.trim().to_string(),
        // 官方 `https2http` / `https2https` 的 `Complete()` 默认 true；
        // 其余桥接插件不使用该值，但放进指纹里也无害。
        enable_http2: p.plugin_enable_http2.unwrap_or(true),
    }
}

/// 构造 / 复用桥接插件。`https2*` / `tls2raw` 的入站 TLS 配置被缓存。
fn cached_bridge_plugin(kind: &str, p: &ProxyConfig) -> Result<Plugin> {
    let fp = bridge_fingerprint(kind, p);
    let needs_inbound_tls = has_inbound_tls(kind);
    let pinned = needs_inbound_tls.then(|| pinned_cert_paths(p)).flatten();
    let stamp = if needs_inbound_tls {
        cert_stamp(&p.plugin_crt_path, &p.plugin_key_path)
    } else {
        None
    };

    let mut cache = bridge_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = cache.built.get(&(fp.clone(), stamp)) {
        return Ok(hit.clone());
    }

    // 只在缓存未命中时读一次内容，用于下次 reload 判断“内容是否真的变了”；
    // 普通连接不会走到这里，所以不会把证书读取带回每条连接的热路径。
    let before = pinned.and_then(|(crt, key)| read_pem_pair(crt, key));
    let built = crate::plugin_bridge::build(kind, p).map(Plugin::Bridge);
    match built {
        Ok(plugin) => {
            let after = pinned.and_then(|(crt, key)| read_pem_pair(crt, key));
            match (before, after) {
                (Some(before), Some(after)) if before == after => {
                    cache.loaded_pem.insert(fp.clone(), before);
                }
                _ if pinned.is_some() => {
                    // build 与 reload 读到的内容可能不一致（文件恰在轮换中）：
                    // 不记 loaded_pem，下一次 reload 会重新读取并判断。
                    cache.loaded_pem.remove(&fp);
                }
                _ => {}
            }
            remember_built(&mut cache, fp.clone(), stamp, plugin.clone());
            cache.last_good.insert(fp, plugin.clone());
            Ok(plugin)
        }
        Err(e) => {
            // 证书被轮换/临时读不到时，保留上一次可用配置（上游 Reload 同语义）。
            // 首次启动没有 last_good：错误照常上抛，precheck 不会变绿。
            if let Some(old) = cache.last_good.get(&fp).cloned() {
                warn!(
                    proxy = %p.name,
                    plugin = kind,
                    "桥接插件证书加载失败，继续使用上次成功加载的 TLS 配置：{e:#}"
                );
                // 把旧配置挂到当前时间戳下：在修好证书/再次 reload 之前，
                // 新连接直接复用旧证书，不必每条连接都重试一次必然失败的解析。
                remember_built(&mut cache, fp, stamp, old.clone());
                return Ok(old);
            }
            Err(e)
        }
    }
}

/// 写 `built` 缓存；到上限时整体清空（与旧实现一致，旧指纹的 `last_good` 保留）。
fn remember_built(
    cache: &mut BridgeCache,
    fp: BridgeFingerprint,
    stamp: Option<FileStamp>,
    plugin: Plugin,
) {
    if cache.built.len() >= 512 {
        cache.built.clear();
    }
    cache.built.insert((fp, stamp), plugin);
}

/// reload 时对一个桥接插件证书刷新结果的报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeCertReload {
    /// 代理原始名。
    pub proxy: String,
    /// 插件类型（`https2http` / `https2https` / `tls2raw`）。
    pub plugin: String,
    /// `None` = 成功（含内容未变、继续沿用旧配置）；`Some` = 读/解析失败，
    /// 旧证书仍在使用，调用方应把错误写进代理状态并记录日志。
    pub error: Option<String>,
}

/// 强制重读一条入站 TLS 桥接插件的证书；返回 `Some(错误)` 时旧配置保持不变。
fn reload_bridge_certificate(kind: &str, p: &ProxyConfig) -> Option<String> {
    let Some((crt, key)) = pinned_cert_paths(p) else {
        // 官方 `httpsserver.Server.Reload`：crtPath/keyPath 任一为空直接 return nil
        // （自签配置没有文件可重读）。
        return None;
    };
    let fp = bridge_fingerprint(kind, p);
    let before = match read_pem_pair_detailed(crt, key) {
        Ok(pair) => pair,
        Err(e) => return Some(format!("reload plugin {kind}: {e:#}")),
    };

    {
        let mut cache = bridge_cache().lock().unwrap_or_else(|e| e.into_inner());
        let same_content = cache
            .loaded_pem
            .get(&fp)
            .is_some_and(|(old_crt, old_key)| old_crt == &before.0 && old_key == &before.1);
        if same_content {
            // 与官方 bytes.Equal 分支一致：内容没变就不重建 ServerConfig，只把
            // 之前的 reload 错误清掉（调用方看到 None 即清），并确保连接路径在
            // 当前时间戳下仍能命中旧插件（例如上一次 reload 失败时留下的是
            // 旧时间戳的条目）。
            if let Some(old) = cache.last_good.get(&fp).cloned() {
                let stamp = cert_stamp(crt, key);
                remember_built(&mut cache, fp, stamp, old);
                return None;
            }
        }
    }

    // 内容变了（或没有上次成功加载的记录）：沿用与 `build` 相同的构造路径，
    // 保证 TLS 配置的每个细节与首次加载一致。
    let built = crate::plugin_bridge::build(kind, p).map(Plugin::Bridge);
    let mut cache = bridge_cache().lock().unwrap_or_else(|e| e.into_inner());
    match built {
        Ok(plugin) => {
            // build 自己会再读一次文件；若前后两次读到的内容一致才记录 loaded_pem，
            // 否则下一次 reload 重新判断（避免把不同次读取的内容错配）。
            let after = read_pem_pair(crt, key);
            let same_pem = after.as_ref() == Some(&before);
            let stamp = cert_stamp(crt, key);
            // 同一指纹旧时间戳的条目已过时，清掉避免它们以后被误命中。
            cache.built.retain(|(fp_key, _), _| fp_key != &fp);
            remember_built(&mut cache, fp.clone(), stamp, plugin.clone());
            cache.last_good.insert(fp.clone(), plugin);
            if same_pem {
                cache.loaded_pem.insert(fp, before);
            } else {
                cache.loaded_pem.remove(&fp);
            }
            None
        }
        Err(e) => {
            let err = format!("reload plugin {kind}: {e:#}");
            if let Some(old) = cache.last_good.get(&fp).cloned() {
                // 保留旧证书：下一次连接仍能正常握手（在修好文件或再次 reload 之前，
                // 不再每条连接都重试解析）。
                let stamp = cert_stamp(crt, key);
                remember_built(&mut cache, fp, stamp, old);
            }
            Some(err)
        }
    }
}

/// 配置 reload 时强制重读所有入站 TLS 桥接插件（`https2http` / `https2https` /
/// `tls2raw`）的证书文件，**不看 mtime + size**，对齐官方 v0.72.1 reload 对每个
/// 运行中插件调用 `Reload()` 的行为。
///
/// * 内容与上次成功加载的 PEM 相同 ⇒ 复用原 `ServerConfig`（不清 session ticket）；
/// * 内容变了且能解析 ⇒ 换新证书，之后的连接用新证书；已建立连接不受影响；
/// * 读/解析失败 ⇒ 保留旧证书并返回错误，供 `reload.rs` 写代理状态 + 日志。
///
/// 只在配置 reload 时调用；普通工作连接仍走 [`cached_bridge_plugin`] 的元数据
/// 缓存，不会每条连接都读证书文件。
pub fn reload_bridge_certificates(proxies: &[ProxyConfig]) -> Vec<BridgeCertReload> {
    let mut out = Vec::new();
    for p in proxies {
        let kind = p.plugin.trim().to_ascii_lowercase();
        if !has_inbound_tls(&kind) {
            continue;
        }
        out.push(BridgeCertReload {
            proxy: p.name.clone(),
            plugin: kind.clone(),
            error: reload_bridge_certificate(&kind, p),
        });
    }
    out
}

// ---------------------------------------------------------------------------
// 通用的小工具
// ---------------------------------------------------------------------------

/// 把握手时多读到的字节拼回工作流最前面。
///
/// `FrpConn::into_stream` 交还的 `leftover` 是用户首包，不是可选优化；任何
/// 把工作流直接 relay / 交给对端的插件都必须先经这里还原，否则开头的字节
/// 会静默丢失。
#[allow(dead_code)]
fn with_leftover(stream: BoxStream, leftover: Vec<u8>) -> BoxStream {
    if leftover.is_empty() {
        stream
    } else {
        Box::pin(nfrp_common::frp::stream::PrefixedStream::new(
            leftover, stream,
        ))
    }
}

/// 把配置里的 Unix 套接字路径转换成 `tokio::net::UnixStream` 能识别的形式。
///
/// Linux / Android 的抽象命名空间套接字在 Go / frp 配置里写前导 `@`
/// （官方 `unixPath = "@name"`）；Go 的 `SockaddrUnix` 会把它当作抽象名，
/// 而 tokio 只把前导 NUL 字节当作抽象名。不转换的话 `@name` 会被当成当前
/// 目录下名为 `@name` 的普通文件，连接必报 ENOENT —— 官方 frpc 能连上的
/// 配置到 NFRP 就是 100% 失败。这里与 Go 保持同一判据：仅在 Linux / Android
/// 上把前导 `@` 换成前导 NUL，其余字节原样保留；普通文件系统路径以及已经
/// 用前导 NUL 写的 tokio 形式都不动。其它 Unix 平台没有抽象命名空间，
/// `@name` 仍按普通相对路径处理。
#[cfg(unix)]
fn unix_socket_target(path: &Path) -> std::borrow::Cow<'_, Path> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let bytes = path.as_os_str().as_bytes();
        if let Some(name) = bytes.strip_prefix(b"@") {
            let mut raw = Vec::with_capacity(bytes.len());
            raw.push(0);
            raw.extend_from_slice(name);
            return std::borrow::Cow::Owned(PathBuf::from(std::ffi::OsString::from_vec(raw)));
        }
    }
    std::borrow::Cow::Borrowed(path)
}

/// Windows 上连接 AF_UNIX 流套接字，并包成 Tokio 的 `TcpStream`。
///
/// Tokio 的 `UnixStream` 目前只在 Unix 上提供（mio 的 Unix 套接字实现）。
/// Windows 10+ 的 AF_UNIX `SOCK_STREAM` 与 TCP 共用 Winsock 句柄，mio 在
/// Windows 上的 IOCP / AFD 轮询对它同样适用；`tokio::net::TcpStream::from_std`
/// 只是把句柄注册进 reactor，读写走 `recv` / `send`、关闭走 `shutdown`，都不
/// 依赖地址族（本机 Windows 11 实测可用，见
/// `unix_domain_socket_windows_writes_proxy_v2_then_relays`）。
/// 连接本身是同步的（AF_UNIX 不涉及网络往返），放进 `spawn_blocking` 避免
/// 占用运行时线程。
#[cfg(windows)]
async fn connect_unix_socket_windows(path: &Path) -> std::io::Result<tokio::net::TcpStream> {
    use std::os::windows::io::{FromRawSocket, IntoRawSocket};

    let path = path.to_path_buf();
    let sock = tokio::task::spawn_blocking(move || -> std::io::Result<socket2::Socket> {
        let sock = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        // `SockAddr::unix` 在 Windows 上按 UTF-8 路径构造 `sockaddr_un`。
        sock.connect(&socket2::SockAddr::unix(&path)?)?;
        Ok(sock)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("AF_UNIX 连接任务失败：{e}")))??;

    sock.set_nonblocking(true)?;
    let raw = sock.into_raw_socket();
    // SAFETY: `raw` 是刚连上的 AF_UNIX `SOCK_STREAM` Winsock 句柄。Windows 上
    // `std::net::TcpStream` 只是该句柄的薄包装；`from_raw_socket` 接管所有权，
    // 之后由 `TcpStream` 关闭。调用前已设为非阻塞。
    let std_stream = unsafe { std::net::TcpStream::from_raw_socket(raw) };
    tokio::net::TcpStream::from_std(std_stream)
}

/// 带预读缓冲的读写器：握手阶段读出来的多余字节要还给后续流程。
struct Io {
    inner: BoxStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Io {
    fn new(inner: BoxStream, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            buf: leftover,
            pos: 0,
        }
    }

    /// 读一个字节。
    async fn u8(&mut self) -> std::io::Result<u8> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    async fn read_exact(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        let mut filled = 0usize;
        // 先消化预读缓冲
        while filled < out.len() && self.pos < self.buf.len() {
            out[filled] = self.buf[self.pos];
            self.pos += 1;
            filled += 1;
        }
        if filled < out.len() {
            self.inner.read_exact(&mut out[filled..]).await?;
        }
        Ok(())
    }
}

/// 解析 `host:port`；`host` 可以是域名或 IP（含 IPv6 的方括号形式），
/// 端口缺省时按 `default_port` 补。
pub fn parse_authority(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        // [::1]:8080
        let (v6, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        (v6.to_string(), port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
                (h.to_string(), p.parse().ok()?)
            }
            _ => (s.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

/// 从一行 HTTP 头里取出 `Proxy-Authorization` 的值。
///
/// **只按小写比对头名，值保持原样**。
///
/// # 原先为什么错了
///
/// 原写法是 `l.to_ascii_lowercase().strip_prefix("proxy-authorization:")`
/// —— `to_ascii_lowercase()` 作用在**整行**上，取出来的值
/// **已经被小写化**，且没有任何地方还原。
///
/// 而下游 [`basic_ok`] 用的是大小写**敏感**的
/// `v.strip_prefix("Basic ")` ⇒ 小写化后的 `"basic amc6amc="`
/// **永远比不上** `"Basic "` ⇒ `basic_ok()` 恒返回 false。
///
/// # 实际症状（实测复现，`tmp/audit6-g/t11_auth_final.py`）
///
/// **只要配了 `pluginUser`/`pluginPassword`，`http_proxy` 插件就恒回
/// `407 Proxy Authentication Required`，功能完全不可用** ——
/// 无论客户端发哪种凭证形态（`Basic` / `basic` / `BASIC` / 无关值）都是 407。
/// 去掉 username 后同一份配置立刻 `200 OK`（证明通道本身是通的）；
/// 横向对照 `socks5`（另一条代码路径、无小写化）认证正常
/// ⇒ 这是 `http_proxy` 独有的 bug。
///
/// # 修法
///
/// 头名本来就**大小写不敏感**（RFC 7230 §3.2），所以拿小写副本去
/// **匹配头名**是对的；错的是从那个小写副本里**取值**。
/// 现在按小写副本判断"是不是这个头"，再从**原行**上切出值。
///
/// 这与 INI 段名/键名大小写属**同一类**
///   "大小写处理不一致"：一个把该敏感的弄成不敏感，
///   一个把该保留原样的弄成了小写。
///
/// 单独成函数（而不是留在 async 处理函数里内联）是为了**让它可被单测覆盖** ——
/// 原先的 `basic_auth_rules` 测试直接调 `basic_ok`，**绕过了**出 bug 的
/// 头部解析，所以那个 bug 一直没被测出来。
fn proxy_auth_from_line(l: &str) -> Option<String> {
    // 头名大小写不敏感 ⇒ 用副本判断
    if !l.to_ascii_lowercase().starts_with("proxy-authorization:") {
        return None;
    }
    // 值必须从**原行**取，保留 `Basic ` 的原始大小写
    let raw = l.split_once(':').map(|(_, rest)| rest).unwrap_or("");
    Some(raw.trim().to_string())
}

/// 校验 HTTP 代理的 Basic 认证；不需要认证时直接放行。
fn basic_ok(header_value: Option<&str>, user: &str, passwd: &str) -> bool {
    // 官方 `http_proxy.go` 只要 `HTTPUser` 或 `HTTPPassword` **任一**非空就要求
    // 认证（`if HTTPUser == "" && HTTPPassword == "" { return true }`）。
    // 此前这里只看用户名：只配 `httpPassword` 时等同于完全敞开，与官方、
    // `static_file` 和面板认证的「任一非空」口径不一致。
    if user.is_empty() && passwd.is_empty() {
        return true;
    }
    let Some(v) = header_value else {
        return false;
    };
    // 官方 `HTTPProxy.Auth` 只用 `strings.SplitN(header, " ", 2)`，**不校验
    // scheme**（`basic` / `Bearer` / 任意前缀只要能解出 `user:pass` 都接受）。
    let Some((_scheme, encoded)) = v.split_once(' ') else {
        return false;
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(got) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((got_user, got_pass)) = got.split_once(':') else {
        return false;
    };
    // 定长比较，别让攻击者用响应时间把密码一位位试出来
    constant_time_eq(got_user, user) && constant_time_eq(got_pass, passwd)
}

/// 只有「解码成功但用户名/密码不匹配」时官方才 `time.Sleep(200ms)`；
/// 没带凭据、坏 base64、没有冒号都是立刻 407。
fn proxy_auth_mismatch(header_value: Option<&str>, user: &str, passwd: &str) -> bool {
    let Some(v) = header_value else {
        return false;
    };
    let Some((_scheme, encoded)) = v.split_once(' ') else {
        return false;
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(got) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((got_user, got_pass)) = got.split_once(':') else {
        return false;
    };
    !(constant_time_eq(got_user, user) && constant_time_eq(got_pass, passwd))
}

/// Go `http.Server` 重复 Host 的 400 响应（official v0.72.1 实测原样）。
const TOO_MANY_HOST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

fn constant_time_eq(a: &str, b: &str) -> bool {
    nfrp_common::frp::msg::constant_time_eq(a, b)
}

// ---------------------------------------------------------------------------
// http_proxy
// ---------------------------------------------------------------------------

mod http_proxy {
    use super::*;
    use nfrp_common::http_relay::{
        body_length, has_no_body, is_chunked, relay_body, relay_request_body, strip_hop_by_hop,
        transfer_encoding_is_unsupported, validate_request_framing, validate_response_framing,
        wants_keep_alive, GzipDecoder, HeadParts, HttpIo,
    };

    /// 等上游侧的一个步骤完成，同时把访客侧预读的字节留在 `io` 的缓冲里。
    ///
    /// 与 `plugin_bridge::Bridge::wait_upstream` 同一条约束：`io.fill()` 把
    /// 读到的字节留在 `io` 自己的缓冲里（取消安全），所以哪怕读到的是访客
    /// 提前发来的下一条流水线请求也不会丢；两路都只会在真正没事可做时挂起。
    ///
    /// 访客发完请求后直接关写半部（`shutdown`）也很常见：它只是不再发请求，
    /// 仍然在读响应。这里不能把写半部 EOF 当成“撤离”而丢掉当前响应；记下
    /// EOF 后继续等上游，已读到缓冲里的流水线请求也照常处理。
    async fn wait_upstream<T, S>(
        io: &mut HttpIo<S>,
        peer_eof: &mut bool,
        fut: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut fut = std::pin::pin!(fut);
        loop {
            if *peer_eof {
                return fut.await;
            }
            tokio::select! {
                r = &mut fut => return r,
                n = io.fill() => {
                    if n? == 0 {
                        *peer_eof = true;
                        continue;
                    }
                    if io.available() > 32 * 1024 * 1024 {
                        bail!("等待上游响应时客户端缓冲超过 32 MiB");
                    }
                }
            }
        }
    }

    /// 处理一条 HTTP 代理连接。
    ///
    /// 与官方 `http.Server` + `DefaultTransport.RoundTrip` 对齐：**同一条
    /// 连接上的每个请求都要重新认证、解析、改写和路由**。只读一条头、然后
    /// 把剩余字节裸转给第一个上游（Round 24 的行为）会让 keep-alive 的第二个
    /// 请求带着绝对 URI / 原 Host / Proxy-Authorization 直接打到第一个源站，
    /// 跨 authority 时根本走不到第二个源站。
    ///
    /// 每条非 CONNECT 请求各自拨一条上游连接、转发完请求体后读回完整响应
    /// （含 1xx 中间响应与正确的 framing 判定），再按访客的 keep-alive 意图
    /// 决定是否继续循环。上游那一跳的 `Connection: close` 只描述上游连接，
    /// 不能原样回显给访客（否则一条 visitor 连接只能发一个请求）。
    pub async fn serve(
        stream: BoxStream,
        leftover: Vec<u8>,
        user: &str,
        passwd: &str,
        dns_server: &str,
    ) -> Result<()> {
        let mut io = HttpIo::with_prefill(stream, leftover);
        // 访客是否已经关闭写半部；关闭后不再有新的请求，但已收到的流水线
        // 请求和当前请求的响应仍要处理完。
        let mut peer_eof = false;

        loop {
            // 请求行 + 头部。官方 `http.Server` 设了 60s 的 `ReadHeaderTimeout`；
            // 这里用同样的上限，半截请求头不会把任务永久占住。
            let lines = tokio::time::timeout(std::time::Duration::from_secs(60), io.read_head())
                .await
                .context("等待 HTTP 代理请求头超时")??;
            let Some(lines) = lines else {
                // 对端连上就关（健康检查 / 空连接），或 keep-alive 连接正常收尾。
                return Ok(());
            };

            let mut req = HeadParts::parse(&lines)?;
            let method = req.start_token(0).unwrap_or("").to_string();
            let target = req.start_token(1).unwrap_or("").to_string();

            // Go `http.Server` 在 handler / Auth 之前就拒绝重复 Host。
            if req.count("host") > 1 {
                io.stream.write_all(TOO_MANY_HOST_RESPONSE).await?;
                io.stream.flush().await?;
                let _ = io.stream.shutdown().await;
                return Ok(());
            }
            // Go `http.Server` 在进入 handler 前自己处理 `OPTIONS *`（因此
            // 不触发 http_proxy 的 Auth）：官方实测 200 + CL0。
            if method.eq_ignore_ascii_case("OPTIONS") && target == "*" {
                let body = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nDate: {}\r\n\r\n",
                    static_file::format_http_date(std::time::SystemTime::now())
                );
                io.stream.write_all(body.as_bytes()).await?;
                io.stream.flush().await?;
                let _ = io.stream.shutdown().await;
                return Ok(());
            }

            // 每个请求都要认证：Go 的 ServeHTTP 每条请求都会调 Auth，凭据不能
            // 在 keep-alive 连接上“一次认证、永久有效”。官方对 CONNECT 与普通
            // 请求的 407 形状不同（见下）。
            let mut proxy_auth: Option<String> = None;
            for l in &lines {
                if let Some(v) = proxy_auth_from_line(l) {
                    proxy_auth = Some(v);
                }
            }
            if !basic_ok(proxy_auth.as_deref(), user, passwd) {
                if proxy_auth_mismatch(proxy_auth.as_deref(), user, passwd) {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                if method.eq_ignore_ascii_case("CONNECT") {
                    io.stream
                        .write_all(
                            b"HTTP/1.1 407 Not authorized\r\nConnection: close\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await?;
                } else {
                    io.stream
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                }
                io.stream.flush().await?;
                let _ = io.stream.shutdown().await;
                return Ok(());
            }

            if method.eq_ignore_ascii_case("CONNECT") {
                // 官方 handleConnectReq：dial 失败回 400 + CL0；成功写
                // `HTTP/1.1 200 OK\r\n\r\n` 后进入裸流对拷（不是
                // "200 Connection established"）。
                let Some((host, port)) = parse_authority(&target, 443) else {
                    io.stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    io.stream.flush().await?;
                    let _ = io.stream.shutdown().await;
                    return Ok(());
                };
                let mut upstream = match connect_upstream(&host, port, dns_server).await {
                    Ok(s) => s,
                    Err(e) => {
                        debug!("http_proxy: CONNECT 拨号失败：{e:#}");
                        io.stream
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                            .await?;
                        io.stream.flush().await?;
                        let _ = io.stream.shutdown().await;
                        return Ok(());
                    }
                };
                io.stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                io.stream.flush().await?;
                // `leftover` / 预读缓冲里可能已经带着隧道首包；直接 relay 会把
                // 它们丢掉，必须先拼回客户端流的最前面。
                let pending = io.take_buffered();
                let mut client = with_leftover(io.stream, pending);
                util::relay_between(&mut client, &mut upstream).await?;
                return Ok(());
            }

            let client_keep = wants_keep_alive(&req);
            let client_http_1_0 = req
                .start_token(2)
                .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));
            let method_is_head = method.eq_ignore_ascii_case("HEAD");
            // 官方 `http_proxy` 用 `http.DefaultTransport`：未带 `Accept-Encoding`、
            // 无 Range、非 HEAD 时自动加 `Accept-Encoding: gzip` 并透明解压；
            // 未带 User-Agent 时 Transport 补 `Go-http-client/1.1`。
            let auto_gzip = !method_is_head
                && req
                    .get("accept-encoding")
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                && req.get("range").map(str::trim).unwrap_or("").is_empty();
            if auto_gzip {
                req.set("Accept-Encoding", "gzip");
            }
            if req.get("user-agent").is_none() {
                req.set("User-Agent", "Go-http-client/1.1");
            }

            // 官方 `http_proxy` 用 `http.DefaultTransport.RoundTrip(req)`：
            // 任意 scheme 都会先解析（不支持的 scheme 回 500 而不是断连）；
            // http/https 会拨对应端口，https 还要校验上游证书。
            let parsed_target = parse_proxy_target(&target);
            if parsed_target.scheme != "http" && parsed_target.scheme != "https" {
                let body = format!("unsupported protocol scheme \"{}\"\n", parsed_target.scheme);
                write_plain_error(&mut io.stream, "500 Internal Server Error", &body).await?;
                let _ = io.stream.shutdown().await;
                return Ok(());
            }
            let is_https = parsed_target.scheme == "https";
            let Some((host, port)) =
                parse_authority(&parsed_target.authority, if is_https { 443 } else { 80 })
            else {
                let body = if parsed_target.authority.is_empty() {
                    "http: no Host in request URL\n".to_string()
                } else {
                    format!(
                        "http: invalid Host in request URL: {}\n",
                        parsed_target.authority
                    )
                };
                write_plain_error(&mut io.stream, "500 Internal Server Error", &body).await?;
                let _ = io.stream.shutdown().await;
                return Ok(());
            };
            let authority = parsed_target.authority;
            let origin = parsed_target.origin;

            // RFC 7230 §3.3.3 / 官方 Go net/http：请求同时带 `Transfer-Encoding`
            // 与 `Content-Length` 时以 TE 为准（官方实测上游只收到
            // `Transfer-Encoding: chunked`，CL 被忽略）。这里同样先删掉 CL 再
            // 校验，否则会把官方能正常转发的 CL+TE 误判成 400。
            if req.get("transfer-encoding").is_some()
                && req.count("content-length") > 0
                && !transfer_encoding_is_unsupported(&req)
            {
                req.remove("content-length");
            }

            // 其余冲突 framing（重复 CL、无法识别的 TE）在连接上游之前失败关闭，
            // 避免双方对请求体边界理解不一致。
            if let Err(why) = validate_request_framing(&req) {
                write_plain_error(&mut io.stream, "400 Bad Request", &format!("{why}\n")).await?;
                let _ = io.stream.shutdown().await;
                bail!("http_proxy 请求 framing 非法：{why}");
            }

            // 客户端在等 `100 Continue` 才肯发 body 时，不能一边拿着上游还没
            // 读的 100、一边阻塞读客户端 body —— 双方会互等（旧实现要等客户端
            // 的 ExpectContinueTimeout 才继续）。与 plugin_bridge 同口径：自己
            // 立刻确认继续，并把 Expect 摘掉，让上游直接收正常请求。
            if req
                .get("expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                io.stream
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                io.stream.flush().await?;
                req.remove("expect");
            }

            let head = forward_request_head(&mut req, &authority, &origin)?;
            let connected: Result<HttpIo<BoxStream>> = if is_https {
                connect_tls_upstream(&host, port, dns_server)
                    .await
                    .map(HttpIo::new)
            } else {
                connect_upstream(&host, port, dns_server)
                    .await
                    .map(|s| HttpIo::new(Box::pin(s) as BoxStream))
            };
            let mut up = match connected {
                Ok(u) => u,
                Err(e) => {
                    // 官方 `HTTPHandler`：DefaultTransport.RoundTrip 失败时
                    // `http.Error(rw, err.Error(), 500)`，不能静默关连接。
                    let body = format!("{e:#}\n");
                    write_plain_error(&mut io.stream, "500 Internal Server Error", &body).await?;
                    // 与 static_file 同样显式优雅关闭：否则 yamux 可能丢掉
                    // 错误响应体尾部（live 经 frps 探针曾看到 500 只有头）。
                    let _ = io.stream.shutdown().await;
                    return Ok(());
                }
            };
            up.stream.write_all(&head).await?;
            // 读头阶段预读进缓冲的正文（或 leftover 里的首包）必须排在后续字节
            // 之前送给上游；`relay_request_body` 直接从 `io` 的缓冲里消费。
            relay_request_body(&mut io, &mut up.stream, &req).await?;
            up.stream.flush().await?;

            let mut resp = loop {
                let resp_head = wait_upstream(&mut io, &mut peer_eof, up.read_head()).await?;
                let Some(resp_lines) = resp_head else {
                    bail!("上游 {authority} 在返回任何响应之前就关闭了连接");
                };
                let r = HeadParts::parse(&resp_lines)?;

                // 上游响应 framing 校验（重复 CL / CL+TE / 不支持的 TE）：
                // 与 server vhost、plugin_bridge 同口径，失败关闭并回 502。
                if let Err(why) = validate_response_framing(&r) {
                    debug!("http_proxy: 上游响应 framing 非法，拒绝转发并回 502：{why}");
                    let body = format!("上游返回的响应报头不合法（framing 走私风险）：{why}\n");
                    write_plain_error(&mut io.stream, "502 Bad Gateway", &body).await?;
                    let _ = io.stream.shutdown().await;
                    return Ok(());
                }

                let code = r.start_token(1).unwrap_or("");
                // 官方 `http_proxy` 走 `http.DefaultTransport.RoundTrip`，
                // 103/102 等 1xx（101 除外）由 Transport 自己消费，不会转给
                // 访客；继续读同一上游的最终响应。
                if code.starts_with('1') && code != "101" {
                    continue;
                }

                break r;
            };

            let cl_values: Vec<String> = resp
                .get_all("content-length")
                .into_iter()
                .map(str::to_string)
                .collect();
            // 新 common 的 `strip_hop_by_hop` 已按 Go `fixLength` 口径规范化
            // framing（chunked 时删 CL、相同重复 CL 合并、无正文状态删 CL/TE）。
            // 在剥头之前先记下原始语义，后面只补回被 `Connection` 点名剥掉的
            // framing 头；不能把规范化结果又加回去（CL+TE 会重新变成双头）。
            let response_is_chunked = is_chunked(&resp);
            let response_no_body = has_no_body(&resp);
            let response_len = body_length(&resp);

            let switched = resp.start_token(1) == Some("101");
            let gzip_ce = auto_gzip
                && !switched
                && !response_no_body
                // Go Transport：`hasBody := method != HEAD && ContentLength != 0`；
                // 合法 CL0 / 204 / 304 不解压也不删 CE/CL（空 gzip body 会解压失败）。
                && response_len != Some(0)
                && resp
                    .get("content-encoding")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
            let gzip_decode = gzip_ce && !method_is_head && !response_no_body && !switched;
            let upgrade_value = resp.get("upgrade").map(str::to_string);

            // 无 CL 的响应（chunked / EOF 定界 / 自动 gzip）：Go `http.Server`
            // 会把小于 2KB 的响应在 handler 返回后自动写回 Content-Length。
            // 为对齐官方（/echo、/chunked、/gzip 均回 CL），读完这类响应再定界；
            // 有显式 CL 的响应仍按原样流式转发。
            let needs_buffer = !switched
                && !method_is_head
                && !response_no_body
                && (gzip_decode || response_is_chunked || response_len.is_none());
            let mut buffered: Option<Vec<u8>> = None;
            let mut streaming: Option<(Vec<u8>, ProxyBodyReader)> = None;
            if needs_buffer {
                let (initial, eof, reader) = read_initial_proxy_body(
                    &mut up,
                    response_is_chunked,
                    response_len,
                    gzip_decode,
                )
                .await?;
                if eof {
                    buffered = Some(initial);
                } else {
                    streaming = Some((initial, reader));
                }
            }

            // 访客侧的 keep-alive 只看访客自己的意愿和响应边界是否可界定；
            // 上游那一跳的连接是每条请求新拨、用完即弃的，它的
            // `Connection: close` 不代表访客也要关（Go `http.Server` 同理）。
            let framed = has_no_body(&resp)
                || is_chunked(&resp)
                || body_length(&resp).is_some()
                || switched
                || gzip_decode
                || method_is_head
                || buffered.is_some()
                || streaming.is_some();
            let gzip_out_chunked = gzip_decode && !client_http_1_0;
            let body_chunked_out = streaming.is_some() && !client_http_1_0;
            let keep = client_keep && framed && (streaming.is_none() || body_chunked_out);
            let server_http_1_0 = resp
                .start_token(0)
                .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));

            // 先剥逐跳头，再补回可能被 `Connection` 点名的 framing 头，最后
            // 才写我们自己的 `Connection`（否则刚写的会被剥掉）。
            strip_hop_by_hop(&mut resp);
            if gzip_ce {
                // Go Transport 自己协商的 gzip：删 CE/CL；解压后无 CL，
                // HTTP/1.1 用 chunked，HTTP/1.0 只能 close 定界。
                resp.remove("content-encoding");
                resp.remove("content-length");
            }
            if let Some(body) = &buffered {
                resp.remove("transfer-encoding");
                resp.remove("content-length");
                resp.set("Content-Length", &body.len().to_string());
            } else if let Some((initial, _)) = &streaming {
                // 超过 ~2KiB 仍在到达：Go `http.Server` 此时刷出响应头并改用
                // chunked 流式发送（HTTP/1.0 不能 chunked -> close 定界）。
                resp.remove("content-length");
                resp.remove("transfer-encoding");
                if body_chunked_out {
                    resp.set("Transfer-Encoding", "chunked");
                }
                let _ = initial;
            } else if !response_no_body {
                if gzip_decode {
                    resp.remove("content-length");
                    resp.remove("transfer-encoding");
                    if gzip_out_chunked {
                        resp.set("Transfer-Encoding", "chunked");
                    }
                } else if response_is_chunked {
                    if resp.count("transfer-encoding") == 0 {
                        resp.set("Transfer-Encoding", "chunked");
                    }
                    resp.remove("content-length");
                } else if resp.count("content-length") == 0 && !gzip_ce {
                    if let Some(v) = cl_values.first() {
                        resp.set("Content-Length", v);
                    }
                }
            }
            if switched {
                resp.set("Connection", "Upgrade");
                if let Some(v) = &upgrade_value {
                    resp.set("Upgrade", v);
                }
            } else if !keep {
                resp.set("Connection", "close");
            } else if client_http_1_0 || server_http_1_0 {
                resp.set("Connection", "keep-alive");
            }

            io.stream.write_all(&resp.to_bytes()).await?;
            io.stream.flush().await?;

            if switched {
                debug!("http_proxy: 上游 101 协议升级，转入裸流对拷");
                let early_client = io.take_buffered();
                if !early_client.is_empty() {
                    up.stream.write_all(&early_client).await?;
                }
                let early_upstream = up.take_buffered();
                if !early_upstream.is_empty() {
                    io.stream.write_all(&early_upstream).await?;
                }
                io.stream.flush().await?;
                util::relay_between(&mut io.stream, &mut up.stream).await?;
                return Ok(());
            }

            if let Some(body) = &buffered {
                io.stream.write_all(body).await?;
                io.stream.flush().await?;
            } else if let Some((initial, mut reader)) = streaming.take() {
                // 已超过初始缓冲：按 Go `http.Server` 的 chunked 流式节奏转发。
                // 每个 DATA 块后 flush，SSE 的首块不必等上游 EOF。
                if body_chunked_out {
                    if !initial.is_empty() {
                        let size = format!("{:x}\r\n", initial.len());
                        io.stream.write_all(size.as_bytes()).await?;
                        io.stream.write_all(&initial).await?;
                        io.stream.write_all(b"\r\n").await?;
                        io.stream.flush().await?;
                    }
                    while let Some(chunk) = reader.next_output(&mut up).await? {
                        if chunk.is_empty() {
                            continue;
                        }
                        let size = format!("{:x}\r\n", chunk.len());
                        io.stream.write_all(size.as_bytes()).await?;
                        io.stream.write_all(&chunk).await?;
                        io.stream.write_all(b"\r\n").await?;
                        io.stream.flush().await?;
                    }
                    io.stream.write_all(b"0\r\n\r\n").await?;
                    io.stream.flush().await?;
                } else {
                    if !initial.is_empty() {
                        io.stream.write_all(&initial).await?;
                    }
                    io.stream.flush().await?;
                    while let Some(chunk) = reader.next_output(&mut up).await? {
                        if chunk.is_empty() {
                            continue;
                        }
                        io.stream.write_all(&chunk).await?;
                        io.stream.flush().await?;
                    }
                    io.stream.flush().await?;
                }
            } else if !method_is_head {
                if gzip_decode {
                    nfrp_common::http_relay::relay_gzip_body(
                        &mut up,
                        &mut io.stream,
                        response_is_chunked,
                        response_len,
                        gzip_out_chunked,
                    )
                    .await?;
                } else {
                    relay_body(&mut up, &mut io.stream, &resp).await?;
                }
                io.stream.flush().await?;
            }

            if !keep {
                // 与 static_file 同理：显式 shutdown 才保证 yamux 把最后一段
                // 响应体完整送出（live 经 frps 偶发看到有头无体）。
                let _ = io.stream.shutdown().await;
                return Ok(());
            }
        }
    }

    /// 把非 CONNECT 的代理请求改写成发给上游的报文。
    ///
    /// Round 24 之前这里只保留请求行，另拼一个不带端口的 `Host` 和
    /// `Connection: close`：`X-Probe` / `Cookie` / `Authorization` 等端到端头
    /// 全丢，`Content-Length` / `Transfer-Encoding` 也没了，POST 正文会被上游
    /// 当成下一条请求。现在与官方 `removeProxyHeaders` + `DefaultTransport`
    /// 的口径对齐：
    ///
    /// * 请求行改成 origin-form（`GET /path?q HTTP/1.1`）；
    /// * `Host` 取绝对 URI 的 authority（保留非默认端口，覆盖客户端原值）；
    /// * 端到端头原样保留（含重复头），逐跳头与 `Proxy-*` 摘除；
    /// * `Content-Length` / `Transfer-Encoding` framing 保留，正文由调用方
    ///   原样流式转发，不经过分块/解块改写；
    /// * `Connection` 是逐跳头：按客户端意图（`req.Close`）重新表达，
    ///   HTTP/1.1 keep-alive 不写 Connection，HTTP/1.0 才显式 keep-alive。
    pub(super) fn forward_request_head(
        req: &mut HeadParts,
        authority: &str,
        origin: &str,
    ) -> Result<Vec<u8>> {
        let method = req.start_token(0).unwrap_or("").to_string();
        let version = req.start_token(2).unwrap_or("HTTP/1.1").to_string();
        let client_wants_close = !wants_keep_alive(req);
        let http_1_0 = version.eq_ignore_ascii_case("HTTP/1.0");

        // `Connection` 里点名的字段也会被 `strip_hop_by_hop` 摘掉；若点的
        // 恰好是 framing 头，必须先留底再补回，不能让剥逐跳头把体边界丢掉。
        let cl_values: Vec<String> = req
            .get_all("content-length")
            .into_iter()
            .map(str::to_string)
            .collect();
        let te_values: Vec<String> = req
            .get_all("transfer-encoding")
            .into_iter()
            .map(str::to_string)
            .collect();

        // 逐跳头（Connection 及其点名项、Keep-Alive、Proxy-*、TE、Trailer、
        // Upgrade）全部摘除。`Transfer-Encoding` 不在 HOP_BY_HOP 里，chunked
        // 的线格式后面还要原样交给上游。
        strip_hop_by_hop(req);
        // 官方 removeProxyHeaders 还删了非标准的复数写法 `Trailers`；标准
        // 的 `Trailer` 已随 HOP_BY_HOP 摘掉，这里保持同一口径。
        req.remove("trailers");

        if req.count("content-length") == 0 {
            for v in cl_values {
                req.headers.push(("Content-Length".to_string(), v));
            }
        }
        if req.count("transfer-encoding") == 0 {
            for v in te_values {
                req.headers.push(("Transfer-Encoding".to_string(), v));
            }
        }

        // 绝对 URI → origin-form；Host 保留端口。官方 `RoundTrip` 用的是
        // `req.URL.Host`，客户端自己写的 Host 在绝对 URI 模式下不作数。
        req.start_line = format!("{method} {origin} {version}");
        req.remove("host");
        // 放在请求行之后（与官方 `Request.Write` 的字段顺序一致），
        // 便于对原始报文的测试按 `请求行\r\nHost: ...` 检查。
        req.headers
            .insert(0, ("Host".to_string(), authority.to_string()));

        // 官方先 `req.Header.Del("Connection")`，再由 Transport 按 `req.Close`
        // 决定是否补 `Connection: close`；keep-alive 的 HTTP/1.1 请求不写
        // Connection（默认长连接），HTTP/1.0 才需要显式 keep-alive。
        if client_wants_close {
            req.set("Connection", "close");
        } else if http_1_0 {
            req.set("Connection", "keep-alive");
        }

        Ok(req.to_bytes())
    }

    /// 把绝对形式 `http://host:port/path?q` 拆成 `(authority, origin-form)`。
    ///
    /// * authority 不带 userinfo；`Host` 要保留显式写出的端口（含 IPv6 方括号）；
    /// * origin-form 不含 fragment，空路径补 `/`，空路径 + 查询串补 `/?q`
    ///   （对齐 Go `URL.RequestURI`）。
    #[cfg(test)]
    pub(super) fn split_absolute_http_target(target: &str) -> Option<(String, String)> {
        let scheme = target.get(..7)?;
        if !scheme.eq_ignore_ascii_case("http://") {
            return None;
        }
        let rest = &target[7..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest[..end]
            .rsplit_once('@')
            .map(|(_, host)| host)
            .unwrap_or(&rest[..end]);
        if authority.is_empty() {
            return None;
        }

        let after = &rest[end..];
        let after = after.split('#').next().unwrap_or("");
        let origin = if after.is_empty() {
            "/".to_string()
        } else if after.starts_with('?') {
            format!("/{after}")
        } else {
            after.to_string()
        };
        Some((authority.to_string(), origin))
    }

    /// Go `http.Server` 的初始正文缓冲（`bufferBeforeChunkingSize = 2048`）：
    /// 小于该阈值无 CL 的响应会缓冲后回 CL，达到阈值后转 chunked 流式发送。
    const PROXY_INITIAL_BODY_BUFFER: usize = 2048;

    #[derive(Clone, Copy)]
    enum ProxyReadState {
        Fixed(usize),
        Chunked { left: usize, between: bool },
        Eof,
        Done,
    }

    /// http_proxy 的上游响应体增量读取器（解 chunked / 固定长度 / EOF，并可选
    /// 流式 gzip 解压）。`next_output` 只返回**已解压、已去分块**的明文块，
    /// 不把整条响应缓存进内存；调用方先读满 2KiB 决定 CL 还是 chunked。
    struct ProxyBodyReader {
        state: ProxyReadState,
        gzip: Option<GzipDecoder>,
        gzip_out: Vec<u8>,
        gzip_finished: bool,
        line_buf: Vec<u8>,
    }

    impl ProxyBodyReader {
        fn new(chunked: bool, len: Option<usize>, gzip_decode: bool) -> Self {
            let state = if chunked {
                ProxyReadState::Chunked {
                    left: 0,
                    between: false,
                }
            } else if let Some(n) = len {
                if n == 0 {
                    ProxyReadState::Done
                } else {
                    ProxyReadState::Fixed(n)
                }
            } else {
                ProxyReadState::Eof
            };
            Self {
                state,
                gzip: gzip_decode.then(GzipDecoder::new),
                gzip_out: Vec::new(),
                gzip_finished: false,
                line_buf: Vec::with_capacity(64),
            }
        }

        async fn next_raw<S: tokio::io::AsyncRead + Unpin>(
            &mut self,
            up: &mut HttpIo<S>,
        ) -> Result<Option<Vec<u8>>> {
            loop {
                match self.state {
                    ProxyReadState::Done => return Ok(None),
                    ProxyReadState::Fixed(remaining) => {
                        if remaining == 0 {
                            self.state = ProxyReadState::Done;
                            return Ok(None);
                        }
                        if up.available() == 0 && up.fill().await? == 0 {
                            bail!("上游响应体提前结束（还差 {remaining} 字节）");
                        }
                        let take = up.available().min(remaining).min(64 * 1024);
                        let data = up.take(take);
                        self.state = if remaining == take {
                            ProxyReadState::Done
                        } else {
                            ProxyReadState::Fixed(remaining - take)
                        };
                        return Ok(Some(data));
                    }
                    ProxyReadState::Eof => {
                        if up.available() == 0 && up.fill().await? == 0 {
                            self.state = ProxyReadState::Done;
                            return Ok(None);
                        }
                        let take = up.available().min(64 * 1024);
                        return Ok(Some(up.take(take)));
                    }
                    ProxyReadState::Chunked { left, between } => {
                        if left == 0 {
                            if between {
                                let mut crlf: Vec<u8> = Vec::with_capacity(2);
                                up.read_n_into(2, &mut crlf).await?;
                            }
                            up.read_line_into(&mut self.line_buf).await?;
                            let size = {
                                let line = String::from_utf8_lossy(&self.line_buf);
                                let part = line.split(';').next().unwrap_or("").trim();
                                usize::from_str_radix(part, 16)
                                    .map_err(|_| anyhow!("chunk 长度非法：{part:?}"))?
                            };
                            if size == 0 {
                                loop {
                                    up.read_line_into(&mut self.line_buf).await?;
                                    if self.line_buf.is_empty() {
                                        break;
                                    }
                                }
                                self.state = ProxyReadState::Done;
                                return Ok(None);
                            }
                            self.state = ProxyReadState::Chunked {
                                left: size,
                                between: false,
                            };
                            continue;
                        }
                        if up.available() == 0 && up.fill().await? == 0 {
                            bail!("上游 chunked 响应提前结束");
                        }
                        let take = up.available().min(left).min(64 * 1024);
                        let data = up.take(take);
                        self.state = ProxyReadState::Chunked {
                            left: left - take,
                            between: left == take,
                        };
                        return Ok(Some(data));
                    }
                }
            }
        }

        async fn next_output<S: tokio::io::AsyncRead + Unpin>(
            &mut self,
            up: &mut HttpIo<S>,
        ) -> Result<Option<Vec<u8>>> {
            if self.gzip.is_none() {
                return self.next_raw(up).await;
            }
            loop {
                if !self.gzip_out.is_empty() {
                    return Ok(Some(std::mem::take(&mut self.gzip_out)));
                }
                if self.gzip_finished {
                    return Ok(None);
                }
                let Some(raw) = self.next_raw(up).await? else {
                    self.gzip.as_mut().expect("gzip decoder").finish()?;
                    self.gzip_finished = true;
                    continue;
                };
                let mut out = Vec::new();
                let mut more = self
                    .gzip
                    .as_mut()
                    .expect("gzip decoder")
                    .feed(&raw, &mut out)?;
                while more {
                    more = self
                        .gzip
                        .as_mut()
                        .expect("gzip decoder")
                        .feed(&[], &mut out)?;
                }
                self.gzip_out = out;
            }
        }
    }

    /// 读无 CL / 需解压响应的**初始**明文：最多缓冲到 ~2KiB；EOF 先到则返回
    /// `eof=true`（调用方回完整 CL），否则返回仍在进行中的 reader 供流式转发。
    async fn read_initial_proxy_body<S: tokio::io::AsyncRead + Unpin>(
        up: &mut HttpIo<S>,
        chunked: bool,
        len: Option<usize>,
        gzip_decode: bool,
    ) -> Result<(Vec<u8>, bool, ProxyBodyReader)> {
        let mut reader = ProxyBodyReader::new(chunked, len, gzip_decode);
        let mut buf = Vec::with_capacity(PROXY_INITIAL_BODY_BUFFER);
        loop {
            if buf.len() >= PROXY_INITIAL_BODY_BUFFER {
                return Ok((buf, false, reader));
            }
            match reader.next_output(up).await? {
                Some(chunk) => buf.extend_from_slice(&chunk),
                None => return Ok((buf, true, reader)),
            }
        }
    }

    async fn write_plain_error(stream: &mut BoxStream, status: &str, body: &str) -> Result<()> {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn connect_upstream(
        host: &str,
        port: u16,
        dns_server: &str,
    ) -> Result<tokio::net::TcpStream> {
        let target = format!("{host}:{port}");
        // `connect_resolved` 同时做两件事：`dnsServer` 感知的 A/AAAA 全答案
        // 解析（空 = 系统 resolver）与多地址 Happy Eyeballs 回退。
        let (_, stream) = crate::dial::connect_resolved(&target, dns_server, None)
            .await
            .with_context(|| format!("连接代理目标 {host}:{port} 失败"))?;
        Ok(stream)
    }

    /// 官方 `http_proxy` 用 `http.DefaultTransport`：`https://` 绝对 URI 会向
    /// 上游做**证书校验**的 TLS（不是桥接插件的 InsecureSkipVerify 语义）。
    async fn connect_tls_upstream(host: &str, port: u16, dns_server: &str) -> Result<BoxStream> {
        let tcp = connect_upstream(host, port, dns_server).await?;
        let cfg = nfrp_common::frp::tls::client_config_verifying("", host, "", "")
            .context("构建 HTTPS 正向代理 TLS 配置失败")?;
        let name = nfrp_common::httpc::tls_server_name(host)
            .map_err(|e| anyhow!("HTTPS 上游主机名 {host} 不能用作 TLS 名称：{e}"))?;
        let tls = tokio_rustls::TlsConnector::from(cfg)
            .connect(name, tcp)
            .await
            .with_context(|| format!("与 HTTPS 上游 {host}:{port} 做 TLS 握手失败"))?;
        Ok(Box::pin(tls))
    }

    /// Go `http.Request.URL` 对任意 scheme 绝对目标的拆分；与旧
    /// [`split_absolute_http_target`] 的区别是支持 `https` / 任意 scheme，
    /// 以便和官方 `http.DefaultTransport` 一样对不支持的 scheme 回 500
    /// `unsupported protocol scheme "<scheme>"`（而不是静默断连）。
    pub(super) struct ProxyTarget {
        pub(super) scheme: String,
        pub(super) authority: String,
        pub(super) origin: String,
    }

    fn split_scheme(target: &str) -> Option<(&str, &str)> {
        let colon = target.find(':')?;
        let scheme = &target[..colon];
        let mut chars = scheme.chars();
        if !chars.next()?.is_ascii_alphabetic() {
            return None;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return None;
        }
        Some((scheme, &target[colon + 1..]))
    }

    pub(super) fn parse_proxy_target(target: &str) -> ProxyTarget {
        let (scheme, rest) = match split_scheme(target) {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => (String::new(), target),
        };
        let (authority, after) = if let Some(after_slashes) = rest.strip_prefix("//") {
            let end = after_slashes
                .find(['/', '?', '#'])
                .unwrap_or(after_slashes.len());
            let raw_authority = &after_slashes[..end];
            let authority = raw_authority
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or(raw_authority);
            (authority.to_string(), &after_slashes[end..])
        } else {
            (String::new(), rest)
        };
        let after = after.split('#').next().unwrap_or("");
        let origin = if after.is_empty() {
            "/".to_string()
        } else if after.starts_with('?') {
            format!("/{after}")
        } else {
            after.to_string()
        };
        ProxyTarget {
            scheme,
            authority,
            origin,
        }
    }
}

// ---------------------------------------------------------------------------
// socks5
// ---------------------------------------------------------------------------

mod socks5 {
    use super::*;

    const NO_AUTH: u8 = 0x00;
    const USERPASS: u8 = 0x02;
    const NO_METHOD: u8 = 0xff;

    pub async fn serve(
        stream: BoxStream,
        leftover: Vec<u8>,
        user: &str,
        passwd: &str,
        dns_server: &str,
    ) -> Result<()> {
        let mut io = Io::new(stream, leftover);

        // --- 握手：版本 + 方法列表 ---
        let ver = io.u8().await?;
        if ver != 0x05 {
            bail!("不是 SOCKS5（版本号 {ver}）");
        }
        let nmethods = io.u8().await?;
        let mut methods = vec![0u8; nmethods as usize];
        io.read_exact(&mut methods).await?;

        // 与官方 `socks5.go` 的 `opts.Username != "" || opts.Password != ""`
        // 一致：只配密码时同样要求用户名密码子协商（此前只看 user，会把
        // 仅配了 password 的 SOCKS5 代理变成匿名开放代理）。
        let need_auth = !user.is_empty() || !passwd.is_empty();
        if need_auth {
            if !methods.contains(&USERPASS) {
                io.inner.write_all(&[0x05, NO_METHOD]).await?;
                bail!("客户端不支持用户名密码认证，但代理要求认证");
            }
            io.inner.write_all(&[0x05, USERPASS]).await?;
            let ok = read_userpass(&mut io, user, passwd).await?;
            io.inner
                .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
                .await?;
            if !ok {
                bail!("SOCKS5 用户名或密码不对");
            }
        } else if methods.contains(&NO_AUTH) {
            // 只在客户端确实提供了无认证方法时才选它；与 RFC 1928 §3 及官方
            // armon/go-socks5 一致。客户端只给 USERPASS、而本地未配置凭据时
            // 不能硬回 0x00（多数严格客户端会报 "method not offered"）。
            io.inner.write_all(&[0x05, NO_AUTH]).await?;
        } else {
            io.inner.write_all(&[0x05, NO_METHOD]).await?;
            bail!("SOCKS5 客户端没有提供可用的认证方法（未配置凭据，且未提供无认证方法）");
        }

        // --- 请求 ---
        let ver = io.u8().await?;
        let cmd = io.u8().await?;
        let _rsv = io.u8().await?;
        let atyp = io.u8().await?;
        let target = match atyp {
            0x01 => {
                // IPv4
                let mut b = [0u8; 4];
                io.read_exact(&mut b).await?;
                std::net::Ipv4Addr::from(b).to_string()
            }
            0x03 => {
                let len = io.u8().await?;
                let mut b = vec![0u8; len as usize];
                io.read_exact(&mut b).await?;
                String::from_utf8_lossy(&b).to_string()
            }
            0x04 => {
                let mut b = [0u8; 16];
                io.read_exact(&mut b).await?;
                std::net::Ipv6Addr::from(b).to_string()
            }
            other => bail!("未知的 SOCKS5 地址类型 {other}"),
        };
        let port = {
            let mut b = [0u8; 2];
            io.read_exact(&mut b).await?;
            u16::from_be_bytes(b)
        };

        if ver != 0x05 {
            bail!("SOCKS5 请求版本号错误：{ver}");
        }
        if cmd != 0x01 {
            // 0x02 BIND / 0x03 UDP ASSOCIATE 都不支持
            warn!(cmd, "不支持的 SOCKS5 命令");
            io.inner
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            bail!("SOCKS5 仅支持 CONNECT（cmd=1），收到 {cmd}");
        }

        let (_, mut upstream) = match crate::dial::connect_resolved(
            &format!("{target}:{port}"),
            dns_server,
            None,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                // 官方 armon/go-socks5 在 CONNECT 失败时回 SOCKS5 应答
                // （REP=5 connection refused / 4 host unreachable），而不是
                // 直接关连接。official 实测 refused 端口回
                // `05 05 00 01 00000000 0000`。
                let rep = socks5_connect_error_reply(&e);
                let _ = io
                    .inner
                    .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(e).with_context(|| format!("连接 SOCKS5 目标 {target}:{port} 失败"));
            }
        };

        // 成功回复：BND.ADDR/BND.PORT 填真实的本地上游连接地址（official 实测
        // 返回 127.0.0.1:<ephemeral>，不是 0.0.0.0:0）。
        let mut reply = vec![0x05u8, 0x00, 0x00];
        match upstream.local_addr() {
            Ok(SocketAddr::V4(a)) => {
                reply.push(0x01);
                reply.extend_from_slice(&a.ip().octets());
                reply.extend_from_slice(&a.port().to_be_bytes());
            }
            Ok(SocketAddr::V6(a)) => {
                reply.push(0x04);
                reply.extend_from_slice(&a.ip().octets());
                reply.extend_from_slice(&a.port().to_be_bytes());
            }
            Err(_) => reply.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]),
        }
        io.inner.write_all(&reply).await?;
        util::relay_between(&mut io.inner, &mut upstream).await?;
        Ok(())
    }

    pub(super) fn socks5_connect_error_reply(err: &anyhow::Error) -> u8 {
        use std::io::ErrorKind;
        for cause in err.chain() {
            if let Some(io) = cause.downcast_ref::<std::io::Error>() {
                return match io.kind() {
                    ErrorKind::ConnectionRefused => 0x05,
                    ErrorKind::TimedOut => 0x06,
                    ErrorKind::NetworkUnreachable => 0x03,
                    ErrorKind::HostUnreachable => 0x04,
                    _ => 0x04,
                };
            }
        }
        // Windows 的 connect 失败经常以原始 OS error 10061 藏在 anyhow 链里。
        let text = format!("{err:#}");
        if text.contains("10061") || text.contains("refused") || text.contains("拒绝") {
            0x05
        } else if text.contains("10051") || text.contains("NetworkUnreachable") {
            0x03
        } else {
            0x04
        }
    }

    /// 用户名密码认证子协商（RFC 1929）。
    async fn read_userpass(io: &mut Io, user: &str, passwd: &str) -> Result<bool> {
        let ver = io.u8().await?;
        if ver != 0x01 {
            return Ok(false);
        }
        let ulen = io.u8().await?;
        let mut ub = vec![0u8; ulen as usize];
        io.read_exact(&mut ub).await?;
        let plen = io.u8().await?;
        let mut pb = vec![0u8; plen as usize];
        io.read_exact(&mut pb).await?;
        let got_u = String::from_utf8_lossy(&ub).to_string();
        let got_p = String::from_utf8_lossy(&pb).to_string();
        Ok(constant_time_eq(&got_u, user) && constant_time_eq(&got_p, passwd))
    }
}

// ---------------------------------------------------------------------------
// static_file
// ---------------------------------------------------------------------------

pub(crate) mod static_file {
    use super::*;
    use nfrp_common::http_relay::{
        body_length, is_chunked, relay_request_body, validate_request_framing, wants_keep_alive,
        HeadParts, HttpIo,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::AsyncWrite;

    /// 一次静态文件请求的解析结果（不依赖真实网络，便于单测）。
    #[derive(Debug, Clone)]
    pub(super) struct Reply {
        pub status: u16,
        pub status_text: &'static str,
        pub content_type: Option<&'static str>,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
        /// 与 Go 的 `net/http` 对齐：304 与 HEAD 的 405 响应不带 `Content-Length`。
        pub omit_content_length: bool,
        /// gzip 206 等场景下 Go 会把**未压缩**长度写进 Content-Length（与实际
        /// 写出的 gzip 字节数不一致，官方实测如此）；`None` 时用 body.len()。
        pub content_length_override: Option<usize>,
    }

    /// 请求里与静态文件语义有关的几个字段（都由 [`HeadParts`] 取出，便于纯函数测试）。
    pub(super) struct ReqMeta<'a> {
        pub method: &'a str,
        pub target: &'a str,
        pub authorization: Option<&'a str>,
        pub range: Option<&'a str>,
        pub if_modified_since: Option<&'a str>,
        pub accept_encoding: Option<&'a str>,
        pub if_range: Option<&'a str>,
        pub if_match: Option<&'a str>,
        pub if_unmodified_since: Option<&'a str>,
        pub if_none_match: Option<&'a str>,
    }

    /// 处理一条 work conn 上的 static_file 请求；支持 HTTP/1.1 keep-alive。
    pub async fn serve(
        stream: BoxStream,
        leftover: Vec<u8>,
        root: &Path,
        strip_prefix: &str,
        user: &str,
        passwd: &str,
        proxy_name: &str,
    ) -> Result<()> {
        let mut io = HttpIo::with_prefill(stream, leftover);
        let r = serve_loop(&mut io, root, strip_prefix, user, passwd, proxy_name).await;
        // 与 `Bridge::run` 同理：显式 `shutdown` 才会优雅关闭 yamux / TLS 流，
        // 把最后一段响应体（尤其 index.html / 短响应）完整送出去；只 `flush`
        // 后直接 drop 可能在真实 frps 链路上丢掉尾部（live probe 实测过）。
        let _ = io.stream.shutdown().await;
        r
    }

    async fn serve_loop(
        io: &mut HttpIo<BoxStream>,
        root: &Path,
        strip_prefix: &str,
        user: &str,
        passwd: &str,
        proxy_name: &str,
    ) -> Result<()> {
        loop {
            // 官方 `http.Server{ReadHeaderTimeout: 60s}`。
            let lines = tokio::time::timeout(std::time::Duration::from_secs(60), io.read_head())
                .await
                .context("等待 static_file 请求头超时")??;
            let Some(lines) = lines else {
                // 干净 EOF（keep-alive 连接收尾 / 健康检查）或空连接。
                return Ok(());
            };
            let mut req = HeadParts::parse(&lines)?;
            // Go `http.Server` 在 handler 之前就拒绝重复 Host 头（400）。
            if req.count("host") > 1 {
                io.stream.write_all(TOO_MANY_HOST_RESPONSE).await?;
                io.stream.flush().await?;
                return Ok(());
            }
            let method = req.start_token(0).unwrap_or("").to_string();
            let target = req.start_token(1).unwrap_or("/").to_string();
            let http_10 = req
                .start_token(2)
                .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));
            let version = if http_10 { "HTTP/1.0" } else { "HTTP/1.1" };

            // 与桥接 / 服务端相同的请求 framing 校验；非法时失败关闭（400 + close）。
            if let Err(why) = validate_request_framing(&req) {
                let reply = bad_request(&why);
                write_reply(&mut io.stream, &reply, version, false, &method).await?;
                return Ok(());
            }

            // 客户端在等 100 Continue 才肯发 body：先确认，再把 Expect 摘掉。
            if req
                .get("expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                io.stream
                    .write_all(format!("{version} 100 Continue\r\n\r\n").as_bytes())
                    .await?;
                io.stream.flush().await?;
                req.remove("expect");
            }

            let keep = wants_keep_alive(&req);
            let meta = ReqMeta {
                method: &method,
                target: &target,
                authorization: req.get("authorization"),
                range: req.get("range"),
                if_modified_since: req.get("if-modified-since"),
                accept_encoding: req.get("accept-encoding"),
                if_range: req.get("if-range"),
                if_match: req.get("if-match"),
                if_unmodified_since: req.get("if-unmodified-since"),
                if_none_match: req.get("if-none-match"),
            };
            let reply = resolve(root, strip_prefix, &meta, user, passwd);
            if reply.status == 401 {
                // 官方 `NewHTTPAuthMiddleware(...).SetAuthFailDelay(200 * time.Millisecond)`。
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            write_reply(&mut io.stream, &reply, version, keep, &method).await?;
            debug!(
                proxy = %proxy_name,
                method = %method,
                target = %target,
                status = reply.status,
                "static_file 响应"
            );

            if !keep || reply.status == 400 {
                return Ok(());
            }

            // GET 带正文 / POST 等 405 的情况：不把请求体排空，同一条 keep-alive
            // 连接上的下一条请求就会从正文中间开始解析（连接去同步）。
            if (is_chunked(&req) || body_length(&req).unwrap_or(0) > 0)
                && relay_request_body(io, &mut tokio::io::sink(), &req)
                    .await
                    .is_err()
            {
                return Ok(());
            }
        }
    }

    /// 官方 `mux.Router` 在路由前先 `cleanPath`，不同则 301 到规范化路径（保留 query）。
    ///
    /// 这也是旧实现路径穿越用例的新语义：`/static/../a.txt` → 301 `/a.txt`
    /// （随后前缀不匹配 → 404），而不是直接读文件。
    pub(super) fn resolve(
        root: &Path,
        strip_prefix: &str,
        req: &ReqMeta<'_>,
        user: &str,
        passwd: &str,
    ) -> Reply {
        // 绝对形式的目标（`GET http://host/path?q`）只取 path+query；普通源站请求
        // 就是 origin-form。query 不参与文件路径，但重定向时要原样保留。
        // Go 的 `http.Server` 对**任意合法 scheme** 的绝对形式都取 URL.Path
        // （`ftp://`、`ws://`、大写 `HTTP://`、带 userinfo/query-only 都一样）；
        // 复用 bridge 的 RFC 3986 解析，origin-form 保持原样。
        let target =
            crate::plugin_bridge::origin_form(req.target).unwrap_or_else(|| req.target.to_string());
        let (raw_path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target.as_str(), ""),
        };
        // Go 的 `req.URL.Path` 是 percent-decoded 的；`%2e%2e` 同样参与清理。
        let decoded = nfrp_common::http1::percent_decode_path(raw_path);
        let decoded = if decoded.is_empty() {
            "/".to_string()
        } else {
            decoded
        };
        let cleaned = clean_path(&decoded);
        if cleaned != decoded {
            return redirect(with_query(&cleaned, query));
        }

        // 官方 `static_file.go`：`prefix = "/" + opts.StripPrefix + "/"`，
        // 空则 "/"。**不**替用户补/删斜杠：`stripPrefix = "/static"` 得到
        // `//static/`，和官方一样不会匹配 `/static/a.txt`（文档里的写法是
        // 不带前导斜杠的 `static`）。
        let prefix = if strip_prefix.is_empty() {
            "/".to_string()
        } else {
            format!("/{strip_prefix}/")
        };
        let path = cleaned;
        if !path.starts_with(&prefix) {
            return not_found();
        }
        // gorilla/mux 的 `.Methods("GET")` 是精确匹配：HEAD 不会自动映射到 GET。
        if req.method != "GET" {
            return method_not_allowed(req.method == "HEAD");
        }
        // `router.Use(authMiddleware)` 只在路由匹配之后执行：路径不匹配 / 方法错
        // 的请求不触发认证（官方实测是 404 / 405，而不是 401）。
        if !user.is_empty() || !passwd.is_empty() {
            let expected = format!("{user}:{passwd}");
            let ok = nfrp_common::http1::basic_auth(req.authorization)
                .is_some_and(|v| nfrp_common::http1::constant_time_eq(&v, &expected));
            if !ok {
                return unauthorized();
            }
        }

        // 官方 `MakeHTTPGzipHandler` 包在 FileServer 外面（mux 路由与 auth 之后）：
        // 只有进入 handler 的响应才受 Accept-Encoding 影响；`strings.Contains`
        // 是大小写敏感的裸子串匹配（`xgzip`、`gzip;q=0` 都算）。
        let gzip = req.accept_encoding.is_some_and(|v| v.contains("gzip"));
        let reply = serve_path(root, &path, &prefix, query, req);
        apply_static_gzip(reply, gzip)
    }

    fn serve_path(root: &Path, path: &str, prefix: &str, query: &str, req: &ReqMeta<'_>) -> Reply {
        let rel = &path[prefix.len()..];
        let upath = format!("/{rel}");
        // `http.FileServer` 对以 `/index.html` 结尾的 URL 先 301 到 "./"（保留 query）。
        // 于是 `/static/index.html` 与 `/static/` 最终都落到同一个 index.html。
        if upath.ends_with("/index.html") {
            return redirect(with_query("./", query));
        }

        let rel_trim = rel.trim_end_matches('/');
        // 保留上一轮已有的 NTFS ADS 防护：路径里出现冒号一律拒绝。
        if rel_trim.contains(':') {
            return forbidden();
        }
        let candidate = if rel_trim.is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel_trim)
        };
        // 关键：规范化之后必须仍在 root 之内（`..`、反斜杠、符号链接、Windows
        // 设备路径都在这道检查里收口），否则 `../../etc/passwd` 就能被读走。
        let root_canon = match root.canonicalize() {
            Ok(r) => r,
            Err(_) => return not_found(),
        };
        let candidate_canon = match candidate.canonicalize() {
            Ok(c) => c,
            Err(_) => return not_found(),
        };
        if !candidate_canon.starts_with(&root_canon) {
            return forbidden();
        }
        let meta = match std::fs::metadata(&candidate_canon) {
            Ok(m) => m,
            Err(_) => return not_found(),
        };

        if meta.is_dir() {
            if !upath.ends_with('/') {
                // `http.FileServer` 的目录重定向：相对 Location `<basename>/`。
                let base = path.rsplit('/').next().unwrap_or("");
                return redirect(with_query(&format!("{base}/"), query));
            }
            let index = candidate_canon.join("index.html");
            // index.html 可能是符号链接：必须和普通文件一样 canonicalize 后
            // 再校验仍在 root 内，否则 `d/index.html -> /outside` 能绕过
            // candidate_canon 的 root 边界检查（review2 F4）。
            if let Ok(index_canon) = index.canonicalize() {
                if !index_canon.starts_with(&root_canon) {
                    return forbidden();
                }
                if let Ok(index_meta) = std::fs::metadata(&index_canon) {
                    if index_meta.is_file() {
                        return serve_file(&index_canon, &index_meta, req);
                    }
                }
            }
            // 官方 `serveFile` 目录无 index 分支只做 `checkIfModifiedSince`：
            // If-Match / If-None-Match / If-Unmodified-Since 对目录列表不生效，
            // 命中 IMS 时 304 不带 Last-Modified / CT / CL（official 实测）。
            if let (Some(ims), Some(mtime)) = (
                req.if_modified_since
                    .map(str::trim)
                    .filter(|v| !v.is_empty()),
                meta.modified().ok(),
            ) {
                if let Some(t) = parse_http_date(ims) {
                    if unix_secs(mtime) <= t {
                        return Reply {
                            status: 304,
                            status_text: "304 Not Modified",
                            content_type: None,
                            headers: Vec::new(),
                            body: Vec::new(),
                            omit_content_length: true,
                            content_length_override: None,
                        };
                    }
                }
            }
            return dir_listing(&candidate_canon, &meta);
        }
        if !meta.is_file() || upath.ends_with('/') {
            return not_found();
        }
        serve_file(&candidate_canon, &meta, req)
    }

    fn serve_file(path: &Path, meta: &std::fs::Metadata, req: &ReqMeta<'_>) -> Reply {
        let len = match usize::try_from(meta.len()) {
            Ok(n) => n,
            Err(_) => return not_found(),
        };
        let modified = meta.modified().ok();
        let last_modified = modified.map(format_http_date);

        // 官方 `http.ServeContent` 的条件请求（FileServer 不设置 ETag）：
        // * If-Match：`*` 通过，其它 ETag 在没有 ETag 时 412；
        // * If-Unmodified-Since：只在没有 If-Match 时看，修改时间晚于给定日期 412；
        // * If-None-Match：`*` -> 304（其它 ETag 不匹配，继续）；
        // * If-Modified-Since：只有没有 If-None-Match 时才看，未修改 -> 304。
        let if_match = req.if_match.map(str::trim).filter(|v| !v.is_empty());
        let if_unmodified_since = req
            .if_unmodified_since
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let if_none_match = req.if_none_match.map(str::trim).filter(|v| !v.is_empty());
        let if_modified_since = req
            .if_modified_since
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let mut precondition: Option<(u16, &'static str)> = None;
        if let Some(v) = if_match {
            // Go `checkIfMatch` 逐个扫描 `*` / ETag token：`*` 可出现在列表
            // 任意位置（`"abc", *`、`*abc` 都算通过）；没有 ETag 可匹配时其它
            // token 一律失败。
            if !header_has_star_token(v) {
                precondition = Some((412, "412 Precondition Failed"));
            }
        } else if let (Some(v), Some(mtime)) = (if_unmodified_since, modified) {
            if let Some(t) = parse_http_date(v) {
                if unix_secs(mtime) > t {
                    precondition = Some((412, "412 Precondition Failed"));
                }
            }
        }
        if precondition.is_none() {
            if let Some(v) = if_none_match {
                if header_has_star_token(v) {
                    precondition = Some((304, "304 Not Modified"));
                }
            } else if let (Some(v), Some(mtime)) = (if_modified_since, modified) {
                if let Some(t) = parse_http_date(v) {
                    if unix_secs(mtime) <= t {
                        precondition = Some((304, "304 Not Modified"));
                    }
                }
            }
        }
        if let Some((code, status_text)) = precondition {
            let mut headers = Vec::new();
            if let Some(lm) = &last_modified {
                headers.push(("Last-Modified".to_string(), lm.clone()));
            }
            return Reply {
                status: code,
                status_text,
                content_type: None,
                headers,
                body: Vec::new(),
                omit_content_length: code == 304,
                content_length_override: None,
            };
        }

        let contents = match std::fs::read(path) {
            Ok(b) => b,
            Err(_) => return not_found(),
        };
        let ctype = guess_type(path);
        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(lm) = &last_modified {
            headers.push(("Last-Modified".to_string(), lm.clone()));
        }
        headers.push(("Accept-Ranges".to_string(), "bytes".to_string()));

        if let Some(range) = req.range.map(str::trim).filter(|v| !v.is_empty()) {
            let if_range_ok = match req.if_range.map(str::trim).filter(|v| !v.is_empty()) {
                None => true,
                Some(v) => {
                    if v == "*" || v.starts_with('"') || v.starts_with("W/") {
                        // FileServer 不设 ETag：任何 ETag 形式的 If-Range 都不匹配。
                        false
                    } else if let (Some(t), Some(mtime)) = (parse_http_date(v), modified) {
                        // 官方 Go 只接受与 Last-Modified **同秒**的日期（future 日期
                        // 也会退化成完整 200，官方实测如此）。
                        unix_secs(mtime) == t
                    } else {
                        false
                    }
                }
            };
            if if_range_ok {
                match parse_ranges(range, contents.len()) {
                    // `bytes=,` 等空段列表：Go parseRange 返回 nil，按普通 200。
                    Ok(ranges) if ranges.is_empty() => {}
                    // 多段重叠使总长度超过文件：Go `sumRangesSize > size` 时
                    // 忽略 Range，整体回 200。
                    Ok(ranges)
                        if ranges.iter().map(|(_, length)| *length).sum::<usize>()
                            > contents.len() =>
                    {
                        // fall through 到普通 200
                    }
                    Ok(ranges) if ranges.len() == 1 => {
                        let (start, length) = ranges[0];
                        let end = start as isize + length as isize - 1;
                        headers.push((
                            "Content-Range".to_string(),
                            format!("bytes {start}-{end}/{len}"),
                        ));
                        return Reply {
                            status: 206,
                            status_text: "206 Partial Content",
                            content_type: Some(ctype),
                            headers,
                            body: contents[start..start + length].to_vec(),
                            omit_content_length: false,
                            content_length_override: None,
                        };
                    }
                    Ok(ranges) => {
                        let boundary = multipart_boundary();
                        let body = multipart_body(&ranges, &contents, ctype, &boundary);
                        headers.push((
                            "Content-Type".to_string(),
                            format!("multipart/byteranges; boundary={boundary}"),
                        ));
                        return Reply {
                            status: 206,
                            status_text: "206 Partial Content",
                            content_type: None,
                            headers,
                            body,
                            omit_content_length: false,
                            content_length_override: None,
                        };
                    }
                    Err(RangeError::Invalid) => return invalid_range_plain(),
                    // 空文件 + 无重叠 range：官方 `serveContent` 特判为忽略
                    // Range，回 200 全量（而不是 416）。
                    Err(RangeError::NoOverlap) if contents.is_empty() => {}
                    Err(RangeError::NoOverlap) => return invalid_range_overlap(len),
                }
            }
        }

        Reply {
            status: 200,
            status_text: "200 OK",
            content_type: Some(ctype),
            headers,
            body: contents,
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn dir_listing(dir: &Path, meta: &std::fs::Metadata) -> Reply {
        let mut entries: Vec<(String, bool)> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                entries.push((name, is_dir));
            }
        }
        entries.sort();
        let mut body = String::new();
        body.push_str(
            "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
        );
        for (name, is_dir) in entries {
            let mut href = encode_path_segment(&name);
            let mut label = html_escape(&name);
            if is_dir {
                href.push('/');
                label.push('/');
            }
            body.push_str(&format!("<a href=\"{href}\">{label}</a>\n"));
        }
        body.push_str("</pre>\n");
        let mut headers = Vec::new();
        if let Some(lm) = meta.modified().ok().map(format_http_date) {
            headers.push(("Last-Modified".to_string(), lm));
        }
        Reply {
            status: 200,
            status_text: "200 OK",
            content_type: Some("text/html; charset=utf-8"),
            headers,
            body: body.into_bytes(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    async fn write_reply<S: AsyncWrite + Unpin>(
        stream: &mut S,
        reply: &Reply,
        version: &str,
        keep: bool,
        method: &str,
    ) -> Result<()> {
        let mut head = String::new();
        head.push_str(version);
        head.push(' ');
        head.push_str(reply.status_text);
        head.push_str("\r\n");
        if let Some(ct) = reply.content_type {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        if !reply
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("date"))
        {
            head.push_str("Date: ");
            head.push_str(&format_http_date(SystemTime::now()));
            head.push_str("\r\n");
        }
        for (k, v) in &reply.headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        if !reply.omit_content_length {
            head.push_str("Content-Length: ");
            head.push_str(
                &reply
                    .content_length_override
                    .unwrap_or(reply.body.len())
                    .to_string(),
            );
            head.push_str("\r\n");
        }
        if keep {
            if version == "HTTP/1.0" {
                head.push_str("Connection: keep-alive\r\n");
            }
        } else if version != "HTTP/1.0" {
            // Go 的 HTTP/1.0 默认就是短连接，不额外写 `Connection: close`。
            head.push_str("Connection: close\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await?;
        // HEAD 的 404 由 Go 保留 Content-Length 但抑制正文；其余 HEAD 都是 405。
        if method != "HEAD" && !reply.body.is_empty() {
            stream.write_all(&reply.body).await?;
        }
        stream.flush().await?;
        Ok(())
    }

    /// 把 URL 路径映射成本地文件；**目录穿越一律拒绝**。保留给既有单测的便捷入口
    /// （等价于无认证、无 Range/IMS 的 GET 请求）。
    #[cfg(test)]
    pub(super) fn build_response(
        root: &Path,
        strip_prefix: &str,
        url_path: &str,
    ) -> (&'static str, Vec<u8>, &'static str) {
        let meta = ReqMeta {
            method: "GET",
            target: url_path,
            authorization: None,
            range: None,
            if_modified_since: None,
            accept_encoding: None,
            if_range: None,
            if_match: None,
            if_unmodified_since: None,
            if_none_match: None,
        };
        let reply = resolve(root, strip_prefix, &meta, "", "");
        (
            reply.status_text,
            reply.body,
            reply.content_type.unwrap_or(""),
        )
    }

    fn with_query(path: &str, query: &str) -> String {
        if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        }
    }

    /// Go `path.Clean` 的等价实现（保留原路径末尾的 `/`，用于 mux `cleanPath`）。
    fn clean_path(path: &str) -> String {
        let owned;
        let p: &str = if path.starts_with('/') {
            path
        } else {
            owned = format!("/{path}");
            &owned
        };
        let trailing = p.ends_with('/');
        let mut segs: Vec<&str> = Vec::new();
        for seg in p.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    segs.pop();
                }
                s => segs.push(s),
            }
        }
        let mut out = String::from("/");
        out.push_str(&segs.join("/"));
        if trailing && out != "/" {
            out.push('/');
        }
        out
    }

    fn not_found() -> Reply {
        Reply {
            status: 404,
            status_text: "404 Not Found",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
            body: b"404 page not found\n".to_vec(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn forbidden() -> Reply {
        Reply {
            status: 403,
            status_text: "403 Forbidden",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
            body: b"forbidden\n".to_vec(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn unauthorized() -> Reply {
        Reply {
            status: 401,
            status_text: "401 Unauthorized",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![
                (
                    "WWW-Authenticate".to_string(),
                    "Basic realm=\"Restricted\"".to_string(),
                ),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            body: b"Unauthorized\n".to_vec(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn redirect(location: String) -> Reply {
        Reply {
            status: 301,
            status_text: "301 Moved Permanently",
            content_type: None,
            headers: vec![("Location".to_string(), location)],
            body: Vec::new(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn method_not_allowed(is_head: bool) -> Reply {
        Reply {
            status: 405,
            status_text: "405 Method Not Allowed",
            content_type: None,
            headers: Vec::new(),
            body: Vec::new(),
            omit_content_length: is_head,
            content_length_override: None,
        }
    }

    fn bad_request(why: &str) -> Reply {
        Reply {
            status: 400,
            status_text: "400 Bad Request",
            content_type: Some("text/plain; charset=utf-8"),
            headers: Vec::new(),
            body: format!("{why}\n").into_bytes(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn invalid_range_plain() -> Reply {
        Reply {
            status: 416,
            status_text: "416 Requested Range Not Satisfiable",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![("X-Content-Type-Options".to_string(), "nosniff".to_string())],
            body: b"invalid range\n".to_vec(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    fn invalid_range_overlap(len: usize) -> Reply {
        Reply {
            status: 416,
            status_text: "416 Requested Range Not Satisfiable",
            content_type: Some("text/plain; charset=utf-8"),
            headers: vec![
                ("Content-Range".to_string(), format!("bytes */{len}")),
                ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
            ],
            body: b"invalid range: failed to overlap\n".to_vec(),
            omit_content_length: false,
            content_length_override: None,
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RangeError {
        /// 语法错误 / 单位不是 `bytes=` / start>end → `invalid range\n`
        Invalid,
        /// 语法合法但所有段都不与文件重叠 → `invalid range: failed to overlap\n`
        NoOverlap,
    }

    /// Go `serveContent` 的 `checkIfMatch`/`checkIfNoneMatch` 只看 `*` token
    /// （FileServer 不设 ETag，其它值都不会匹配）。返回列表里任一位置出现
    /// 合法的 `*`（或 `*...`，Go 只看首字符）即 true；非法 ETag 之前的 `*`
    /// 不算（与 Go 的 `scanETag` 失败即 break 一致）。
    fn header_has_star_token(v: &str) -> bool {
        fn etag_len(s: &str) -> Option<usize> {
            let s = s.trim();
            let start = if s.starts_with("W/") { 2 } else { 0 };
            let b = s.as_bytes();
            if b.len() < start + 1 || b[start] != b'"' {
                return None;
            }
            for (i, &c) in b.iter().enumerate().skip(start + 1) {
                if c == 0x21 || (0x23..=0x7e).contains(&c) || c >= 0x80 {
                    continue;
                }
                if c == b'"' {
                    return Some(i + 1);
                }
                return None;
            }
            None
        }
        let mut s = v;
        loop {
            s = s.trim_start();
            if s.is_empty() {
                return false;
            }
            if let Some(rest) = s.strip_prefix(',') {
                s = rest;
                continue;
            }
            if s.starts_with('*') {
                return true;
            }
            if let Some(n) = etag_len(s) {
                s = &s[n..];
            } else {
                return false;
            }
        }
    }

    /// 返回 `(start, length)`，与 Go `httpRange` 对齐。`start + length <= size`；
    /// 允许零长度 range（`bytes=-0` 官方确实是 206 + `Content-Range: bytes N-(N-1)/N`）。
    fn parse_ranges(value: &str, size: usize) -> Result<Vec<(usize, usize)>, RangeError> {
        let spec = value
            .trim()
            .strip_prefix("bytes=")
            .ok_or(RangeError::Invalid)?;
        let mut out: Vec<(usize, usize)> = Vec::new();
        let mut no_overlap = false;
        for part in spec.split(',') {
            let part = part.trim();
            // Go `parseRange` 跳过空段（`bytes=0-1,` / `bytes=,` 都合法）。
            if part.is_empty() {
                continue;
            }
            let Some((a, b)) = part.split_once('-') else {
                return Err(RangeError::Invalid);
            };
            let (a, b) = (a.trim(), b.trim());
            if a.is_empty() {
                if b.is_empty() || b.starts_with('-') {
                    return Err(RangeError::Invalid);
                }
                let suffix: usize = b.parse().map_err(|_| RangeError::Invalid)?;
                let take = suffix.min(size);
                out.push((size - take, take));
            } else {
                let start: usize = a.parse().map_err(|_| RangeError::Invalid)?;
                if start >= size {
                    no_overlap = true;
                    continue;
                }
                let length = if b.is_empty() {
                    size - start
                } else {
                    let end: usize = b.parse().map_err(|_| RangeError::Invalid)?;
                    if end < start {
                        return Err(RangeError::Invalid);
                    }
                    end.min(size - 1) - start + 1
                };
                out.push((start, length));
            }
        }
        if out.is_empty() && no_overlap {
            return Err(RangeError::NoOverlap);
        }
        Ok(out)
    }

    fn multipart_boundary() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let a = (nanos as u64) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let b = ((nanos >> 64) as u64) ^ (std::process::id() as u64) ^ seq.rotate_left(17);
        let c = a.rotate_left(7) ^ b;
        let d = (a ^ b) & 0xffff_ffff_ffff;
        format!("{a:016x}{b:016x}{c:016x}{d:012x}")
    }

    fn multipart_body(
        ranges: &[(usize, usize)],
        data: &[u8],
        ctype: &'static str,
        boundary: &str,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for &(start, length) in ranges {
            let end = start as isize + length as isize - 1;
            out.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Type: {ctype}\r\n\r\n",
                    data.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&data[start..start + length]);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    /// 官方 `MakeHTTPGzipHandler` 的响应语义（含它与 Range / 304 / 错误响应组合
    /// 时可观测到的怪癖，全部由 official v0.72.1 探针确认）：
    /// * 200：压缩 body、`Content-Encoding: gzip`、CL=压缩后长度；
    /// * FileServer 301 / 412：`Content-Encoding: gzip` + 空 gzip 流（23B）；
    /// * 404 / 416 / 403 错误：Go `http.Error` 会删掉 CE，但 body 已经过 gzip
    ///   writer → 压缩后的字节、无 CE、CL=压缩后长度；
    /// * 304：无 body、无 CE；
    /// * 206：`Content-Encoding: gzip`，但 CL 是**未压缩**长度；gzip 输出比 CL
    ///   长时官方实际发 0 字节 body（小 range），否则发压缩后的 body。
    fn apply_static_gzip(mut reply: Reply, gzip: bool) -> Reply {
        if !gzip {
            return reply;
        }
        match reply.status {
            304 => {}
            301 | 412 => {
                reply
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                reply
                    .headers
                    .push(("Content-Encoding".to_string(), "gzip".to_string()));
                reply.body = gzip_compress(&[]);
                reply.content_length_override = None;
                reply.omit_content_length = false;
            }
            403 | 404 | 416 => {
                reply
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                reply.body = gzip_compress(&reply.body);
                reply.content_length_override = None;
            }
            200 => {
                reply
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                reply
                    .headers
                    .push(("Content-Encoding".to_string(), "gzip".to_string()));
                reply.body = gzip_compress(&reply.body);
                reply.content_length_override = None;
            }
            206 => {
                let uncompressed_len = reply.body.len();
                let compressed = gzip_compress(&reply.body);
                reply
                    .headers
                    .retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"));
                reply
                    .headers
                    .push(("Content-Encoding".to_string(), "gzip".to_string()));
                reply.content_length_override = Some(uncompressed_len);
                reply.body = if compressed.len() <= uncompressed_len {
                    compressed
                } else {
                    Vec::new()
                };
            }
            _ => {}
        }
        reply
    }

    pub(crate) fn gzip_compress(input: &[u8]) -> Vec<u8> {
        // Go compress/gzip 对空输入的输出（10B 头 + 5B 空 deflate + CRC32/ISIZE）。
        const EMPTY_GZIP: [u8; 23] = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x00, 0xff,
            0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        if input.is_empty() {
            return EMPTY_GZIP.to_vec();
        }
        let deflated = miniz_oxide::deflate::compress_to_vec(input, 6);
        let mut out = Vec::with_capacity(10 + deflated.len() + 8);
        // 与 Go gzip.Writer 相同的固定头（MTIME=0, XFL=0, OS=255）。
        out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff]);
        out.extend_from_slice(&deflated);
        out.extend_from_slice(&gzip_crc32(input).to_le_bytes());
        out.extend_from_slice(&(input.len() as u32).to_le_bytes());
        out
    }

    fn gzip_crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    0xedb8_8320 ^ (crc >> 1)
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn guess_type(p: &Path) -> &'static str {
        match p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("html") | Some("htm") => "text/html; charset=utf-8",
            Some("css") => "text/css; charset=utf-8",
            // 与官方 `mime.TypeByExtension` 实测一致：JS / JSON 不带 charset。
            Some("js") => "application/javascript",
            Some("json") => "application/json",
            Some("png") => "image/png",
            Some("jpg") | Some("jpeg") => "image/jpeg",
            Some("svg") => "image/svg+xml",
            Some("txt") | Some("md") => "text/plain; charset=utf-8",
            _ => "application/octet-stream",
        }
    }

    fn encode_path_segment(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn html_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&#34;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(c),
            }
        }
        out
    }

    fn unix_secs(t: SystemTime) -> u64 {
        t.duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// 标准 IMF-fixdate，例如 `Fri, 18 Dec 2026 19:34:56 GMT`。
    pub(crate) fn format_http_date(t: SystemTime) -> String {
        const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MO: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let secs = unix_secs(t);
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        let wd = (days + 4).rem_euclid(7) as usize;
        format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
            WD[wd],
            day,
            MO[(month - 1) as usize],
            year,
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    fn parse_http_date(s: &str) -> Option<u64> {
        let s = s.trim();
        let (_, rest) = s.split_once(',')?;
        let mut parts = rest.split_whitespace();
        let day: u32 = parts.next()?.parse().ok()?;
        let month: u32 = match parts.next()? {
            "Jan" => 1,
            "Feb" => 2,
            "Mar" => 3,
            "Apr" => 4,
            "May" => 5,
            "Jun" => 6,
            "Jul" => 7,
            "Aug" => 8,
            "Sep" => 9,
            "Oct" => 10,
            "Nov" => 11,
            "Dec" => 12,
            _ => return None,
        };
        let year: i64 = parts.next()?.parse().ok()?;
        let time = parts.next()?;
        if parts.next()? != "GMT" {
            return None;
        }
        let mut hm = time.split(':');
        let h: u64 = hm.next()?.parse().ok()?;
        let m: u64 = hm.next()?.parse().ok()?;
        let sec: u64 = hm.next()?.parse().ok()?;
        if h >= 24 || m >= 60 || sec >= 61 {
            return None;
        }
        let days = days_from_civil(year, month, day);
        if days < 0 {
            return None;
        }
        Some(days as u64 * 86_400 + h * 3600 + m * 60 + sec)
    }

    /// Howard Hinnant 的 civil-from-days（Unix 纪元起的天数 → 年月日）。
    fn civil_from_days(z: i64) -> (i64, u32, u32) {
        let z = z + 719_468;
        let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        (if m <= 2 { y + 1 } else { y }, m, d)
    }

    fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
        let y = if month <= 2 { year - 1 } else { year };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
        let doy = (153 * mp + 2) / 5 + day as u64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe as i64 - 719_468
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 极端并发（多份客户端单测并行 + 高 test-threads）下的 I/O / join
    /// 兜底等待上限；只防回归时测试挂死，不承载生产语义。
    const IO_GUARD: std::time::Duration = std::time::Duration::from_secs(30);

    /// 测试用临时目录：pid + 进程内序号 + 纳秒时间戳，每次创建唯一；Drop
    /// 时递归清理（断言失败 panic 也会走到）。旧实现只用 pid：若两份测试
    /// 碰到同一 pid 或残留目录，就会读写同一批文件并互相删目录。
    struct TestTempDir(std::path::PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            use std::time::{SystemTime, UNIX_EPOCH};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nfrp-plugin-{label}-{}-{unique}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("创建插件测试临时目录");
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn proxy(plugin: &str) -> ProxyConfig {
        ProxyConfig {
            name: "p".into(),
            proxy_type: "tcp".into(),
            plugin: plugin.into(),
            ..Default::default()
        }
    }

    #[test]
    fn no_plugin_means_plain_forwarding() {
        assert!(Plugin::from_proxy(&ProxyConfig::default()).is_none());
    }

    #[test]
    fn known_plugins_are_recognized() {
        for k in [
            "http_proxy",
            "socks5",
            "static_file",
            "unix_domain_socket",
            "HTTP_PROXY",
            "Static_File",
        ] {
            let mut p = proxy(k);
            if k.contains("static") || k.contains("unix") || k.contains("Static") {
                p.plugin_local_path = "/tmp/x".into();
            }
            // Windows 10+ 也支持 AF_UNIX：unix_domain_socket 必须和 Unix 一样
            // 被识别、构造成功（而不是被平台门禁直接拒掉）。
            let r = Plugin::from_proxy(&p);
            assert!(r.is_some(), "{k} 应被识别");
            assert!(r.unwrap().is_ok(), "{k} 配置齐全时应可构造");
        }
    }

    #[test]
    fn unknown_plugin_is_an_error_not_a_silent_fallback() {
        let r = Plugin::from_proxy(&proxy("magic")).expect("配了插件就要有结果");
        assert!(r.is_err(), "拼错的插件名必须报错");
    }

    /// 两张表必须锁在一起：`nfrp_common::config::SUPPORTED_PLUGIN_TYPES` 是
    /// 解析阶段放行用的清单，这里的 `match` 才是真正能跑的实现。
    ///
    /// 只加一边 = 要么 `verify` 继续放行跑不起来的插件（假绿灯），
    /// 要么实现了的插件在解析阶段就被拦掉。这个测试让两者不可能各自漂移。
    #[test]
    fn 公共层的支持清单与这里的实现必须一一对应() {
        for kind in nfrp_common::config::SUPPORTED_PLUGIN_TYPES {
            let mut p = proxy(kind);
            p.plugin_local_path = "/tmp/x".into();
            let r = Plugin::from_proxy(&p);
            let Some(built) = r else {
                panic!("公共层说 {kind} 支持，这里却完全不认它");
            };
            // `Plugin` 没有 Debug，不能用 `expect_err`，这里用 match 取错误文本。
            if let Err(e) = built {
                let msg = format!("{e:#}");
                assert!(
                    !msg.contains("未知插件"),
                    "公共层说 {kind} 支持，这里却报未知插件：{msg}"
                );
            }
        }
    }

    /// 反向：对官方全集逐个比对「公共层登记」与「这里认得」是否一致。
    ///
    /// 判据用的是**「未知插件」这个具体错误**，不是 `is_ok()` ——
    /// `static_file` 少给 `localPath` 也会 Err，那属于"认得但配置不全"，
    /// 不能和"根本不认得"混为一谈。
    #[test]
    fn 公共层登记与这里的识别范围必须一致() {
        for kind in nfrp_common::config::OFFICIAL_PLUGIN_TYPES {
            let mut p = proxy(kind);
            p.plugin_local_path = "/tmp/x".into();
            let recognized = match Plugin::from_proxy(&p) {
                None => false,
                Some(Ok(_)) => true,
                Some(Err(e)) => !format!("{e:#}").contains("未知插件"),
            };
            assert_eq!(
                nfrp_common::config::plugin_type_supported(kind),
                recognized,
                "{kind}：公共层 supported={} 但本 crate recognized={recognized}，两边对不上",
                nfrp_common::config::plugin_type_supported(kind)
            );
        }
    }

    #[test]
    fn static_file_requires_a_directory() {
        let r = Plugin::from_proxy(&proxy("static_file")).unwrap();
        assert!(r.is_err(), "没给目录要报错，否则会服务错误的路径");
    }

    // --- 权威（host:port）解析 ---

    #[test]
    fn authority_parsing() {
        assert_eq!(
            parse_authority("example.com:8080", 80),
            Some(("example.com".into(), 8080))
        );
        assert_eq!(
            parse_authority("example.com", 443),
            Some(("example.com".into(), 443)),
            "没写端口时用默认端口"
        );
        assert_eq!(
            parse_authority("[::1]:9000", 80),
            Some(("::1".into(), 9000)),
            "IPv6 要走方括号分支"
        );
        assert_eq!(parse_authority("", 80), None);
    }

    // --- 代理认证 ---

    #[test]
    fn basic_auth_rules() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let good = format!("Basic {}", STANDARD.encode(b"alice:pw"));
        assert!(basic_ok(Some(&good), "alice", "pw"));
        assert!(!basic_ok(Some(&good), "alice", "wrong"));
        assert!(!basic_ok(None, "alice", "pw"), "没带凭据必须拒绝");
        assert!(
            basic_ok(None, "", ""),
            "用户名和密码都不配 = 不要求认证（内网场景常见）"
        );
        // Round 24 client-plugins-web finding 1：官方只要 user / password
        // 任一非空就要求认证（`if HTTPUser == "" && HTTPPassword == ""`）；
        // 旧实现只看 user，只配 httpPassword 时匿名请求直接被放行。
        let secret_only = format!("Basic {}", STANDARD.encode(b":secret"));
        assert!(
            !basic_ok(None, "", "secret"),
            "只配密码时没带凭据必须拒绝，不能当成匿名开放代理"
        );
        assert!(
            basic_ok(Some(&secret_only), "", "secret"),
            "只配密码时用空用户名 + 该密码（`:secret`）必须可以通过"
        );
        assert!(
            !basic_ok(Some(&secret_only), "", "wrong"),
            "只配密码时仍然要校验密码"
        );
        assert!(
            !basic_ok(Some(&good), "", "secret"),
            "只配密码时空用户名/错误用户名的凭据必须拒绝"
        );
        assert!(
            !basic_ok(None, "alice", ""),
            "只配用户名时没带凭据同样必须拒绝"
        );
        assert!(!basic_ok(Some("Bearer x"), "a", "b"), "非 Basic 不认");
        assert!(
            !basic_ok(Some("Basic !!!"), "a", "b"),
            "非法 base64 不能 panic"
        );
    }

    /// **头部解析 + 认证必须端到端串起来测**。
    ///
    /// # 为什么原来的测试没抓住这个 bug
    ///
    /// 上面的 `basic_auth_rules` 直接调 `basic_ok`，**绕过了**真正出错的
    /// 头部解析那一步。而 bug 恰恰在解析里：`to_ascii_lowercase()` 作用在
    /// **整行**上，把 `Basic ` 也小写成了 `basic `，而 `basic_ok` 的大小写
    /// 敏感匹配 `strip_prefix("Basic ")` 就永远比不中。
    ///
    /// ⇒ **只测了一半的链路 = 没测**。这与审计里"防线写对了但只铺了一半"
    ///   是同一个教训，只不过发生在测试上。
    ///
    /// # 实测症状（`tmp/audit6-g/t11_auth_final.py`）
    ///
    /// 配了 `pluginUser` 的 `http_proxy` **恒回 407**，功能完全不可用；
    /// 去掉 username 立刻 `200 OK`。socks5 不受影响（另一条路径）。
    #[test]
    fn 代理认证的头部解析必须保留大小写() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let b64 = STANDARD.encode(b"alice:pw");
        let expect = format!("Basic {b64}");

        // ① 头名大小写不敏感：三种写法都要能认出来
        for name in [
            "Proxy-Authorization:",
            "proxy-authorization:",
            "PROXY-AUTHORIZATION:",
        ] {
            let line = format!("{name} {expect}");
            let got =
                proxy_auth_from_line(&line).unwrap_or_else(|| panic!("头名 {name:?} 应当被识别"));
            assert_eq!(
                got, expect,
                "取出来的值必须**原样保留** `Basic ` 的大小写（{name:?}）\
                 —— 被小写化就会让 basic_ok 恒返回 false，插件配了用户名就完全不可用"
            );
        }

        // ② 端到端串起来：解析出的值必须能通过认证
        //   （这是真正锁住 bug 的断言 —— 单测 ① 只保证取值对，
        //     这一条保证"取值对"确实能让认证通过）
        for name in ["Proxy-Authorization:", "proxy-authorization:"] {
            let line = format!("{name} {expect}");
            let parsed = proxy_auth_from_line(&line).expect("应当解析出值");
            assert!(
                basic_ok(Some(&parsed), "alice", "pw"),
                "配了正确凭据必须通过（{name:?}）—— 原先这里恒为 false，恒回 407"
            );
        }

        // ③ 不是这个头就返回 None（别把别的头误当成凭据）
        assert!(proxy_auth_from_line("Authorization: Basic xxx").is_none());
        assert!(proxy_auth_from_line("X-Proxy-Authorization: Basic xxx").is_none());
        assert!(proxy_auth_from_line("").is_none());

        // ④ 冒号后带前导空格（HTTP 的常见形态）要能正确 trim
        let line = format!("Proxy-Authorization:   Basic {b64}");
        let parsed = proxy_auth_from_line(&line).expect("应当解析出值");
        assert_eq!(parsed, format!("Basic {b64}"));
        assert!(basic_ok(Some(&parsed), "alice", "pw"));

        // ⑤ 官方 `HTTPProxy.Auth` 用 `strings.SplitN(header, " ", 2)`，
        //    不校验 scheme：`basic` / `Bearer` 只要 base64 里是正确凭据都通过。
        for scheme in ["basic", "BearER", "x"] {
            assert!(
                basic_ok(Some(&format!("{scheme} {b64}")), "alice", "pw"),
                "官方不校验 Proxy-Authorization 的 scheme：{scheme}"
            );
        }
    }

    // --- 静态文件：目录穿越防护（这是插件里唯一可能出安全事故的地方）---

    #[test]
    fn static_file_blocks_path_traversal() {
        let dir = TestTempDir::new("static-traversal");
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("ok.txt"), b"hello").unwrap();
        std::fs::write(dir.path().join("sub/deep.txt"), b"deep").unwrap();

        // 正常文件
        let (st, body, _) = static_file::build_response(dir.path(), "", "/ok.txt");
        assert_eq!(st, "200 OK");
        assert_eq!(body, b"hello");

        // 子目录里的文件
        let (st, _, _) = static_file::build_response(dir.path(), "", "/sub/deep.txt");
        assert_eq!(st, "200 OK");

        // 穿越尝试：官方 mux 先把 `..` 规范化成 301（随后前缀不匹配 → 404），
        // 真正落到文件系统之前已经不可能逃出 root。
        for evil in [
            "/../Cargo.toml",
            "/../../etc/passwd",
            "/sub/../../Cargo.toml",
            "/./../Cargo.toml",
        ] {
            let (st, _, _) = static_file::build_response(dir.path(), "", evil);
            assert!(
                st == "301 Moved Permanently" || st == "403 Forbidden" || st == "404 Not Found",
                "{evil} 必须被拒绝，实际却是 {st}"
            );
        }

        // strip_prefix 按官方 `"/" + stripPrefix + "/"` 拼：配置值不带前导斜杠，
        // 写 `/static` 会得到 `//static/`，与官方一样不匹配 `/static/...`。
        let (st, _, _) = static_file::build_response(dir.path(), "static", "/static/ok.txt");
        assert_eq!(st, "200 OK");
        let (st, _, _) = static_file::build_response(dir.path(), "static", "/ok.txt");
        assert_eq!(st, "404 Not Found", "没带前缀不该命中");
        let (st, _, _) = static_file::build_response(dir.path(), "/static", "/static/ok.txt");
        assert_eq!(
            st, "404 Not Found",
            "官方直接拼 `/` + stripPrefix + `/`：写 `/static` 得到 `//static/`，不匹配 `/static/...`"
        );
        let (st, _, _) = static_file::build_response(dir.path(), "static", "/static");
        assert_eq!(st, "404 Not Found", "前缀根（无尾斜杠）在 mux 里不匹配");
    }

    /// **`static_file` 必须拒绝 NTFS 备用数据流（ADS）写法。**
    ///
    /// # 现象（实测 `tmp/audit7/d_independent/repro_d74_ads.py`，9/9）
    ///
    /// | 请求 | 修复前 | 修复后 |
    /// |---|---|---|
    /// | `/data.txt` | 200 | 200 ✓ |
    /// | **`/data.txt::$DATA`** | **200（读出内容）** | **403** ✓ |
    /// | `/data.txt::$data` | 200 | **403** ✓ |
    /// | `/data.txt:` | 403 | 403 ✓ |
    ///
    /// # 定性：**这不是目录穿越**
    ///
    /// `::$DATA` 读的是**同一个文件**的默认数据流，`canonicalize` 解析到该文件本身
    /// ⇒ `starts_with(root)` 仍通过。实测 root **之外**的文件用**任何** ADS 变体
    /// 都是 403、**零泄漏** ⇒ root 边界未被突破。故为**低危**。
    ///
    /// 修它的理由是"入口处拒绝不该出现的形态"：否则"按文件名判断"的那一层
    /// （扩展名白名单、精确文件名单）可以被 `x.txt::$DATA` 这类写法绕过。
    ///
    /// # 这条测试测什么
    ///
    /// 1. **含 `:` 的路径一律 403**（ADS 语法在合法文件名里不该出现）；
    /// 2. **正常文件仍然可读**（不能修得过头）；
    /// 3. **`../` 的既有防护不受影响**。
    #[test]
    fn static_file_rejects_ntfs_ads() {
        let dir = TestTempDir::new("ads");
        std::fs::write(dir.path().join("data.txt"), b"INSIDE").unwrap();

        // ---- ① 含冒号的形态一律拒绝（ADS）----
        for evil in [
            "/data.txt::$DATA",
            "/data.txt::$data",
            "/data.txt:",
            "/data.txt:stream",
            "/::$DATA",
        ] {
            let (st, body, _) = static_file::build_response(dir.path(), "", evil);
            assert_eq!(
                st,
                "403 Forbidden",
                "★ {evil:?} 必须被拒绝（NTFS ADS 写法）；实际 {st}，body={:?}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                !body.windows(6).any(|w| w == b"INSIDE"),
                "{evil:?} 被拒时**不得**读出任何内容"
            );
        }

        // ---- ② 正常文件仍然可读（不能修得过头）----
        let (st, body, _) = static_file::build_response(dir.path(), "", "/data.txt");
        assert_eq!(st, "200 OK", "正常文件必须照常可读");
        assert_eq!(body, b"INSIDE");

        // ---- ③ `../` 的既有防护不受影响 ----
        for evil in ["/../Cargo.toml", "/sub/../../Cargo.toml"] {
            let (st, _, _) = static_file::build_response(dir.path(), "", evil);
            assert!(
                st == "301 Moved Permanently" || st == "403 Forbidden" || st == "404 Not Found",
                "{evil:?} 的穿越防护不能因为本次修改而失效"
            );
        }
    }

    #[test]
    fn request_with_query_string_still_finds_the_file() {
        let dir = TestTempDir::new("query");
        std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
        let (st, _, _) = static_file::build_response(dir.path(), "", "/a.txt?v=1");
        assert_eq!(st, "200 OK", "query 必须被剥掉");
    }

    fn static_meta<'a>(method: &'a str, target: &'a str) -> static_file::ReqMeta<'a> {
        static_file::ReqMeta {
            method,
            target,
            authorization: None,
            range: None,
            if_modified_since: None,
            accept_encoding: None,
            if_range: None,
            if_match: None,
            if_unmodified_since: None,
            if_none_match: None,
        }
    }

    fn reply_header<'a>(reply: &'a static_file::Reply, name: &str) -> Option<&'a str> {
        reply
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn static_site() -> TestTempDir {
        let dir = TestTempDir::new("static-parity");
        std::fs::write(dir.path().join("index.html"), b"ROOT-INDEX").unwrap();
        std::fs::write(dir.path().join("a.txt"), b"root-a").unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/index.html"), b"SUB-INDEX").unwrap();
        std::fs::write(dir.path().join("sub/deep.txt"), b"deep").unwrap();
        std::fs::create_dir_all(dir.path().join("listing")).unwrap();
        std::fs::write(dir.path().join("listing/x.txt"), b"x").unwrap();
        dir
    }

    /// 官方 `static_file` 的 mux 语义：`"/" + stripPrefix + "/"`、GET-only、
    /// 前缀根与子目录 `index.html`、301/404/405 的精确状态。
    #[test]
    fn static_file_官方前缀_index_与_method_语义() {
        let dir = static_site();
        let get = |target: &str| {
            static_file::resolve(dir.path(), "static", &static_meta("GET", target), "", "")
        };

        // 前缀根、`index.html` 与子目录 index。
        let r = get("/static/");
        assert_eq!(
            (r.status, r.body.as_slice()),
            (200, &b"ROOT-INDEX"[..]),
            "prefix 根必须服务 index.html"
        );
        assert_eq!(r.content_type, Some("text/html; charset=utf-8"));
        assert_eq!(reply_header(&r, "accept-ranges"), Some("bytes"));
        assert!(
            reply_header(&r, "last-modified").is_some(),
            "应带 Last-Modified"
        );
        let r = get("/static/a.txt");
        assert_eq!((r.status, r.body.as_slice()), (200, &b"root-a"[..]));
        assert_eq!(r.content_type, Some("text/plain; charset=utf-8"));
        let r = get("/static/index.html");
        assert_eq!(
            (r.status, reply_header(&r, "location")),
            (301, Some("./")),
            "index.html 要 301 到 ./"
        );
        assert!(r.body.is_empty());
        let r = get("/static/sub");
        assert_eq!(
            (r.status, reply_header(&r, "location")),
            (301, Some("sub/"))
        );
        let r = get("/static/sub/");
        assert_eq!((r.status, r.body.as_slice()), (200, &b"SUB-INDEX"[..]));
        let r = get("/static/sub/index.html");
        assert_eq!((r.status, reply_header(&r, "location")), (301, Some("./")));
        let r = get("/static/listing/");
        assert_eq!(r.status, 200, "无 index 的目录应回目录列表");
        assert_eq!(r.content_type, Some("text/html; charset=utf-8"));
        assert!(
            String::from_utf8_lossy(&r.body).contains("x.txt"),
            "{:?}",
            String::from_utf8_lossy(&r.body)
        );

        // 前缀不匹配 / 缺尾斜杠 / 文件不存在：官方是 404（不是旧实现的 200 占位）。
        for target in ["/static", "/static/nope", "/a.txt", "/"] {
            let r = get(target);
            assert_eq!(r.status, 404, "{target} 应为 404");
            assert_eq!(r.body, b"404 page not found\n");
            assert_eq!(r.content_type, Some("text/plain; charset=utf-8"));
            assert_eq!(reply_header(&r, "x-content-type-options"), Some("nosniff"));
        }

        // mux cleanPath：301 到规范化路径，保留 query。
        for (target, want) in [
            ("/static/../a.txt?x=1", "/a.txt?x=1"),
            ("/static/%2e%2e/a.txt", "/a.txt"),
            ("/static//a.txt", "/static/a.txt"),
            ("/static/sub?x=1", "sub/?x=1"),
            ("/static/index.html?x=1", "./?x=1"),
        ] {
            let r = get(target);
            assert_eq!(
                (r.status, reply_header(&r, "location")),
                (301, Some(want)),
                "{target}"
            );
        }
        // percent-decoded 文件名正常命中。用 `%61`（小写 a）：在大小写敏感的
        // Linux 上 `%41` 是 `A.txt`，而测试站点只有 `a.txt`。
        assert_eq!(get("/static/%61.txt").status, 200);

        // 官方直接拼 `/{stripPrefix}/`：带前导斜杠的配置值得到 `//static/`。
        let r = static_file::resolve(
            dir.path(),
            "/static",
            &static_meta("GET", "/static/a.txt"),
            "",
            "",
        );
        assert_eq!(
            r.status, 404,
            "stripPrefix=/static 时官方得到 //static/，不匹配 /static/a.txt"
        );
        let r = static_file::resolve(
            dir.path(),
            "/static",
            &static_meta("GET", "//static/a.txt"),
            "",
            "",
        );
        assert_eq!(
            (r.status, reply_header(&r, "location")),
            (301, Some("/static/a.txt"))
        );

        // 空 stripPrefix = 根 "/"。
        assert_eq!(
            static_file::resolve(dir.path(), "", &static_meta("GET", "/"), "", "").body,
            b"ROOT-INDEX"
        );
        assert_eq!(
            static_file::resolve(dir.path(), "", &static_meta("GET", "/a.txt"), "", "").body,
            b"root-a"
        );

        // 方法语义：仅精确的 GET；HEAD 不会自动映射，405 且 HEAD 无 Content-Length。
        let r = static_file::resolve(
            dir.path(),
            "static",
            &static_meta("HEAD", "/static/a.txt"),
            "",
            "",
        );
        assert_eq!(r.status, 405);
        assert!(
            r.omit_content_length,
            "HEAD 的 405 响应不带 Content-Length（官方实测）"
        );
        assert!(r.body.is_empty());
        let r = static_file::resolve(
            dir.path(),
            "static",
            &static_meta("POST", "/static/a.txt"),
            "",
            "",
        );
        assert_eq!(r.status, 405);
        assert!(!r.omit_content_length);
        let r = static_file::resolve(
            dir.path(),
            "static",
            &static_meta("POST", "/not-static"),
            "",
            "",
        );
        assert_eq!(r.status, 404, "路径都不匹配时是 404 而非 405");
    }

    #[test]
    fn static_file_认证只在路由匹配后生效且响应形状与官方一致() {
        let dir = static_site();
        let auth = |method: &str, target: &str, value: Option<&str>| {
            let mut m = static_meta(method, target);
            m.authorization = value;
            static_file::resolve(dir.path(), "static", &m, "u", "p")
        };

        let r = auth("GET", "/static/a.txt", None);
        assert_eq!(r.status, 401);
        assert_eq!(r.body, b"Unauthorized\n");
        assert_eq!(r.content_type, Some("text/plain; charset=utf-8"));
        assert_eq!(
            reply_header(&r, "www-authenticate"),
            Some("Basic realm=\"Restricted\"")
        );
        assert_eq!(reply_header(&r, "x-content-type-options"), Some("nosniff"));

        // 正确的 Basic 凭据（scheme 大小写不敏感，与官方 ParseBasicAuth 一致）。
        assert_eq!(auth("GET", "/static/a.txt", Some("Basic dTpw")).status, 200);
        assert_eq!(auth("GET", "/static/a.txt", Some("basic dTpw")).status, 200);
        assert_eq!(auth("GET", "/static/a.txt", Some("Basic eDp5")).status, 401);

        // 路由不匹配 / 方法错：不触发认证（官方 mux 的 middleware 只在匹配后跑）。
        assert_eq!(auth("GET", "/not-static", None).status, 404);
        assert_eq!(auth("GET", "/static", None).status, 404);
        assert_eq!(auth("HEAD", "/static/a.txt", None).status, 405);
        assert_eq!(auth("POST", "/static/a.txt", None).status, 405);
    }

    #[test]
    fn static_file_range_与_if_modified_since() {
        let dir = static_site();
        let mut m = static_meta("GET", "/static/a.txt");
        m.range = Some("bytes=0-2");
        let r = static_file::resolve(dir.path(), "static", &m, "", "");
        assert_eq!((r.status, r.body.as_slice()), (206, &b"roo"[..]));
        assert_eq!(reply_header(&r, "content-range"), Some("bytes 0-2/6"));

        let mut m = static_meta("GET", "/static/a.txt");
        m.range = Some("bytes=-2");
        let r = static_file::resolve(dir.path(), "static", &m, "", "");
        assert_eq!((r.status, r.body.as_slice()), (206, &b"-a"[..]));
        assert_eq!(reply_header(&r, "content-range"), Some("bytes 4-5/6"));

        let mut m = static_meta("GET", "/static/a.txt");
        m.range = Some("bytes=99-");
        let r = static_file::resolve(dir.path(), "static", &m, "", "");
        assert_eq!(r.status, 416);
        assert_eq!(reply_header(&r, "content-range"), Some("bytes */6"));
        assert_eq!(r.body, b"invalid range: failed to overlap\n");
        assert_eq!(r.content_type, Some("text/plain; charset=utf-8"));

        let mut m = static_meta("GET", "/static/a.txt");
        m.if_modified_since = Some("Mon, 18 Dec 2099 19:34:56 GMT");
        let r = static_file::resolve(dir.path(), "static", &m, "", "");
        assert_eq!(r.status, 304);
        assert!(r.body.is_empty());
        assert!(r.omit_content_length, "304 不应带 Content-Length");
        assert!(reply_header(&r, "last-modified").is_some());
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut d = nfrp_common::http_relay::GzipDecoder::new();
        let mut out = Vec::new();
        let mut more = d.feed(bytes, &mut out).expect("gzip feed");
        while more {
            more = d.feed(&[], &mut out).expect("gzip drain");
        }
        d.finish().expect("gzip finish");
        out
    }

    fn static_get<'a>(
        dir: &Path,
        target: &'a str,
        set: impl FnOnce(&mut static_file::ReqMeta<'a>),
    ) -> static_file::Reply {
        let mut meta = static_meta("GET", target);
        set(&mut meta);
        static_file::resolve(dir, "static", &meta, "", "")
    }

    /// 官方 `MakeHTTPGzipHandler`（official v0.72.1 探针）：
    /// 大小写敏感的子串 `gzip`、200/301/412/错误/304/206 各自的可观测语义。
    #[test]
    fn static_file_gzip_与官方怪癖对齐() {
        let dir = static_site();
        std::fs::write(dir.path().join("big.txt"), vec![b'z'; 4096]).unwrap();

        // 哪些 Accept-Encoding 触发 gzip（strings.Contains，大小写敏感）。
        for ae in ["gzip", "br, gzip", "xgzip", "gzip;q=0"] {
            let r = static_get(dir.path(), "/static/a.txt", |m| {
                m.accept_encoding = Some(ae)
            });
            assert_eq!(r.status, 200);
            assert_eq!(
                reply_header(&r, "content-encoding"),
                Some("gzip"),
                "AE={ae}"
            );
            assert_eq!(gunzip(&r.body), b"root-a", "AE={ae}");
            assert!(r.body.starts_with(&[0x1f, 0x8b]));
        }
        for ae in ["GZIP", "br"] {
            let r = static_get(dir.path(), "/static/a.txt", |m| {
                m.accept_encoding = Some(ae)
            });
            assert_eq!(reply_header(&r, "content-encoding"), None, "AE={ae}");
            assert_eq!(r.body, b"root-a");
        }

        // 200：CE=gzip，CL 用压缩后的 body 长度（write_reply 默认）。
        let r = static_get(dir.path(), "/static/", |m| m.accept_encoding = Some("gzip"));
        assert_eq!(r.status, 200);
        assert_eq!(r.content_type, Some("text/html; charset=utf-8"));
        assert_eq!(gunzip(&r.body), b"ROOT-INDEX");
        assert_eq!(r.content_length_override, None);

        // FileServer 301：CE=gzip + 空 gzip 流（23 字节，Go gzip 空输出）。
        let r = static_get(dir.path(), "/static/index.html", |m| {
            m.accept_encoding = Some("gzip")
        });
        assert_eq!(r.status, 301);
        assert_eq!(reply_header(&r, "content-encoding"), Some("gzip"));
        assert_eq!(r.body.len(), 23, "Go gzip 空流长度 23");
        assert!(gunzip(&r.body).is_empty());
        assert_eq!(reply_header(&r, "location"), Some("./"));

        // mux cleanPath 的 301 在 gzip handler 之外：没有 CE、body 为空。
        let r = static_get(dir.path(), "/static/../a.txt", |m| {
            m.accept_encoding = Some("gzip")
        });
        assert_eq!(r.status, 301);
        assert_eq!(reply_header(&r, "content-encoding"), None);
        assert!(r.body.is_empty());

        // FileServer 404（prefix 命中但文件不存在）：CE 被 http.Error 删掉，
        // 但 body 仍是经 gzip writer 写出的压缩字节，CL=压缩后长度。
        let r = static_get(dir.path(), "/static/nope", |m| {
            m.accept_encoding = Some("gzip")
        });
        assert_eq!(r.status, 404);
        assert_eq!(reply_header(&r, "content-encoding"), None);
        assert_eq!(reply_header(&r, "x-content-type-options"), Some("nosniff"));
        assert_eq!(gunzip(&r.body), b"404 page not found\n");
        // mux 级 404 不经过 gzip。
        let r = static_get(dir.path(), "/static", |m| m.accept_encoding = Some("gzip"));
        assert_eq!(r.status, 404);
        assert_eq!(r.body, b"404 page not found\n");

        // 304 不带 CE、不带 body（即便 Accept-Encoding: gzip）。
        let lm = reply_header(
            &static_get(dir.path(), "/static/a.txt", |_| {}),
            "last-modified",
        )
        .unwrap()
        .to_string();
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.if_none_match = Some("*");
        });
        assert_eq!(r.status, 304);
        assert_eq!(reply_header(&r, "content-encoding"), None);
        assert!(r.body.is_empty());
        let _ = lm;

        // 412：CE=gzip + 空 gzip 流（23B），带 Last-Modified。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.if_match = Some("\"abc\"");
        });
        assert_eq!(r.status, 412);
        assert_eq!(reply_header(&r, "content-encoding"), Some("gzip"));
        assert_eq!(r.body.len(), 23);
        assert!(gunzip(&r.body).is_empty());
        assert!(reply_header(&r, "last-modified").is_some());

        // 416：CE 被删，body 为压缩后的错误文案；overlap 还带 Content-Range。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.range = Some("bytes=99-");
        });
        assert_eq!(r.status, 416);
        assert_eq!(reply_header(&r, "content-encoding"), None);
        assert_eq!(reply_header(&r, "content-range"), Some("bytes */6"));
        assert_eq!(gunzip(&r.body), b"invalid range: failed to overlap\n");
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.range = Some("bytes=abc");
        });
        assert_eq!(r.status, 416);
        assert_eq!(reply_header(&r, "content-encoding"), None);
        assert_eq!(gunzip(&r.body), b"invalid range\n");

        // 206 单段小 range：官方 CL=未压缩长度(3)，gzip 输出(>3)被 Go 写空 →
        // 实际 body 0 字节；大 range 压缩后小于 CL 则完整写 gzip 字节。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.range = Some("bytes=0-2");
        });
        assert_eq!(r.status, 206);
        assert_eq!(reply_header(&r, "content-encoding"), Some("gzip"));
        assert_eq!(r.content_length_override, Some(3));
        assert!(r.body.is_empty(), "官方小 range gzip 实际 body 为 0");

        let r = static_get(dir.path(), "/static/big.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.range = Some("bytes=0-99");
        });
        assert_eq!(r.status, 206);
        assert_eq!(reply_header(&r, "content-encoding"), Some("gzip"));
        assert_eq!(r.content_length_override, Some(100));
        assert_eq!(gunzip(&r.body), vec![b'z'; 100]);
    }

    /// 多段 Range 的官方 multipart/byteranges 输出（boundary 60 hex；3 段/2 段/
    /// 无效段跳过/语法错误/全越界），以及 gzip 组合下 CL=未压缩 multipart 长度。
    #[test]
    fn static_file_多段_range_与官方一致() {
        let dir = static_site(); // a.txt = "root-a" (6B)

        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.range = Some("bytes=0-1,4-5")
        });
        assert_eq!(r.status, 206);
        assert_eq!(
            r.content_type, None,
            "multipart 的 Content-Type 放在 headers"
        );
        let ct = reply_header(&r, "content-type").unwrap().to_string();
        let prefix = "multipart/byteranges; boundary=";
        assert!(ct.starts_with(prefix), "{ct}");
        let boundary = &ct[prefix.len()..];
        assert_eq!(
            boundary.len(),
            60,
            "Go multipart boundary 为 60 hex：{boundary}"
        );
        assert!(boundary.bytes().all(|b| b.is_ascii_hexdigit()));
        let text = String::from_utf8(r.body.clone()).unwrap();
        assert_eq!(
            text,
            format!(
                "--{b}\r\nContent-Range: bytes 0-1/6\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nro\r\n--{b}\r\nContent-Range: bytes 4-5/6\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n-a\r\n--{b}--\r\n",
                b = boundary
            )
        );
        assert_eq!(
            r.body.len(),
            344,
            "Go multipart body 长度（a.txt=6B 比官方 10B 文件短 2 字节）"
        );

        // 3 段。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.range = Some("bytes=0-0,2-3,5-5")
        });
        assert_eq!(r.status, 206);
        let text = String::from_utf8(r.body.clone()).unwrap();
        assert_eq!(text.matches("Content-Range: bytes ").count(), 3, "{text}");
        assert!(text.ends_with("--\r\n"));

        // 混入越界段（合法）：跳过越界段，剩下单段 -> 普通 206 单段。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.range = Some("bytes=0-2,99-")
        });
        assert_eq!(r.status, 206);
        assert_eq!(r.body, b"roo");
        assert_eq!(reply_header(&r, "content-range"), Some("bytes 0-2/6"));

        // 语法错误 -> invalid range（无 Content-Range）。
        for bad in [
            "bytes=0-2,abc",
            "bytes=5-3",
            "bytes=abc",
            "items=0-2",
            "Bytes=0-2",
        ] {
            let r = static_get(dir.path(), "/static/a.txt", |m| m.range = Some(bad));
            assert_eq!(r.status, 416, "{bad}");
            assert_eq!(reply_header(&r, "content-range"), None, "{bad}");
            assert_eq!(r.body, b"invalid range\n", "{bad}");
        }
        // 全部越界 -> overlap（带 Content-Range bytes */6）。
        for bad in ["bytes=99-", "bytes=6-10,20-30"] {
            let r = static_get(dir.path(), "/static/a.txt", |m| m.range = Some(bad));
            assert_eq!(r.status, 416, "{bad}");
            assert_eq!(
                reply_header(&r, "content-range"),
                Some("bytes */6"),
                "{bad}"
            );
            assert_eq!(r.body, b"invalid range: failed to overlap\n", "{bad}");
        }

        // Go 的边界语义（official v0.72.1 逐项实测）：
        // `-0` 是合法零长度 206；空段被跳过；空 range 列表 / 多段总长超文件
        // 都退化为整体 200；空文件 + 越界 range 也回 200。
        let r = static_get(dir.path(), "/static/a.txt", |m| m.range = Some("bytes=-0"));
        assert_eq!(r.status, 206);
        assert_eq!(reply_header(&r, "content-range"), Some("bytes 6-5/6"));
        assert!(r.body.is_empty());

        for (ok, want) in [
            ("bytes=0-1,", 206),
            ("bytes=,", 200),
            ("bytes=0-1,,4-5", 206),
        ] {
            let r = static_get(dir.path(), "/static/a.txt", |m| m.range = Some(ok));
            assert_eq!(r.status, want, "{ok}");
            if want == 200 {
                assert_eq!(r.body, b"root-a", "{ok}");
            }
        }
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.range = Some("bytes=0-5,0-5")
        });
        assert_eq!(r.status, 200, "sumRangesSize > size -> 忽略 Range");
        assert_eq!(r.body, b"root-a");
        assert_eq!(reply_header(&r, "content-range"), None);

        std::fs::write(dir.path().join("empty.txt"), b"").unwrap();
        for rng in ["bytes=0-1", "bytes=99-"] {
            let r = static_get(dir.path(), "/static/empty.txt", |m| m.range = Some(rng));
            assert_eq!(r.status, 200, "空文件 Ignore range：{rng}");
            assert!(r.body.is_empty());
            assert_eq!(reply_header(&r, "content-range"), None);
        }

        // If-Match / If-None-Match 的 `*` 是列表 token，可出现在任意位置。
        for im in ["*, \"abc\"", "\"abc\", *", "*abc"] {
            let r = static_get(dir.path(), "/static/a.txt", |m| m.if_match = Some(im));
            assert_eq!(r.status, 200, "If-Match {im}");
        }
        for inm in ["*, \"abc\"", "\"abc\", *", "*abc"] {
            let r = static_get(dir.path(), "/static/a.txt", |m| m.if_none_match = Some(inm));
            assert_eq!(r.status, 304, "If-None-Match {inm}");
        }

        // 目录无 index 时官方只做 If-Modified-Since（其它前置条件忽略）；
        // 命中 304 没有 Last-Modified / Content-Type / Content-Length。
        let dir_r = static_get(dir.path(), "/static/listing/", |m| {
            m.if_modified_since = Some("Fri, 18 Dec 2099 19:34:56 GMT")
        });
        assert_eq!(dir_r.status, 304);
        assert_eq!(reply_header(&dir_r, "last-modified"), None);
        assert!(dir_r.content_type.is_none());
        assert!(dir_r.body.is_empty());
        let dir_r = static_get(dir.path(), "/static/listing/", |m| {
            m.if_none_match = Some("*")
        });
        assert_eq!(dir_r.status, 200, "目录列表忽略 If-None-Match");
        let dir_r = static_get(dir.path(), "/static/listing/", |m| {
            m.if_match = Some("\"nope\"")
        });
        assert_eq!(dir_r.status, 200, "目录列表忽略 If-Match");

        // 静态文件服务也接受任意合法 scheme 的绝对形式（Go URL.Path）。
        for abs in [
            "ftp://evil.example/static/a.txt",
            "HTTP://evil.example/static/a.txt",
        ] {
            let r = static_get(dir.path(), abs, |_| {});
            assert_eq!(r.status, 200, "absolute form {abs}");
            assert_eq!(r.body, b"root-a");
        }

        // 多段 + gzip：CE=gzip，CL=未压缩 multipart 长度（344），body 为压缩流。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.accept_encoding = Some("gzip");
            m.range = Some("bytes=0-1,4-5");
        });
        assert_eq!(r.status, 206);
        assert_eq!(reply_header(&r, "content-encoding"), Some("gzip"));
        assert_eq!(r.content_length_override, Some(344));
        assert_eq!(gunzip(&r.body).len(), 344);
    }

    /// 官方 Go `serveContent` 条件请求：ETag 不设置；If-Range 只认同秒日期；
    /// If-Match/If-Unmodified-Since -> 412；If-None-Match/If-Modified-Since -> 304。
    #[test]
    fn static_file_条件请求_与_if_range_官方语义() {
        let dir = static_site();
        let lm = reply_header(
            &static_get(dir.path(), "/static/a.txt", |_| {}),
            "last-modified",
        )
        .unwrap()
        .to_string();
        assert_eq!(
            reply_header(&static_get(dir.path(), "/static/a.txt", |_| {}), "etag"),
            None
        );

        // If-Range：与 Last-Modified 同秒才应用 Range；future 日期也退化成 200。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.range = Some("bytes=0-2");
            m.if_range = Some(&lm);
        });
        assert_eq!((r.status, r.body.as_slice()), (206, &b"roo"[..]));
        for ir in [
            "Fri, 18 Dec 2020 19:34:56 GMT",
            "Fri, 18 Dec 2099 19:34:56 GMT",
            "\"abc\"",
            "W/\"abc\"",
            "garbage",
            "*",
        ] {
            let r = static_get(dir.path(), "/static/a.txt", |m| {
                m.range = Some("bytes=0-2");
                m.if_range = Some(ir);
            });
            assert_eq!(
                (r.status, r.body.as_slice()),
                (200, &b"root-a"[..]),
                "If-Range={ir}"
            );
            assert_eq!(reply_header(&r, "content-range"), None);
        }

        // If-Modified-Since：future / 精确 -> 304；old -> 200；invalid -> 200。
        for (ims, want) in [
            ("Fri, 18 Dec 2099 19:34:56 GMT", 304),
            (lm.as_str(), 304),
            ("Fri, 18 Dec 2020 19:34:56 GMT", 200),
            ("garbage", 200),
        ] {
            let r = static_get(dir.path(), "/static/a.txt", |m| {
                m.if_modified_since = Some(ims)
            });
            assert_eq!(r.status, want, "IMS={ims}");
            if want == 304 {
                assert!(r.body.is_empty());
                assert!(r.omit_content_length);
                assert_eq!(reply_header(&r, "last-modified"), Some(lm.as_str()));
            }
        }
        // IMS + Range -> 304 优先。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_modified_since = Some("Fri, 18 Dec 2099 19:34:56 GMT");
            m.range = Some("bytes=0-2");
        });
        assert_eq!(r.status, 304);

        // If-Unmodified-Since：old -> 412（CL0、Last-Modified）；future -> 继续。
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_unmodified_since = Some("Fri, 18 Dec 2020 19:34:56 GMT");
        });
        assert_eq!(r.status, 412);
        assert!(r.body.is_empty());
        assert_eq!(reply_header(&r, "last-modified"), Some(lm.as_str()));
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_unmodified_since = Some("Fri, 18 Dec 2099 19:34:56 GMT");
            m.range = Some("bytes=0-2");
        });
        assert_eq!((r.status, r.body.as_slice()), (206, &b"roo"[..]));

        // If-Match：`*` 通过（+Range 仍 206）；其它 ETag 无 ETag 可匹配 -> 412。
        let r = static_get(dir.path(), "/static/a.txt", |m| m.if_match = Some("*"));
        assert_eq!((r.status, r.body.as_slice()), (200, &b"root-a"[..]));
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_match = Some("*");
            m.range = Some("bytes=0-2");
        });
        assert_eq!((r.status, r.body.as_slice()), (206, &b"roo"[..]));
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_match = Some("\"abc\"")
        });
        assert_eq!(r.status, 412);

        // If-None-Match：`*` -> 304；其它值不匹配 -> 200；且会屏蔽 IMS。
        let r = static_get(dir.path(), "/static/a.txt", |m| m.if_none_match = Some("*"));
        assert_eq!(r.status, 304);
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_none_match = Some("\"abc\"")
        });
        assert_eq!((r.status, r.body.as_slice()), (200, &b"root-a"[..]));
        let r = static_get(dir.path(), "/static/a.txt", |m| {
            m.if_none_match = Some("\"abc\"");
            m.if_modified_since = Some("Fri, 18 Dec 2099 19:34:56 GMT");
        });
        assert_eq!(r.status, 200, "If-None-Match 存在时忽略 If-Modified-Since");
    }

    /// 端到端：`static_file::serve` 的 keep-alive 与认证链路（不只是纯函数）。
    #[tokio::test]
    async fn static_file_keepalive_与认证端到端() {
        use tokio::io::AsyncWriteExt;
        let dir = static_site();

        // 无认证：同一连接上两条请求（第二条 Connection: close）都应得到响应。
        let cfg = ProxyConfig {
            plugin: "static_file".into(),
            plugin_local_path: dir.path().to_string_lossy().into_owned(),
            plugin_strip_prefix: "static".into(),
            ..Default::default()
        };
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(
            b"GET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n\
              GET /static/index.html?x=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let out = read_to_end_guarded(&mut peer).await;
        let text = String::from_utf8(out).unwrap();
        let first_end = text
            .find("HTTP/1.1 301 Moved Permanently")
            .expect("第二条响应");
        assert!(
            text[..first_end].starts_with("HTTP/1.1 200 OK\r\n"),
            "{text}"
        );
        assert!(text[..first_end].ends_with("root-a"), "{text}");
        assert!(
            text[first_end..].contains("\r\nLocation: ./?x=1\r\n"),
            "{text}"
        );
        wait_serve(serve)
            .await
            .expect("static_file serve 应正常收尾");

        // 认证：无凭据 401；正确凭据 200。
        let mut cfg = cfg;
        cfg.plugin_user = "u".into();
        cfg.plugin_passwd = "p".into();
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(b"GET /static/a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let out = String::from_utf8(read_to_end_guarded(&mut peer).await).unwrap();
        assert!(out.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{out}");
        assert!(
            out.contains("\r\nWWW-Authenticate: Basic realm=\"Restricted\"\r\n"),
            "{out}"
        );
        assert!(out.ends_with("\r\n\r\nUnauthorized\n"), "{out}");
        wait_serve(serve).await.expect("401 后 serve 应正常收尾");

        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(
            b"GET /static/a.txt HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dTpw\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let out = String::from_utf8(read_to_end_guarded(&mut peer).await).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(out.ends_with("root-a"), "{out}");
        wait_serve(serve)
            .await
            .expect("认证通过后 serve 应正常收尾");
    }

    /// `enableHTTP2` 必须从官方 `[proxies.plugin]` 表映射进 `ProxyConfig`，
    /// 而不是像旧实现那样被 `normalize_plugin` 直接删掉。
    #[test]
    fn enable_http2_从官方配置映射并影响_alpn() {
        let raw = r#"
serverAddr = "127.0.0.1"
serverPort = 7000

[[proxies]]
name = "h2-off"
type = "tcp"
localPort = 1
remotePort = 1

[proxies.plugin]
type = "https2http"
localAddr = "127.0.0.1:18080"
crtPath = ""
keyPath = ""
enableHTTP2 = false
"#;
        let cfg = nfrp_common::config::parse_client_toml(raw).expect("官方 plugin 表应能解析");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].plugin, "https2http");
        assert_eq!(
            cfg.proxies[0].plugin_enable_http2,
            Some(false),
            "enableHTTP2=false 不能被丢弃"
        );
        let Plugin::Bridge(off) = Plugin::from_proxy(&cfg.proxies[0]).unwrap().unwrap() else {
            panic!("应构造 Bridge 插件");
        };
        assert_eq!(
            off.inbound_tls().unwrap().alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "enableHTTP2=false 时 ALPN 只能是 http/1.1"
        );

        // 省略 enableHTTP2：None + 官方默认 true -> ALPN 同时提供 h2 与 http/1.1。
        let raw_default = raw.replace("enableHTTP2 = false\n", "");
        let cfg = nfrp_common::config::parse_client_toml(&raw_default).unwrap();
        assert_eq!(cfg.proxies[0].plugin_enable_http2, None);
        let Plugin::Bridge(on) = Plugin::from_proxy(&cfg.proxies[0]).unwrap().unwrap() else {
            panic!("应构造 Bridge 插件");
        };
        assert_eq!(
            on.inbound_tls().unwrap().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "缺省 enableHTTP2 必须按官方默认 true 处理"
        );

        // 显式 true 也应被保留。
        let raw_true = raw.replace("enableHTTP2 = false", "enableHTTP2 = true");
        let cfg = nfrp_common::config::parse_client_toml(&raw_true).unwrap();
        assert_eq!(cfg.proxies[0].plugin_enable_http2, Some(true));
    }

    /// `leftover` 必须排在工作流的最前面：否则与 `StartWorkConn` 粘在同一个
    /// TCP 段里的用户首包会被吞掉。
    #[tokio::test]
    async fn leftover_prefix_is_restored_before_relay() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut peer, stream) = tokio::io::duplex(64);
        let mut stream = with_leftover(Box::pin(stream), b"ping".to_vec());
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();

        let mut got = [0u8; 8];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pingpong", "leftover 必须先于后续字节被读出");
    }

    // -----------------------------------------------------------------------
    // 插件上游主机名解析：插件内的目标 / localAddr 也必须走 dnsServer
    // -----------------------------------------------------------------------

    /// 最小 UDP DNS 应答器：A 查询按顺序返回 `a_records`，AAAA 返回空。
    /// 返回监听地址与 A 查询计数（用于证明目标主机确实经 `dnsServer` 解析）。
    async fn spawn_mock_dns_a(
        a_records: &'static [&'static str],
    ) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let seen_in_task = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let records: Vec<Vec<u8>> = if qtype == 1 {
                    seen_in_task.fetch_add(1, Ordering::Relaxed);
                    a_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec())
                        .collect()
                } else {
                    Vec::new()
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for rdata in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&qtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        (addr, seen)
    }

    async fn read_http_head<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> String {
        use tokio::io::AsyncReadExt;
        let mut resp = Vec::new();
        let mut b = [0u8; 256];
        loop {
            let n = tokio::time::timeout(IO_GUARD, s.read(&mut b))
                .await
                .expect("读响应头超时")
                .unwrap();
            assert!(n > 0, "读到 EOF，尚未收到完整响应头");
            resp.extend_from_slice(&b[..n]);
            if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                return String::from_utf8_lossy(&resp).into_owned();
            }
        }
    }

    /// 在 duplex 上跑一个插件，返回客户端侧流与 serve 任务。
    fn spawn_plugin(
        cfg: &ProxyConfig,
        leftover: Vec<u8>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let plugin = Plugin::from_proxy(cfg)
            .expect("配了插件应有结果")
            .expect("测试插件应可构造");
        let (peer, stream) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "plugin-test",
                src: None,
                dns_server: "",
                proxy_header: None,
            };
            plugin.serve(Box::pin(stream), leftover, &ctx).await
        });
        (peer, serve)
    }

    async fn wait_serve(serve: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("serve 收尾超时")
            .expect("serve 任务不应 panic")
    }

    async fn read_to_end_guarded<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut out = Vec::new();
        tokio::time::timeout(IO_GUARD, s.read_to_end(&mut out))
            .await
            .expect("读响应到 EOF 超时")
            .unwrap();
        out
    }

    fn header_values(head: &str, name: &str) -> Vec<String> {
        head.split("\r\n")
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
            .collect()
    }

    fn split_http_message(raw: &[u8]) -> (String, String) {
        let text = String::from_utf8_lossy(raw);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("HTTP 报文缺少头部结束符：{text:?}"));
        (head.to_string(), body.to_string())
    }

    /// 从上游侧读取**一条完整请求**（头 + 按 CL / chunked framing 的正文），
    /// 保留原始字节，供测试断言代理实际转发了哪些头、正文有没有变形。
    async fn read_one_http_request(conn: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            let n = tokio::time::timeout(IO_GUARD, conn.read(&mut buf))
                .await
                .expect("等待上游请求头超时")
                .unwrap();
            assert!(
                n > 0,
                "上游在收到完整请求头前 EOF：{:?}",
                String::from_utf8_lossy(&raw)
            );
            raw.extend_from_slice(&buf[..n]);
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };

        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        let lines: Vec<String> = head
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let req =
            nfrp_common::http_relay::HeadParts::parse(&lines).expect("上游收到的请求头应合法");

        if nfrp_common::http_relay::is_chunked(&req) {
            loop {
                let body = &raw[head_end..];
                if body == &b"0\r\n\r\n"[..] || body.ends_with(b"\r\n0\r\n\r\n") {
                    break;
                }
                let n = tokio::time::timeout(IO_GUARD, conn.read(&mut buf))
                    .await
                    .expect("等待上游 chunked 正文超时")
                    .unwrap();
                assert!(
                    n > 0,
                    "上游 chunked 正文未完整就 EOF：{:?}",
                    String::from_utf8_lossy(&raw)
                );
                raw.extend_from_slice(&buf[..n]);
            }
        } else if let Some(cl) = nfrp_common::http_relay::body_length(&req) {
            while raw.len() < head_end + cl {
                let n = tokio::time::timeout(IO_GUARD, conn.read(&mut buf))
                    .await
                    .expect("等待上游请求正文超时")
                    .unwrap();
                assert!(
                    n > 0,
                    "上游请求正文未完整就 EOF：{:?}",
                    String::from_utf8_lossy(&raw)
                );
                raw.extend_from_slice(&buf[..n]);
            }
        }
        raw
    }

    /// 一次性上游：完整读走一条请求、把原始请求字节发回测试，再回固定响应
    /// 并关连接（模拟真实 HTTP/1.1 源的 `Connection: close` 收尾）。
    async fn spawn_recording_http_target(
        response: &'static [u8],
    ) -> (u16, tokio::sync::oneshot::Receiver<Vec<u8>>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut conn, _) = tokio::time::timeout(IO_GUARD, listener.accept())
                .await
                .expect("等待上游连接超时")
                .unwrap();
            let raw = read_one_http_request(&mut conn).await;
            let _ = tx.send(raw);
            let _ = conn.write_all(response).await;
            let _ = conn.shutdown().await;
        });
        (port, rx)
    }

    /// 从访客侧读取**恰好一条** HTTP 响应（头 + 定长正文），不把同一连接上
    /// 后续响应的字节读走。
    async fn read_one_http_response<S: tokio::io::AsyncRead + Unpin>(
        s: &mut S,
    ) -> (String, String) {
        use tokio::io::AsyncReadExt;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            let n = tokio::time::timeout(IO_GUARD, s.read(&mut buf))
                .await
                .expect("读响应头超时")
                .unwrap();
            assert!(
                n > 0,
                "响应头未完整就 EOF：{:?}",
                String::from_utf8_lossy(&raw)
            );
            raw.extend_from_slice(&buf[..n]);
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        let lines: Vec<String> = head
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let resp =
            nfrp_common::http_relay::HeadParts::parse(&lines).expect("访客收到的响应头应合法");
        let body_len = nfrp_common::http_relay::body_length(&resp).unwrap_or(0);
        while raw.len() < head_end + body_len {
            let n = tokio::time::timeout(IO_GUARD, s.read(&mut buf))
                .await
                .expect("读响应正文超时")
                .unwrap();
            assert!(
                n > 0,
                "响应正文未完整就 EOF：{:?}",
                String::from_utf8_lossy(&raw)
            );
            raw.extend_from_slice(&buf[..n]);
        }
        let body = String::from_utf8_lossy(&raw[head_end..head_end + body_len]).to_string();
        (head, body)
    }

    /// Round 25 agent-347 finding 1：keep-alive 连接上的第二个请求必须重新解析、
    /// 按它自己的 authority 拨号并改写 `Host`，且同样摘掉 `Proxy-Authorization`。
    ///
    /// 两个上游都只接受一条连接、回 `Connection: close` 后关闭（上游那一跳的
    /// close 只属于上游连接）；代理必须保留访客侧的同一条连接，让第二个请求
    /// 能直达第二个 authority，而不是被裸转给第一个源站。
    #[tokio::test]
    async fn http_proxy_keepalive_第二个请求按自己的_authority_重新路由() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (first_port, first_got) = spawn_recording_http_target(response).await;
        let (second_port, second_got) = spawn_recording_http_target(response).await;
        assert_ne!(first_port, second_port, "两个 authority 必须是不同端口");

        let mut cfg = proxy("http_proxy");
        cfg.plugin_passwd = "secret".into();
        let auth = format!("Basic {}", STANDARD.encode(b":secret"));

        let req1 = format!(
            "GET http://127.0.0.1:{first_port}/one HTTP/1.1\r\n\
             Host: wrong-first.invalid\r\n\
             Proxy-Authorization: {auth}\r\n\
             X-Probe: first\r\n\
             \r\n"
        );
        let req2 = format!(
            "GET http://127.0.0.1:{second_port}/two?x=2 HTTP/1.1\r\n\
             Host: wrong-second.invalid\r\n\
             Proxy-Authorization: {auth}\r\n\
             X-Probe: second\r\n\
             Connection: close\r\n\r\n"
        );

        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req1.as_bytes()).await.unwrap();
        let (resp_head1, resp_body1) = read_one_http_response(&mut peer).await;
        assert!(
            resp_head1.starts_with("HTTP/1.1 200 OK"),
            "首个响应异常：{resp_head1:?}"
        );
        assert_eq!(resp_body1, "OK", "首个响应正文异常：{resp_head1:?}");
        assert_ne!(
            header_values(&resp_head1, "connection"),
            vec!["close".to_string()],
            "上游那一跳的 Connection: close 不应回显给可复用的访客连接：{resp_head1:?}"
        );

        peer.write_all(req2.as_bytes()).await.unwrap();
        // 很多客户端发完最后一条请求后只关写半部仍在等响应；代理不能把
        // 这个 EOF 当成“访客撤离”而让第二个响应丢掉。
        peer.shutdown().await.unwrap();
        let (resp_head2, resp_body2) = read_one_http_response(&mut peer).await;
        assert!(
            resp_head2.starts_with("HTTP/1.1 200 OK"),
            "第二个响应异常：{resp_head2:?}"
        );
        assert_eq!(resp_body2, "OK", "第二个响应正文异常：{resp_head2:?}");

        drop(peer);
        wait_serve(serve)
            .await
            .expect("两个 keep-alive 请求后 serve 应正常收尾");

        let raw1 = tokio::time::timeout(IO_GUARD, first_got)
            .await
            .expect("等待第一个上游记录超时")
            .expect("第一个上游记录通道关闭");
        let raw2 = tokio::time::timeout(IO_GUARD, second_got)
            .await
            .expect("第二个上游未收到连接：第二个请求可能仍被送到第一个 authority")
            .expect("第二个上游记录通道关闭");

        let (head1, body1) = split_http_message(&raw1);
        assert_eq!(head1.lines().next(), Some("GET /one HTTP/1.1"));
        assert_eq!(
            header_values(&head1, "host"),
            vec![format!("127.0.0.1:{first_port}")],
            "第一个请求的 Host 应取自己的 authority：{head1:?}"
        );
        assert_eq!(header_values(&head1, "x-probe"), vec!["first"]);
        assert!(
            header_values(&head1, "proxy-authorization").is_empty(),
            "第一个上游不应看到代理凭据：{head1:?}"
        );
        assert!(
            !head1.to_ascii_lowercase().contains("wrong-first.invalid"),
            "第一个请求的伪造 Host 不应残留：{head1:?}"
        );
        assert_eq!(body1, "", "GET 不应凭空产生正文");

        let (head2, body2) = split_http_message(&raw2);
        assert_eq!(
            head2.lines().next(),
            Some("GET /two?x=2 HTTP/1.1"),
            "keep-alive 第二个请求必须重新改写请求行，而不是把绝对 URI 原样灌给上游：{head2:?}"
        );
        assert_eq!(
            header_values(&head2, "host"),
            vec![format!("127.0.0.1:{second_port}")],
            "第二个请求的 Host 应取第二个 authority：{head2:?}"
        );
        assert_eq!(header_values(&head2, "x-probe"), vec!["second"]);
        assert!(
            header_values(&head2, "proxy-authorization").is_empty(),
            "第二个请求不能把 Proxy-Authorization 泄露给上游：{head2:?}"
        );
        assert!(
            !head2.to_ascii_lowercase().contains("wrong-second.invalid"),
            "第二个请求的伪造 Host 不应残留：{head2:?}"
        );
        assert_eq!(
            header_values(&head2, "connection"),
            vec!["close"],
            "第二个请求要求 close 时应继续原样表达：{head2:?}"
        );
        assert_eq!(body2, "", "GET 不应凭空产生正文");
    }

    /// 同一 keep-alive 连接上的后续请求不能沿用第一条请求的认证结果：
    /// 第二个请求没带 `Proxy-Authorization` 时必须重新回 407，而不是直接
    /// 放行（官方 `ServeHTTP` 每条请求都会调 `Auth`）。
    #[tokio::test]
    async fn http_proxy_keepalive_第二个请求缺少凭据时仍回_407() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got) = spawn_recording_http_target(response).await;
        let mut cfg = proxy("http_proxy");
        cfg.plugin_passwd = "secret".into();
        let auth = format!("Basic {}", STANDARD.encode(b":secret"));

        let req1 = format!(
            "GET http://127.0.0.1:{port}/one HTTP/1.1\r\n\
             Proxy-Authorization: {auth}\r\n\r\n"
        );
        let req2 = format!(
            "GET http://127.0.0.1:{port}/two HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\r\n"
        );

        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req1.as_bytes()).await.unwrap();
        let (resp_head, resp_body) = read_one_http_response(&mut peer).await;
        assert!(
            resp_head.starts_with("HTTP/1.1 200 OK"),
            "首个响应异常：{resp_head:?}"
        );
        assert_eq!(resp_body, "OK");

        peer.write_all(req2.as_bytes()).await.unwrap();
        let rest = read_to_end_guarded(&mut peer).await;
        let rest = String::from_utf8_lossy(&rest);
        assert!(
            rest.starts_with("HTTP/1.1 407"),
            "keep-alive 第二个请求没有重新认证：{rest:?}"
        );
        assert!(
            rest.to_ascii_lowercase().contains("proxy-authenticate:"),
            "407 必须带 Proxy-Authenticate：{rest:?}"
        );

        drop(peer);
        wait_serve(serve)
            .await
            .expect("第二个请求认证失败应结束 serve");
        let raw = tokio::time::timeout(IO_GUARD, got)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, _) = split_http_message(&raw);
        assert_eq!(head.lines().next(), Some("GET /one HTTP/1.1"));
    }

    /// `http_proxy` 的 CONNECT 目标主机名必须经 `dnsServer` 解析；mock DNS 把
    /// 黑洞地址放第一位，同时验证多地址 Happy Eyeballs 能回退到 127.0.0.1。
    #[tokio::test]
    async fn http_proxy_connect目标主机经_dns_server解析并回退() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut ping = [0u8; 4];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let (dns, seen) = spawn_mock_dns_a(&["192.0.2.1", "127.0.0.1"]).await;
        let dns_server = dns.to_string();
        let plugin = Plugin::from_proxy(&proxy("http_proxy"))
            .expect("配了插件应有结果")
            .expect("http_proxy 应可构造");
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "http-proxy-dns",
                src: None,
                dns_server: &dns_server,
                proxy_header: None,
            };
            plugin.serve(Box::pin(stream), Vec::new(), &ctx).await
        });
        peer.write_all(
            format!(
                "CONNECT proxy-upstream.invalid:{port} HTTP/1.1\r\nHost: proxy-upstream.invalid\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let head = read_http_head(&mut peer).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "CONNECT 应成功，实际：{head:?}"
        );
        peer.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut pong))
            .await
            .expect("读隧道回显超时")
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(peer);
        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("http_proxy 收尾超时")
            .unwrap()
            .unwrap();
        tokio::time::timeout(IO_GUARD, upstream)
            .await
            .expect("上游任务收尾超时")
            .unwrap();
        assert!(
            seen.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "http_proxy 的目标主机名必须经 dnsServer 解析"
        );
    }

    /// Round 24 client-plugins-web finding 1：只配 `httpPassword` 时官方要求
    /// 认证；旧实现 `basic_ok` 只看用户名，CONNECT 与普通 GET 都匿名放行。
    #[tokio::test]
    async fn http_proxy_仅密码时必须认证() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut cfg = proxy("http_proxy");
        cfg.plugin_passwd = "secret".into();
        assert!(cfg.plugin_user.is_empty(), "本测试只配密码");

        let wrong = format!("Basic {}", STANDARD.encode(b":wrong"));
        let cases = [
            (
                "CONNECT 无凭据",
                "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".to_string(),
            ),
            (
                "CONNECT 错密码",
                format!(
                    "CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: {wrong}\r\n\r\n"
                ),
            ),
            (
                "GET 无凭据",
                "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n".to_string(),
            ),
            (
                "GET 错密码",
                format!(
                    "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: {wrong}\r\n\r\n"
                ),
            ),
        ];
        for (name, req) in cases {
            let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
            peer.write_all(req.as_bytes()).await.unwrap();
            let head = read_http_head(&mut peer).await;
            assert!(
                head.starts_with("HTTP/1.1 407"),
                "{name}: 只配密码时必须回 407，实际：{head:?}"
            );
            assert!(
                head.to_ascii_lowercase().contains("proxy-authenticate:"),
                "{name}: 407 必须带 Proxy-Authenticate：{head:?}"
            );
            drop(peer);
            wait_serve(serve)
                .await
                .unwrap_or_else(|_| panic!("{name}: 认证失败应结束 serve"));
        }

        // 用官方语义的空用户名 + 密码（Basic base64(":secret")）应真正通过，
        // 证明「只配密码」不是把所有请求一律 407。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut ping = [0u8; 4];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let good = format!("Basic {}", STANDARD.encode(b":secret"));
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(
            format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: {good}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let head = read_http_head(&mut peer).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "`:secret` 应通过认证并建立 CONNECT 隧道，实际：{head:?}"
        );
        peer.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut pong))
            .await
            .expect("读隧道回显超时")
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(peer);
        wait_serve(serve).await.expect("CONNECT 隧道应收尾成功");
        tokio::time::timeout(IO_GUARD, upstream)
            .await
            .expect("上游任务收尾超时")
            .unwrap();
    }

    /// Round 24 client-plugins-web finding 2：非 CONNECT 必须转发端到端头、
    /// 改成 origin-form、`Host` 保留端口，并且只剥逐跳头 / 代理认证头。
    ///
    /// 同时用「只配密码 + 正确凭据」配置，顺带锁住非 CONNECT 路径的认证通过
    /// 分支，以及 `Proxy-Authorization` 不会泄漏给上游。
    #[tokio::test]
    async fn http_proxy_非_connect_转发端到端头与_host端口() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let mut cfg = proxy("http_proxy");
        cfg.plugin_passwd = "secret".into();
        let auth = format!("Basic {}", STANDARD.encode(b":secret"));
        let req = format!(
            "GET http://127.0.0.1:{port}/hello?x=1#frag HTTP/1.1\r\n\
             Host: wrong.invalid\r\n\
             X-Probe: keep-me\r\n\
             X-Multi: first\r\n\
             X-Multi: second\r\n\
             Cookie: session=abc\r\n\
             Accept: text/plain\r\n\
             Authorization: Bearer keep\r\n\
             Connection: close, X-Hop\r\n\
             X-Hop: drop-me\r\n\
             Keep-Alive: timeout=5\r\n\
             Proxy-Connection: keep-alive\r\n\
             Proxy-Authenticate: Basic realm=\"x\"\r\n\
             Proxy-Authorization: {auth}\r\n\
             TE: trailers\r\n\
             Trailer: X-Trailer\r\n\
             Upgrade: h2c\r\n\
             \r\n"
        );
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req.as_bytes()).await.unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(resp, response, "上游响应应原样回给访客");
        drop(peer);
        wait_serve(serve).await.expect("非 CONNECT 请求应正常收尾");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, body) = split_http_message(&raw);
        assert_eq!(body, "", "GET 不应凭空产生正文");
        assert_eq!(
            head.lines().next(),
            Some("GET /hello?x=1 HTTP/1.1"),
            "请求行必须改成 origin-form，且去掉 fragment"
        );
        assert_eq!(
            header_values(&head, "host"),
            vec![format!("127.0.0.1:{port}")],
            "Host 必须取绝对 URI 的 authority 并保留端口，不能沿用客户端伪造值"
        );
        assert_eq!(header_values(&head, "x-probe"), vec!["keep-me"]);
        assert_eq!(header_values(&head, "x-multi"), vec!["first", "second"]);
        assert_eq!(header_values(&head, "cookie"), vec!["session=abc"]);
        assert_eq!(header_values(&head, "accept"), vec!["text/plain"]);
        assert_eq!(
            header_values(&head, "authorization"),
            vec!["Bearer keep"],
            "普通 Authorization 是端到端头，不能当代理认证头误删"
        );
        assert_eq!(
            header_values(&head, "connection"),
            vec!["close"],
            "客户端要求 close 时，Connection 应重写为 close"
        );
        for gone in [
            "x-hop",
            "keep-alive",
            "proxy-connection",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "upgrade",
        ] {
            assert!(
                header_values(&head, gone).is_empty(),
                "{gone} 是逐跳 / 代理头，不应到达上游：{head:?}"
            );
        }
        assert!(
            !head.to_ascii_lowercase().contains("wrong.invalid"),
            "绝对 URI 模式下客户端 Host 不应残留：{head:?}"
        );
    }

    /// Round 24 client-plugins-web finding 2：Content-Length POST 的正文必须
    /// 完整到达上游，不能被当成下一条请求或丢掉。
    #[tokio::test]
    async fn http_proxy_非_connect_转发_content_length_post_正文() {
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let cfg = proxy("http_proxy");
        let body = r#"{"a":1}"#;
        assert_eq!(body.len(), 7);
        let req = format!(
            "POST http://127.0.0.1:{port}/submit?dry=1 HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             X-Probe: keep-me\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req.as_bytes()).await.unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(resp, response, "上游响应应原样回给访客");
        drop(peer);
        wait_serve(serve).await.expect("POST 应正常收尾");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, got_body) = split_http_message(&raw);
        assert_eq!(
            got_body, body,
            "Content-Length 请求的正文必须完整到达上游，不能丢、不能重复"
        );
        assert_eq!(
            head.lines().next(),
            Some("POST /submit?dry=1 HTTP/1.1"),
            "POST 请求行同样要改成 origin-form"
        );
        assert_eq!(header_values(&head, "content-length"), vec!["7"]);
        assert_eq!(
            header_values(&head, "content-type"),
            vec!["application/json"]
        );
        assert_eq!(header_values(&head, "x-probe"), vec!["keep-me"]);
        assert_eq!(
            header_values(&head, "host"),
            vec![format!("127.0.0.1:{port}")]
        );
        assert!(
            header_values(&head, "transfer-encoding").is_empty(),
            "CL POST 不应凭空多出 Transfer-Encoding：{head:?}"
        );
    }

    /// Round 24 client-plugins-web finding 2：chunked POST 的 `Transfer-Encoding`
    /// 头与原始分块线格式必须都保留，不能丢 TE 或把正文重新分块/丢掉。
    #[tokio::test]
    async fn http_proxy_非_connect_转发_chunked_post_正文() {
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let cfg = proxy("http_proxy");
        let body = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let req = format!(
            "POST http://127.0.0.1:{port}/stream HTTP/1.1\r\n\
             Host: ignored\r\n\
             Content-Type: text/plain\r\n\
             Transfer-Encoding: chunked\r\n\
             Trailer: X-Checksum\r\n\
             Connection: close\r\n\r\n{body}"
        );
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req.as_bytes()).await.unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(resp, response, "上游响应应原样回给访客");
        drop(peer);
        wait_serve(serve).await.expect("chunked POST 应正常收尾");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, got_body) = split_http_message(&raw);
        assert_eq!(got_body, body, "chunked 正文与分块边界都必须原样到达上游");
        assert_eq!(
            head.lines().next(),
            Some("POST /stream HTTP/1.1"),
            "chunked POST 请求行同样要改成 origin-form"
        );
        assert_eq!(
            header_values(&head, "transfer-encoding"),
            vec!["chunked"],
            "Transfer-Encoding 是请求体 framing，必须保留"
        );
        assert!(
            header_values(&head, "content-length").is_empty(),
            "chunked POST 不应凭空多出 Content-Length：{head:?}"
        );
        assert!(
            header_values(&head, "trailer").is_empty(),
            "Trailer 是逐跳头，应被摘掉：{head:?}"
        );
        assert_eq!(
            header_values(&head, "host"),
            vec![format!("127.0.0.1:{port}")]
        );
    }

    /// 同时带 `Content-Length` 与 `Transfer-Encoding` 时，官方 Go net/http 以
    /// TE 为准并忽略 CL（实测 official frpc v0.72.1 上游只收到
    /// `Transfer-Encoding: chunked`）。这里也必须按同一口径转发，不能把
    /// 官方能正常处理的请求误判成 400。
    #[tokio::test]
    async fn http_proxy_非_connect_同时带_cl_te_时按_te_转发() {
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let cfg = proxy("http_proxy");
        let body = "5\r\nhello\r\n0\r\n\r\n";
        let req = format!(
            "POST http://127.0.0.1:{port}/both HTTP/1.1\r\n\
             Host: ignored\r\n\
             Content-Length: 7\r\n\
             Transfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n{body}"
        );
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(req.as_bytes()).await.unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(resp, response, "上游响应应原样回给访客");
        drop(peer);
        wait_serve(serve).await.expect("CL+TE 请求应正常收尾");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, got_body) = split_http_message(&raw);
        assert_eq!(got_body, body, "应按 TE chunked 原样转发正文");
        assert_eq!(header_values(&head, "transfer-encoding"), vec!["chunked"]);
        assert!(
            header_values(&head, "content-length").is_empty(),
            "TE 存在时 CL 必须忽略并删除（与官方一致）：{head:?}"
        );
        assert_eq!(head.lines().next(), Some("POST /both HTTP/1.1"));
    }

    /// Round 28 review2：http_proxy 转发上游响应时，新 common 的
    /// `strip_hop_by_hop` 已按 Go `fixLength` 规范化 framing。这里锁住：
    /// `CL + TE: chunked` 只向访客发 TE（不能又补回 CL）；304 等无正文响应
    /// 不能把被剥掉的 CL/TE/Content-Type 补回来。
    #[tokio::test]
    async fn http_proxy_响应_cl_te_与_304_framing_规范化() {
        use tokio::io::AsyncWriteExt;

        type Case = (&'static str, &'static [u8], &'static str, bool, bool, bool);
        let cases: [Case; 2] = [
            (
                "CL+TE",
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n",
                "HTTP/1.1 200 OK\r\n",
                false,
                true,
                false,
            ),
            (
                "304 CL+TE",
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 304 Not Modified\r\n",
                false,
                false,
                false,
            ),
        ];
        for (name, response, status_prefix, want_te, want_cl, want_ct) in cases {
            let (port, got_rx) = spawn_recording_http_target(response).await;
            let cfg = proxy("http_proxy");
            let req = format!(
                "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
            peer.write_all(req.as_bytes()).await.unwrap();
            let resp = read_to_end_guarded(&mut peer).await;
            drop(peer);
            wait_serve(serve).await.expect("响应应正常收尾");
            let _ = tokio::time::timeout(IO_GUARD, got_rx)
                .await
                .expect("上游没收到请求")
                .expect("上游记录通道关闭");

            let text = String::from_utf8_lossy(&resp).to_string();
            let (head, _body) = text.split_once("\r\n\r\n").expect("响应头不完整");
            let low = head.to_ascii_lowercase();
            assert!(text.starts_with(status_prefix), "{name}: {text:?}");
            assert_eq!(
                low.contains("\r\ntransfer-encoding: chunked\r\n"),
                want_te,
                "{name}: TE 是否存在不对：{text:?}"
            );
            assert_eq!(
                low.contains("\r\ncontent-length:"),
                want_cl,
                "{name}: CL 是否存在不对：{text:?}"
            );
            assert_eq!(
                low.contains("\r\ncontent-type:"),
                want_ct,
                "{name}: Content-Type 是否存在不对：{text:?}"
            );
            if name == "CL+TE" {
                assert!(
                    text.ends_with("\r\n\r\nHELLO") && low.contains("\r\ncontent-length: 5\r\n"),
                    "{name}: Go http.Server 会把小 chunked 缓冲成 CL=5 明文：{text:?}"
                );
            }
        }
    }

    /// `StartWorkConn` 粘包时首个请求可能整个在 `leftover` 里；读头之后
    /// 缓冲里残余的正文必须接回中继，不能只剩头、把正文吞掉。
    #[tokio::test]
    async fn http_proxy_非_connect_保留_leftover_首包与正文() {
        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let cfg = proxy("http_proxy");
        let body = r#"{"a":1}"#;
        let req = format!(
            "POST http://127.0.0.1:{port}/leftover HTTP/1.1\r\n\
             Host: ignored\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        // 整个请求（含正文）作为 leftover 交给 serve，模拟工作连接首包粘包。
        let (mut peer, serve) = spawn_plugin(&cfg, req.into_bytes());
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(resp, response, "leftover 请求的响应应正常回给访客");
        drop(peer);
        wait_serve(serve).await.expect("leftover 请求应正常收尾");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, got_body) = split_http_message(&raw);
        assert_eq!(got_body, body, "leftover 缓冲里的正文不能丢");
        assert_eq!(
            head.lines().next(),
            Some("POST /leftover HTTP/1.1"),
            "leftover 请求同样要改写为 origin-form"
        );
    }

    /// 纯函数锁：绝对 URI 拆分要涵盖端口、IPv6、空路径、query、fragment、
    /// userinfo 与大小写 scheme；Host 必须不带 userinfo 但保留显式端口。
    #[test]
    fn absolute_http_target_拆分为_authority_与_origin_form() {
        let split = super::http_proxy::split_absolute_http_target;
        assert_eq!(
            split("http://example.com:8080/a?x=1"),
            Some(("example.com:8080".into(), "/a?x=1".into()))
        );
        assert_eq!(
            split("HTTP://EXAMPLE.COM/a"),
            Some(("EXAMPLE.COM".into(), "/a".into())),
            "scheme 大小写不敏感，Host 保留原样且默认端口不补"
        );
        assert_eq!(
            split("http://example.com"),
            Some(("example.com".into(), "/".into())),
            "空路径补 /"
        );
        assert_eq!(
            split("http://example.com?x=1"),
            Some(("example.com".into(), "/?x=1".into())),
            "空路径带 query 补 /?x=1"
        );
        assert_eq!(
            split("http://example.com/a?x=1#frag"),
            Some(("example.com".into(), "/a?x=1".into())),
            "origin-form 不带 fragment"
        );
        assert_eq!(
            split("http://[::1]:8080/a"),
            Some(("[::1]:8080".into(), "/a".into())),
            "IPv6 方括号与端口原样保留"
        );
        assert_eq!(
            split("http://user:pass@example.com:81/a"),
            Some(("example.com:81".into(), "/a".into())),
            "authority 不带 userinfo"
        );
        assert_eq!(split("https://example.com/a"), None);
        assert_eq!(split("http:///a"), None);
        assert_eq!(split("/relative"), None);
    }

    /// 纯函数锁：头改写必须同时做到 (a) 端到端头/重复头保留，(b) 逐跳与
    /// Proxy-* 摘掉，(c) Connection 点名的 framing 头不能连带丢失。
    #[test]
    fn 非_connect_请求头改写保留框定头并剥逐跳头() {
        use nfrp_common::http_relay::HeadParts;

        let lines: Vec<String> = [
            "POST http://example.com:8080/submit?x=1 HTTP/1.1",
            "Host: spoofed.invalid",
            "Content-Length: 5",
            "Connection: close, Content-Length, X-Hop",
            "X-Hop: drop-me",
            "X-Keep: one",
            "X-Keep: two",
            "Proxy-Authorization: Basic YTpi",
            "Proxy-Connection: keep-alive",
            "Keep-Alive: timeout=5",
            "TE: trailers",
            "Upgrade: h2c",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut req = HeadParts::parse(&lines).unwrap();
        let head =
            super::http_proxy::forward_request_head(&mut req, "example.com:8080", "/submit?x=1")
                .unwrap();
        let head = String::from_utf8(head).unwrap();
        assert!(
            head.starts_with("POST /submit?x=1 HTTP/1.1\r\n"),
            "必须改成 origin-form：{head:?}"
        );
        assert_eq!(header_values(&head, "host"), vec!["example.com:8080"]);
        assert_eq!(
            header_values(&head, "content-length"),
            vec!["5"],
            "即便 Connection 点名 Content-Length，framing 头也必须补回"
        );
        assert_eq!(header_values(&head, "connection"), vec!["close"]);
        assert_eq!(header_values(&head, "x-keep"), vec!["one", "two"]);
        assert!(header_values(&head, "x-hop").is_empty());
        assert!(header_values(&head, "proxy-authorization").is_empty());
        assert!(header_values(&head, "proxy-connection").is_empty());
        assert!(header_values(&head, "keep-alive").is_empty());
        assert!(header_values(&head, "te").is_empty());
        assert!(header_values(&head, "upgrade").is_empty());

        // HTTP/1.1 keep-alive：Connection 是逐跳头应被摘掉，官方此时不补
        // Connection（默认长连接）；HTTP/1.0 无 keep-alive 才补 close。
        for (start, conn, expect) in [
            (
                "GET http://example.com/a HTTP/1.1",
                "Connection: keep-alive, X-Hop",
                None,
            ),
            ("GET http://example.com/a HTTP/1.0", "", Some("close")),
        ] {
            let mut lines = vec![start.to_string(), "Host: x".to_string()];
            if !conn.is_empty() {
                lines.push(conn.to_string());
            }
            let mut req = HeadParts::parse(&lines).unwrap();
            let head =
                super::http_proxy::forward_request_head(&mut req, "example.com", "/a").unwrap();
            let head = String::from_utf8(head).unwrap();
            let got = header_values(&head, "connection");
            assert_eq!(
                got,
                expect.map(|s| vec![s.to_string()]).unwrap_or_default(),
                "{start} / {conn}: Connection 语义不对：{head:?}"
            );
        }
    }

    /// `socks5` 的 ATYP=DOMAIN 目标主机名同样必须经 `dnsServer` 解析。
    #[tokio::test]
    async fn socks5_domain目标主机经_dns_server解析() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut ping = [0u8; 4];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let (dns, seen) = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let dns_server = dns.to_string();
        let plugin = Plugin::from_proxy(&proxy("socks5"))
            .expect("配了插件应有结果")
            .expect("socks5 应可构造");
        let (mut peer, stream) = tokio::io::duplex(64 * 1024);
        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "socks5-dns",
                src: None,
                dns_server: &dns_server,
                proxy_header: None,
            };
            plugin.serve(Box::pin(stream), Vec::new(), &ctx).await
        });
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .expect("SOCKS5 方法协商超时")
            .unwrap();
        assert_eq!(method, [0x05, 0x00]);

        let host = b"socks-upstream.invalid";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host);
        req.extend_from_slice(&port.to_be_bytes());
        peer.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("SOCKS5 CONNECT 应答超时")
            .unwrap();
        assert_eq!(&reply[..2], &[0x05, 0x00], "SOCKS5 CONNECT 应成功");

        peer.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut pong))
            .await
            .expect("读 SOCKS5 隧道回显超时")
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(peer);
        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("socks5 收尾超时")
            .unwrap()
            .unwrap();
        tokio::time::timeout(IO_GUARD, upstream)
            .await
            .expect("上游任务收尾超时")
            .unwrap();
        assert!(
            seen.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "socks5 的 DOMAIN 目标主机名必须经 dnsServer 解析"
        );
    }

    /// Round 24 client-plugins-web finding 1：只配 `password` 的 SOCKS5 也必须
    /// 走 RFC 1929 子协商。官方 `socks5.go` 的条件是
    /// `opts.Username != "" || opts.Password != ""`；旧实现只看 user，会把
    /// 只配密码的代理变成接受 no-auth 的匿名开放代理。
    #[tokio::test]
    async fn socks5_仅密码时必须认证() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut cfg = proxy("socks5");
        cfg.plugin_passwd = "secret".into();
        assert!(cfg.plugin_user.is_empty(), "本测试只配密码");

        // 1) 客户端只提供 no-auth：必须回 05 ff（无可用方法），不能 05 00。
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .expect("SOCKS5 方法协商超时")
            .unwrap();
        assert_eq!(
            method,
            [0x05, 0xff],
            "只配密码时不能接受 no-auth（否则可匿名使用）"
        );
        drop(peer);
        assert!(
            wait_serve(serve).await.is_err(),
            "认证方式谈不拢应结束 serve"
        );

        // 2) 提供 userpass：空用户名 + secret 必须通过，并能正常 CONNECT。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut ping = [0u8; 4];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(&[0x05, 0x02, 0x00, 0x02]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .expect("SOCKS5 方法协商超时")
            .unwrap();
        assert_eq!(method, [0x05, 0x02], "应选择用户名密码认证");
        // RFC 1929：VER=1, ULEN=0, PLEN=6, "secret"（对应官方 `:secret`）。
        peer.write_all(&[0x01, 0x00, 0x06, b's', b'e', b'c', b'r', b'e', b't'])
            .await
            .unwrap();
        let mut auth_reply = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut auth_reply))
            .await
            .expect("SOCKS5 用户名密码子协商超时")
            .unwrap();
        assert_eq!(
            auth_reply,
            [0x01, 0x00],
            "空用户名 + secret 应通过 RFC 1929 认证"
        );
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&port.to_be_bytes());
        peer.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("SOCKS5 CONNECT 应答超时")
            .unwrap();
        assert_eq!(&reply[..2], &[0x05, 0x00], "SOCKS5 CONNECT 应成功");
        peer.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut pong))
            .await
            .expect("读 SOCKS5 隧道回显超时")
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(peer);
        wait_serve(serve).await.expect("SOCKS5 隧道应收尾成功");
        tokio::time::timeout(IO_GUARD, upstream)
            .await
            .expect("上游任务收尾超时")
            .unwrap();

        // 3) 密码错：必须回 01 01 并结束 serve。
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .expect("SOCKS5 方法协商超时")
            .unwrap();
        assert_eq!(method, [0x05, 0x02]);
        peer.write_all(&[0x01, 0x00, 0x05, b'w', b'r', b'o', b'n', b'g'])
            .await
            .unwrap();
        let mut auth_reply = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut auth_reply))
            .await
            .expect("SOCKS5 用户名密码子协商超时")
            .unwrap();
        assert_eq!(auth_reply, [0x01, 0x01], "错误密码必须被拒绝");
        drop(peer);
        assert!(wait_serve(serve).await.is_err(), "密码校验失败应结束 serve");
    }

    /// 端到端（仅 Unix）：`unix_domain_socket` 插件必须把 `leftover` 转给
    /// Unix 套接字对端，而不是从流当前位置才开始 relay。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_domain_socket_plugin_relays_leftover_first() {
        use std::path::{Path, PathBuf};
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let base = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = base.join(format!("nfrp-uds-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.sock");
        let listener = UnixListener::bind(&path).unwrap();

        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let accept = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8];
            conn.read_exact(&mut buf).await.unwrap();
            let _ = got_tx.send(buf);
        });

        let (mut peer, stream) = tokio::io::duplex(1024);
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();

        let plugin = Plugin::UnixSocket(path.clone());
        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "uds-test",
                src: None,
                dns_server: "",
                proxy_header: None,
            };
            plugin.serve(Box::pin(stream), b"ping".to_vec(), &ctx).await
        });

        let got = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("Unix 套接字对端应在测试守护超时内收到数据")
            .expect("对端通道关闭");
        assert_eq!(&got, b"pingpong", "leftover 必须先到 Unix 套接字对端");
        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("relay 应在测试守护超时内结束")
            .expect("serve 任务不应 panic")
            .expect("serve 应当成功");
        tokio::time::timeout(IO_GUARD, accept)
            .await
            .expect("UDS 对端 accept 任务收尾超时")
            .unwrap();

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    /// Linux / Android 的 Go 风格抽象套接字名（`@name`）必须映射成 tokio
    /// 认识的前导 NUL 形式；普通文件系统路径与已有的前导 NUL 写法保持不变。
    #[cfg(unix)]
    #[test]
    fn unix_socket_target_maps_abstract_name_on_linux_only() {
        use std::borrow::Cow;
        use std::os::unix::ffi::OsStrExt;

        for (path, expected) in [
            ("/tmp/app.sock", &b"/tmp/app.sock"[..]),
            ("/tmp/@app.sock", &b"/tmp/@app.sock"[..]),
            ("app.sock", &b"app.sock"[..]),
            ("\0already-abstract", &b"\0already-abstract"[..]),
        ] {
            let got = unix_socket_target(Path::new(path));
            assert!(
                matches!(got, Cow::Borrowed(_)),
                "{path:?} 不是前导 @，必须原样返回"
            );
            assert_eq!(got.as_os_str().as_bytes(), expected);
        }

        let got = unix_socket_target(Path::new("@nfrp-abstract"));
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert!(
                matches!(got, Cow::Owned(_)),
                "@name 在 Linux 上要转成 NUL 形式"
            );
            assert_eq!(got.as_os_str().as_bytes(), b"\0nfrp-abstract");
        } else {
            assert!(
                matches!(got, Cow::Borrowed(_)),
                "非 Linux 的 Unix 没有抽象命名空间，@name 仍是普通路径"
            );
            assert_eq!(got.as_os_str().as_bytes(), b"@nfrp-abstract");
        }
    }

    /// 端到端（Linux / Android）：配置写官方 `unixPath = "@name"` 时必须能连上
    /// 抽象命名空间套接字，并把 leftover 先送到对端。
    ///
    /// 不修时 tokio 会把 `@name` 当普通文件路径，连接报 ENOENT；绑定端用
    /// tokio 的前导 NUL 写法模拟官方 `net.Listen("unix", "@name")` 的服务端。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn unix_domain_socket_plugin_connects_abstract_socket() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        // 抽象套接字没有文件系统条目：名字要短（sun_path 上限 108 字节）且唯一。
        let name = format!("nfrp-abs-{}-{unique}", std::process::id());
        let listener = UnixListener::bind(format!("\0{name}")).unwrap();

        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let accept = tokio::spawn(async move {
            let (mut conn, peer) = listener.accept().await.unwrap();
            assert!(
                peer.as_pathname().is_none(),
                "对端应是抽象套接字，不是文件路径"
            );
            let mut buf = [0u8; 8];
            conn.read_exact(&mut buf).await.unwrap();
            let _ = got_tx.send(buf);
        });

        // 走配置解析出的真实入口：`from_proxy` 必须保留 `@name` 原文，
        // 由 serve 里的 `unix_socket_target` 在连接前转换成 NUL 形式。
        let p = ProxyConfig {
            name: "uds-abs-test".into(),
            proxy_type: "tcp".into(),
            plugin: "unix_domain_socket".into(),
            plugin_local_path: format!("@{name}"),
            ..Default::default()
        };
        let plugin = Plugin::from_proxy(&p)
            .expect("配了插件就要有结果")
            .expect("Go 风格的 @abstract 配置应被接受");
        assert!(matches!(plugin, Plugin::UnixSocket(_)));

        let (mut peer, stream) = tokio::io::duplex(1024);
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();

        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "uds-abs-test",
                src: None,
                dns_server: "",
                proxy_header: None,
            };
            plugin.serve(Box::pin(stream), b"ping".to_vec(), &ctx).await
        });

        let got = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("抽象 Unix 套接字对端应在测试守护超时内收到数据")
            .expect("对端通道关闭");
        assert_eq!(&got, b"pingpong", "leftover 必须先到抽象 Unix 套接字对端");
        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("relay 应在测试守护超时内结束")
            .expect("serve 任务不应 panic")
            .expect("serve 应当成功");
        tokio::time::timeout(IO_GUARD, accept)
            .await
            .expect("UDS 对端 accept 任务收尾超时")
            .unwrap();
    }

    /// Unix：配置了 `proxyProtocolVersion` 时必须先把 PROXY 头写进**本地上游**
    /// （Unix 套接字），再转发 leftover / 业务数据 —— 官方
    /// `UnixDomainSocketPlugin.Handle` 的行为（此前 NFRP 完全没写）。
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_domain_socket_plugin_writes_proxy_header_before_leftover() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let base = if Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = base.join(format!("nfrp-uds-proxy-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.sock");
        let listener = UnixListener::bind(&path).unwrap();

        let src: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let header = nfrp_common::proxy_protocol::encode(&src, &dst, "v2").unwrap();
        let expected_header = header.clone();
        let expected_len = expected_header.len();
        let payload = b"pingpong"; // leftover `ping` + 用户数据 `pong`

        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let accept = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; expected_len + payload.len()];
            conn.read_exact(&mut got).await.unwrap();
            conn.write_all(b"pong").await.unwrap();
            conn.shutdown().await.unwrap();
            let _ = got_tx.send(got);
        });

        let (mut peer, stream) = tokio::io::duplex(1024);
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();

        let plugin = Plugin::from_proxy(&ProxyConfig {
            name: "uds-proxy-test".into(),
            proxy_type: "tcp".into(),
            plugin: "unix_domain_socket".into(),
            plugin_local_path: path.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("配了插件就要有结果")
        .expect("unix_domain_socket 应可构造");
        assert!(matches!(plugin, Plugin::UnixSocket(_)));

        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "uds-proxy-test",
                src: Some(src),
                dns_server: "",
                proxy_header: Some(header),
            };
            plugin.serve(Box::pin(stream), b"ping".to_vec(), &ctx).await
        });

        let got = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("Unix 套接字对端应在测试守护超时内收到数据")
            .expect("对端通道关闭");
        assert_eq!(
            &got[..expected_header.len()],
            &expected_header[..],
            "UDS 对端必须先收到 PROXY v2 头"
        );
        assert_eq!(
            &got[expected_header.len()..],
            &payload[..],
            "PROXY 头之后必须是 leftover + 业务数据"
        );
        let (decoded, n) = nfrp_common::proxy_protocol::decode_v2(&got).unwrap();
        assert_eq!(n, expected_len);
        assert_eq!(decoded.src(), Some(src));
        assert_eq!(decoded.dst(), Some(dst));

        let mut reply = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("等待 UDS 回包超时")
            .expect("读取 UDS 回包失败");
        assert_eq!(&reply, b"pong");

        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("relay 应在测试守护超时内结束")
            .expect("serve 任务不应 panic")
            .expect("serve 应当成功");
        tokio::time::timeout(IO_GUARD, accept)
            .await
            .expect("UDS 对端 accept 任务收尾超时")
            .unwrap();

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    /// Windows 10+ 的 AF_UNIX：`unix_domain_socket` 必须被接受、真正拨通 UDS，
    /// 并像官方 `UnixDomainSocketPlugin` 一样先把 PROXY v2 头写给本地上游，再
    /// 转发 leftover + 用户字节。
    ///
    /// Windows 上 tokio 没有 `UnixListener`，这里用 socket2 起一个阻塞的 AF_UNIX
    /// 回显端；客户端走真实的 `Plugin::from_proxy` + `serve` 路径。
    #[cfg(windows)]
    #[tokio::test]
    async fn unix_domain_socket_windows_writes_proxy_v2_then_relays() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nfrp-uds-win-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.sock");

        let listener = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
            .expect("创建 AF_UNIX 监听套接字");
        listener
            .bind(&socket2::SockAddr::unix(&path).expect("AF_UNIX 地址"))
            .expect("绑定 AF_UNIX 路径");
        listener.listen(1).expect("监听 AF_UNIX");

        let src: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let header = nfrp_common::proxy_protocol::encode(&src, &dst, "v2").unwrap();
        let expected_header = header.clone();
        let payload = b"pingpong"; // leftover `ping` + 用户数据 `pong`

        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let accept = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};

            let (mut conn, _) = listener.accept().expect("accept AF_UNIX");
            let mut head = [0u8; 16];
            conn.read_exact(&mut head).expect("读 PROXY v2 固定部");
            let addr_len = u16::from_be_bytes([head[14], head[15]]) as usize;
            let mut got = head.to_vec();
            got.resize(16 + addr_len + payload.len(), 0);
            conn.read_exact(&mut got[16..])
                .expect("读 PROXY v2 地址块与业务数据");
            conn.write_all(b"pong").expect("写回包");
            conn.shutdown(std::net::Shutdown::Both).ok();
            let _ = got_tx.send(got);
        });

        let (mut peer, stream) = tokio::io::duplex(1024);
        peer.write_all(b"pong").await.unwrap();
        peer.shutdown().await.unwrap();

        let plugin = Plugin::from_proxy(&ProxyConfig {
            name: "uds-win-test".into(),
            proxy_type: "tcp".into(),
            plugin: "unix_domain_socket".into(),
            plugin_local_path: path.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .expect("配了插件就要有结果")
        .expect("Windows 上必须接受 unix_domain_socket");
        assert!(matches!(plugin, Plugin::UnixSocket(_)));

        let serve = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "uds-win-test",
                src: Some(src),
                dns_server: "",
                proxy_header: Some(header),
            };
            plugin.serve(Box::pin(stream), b"ping".to_vec(), &ctx).await
        });

        let got = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("AF_UNIX 后端应在测试守护超时内收到数据")
            .expect("AF_UNIX 后端通道关闭");
        assert_eq!(
            &got[..expected_header.len()],
            &expected_header[..],
            "UDS 后端必须先收到 PROXY v2 头"
        );
        assert_eq!(
            &got[expected_header.len()..],
            &payload[..],
            "PROXY 头之后必须是 leftover + 业务数据"
        );
        let (decoded, n) = nfrp_common::proxy_protocol::decode_v2(&got).unwrap();
        assert_eq!(n, expected_header.len());
        assert_eq!(decoded.src(), Some(src));
        assert_eq!(decoded.dst(), Some(dst));

        let mut reply = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("等待 UDS 回包超时")
            .expect("读取 UDS 回包失败");
        assert_eq!(&reply, b"pong");

        tokio::time::timeout(IO_GUARD, serve)
            .await
            .expect("relay 应在测试守护超时内结束")
            .expect("serve 任务不应 panic")
            .expect("serve 应当成功");
        tokio::time::timeout(IO_GUARD, accept)
            .await
            .expect("UDS 对端 accept 任务收尾超时")
            .unwrap();

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    // -----------------------------------------------------------------------
    // HTTPS 桥接插件的 TLS 配置缓存
    // -----------------------------------------------------------------------

    fn bridge_of(p: &ProxyConfig) -> Plugin {
        match Plugin::from_proxy(p).expect("配了插件就要有结果") {
            Ok(plugin @ Plugin::Bridge(_)) => plugin,
            Ok(_) => panic!("应构造出 Bridge 插件"),
            Err(e) => panic!("桥接插件构造失败：{e:#}"),
        }
    }

    fn inbound_tls(plugin: &Plugin) -> std::sync::Arc<rustls::ServerConfig> {
        match plugin {
            Plugin::Bridge(b) => b.inbound_tls().expect("入站 TLS 配置").clone(),
            _ => panic!("不是 Bridge 插件"),
        }
    }

    #[test]
    fn tls_bridge_reuses_tls_config_across_connections_and_reloads_on_cert_change() {
        use std::time::SystemTime;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nfrp-plugin-tls-cache-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("crt.pem");
        let key = dir.join("key.pem");
        let k1 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&crt, k1.cert.pem()).unwrap();
        std::fs::write(&key, k1.key_pair.serialize_pem()).unwrap();

        let p = ProxyConfig {
            name: format!("tls-cache-{unique}"),
            proxy_type: "xtcp".into(),
            plugin: "https2http".into(),
            plugin_local_addr: "127.0.0.1:1".into(),
            plugin_crt_path: crt.to_string_lossy().into_owned(),
            plugin_key_path: key.to_string_lossy().into_owned(),
            ..Default::default()
        };

        // 同一条配置连续构造两次：必须复用同一个 Arc<ServerConfig>（保留 TLS
        // session ticket 密钥，避免每条连接重新读文件/解析 PEM）。
        let first = bridge_of(&p);
        let second = bridge_of(&p);
        assert!(
            std::sync::Arc::ptr_eq(&inbound_tls(&first), &inbound_tls(&second)),
            "同一配置的 HTTPS 桥接插件必须复用已构造的 TLS 配置"
        );

        // 证书文件变化（mtime/长度变）→ 自动重建，保留 reload 语义。
        let k2 = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        std::fs::write(&crt, format!("{}\n", k2.cert.pem())).unwrap();
        std::fs::write(&key, format!("{}\n", k2.key_pair.serialize_pem())).unwrap();
        let reloaded = bridge_of(&p);
        assert!(
            !std::sync::Arc::ptr_eq(&inbound_tls(&first), &inbound_tls(&reloaded)),
            "crt/key 变更后必须重建 TLS 配置"
        );

        // 新证书临时读不出来：保留上一次可用配置，而不是让所有新连接失败。
        let old_key = std::fs::read_to_string(&key).unwrap();
        std::fs::remove_file(&key).unwrap();
        let fallback = bridge_of(&p);
        assert!(
            std::sync::Arc::ptr_eq(&inbound_tls(&reloaded), &inbound_tls(&fallback)),
            "证书文件临时不可读时应沿用上次成功加载的 TLS 配置"
        );
        std::fs::write(&key, old_key).unwrap();

        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_dir(&dir);
    }

    /// 未配 `crtPath` / `keyPath`（或只配了其中一个）的入站 TLS 桥接插件不能
    /// 报错；自动生成的自签 TLS 配置也必须按指纹缓存（同一配置复用同一个
    /// `Arc<ServerConfig>`，否则每次连接都会重新生成证书、丢掉会话复用）。
    ///
    /// 上游 `httpsserver.New` / `tls2raw` 的判据是 `crtPath == "" || keyPath == ""`
    /// —— 只配一个也不读文件、直接生成自签；Round 10 曾按 `transport.tls`
    /// 的口径要求成对，仍然偏离官方，这里一并收敛。
    #[test]
    fn tls_bridge_without_cert_generates_and_reuses_in_memory_config() {
        use std::time::SystemTime;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let p = ProxyConfig {
            name: format!("tls-nocert-{unique}"),
            proxy_type: "xtcp".into(),
            plugin: "https2http".into(),
            plugin_local_addr: "127.0.0.1:1".into(),
            // 两个都留空：官方合法配置（上游自动生成自签名证书）。
            plugin_crt_path: String::new(),
            plugin_key_path: String::new(),
            ..Default::default()
        };
        let first = bridge_of(&p);
        let second = bridge_of(&p);
        assert!(
            std::sync::Arc::ptr_eq(&inbound_tls(&first), &inbound_tls(&second)),
            "空证书配置必须复用进程内缓存的自签名 TLS 配置"
        );

        // 官方 httpsserver.New 默认给入站 TLS 配 ALPN `["h2","http/1.1"]`；
        // `server_config()` 是进程级共享的，不能原地改 ALPN，所以这里必须持有
        // 一个 clone 后的 ServerConfig（证书 / session ticket 仍共享）——不能再
        // 断言它与 shared 是同一个 Arc。
        let tls = inbound_tls(&first);
        assert_eq!(
            tls.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "https2* 默认 enableHTTP2=true，ALPN 必须同时提供 h2 与 http/1.1"
        );

        // 只配一个路径：上游同样忽略两个路径、自动生成自签（不报错）。
        // 用不存在的路径证明它确实没有尝试读取那个"单独配置"的证书。
        for (crt, key) in [("/tmp/only.crt", ""), ("", "/tmp/only.key")] {
            let half = ProxyConfig {
                name: format!("tls-halfcert-{unique}"),
                proxy_type: "xtcp".into(),
                plugin: "https2http".into(),
                plugin_local_addr: "127.0.0.1:1".into(),
                plugin_crt_path: crt.into(),
                plugin_key_path: key.into(),
                ..Default::default()
            };
            let first = bridge_of(&half);
            let second = bridge_of(&half);
            assert!(
                std::sync::Arc::ptr_eq(&inbound_tls(&first), &inbound_tls(&second)),
                "只配一个证书路径时也必须复用缓存的自签 TLS 配置"
            );
            assert_eq!(
                inbound_tls(&first).alpn_protocols,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                "只配一个证书路径时也应按默认 enableHTTP2=true 提供 h2 ALPN"
            );
        }
    }

    /// 生成同一私钥签发、PEM 字节长度相同的两张自签证书（serial 不同）。
    ///
    /// 长度相同是回归 "同大小 + 恢复 mtime" 轮换的前提；短的那张补尾随换行，
    /// `read_pem_blocks` 会忽略 PEM 块之外的空行。
    fn same_size_cert_pair() -> (String, String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let make = |serial: u8| {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial; 8]));
            params.self_signed(&key).unwrap().pem()
        };
        let c1 = make(1);
        let c2 = make(2);
        let target = c1.len().max(c2.len());
        let pad = |mut pem: String| {
            while pem.len() < target {
                pem.push('\n');
            }
            pem
        };
        (pad(c1), pad(c2), key.serialize_pem())
    }

    fn restore_mtime(path: &std::path::Path, modified: std::time::SystemTime) {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("打开证书文件以恢复 mtime");
        f.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("恢复证书文件 mtime");
    }

    fn tls_cache_test_proxy(
        kind: &str,
        unique: u128,
        crt: &std::path::Path,
        key: &std::path::Path,
    ) -> ProxyConfig {
        ProxyConfig {
            name: format!("tls-reload-{kind}-{unique}"),
            proxy_type: "https".into(),
            plugin: kind.into(),
            plugin_local_addr: "127.0.0.1:1".into(),
            plugin_crt_path: crt.to_string_lossy().into_owned(),
            plugin_key_path: key.to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    /// Round 27 P1：reload 必须按**内容**重读证书（官方 `httpsserver.Reload`），
    /// 不能只靠 mtime + size。这里把 cert1 换成同长度 cert2 并恢复原 mtime，
    /// 走 reload 专用入口后三个入站 TLS 插件都必须换到新的 `ServerConfig`。
    #[test]
    fn reload_bridge_certificates_refreshes_same_size_same_mtime_swap() {
        use std::time::SystemTime;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nfrp-plugin-tls-reload-same-stamp-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("crt.pem");
        let key = dir.join("key.pem");
        let (c1, c2, key_pem) = same_size_cert_pair();
        std::fs::write(&crt, &c1).unwrap();
        std::fs::write(&key, &key_pem).unwrap();
        let old_mtime = std::fs::metadata(&crt).unwrap().modified().unwrap();

        let kinds = ["https2http", "https2https", "tls2raw"];
        let proxies: Vec<ProxyConfig> = kinds
            .iter()
            .map(|k| tls_cache_test_proxy(k, unique, &crt, &key))
            .collect();
        let first: Vec<_> = proxies.iter().map(|p| inbound_tls(&bridge_of(p))).collect();
        let p0 = &proxies[0];
        let fp0 = bridge_fingerprint("https2http", p0);
        let old_stamp = (
            file_stamp(&p0.plugin_crt_path),
            file_stamp(&p0.plugin_key_path),
        );

        // 前提：新证书同长度、mtime 恢复后 stamp 完全不变（旧实现会命中旧缓存）。
        std::fs::write(&crt, &c2).unwrap();
        assert_eq!(std::fs::read(&crt).unwrap().len(), c1.len());
        restore_mtime(&crt, old_mtime);
        assert_eq!(
            (
                file_stamp(&p0.plugin_crt_path),
                file_stamp(&p0.plugin_key_path),
            ),
            old_stamp,
            "前提：cert1 -> cert2 必须同大小且 mtime 完全不变"
        );
        {
            let cache = bridge_cache().lock().unwrap();
            assert_eq!(
                cache.loaded_pem.get(&fp0).map(|(c, _)| c.as_slice()),
                Some(c1.as_bytes()),
                "首次加载应记录旧证书内容"
            );
        }

        let reports = reload_bridge_certificates(&proxies);
        assert_eq!(reports.len(), kinds.len());
        for (report, kind) in reports.iter().zip(kinds) {
            assert_eq!(report.plugin, kind);
            assert_eq!(report.error, None, "{kind} 的合法证书轮换不应报错");
        }
        for (p, old_tls) in proxies.iter().zip(&first) {
            let new_tls = inbound_tls(&bridge_of(p));
            assert!(
                !std::sync::Arc::ptr_eq(old_tls, &new_tls),
                "{}: 同大小同 mtime 轮换后必须重建 TLS 配置（不能继续发旧证书）",
                p.plugin
            );
        }
        {
            let cache = bridge_cache().lock().unwrap();
            assert_eq!(
                cache.loaded_pem.get(&fp0).map(|(c, _)| c.as_slice()),
                Some(c2.as_bytes()),
                "reload 成功后应记录新证书内容"
            );
        }

        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_dir(&dir);
    }

    /// Round 27 P1：reload 读到坏证书 / 读不到 key 时必须**保留旧证书**并返回
    /// 可写入代理状态的错误（`reload plugin <kind>: ...`），而不是让 reload
    /// 失败或让新连接无证书可用；恢复旧内容后错误清掉，恢复为合法新证书后
    /// 才真正换新。
    #[test]
    fn reload_bridge_certificates_invalid_pem_keeps_old_cert_and_reports_error() {
        use std::time::SystemTime;

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nfrp-plugin-tls-reload-invalid-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("crt.pem");
        let key = dir.join("key.pem");
        let (c1, c2, key_pem) = same_size_cert_pair();
        std::fs::write(&crt, &c1).unwrap();
        std::fs::write(&key, &key_pem).unwrap();
        let crt_mtime = std::fs::metadata(&crt).unwrap().modified().unwrap();
        let key_mtime = std::fs::metadata(&key).unwrap().modified().unwrap();

        let kinds = ["https2http", "https2https", "tls2raw"];
        let proxies: Vec<ProxyConfig> = kinds
            .iter()
            .map(|k| tls_cache_test_proxy(k, unique, &crt, &key))
            .collect();
        let first: Vec<_> = proxies.iter().map(|p| inbound_tls(&bridge_of(p))).collect();

        // 坏证书：同大小 + 同 mtime（触发旧缓存的错误命中路径），内容完全不是 PEM。
        let mut invalid = b"not a certificate\n".to_vec();
        invalid.resize(c1.len(), b'\n');
        std::fs::write(&crt, &invalid).unwrap();
        restore_mtime(&crt, crt_mtime);

        let reports = reload_bridge_certificates(&proxies);
        assert_eq!(reports.len(), kinds.len());
        for (report, kind) in reports.iter().zip(kinds) {
            let err = report
                .error
                .as_deref()
                .unwrap_or_else(|| panic!("{kind}: 坏证书必须报告错误"));
            assert!(
                err.starts_with(&format!("reload plugin {kind}: ")),
                "错误文案要像官方一样带插件名：{err}"
            );
            assert!(err.contains("PEM"), "坏证书错误应说明 PEM 解析失败：{err}");
        }
        for (p, old_tls) in proxies.iter().zip(&first) {
            let fallback = inbound_tls(&bridge_of(p));
            assert!(
                std::sync::Arc::ptr_eq(old_tls, &fallback),
                "{}: 坏证书必须继续使用上次成功加载的 TLS 配置",
                p.plugin
            );
        }

        // 恢复旧内容（连 mtime 一起恢复）：内容与上次成功加载一致 ⇒ 清错误、
        // 保留原 TLS 配置（不因为一次失败 reload 就换 session ticket 密钥）。
        std::fs::write(&crt, &c1).unwrap();
        restore_mtime(&crt, crt_mtime);
        let reports = reload_bridge_certificates(&proxies);
        for report in &reports {
            assert_eq!(report.error, None, "恢复旧内容后应清掉证书错误");
        }
        for (p, old_tls) in proxies.iter().zip(&first) {
            assert!(
                std::sync::Arc::ptr_eq(old_tls, &inbound_tls(&bridge_of(p))),
                "{}: 内容没变时应复用旧 ServerConfig",
                p.plugin
            );
        }

        // 读不到私钥（与解析失败同类）：报错并保留旧证书；恢复后清错误。
        std::fs::remove_file(&key).unwrap();
        let reports = reload_bridge_certificates(&proxies);
        for report in &reports {
            let err = report.error.as_deref().expect("缺 key 必须报告错误");
            assert!(
                err.contains("read private key"),
                "缺 key 的错误应说明读私钥失败：{err}"
            );
        }
        for (p, old_tls) in proxies.iter().zip(&first) {
            assert!(
                std::sync::Arc::ptr_eq(old_tls, &inbound_tls(&bridge_of(p))),
                "{}: 缺 key 时必须保留旧证书",
                p.plugin
            );
        }
        std::fs::write(&key, &key_pem).unwrap();
        restore_mtime(&key, key_mtime);
        let reports = reload_bridge_certificates(&proxies);
        for report in &reports {
            assert_eq!(report.error, None, "恢复 key 后应清掉证书错误");
        }

        // 换成合法新证书（同大小 + 同 mtime）：这时才真正换 ServerConfig。
        std::fs::write(&crt, &c2).unwrap();
        restore_mtime(&crt, crt_mtime);
        let reports = reload_bridge_certificates(&proxies);
        for report in &reports {
            assert_eq!(report.error, None);
        }
        for (p, old_tls) in proxies.iter().zip(&first) {
            assert!(
                !std::sync::Arc::ptr_eq(old_tls, &inbound_tls(&bridge_of(p))),
                "{}: 合法新证书应替换旧 TLS 配置",
                p.plugin
            );
        }

        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_dir(&dir);
    }

    /// `Expect: 100-continue` 不能让客户端与插件互相等待：客户端发完头后等
    /// `100 Continue`，插件却在等客户端发 body。复现旧实现时会卡住，直到
    /// 客户端自己的 ExpectContinueTimeout（或永远）；修复后应先回 100、再
    /// 收 body 并正常得到上游的 200。
    #[tokio::test]
    async fn http_proxy_expect_100_continue_先确认再收正文() {
        use tokio::io::AsyncWriteExt;

        let response: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, got_rx) = spawn_recording_http_target(response).await;
        let cfg = proxy("http_proxy");
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());

        let head = format!(
            "POST http://127.0.0.1:{port}/expect HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Content-Length: 5\r\n\
             Expect: 100-continue\r\n\r\n"
        );
        peer.write_all(head.as_bytes()).await.unwrap();
        peer.flush().await.unwrap();

        // 旧实现会在这里等满（客户端在等 100，代理在等 body）；2 秒足够
        // 发现死锁，再继续发 body 才能让旧实现醒过来，但断言已经失败。
        let (interim_head, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_one_http_response(&mut peer),
        )
        .await
        .expect("客户端等待 100 Continue 超时：http_proxy 没有确认 Expect");
        assert!(
            interim_head.starts_with("HTTP/1.1 100 Continue"),
            "应先收到 100 Continue，实际：{interim_head:?}"
        );

        peer.write_all(b"hello").await.unwrap();
        peer.flush().await.unwrap();
        let (resp_head, resp_body) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_one_http_response(&mut peer),
        )
        .await
        .expect("发送正文后等待上游 200 超时");
        assert!(
            resp_head.starts_with("HTTP/1.1 200 OK"),
            "最终响应应是上游的 200：{resp_head:?}"
        );
        assert_eq!(resp_body, "OK");

        let raw = tokio::time::timeout(IO_GUARD, got_rx)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (up_head, up_body) = split_http_message(&raw);
        assert_eq!(up_body, "hello", "Expect 之后的正文必须完整转给上游");
        assert!(
            header_values(&up_head, "expect").is_empty(),
            "代理已自行确认 100，应把 Expect 摘掉，避免上游再回一个 100：{up_head:?}"
        );

        drop(peer);
        wait_serve(serve).await.expect("Expect 请求应正常收尾");
    }

    /// RFC 1928 §3：服务端只能从客户端提供的 method 列表里选一个。未配置
    /// 用户名密码时不能硬回 `0x00 NoAuth`；客户端只提供 USERPASS 时应回
    /// `0xFF NoAcceptableMethods`（与官方 armon/go-socks5 一致）。
    #[tokio::test]
    async fn socks5_未配置认证时只选择客户端提供的方法() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = proxy("socks5");
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        // 客户端只提供 USERPASS（0x02），没有 0x00。
        peer.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut got = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut got))
            .await
            .expect("读 SOCKS5 方法选择超时")
            .expect("读 SOCKS5 方法选择失败");
        assert_eq!(got, [0x05, 0xff], "未提供 0x00 时不能返回 NoAuth");
        let err = wait_serve(serve)
            .await
            .expect_err("没有共同认证方法应结束 serve");
        assert!(
            format!("{err:#}").contains("认证方法"),
            "错误应解释没有可用认证方法：{err:#}"
        );
        drop(peer);

        // 客户端提供 0x00 时仍应谈成无认证。
        let (mut peer2, serve2) = spawn_plugin(&cfg, Vec::new());
        peer2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut got2 = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer2.read_exact(&mut got2))
            .await
            .expect("读 SOCKS5 方法选择超时")
            .expect("读 SOCKS5 方法选择失败");
        assert_eq!(got2, [0x05, 0x00], "客户端提供 NoAuth 时应正常选中");
        drop(peer2);
        let _ = wait_serve(serve2).await;
    }
    /// Round 29 security F4：目录 index.html 若是符号链接，canonicalize 后仍须
    /// 位于 root 内；`d/index.html -> outside` 不能把外部文件读出来。
    #[test]
    fn static_file_目录_index_符号链接不得越界() {
        let dir = static_site();
        let outside = TestTempDir::new("static-index-outside");
        let secret = outside.path().join("secret.html");
        std::fs::write(&secret, b"OUTSIDE-SECRET").unwrap();
        let sub = dir.path().join("linkdir");
        std::fs::create_dir_all(&sub).unwrap();
        let link = sub.join("index.html");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&secret, &link).expect("创建 index.html 符号链接");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, &link).expect("创建 index.html 符号链接");

        let r = static_get(dir.path(), "/static/linkdir/", |_| {});
        assert_eq!(r.status, 403, "越界 index 符号链接不能以 200 返回");
        assert_eq!(r.body, b"forbidden\n");
        assert!(
            !String::from_utf8_lossy(&r.body).contains("OUTSIDE-SECRET"),
            "不能泄漏 root 外文件"
        );
    }

    /// Round 29 F6：SOCKS5 CONNECT 失败要回 REP=5（而不是直接断开）；成功
    /// 应答的 BND.ADDR/BND.PORT 与官方一样是真实本地上游连接地址。
    #[tokio::test]
    async fn socks5_connect_refused_回_rep5_与成功_bnd_真实端口() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let cfg = proxy("socks5");
        let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .expect("SOCKS5 方法协商超时")
            .unwrap();
        assert_eq!(method, [0x05, 0x00]);
        let req = [
            0x05,
            0x01,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            (closed_port >> 8) as u8,
            (closed_port & 0xff) as u8,
        ];
        peer.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("SOCKS5 拒绝应答超时")
            .unwrap();
        assert_eq!(
            reply,
            [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            "官方 refused 端口回 REP=5（05 05 00 01 00000000 0000）"
        );
        drop(peer);
        let _ = wait_serve(serve).await;

        // 成功：BND 是真实本地地址，而不是 0.0.0.0:0。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });
        let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
        peer.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method = [0u8; 2];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut method))
            .await
            .unwrap()
            .unwrap();
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&port.to_be_bytes());
        peer.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut reply))
            .await
            .expect("SOCKS5 成功应答超时")
            .unwrap();
        assert_eq!(reply[0], 0x05);
        assert_eq!(reply[1], 0x00);
        assert_eq!(reply[3], 0x01, "本地上游是 IPv4");
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        assert_ne!(
            u16::from_be_bytes([reply[8], reply[9]]),
            0,
            "官方 BND.PORT 是真实本地源端口，不是 0"
        );
        peer.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(IO_GUARD, peer.read_exact(&mut pong))
            .await
            .expect("读 SOCKS5 隧道回显超时")
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(peer);
        let _ = wait_serve(serve).await;
        let _ = upstream.await;
    }

    /// Round 29 `http_proxy` 官方语义：自动 gzip 透明解压（上游看到 AE:gzip、
    /// 客户端无 CE）、1xx 由 Transport 吞掉、上游拨号失败回 500（不是断连）。
    #[tokio::test]
    async fn http_proxy_自动gzip_吞掉1xx_与_上游失败回500() {
        use tokio::io::AsyncWriteExt;

        // 1) 自动 gzip：客户端没发 AE，上游回 CE:gzip；访客应收到明文。
        let gz = static_file::gzip_compress(b"gzip-ok");
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        reply.extend_from_slice(&gz);
        let leaked: &'static [u8] = Box::leak(reply.into_boxed_slice());
        let (port, got) = spawn_recording_http_target(leaked).await;
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!(
                "GET http://127.0.0.1:{port}/gz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("content-encoding:"),
            "自动解压后 CE 应被删：{text}"
        );
        assert!(text.contains("gzip-ok"), "应透明解压 body：{text}");
        drop(peer);
        wait_serve(serve).await.expect("auto gzip 代理应收尾成功");
        let raw = tokio::time::timeout(IO_GUARD, got)
            .await
            .expect("等待上游记录超时")
            .expect("上游记录通道关闭");
        let (head, _) = split_http_message(&raw);
        assert!(
            head.to_ascii_lowercase().contains("accept-encoding: gzip"),
            "上游应看到 Transport 自动加的 AE:gzip：{head}"
        );

        // 2) 1xx（103）由 DefaultTransport 消费，不转发给访客。
        let reply = b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        let (port, _got) = spawn_recording_http_target(reply).await;
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!(
                "GET http://127.0.0.1:{port}/interim HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "103 不应作为最终响应回给访客：{text}"
        );
        assert!(!text.contains("103 Early Hints"), "{text}");
        assert!(text.ends_with("OK"), "{text}");
        drop(peer);
        wait_serve(serve).await.expect("1xx 代理应收尾成功");

        // 3) 上游连不上：500 Internal Server Error + 文本 error body。
        let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = tmp.local_addr().unwrap().port();
        drop(tmp);
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!(
                "GET http://127.0.0.1:{closed}/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(
            text.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
            "上游拨号失败必须回 500：{text}"
        );
        assert!(
            text.to_ascii_lowercase()
                .contains("content-type: text/plain"),
            "{text}"
        );
        assert!(!text.ends_with("\r\n\r\n"), "500 应有错误文本：{text}");
        drop(peer);
        wait_serve(serve).await.expect("500 代理应收尾成功");
    }

    /// Round 29 `http_proxy` CONNECT：成功状态行精确是 `200 OK`；拨号失败回
    /// `400 Bad Request` + CL0（官方 handleConnectReq 的 getBadResponse 同款）。
    #[tokio::test]
    async fn http_proxy_connect_状态行与失败应答官方一致() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let upstream = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let head = read_http_head(&mut peer).await;
        assert_eq!(head, "HTTP/1.1 200 OK\r\n\r\n", "官方 CONNECT 成功状态行");
        drop(peer);
        let _ = wait_serve(serve).await;
        let _ = upstream.await;

        let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = tmp.local_addr().unwrap().port();
        drop(tmp);
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!("CONNECT 127.0.0.1:{closed} HTTP/1.1\r\nHost: 127.0.0.1:{closed}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        assert_eq!(
            resp, b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
            "官方 CONNECT 拨号失败回 400 + CL0"
        );
        wait_serve(serve).await.expect("CONNECT 400 应收尾成功");
    }
    /// Round 30：Go `http_proxy` 接受任意 scheme 的绝对 URI，交由
    /// `DefaultTransport` 判定；不支持的 scheme 是 500 文本而不是断连。
    #[test]
    fn proxy_target_任意_scheme_解析() {
        let t = super::http_proxy::parse_proxy_target("https://user:pw@Example.COM:8443/a?x=1#f");
        assert_eq!(t.scheme, "https");
        assert_eq!(t.authority, "Example.COM:8443");
        assert_eq!(t.origin, "/a?x=1");

        let t = super::http_proxy::parse_proxy_target("HTTP://example.com");
        assert_eq!(
            (t.scheme.as_str(), t.authority.as_str(), t.origin.as_str()),
            ("http", "example.com", "/")
        );
        let t = super::http_proxy::parse_proxy_target("http://example.com?x=1");
        assert_eq!((t.scheme.as_str(), t.origin.as_str()), ("http", "/?x=1"));
        let t = super::http_proxy::parse_proxy_target("ftp://evil.example/x");
        assert_eq!(
            (t.scheme.as_str(), t.authority.as_str(), t.origin.as_str()),
            ("ftp", "evil.example", "/x")
        );
        let t = super::http_proxy::parse_proxy_target("mailto:foo@example.com");
        assert_eq!((t.scheme.as_str(), t.authority.as_str()), ("mailto", ""));
        let t = super::http_proxy::parse_proxy_target("//example.com/x");
        assert_eq!(
            (t.scheme.as_str(), t.authority.as_str(), t.origin.as_str()),
            ("", "example.com", "/x")
        );
        let t = super::http_proxy::parse_proxy_target("/echo");
        assert_eq!(
            (t.scheme.as_str(), t.authority.as_str(), t.origin.as_str()),
            ("", "", "/echo")
        );
        let t = super::http_proxy::parse_proxy_target("http:///echo");
        assert_eq!(
            (t.scheme.as_str(), t.authority.as_str(), t.origin.as_str()),
            ("http", "", "/echo")
        );
    }

    #[tokio::test]
    async fn http_proxy_任意scheme_options星号_与无host错误() {
        use tokio::io::AsyncWriteExt;

        let cfg = proxy("http_proxy");
        for (target, body) in [
            (
                "ftp://127.0.0.1:18004/echo",
                "unsupported protocol scheme \"ftp\"\n",
            ),
            (
                "ws://127.0.0.1:18004/echo",
                "unsupported protocol scheme \"ws\"\n",
            ),
            (
                "wss://127.0.0.1:18004/echo",
                "unsupported protocol scheme \"wss\"\n",
            ),
            (
                "mailto:foo@example.com",
                "unsupported protocol scheme \"mailto\"\n",
            ),
            ("/echo", "unsupported protocol scheme \"\"\n"),
            ("http:///echo", "http: no Host in request URL\n"),
        ] {
            let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
            peer.write_all(
                format!("GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let resp = read_to_end_guarded(&mut peer).await;
            let text = String::from_utf8_lossy(&resp).to_string();
            let (head, got_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            assert!(
                head.starts_with("HTTP/1.1 500 Internal Server Error"),
                "{target}: {text}"
            );
            assert_eq!(got_body, body, "{target}: {text}");
            drop(peer);
            wait_serve(serve).await.expect("500 错误应正常收尾");
        }

        // Go http.Server 在 Auth 之前自己处理 OPTIONS *：即使配了认证也 200。
        let mut auth = proxy("http_proxy");
        auth.plugin_user = "u".into();
        auth.plugin_passwd = "p".into();
        let (mut peer, serve) = spawn_plugin(&auth, Vec::new());
        peer.write_all(b"OPTIONS * HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let resp = read_to_end_guarded(&mut peer).await;
        let text = String::from_utf8_lossy(&resp).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n") && text.contains("Content-Length: 0"),
            "OPTIONS * 应被 server 直接 200：{text}"
        );
        drop(peer);
        wait_serve(serve).await.expect("OPTIONS * 应收尾成功");

        // 大写 HTTP / 无 path / query-only 都按 Go URL 语义转发。
        for (target_fmt, want_url) in [
            ("HTTP://127.0.0.1:{port}/echo", "/echo"),
            ("http://127.0.0.1:{port}", "/"),
            ("http://127.0.0.1:{port}?x=1", "/?x=1"),
        ] {
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            let (port, got) = spawn_recording_http_target(reply).await;
            let (mut peer, serve) = spawn_plugin(&cfg, Vec::new());
            peer.write_all(
                format!(
                    "GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                    target_fmt.replace("{port}", &port.to_string())
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let resp = read_to_end_guarded(&mut peer).await;
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n"),
                "{target_fmt}: {}",
                String::from_utf8_lossy(&resp)
            );
            drop(peer);
            wait_serve(serve).await.expect("转发应收尾成功");
            let raw = tokio::time::timeout(IO_GUARD, got)
                .await
                .expect("等待上游记录超时")
                .expect("上游记录通道关闭");
            let (head, _) = split_http_message(&raw);
            assert_eq!(
                head.lines().next(),
                Some(format!("GET {want_url} HTTP/1.1").as_str()),
                "{target_fmt}: {head}"
            );
            assert_eq!(
                header_values(&head, "host"),
                vec![format!("127.0.0.1:{port}")],
                "{target_fmt}: {head}"
            );
        }
    }
    /// Round 30 F2：自动 gzip 只对真实有正文的响应解压。合法 CL0 / 204 / 304
    /// 必须保留 CE（以及 200 的 CL0），不能拿空 body 去喂 gzip 解码器。
    #[tokio::test]
    async fn http_proxy_gzip_cl0_与_no_body_保留_content_encoding() {
        use tokio::io::AsyncWriteExt;

        let cases: [(&str, &[u8], bool); 3] = [
            (
                "200 CL0",
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "204",
                b"HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n",
                false,
            ),
            (
                "304",
                b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                false,
            ),
        ];
        for (name, response, keep_cl0) in cases {
            let (port, got) = spawn_recording_http_target(response).await;
            let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
            peer.write_all(
                format!(
                    "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let resp = read_to_end_guarded(&mut peer).await;
            let text = String::from_utf8_lossy(&resp).to_string();
            let low = text.to_ascii_lowercase();
            assert!(
                low.contains("content-encoding: gzip"),
                "{name}: CE 应保留：{text}"
            );
            if keep_cl0 {
                assert!(low.contains("content-length: 0"), "{name}: {text}");
            }
            assert!(text.ends_with("\r\n\r\n"), "{name}: 不应有正文：{text}");
            drop(peer);
            wait_serve(serve).await.expect("F2 代理应收尾成功");
            let raw = tokio::time::timeout(IO_GUARD, got)
                .await
                .expect("等待上游记录超时")
                .expect("上游记录通道关闭");
            let (head, _) = split_http_message(&raw);
            assert!(
                head.to_ascii_lowercase().contains("accept-encoding: gzip"),
                "{name}: 上游应看到 AE gzip：{head}"
            );
        }
    }

    /// Round 30 F3：无 CL 的 chunked 响应不是读完整个 body 才回客户端。
    /// 首个 chunk 达到 ~2KiB 后立即以 chunked 流向访客；上游在 EOF 前等待时，
    /// 客户端应已能读到首块（旧实现对 300ms 后才结束的上游必然超过 1.5s 超时）。
    #[tokio::test]
    async fn http_proxy_初始2k后_chunked流式转发不等待eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            loop {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0, "客户端未发完整请求头");
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let first = vec![b'a'; 3000];
            let line = format!("{:x}\r\n", first.len());
            s.write_all(line.as_bytes()).await.unwrap();
            s.write_all(&first).await.unwrap();
            s.write_all(b"\r\n").await.unwrap();
            s.flush().await.unwrap();
            // 上游在发送首块后等待客户端确认已收到；收到信号前不 EOF。
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), release_rx).await;
            s.write_all(b"4\r\ntail\r\n0\r\n\r\n").await.unwrap();
            s.flush().await.unwrap();
        });
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!("GET http://{addr}/sse HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        let needle = vec![b'a'; 2048];
        let mut buf = [0u8; 1024];
        while !got.windows(2048).any(|w| w == needle.as_slice()) {
            let n =
                tokio::time::timeout(std::time::Duration::from_millis(1500), peer.read(&mut buf))
                    .await
                    .expect("首个 2KiB 块应在上游 EOF 前到达（仍是整体缓冲？）")
                    .unwrap();
            assert!(n > 0, "EOF 前未收到首块，got={}", got.len());
            got.extend_from_slice(&buf[..n]);
        }
        let head_text = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(
            head_text.contains("transfer-encoding: chunked")
                && !head_text.contains("content-length:"),
            "超过初始缓冲后应改 chunked 流式（不是整包 CL）：{head_text}"
        );
        // 通知上游结束；剩余 tail 继续流式读出。
        release_tx.send(()).unwrap();
        let mut rest = Vec::new();
        let mut b = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(IO_GUARD, peer.read(&mut b))
                .await
                .expect("读 tail 超时")
                .unwrap();
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&b[..n]);
        }
        let all_text = String::from_utf8_lossy(&rest).to_string();
        assert!(
            all_text.contains("tail") || all_text.contains("0\r\n\r\n"),
            "{all_text}"
        );
        wait_serve(serve).await.expect("流式代理应收尾成功");
        upstream.await.expect("上游任务");
    }

    /// Round 30 F3：已知 CL 的自动 gzip 响应也必须流式解压，不能等完整压缩
    /// 流到齐。用两个 gzip member 模拟上游分段发送；首 member 解出 >2KiB 后
    /// 客户端应在上游 EOF 前收到解密数据（chunked），随后再收第二段。
    #[tokio::test]
    async fn http_proxy_已知cl_gzip_流式解压不等待eof() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let part1 = static_file::gzip_compress(&vec![b'a'; 8192]);
        let part2 = static_file::gzip_compress(&vec![b'b'; 8192]);
        let total = part1.len() + part2.len();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let mut req = Vec::new();
            loop {
                let n = s.read(&mut buf).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(&part1).await.unwrap();
            s.flush().await.unwrap();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), release_rx).await;
            s.write_all(&part2).await.unwrap();
            s.flush().await.unwrap();
        });
        let (mut peer, serve) = spawn_plugin(&proxy("http_proxy"), Vec::new());
        peer.write_all(
            format!("GET http://{addr}/gz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        let needle = vec![b'a'; 2048];
        let mut buf = [0u8; 1024];
        while !got.windows(2048).any(|w| w == needle.as_slice()) {
            let n =
                tokio::time::timeout(std::time::Duration::from_millis(1500), peer.read(&mut buf))
                    .await
                    .expect("首段 gzip 解压数据应在上游 EOF 前到达（仍整体缓冲？）")
                    .unwrap();
            assert!(n > 0, "EOF 前未收到解密数据，got={}", got.len());
            got.extend_from_slice(&buf[..n]);
        }
        let low = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(
            low.contains("transfer-encoding: chunked")
                && !low.contains("content-encoding:")
                && !low.contains("content-length:"),
            "解压后 >2KiB 应 chunked 流式且删 CE/CL：{}",
            String::from_utf8_lossy(&got)
        );
        release_tx.send(()).unwrap();
        let mut rest = Vec::new();
        let mut b = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(IO_GUARD, peer.read(&mut b))
                .await
                .expect("读第二段超时")
                .unwrap();
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&b[..n]);
        }
        let tail = String::from_utf8_lossy(&rest);
        assert!(tail.contains("bbbb"), "第二段 gzip member 应解出 b：{tail}");
        assert!(tail.contains("0\r\n\r\n"), "chunked 终止块：{tail}");
        wait_serve(serve).await.expect("gzip 流式代理应收尾成功");
        upstream.await.expect("上游任务");
    }

    #[test]
    fn socks5_connect错误映射_network_unreachable为0x03() {
        let n = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NetworkUnreachable,
            "net",
        ));
        assert_eq!(super::socks5::socks5_connect_error_reply(&n), 0x03);
        let h = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            "host",
        ));
        assert_eq!(super::socks5::socks5_connect_error_reply(&h), 0x04);
        let r = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused",
        ));
        assert_eq!(super::socks5::socks5_connect_error_reply(&r), 0x05);
        let t = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"));
        assert_eq!(super::socks5::socks5_connect_error_reply(&t), 0x06);
    }
}
