//! 官方 frps 的 `[[httpPlugins]]` 兼容层。
//!
//! # 协议
//!
//! 对每个 `op`，向 `addr + path?op=...&version=0.1.0` 发一条 JSON POST：
//!
//! ```json
//! {"version":"0.1.0","op":"Login","content":{...}}
//! ```
//!
//! 插件返回：
//!
//! ```json
//! {"reject":false,"reject_reason":"","unchange":true,"content":null}
//! ```
//!
//! * `reject = true`：拒绝本次操作，`reject_reason` 原样回给客户端；
//! * `unchange = true`：忽略 `content`，保持服务端当前内容；
//! * `unchange = false` 且 `content` 非空：用插件返回的内容替换。
//!
//! 这里的请求 / 响应结构与官方 `pkg/plugin/server/types.go` 一致，
//! 因此现成的 frp 插件（用户管理、端口管理、认证等）不用改就能接。
//!
//! # 与官方的一处务实差异
//!
//! 官方用的是无超时的 `http.Client`。插件进程一旦卡住，frps 的登录 /
//! 心跳会**永久挂起**。这里给每次请求 10 秒上限：超时按"插件失败"处理，
//! 登录直接拒绝、心跳断开重连，至少不会把整个服务端拖死。

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, warn};

use crate::{config::HttpPluginConfig, httpc};

/// 官方插件 API 版本。
pub const API_VERSION: &str = "0.1.0";

pub const OP_LOGIN: &str = "Login";
pub const OP_NEW_PROXY: &str = "NewProxy";
pub const OP_CLOSE_PROXY: &str = "CloseProxy";
pub const OP_PING: &str = "Ping";
pub const OP_NEW_WORK_CONN: &str = "NewWorkConn";
pub const OP_NEW_USER_CONN: &str = "NewUserConn";

/// 单个插件的不可变运行时配置。
#[derive(Debug, Clone)]
struct Endpoint {
    name: String,
    url: String,
    ops: Vec<String>,
    opts: httpc::Options,
}

/// 一组 HTTP 插件。
#[derive(Debug, Default)]
pub struct PluginManager {
    endpoints: Vec<Endpoint>,
}

#[derive(Debug, Serialize)]
struct PluginRequest<'a> {
    version: &'a str,
    op: &'a str,
    content: Value,
}

#[derive(Debug, Deserialize, Default)]
struct PluginResponse {
    #[serde(default)]
    reject: bool,
    #[serde(default)]
    reject_reason: String,
    #[serde(default)]
    unchange: bool,
    #[serde(default)]
    content: Option<Value>,
}

impl PluginManager {
    /// 从配置构建。任何一项地址非法都直接失败 —— 启动时就暴露，
    /// 比运行到第一次登录才发现"插件根本连不上"要好。
    pub fn from_config(configs: &[HttpPluginConfig]) -> Result<Self> {
        let mut endpoints = Vec::with_capacity(configs.len());
        for cfg in configs {
            let addr = cfg.addr.trim();
            // 官方 `NewHTTPPluginOptions`：`url = fmt.Sprintf("%s%s", addr, path)`，
            // 空 `addr` 在 verify 阶段照常放行（`ValidateServerConfig` 只校验
            // ops 枚举）。空 addr 时这里保留相对 / 空 URL，运行期 HTTP 请求
            // 才会失败（FrpX 的 `handle_mutable` 对失败 fail-closed，与官方
            // “warning 后继续”不同，但同样是明确的运行期错误而非假绿灯）。
            let base = if addr.is_empty() {
                String::new()
            } else if addr.contains("://") {
                addr.trim_end_matches('/').to_string()
            } else {
                format!("http://{}", addr.trim_end_matches('/'))
            };
            let path = cfg.path.trim();
            let path = if path.is_empty() {
                String::new()
            } else if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            };
            endpoints.push(Endpoint {
                name: if cfg.name.trim().is_empty() {
                    base.clone()
                } else {
                    cfg.name.clone()
                },
                url: if base.is_empty() {
                    path.clone()
                } else {
                    format!("{base}{path}")
                },
                ops: cfg.ops.clone(),
                opts: httpc::Options {
                    // 官方 `TLSVerify` 默认 false ⇒ InsecureSkipVerify = true。
                    insecure_skip_verify: !cfg.tls_verify,
                    // 官方 `http.Client` 的 TLS 校验走 Go 默认 root store（系统根
                    // 证书库）；不是 webpki 内置公开根。`tlsVerify = true` 时
                    // 用系统根才能信任企业内网 CA 签发的插件证书。
                    root_policy: httpc::RootStorePolicy::Oidc,
                    timeout_secs: 10,
                    ..Default::default()
                },
            });
        }
        Ok(Self { endpoints })
    }

    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    fn supports(&self, ep: &Endpoint, op: &str) -> bool {
        ep.ops.iter().any(|o| o == op)
    }

    /// 可修改内容的 op：按配置顺序链式执行，后一个插件看到前一个的结果。
    ///
    /// 与官方 `handleMutableContent` 完全同构；`content` 必须是 JSON 对象
    /// （各 Content 结构都是对象）。
    pub async fn handle_mutable(&self, op: &str, content: Value) -> Result<Value> {
        let mut content = content;
        for ep in self.endpoints.iter().filter(|e| self.supports(e, op)) {
            match self.call(ep, op, content.clone()).await {
                Ok(res) => {
                    if res.reject {
                        let reason = if res.reject_reason.trim().is_empty() {
                            format!("{op} rejected by plugin {}", ep.name)
                        } else {
                            res.reject_reason
                        };
                        return Err(anyhow!("{reason}"));
                    }
                    if !res.unchange {
                        if let Some(new_content) = res.content {
                            content = new_content;
                        }
                    }
                }
                Err(e) => {
                    warn!(plugin = %ep.name, %op, "HTTP 插件调用失败：{e:#}");
                    return Err(anyhow!("send {op} request to plugin error: {e}"));
                }
            }
        }
        Ok(content)
    }

    /// 通知型 op（`CloseProxy`）：失败只记日志，不阻断关闭流程。
    pub async fn notify(&self, op: &str, content: Value) {
        for ep in self.endpoints.iter().filter(|e| self.supports(e, op)) {
            match self.call(ep, op, content.clone()).await {
                Ok(res) if res.reject => {
                    warn!(
                        plugin = %ep.name,
                        %op,
                        reason = %res.reject_reason,
                        "插件拒绝了通知型 op（按官方语义忽略）"
                    );
                }
                Ok(_) => {}
                Err(e) => warn!(plugin = %ep.name, %op, "HTTP 插件通知失败：{e:#}"),
            }
        }
    }

    async fn call(&self, ep: &Endpoint, op: &str, content: Value) -> Result<PluginResponse> {
        let sep = if ep.url.contains('?') { '&' } else { '?' };
        // 官方用 `url.Values.Encode()`，键按字典序排列 ⇒ `op` 在 `version` 之前。
        let mut url = format!("{}{sep}op={op}&version={API_VERSION}", ep.url);
        let reqid = format!("{:016x}", rand::random::<u64>());
        let headers = [("X-Frp-Reqid", reqid.as_str())];
        let body = PluginRequest {
            version: API_VERSION,
            op,
            content,
        };
        let json = serde_json::to_value(&body)?;
        let mut post = true;
        let mut redirects = 0usize;
        loop {
            let resp = if post {
                httpc::post_json(&url, &json, &headers, &ep.opts).await
            } else {
                httpc::get(&url, &headers, &ep.opts).await
            }
            .with_context(|| format!("{} {url}", if post { "POST" } else { "GET" }))?;

            // 官方用的是 Go `http.Client`，默认跟随重定向（最多 10 跳）。
            // 301/302/303 把 POST 改成 GET 并丢掉请求体；307/308 保留原请求。
            if is_redirect_status(resp.status) {
                if let Some(location) = resp
                    .headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .map(|(_, v)| v.as_str())
                {
                    if redirects >= MAX_REDIRECTS {
                        bail!("HTTP 插件重定向超过 {MAX_REDIRECTS} 次：{url}");
                    }
                    let next = resolve_redirect(&url, location)
                        .ok_or_else(|| anyhow!("HTTP 插件重定向 Location 无法解析：{location}"))?;
                    if matches!(resp.status, 301..=303) {
                        post = false;
                    }
                    url = next;
                    redirects += 1;
                    continue;
                }
            }

            // 官方只把 HTTP 200 当成功（`resp.StatusCode != http.StatusOK`）；
            // 201 / 204 等其他 2xx 同样算错误。
            if resp.status != 200 {
                bail!(
                    "插件返回 HTTP {}：{}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body[..resp.body.len().min(300)])
                );
            }
            let parsed: PluginResponse = serde_json::from_slice(&resp.body).with_context(|| {
                format!(
                    "插件响应不是合法 JSON：{}",
                    String::from_utf8_lossy(&resp.body[..resp.body.len().min(300)])
                )
            })?;
            debug!(plugin = %ep.name, %op, reject = parsed.reject, unchange = parsed.unchange, "HTTP 插件已响应");
            return Ok(parsed);
        }
    }
}

/// 官方 Go `http.Client` 默认最多跟随 10 次重定向。
const MAX_REDIRECTS: usize = 10;

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301..=303 | 307..=308)
}

/// 把 `Location` 解析成绝对 URL（对应 Go `net/http` 的 `resolveURL` 对
/// http/https 的重定向拼接）。只支持绝对地址、`//host/...`、根相对和
/// 当前目录相对这几种常见形式；解析不了就返回 None，由调用方报错。
fn resolve_redirect(current: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if loc.contains("://") {
        return Some(loc.to_string());
    }
    let scheme_end = current.find("://")?;
    let scheme = &current[..scheme_end];
    let after = &current[scheme_end + 3..];
    let auth_end = after
        .find('/')
        .map(|i| scheme_end + 3 + i)
        .unwrap_or(current.len());
    let origin = &current[..auth_end];
    let cur_path = &current[auth_end..];
    if let Some(rest) = loc.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    if loc.starts_with('/') {
        return Some(format!("{origin}{loc}"));
    }
    if loc.starts_with('?') {
        let path = cur_path.split('?').next().unwrap_or("");
        return Some(format!("{origin}{path}{loc}"));
    }
    let cur_noq = cur_path.split('?').next().unwrap_or("");
    let dir = match cur_noq.rfind('/') {
        Some(i) => &cur_noq[..=i],
        None => "/",
    };
    Some(format!("{origin}{dir}{loc}"))
}

/// 给 `Login` 附加官方要求的 `client_address` 字段。
pub fn login_content(login: &crate::frp::msg::Login, client_address: &str) -> Result<Value> {
    login_content_with_spec(login, client_address, serde_json::json!({}))
}

/// 同 [`login_content`]，但允许调用方指定官方 `LoginContent.ClientSpec`
/// （SSH 隧道网关的虚拟客户端是 `{"type":"ssh-tunnel",...}`；普通控制连接
/// 为空对象 `{}`）。
pub fn login_content_with_spec(
    login: &crate::frp::msg::Login,
    client_address: &str,
    client_spec: Value,
) -> Result<Value> {
    let mut v = serde_json::to_value(login)?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("Login 序列化结果不是对象"))?;
    obj.insert(
        "client_address".into(),
        Value::String(client_address.to_string()),
    );
    // 官方 `Login` 结构体的 `client_spec` 是非指针 struct，Go 的 `omitempty`
    // 不会省略它 ⇒ 序列化结果里总有 `client_spec` 键（零值时为 `{}`）。
    obj.insert("client_spec".into(), client_spec);
    Ok(v)
}

/// 把插件改写后的 Login 内容解析回来；`client_address` 会被 serde 忽略。
pub fn apply_login_content(login: &mut crate::frp::msg::Login, content: Value) -> Result<()> {
    *login = serde_json::from_value(content).context("插件返回的 Login 内容无法解析")?;
    Ok(())
}

/// 官方 `UserInfo`：**只含** user / metas / run_id。
///
/// 注意不要直接序列化整个 `Login` —— 那会把 `privilege_key`（token/OIDC
/// 凭据）送给插件。官方 `UserInfo` 没有凭据字段，这里保持一致。
pub fn user_info(login: &crate::frp::msg::Login, run_id: &str) -> Value {
    serde_json::json!({
        "user": login.user,
        "metas": login.metas,
        "run_id": run_id,
    })
}

/// 官方各 op 的外层 `content` 形状都是 `{..., "user": UserInfo}`。
pub fn content_with_user<T: Serialize>(value: &T, user: Value) -> Result<Value> {
    let mut v = serde_json::to_value(value)?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("内容序列化结果不是对象"))?;
    obj.insert("user".into(), user);
    Ok(v)
}

/// 给测试和调试用的短超时构造：不暴露 `Endpoint`。
#[cfg(test)]
fn test_endpoint(url: &str, ops: &[&str]) -> Endpoint {
    Endpoint {
        name: "test".into(),
        url: url.into(),
        ops: ops.iter().map(|s| s.to_string()).collect(),
        opts: httpc::Options {
            insecure_skip_verify: true,
            timeout_secs: 2,
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    const OK: &str = r#"{"reject":false,"reject_reason":"","unchange":true,"content":null}"#;
    const MAX_HTTP_REQUEST_BYTES: usize = 1024 * 1024;

    /// Read one complete HTTP request, including its declared body.
    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = [0u8; 4096];
        let mut all = Vec::new();
        loop {
            if let Some(header_end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                let content_length = all[..header_end]
                    .split(|&b| b == b'\n')
                    .find_map(|line| {
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        let colon = line.iter().position(|&b| b == b':')?;
                        if !line[..colon].eq_ignore_ascii_case(b"content-length") {
                            return None;
                        }
                        std::str::from_utf8(&line[colon + 1..])
                            .ok()?
                            .trim()
                            .parse::<usize>()
                            .ok()
                    })
                    .unwrap_or(0);
                let request_end = header_end
                    .checked_add(4)
                    .and_then(|n| n.checked_add(content_length))
                    .expect("test HTTP request length overflowed");
                assert!(
                    request_end <= MAX_HTTP_REQUEST_BYTES,
                    "test HTTP request exceeded the size limit"
                );
                if all.len() >= request_end {
                    all.truncate(request_end);
                    return String::from_utf8_lossy(&all).into_owned();
                }
            }

            let read_len = buf
                .len()
                .min(MAX_HTTP_REQUEST_BYTES.saturating_sub(all.len()));
            assert!(read_len > 0, "test HTTP request exceeded the size limit");
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read(&mut buf[..read_len]),
            )
            .await
            .expect("timed out while reading test HTTP request")
            .unwrap();
            assert_ne!(
                n, 0,
                "connection closed before the HTTP request was complete"
            );
            all.extend_from_slice(&buf[..n]);
        }
    }

    /// 起一个只回固定 JSON 的 HTTP 服务，并返回收到的请求体。
    async fn one_shot_server(
        response: &'static str,
        hits: Arc<AtomicUsize>,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let all = read_http_request(&mut stream).await;
            hits.fetch_add(1, Ordering::SeqCst);
            let body = response.as_bytes();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            all
        });
        (format!("http://{addr}/handler"), handle)
    }

    #[tokio::test]
    async fn 未命中_op_的插件不会被调用() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (url, server) = one_shot_server(OK, hits.clone()).await;
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&url, &[OP_NEW_PROXY])],
        };
        let out = mgr
            .handle_mutable(OP_LOGIN, serde_json::json!({"user":"a"}))
            .await
            .unwrap();
        assert_eq!(out["user"], "a");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn 请求带官方版本_op_与_reqid() {
        let hits = Arc::new(AtomicUsize::new(0));
        let (url, server) = one_shot_server(OK, hits).await;
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&url, &[OP_LOGIN])],
        };
        mgr.handle_mutable(OP_LOGIN, serde_json::json!({"user":"alice"}))
            .await
            .unwrap();
        let raw = server.await.unwrap();
        assert!(
            raw.starts_with("POST /handler?op=Login&version=0.1.0 HTTP/1.1"),
            "{raw}"
        );
        assert!(raw.to_ascii_lowercase().contains("x-frp-reqid:"), "{raw}");
        assert!(raw.contains(r#""op":"Login""#), "{raw}");
        assert!(raw.contains(r#""user":"alice""#), "{raw}");
    }

    #[tokio::test]
    async fn reject_把原因返回给调用方() {
        let body = r#"{"reject":true,"reject_reason":"bad user","unchange":true}"#;
        let (url, _server) = one_shot_server(body, Arc::new(AtomicUsize::new(0))).await;
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&url, &[OP_LOGIN])],
        };
        let e = mgr
            .handle_mutable(OP_LOGIN, serde_json::json!({"user":"x"}))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("bad user"));
    }

    #[tokio::test]
    async fn unchange_false_时用插件内容替换() {
        let body = r#"{"reject":false,"unchange":false,"content":{"user":"rewritten"}}"#;
        let (url, _server) = one_shot_server(body, Arc::new(AtomicUsize::new(0))).await;
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&url, &[OP_LOGIN])],
        };
        let out = mgr
            .handle_mutable(OP_LOGIN, serde_json::json!({"user":"original"}))
            .await
            .unwrap();
        assert_eq!(out["user"], "rewritten");
    }

    #[test]
    fn 地址没写_scheme_时补_http() {
        let cfg = HttpPluginConfig {
            name: "p".into(),
            addr: "127.0.0.1:9000".into(),
            path: "handler".into(),
            ops: vec![OP_LOGIN.into()],
            tls_verify: false,
        };
        let mgr = PluginManager::from_config(&[cfg]).unwrap();
        assert_eq!(mgr.endpoints[0].url, "http://127.0.0.1:9000/handler");
        assert!(mgr.endpoints[0].opts.insecure_skip_verify);
    }

    /// 官方 `http.Client` 在 `tlsVerify = true` 时用 Go 默认 root store（系统根）；
    /// 不能继续用 webpki 内置公开根，否则系统信任的企业 CA 签发的插件证书会被拒。
    #[test]
    fn tlsverify_时用系统根证书策略() {
        let cfg = HttpPluginConfig {
            name: "p".into(),
            addr: "https://127.0.0.1:9443".into(),
            path: "/handler".into(),
            ops: vec![OP_LOGIN.into()],
            tls_verify: true,
        };
        let mgr = PluginManager::from_config(&[cfg]).unwrap();
        assert!(!mgr.endpoints[0].opts.insecure_skip_verify);
        assert_eq!(
            mgr.endpoints[0].opts.root_policy,
            httpc::RootStorePolicy::Oidc
        );
    }

    #[test]
    fn 空地址按官方语义接受_运行期才报请求错误() {
        let cfg = HttpPluginConfig {
            name: "p".into(),
            addr: "".into(),
            path: "/handler".into(),
            ops: vec![OP_LOGIN.into()],
            tls_verify: false,
        };
        // 官方 `NewHTTPPluginOptions`：`url = fmt.Sprintf("%s%s", addr, path)`，
        // `verify` 放行空 addr；请求要到运行期才因相对 URL 失败。
        let mgr = PluginManager::from_config(&[cfg])
            .expect("官方 verify 接受 addr 为空 / 缺省的 httpPlugins 项");
        assert_eq!(mgr.endpoints[0].url, "/handler");
        // 缺省 addr 也一样（serde default = ""）。
        let omitted: HttpPluginConfig =
            toml::from_str("name = \"p\"\npath = \"/handler\"\nops = [\"Login\"]\n")
                .expect("httpPlugins 项可省略 addr");
        assert_eq!(omitted.addr, "");
        assert!(PluginManager::from_config(&[omitted]).is_ok());
    }

    #[test]
    fn login_client_address_可附加且回解析() {
        let login = crate::frp::msg::Login {
            user: "u".into(),
            ..Default::default()
        };
        let v = login_content(&login, "1.2.3.4:5").unwrap();
        assert_eq!(v["client_address"], "1.2.3.4:5");
        assert_eq!(v["client_spec"], serde_json::json!({}));
        let mut got = crate::frp::msg::Login::default();
        apply_login_content(&mut got, v).unwrap();
        assert_eq!(got.user, "u");
    }

    /// 官方只接受 HTTP 200（`resp.StatusCode != http.StatusOK` 即报错）；
    /// 201 等其他 2xx 不能被当成功。
    #[tokio::test]
    async fn 只有_http_200_算成功_201_要拒绝() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_http_request(&mut stream).await;
            let body = OK.as_bytes();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        });
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&format!("http://{addr}/h"), &[OP_LOGIN])],
        };
        let e = mgr
            .handle_mutable(OP_LOGIN, serde_json::json!({"user":"a"}))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("201"), "{e}");
        handle.abort();
    }

    /// 官方 Go `http.Client` 默认跟随 302；POST 会按 Go 语义改成 GET 并丢 body。
    #[tokio::test]
    async fn 跟随_302_重定向并改成_get() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut seen = Vec::new();
            for i in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                seen.push(read_http_request(&mut stream).await);
                if i == 0 {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let body = OK.as_bytes();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                }
            }
            seen
        });
        let mgr = PluginManager {
            endpoints: vec![test_endpoint(&format!("http://{addr}/h"), &[OP_LOGIN])],
        };
        mgr.handle_mutable(OP_LOGIN, serde_json::json!({"user":"a"}))
            .await
            .unwrap();
        let seen = handle.await.unwrap();
        assert!(
            seen[0].starts_with("POST /h?op=Login&version=0.1.0 HTTP/1.1"),
            "{:?}",
            seen[0]
        );
        assert!(seen[1].starts_with("GET /ok HTTP/1.1"), "{:?}", seen[1]);
    }
}
