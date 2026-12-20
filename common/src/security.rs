//! 认证方式、IP 访问控制与基于角色的权限模型（RBAC）。
//!
//! 这三样是一组：**谁能连上来**（ACL）→ **他是不是他自称的人**（认证）→
//! **他能干什么**（RBAC）。官方 frp 只有前两步的一半（`auth.token` +
//! `allowUsers`），第三步完全没有，所以这里的设计原则是：
//!
//! 1. **默认零行为变化**。任何一张表留空 ⇒ 完全等同于加这个模块之前的行为，
//!    老的配置文件一个字节都不用改就能继续跑。
//! 2. **字段名尽量贴官方**。`auth.method` / `auth.token` / `auth.oidc.*`
//!    与官方 frp 同名同义，官方配置直接喂进来就能用。
//! 3. **先拒后允**。ACL 永远先看 deny：命中 deny 直接拒，不再看 allow。
//!    反过来写（先算 allow 再看 deny）很容易在 allow 写成 `0.0.0.0/0` 时
//!    把一条 deny 整个吞掉。
//!
//! 本模块是纯逻辑（不碰网络、不碰磁盘），便于单测覆盖边界。

use std::net::IpAddr;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::auth::oidc::{
    ClientOidcConfig, PendingSubjectBinding, ServerOidcConfig, SubjectGeneration,
};

// ---------------------------------------------------------------------------
// 认证方式
// ---------------------------------------------------------------------------

/// 认证方式，对应官方 frp 的 `auth.method`。
///
/// 官方只有 `token`（默认）与 `oidc` 两种；写成别的值官方会直接报错
/// （`auth method is not supported`），这里同样只在**解析时**就拒绝，
/// 而不是等到运行时才发现"认证永远失败"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// `md5(token + timestamp)` 的共享密钥认证（官方默认）。
    #[default]
    Token,
    /// OpenID Connect：客户端拿 IdP 签发的 access token 当凭证。
    Oidc,
}

impl AuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Oidc => "oidc",
        }
    }
}

/// 服务端认证配置（`[auth]` 段）。
///
/// **手工实现 `Debug`**，`token` 一律脱敏。
///
/// 原来派生 `Debug` 时，任何一句调试用的 `println!("{cfg:?}")` 或
/// `tracing::debug!(?cfg)` 都会把**明文 token** 打进日志。项目里眼下没有
/// 这样的打印，但配置结构被到处传递，属于"等着被踩"的坑 ——
/// `AuthProvider` 早就手工脱敏了，这里与它对齐。
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ServerAuthConfig {
    /// `token`（默认）/ `oidc`。
    #[serde(default)]
    pub method: AuthMethod,
    /// 共享密钥。`method = "token"` 时与服务端比对。
    #[serde(default)]
    pub token: String,
    /// 额外校验 token 的时机（官方 `additionalScopes`）。
    ///
    /// 取值 `HeartBeats` / `NewWorkConns`：开启后，心跳与新工作连接上带的
    /// token 也必须当场验签通过，而不是"登录时验过一次就永久信任"。
    /// 关掉它就等于**只要握手时 token 有效，之后换成任何字符串都收**，
    /// 所以这里默认全开。
    #[serde(
        default = "default_scopes",
        rename = "additionalScopes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub additional_scopes: Vec<String>,
    /// OIDC 提供方配置（`method = "oidc"` 时必填）。
    #[serde(default)]
    pub oidc: ServerOidcConfig,
    /// 令牌来源（官方 frps 的 `auth.tokenSource`）。
    ///
    /// 已**真正实现**（此前只是"声明以便官方配置能解析通过"）。
    ///
    /// 服务端用它做**期望 token** 的来源：从文件或外部命令读，再与客户端
    /// 送来的 token 比对。这样 token 不必写在配置里，适合 k8s Secret /
    /// Vault sidecar 这类把密钥挂成文件的部署。
    ///
    /// 与 `token` 互斥：两者都配时以 `tokenSource` 为准并告警。
    #[serde(
        default,
        rename = "tokenSource",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_source: Option<ValueSource>,
}

/// 官方 frp v0.72.1 `Complete()` 的默认 `additionalScopes`：空。
pub fn default_scopes() -> Vec<String> {
    Vec::new()
}

impl std::fmt::Debug for ServerAuthConfig {
    /// `token` 永不进日志。
    ///
    /// 只暴露"有没有配、多长"，够排障用，又不会把密钥写进任何日志文件。
    /// （`AuthProvider::Debug` 早就是这么做的，这里与它对齐。）
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = if self.token.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.token.chars().count())
        };
        f.debug_struct("ServerAuthConfig")
            .field("method", &self.method)
            .field("token", &token)
            .field("additional_scopes", &self.additional_scopes)
            .field("oidc", &self.oidc)
            .finish()
    }
}

impl ServerAuthConfig {
    /// 只配了 token（全是默认值）—— 用于判定"行为与老版本完全一致"。
    pub fn is_plain_token(&self) -> bool {
        self.method == AuthMethod::Token
    }

    /// 一致性检查：把会在运行时才炸的配置错误提前到启动时。
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.method == AuthMethod::Token && self.token.is_empty() {
            // 与官方一致：token 为空 = **不做认证**。这是合法的（靠网络隔离兜底），
            // 但必须在日志里说清楚，否则用户会以为"应该只有我能连"。
        }
        if self.method == AuthMethod::Oidc && self.oidc.issuer.trim().is_empty() {
            anyhow::bail!("auth.method = \"oidc\" 时必须配置 auth.oidc.issuer");
        }
        for s in &self.additional_scopes {
            if s != "HeartBeats" && s != "NewWorkConns" {
                anyhow::bail!("auth.additionalScopes 只支持 HeartBeats / NewWorkConns，收到 {s:?}");
            }
        }
        Ok(())
    }

    /// 是否要在心跳上复核凭证（`additionalScopes` 含 `HeartBeats`）。
    ///
    /// **与认证方式无关**：官方 `TokenAuthSetterVerifier.VerifyPing` 与
    /// `OidcAuthConsumer.VerifyPing` 都只看这个 scope。此前这里额外门了
    /// `method == Oidc`，于是 token 模式显式开了 `HeartBeats` 也永远不复核
    /// （Round 23 config-auth F1）。
    pub fn check_heartbeats(&self) -> bool {
        self.additional_scopes.iter().any(|s| s == "HeartBeats")
    }

    /// 是否要在新工作连接上复核凭证（`additionalScopes` 含 `NewWorkConns`）。
    ///
    /// 同样与认证方式无关：官方 token / OIDC 的 `VerifyNewWorkConn` 都以
    /// 这个 scope 为开关。
    pub fn check_new_work_conns(&self) -> bool {
        self.additional_scopes.iter().any(|s| s == "NewWorkConns")
    }
}

/// 客户端认证配置。
///
/// **手工实现 `Debug`**，`token` 必须脱敏。
///
/// 原来这里是 `#[derive(Debug)]`，而同文件的 `ServerAuthConfig` 早就手工脱敏了
/// —— 同一个文件、同一个项目、两种标准。任何一句 `tracing::debug!(?auth_cfg)`
/// 都会把客户端 token 明文写进日志文件。
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ClientAuthConfig {
    #[serde(default)]
    pub method: AuthMethod,
    #[serde(default)]
    pub token: String,
    #[serde(
        default,
        rename = "additionalScopes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub additional_scopes: Vec<String>,
    #[serde(default)]
    pub oidc: ClientOidcConfig,
    /// 令牌来源（官方 frpc 的 `auth.tokenSource`：从文件 / 外部命令读 token）。
    ///
    /// 令牌来源（官方 frpc 的 `auth.tokenSource`：从文件 / 外部命令读 token）。
    ///
    /// 已**真正实现**（此前只是"声明以便官方配置能解析通过"）。
    ///
    /// 与 `token` 字段**互斥**：两者都配时以 `tokenSource` 为准并告警
    /// （官方 `AuthClientConfig` 的注释写的就是 "mutually exclusive with
    /// Token field"）。
    ///
    /// ```toml
    /// [auth.tokenSource]
    /// type = "file"
    /// [auth.tokenSource.file]
    /// path = "/etc/frpx/token"
    /// ```
    #[serde(
        default,
        rename = "tokenSource",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_source: Option<ValueSource>,
}

impl std::fmt::Debug for ClientAuthConfig {
    /// `token` 永不进日志，与 `ServerAuthConfig:Debug` 同口径。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = if self.token.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.token.chars().count())
        };
        f.debug_struct("ClientAuthConfig")
            .field("method", &self.method)
            .field("token", &token)
            .field("additional_scopes", &self.additional_scopes)
            .field("oidc", &self.oidc)
            .field("token_source", &self.token_source)
            .finish()
    }
}

impl ClientAuthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.method == AuthMethod::Oidc {
            self.oidc.validate()?;
        }
        Ok(())
    }

    /// 校验 `auth.tokenSource` 的形状与 `TokenSourceExec` 安全门。
    ///
    /// `frpx-client verify` 与真正启动共用这一条路径；**只做形状校验，
    /// 不读取文件、不执行命令**（与官方 `frpc verify` 一致 —— 文件可能只在
    /// 服务真正启动时才挂载进来）。
    pub fn validate_token_source(&self, allow_unsafe: &[String]) -> anyhow::Result<()> {
        if let Some(src) = &self.token_source {
            validate_token_source(src, allow_unsafe)?;
        }
        // 官方 `validateAuthConfig` 无论 auth.method 是什么都会调
        // `validateOIDCConfig`：`auth.oidc.tokenSource` 的形状 / 互斥 / exec
        // 安全门同样要在 verify 阶段检查。
        validate_oidc_token_source(&self.oidc, allow_unsafe)?;
        Ok(())
    }
}

// ===========================================================================
// tokenSource：动态令牌来源（官方 frp 的 `ValueSource`）
// ===========================================================================

/// 动态取值来源。严格对齐官方 `pkg/config/v1/transport_config.go` 的
/// `ValueSource` / `FileSource` / `ExecSource`。
///
/// 官方只支持两种 `type`：
/// * `file` —— 读文件内容，**去掉首尾空白**（配置文件末尾常有换行，
///   不去掉 token 就对不上，这是官方明确写过的重要细节）；
/// * `exec` —— 跑一个子进程，取它的 stdout（同样去首尾空白）。
///
/// # 安全说明（`exec` 类型）
///
/// `exec` 会在客户端启动时**执行一个外部程序**。这与官方行为一致，
/// 但风险要说清：**能改配置文件的人等于能执行任意命令**（以 frpx 的运行
/// 身份）。因此：
///
/// * 不经 shell 执行（直接 spawn，`command` 与 `args` 不拼接）；
/// * 有超时上限，防止挂死整个启动流程；
/// * 启动日志会明确打出"令牌来自外部命令"，便于审计。
///
/// 只需要"从文件读 token"时请优先用 `type = "file"`，它没有执行风险。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ValueSource {
    /// `"file"` 或 `"exec"`。
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecSource>,
}

/// 从文件取值的配置（官方 `FileSource`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct FileSource {
    #[serde(default)]
    pub path: String,
}

/// 从子进程取值的配置（官方 `ExecSource`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ExecSource {
    #[serde(default)]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<ExecEnvVar>,
}

/// `exec` 的附加环境变量（官方 `ExecEnvVar`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ExecEnvVar {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// `exec` 类型的执行超时。官方没有显式上限（跟着 ctx 走），
/// 这里必须有 —— 否则一个卡住的子进程会让客户端**永远起不来**。
const EXEC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// 超时并 kill 之后，留给管道读线程收尾的上限。
///
/// 直接子进程被 kill 后管道写端就关了，读线程通常立刻 EOF；但只要（孙）进程
/// 还握着写端，无界 `join` 就可能一直等下去。有了这个宽限，10 秒超时始终有界。
const EXEC_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// 在独立线程里把一根管道读到 EOF，结果经 channel 交回。
///
/// stdout 与 stderr 必须**并发**读：只 `try_wait` 不看管道时，子进程一旦写满
/// 管道缓冲区（Windows 匿名管道默认几 KiB，Unix 通常 64 KiB）就会阻塞在
/// `write`，永远等不到它退出（Round 24 config-auth finding 1）。
fn spawn_pipe_reader<R>(
    mut pipe: R,
    thread_name: &str,
) -> std::io::Result<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>
where
    R: std::io::Read + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let mut buf = Vec::new();
            let res = std::io::Read::read_to_end(&mut pipe, &mut buf).map(|_| buf);
            let _ = tx.send(res);
        })?;
    Ok(rx)
}

/// 超时 kill 之后，用有限宽限把读线程的 EOF 结果收掉。
///
/// 收不到就放手（线程会随管道关闭自行退出）—— 不能为了 join 把超时再无限拉长。
fn drain_readers_with_grace(
    stdout_rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    stderr_rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
) {
    let grace = std::time::Instant::now() + EXEC_DRAIN_GRACE;
    let _ = stdout_rx.recv_timeout(grace.saturating_duration_since(std::time::Instant::now()));
    let _ = stderr_rx.recv_timeout(grace.saturating_duration_since(std::time::Instant::now()));
}

impl ValueSource {
    /// 校验配置本身是否自洽。启动时先调它，把配置错误报在**取 token 之前**。
    pub fn validate(&self) -> anyhow::Result<()> {
        match self.kind.as_str() {
            "file" => {
                let f = self
                    .file
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("tokenSource type=file 时必须配 [file] 段"))?;
                if f.path.trim().is_empty() {
                    anyhow::bail!("tokenSource.file.path 不能为空");
                }
            }
            "exec" => {
                let e = self
                    .exec
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("tokenSource type=exec 时必须配 [exec] 段"))?;
                if e.command.trim().is_empty() {
                    anyhow::bail!("tokenSource.exec.command 不能为空");
                }
                // 官方 `ExecSource.Validate`：env name 不能为空，也不能含 '='。
                // 以前只在真正 `run_exec` 时查空 name、且不查 '='，于是
                // `frpc verify` / 启动预检都会放行一份官方拒绝的配置。
                for kv in &e.env {
                    if kv.name.trim().is_empty() {
                        anyhow::bail!("tokenSource.exec.env 的名字不能为空");
                    }
                    if kv.name.contains('=') {
                        anyhow::bail!("tokenSource.exec.env 的名字不能包含 '='");
                    }
                }
            }
            "" => anyhow::bail!("tokenSource 缺少 type（只支持 \"file\" / \"exec\"）"),
            other => {
                anyhow::bail!("tokenSource.type = [{other}] 不支持，只支持 \"file\" / \"exec\"")
            }
        }
        Ok(())
    }

    /// 真正去取值。返回的是**已去掉首尾空白**的字符串（官方同样处理）。
    ///
    /// 返回值**绝不能进日志** —— 它是 token 本身。
    pub fn resolve(&self) -> anyhow::Result<String> {
        self.validate()?;
        match self.kind.as_str() {
            "file" => {
                let path = &self.file.as_ref().expect("validate 已保证").path;
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("读取 tokenSource 文件 [{path}] 失败：{e}"))?;
                let t = raw.trim().to_string();
                if t.is_empty() {
                    anyhow::bail!("tokenSource 文件 [{path}] 是空的（或只有空白）");
                }
                Ok(t)
            }
            "exec" => {
                let e = self.exec.as_ref().expect("validate 已保证");
                self.run_exec(e)
            }
            _ => unreachable!("validate 已排除"),
        }
    }

    /// 跑子进程取 stdout。**不经 shell**（`command` 与 `args` 分开传）。
    fn run_exec(&self, e: &ExecSource) -> anyhow::Result<String> {
        self.run_exec_with_timeout(e, EXEC_TIMEOUT)
    }

    /// [`run_exec`](Self::run_exec) 的可测试版本：超时显式传入，其余语义完全一致。
    ///
    /// stdout / stderr 各由一个读线程并发排空，主线程只等退出与总截止时间：
    /// 子进程写满管道不会再卡死；超过截止时间仍然 kill + wait，并返回原来的错误文案。
    /// 每次调用只运行一次命令（不重试、不缓存），保持 tokenSource 的一次性语义。
    fn run_exec_with_timeout(
        &self,
        e: &ExecSource,
        timeout: std::time::Duration,
    ) -> anyhow::Result<String> {
        use std::process::{Command, Stdio};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let mut cmd = Command::new(&e.command);
        cmd.args(&e.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for kv in &e.env {
            if kv.name.trim().is_empty() {
                anyhow::bail!("tokenSource.exec.env 里有空名字的环境变量");
            }
            cmd.env(&kv.name, &kv.value);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| anyhow::anyhow!("tokenSource 命令 [{}] 启动失败：{err}", e.command))?;

        // 先拿走两根管道并立刻起读线程，之后才进入等退出的循环。
        // 顺序反过来（先等退出、退出后才读）就是 Round 24 finding 1 的死锁。
        let stdout = child.stdout.take().expect("stdout 已设为 piped");
        let stderr = child.stderr.take().expect("stderr 已设为 piped");
        let stdout_rx = match spawn_pipe_reader(stdout, "frpx-tokensource-stdout") {
            Ok(rx) => rx,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("读取 tokenSource 命令 [{}] 输出失败：{err}", e.command);
            }
        };
        let stderr_rx = match spawn_pipe_reader(stderr, "frpx-tokensource-stderr") {
            Ok(rx) => rx,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("读取 tokenSource 命令 [{}] 输出失败：{err}", e.command);
            }
        };

        let deadline = Instant::now() + timeout;

        // 等退出。读线程在后台排空两根管道，所以子进程不会卡在 write 上。
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        drain_readers_with_grace(stdout_rx, stderr_rx);
                        anyhow::bail!(
                            "tokenSource 命令 [{}] 超过 {} 秒未结束，已强制终止",
                            e.command,
                            timeout.as_secs()
                        );
                    }
                    std::thread::sleep((deadline - now).min(Duration::from_millis(20)));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    anyhow::bail!("等待 tokenSource 命令 [{}] 失败：{err}", e.command);
                }
            }
        };

        // 子进程已退出；再用同一个总截止时间收齐读线程的结果。不能无界 join：
        // 孙进程若还握着管道写端，等满剩余时间就按超时报错，10 秒上限不被突破。
        let collect = |rx: mpsc::Receiver<std::io::Result<Vec<u8>>>| {
            let remain = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remain) {
                Ok(res) => Some(res),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    Some(Err(std::io::Error::other("输出读取线程异常结束")))
                }
            }
        };
        let stdout = collect(stdout_rx);
        let stderr = collect(stderr_rx);

        let stdout = match stdout {
            Some(Ok(buf)) => Some(buf),
            Some(Err(err)) => {
                anyhow::bail!("读取 tokenSource 命令 [{}] 输出失败：{err}", e.command);
            }
            None => None,
        };
        let stderr = match stderr {
            Some(Ok(buf)) => Some(buf),
            Some(Err(err)) => {
                anyhow::bail!("读取 tokenSource 命令 [{}] 输出失败：{err}", e.command);
            }
            None => None,
        };
        let (stdout, stderr) = match (stdout, stderr) {
            (Some(stdout), Some(stderr)) => (stdout, stderr),
            _ => {
                // 子进程已经退出，但管道写端还被（孙）进程握着，到总截止时间仍未 EOF。
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!(
                    "tokenSource 命令 [{}] 超过 {} 秒未结束，已强制终止",
                    e.command,
                    timeout.as_secs()
                );
            }
        };

        if !status.success() {
            // 只截断打尾部，避免把巨量 stderr 灌进日志
            let err_text = String::from_utf8_lossy(&stderr);
            let brief: String = err_text.chars().take(300).collect();
            anyhow::bail!(
                "tokenSource 命令 [{}] 退出码非 0（{}）：{brief}",
                e.command,
                status
            );
        }
        let t = String::from_utf8_lossy(&stdout).trim().to_string();
        if t.is_empty() {
            anyhow::bail!("tokenSource 命令 [{}] 没有输出任何内容", e.command);
        }
        Ok(t)
    }
}

/// `--allow-unsafe` 是否显式放行了某个不安全特性。
///
/// 官方用 `StringSlice`：可重复、可逗号分隔。FrpX 还保留了既有的大小写
/// 不敏感匹配（官方区分大小写），且对每项做 `trim`，兼容 `A, B` 写法。
pub fn allow_unsafe_feature_enabled(allow_unsafe: &[String], feature: &str) -> bool {
    allow_unsafe
        .iter()
        .flat_map(|value| value.split(','))
        .any(|f| f.trim().eq_ignore_ascii_case(feature))
}

/// 官方 `validateAuthTokenSource` 中与 `frpx-client verify` / 启动共用的部分：
/// 先校验 [`ValueSource`] 的形状，再检查 `exec` 是否被
/// `--allow-unsafe TokenSourceExec` 放行。
///
/// **只校验配置，不取值**：不读取 `file.path`，也不执行 `exec.command`。
/// 真正解析发生在启动流程里（见 `client/src/main.rs`）。
pub fn validate_token_source(src: &ValueSource, allow_unsafe: &[String]) -> anyhow::Result<()> {
    // 先检查形状：把 "type 写错 / 缺子段 / 路径为空" 报在安全门之前，
    // 与启动时的既有错误信息保持一致。
    src.validate()
        .with_context(|| "auth.tokenSource 配置有误")?;
    if src.kind == "exec" && !allow_unsafe_feature_enabled(allow_unsafe, "TokenSourceExec") {
        anyhow::bail!(
            "auth.tokenSource 使用 exec 需要显式 --allow-unsafe TokenSourceExec（官方默认拒绝执行外部命令）"
        );
    }
    Ok(())
}

/// 官方 `validateOIDCConfig` 的 FrpX 版：`auth.oidc.tokenSource` 与
/// `auth.oidc` 其余字段互斥，形状必须合法；`exec` 要过 `TokenSourceExec` 门。
///
/// 与 [`validate_token_source`] 一样**只校验、不取值**（`verify` 不读文件、
/// 不执行命令）。`dnsServer` 是 FrpX 自己的扩展，不参与官方的互斥判定。
pub fn validate_oidc_token_source(
    oidc: &ClientOidcConfig,
    allow_unsafe: &[String],
) -> anyhow::Result<()> {
    let Some(src) = &oidc.token_source else {
        return Ok(());
    };
    if !oidc.client_id.is_empty()
        || !oidc.client_secret.is_empty()
        || !oidc.audience.is_empty()
        || !oidc.scope.is_empty()
        || !oidc.token_endpoint_url.is_empty()
        || !oidc.additional_endpoint_params.is_empty()
        || !oidc.trusted_ca_file.is_empty()
        || oidc.insecure_skip_verify
        || !oidc.proxy_url.is_empty()
    {
        anyhow::bail!("cannot specify both auth.oidc.tokenSource and any other field of auth.oidc");
    }
    src.validate()
        .with_context(|| "auth.oidc.tokenSource 配置有误")?;
    if src.kind == "exec" && !allow_unsafe_feature_enabled(allow_unsafe, "TokenSourceExec") {
        anyhow::bail!(
            "auth.oidc.tokenSource 使用 exec 需要显式 --allow-unsafe TokenSourceExec（官方默认拒绝执行外部命令）"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 凭证与校验器
// ---------------------------------------------------------------------------

/// 客户端手里拿的登录凭证。
///
/// 线上要发的 `privilege_key` 在两种方式下**语义完全不同**，这是 OIDC 对接
/// 最容易踩的地方：
/// - token 方式：`hex(md5(secret + timestamp))`，**不是**密钥本身；
/// - OIDC 方式：**原样的 access token**（官方 `OidcAuthProvider.SetLogin`
///   就是 `loginMsg.PrivilegeKey = accessToken`），`timestamp` 发但不用。
///
/// 所以别想着"统一成一个字符串" —— 那必然有一边是错的。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// 共享密钥。
    Token(String),
    /// OIDC 凭证。
    ///
    /// `access_token` 只用于登录认证（`Login.privilege_key` / 心跳 / 新工作连接）；
    /// `token` 是配置里解析后的 `auth.token`，只用于派生控制通道密钥
    /// （官方 `ClientAuth.EncryptionKey()`）。OIDC-only 配置下 `token` 为空。
    Oidc { access_token: String, token: String },
}

impl Credential {
    /// 生成线上要发的 `privilege_key`。
    pub fn wire_value(&self, ts: i64) -> String {
        match self {
            Self::Token(t) => crate::frp::msg::auth_key(t, ts),
            Self::Oidc { access_token, .. } => access_token.clone(),
        }
    }

    /// 原始凭证（不含任何派生）——校验方要用的就是它。
    pub fn raw(&self) -> &str {
        match self {
            Self::Token(t) => t,
            Self::Oidc { access_token, .. } => access_token,
        }
    }

    /// 官方 `ClientAuth.EncryptionKey()`：无论 token 还是 OIDC，都是配置里
    /// `auth.token` 解析后的值（OIDC-only 时为空），不是 access token。
    pub fn control_key(&self) -> String {
        match self {
            Self::Token(t) => t.clone(),
            Self::Oidc { token, .. } => token.clone(),
        }
    }
}

/// [`AuthProvider::OidcUnavailable`] 的载荷：未就绪原因 + 已解析的 `auth.token`。
///
/// token 仍要保留：`control_key()` 的口径是"配置了 `auth.token` 就用它，
/// OIDC-only 时为空"，与 JWKS 是否已经拉取无关。该状态虽然还不能登录，
/// 但密钥口径保持一致，避免状态切换时出现两套行为。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcUnavailableState {
    pub reason: String,
    pub token: String,
}

/// 服务端的认证校验器。
#[derive(Clone)]
pub enum AuthProvider {
    /// 共享密钥（默认，零开销）。
    Token(String),
    /// OIDC：用 IdP 公钥验签。
    ///
    /// verifier 同时携带解析后的 `auth.token`（官方 `ServerAuth.EncryptionKey()`），
    /// 供 [`Self::control_key`] 使用；JWT access token 只做登录认证。
    Oidc(std::sync::Arc<crate::auth::oidc::OidcVerifier>),
    /// OIDC 配置了但验签器还没建起来（IdP 不可达）——
    /// 明确拒绝而不是放行，否则 IdP 一挂就等于服务端裸奔。
    ///
    /// 载荷里同样带着解析后的 `auth.token`（控制通道密钥口径与 `Oidc` 一致）。
    OidcUnavailable(OidcUnavailableState),
}

impl Default for AuthProvider {
    fn default() -> Self {
        Self::Token(String::new())
    }
}

impl std::fmt::Debug for AuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(t) => f
                .debug_struct("AuthProvider::Token")
                // 密钥绝不进日志
                .field(
                    "token",
                    &if t.is_empty() {
                        "<empty>"
                    } else {
                        "<redacted>"
                    },
                )
                .finish(),
            Self::Oidc(_) => f.write_str("AuthProvider::Oidc"),
            Self::OidcUnavailable(s) => f
                .debug_tuple("AuthProvider::OidcUnavailable")
                .field(&s.reason)
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// 凭证新鲜性 —— **所有**凭证校验都必须经过这里
// ---------------------------------------------------------------------------

/// 时间戳新鲜性校验的**唯一实现**。
///
/// 抽成自由函数（而不是只放在 `AuthProvider` 上）是为了让
/// "基于 token 的凭证" 与 "基于共享密钥的凭证" 走同一份判据 ——
/// 后者（visitor 签名 / p2p 打洞签名）压根不经过 `AuthProvider`，
/// 而它们此前**完全没有任何新鲜性校验**。
///
/// `what` 只用于错误文案，便于运维分辨是哪条路径出的问题。
///
/// `skew` 为 0 表示**显式关闭**（逃生开关，给时钟严重不准的设备用）。
/// 注意：关闭是"明知故为"的选择，调用方必须显式传 0 —— 没有默认值可以漏。
pub fn check_freshness(ts: i64, skew: u64, what: &str) -> anyhow::Result<()> {
    if skew == 0 {
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // 用 `saturating_sub` + `saturating_abs` 避免 `now - ts` 在 i64::MIN 上溢出
    // （审计报告实测过：`ts = i64::MIN` 以前是能登录成功的）。
    let diff = now.saturating_sub(ts).saturating_abs();
    if diff > skew as i64 {
        anyhow::bail!(
            "{what}超出允许偏差（ts={ts}，现在={now}，偏差 {diff} 秒 > {skew} 秒）\
             —— 请校准两端时钟，或调大 maxClockSkewSecs"
        );
    }
    Ok(())
}

/// 校验一份**基于共享密钥的凭证证明**：`given` 必须等于 `auth_key(secret, ts)`，
/// **且 `ts` 必须新鲜**。
///
///
/// # 为什么需要它
///
/// visitor 签名（`sign_key`）与 p2p 打洞签名此前各自直接算
/// `auth_key(secret_key, timestamp)` 再比对，**只看内容不看新鲜性** ⇒
/// 嗅探到一条报文即可**无限期重放**（实测一年前的仍然被接受）。
///
/// 现在"比内容"和"查新鲜性"是**同一件事**：想校验这类凭证就必然要提供
/// 时间窗口，没有"只比内容"的入口可误用。
///
/// `skew` 语义与 [`check_freshness`] 一致（0 = 显式关闭）。
pub fn verify_shared_secret_proof(
    secret: &str,
    given: &str,
    ts: i64,
    skew: u64,
    what: &str,
) -> anyhow::Result<()> {
    check_freshness(ts, skew, what)?;
    let expected = crate::frp::msg::auth_key(secret, ts);
    if !crate::frp::msg::constant_time_eq(&expected, given) {
        anyhow::bail!("{what}的密钥证明不匹配");
    }
    Ok(())
}

impl AuthProvider {
    pub fn token(t: impl Into<String>) -> Self {
        Self::Token(t.into())
    }

    pub fn method(&self) -> AuthMethod {
        match self {
            Self::Token(_) => AuthMethod::Token,
            Self::Oidc(_) => AuthMethod::Oidc,
            Self::OidcUnavailable(_) => AuthMethod::Oidc,
        }
    }

    /// 校验登录凭证。`cred` 就是报文里的 `privilege_key` 原文。
    ///
    /// 返回身份标识（token 方式为空串，OIDC 方式为验签后的 `sub`，可为空）。
    ///
    /// OIDC 的 `sub` 缺失 / `null` 会被归一成空串并**照常返回**（go-oidc
    /// 语义，client-credentials token 可能没有 `sub`）。调用方不能把这里的
    /// 空串当成"没做 OIDC 认证"，继而回退到客户端自报的 `Login.user` ——
    /// 授权身份请用 [`resolve_login_identity`] 统一裁决。
    ///
    /// `run_id` 用于把 OIDC 的 subject **绑定到本次会话**。
    ///
    /// token 模式增加 **timestamp 新鲜性窗口**。
    ///
    /// # 问题
    ///
    /// v1 的登录凭证是 `hex(md5(token + timestamp))`，而服务端**只用报文自报的
    /// `timestamp` 重算比对，不做新鲜性校验、无重放检测**；同时 `Login` 报文在
    /// **加密建立之前**明文发送（官方时序如此，有测试锁定）。
    ///
    /// ⇒ 同链路嗅探到一条 `Login` 即可**原样重放**拿到完整会话；
    ///   并且每个候选 token 只需 **1 次 MD5** 就能离线验证
    ///   （PBKDF2 的 64 次迭代只用在加密密钥派生，与登录凭证无关）。
    ///
    /// # 为什么现在可以修（推翻"协议层面没有补救空间"的旧结论）
    ///
    /// 加**时间窗口**不改任何线协议格式：
    /// 官方 frpc 的 `Login.Timestamp` 就是发报文时的 unix 时间
    /// （见官方 `pkg/auth/token.go` 的 `SetLogin`），宽窗口下**零感知**。
    /// ⇒ **"协议格式不能改" ≠ "安全语义不能加强"。**
    ///
    /// # 与本项目 P2P 路径的对照（这才是正确的做法）
    ///
    /// `p2p::handshake_token()` 把口令绑定到 `sid`（一次会话一个值），
    /// 录下来也重放不到下一次 —— 控制通道此前没有这层保护，现在补上了时间维度。
    ///
    /// # 窗口取值
    ///
    /// 默认 **±300 秒**（`max_clock_skew_secs`，0 = 关闭校验，用于兼容时钟
    /// 严重不准的嵌入式设备）。选 300s 的理由：足够容纳常见的时钟漂移与
    /// 网络延迟，同时把重放窗口压到 5 分钟（原先**无限期**）。
    ///
    /// 注意：这**不是**完整的防重放（窗口内仍可重放）。
    ///   完整的做法要维护"已用过的 (run_id, ts)"集合，那要引入一张会增长的
    ///   表并处理过期清理 —— 对登录这种低频事件收益不划算。
    ///   窗口已经把攻击面从"永久"压到"5 分钟"，且**零互通代价**。
    ///
    /// **把新鲜性校验并进来**。
    ///
    /// # 原先为什么错了
    ///
    /// M3 把新鲜性做成了**独立的** [`Self:check_timestamp`]，并在注释里解释了
    /// 理由（"先判时间成本更低 / 让两种失败在日志里分开"）。那个理由本身成立，
    /// 但**代价是调用方可以忘**——而实际就有 4 处忘了：
    ///
    /// | 路径 | 位置 | 当时的状态 |
    /// |---|---|---|
    /// | 主登录 | `conn.rs` | ✅ 唯一调了 `check_timestamp` 的地方 |
    /// | vnet 注册 | `vnet.rs` | ❌ 直接调 `verify_login`，没有时间校验 |
    /// | 工作连接 | `serve.rs` | ❌ 自己手写 `auth_key` 比对，不知道有新鲜性 |
    /// | visitor 签名 | `visitor.rs` | ❌ 同上 |
    /// | p2p 打洞签名 | `p2p.rs` | ❌ 同上 |
    ///
    /// 实测危害：**一年前**的报文仍然被接受，并打通了完整双向 MITM
    /// （`tmp/audit6-g1/mitm_full_poc.py`）。
    ///
    /// # 现在的做法
    ///
    /// 校验新鲜性**成为 `verify_login` 的一部分**（`skew` 是必需参数）：
    /// 想校验凭证就**必须**提供时间窗口，没有"只校验凭证"的入口可以误用。
    /// 两种失败在日志里**仍然分得开**（错误文案不同），所以原设计的收益没丢。
    ///
    /// 同一个教训本轮还出现在另外三处（visitor / p2p 走
    ///   [`verify_shared_secret_proof`]，工作连接改调本函数）——
    ///   **本项目连续六轮的模式：防线写对了，但没铺满它声称保护的所有路径。**
    pub fn verify_login(
        &self,
        cred: &str,
        ts: i64,
        run_id: &str,
        skew: u64,
    ) -> anyhow::Result<String> {
        let (subject, pending) = self.verify_login_pending(cred, ts, run_id, skew)?;
        if let Some(pending) = pending {
            pending.commit();
        }
        Ok(subject)
    }

    /// [`Self::verify_login`] 的**两阶段**版本：OIDC 只验签，subject 绑定留到
    /// 返回的 [`PendingSubjectBinding`] 被 `commit()` 时才真正写入。
    ///
    /// 控制连接登录走这一版：握手通过之后，授权 / `LoginResp` 发送 / 服务端
    /// `max_clients` 检查 / NLink 帧发送都还可能失败。那些失败路径直接 drop
    /// pending ⇒ 绑定表保持原样（不留下孤儿绑定，也不覆盖同 run_id 上另一个
    /// 在线会话的绑定）。token 模式没有绑定表，返回 `None`。
    ///
    /// OIDC 返回的 subject 可能为空（缺失 / `null` 的 `sub` 归一成 `""`）；
    /// **空串也是已验证 subject**，调用方不得据此回退到客户端自报的
    /// `Login.user`（授权身份用 [`resolve_login_identity`] 裁决）。
    pub fn verify_login_pending(
        &self,
        cred: &str,
        ts: i64,
        run_id: &str,
        skew: u64,
    ) -> anyhow::Result<(String, Option<PendingSubjectBinding>)> {
        // 先判时间：成本更低，且让"过期"与"凭证错"在日志里分开
        self.check_timestamp(ts, skew)?;
        match self {
            Self::Token(secret) => {
                // **即使配置的 token 为空也要比较** `auth_key("", ts)`。
                //
                // 官方 `TokenAuthSetterVerifier.VerifyLogin` 无条件做
                // `ConstantTimeEqString(GetAuthKey(auth.token, m.Timestamp), m.PrivilegeKey)`：
                // 空 token 的客户端发的是 `md5("" + ts)`，不是空串。
                // 旧实现遇到空 `secret` 直接放行，于是服务端空 token + 客户端
                // 非空 token 时登录被接受，但两边控制通道密钥不同（服务端按空
                // token 派生、客户端按自己的 token 派生），v1 表现为解出乱码
                // （`unknown message type byte 0xdc`）、v2 表现首帧 AEAD 失败。
                // Round 27：按官方口径始终比对，既拒绝这种“假成功”，也让
                // 空 token 时仍能校验凭证形状与时间戳（空 token = 不做认证的
                // 语义由双方都发送 `md5("" + ts)` 自然满足，不需要跳过校验）。
                let expected = crate::frp::msg::auth_key(secret, ts);
                if !crate::frp::msg::constant_time_eq(&expected, cred) {
                    anyhow::bail!("token in login doesn't match token from configuration");
                }
                Ok((String::new(), None))
            }
            Self::Oidc(v) => {
                let subject = v.verify_token_subject(cred)?;
                let pending = v.pending_binding(run_id, &subject);
                Ok((subject, pending))
            }
            Self::OidcUnavailable(s) => {
                anyhow::bail!("OIDC 认证不可用（{}），拒绝本次登录", s.reason)
            }
        }
    }

    /// 校验**原始 token**（SSH 网关专用）。
    ///
    /// 为什么不能复用 [`Self::verify_login`]：普通客户端在 `Login` 里发的是
    /// `auth_key(token, ts)` 派生值（带时间戳，防重放）；而 SSH 网关的
    /// `--token` 是用户在命令行里直接输入的**原始 token**，两者不是同一个量。
    ///
    /// 0.7.6 及以前这里直接调了 `verify_login(cmd.token, ...)`，结果
    /// **任何 token 都不可能通过**（派生值 ≠ 原始值），SSH 网关的 token
    /// 认证实际处于「永远失败」状态，只是没人跑过数据面 e2e 所以没暴露。
    pub fn verify_raw_token(&self, raw: &str) -> anyhow::Result<String> {
        match self {
            Self::Token(secret) => {
                if secret.is_empty() {
                    return Ok(String::new());
                }
                if !crate::frp::msg::constant_time_eq(secret, raw) {
                    anyhow::bail!("SSH 网关 token 与 frps 配置不一致");
                }
                Ok(String::new())
            }
            Self::Oidc(_) => anyhow::bail!(
                "SSH 网关不支持 --token 认证（服务端为 OIDC 模式）；\
                 请改用 sshTunnelGateway.authorizedKeysFile 公钥认证"
            ),
            Self::OidcUnavailable(s) => {
                anyhow::bail!("OIDC 认证不可用（{}），拒绝本次 SSH 隧道", s.reason)
            }
        }
    }

    /// 登录时间戳的新鲜性校验。
    ///
    /// **已经由 [`Self:verify_login`] 内部调用**，
    ///   不再需要调用方自己记得调。独立保留是为了：
    ///   * 让 [`verify_shared_secret_proof`] 复用同一份实现；
    ///   * 错误文案可区分（"过期" vs "凭证错"），运维能一眼看出是时钟问题还是配置问题。
    ///
    /// `skew` 为 0 表示关闭该校验（逃生开关，给时钟严重不准的设备用）。
    pub fn check_timestamp(&self, ts: i64, skew: u64) -> anyhow::Result<()> {
        check_freshness(ts, skew, "登录时间戳")
    }

    /// 校验登录**之后**的凭证（心跳 / 新工作连接）。
    ///
    /// 为什么需要：登录时校验过就永久信任的模型下，任何能连上控制端口的人
    /// 只要在同一个 `run_id` 上发消息就能搭便车。
    ///
    /// 两种认证方式**都**走这里（由 `additionalScopes` 或"带了凭证"触发，
    /// 见 `server/src/serve/work.rs`、`server/src/serve/control.rs`）：
    ///
    /// * **token**：对齐官方 `TokenAuthSetterVerifier.VerifyPing` /
    ///   `VerifyNewWorkConn` —— 用常量时间比较 `auth_key(secret, ts)` 与
    ///   `cred`，不一致时报官方原句
    ///   `token in heartbeat/NewWorkConn doesn't match token from configuration`。
    ///   官方不复核时间戳；FrpX 额外要求 `ts` 落在 `maxClockSkewSecs` 窗口内，
    ///   否则嗅探到的旧心跳/工作连接凭证可被无限期重放。
    /// * **OIDC**：验签通过，且 `sub` 必须与本会话（`run_id`）登录时一致。
    ///   OIDC 的时间有效性由 JWT 的 `exp/nbf` 负责，`ts` 只用于 token 方式
    ///   （官方 frpc 的 OIDC `SetPing` / `SetNewWorkConn` 不回填 `Timestamp`）。
    ///
    /// `skew` 是必需参数：想校验凭证就必须同时给出新鲜性窗口，没有
    /// "只比内容不查时间"的入口可误用。`run_id` 也是必需的：OIDC 要求
    /// 凭证的 subject 绑定到**本会话**，不能只查一个全局 subject 集合。
    pub fn verify_followup(
        &self,
        cred: &str,
        ts: i64,
        what: &str,
        run_id: &str,
        skew: u64,
    ) -> anyhow::Result<()> {
        match self {
            Self::Token(secret) => {
                // 先比凭证再查新鲜性：空凭证 / 垃圾凭证拿到的是官方那句
                // "token in ... doesn't match ..."；用**正确**凭证配过期
                // 时间戳才报时间戳偏差 —— 两种失败在日志里仍分得开。
                let expected = crate::frp::msg::auth_key(secret, ts);
                if !crate::frp::msg::constant_time_eq(&expected, cred) {
                    let label = match what {
                        "心跳" => "heartbeat",
                        "新工作连接" => "NewWorkConn",
                        other => other,
                    };
                    anyhow::bail!("token in {label} doesn't match token from configuration");
                }
                check_freshness(ts, skew, what)?;
                Ok(())
            }
            Self::Oidc(v) => {
                v.verify_post_login(cred, what, run_id)?;
                Ok(())
            }
            Self::OidcUnavailable(s) => {
                anyhow::bail!("OIDC 认证不可用（{}），拒绝{what}", s.reason)
            }
        }
    }

    /// 会话结束时解除 subject 绑定（避免绑定表无限增长）。
    pub fn forget_session(&self, run_id: &str) {
        if let Self::Oidc(v) = self {
            v.forget_session(run_id);
        }
    }

    /// 仅当绑定仍是 `generation` 这一代时才解除（同 run_id 已被新会话覆盖时，
    /// 旧会话的延迟清理不能误删新绑定）。
    pub fn forget_session_if(&self, run_id: &str, generation: SubjectGeneration) {
        if let Self::Oidc(v) = self {
            v.forget_session_if(run_id, generation);
        }
    }

    /// 该方式下是否要复核心跳。
    pub fn check_heartbeats(&self, cfg: &ServerAuthConfig) -> bool {
        cfg.check_heartbeats()
    }

    /// 该方式下是否要复核新工作连接。
    pub fn check_new_work_conns(&self, cfg: &ServerAuthConfig) -> bool {
        cfg.check_new_work_conns()
    }

    /// 控制通道加密（v2 的 AEAD / v1 的 CFB）用哪个值派生密钥。
    ///
    /// 与官方 `ServerAuth.EncryptionKey()` 一致：无论 token 还是 OIDC，
    /// 都使用配置里解析后的 `auth.token`（OIDC-only 时为空串）。
    /// **不是**访问 IdP 换来的 access token —— JWT 只用于登录认证。
    ///
    /// 客户端用 [`Credential::control_key`] 取同一个值，否则就是
    /// "能登录成功但之后每个消息都解不开"。
    pub fn control_key(&self, _login_privilege_key: &str) -> String {
        match self {
            Self::Token(secret) => secret.clone(),
            Self::Oidc(v) => v.control_token().to_string(),
            Self::OidcUnavailable(s) => s.token.clone(),
        }
    }

    /// 共享密钥（只有 token 方式有）。客户端侧握手要用。
    pub fn secret(&self) -> &str {
        match self {
            Self::Token(t) => t,
            _ => "",
        }
    }

    /// 从服务端配置构造。OIDC 的 JWKS 拉取是异步的，所以这里只做**构造**，
    /// 拉取由调用方启动时单独跑一次（失败不该拦住服务端启动）。
    pub fn from_server_config(cfg: &ServerAuthConfig) -> anyhow::Result<(Self, bool)> {
        match cfg.method {
            AuthMethod::Token => Ok((Self::token(cfg.token.clone()), false)),
            AuthMethod::Oidc => {
                let v = crate::auth::oidc::OidcVerifier::new_with_control_token(
                    cfg.oidc.clone(),
                    cfg.token.clone(),
                )?;
                Ok((Self::Oidc(v), true))
            }
        }
    }
}

/// 认证通过后，服务端应当采纳的**授权身份**（也写回 `Login.user`）。
///
/// 返回 `(授权身份, Login.user 的最终值)`：前者传给 `authorize`（RBAC
/// `role_for`），并随 `ServerAccept::Control` 进入 `ClientState.user` ——
/// 之后的 `allowUsers` 访客校验、`{user}.` 线上命名空间与审计都看它；
/// 后者就是落进会话的 `Login.user`。
///
/// # OIDC：只信验签后的 `sub`，**空 `sub` 就是空身份**
///
/// go-oidc 把缺失 / JSON `null` 的 `sub` 解码成字符串零值 `""`（见
/// `auth::oidc::subject_from_claims`），所以没有 `sub` 的 client-credentials /
/// M2M token 是合法的、上游也接受。**但 `sub` 缺失不等于"身份由客户端说了算"**：
/// `Login.user` 是客户端自报的未签名值，任何拿到一个无 `sub` token 的人都能把
/// 它设成 `alice` / `admin`，从而命中 `[[roles]]` 的 `users` 或 `allowUsers`
/// 白名单 —— 这是 RBAC 绕过（Round 21 x25/x44）。
///
/// 因此 OIDC 下授权身份**永远**是验签后的 `sub`（可以为空）：空 `sub` 只能
/// 匹配 `users = ["*"]` / `defaultRole`，否则由 `denyUnknown` 裁决；**绝不**
/// 回退到客户端自报的 `login.user`。`login.user` 也一并覆盖为 `sub`
/// （空串同样覆盖），否则后续 `allowUsers` 仍在看自报值。
///
/// 空 `sub` 不是"匿名 / 没认证"：它是服务端验签后的授权身份，和
/// `users = ["*"]` 的 RBAC 一样，`allow_users = ["*"]` 的访客白名单也必须
/// 放行它（官方 frp 的 `slices.Contains(allowUsers, "*")` 同样与
/// `visitorUser` 是否为空无关）。具名 `allow_users` 仍按字符串精确匹配，
/// 空串匹配不到 `"bob"`；`allow_users` 为空时官方退化为 `[provider.User]`
/// （provider 与 visitor 都是空身份时 `"" == ""` 放行）。判据见
/// [`allow_users_permits`]。
///
/// # token：沿用官方语义的 `Login.user`
///
/// 共享密钥模式没有可绑定的 subject（`verify_login` 返回空串）；官方 frp 用
/// `Login.user` 做 `allowUsers`，FrpX 的 token 模式也一直如此。这不是租户
/// 隔离（README 已说明：持有共享 token 的人本来就能自报任意 `user`）。
pub fn resolve_login_identity<'a>(
    method: AuthMethod,
    verified_subject: &'a str,
    login_user: &'a str,
) -> (&'a str, &'a str) {
    match method {
        AuthMethod::Oidc => (verified_subject, verified_subject),
        AuthMethod::Token => (login_user, login_user),
    }
}

/// `allowUsers` 访客白名单的官方判据（stcp / xtcp / sudp / p2p / NatHole）。
///
/// 对齐官方 frp 0.72.1 的两步实现：
///
/// 1. `server/proxy/proxy.go` 的 `startVisitorListener`：`allowUsers` 为空时
///    补成 `[]string{pxy.GetUserInfo().User}`；
/// 2. `server/visitor/visitor.go` 的 `NewConn`：
///    `!slices.Contains(allowUsers, visitorUser) && !slices.Contains(allowUsers, "*")`
///    才拒绝。
///
/// 因此：
///
/// * `allow_users` 为空：只允许与 provider 同一个 `user`（两边都是 `""` 的
///   默认配置放行）；
/// * 含 `"*"`：允许任意**已认证会话**，包括 OIDC 缺失 / `null` `sub` 归一成
///   的空身份（Round 21 起空 `sub` 是合法且已验签的身份）；
/// * 具名条目：按字符串精确匹配。空身份匹配不到 `"bob"`，只有显式写了 `""`
///   条目才会命中（官方 `slices.Contains` 也是如此）。
///
/// `visitor_user` 必须是调用方从**已登录会话**反查出的授权身份
/// （[`resolve_login_identity`] 的输出），不能是未认证报文的自报字段。
/// 在这个前提为空串不代表"没做校验"：`handle_visitor` 对空 / 未知 `run_id`
/// 一律拒绝；所以 `"*"` 放行空身份与官方一致，也不构成匿名绕过。
pub fn allow_users_permits(
    allow_users: &[String],
    provider_user: &str,
    visitor_user: &str,
) -> bool {
    if allow_users.is_empty() {
        // 官方：allowUsers = []string{provider.User} ⇒ 只允许同 user。
        return provider_user == visitor_user;
    }
    // 官方：slices.Contains(allowUsers, visitorUser) || slices.Contains("*")。
    // 不再对 visitor_user == "" 做额外拒绝：OIDC 空 sub 是已验证身份。
    allow_users.iter().any(|u| u == "*" || u == visitor_user)
}

// ---------------------------------------------------------------------------
// IP 访问控制（CIDR 白 / 黑名单）
// ---------------------------------------------------------------------------

/// 一条 CIDR 规则：裸 IP（`1.2.3.4`）、带前缀长度（`10.0.0.0/8`），
/// 或只写前缀长度缺省值（`::1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// 解析一条规则。不带 `/` 时按"精确匹配这一个地址"处理
    /// （`bits` = 全长度），这与 iptables / nginx 的习惯一致。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (addr_part, bits_part) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let net: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("IP 白/黑名单里的地址非法：{addr_part:?}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits_part {
            Some(b) => {
                let v: u8 = b
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("CIDR 前缀长度非法：{b:?}"))?;
                if v > max {
                    anyhow::bail!("CIDR 前缀长度 {v} 超过 {max}（{s}）");
                }
                v
            }
            None => max,
        };
        // 规则侧也要做一次 v4-mapped 归一化。
        //
        // `contains` 会把双栈 listener 上的 `::ffff:a.b.c.d` peer 先归一成
        // IPv4，再按 IPv4 规则匹配；但规则若写成 `::ffff:10.0.0.0/104`
        // 这种 IPv4-mapped CIDR（N >= 96），它自己仍是 IPv6 规则，于是永远
        // 匹配不到任何 peer（`allow` 变成全拒、`deny` 一条都不挡）。
        // 这里把 mapped 网段同时归一成 IPv4 规则（前缀长度减去 96 位）；
        // `::/0`（N < 96）不属于 mapped 网段，保持"只覆盖 IPv6 族"的语义。
        let (net, bits) = match (net, bits) {
            (IpAddr::V6(v), n) if n >= 96 => match v.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), n - 96),
                None => (IpAddr::V6(v), n),
            },
            (net, n) => (net, n),
        };
        Ok(Self { net, bits })
    }

    /// 地址是否落在网段内。**IPv4 与 IPv6 之间永远不匹配** ——
    /// 不做 v4-mapped-v6 的隐式转换，否则 `::/0` 会把整个 IPv4 空间也吃掉。
    pub fn contains(&self, ip: IpAddr) -> bool {
        // 双栈 listener 上 IPv4 peer 常表现为 ::ffff:a.b.c.d；按 IPv4
        // 规则匹配它，否则 IPv4 deny 规则会被完全绕过。
        let ip = match ip {
            IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v)),
            v => v,
        };
        // IPv4 与 IPv6 必须**分开**按各自的位宽比较。
        // 曾经把 v4 也提升到 u128 再统一右移：IPv4 的 32 位落在 u128 的低位，
        // 任何 `/0`～`/96` 的前缀右移后高位全是 0，于是"跟谁都比得中" ——
        // 白名单会静默变成"全放行"，是安全检查里最不能出的错。
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let shift = 32 - u32::from(self.bits);
                (u32::from(net) >> shift) == (u32::from(i) >> shift)
            }
            (IpAddr::V6(net), IpAddr::V6(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let shift = 128 - u32::from(self.bits);
                (u128::from(net) >> shift) == (u128::from(i) >> shift)
            }
            // 跨地址族永不匹配（也不做 v4-mapped-v6 的隐式转换）
            _ => false,
        }
    }
}

/// 一张 IP 白 / 黑名单。
///
/// 判定顺序：**deny 优先**。命中 deny 直接拒；deny 没命中时，
/// `allow` 为空表示"放行"，非空则必须命中才放行。
///
/// 加 `deny_unknown_fields`。
///
/// 这不是洁癖 —— 少了它，**一个拼写错误会让整个访问控制静默消失**：
///
/// ```toml
/// [acl]
/// denny = ["203.0.113.0/24"]     # ← 把 deny 拼错了
/// ```
///
/// 整条解析链上没有任何环节能兜住：`unsupported_server_fields` 扫描只比对
/// "官方存在、FrpX 未实现"的**正确名字**清单（`denny` 不在里面），
/// 随后 serde 又不拒绝未知字段 ⇒ `denny` 被**静默丢弃**、`deny` 保持空。
///
/// 净效果分两种情形：
///
/// * **只配黑名单**（后果最重）：`deny` 与 `allow` 都空 ⇒ `check()` 两个分支
///   都不命中 ⇒ **对所有 IP 一律放行**。管理员以为封了一段，实际是完全敞开，
///   而且零告警（`guard.rs` 里那句 `is_empty()` 判定把日志也跳过了）。
/// * **黑白名单同时配**：`deny` 失效但 `allow` 仍在 ⇒ 仍是白名单模式
///   （不会变成完全放行），但被显式排除的那段 IP 若落在 `allow` 内会**意外获得
///   放行** —— "deny 优先"这条被文档与注释反复强调的语义被静默撤销。
///
/// 同文件的 `RoleConfig` 早就这么做了 —— 机制存在，只是没铺到最需要它的地方。
///
/// 为什么这里可以直接加、而顶层的 `ServerConfig` 不能：`[acl]` 是
///   FrpX **自己**的配置段（官方 frp 没有同名的 `[acl]` 表），加严不会
///   影响"官方配置拿来直接用"的场景。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclConfig {
    /// 白名单。留空 = 不按白名单放行（但要经过 deny）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// 黑名单。优先级高于白名单。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

impl AclConfig {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// 编译成可复用的规则表（避免每个连接解析一次字符串）。
    pub fn compile(&self) -> anyhow::Result<CompiledAcl> {
        let mut allow = Vec::with_capacity(self.allow.len());
        for s in &self.allow {
            allow.push(Cidr::parse(s)?);
        }
        let mut deny = Vec::with_capacity(self.deny.len());
        for s in &self.deny {
            deny.push(Cidr::parse(s)?);
        }
        Ok(CompiledAcl { allow, deny })
    }
}

/// [`AclConfig`] 编译后的形态。
#[derive(Debug, Clone, Default)]
pub struct CompiledAcl {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

impl CompiledAcl {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// 该地址是否放行。
    pub fn permits(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|c| c.contains(ip))
    }

    /// 放行判定 + 拒绝原因（审计日志要用）。
    pub fn check(&self, ip: IpAddr) -> Result<(), String> {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return Err(format!("{ip} 命中 IP 黑名单"));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|c| c.contains(ip)) {
            return Err(format!("{ip} 不在 IP 白名单内"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// RBAC
// ---------------------------------------------------------------------------

/// 一个角色的权限集合。
///
/// 所有字段都是"留空/默认 = 不限制"，所以只写 `name` 就是一个"什么都能干"
/// 的角色；要收紧再逐条加限制。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// 角色名（仅用于日志与面板展示）。
    pub name: String,
    /// 适用的授权身份列表，支持 `*` 通配全部。
    ///
    /// 身份由 [`resolve_login_identity`] 决定：token 模式是 `Login.user`；
    /// OIDC 是验签后的 `sub`（缺失 / `null` 归一成空串）。**OIDC 的空 `sub`
    /// 不会回退到 `Login.user`**，因此只能命中 `"*"` 或 `defaultRole`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// 允许注册的代理类型，如 `["tcp", "http"]`。留空 = 全部允许。
    #[serde(
        default,
        rename = "allowProxyTypes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_proxy_types: Vec<String>,
    /// 允许占用的**服务端**端口范围，如 `"20000-30000"`，也可以是单端口 `"8080"`。
    /// 留空 = 不限。
    #[serde(default, rename = "portRange", skip_serializing_if = "Option::is_none")]
    pub port_range: Option<String>,
    /// 是否允许通过面板管理本客户端的代理（服务端写接口 / 客户端 webServer）。
    #[serde(default, rename = "allowManage")]
    pub allow_manage: bool,
    /// 是否允许注册 stcp / xtcp 访客（需要服务端 `allow_users` 配合）。
    #[serde(default = "default_true_role", rename = "allowVisitors")]
    pub allow_visitors: bool,
    /// 该角色可注册的代理数上限（0 = 用服务端全局上限）。
    #[serde(default, rename = "maxProxies")]
    pub max_proxies: usize,
}

fn default_true_role() -> bool {
    true
}

/// 端口范围，闭区间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
}

impl PortRange {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (lo, hi) = match s.split_once('-') {
            Some((a, b)) => (
                a.trim()
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口范围下界非法：{a:?}"))?,
                b.trim()
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口范围上界非法：{b:?}"))?,
            ),
            None => {
                let v = s
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口非法：{s:?}"))?;
                (v, v)
            }
        };
        if lo > hi {
            anyhow::bail!("端口范围下界 {lo} 大于上界 {hi}");
        }
        Ok(Self { lo, hi })
    }

    pub fn contains(&self, port: u16) -> bool {
        port >= self.lo && port <= self.hi
    }
}

/// 权限模型配置（服务端 `[[roles]]`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RbacConfig {
    /// 角色表。**按顺序匹配，先命中先用**，所以把最具体的角色写在前面。
    #[serde(default)]
    pub roles: Vec<RoleConfig>,
    /// 没有任何角色匹配时使用的角色名；留空且 `deny_unknown = true` 时拒绝。
    #[serde(
        default,
        rename = "defaultRole",
        skip_serializing_if = "String::is_empty"
    )]
    pub default_role: String,
    /// 配了角色表但一个都没匹配上时，是否直接拒绝登录。
    #[serde(default, rename = "denyUnknown")]
    pub deny_unknown: bool,
}

impl RbacConfig {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    /// 编译成可复用的权限表。
    pub fn compile(&self) -> anyhow::Result<CompiledRbac> {
        let mut roles = Vec::with_capacity(self.roles.len());
        for r in &self.roles {
            if r.name.trim().is_empty() {
                anyhow::bail!("[[roles]] 里每一项都必须有 name");
            }
            let range = match &r.port_range {
                Some(s) if !s.trim().is_empty() => Some(PortRange::parse(s)?),
                _ => None,
            };
            roles.push(Role {
                name: r.name.clone(),
                users: r.users.clone(),
                allow_proxy_types: r
                    .allow_proxy_types
                    .iter()
                    .map(|t| t.to_ascii_lowercase())
                    .collect(),
                port_range: range,
                allow_manage: r.allow_manage,
                allow_visitors: r.allow_visitors,
                max_proxies: r.max_proxies,
            });
        }
        Ok(CompiledRbac {
            roles,
            default_role: self.default_role.clone(),
            deny_unknown: self.deny_unknown,
        })
    }
}

/// 一个角色编译后的形态（端口范围已解析成数字）。
#[derive(Debug, Clone)]
pub struct Role {
    pub name: String,
    pub users: Vec<String>,
    pub allow_proxy_types: Vec<String>,
    pub port_range: Option<PortRange>,
    pub allow_manage: bool,
    pub allow_visitors: bool,
    pub max_proxies: usize,
}

impl Role {
    /// 什么都能干的角色 —— 未启用 RBAC 时用它，保证行为零变化。
    pub fn unrestricted() -> Self {
        Self {
            name: "unrestricted".into(),
            users: vec!["*".into()],
            allow_proxy_types: Vec::new(),
            port_range: None,
            allow_manage: true,
            allow_visitors: true,
            max_proxies: 0,
        }
    }

    pub fn matches_user(&self, user: &str) -> bool {
        self.users.iter().any(|u| u == "*" || u == user)
    }

    /// 能不能注册这种类型的代理。
    pub fn allow_proxy_type(&self, ty: &str) -> bool {
        self.allow_proxy_types.is_empty()
            || self
                .allow_proxy_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(ty))
    }

    /// 能不能占用这个服务端端口。
    pub fn allow_port(&self, port: u16) -> bool {
        match self.port_range {
            Some(r) => r.contains(port),
            None => true,
        }
    }
}

/// 错误文案里展示的代理名：**只在过长时截断**，短名逐字不变。
///
/// 为什么不能把完整名字直接塞进错误文本：FrpX 允许接近帧上限（v2 65,536 /
/// v1 `udp_large` 66,060）的代理名，而 `NewProxyResp` 还同时带着 `proxy_name`
/// 字段。`allowVisitors = false` 的拒绝错误（`不允许注册 {name}`）或
/// `detailed_errors_to_client = false` 的 summary（`new proxy [{name}] error`）
/// 再把 60 KB 名字重复一次，回包就会超过帧上限：控制连接被对端判为超限而
/// 断开，客户端重连后又发同一条 `NewProxy`，陷入永久重连循环。
///
/// 截断只影响给人看的 error 文本，不参与任何名字匹配（匹配用
/// `NewProxyResp.proxy_name` 的完整值）。
pub fn error_display_name(name: &str) -> String {
    /// 保留的字节数（不是字符数）：96 字节足够辨识，又不会让 error 喧宾夺主。
    const MAX_BYTES: usize = 96;
    if name.len() <= MAX_BYTES {
        return name.to_string();
    }
    let mut end = MAX_BYTES;
    while end > 0 && !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &name[..end])
}

/// 编译后的权限表。
#[derive(Debug, Clone, Default)]
pub struct CompiledRbac {
    roles: Vec<Role>,
    default_role: String,
    deny_unknown: bool,
}

impl CompiledRbac {
    /// 未启用 RBAC 的实例：任何用户名 → 全权角色。
    ///
    /// 单独给个名字是为了在调用点**显式**表达"这里没做授权检查"，
    /// 而不是让人去猜 `CompiledRbac::default()` 到底是"全拒"还是"全放"。
    pub fn default_unrestricted() -> Self {
        Self::default()
    }

    /// RBAC 没启用（角色表为空）——此时任何用户名都拿到全权角色。
    pub fn is_disabled(&self) -> bool {
        self.roles.is_empty()
    }

    /// 为某个用户名解析角色。用户可能匹配到多个角色，取**第一个**命中的。
    pub fn role_for(&self, user: &str) -> anyhow::Result<Role> {
        if self.roles.is_empty() {
            return Ok(Role::unrestricted());
        }
        if let Some(r) = self.roles.iter().find(|r| r.matches_user(user)) {
            return Ok(r.clone());
        }
        if !self.default_role.is_empty() {
            if let Some(r) = self.roles.iter().find(|r| r.name == self.default_role) {
                return Ok(r.clone());
            }
            anyhow::bail!(
                "defaultRole = {:?} 在 [[roles]] 里不存在",
                self.default_role
            );
        }
        if self.deny_unknown {
            anyhow::bail!("用户 {user:?} 没有匹配到任何角色（denyUnknown = true）");
        }
        // 没配 denyUnknown 又没命中：退回"不限制"，保持向后兼容
        Ok(Role::unrestricted())
    }

    /// 注册代理前的完整检查。
    ///
    /// `used_proxies` 是该客户端**当前已注册**的代理数（不含正要注册的这条）。
    /// 角色的 `maxProxies` 靠它落地 —— 服务端全局的 `maxProxiesPerClient`
    /// 是另一层配额，两层都要过。
    pub fn check_proxy(
        &self,
        role: &Role,
        name: &str,
        ty: &str,
        port: u16,
        used_proxies: usize,
    ) -> anyhow::Result<()> {
        let ty_l = ty.to_ascii_lowercase();
        if !role.allow_proxy_type(&ty_l) {
            anyhow::bail!(
                "角色 {:?} 不允许注册 {ty} 类型代理（允许：{}）",
                role.name,
                role.allow_proxy_types.join(", ")
            );
        }
        // 只有真正占服务端端口的类型才检查端口范围
        if matches!(ty_l.as_str(), "tcp" | "udp") && port != 0 && !role.allow_port(port) {
            anyhow::bail!(
                "角色 {:?} 不允许占用端口 {port}（允许范围：{}）",
                role.name,
                role.port_range
                    .map(|r| if r.lo == r.hi {
                        r.lo.to_string()
                    } else {
                        format!("{}-{}", r.lo, r.hi)
                    })
                    .unwrap_or_else(|| "不限".into())
            );
        }
        // **判据必须走唯一真源**。
        //
        // 原先这里是就地硬编码 `matches!(ty_l.as_str(), "stcp" | "xtcp")`
        // —— **漏了 `sudp`**。而项目自己在三处都把 `sudp` 定义为访客类：
        //
        // | 位置 | 定义 |
        // |---|---|
        // | `config.rs` 的 `SUPPORTED_VISITOR_TYPES` | `["stcp","xtcp","sudp"]` |
        // | `frp_legacy.rs` 的 `LEGACY_VISITOR_TYPES` | `["stcp","xtcp","sudp"]` |
        // | `serve.rs` 的注册分派 | `"sudp" => register_visitor_proxy(...)` |
        //
        // **唯独 RBAC 这一处漏了** —— 类型集合漂移，语法上完全看不出来。
        //
        // 危害被放大的一点：`sudp` **不占公网端口**，因此不受 `allowPorts` /
        // `portRange` 约束（上面的端口检查只对 `tcp|udp` 生效）。
        // ⇒ `allowVisitors` 是管理员**唯一**能关掉访客类代理的开关，
        //   而它恰恰漏了 `sudp` ⇒ 配了 `allowVisitors = false` 的部署
        //   可以被 `type = "sudp"` 完整绕过。
        if !role.allow_visitors && crate::config::is_visitor_type(&ty_l) {
            anyhow::bail!(
                "角色 {:?} 不允许注册 {}（访客类代理被禁用）",
                role.name,
                error_display_name(name)
            );
        }
        // 角色级代理数配额（0 = 不限，退给服务端全局的 maxProxiesPerClient 兜底）。
        //
        // 这个字段曾经是**死字段**：从配置读进来、编译进 Role，但没有任何
        // 生产代码读它 —— 管理员写了 `maxProxies = 5` 以为限住了，实际没限。
        // 判据用 `>=`：`used_proxies` 不含当前这条，所以"已用 5 条、再注册第 6 条"
        // 时 `5 >= 5` 命中，允许的总数正好是 max_proxies 条。
        if role.max_proxies > 0 && used_proxies >= role.max_proxies {
            anyhow::bail!(
                "角色 {:?} 的代理数已达上限 {}（已注册 {used_proxies} 条）",
                role.name,
                role.max_proxies
            );
        }
        Ok(())
    }
}

/// 审计日志配置（服务端 `[audit]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// 是否启用。默认**关**：不写文件、不留内存，行为与老版本一致。
    #[serde(default)]
    pub enable: bool,
    /// JSONL 落盘路径。留空 = 只留内存（面板可查，重启即失）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// 内存里保留多少条（面板查询用）。默认 1000。
    #[serde(default = "default_audit_capacity", rename = "maxEntries")]
    pub max_entries: usize,
    /// 审计文件轮转阈值（MB）。默认 64；`0` = 不轮转。
    ///
    /// 轮转保留**上一份**备份（`<path>.1`），磁盘占用上界 ≈ 2×。
    ///
    /// 原先只有内存环形上限，审计文件**无上界** ——
    /// 实测 ~1000 行/s、约 37 MB/h 可持续增长，这是一条可被利用的磁盘
    /// 耗尽路径（审计默认关闭，但开启后就再无保护）。有了默认上限后
    /// 占用可预期，且**事件不丢**（旧内容在 `.1` 里）。
    #[serde(default = "default_audit_max_file_mb", rename = "maxFileMB")]
    pub max_file_mb: u64,
}

fn default_audit_capacity() -> usize {
    1000
}

fn default_audit_max_file_mb() -> u64 {
    64
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: String::new(),
            max_entries: default_audit_capacity(),
            max_file_mb: default_audit_max_file_mb(),
        }
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str, ip: &str) -> bool {
        Cidr::parse(s).unwrap().contains(ip.parse().unwrap())
    }

    /// SSH 网关的 `--token` 是**原始 token**，不是 `auth_key` 派生值。
    ///
    /// 0.7.6 及以前 SSH 网关误用 `verify_login` 比对派生值，导致 token 认证
    /// 永远失败（任何正确 token 都被拒）。这条测试锁住两种形态的区别：
    /// 原始 token 必须过，派生值必须**不**过（否则说明又混回派生语义了）。
    #[test]
    fn ssh_网关校验原始_token_而不是派生值() {
        let s = AuthProvider::Token("secret-1".to_string());
        assert!(s.verify_raw_token("secret-1").is_ok());
        assert!(s.verify_raw_token("secret-2").is_err());

        // 派生值不能当作原始 token 通过 —— 反过来也一样，
        // 这正是 0.7.6 的 bug 所在。
        // 时间戳必须用当前时刻：`verify_login` 会做新鲜性校验。
        let now = crate::util::now_unix_secs() as i64;
        let derived = crate::frp::msg::auth_key("secret-1", now);
        assert!(s.verify_raw_token(&derived).is_err());
        assert!(s.verify_login(&derived, now, "run", 300).is_ok());
        assert!(s.verify_login("secret-1", now, "run", 300).is_err());
    }

    /// token 为空 = 不做认证（与官方一致）；OIDC 模式必须明确拒绝 `--token`，
    /// 而不是静默放行。
    #[test]
    fn ssh_网关原始_token_的边界() {
        let empty = AuthProvider::Token(String::new());
        assert!(empty.verify_raw_token("anything").is_ok());

        let oidc = AuthProvider::OidcUnavailable(OidcUnavailableState {
            reason: "test".to_string(),
            token: String::new(),
        });
        assert!(oidc.verify_raw_token("x").is_err());
    }

    /// 回归（Round 5）：OIDC 的控制通道密钥是配置里的 `auth.token`
    /// （官方 `ClientAuth.EncryptionKey()` / `ServerAuth.EncryptionKey()`），
    /// 不是 IdP 签发的 access token；OIDC-only（token 为空）时仍为空串。
    #[test]
    fn oidc_控制通道密钥使用配置_token_而非_access_token() {
        // 客户端凭证：access token 用于线上认证，token 用于控制通道加密。
        let cred = Credential::Oidc {
            access_token: "jwt-access-token".to_string(),
            token: "configured-control-token".to_string(),
        };
        assert_eq!(
            cred.control_key(),
            "configured-control-token",
            "OIDC + auth.token 必须用配置的 token 做控制通道密钥"
        );
        assert_ne!(
            cred.control_key(),
            "jwt-access-token",
            "不能用 access token 当控制通道密钥"
        );
        assert_eq!(cred.raw(), "jwt-access-token", "登录凭证仍是 access token");
        assert_eq!(
            cred.wire_value(123),
            "jwt-access-token",
            "OIDC 的 privilege_key 必须是原样 access token"
        );

        // 服务端：从配置构造的 AuthProvider 必须携带同一个 auth.token。
        let cfg = ServerAuthConfig {
            method: AuthMethod::Oidc,
            token: "configured-control-token".to_string(),
            oidc: ServerOidcConfig {
                issuer: "https://idp.test".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let (auth, needs_refresh) = AuthProvider::from_server_config(&cfg).unwrap();
        assert!(needs_refresh, "OIDC 需要启动时另行拉 JWKS");
        assert_eq!(
            auth.control_key("jwt-access-token"),
            "configured-control-token",
            "服务端 control_key 必须与客户端 Credential::control_key 同源"
        );
        let unavailable = AuthProvider::OidcUnavailable(OidcUnavailableState {
            reason: "JWKS 尚未拉取".to_string(),
            token: "configured-control-token".to_string(),
        });
        assert_eq!(
            unavailable.control_key("jwt-access-token"),
            "configured-control-token",
            "OIDC 未就绪时 control_key 也要保留配置的 auth.token"
        );

        // OIDC-only：没写 auth.token ⇒ 两侧都继续用空串（与官方一致）。
        let cred_only = Credential::Oidc {
            access_token: "jwt-access-token".to_string(),
            token: String::new(),
        };
        assert_eq!(cred_only.control_key(), "", "OIDC-only 的控制密钥仍为空");
        assert_eq!(cred_only.raw(), "jwt-access-token");

        let (auth_only, _) = AuthProvider::from_server_config(&ServerAuthConfig {
            token: String::new(),
            ..cfg
        })
        .unwrap();
        assert_eq!(
            auth_only.control_key("jwt-access-token"),
            "",
            "服务端 OIDC-only 的控制密钥也必须为空"
        );
    }

    #[test]
    fn cidr_裸地址按精确匹配() {
        assert!(cidr("1.2.3.4", "1.2.3.4"));
        assert!(!cidr("1.2.3.4", "1.2.3.5"));
    }

    #[test]
    fn cidr_前缀长度() {
        assert!(cidr("10.0.0.0/8", "10.255.255.255"));
        assert!(!cidr("10.0.0.0/8", "11.0.0.0"));
        // /32 = 单个地址
        assert!(cidr("10.0.0.0/32", "10.0.0.0"));
        assert!(!cidr("10.0.0.0/32", "10.0.0.1"));
    }

    #[test]
    fn cidr_ipv6() {
        assert!(cidr("2001:db8::/32", "2001:db8::1"));
        assert!(!cidr("2001:db8::/32", "2001:db9::1"));
        assert!(cidr("::1", "::1"));
    }

    /// 回归：IPv4-mapped IPv6 网段（`::ffff:a.b.c.d/N`，N >= 96）必须能匹配
    /// IPv4 peer。双栈 listener 上 IPv4 peer 会先被 `contains` 归一成 IPv4，
    /// 规则侧原先不归一 => 只写 mapped 形式的 CIDR 永远匹配不到：
    /// `allow` 变成全部拒绝，`deny` 则一条都挡不住（静默失效）。
    #[test]
    fn cidr_ipv4_mapped_网段规则必须能匹配_ipv4_peer() {
        // 同一个网段，用 IPv4 与 IPv4-mapped 两种 peer 形态都应命中。
        assert!(cidr("::ffff:10.0.0.0/104", "10.1.2.3"));
        assert!(cidr("::ffff:10.0.0.0/104", "::ffff:10.1.2.3"));
        assert!(!cidr("::ffff:10.0.0.0/104", "11.1.2.3"));
        assert!(cidr("::ffff:127.0.0.1/128", "127.0.0.1"));
        assert!(cidr("::ffff:0:0/96", "203.0.113.9"));
        // 非 mapped 的 IPv6 规则不得因此吃掉 IPv4 空间。
        assert!(!cidr("::/0", "1.2.3.4"));
        assert!(cidr("::/0", "2001:db8::1"));
        // 端到端（allow / deny）都要生效：修复前 allow 全拒、deny 全放。
        let allow = AclConfig {
            allow: vec!["::ffff:127.0.0.0/104".into()],
            deny: vec![],
        }
        .compile()
        .unwrap();
        assert!(allow.permits("127.0.0.1".parse().unwrap()));
        assert!(allow.permits("127.0.1.1".parse().unwrap()));
        assert!(!allow.permits("128.0.0.1".parse().unwrap()));
        let deny = AclConfig {
            allow: vec![],
            deny: vec!["::ffff:127.0.0.0/104".into()],
        }
        .compile()
        .unwrap();
        assert!(!deny.permits("127.0.0.1".parse().unwrap()));
        assert!(!deny.permits("127.0.1.1".parse().unwrap()));
        assert!(deny.permits("128.0.0.1".parse().unwrap()));
    }

    /// `/0` 只覆盖**本族**地址 —— 否则 `::/0` 会把整个 IPv4 空间也吃进去，
    /// 一条本意是"放开所有 IPv6"的规则会变成"放开一切"。
    #[test]
    fn 零前缀不跨地址族() {
        assert!(cidr("0.0.0.0/0", "1.2.3.4"));
        assert!(!cidr("0.0.0.0/0", "::1"));
        assert!(cidr("::/0", "2001:db8::1"));
        assert!(!cidr("::/0", "1.2.3.4"));
    }

    #[test]
    fn cidr_非法输入报错() {
        assert!(Cidr::parse("999.1.1.1").is_err());
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert!(Cidr::parse("10.0.0.0/abc").is_err());
        assert!(Cidr::parse("::/129").is_err());
    }

    /// 核心语义：deny 优先。否则把 allow 写成 `0.0.0.0/0` 会把 deny 吞掉。
    #[test]
    fn deny_优先于_allow() {
        let acl = AclConfig {
            allow: vec!["0.0.0.0/0".into()],
            deny: vec!["10.1.1.1".into()],
        }
        .compile()
        .unwrap();
        assert!(!acl.permits("10.1.1.1".parse().unwrap()));
        assert!(acl.permits("10.1.1.2".parse().unwrap()));
    }

    #[test]
    fn 空名单放行一切() {
        let acl = AclConfig::default().compile().unwrap();
        assert!(acl.permits("8.8.8.8".parse().unwrap()));
        assert!(acl.is_empty());
    }

    #[test]
    fn 白名单非空时必须命中() {
        let acl = AclConfig {
            allow: vec!["192.168.0.0/16".into()],
            deny: vec![],
        }
        .compile()
        .unwrap();
        assert!(acl.permits("192.168.5.5".parse().unwrap()));
        assert!(!acl.permits("8.8.8.8".parse().unwrap()));
        // 拒绝原因要说清是哪一条挡的，面板上才看得出问题
        let e = acl.check("8.8.8.8".parse().unwrap()).unwrap_err();
        assert!(e.contains("白名单"), "{e}");
    }

    #[test]
    fn 端口范围解析() {
        assert_eq!(
            PortRange::parse("8080").unwrap(),
            PortRange { lo: 8080, hi: 8080 }
        );
        assert_eq!(
            PortRange::parse("20000-30000").unwrap(),
            PortRange {
                lo: 20000,
                hi: 30000
            }
        );
        assert!(PortRange::parse("30000-20000").is_err());
        assert!(PortRange::parse("abc").is_err());
        assert!(PortRange::parse("70000").is_err());
        let r = PortRange::parse("1-10").unwrap();
        assert!(r.contains(1) && r.contains(10) && !r.contains(11) && !r.contains(0));
    }

    /// 没配 RBAC 时，任何用户名都必须拿到全权 —— 否则老配置会突然被拒。
    #[test]
    fn 无角色表即全权() {
        let rbac = RbacConfig::default().compile().unwrap();
        assert!(rbac.is_disabled());
        let role = rbac.role_for("谁啊").unwrap();
        assert!(role.allow_manage && role.allow_port(22) && role.allow_proxy_type("tcp"));
    }

    #[test]
    fn 角色按顺序匹配() {
        let rbac = RbacConfig {
            roles: vec![
                RoleConfig {
                    name: "admin".into(),
                    users: vec!["alice".into()],
                    allow_manage: true,
                    ..Default::default()
                },
                RoleConfig {
                    name: "guest".into(),
                    users: vec!["*".into()],
                    allow_proxy_types: vec!["http".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
        .compile()
        .unwrap();

        let a = rbac.role_for("alice").unwrap();
        assert_eq!(a.name, "admin");
        assert!(a.allow_manage);

        let g = rbac.role_for("bob").unwrap();
        assert_eq!(g.name, "guest");
        assert!(!g.allow_manage);
        assert!(g.allow_proxy_type("HTTP"), "类型匹配应当忽略大小写");
        assert!(!g.allow_proxy_type("tcp"));
    }

    #[test]
    fn 角色可以限制代理类型与端口() {
        let rbac = RbacConfig {
            roles: vec![RoleConfig {
                name: "limited".into(),
                users: vec!["*".into()],
                allow_proxy_types: vec!["tcp".into()],
                port_range: Some("20000-30000".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
        .compile()
        .unwrap();
        let r = rbac.role_for("x").unwrap();

        assert!(rbac.check_proxy(&r, "a", "tcp", 25000, 0).is_ok());
        // 端口越界
        let e = rbac
            .check_proxy(&r, "b", "tcp", 80, 0)
            .unwrap_err()
            .to_string();
        assert!(e.contains("80"), "{e}");
        // 类型不允许
        let e = rbac
            .check_proxy(&r, "c", "http", 0, 0)
            .unwrap_err()
            .to_string();
        assert!(e.contains("http"), "{e}");
        // http 不占端口，端口范围不该拦它（上面已经因为类型被拦了，
        // 这里单独验一次"类型允许时端口范围不参与"）
        let r2 = rbac.role_for("x").unwrap();
        assert!(
            rbac.check_proxy(&r2, "d", "tcp", 0, 0).is_ok(),
            "port=0 表示不指定端口"
        );
    }

    // ------------------------------------------------------------------
    // allowVisitors 必须覆盖全部访客类型
    // ------------------------------------------------------------------

    /// H3 核心回归：`allowVisitors = false` 必须挡住**全部三种**访客类型。
    ///
    /// 修复前判据是就地硬编码的 `matches!(ty, "stcp" | "xtcp")` ——
    /// **漏了 `sudp`**，而项目自己另外三处都把 sudp 归为访客类。
    /// 攻击者只要把 `type` 从 `stcp` 换成 `sudp` 就能完整绕过该限制。
    ///
    /// 而且危害更大：`sudp` 不占公网端口，不受 `allowPorts` / `portRange` 约束
    /// ⇒ `allowVisitors` 是管理员唯一能关掉它的开关。
    #[test]
    fn allow_visitors_必须覆盖全部访客类型() {
        let rbac = RbacConfig {
            roles: vec![RoleConfig {
                name: "novisitor".into(),
                users: vec!["*".into()],
                allow_visitors: false, // ★ 管理员以为禁掉了访客类
                ..Default::default()
            }],
            ..Default::default()
        }
        .compile()
        .unwrap();
        let r = rbac.role_for("x").unwrap();

        // 三种访客类型**一个都不能漏**
        for ty in ["stcp", "xtcp", "sudp"] {
            let e = rbac.check_proxy(&r, "v", ty, 0, 0).unwrap_err().to_string();
            assert!(
                e.contains("访客类"),
                "{ty} 必须被 allowVisitors=false 拦住，实际错误：{e}"
            );
        }

        // 大小写不敏感（客户端可能发 "SUDP"）
        assert!(
            rbac.check_proxy(&r, "v", "SUDP", 0, 0).is_err(),
            "类型判定必须大小写不敏感"
        );

        // 反向：非访客类型照常放行（别修得过头）
        assert!(rbac.check_proxy(&r, "t", "tcp", 0, 0).is_ok());
        assert!(rbac.check_proxy(&r, "u", "udp", 0, 0).is_ok());
        assert!(rbac.check_proxy(&r, "h", "http", 0, 0).is_ok());
    }

    /// `is_visitor_type` 是唯一真源，必须与 `SUPPORTED_VISITOR_TYPES` 一致。
    #[test]
    fn 访客类型唯一真源与支持清单一致() {
        for ty in crate::config::SUPPORTED_VISITOR_TYPES {
            assert!(
                crate::config::is_visitor_type(ty),
                "{ty} 在 SUPPORTED_VISITOR_TYPES 里，is_visitor_type 必须认"
            );
        }
        // sudp 是本次修复的核心，单独钉一次
        assert!(crate::config::is_visitor_type("sudp"));
        assert!(crate::config::is_visitor_type("SUDP"));
        assert!(crate::config::is_visitor_type(" sudp "));
        // 非访客类型
        for ty in ["tcp", "udp", "http", "https", "tcpmux", ""] {
            assert!(!crate::config::is_visitor_type(ty), "{ty} 不是访客类型");
        }
    }

    /// 回归测试：角色的 `maxProxies` 必须真的生效。
    /// 这个字段曾经是**死字段** —— 配置读得进来、`compile()` 也赋了值，
    /// 但没有任何生产代码读它。管理员写 `maxProxies = 2` 以为限住了，
    /// 实际想注册多少条都行。这条测试就是防止它再退化回去。
    #[test]
    fn 角色的_max_proxies_必须真的拦得住() {
        let rbac = RbacConfig {
            roles: vec![RoleConfig {
                name: "small".into(),
                users: vec!["alice".into()],
                max_proxies: 2,
                ..Default::default()
            }],
            deny_unknown: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        let r = rbac.role_for("alice").unwrap();
        assert_eq!(r.max_proxies, 2, "配额要能穿过 compile()");

        // 已用 0、1 条时还能注册（总数最终是 2 条）
        assert!(rbac.check_proxy(&r, "a", "tcp", 0, 0).is_ok());
        assert!(rbac.check_proxy(&r, "b", "tcp", 0, 1).is_ok());
        // 已用 2 条时第 3 条必须被拒，且错误里要点名上限
        let e = rbac
            .check_proxy(&r, "c", "tcp", 0, 2)
            .unwrap_err()
            .to_string();
        assert!(e.contains('2'), "错误里要带上限：{e}");
        assert!(e.contains("small"), "错误里要点角色名：{e}");
    }

    /// `maxProxies = 0` 是"不限"（默认值），不能误伤。
    #[test]
    fn max_proxies_为零表示不限() {
        let rbac = RbacConfig {
            roles: vec![RoleConfig {
                name: "big".into(),
                users: vec!["alice".into()],
                max_proxies: 0,
                ..Default::default()
            }],
            deny_unknown: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        let r = rbac.role_for("alice").unwrap();
        assert!(rbac.check_proxy(&r, "a", "tcp", 0, 9999).is_ok());
    }

    #[test]
    fn deny_unknown_拒绝未匹配用户() {
        let rbac = RbacConfig {
            roles: vec![RoleConfig {
                name: "vip".into(),
                users: vec!["alice".into()],
                ..Default::default()
            }],
            deny_unknown: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(rbac.role_for("alice").is_ok());
        assert!(rbac.role_for("mallory").is_err());
    }

    /// Round 21 x25/x44：OIDC 空 `sub` 的授权身份是空串。它不能命中任何
    /// 具名 `users` 条目（否则无 `sub` token 只要把 `Login.user` 写成该名字
    /// 就能拿到角色）；只能由 `users = ["*"]` 或 `defaultRole` 显式接纳，
    /// 其余交给 `denyUnknown` 裁决。
    #[test]
    fn 空身份不能命中具名角色_只能星号或_default_role() {
        let named_only = RbacConfig {
            roles: vec![RoleConfig {
                name: "admin".into(),
                users: vec!["admin".into()],
                ..Default::default()
            }],
            deny_unknown: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(named_only.role_for("admin").is_ok());
        assert!(
            named_only.role_for("").is_err(),
            "空 sub 不能冒用具名管理员角色"
        );

        // 显式通配 `users = ["*"]` 是管理员"任何已认证身份都放行"的意图。
        let wildcard = RbacConfig {
            roles: vec![RoleConfig {
                name: "anyone".into(),
                users: vec!["*".into()],
                ..Default::default()
            }],
            deny_unknown: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert_eq!(wildcard.role_for("").unwrap().name, "anyone");

        // 显式 defaultRole 也是可接受的兜底（排在 denyUnknown 之前）。
        let fallback = RbacConfig {
            roles: vec![
                RoleConfig {
                    name: "admin".into(),
                    users: vec!["admin".into()],
                    ..Default::default()
                },
                RoleConfig {
                    name: "fallback".into(),
                    allow_proxy_types: vec!["http".into()],
                    ..Default::default()
                },
            ],
            default_role: "fallback".into(),
            deny_unknown: true,
        }
        .compile()
        .unwrap();
        let r = fallback.role_for("").unwrap();
        assert_eq!(r.name, "fallback");
        assert!(!r.allow_manage, "defaultRole 的权限来自角色本身");
    }

    #[test]
    fn default_role_兜底() {
        let rbac = RbacConfig {
            roles: vec![
                RoleConfig {
                    name: "vip".into(),
                    users: vec!["alice".into()],
                    ..Default::default()
                },
                RoleConfig {
                    name: "fallback".into(),
                    users: vec![],
                    allow_proxy_types: vec!["http".into()],
                    ..Default::default()
                },
            ],
            default_role: "fallback".into(),
            deny_unknown: true,
        }
        .compile()
        .unwrap();
        let r = rbac.role_for("bob").unwrap();
        assert_eq!(r.name, "fallback");
        // defaultRole 指向不存在的角色必须是启动期错误，不能悄悄放行
        let bad = RbacConfig {
            roles: vec![RoleConfig {
                name: "x".into(),
                ..Default::default()
            }],
            default_role: "nope".into(),
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(bad.role_for("bob").is_err());
    }

    #[test]
    fn oidc_配置必须带_issuer() {
        let mut a = ServerAuthConfig {
            method: AuthMethod::Oidc,
            ..Default::default()
        };
        assert!(a.validate().is_err());
        a.oidc.issuer = "https://idp.example.com".into();
        assert!(a.validate().is_ok());
    }

    #[test]
    fn additional_scopes_只认官方两个值() {
        let a = ServerAuthConfig {
            method: AuthMethod::Oidc,
            oidc: ServerOidcConfig {
                issuer: "https://idp.example.com".into(),
                ..Default::default()
            },
            additional_scopes: vec!["HeartBeats".into()],
            ..Default::default()
        };
        assert!(a.validate().is_ok());
        assert!(a.check_heartbeats());
        assert!(!a.check_new_work_conns());

        // Round 23 config-auth F1：`additionalScopes` 是否生效与认证方式无关。
        // 旧实现额外门了 `method == Oidc`，token 模式开 scope 也永远不生效。
        let token_mode = ServerAuthConfig {
            method: AuthMethod::Token,
            token: "shared-secret".into(),
            additional_scopes: vec!["HeartBeats".into(), "NewWorkConns".into()],
            ..Default::default()
        };
        assert!(token_mode.check_heartbeats());
        assert!(token_mode.check_new_work_conns());
        assert!(!ServerAuthConfig::default().check_heartbeats());
        assert!(!ServerAuthConfig::default().check_new_work_conns());

        let bad = ServerAuthConfig {
            method: AuthMethod::Oidc,
            oidc: ServerOidcConfig {
                issuer: "https://idp.example.com".into(),
                ..Default::default()
            },
            additional_scopes: vec!["NewWorkConnection".into()], // 少了个 s
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    /// 默认配置必须与"没有这套东西"完全一致。
    #[test]
    fn 默认配置等于全放行() {
        let a = ServerAuthConfig::default();
        assert_eq!(a.method, AuthMethod::Token);
        assert!(a.is_plain_token());
        let acl = AclConfig::default().compile().unwrap();
        assert!(acl.is_empty() && acl.permits("1.1.1.1".parse().unwrap()));
        let rbac = RbacConfig::default().compile().unwrap();
        assert!(rbac.is_disabled());
        let aud = AuditConfig::default();
        assert!(!aud.enable && aud.max_entries == 1000);
        assert_eq!(aud.max_file_mb, 64, "审计轮转默认阈值 64MB（v0.5.9 A9-3）");
    }

    // ------------------------------------------------------------------
    // M5：ClientAuthConfig 的 Debug 必须脱敏
    // ------------------------------------------------------------------

    /// 客户端认证配置的 `Debug` 不得泄漏 token。
    ///
    /// 原先 `ClientAuthConfig` 是 `#[derive(Debug)]`，而同文件的
    /// `ServerAuthConfig` 早就手工脱敏了 —— 一个文件两种标准。
    /// 任何 `tracing::debug!(?auth_cfg)` 都会把 token 明文写进日志。
    #[test]
    fn client_auth_debug_不得泄漏_token() {
        let c = ClientAuthConfig {
            method: AuthMethod::Token,
            token: "CLIENT-SECRET-TOKEN-XYZ".into(),
            ..Default::default()
        };
        let s = format!("{c:?}");
        assert!(!s.contains("CLIENT-SECRET-TOKEN-XYZ"), "token 泄漏了：{s}");
        assert!(s.contains("redacted"), "应当保留可排障的脱敏标记：{s}");
        assert!(s.contains("Token"), "非机密信息可以保留：{s}");

        // 空 token 显示为 <empty>
        let e = format!("{:?}", ClientAuthConfig::default());
        assert!(e.contains("<empty>"), "{e}");
    }

    /// 服务端侧同理（早已修，这里锁住防回退）。
    #[test]
    fn server_auth_debug_不得泄漏_token() {
        let c = ServerAuthConfig {
            token: "SERVER-SECRET-TOKEN-ABC".into(),
            ..Default::default()
        };
        let s = format!("{c:?}");
        assert!(!s.contains("SERVER-SECRET-TOKEN-ABC"), "token 泄漏了：{s}");
        assert!(s.contains("redacted"));
    }

    // ------------------------------------------------------------------
    // 登录时间戳新鲜性窗口
    // ------------------------------------------------------------------

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// **过期 / 未来的时间戳必须被拒**（原先无期限接受）。
    ///
    /// 审计实测过：`ts = 0 / -1 / -2^40 / i64::MAX / i64::MIN`、
    /// 未来 100 年、过去 100 年 —— **全部登录成功**
    /// ⇒ 同链路嗅探到一条明文 Login 即可**原样重放**拿到完整会话。
    #[test]
    fn 登录时间戳超出窗口必须被拒() {
        let a = AuthProvider::token("t0ken-abcdefgh");
        let n = now();

        // 窗口内：放行（含边界附近）
        for ok in [n, n - 299, n + 299, n - 5, n + 5] {
            assert!(
                a.check_timestamp(ok, 300).is_ok(),
                "窗口内的时间戳不该被拒：{ok}"
            );
        }

        // 窗口外：必须拒 —— 这些原先全都是"登录成功"
        for bad in [
            n - 301,               // 刚出窗口
            n + 301,               // 未来一点
            0,                     // 纪元（审计报告里的实测用例）
            -1,                    // 负数
            -(1i64 << 40),         // 大负数
            i64::MAX,              // 极大值
            i64::MIN,              // 极小值（会溢出 `now - ts`，必须用 saturating）
            n - 100 * 365 * 86400, // 过去 100 年
            n + 100 * 365 * 86400, // 未来 100 年
        ] {
            assert!(
                a.check_timestamp(bad, 300).is_err(),
                "超出窗口的时间戳必须被拒：{bad}"
            );
        }
    }

    /// 逃生开关：`skew = 0` 表示关闭校验（给时钟严重不准的设备）。
    #[test]
    fn 时间戳窗口可以显式关闭() {
        let a = AuthProvider::token("t0ken-abcdefgh");
        for ts in [0, -1, i64::MIN, i64::MAX] {
            assert!(
                a.check_timestamp(ts, 0).is_ok(),
                "skew=0 时不该拦任何时间戳：{ts}"
            );
        }
    }

    /// 端到端：**重放一条真实登录报文**必须在窗口外被拒。
    ///
    /// 这条模拟审计报告里的重放场景：用某个旧时间戳算出**正确**的
    /// `privilege_key`（即攻击者拿到了合法报文），服务端必须因为
    /// 时间戳过期而拒绝 —— 即使凭证本身完全正确。
    #[test]
    fn 重放旧登录报文必须被时间窗口拦下() {
        let token = "t0ken-abcdefgh";
        let a = AuthProvider::token(token);
        let old_ts = now() - 3600; // 一小时前抓到的报文
        let stolen_key = crate::frp::msg::auth_key(token, old_ts);

        // 只要绕过时间窗口，凭证本身是**能过**的（证明这条攻击链真实存在）
        assert!(
            a.check_timestamp(old_ts, 0).is_ok(),
            "前置：关闭窗口时该凭证有效（说明攻击链成立）"
        );
        // 开启窗口后，同一条报文被拒
        assert!(
            a.check_timestamp(old_ts, 300).is_err(),
            "一小时前的报文必须被时间窗口拦下（M3）"
        );
        let _ = stolen_key;
    }

    /// Round 27：**服务端 token 为空时，仍必须按官方口径比较
    /// `auth_key("", ts)`**，不能因为 `secret.is_empty()` 就跳过登录校验。
    ///
    /// 旧实现空 token 直接 `Ok`：服务端空 token + 客户端非空 token 时
    /// 登录被接受，但双方控制通道密钥不同（服务端空 / 客户端非空）⇒
    /// v1 解出 `unknown message type byte 0xdc`、v2 AEAD 首帧失败。
    /// 官方 frpc 对空 token 发的是 `md5("" + ts)`（不是空串）；非空客户端
    /// token 发 `md5(client_token + ts)`，按官方应被拒绝。
    #[test]
    fn 空_token_登录仍按官方比较派生凭证() {
        let empty = AuthProvider::token("");
        let n = now();
        let empty_derived = crate::frp::msg::auth_key("", n);

        // 双方都空 token：官方客户端发 md5("" + ts) ⇒ 必须通过。
        assert!(
            empty
                .verify_login(&empty_derived, n, "run-empty", 300)
                .is_ok(),
            "空 token 双方必须仍能按官方 auth_key(\"\", ts) 登录"
        );
        // 空凭证 / 任意字符串 / 非空客户端 token 派生值：都必须拒绝，
        // 且错误文案与官方 frps 一致（上层原样写进 LoginResp）。
        for cred in [
            String::new(),
            "anything".to_string(),
            crate::frp::msg::auth_key("client-only-token", n),
        ] {
            let err = empty
                .verify_login(&cred, n, "run-empty", 300)
                .expect_err("服务端空 token 时非空/错误凭证必须被拒");
            assert_eq!(
                err.to_string(),
                "token in login doesn't match token from configuration",
                "必须是官方 LoginResp 错误文案：{err}"
            );
        }

        // 非空 token 的正常路径不能受影响。
        let secret = "t0ken-abcdefgh";
        let a = AuthProvider::token(secret);
        assert!(a
            .verify_login(&crate::frp::msg::auth_key(secret, n), n, "run", 300)
            .is_ok());
        assert!(a
            .verify_login(&crate::frp::msg::auth_key("", n), n, "run", 300)
            .is_err());
    }

    /// Round 23 config-auth F1：token 模式的 `additionalScopes` 必须真的
    /// 复核 Ping / NewWorkConn 凭证。
    ///
    /// 对齐官方 `TokenAuthSetterVerifier.VerifyPing` / `VerifyNewWorkConn`：
    /// 比较 `auth_key(token, ts)`，不一致时返回官方原句。FrpX 额外要求
    /// `ts` 在窗口内（官方不复核时间戳，旧报文可无限重放）。
    #[test]
    fn token_模式_followup_校验官方证明并查新鲜性() {
        let token = "followup-token-abcdef";
        let a = AuthProvider::token(token);
        let n = now();
        let good = crate::frp::msg::auth_key(token, n);

        // 正确凭证 + 新鲜时间戳：两种后续消息都通过。
        assert!(a.verify_followup(&good, n, "心跳", "run-1", 300).is_ok());
        assert!(a
            .verify_followup(&good, n, "新工作连接", "run-1", 300)
            .is_ok());

        // 垃圾 / 空 / 别的 token 派生 / 错时间戳派生：按官方文案拒绝。
        for bad in [
            "garbage".to_string(),
            String::new(),
            crate::frp::msg::auth_key("other-token", n),
            crate::frp::msg::auth_key(token, n - 3600),
        ] {
            let err = a
                .verify_followup(&bad, n, "心跳", "run-1", 300)
                .expect_err("错误的心跳凭证必须被拒");
            assert!(
                err.to_string()
                    .contains("token in heartbeat doesn't match token from configuration"),
                "应返回官方 heartbeat 错误：{err}"
            );
            let err = a
                .verify_followup(&bad, n, "新工作连接", "run-1", 300)
                .expect_err("错误的工作连接凭证必须被拒");
            assert!(
                err.to_string()
                    .contains("token in NewWorkConn doesn't match token from configuration"),
                "应返回官方 NewWorkConn 错误：{err}"
            );
        }

        // 内容正确但时间戳过期（重放一小时前的报文）：因新鲜性被拒。
        let stale_ts = n - 3600;
        let stale_good = crate::frp::msg::auth_key(token, stale_ts);
        let err = a
            .verify_followup(&stale_good, stale_ts, "心跳", "run-1", 300)
            .expect_err("旧时间戳的后续凭证必须被拒");
        assert!(err.to_string().contains("偏差"), "{err}");

        // `skew = 0` 是显式关闭新鲜性校验的逃生开关。
        assert!(a
            .verify_followup(&stale_good, stale_ts, "心跳", "run-1", 0)
            .is_ok());

        // 空 token（认证未开启）时，`NewWorkConns` 的空凭证也没有"空证明"：
        // 官方比的是 `auth_key("", ts)`（非空），空串必须被拒。
        let no_secret = AuthProvider::token("");
        assert!(no_secret
            .verify_followup("", n, "新工作连接", "run-1", 300)
            .is_err());
        assert!(no_secret
            .verify_followup(
                &crate::frp::msg::auth_key("", n),
                n,
                "新工作连接",
                "run-1",
                300
            )
            .is_ok());
    }

    // ------------------------------------------------------------------
    // M9：[acl] 拼写错误必须报错，而不是静默失效
    // ------------------------------------------------------------------

    /// `deny_unknown_fields` 让拼错的键名当场报错。
    ///
    /// 少了它，`denny = [...]` 会被静默丢弃 —— 只配黑名单时后果是
    /// **对所有 IP 一律放行**（管理员以为封了一段，实际完全敞开），
    /// 而且零告警（`is_empty()` 判定把日志也跳过了）。
    #[test]
    fn acl_拼错的键名必须报错而不是静默失效() {
        // 拼错的 deny：必须解析失败
        let bad = r#"
denny = ["203.0.113.0/24"]
"#;
        let r: Result<AclConfig, _> = toml::from_str(bad);
        assert!(
            r.is_err(),
            "拼错的 `denny` 必须报错，否则访问控制会静默消失：{:?}",
            r.map(|c| c.deny.len())
        );

        // 拼错的 allow 同理
        let bad2 = r#"
alow = ["10.0.0.0/8"]
"#;
        assert!(toml::from_str::<AclConfig>(bad2).is_err());

        // 正确的写法照常工作
        let good = r#"
allow = ["10.0.0.0/8"]
deny = ["10.1.0.0/16"]
"#;
        let c: AclConfig = toml::from_str(good).expect("正确写法必须能解析");
        assert_eq!(c.allow.len(), 1);
        assert_eq!(c.deny.len(), 1);
    }

    /// 空 `[acl]` 段仍是合法的（不破坏"写了段但没填"的配置）。
    #[test]
    fn 空_acl_段仍然合法() {
        let c: AclConfig = toml::from_str("").expect("空表必须合法");
        assert!(c.is_empty());
    }

    // ==================================================================
    // tokenSource（官方 ValueSource）
    // ==================================================================

    #[test]
    fn tokensource_能解析官方写法() {
        let t = r#"
type = "file"
[file]
path = "/etc/frpx/token"
"#;
        let v: ValueSource = toml::from_str(t).unwrap();
        assert_eq!(v.kind, "file");
        assert_eq!(v.file.as_ref().unwrap().path, "/etc/frpx/token");
        v.validate().unwrap();

        let t2 = r#"
type = "exec"
[exec]
command = "/usr/local/bin/get-token"
args = ["--json"]
[[exec.env]]
name = "VAULT_ADDR"
value = "https://vault:8200"
"#;
        let v2: ValueSource = toml::from_str(t2).unwrap();
        assert_eq!(v2.kind, "exec");
        let e = v2.exec.as_ref().unwrap();
        assert_eq!(e.command, "/usr/local/bin/get-token");
        assert_eq!(e.args, vec!["--json"]);
        assert_eq!(e.env[0].name, "VAULT_ADDR");
        v2.validate().unwrap();
    }

    /// 各种写错的配置要在 `validate` 阶段被拒，且错误信息说清哪儿错了。
    #[test]
    fn tokensource_配置错误必须明确报出() {
        // 缺 type
        let v: ValueSource = toml::from_str("[file]\npath = \"x\"\n").unwrap();
        let e = v.validate().unwrap_err().to_string();
        assert!(e.contains("type"), "要提示缺 type：{e}");

        // type 不认识
        let v = ValueSource {
            kind: "vault".into(),
            ..Default::default()
        };
        let e = v.validate().unwrap_err().to_string();
        assert!(e.contains("vault"), "要回显用户写的类型：{e}");

        // type=file 但没写 [file]
        let v = ValueSource {
            kind: "file".into(),
            ..Default::default()
        };
        assert!(v.validate().unwrap_err().to_string().contains("file"));

        // type=file 但 path 为空
        let v = ValueSource {
            kind: "file".into(),
            file: Some(FileSource { path: "   ".into() }),
            ..Default::default()
        };
        assert!(v.validate().unwrap_err().to_string().contains("path"));

        // type=exec 但没写 command
        let v = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource::default()),
            ..Default::default()
        };
        assert!(v.validate().unwrap_err().to_string().contains("command"));

        // type=exec 的 env 形状：空 name / name 含 '=' 都要在 validate 阶段拒绝
        // （官方 ExecSource.Validate 的语义，verify 也必须报）。
        for (bad_name, needle) in [("", "不能为空"), ("A=B", "不能包含")] {
            let v = ValueSource {
                kind: "exec".into(),
                exec: Some(ExecSource {
                    command: "get-token".into(),
                    env: vec![ExecEnvVar {
                        name: bad_name.into(),
                        value: "v".into(),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let e = v.validate().unwrap_err().to_string();
            assert!(e.contains("env"), "要指出是 exec.env：{e}");
            assert!(e.contains(needle), "要说明 env 形状哪里错：{e}");
        }
    }

    /// Round 22 finding 2：启动与 `verify` 共用同一条 tokenSource 校验路径。
    /// 形状错误必须被拒；`exec` 只有显式 `--allow-unsafe TokenSourceExec` 才放行。
    #[test]
    fn tokensource_安全门只放行显式白名单() {
        let exec = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/usr/local/bin/get-token".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let no_flag: Vec<String> = Vec::new();
        let e =
            validate_token_source(&exec, &no_flag).expect_err("exec 没有 --allow-unsafe 必须被拒");
        let e = format!("{e:#}");
        assert!(e.contains("TokenSourceExec"), "要提示缺哪个特性：{e}");
        assert!(e.contains("--allow-unsafe"), "要提示怎么修：{e}");

        assert!(validate_token_source(&exec, &["OtherFeature".into()]).is_err());
        assert!(validate_token_source(&exec, &["TokenSourceExec".into()]).is_ok());
        // 官方 StringSlice 语义：逗号列表、重复项、FrpX 既有的大小写不敏感。
        assert!(validate_token_source(&exec, &["Other,TokenSourceExec".into()]).is_ok());
        assert!(validate_token_source(&exec, &["Other".into(), "TokenSourceExec".into()]).is_ok());
        assert!(validate_token_source(&exec, &["TokenSourceExec, Other".into()]).is_ok());
        assert!(validate_token_source(&exec, &["tokensourceexec".into()]).is_ok());

        // file 不需要安全门。
        let file = ValueSource {
            kind: "file".into(),
            file: Some(FileSource {
                path: "/etc/frpx/token".into(),
            }),
            ..Default::default()
        };
        assert!(validate_token_source(&file, &no_flag).is_ok());

        // 形状错误：无论有没有 allow-unsafe 都要报 auth.tokenSource 配置有误。
        let allowed = vec!["TokenSourceExec".to_string()];
        for bad in [
            ValueSource {
                kind: "env".into(),
                ..Default::default()
            },
            ValueSource::default(),
            ValueSource {
                kind: "file".into(),
                file: Some(FileSource { path: "  ".into() }),
                ..Default::default()
            },
            ValueSource {
                kind: "exec".into(),
                exec: Some(ExecSource::default()),
                ..Default::default()
            },
        ] {
            for allowed in [no_flag.as_slice(), allowed.as_slice()] {
                let e = format!("{:#}", validate_token_source(&bad, allowed).unwrap_err());
                assert!(e.contains("auth.tokenSource"), "错误要指出配置段：{e}");
                assert!(e.contains("配置有误"), "错误要说明是配置有误：{e}");
            }
        }
    }

    /// Round 23：`auth.oidc.tokenSource` 的互斥与 `TokenSourceExec` 安全门。
    ///
    /// 官方 `validateOIDCConfig` 与 `validateAuthTokenSource` 是两套独立校验；
    /// 共用 `validate_token_source` 这条路径能同时覆盖 verify 与启动。
    #[test]
    fn oidc_tokensource_互斥与安全门() {
        let mut oidc = ClientOidcConfig::default();
        assert!(validate_oidc_token_source(&oidc, &[]).is_ok());

        oidc.token_source = Some(ValueSource {
            kind: "file".into(),
            file: Some(FileSource {
                path: "/etc/frpx/oidc-token".into(),
            }),
            ..Default::default()
        });
        assert!(validate_oidc_token_source(&oidc, &[]).is_ok());

        // 与 auth.oidc 的其它字段互斥。
        oidc.client_id = "client-id".into();
        let e = validate_oidc_token_source(&oidc, &[]).unwrap_err();
        assert!(e.to_string().contains("cannot specify both"), "{e:#}");
        oidc.client_id.clear();

        // 形状错误要指出 auth.oidc.tokenSource 段。
        oidc.token_source = Some(ValueSource {
            kind: "env".into(),
            ..Default::default()
        });
        let e = format!("{:#}", validate_oidc_token_source(&oidc, &[]).unwrap_err());
        assert!(e.contains("auth.oidc.tokenSource"), "{e}");

        // exec 同样要求 --allow-unsafe TokenSourceExec。
        oidc.token_source = Some(ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/usr/local/bin/get-oidc-token".into(),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(validate_oidc_token_source(&oidc, &[]).is_err());
        assert!(validate_oidc_token_source(&oidc, &["TokenSourceExec".into()]).is_ok());

        // ClientAuthConfig 的统一入口必须连带校验 OIDC tokenSource。
        let auth = ClientAuthConfig {
            oidc: oidc.clone(),
            ..Default::default()
        };
        assert!(auth.validate_token_source(&[]).is_err());
        assert!(auth
            .validate_token_source(&["TokenSourceExec".into()])
            .is_ok());
    }

    #[test]
    fn allow_unsafe_匹配可重复和逗号列表() {
        assert!(!allow_unsafe_feature_enabled(&[], "TokenSourceExec"));
        assert!(!allow_unsafe_feature_enabled(
            &["Other".to_string()],
            "TokenSourceExec"
        ));
        assert!(allow_unsafe_feature_enabled(
            &["Other,TokenSourceExec".to_string()],
            "TokenSourceExec"
        ));
        assert!(allow_unsafe_feature_enabled(
            &["Other".to_string(), " TokenSourceExec ".to_string()],
            "TokenSourceExec"
        ));
    }

    /// file 类型：要去掉首尾空白（文件末尾常有换行，不 trim 就对不上）。
    #[test]
    fn tokensource_file_会去掉首尾空白() {
        let d = std::env::temp_dir().join(format!("frpx-ts-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("token.txt");
        // 故意带前后空白与换行
        std::fs::write(&p, "  s3cret-token\n\n").unwrap();

        let v = ValueSource {
            kind: "file".into(),
            file: Some(FileSource {
                path: p.to_string_lossy().into_owned(),
            }),
            ..Default::default()
        };
        assert_eq!(v.resolve().unwrap(), "s3cret-token");

        // 空文件要报错，不能返回空 token（那等于把认证关了）
        std::fs::write(&p, "  \n\t\n").unwrap();
        let e = v.resolve().unwrap_err().to_string();
        assert!(e.contains("空"), "空文件必须明确报错：{e}");

        // 文件不存在也要报错
        std::fs::remove_file(&p).unwrap();
        assert!(v.resolve().is_err());

        let _ = std::fs::remove_dir_all(&d);
    }

    /// exec 类型：取 stdout 并 trim；非 0 退出码要报错。
    #[cfg(unix)]
    #[test]
    fn tokensource_exec_取_stdout() {
        let v = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/bin/sh".into(),
                args: vec!["-c".into(), "printf '  from-exec \\n'".into()],
                env: Vec::new(),
            }),
            ..Default::default()
        };
        assert_eq!(v.resolve().unwrap(), "from-exec");

        // 非 0 退出码
        let bad = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/bin/sh".into(),
                args: vec!["-c".into(), "echo boom >&2; exit 3".into()],
                env: Vec::new(),
            }),
            ..Default::default()
        };
        let e = bad.resolve().unwrap_err().to_string();
        assert!(e.contains("退出码"), "要报退出码非 0：{e}");

        // 命令不存在
        let missing = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/nonexistent/frpx-no-such-cmd".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(missing.resolve().is_err());
    }

    /// exec 的环境变量要真的传给子进程。
    #[cfg(unix)]
    #[test]
    fn tokensource_exec_传环境变量() {
        let v = ValueSource {
            kind: "exec".into(),
            exec: Some(ExecSource {
                command: "/bin/sh".into(),
                args: vec!["-c".into(), "printf '%s' \"$FRPX_TEST_TOKEN\"".into()],
                env: vec![ExecEnvVar {
                    name: "FRPX_TEST_TOKEN".into(),
                    value: "env-token-xyz".into(),
                }],
            }),
            ..Default::default()
        };
        assert_eq!(v.resolve().unwrap(), "env-token-xyz");
    }

    // ==================================================================
    // Round 24 config-auth finding 1：tokenSource exec 必须并发排空 stdout/stderr
    // ==================================================================

    #[cfg(any(windows, unix))]
    mod exec_pipe_regression {
        use super::*;
        use std::path::{Path, PathBuf};
        use std::time::{Duration, Instant};

        /// 单个管道里塞的填充字节数：256 KiB 远大于 Windows 匿名管道（几 KiB）
        /// 与 Unix pipe（通常 64 KiB）的缓冲区，足以让旧实现死锁。
        const PIPE_PAD_BYTES: usize = 256 * 1024;

        /// 回归用的临时目录（Drop 清理）；每个测试独立，并行不互踩。
        struct ExecTempDir(PathBuf);

        impl ExecTempDir {
            fn new(tag: &str) -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let dir = std::env::temp_dir()
                    .join(format!("frpx-ts-exec-{tag}-{}-{nanos}", std::process::id()));
                std::fs::create_dir_all(&dir).expect("创建 tokenSource 测试目录");
                Self(dir)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for ExecTempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn exec_source(command: String, args: Vec<String>) -> ValueSource {
            ValueSource {
                kind: "exec".into(),
                exec: Some(ExecSource {
                    command,
                    args,
                    env: Vec::new(),
                }),
                ..Default::default()
            }
        }

        /// 写一个约 256 KiB 的填充文件到临时目录，返回路径。
        fn write_pad_file(dir: &Path) -> PathBuf {
            let path = dir.join("pad.txt");
            let line = format!("{}\n", "A".repeat(64));
            std::fs::write(&path, line.repeat(PIPE_PAD_BYTES / 65 + 1)).unwrap();
            path
        }

        #[cfg(windows)]
        fn exec_script(dir: &Path, name: &str, body: &str) -> (String, Vec<String>) {
            let script = dir.join(format!("{name}.cmd"));
            std::fs::write(&script, format!("@echo off\r\n{body}\r\n")).unwrap();
            (
                "cmd.exe".to_string(),
                vec!["/c".to_string(), script.to_string_lossy().into_owned()],
            )
        }

        #[cfg(unix)]
        fn exec_script(dir: &Path, name: &str, body: &str) -> (String, Vec<String>) {
            let script = dir.join(format!("{name}.sh"));
            std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
            (
                "/bin/sh".to_string(),
                vec![script.to_string_lossy().into_owned()],
            )
        }

        #[cfg(windows)]
        fn pad_to_stdout(pad: &Path) -> String {
            format!("type \"{}\"", pad.display())
        }

        #[cfg(unix)]
        fn pad_to_stdout(pad: &Path) -> String {
            format!("cat \"{}\"", pad.display())
        }

        #[cfg(windows)]
        fn pad_to_stderr(pad: &Path) -> String {
            format!("type \"{}\" 1>&2", pad.display())
        }

        #[cfg(unix)]
        fn pad_to_stderr(pad: &Path) -> String {
            format!("cat \"{}\" >&2", pad.display())
        }

        #[cfg(windows)]
        fn exit_with_code(code: u32) -> String {
            format!("exit /b {code}")
        }

        #[cfg(unix)]
        fn exit_with_code(code: u32) -> String {
            format!("exit {code}")
        }

        /// 一个保证活过 10 秒、能被直接 kill 的子进程（不套 shell，避免留下
        /// 还握着管道写端的孙进程干扰计时）。
        #[cfg(windows)]
        fn sleeper_command() -> (String, Vec<String>) {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let ping = PathBuf::from(root).join("System32").join("ping.exe");
            (
                ping.to_string_lossy().into_owned(),
                vec!["-n".into(), "30".into(), "127.0.0.1".into()],
            )
        }

        #[cfg(unix)]
        fn sleeper_command() -> (String, Vec<String>) {
            ("sleep".to_string(), vec!["30".to_string()])
        }

        /// Round 24 config-auth finding 1 原始复现：stdout 是 token，stderr 写满
        /// 256 KiB。修复前没人读 stderr，子进程卡在 `write` 上直到 10 秒超时。
        #[test]
        fn tokensource_exec_大_stderr_不会卡死() {
            let d = ExecTempDir::new("large-stderr");
            let pad = write_pad_file(d.path());
            let (command, args) = exec_script(
                d.path(),
                "large_stderr",
                &format!("echo needle-token\n{}", pad_to_stderr(&pad)),
            );
            let started = Instant::now();
            let token = exec_source(command, args)
                .resolve()
                .expect("stderr 写满管道时 exec tokenSource 仍应成功");
            let elapsed = started.elapsed();
            assert_eq!(token, "needle-token");
            assert!(
                elapsed < Duration::from_secs(5),
                "大 stderr 不应再等到 10 秒超时：{elapsed:?}"
            );
        }

        /// 大 stdout：token 在 256 KiB 填充之后，必须完整排空后才能 trim 出 token。
        #[test]
        fn tokensource_exec_大_stdout_不会卡死() {
            let d = ExecTempDir::new("large-stdout");
            let pad = write_pad_file(d.path());
            let (command, args) = exec_script(
                d.path(),
                "large_stdout",
                &format!("{}\necho needle-token", pad_to_stdout(&pad)),
            );
            let started = Instant::now();
            let token = exec_source(command, args)
                .resolve()
                .expect("stdout 写满管道时 exec tokenSource 仍应成功");
            let elapsed = started.elapsed();
            assert!(
                token.len() > PIPE_PAD_BYTES,
                "stdout 的填充不能被截断：{}",
                token.len()
            );
            assert!(token.ends_with("needle-token"), "尾部 token 必须保留");
            assert!(
                elapsed < Duration::from_secs(5),
                "大 stdout 不应再等到 10 秒超时：{elapsed:?}"
            );
        }

        /// stdout 与 stderr 同时写满：两个读线程都必须并发排空，先写 stdout 再写
        /// stderr 的串行读法仍会死锁。
        #[test]
        fn tokensource_exec_stdout_stderr_同时写满也能排空() {
            let d = ExecTempDir::new("both-pipes");
            let pad = write_pad_file(d.path());
            let (command, args) = exec_script(
                d.path(),
                "both_pipes",
                &format!(
                    "echo needle-token\n{}\n{}",
                    pad_to_stdout(&pad),
                    pad_to_stderr(&pad)
                ),
            );
            let started = Instant::now();
            let token = exec_source(command, args)
                .resolve()
                .expect("stdout/stderr 同时写满时 exec tokenSource 仍应成功");
            let elapsed = started.elapsed();
            assert!(
                token.starts_with("needle-token"),
                "stdout 头部 token 必须保留"
            );
            assert!(token.len() > PIPE_PAD_BYTES, "stdout 的填充不能被截断");
            assert!(
                elapsed < Duration::from_secs(5),
                "双管道写满不应再等到 10 秒超时：{elapsed:?}"
            );
        }

        /// 非 0 退出 + 大 stderr：仍按原错误文案报退出码，stderr 只截断前 300 字符，
        /// 且不能因为 stderr 没排空而先触发超时。
        #[test]
        fn tokensource_exec_大_stderr_非零退出保留退出码与截断尾部() {
            let d = ExecTempDir::new("large-stderr-fail");
            let pad = write_pad_file(d.path());
            let (command, args) = exec_script(
                d.path(),
                "large_stderr_fail",
                &format!(
                    "echo boom-detail 1>&2\n{}\n{}",
                    pad_to_stderr(&pad),
                    exit_with_code(7)
                ),
            );
            let started = Instant::now();
            let err = format!("{:#}", exec_source(command, args).resolve().unwrap_err());
            let elapsed = started.elapsed();
            assert!(err.contains("退出码非 0"), "{err}");
            assert!(
                err.contains("boom-detail"),
                "stderr 内容应进入错误文案：{err}"
            );
            assert!(!err.contains("超过"), "大 stderr 不应走到超时：{err}");
            let brief = err.rsplit_once('：').map(|(_, tail)| tail).unwrap_or("");
            assert!(
                brief.starts_with("boom-detail"),
                "应保留 stderr 开头：{brief:?}"
            );
            assert!(
                brief.chars().count() <= 300,
                "stderr 只截断前 300 字符，实际 {}",
                brief.chars().count()
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "非 0 退出不应再等到 10 秒超时：{elapsed:?}"
            );
        }

        /// 大 stderr 但 stdout 为空：必须先排空 stderr 拿到退出，再报原来的
        /// “没有输出任何内容”错误（而不是 10 秒超时）。
        #[test]
        fn tokensource_exec_大_stderr_空_stdout_保留原错误() {
            let d = ExecTempDir::new("large-stderr-empty");
            let pad = write_pad_file(d.path());
            let (command, args) = exec_script(
                d.path(),
                "large_stderr_empty",
                &format!("{}\n{}", pad_to_stderr(&pad), exit_with_code(0)),
            );
            let started = Instant::now();
            let err = exec_source(command, args)
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(err.contains("没有输出任何内容"), "{err}");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "大 stderr 不应再等到 10 秒超时"
            );
        }

        /// 超时必须仍然生效：到点 kill、及时返回，并保留原错误文案。
        /// 用可注入的短超时验证 kill 路径，避免单测为每个用例等 10 秒。
        #[test]
        fn tokensource_exec_超时仍会_kill_并保留原错误文案() {
            let (command, args) = sleeper_command();
            let source = exec_source(command, args);
            let exec = source.exec.as_ref().expect("exec 段");
            let started = Instant::now();
            let err = source
                .run_exec_with_timeout(exec, Duration::from_millis(300))
                .expect_err("睡 30 秒的 helper 必须在 300ms 超时");
            let elapsed = started.elapsed();
            let err = err.to_string();
            assert!(err.contains("tokenSource 命令"), "{err}");
            assert!(err.contains("超过"), "{err}");
            assert!(err.contains("已强制终止"), "{err}");
            assert!(
                elapsed >= Duration::from_millis(250),
                "不能提前报超时：{elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(6),
                "超时后必须 kill 并及时返回：{elapsed:?}"
            );
        }

        /// 默认超时就是 10 秒：真实等满 10 秒后 kill，错误文案与修复前逐字一致。
        #[test]
        fn tokensource_exec_默认十秒超时并强制终止() {
            assert_eq!(EXEC_TIMEOUT, Duration::from_secs(10));
            let (command, args) = sleeper_command();
            let source = exec_source(command, args);
            let started = Instant::now();
            let err = source
                .resolve()
                .expect_err("睡 30 秒的 helper 必须 10 秒超时");
            let elapsed = started.elapsed();
            assert!(
                err.to_string().contains("超过 10 秒未结束，已强制终止"),
                "{err}"
            );
            assert!(
                elapsed >= Duration::from_secs(9),
                "10 秒超时不能被提前触发：{elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(15),
                "10 秒超时后必须及时返回：{elapsed:?}"
            );
        }

        /// 一次性语义：每次 `resolve()` 恰好执行一次命令（不重试、不缓存），
        /// 失败也只执行一次。
        #[test]
        fn tokensource_exec_每次_resolve_只执行一次且失败不重试() {
            let d = ExecTempDir::new("one-shot");
            let counter = d.path().join("count.txt");
            let (command, args) = exec_script(
                d.path(),
                "one_shot",
                &format!("echo x>>\"{}\"\necho one-shot-token", counter.display()),
            );
            let source = exec_source(command, args);
            assert_eq!(source.resolve().unwrap(), "one-shot-token");
            assert_eq!(source.resolve().unwrap(), "one-shot-token");
            let lines = std::fs::read_to_string(&counter).unwrap().lines().count();
            assert_eq!(lines, 2, "每次 resolve 恰好执行一次命令，不能缓存或重试");

            let fail_counter = d.path().join("fail-count.txt");
            let (command, args) = exec_script(
                d.path(),
                "one_shot_fail",
                &format!(
                    "echo x>>\"{}\"\necho boom 1>&2\n{}",
                    fail_counter.display(),
                    exit_with_code(5)
                ),
            );
            let err = exec_source(command, args)
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(err.contains("退出码非 0"), "{err}");
            let lines = std::fs::read_to_string(&fail_counter)
                .unwrap()
                .lines()
                .count();
            assert_eq!(lines, 1, "失败后不得重试：一次 resolve 只执行一次命令");
        }

        /// 启动失败仍报原错误文案。
        #[test]
        fn tokensource_exec_启动失败保留原错误文案() {
            let missing = "/nonexistent/frpx-no-such-token-source-command";
            let err = exec_source(missing.into(), Vec::new())
                .resolve()
                .unwrap_err()
                .to_string();
            assert!(err.contains("启动失败"), "{err}");
            assert!(err.contains(missing), "{err}");
        }
    }

    /// 安全：`ValueSource` 的 Debug 输出**不能**包含 token 本身。
    ///
    /// 它只含配置（路径 / 命令名），不含取到的值 —— 但这条测试是防止
    /// 以后有人把"解析结果"缓存进结构体里又让它进日志。
    #[test]
    fn tokensource_debug_不含取值() {
        let v = ValueSource {
            kind: "file".into(),
            file: Some(FileSource {
                path: "/etc/frpx/token".into(),
            }),
            ..Default::default()
        };
        let s = format!("{v:?}");
        assert!(s.contains("/etc/frpx/token"), "路径可以出现：{s}");
        assert!(s.contains("file"), "类型可以出现：{s}");
    }

    /// Round 20：错误文案里的长代理名只截断给人看的部分；短名必须逐字不变
    ///（普通代理的错误文案要与官方 `new proxy [<name>] error` 一致），
    /// 多字节 UTF-8 不能截在字符中间。
    #[test]
    fn error_display_name_only_truncates_long_names_on_char_boundary() {
        assert_eq!(error_display_name("alice.web"), "alice.web");
        assert_eq!(error_display_name(""), "");

        let long = "a".repeat(60_000);
        let shown = error_display_name(&long);
        assert!(shown.ends_with('…'), "超长名应带省略号：{shown:?}");
        assert!(shown.len() < long.len());
        assert!(shown.len() <= 96 + '…'.len_utf8());

        // 96 不是 3 的倍数：必须回退到字符边界，不能切出非法 UTF-8。
        let cjk = "中".repeat(60);
        let shown = error_display_name(&cjk);
        assert!(shown.ends_with('…'));
        assert!(std::str::from_utf8(shown.as_bytes()).is_ok());
        assert!(cjk.starts_with(shown.trim_end_matches('…')));
    }

    /// Round 21 x25/x44：空 `sub` 的 OIDC token 不能拿客户端自报的
    /// `Login.user` 当授权身份；`Login.user` 也必须被覆盖成已验证的 `sub`
    /// （空串同样覆盖），这样后续 `allowUsers` / `{user}.` 命名空间看到的
    /// 也是已验身份，而不是自报值。
    #[test]
    fn oidc_空_sub_不回退到客户端自报_user() {
        // OIDC + 空 sub：授权身份与 Login.user 都是空。客户端自报的 "admin"
        // 不能出现在任何一个返回值里。
        assert_eq!(
            resolve_login_identity(AuthMethod::Oidc, "", "admin"),
            ("", ""),
            "空 sub 的 OIDC 登录只能以空身份授权，Login.user 也必须清空"
        );
        // OIDC + 非空 sub：subject 覆盖 login.user（原有行为）。
        assert_eq!(
            resolve_login_identity(AuthMethod::Oidc, "alice", "admin"),
            ("alice", "alice")
        );
        // token 模式：官方语义，沿用 Login.user（subject 恒为空）。
        assert_eq!(
            resolve_login_identity(AuthMethod::Token, "", "admin"),
            ("admin", "admin")
        );
        // token 模式空 user 仍为空，不能被误当成 OIDC 的空 subject 处理。
        assert_eq!(resolve_login_identity(AuthMethod::Token, "", ""), ("", ""));
    }

    /// Round 22：空 `sub` 是已验证身份。`allowUsers` 必须与官方 frp 及
    /// RBAC 的 `"*"` 语义一致：`["*"]` 放行空访客；具名白名单（如 `"bob"`）
    /// 仍需非空精确匹配；`allow_users` 为空时只允许与 provider 同一 user
    /// （双方都为空是默认场景）。
    #[test]
    fn allow_users_对空身份与官方语义一致() {
        // 官方 server/visitor/visitor.go:
        //   slices.Contains(allowUsers, visitorUser) || slices.Contains(allowUsers, "*")
        let wildcard = vec!["*".to_string()];
        assert!(
            allow_users_permits(&wildcard, "alice", ""),
            "allow_users=[\"*\"] 必须放行 OIDC 空 sub 访客（官方与 RBAC 都接受空身份）"
        );
        assert!(allow_users_permits(&wildcard, "", ""));
        assert!(allow_users_permits(&wildcard, "alice", "bob"));

        // 具名白名单：空串匹配不到 "bob"，必须有非空且精确相等的 subject。
        let named = vec!["bob".to_string(), "carol".to_string()];
        assert!(
            !allow_users_permits(&named, "bob", ""),
            "具名 allow_users 不能凭空匹配空身份"
        );
        assert!(allow_users_permits(&named, "alice", "bob"));
        assert!(!allow_users_permits(&named, "alice", "dave"));

        // allow_users 为空：官方补成 [provider.User]，空 provider 与空访客放行。
        let empty: Vec<String> = Vec::new();
        assert!(allow_users_permits(&empty, "", ""), "双方都空是默认场景");
        assert!(!allow_users_permits(&empty, "bob", ""));
        assert!(allow_users_permits(&empty, "bob", "bob"));
        assert!(!allow_users_permits(&empty, "bob", "alice"));

        // 显式写了 "" 条目 = 管理员明确允许空身份（官方 slices.Contains 同样匹配）。
        let explicit_empty = vec![String::new(), "bob".to_string()];
        assert!(allow_users_permits(&explicit_empty, "alice", ""));
        assert!(allow_users_permits(&explicit_empty, "alice", "bob"));
    }
}
