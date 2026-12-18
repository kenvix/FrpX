//! Round 25：CLI `-t/--token` 与热重载的回归。
//!
//! `main.rs::apply_server_cli_flags` 启动时会把 CLI token **同时**写入
//! `token` 与 `auth.token`；`hot_reload` 的 watcher 之后每次
//! `ServerConfig::load` 得到的却是文件原始配置（通常两处都没有 token，或
//! 只有被 CLI 覆盖的旧值）。旧实现直接拿运行期字段与文件原始字段逐项比较，
//! 于是 `hot_reload = true` + `-t` 时，配置文件一字未改也会每次报告
//! `token`（无 tokenSource 时还连带 `auth`）需重启。
//!
//! 这里只经公开 API `reload::apply_dynamic` 锁住行为：
//! * CLI 覆盖 + 文件未改（无 token / 有被覆盖的 token / 有 tokenSource）→
//!   `fields` 为空，不得报 token/auth；
//! * CLI 生效时 auth 其它字段 / tokenSource 真变 → 仍报 `auth`；
//! * 无 CLI 时静态 token 真变、以及有效 token 跨字段迁移 → 分别报 / 不报。
//!
//! live 快照按启动后的实际形状构造（CLI token 同时落在 `token` 与
//! `auth.token`）；`reload_once` 的逐次快照演进由 `server/src/reload.rs`
//! 的单元测试覆盖。

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use nfrp_common::config::ServerConfig;
use nfrp_server::dashboard::DashboardAuth;
use nfrp_server::reload::apply_dynamic;

const CLI_TOKEN: &str = "s3cret-cli-token";
const FILE_TOKEN: &str = "s3cret-file-token";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-reload-cli-token-it-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn write(&self, name: &str, body: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, body).expect("写测试配置");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn empty_auth() -> DashboardAuth {
    Arc::new(RwLock::new(None))
}

/// 模拟 CLI `-t/--token` 启动覆盖：同一个值同时写进两处，并置上
/// `token_from_cli` 标记（`main.rs::apply_server_cli_flags` 的实际形状）。
fn with_cli_token(raw: &ServerConfig, token: &str) -> ServerConfig {
    let mut live = raw.clone();
    live.token = token.into();
    live.auth.token = token.into();
    live.token_from_cli = true;
    live
}

fn base(log_level: &str) -> String {
    format!("bind_port = 7000\nhot_reload = true\nlog_level = {log_level:?}\n")
}

/// 只有 CLI `--token`、文件里没有 token：未改文件与只改 `log_level` 都不得
/// 捎带 `token` / `auth` 需重启。
#[test]
fn cli_token_with_tokenless_config_is_clean_after_reload() {
    let dir = TempDir::new("tokenless");
    let cfg_path = dir.write("server.toml", &base("info"));

    let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
    assert!(
        raw.token.is_empty() && raw.auth.token.is_empty() && raw.auth.token_source.is_none(),
        "文件里没有任何 token，live 的 token 只能来自 CLI"
    );
    let live = with_cli_token(&raw, CLI_TOKEN);
    assert_eq!(live.token, CLI_TOKEN);
    assert_eq!(live.auth.token, CLI_TOKEN);
    let auth = empty_auth();

    // ① 文件一字未改：旧实现固定返回 ["token", "auth"]（无 tokenSource 时）。
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "CLI -t 覆盖下未改配置不得报告 token/auth 需重启：{:?}",
        pending.fields
    );
    assert!(pending.applied.is_empty());

    // ② 只改 log_level：旧实现返回 ["log_level", "token", "auth"]。
    let cfg_path = dir.write("server.toml", &base("debug"));
    let raw2 = ServerConfig::load(&cfg_path).expect("加载改过 log_level 的配置");
    assert_eq!(raw2.log_level, "debug");
    let pending = apply_dynamic(&live, &raw2, None, &auth);
    assert_eq!(
        pending.fields,
        vec!["log_level"],
        "只改 log_level 时不得多报 token/auth"
    );
    assert!(pending.applied.is_empty());
}

/// 文件里有 token（顶层 / `[auth]` / 两处都写 / tokenSource），但都被 CLI
/// `-t` 覆盖；文件未改时同样不得报告 token/auth。
#[test]
fn cli_token_with_unchanged_file_tokens_is_clean() {
    let dir = TempDir::new("overridden-file-tokens");
    let auth = empty_auth();

    // ① 顶层 token。
    let cfg_path = dir.write(
        "top.toml",
        &format!("{}token = {FILE_TOKEN:?}\n", base("info")),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载顶层 token 配置");
    assert_eq!(raw.token, FILE_TOKEN);
    let live = with_cli_token(&raw, CLI_TOKEN);
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "CLI 覆盖文件顶层 token 时不得误报：{:?}",
        pending.fields
    );

    // ② [auth] token（有效 token 来源）。
    let cfg_path = dir.write(
        "auth.toml",
        &format!("{}[auth]\ntoken = {FILE_TOKEN:?}\n", base("info")),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载 [auth] token 配置");
    assert_eq!(raw.auth.token, FILE_TOKEN);
    assert_eq!(
        raw.token, FILE_TOKEN,
        "hoist 会把 [auth] token 同时放到顶层（CLI 覆盖下两处都被改成 CLI 值）"
    );
    assert!(!raw.token_from_cli);
    let live = with_cli_token(&raw, CLI_TOKEN);
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "CLI 覆盖文件 [auth] token 时不得误报：{:?}",
        pending.fields
    );

    // ③ 文件两处写相同 token。
    let cfg_path = dir.write(
        "both.toml",
        &format!(
            "{}token = {FILE_TOKEN:?}\n[auth]\ntoken = {FILE_TOKEN:?}\n",
            base("info")
        ),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载两处 token 配置");
    assert_eq!(raw.token, FILE_TOKEN);
    assert_eq!(raw.auth.token, FILE_TOKEN);
    let live = with_cli_token(&raw, CLI_TOKEN);
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "CLI 覆盖文件两处 token 时不得误报：{:?}",
        pending.fields
    );

    // ④ tokenSource：文件未改时 tokenSource 相同；CLI 覆盖下也不得报。
    let token_file = dir.0.join("token.txt");
    std::fs::write(&token_file, format!("{FILE_TOKEN}\n")).expect("写 token 文件");
    let token_path = token_file.to_string_lossy().replace('\\', "/");
    let cfg_path = dir.write(
        "source.toml",
        &format!(
            "{}[auth.tokenSource]\ntype = \"file\"\n[auth.tokenSource.file]\npath = {token_path:?}\n",
            base("info")
        ),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载 tokenSource 配置");
    assert!(raw.auth.token_source.is_some());
    let live = with_cli_token(&raw, CLI_TOKEN);
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "CLI 覆盖 tokenSource 时未改配置不得误报：{:?}",
        pending.fields
    );
}

/// CLI `-t` 生效时，auth 其它字段 / tokenSource 真变了仍必须报 `auth`。
#[test]
fn real_auth_changes_with_cli_token_still_report() {
    let dir = TempDir::new("real-auth-change");
    let cfg_path = dir.write("server.toml", &base("info"));
    let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
    let live = with_cli_token(&raw, CLI_TOKEN);
    let auth = empty_auth();

    // ① auth.additionalScopes 真变 → auth。
    let mut scopes = raw.clone();
    scopes.auth.additional_scopes.push("HeartBeats".into());
    assert_eq!(
        apply_dynamic(&live, &scopes, None, &auth).fields,
        vec!["auth"],
        "CLI 生效时 additionalScopes 变化仍须报告 auth"
    );

    // ② 新增 tokenSource → auth。
    let mut with_source = raw.clone();
    with_source.auth.token_source = Some(nfrp_common::security::ValueSource {
        kind: "file".into(),
        file: Some(nfrp_common::security::FileSource {
            path: "/tmp/nfrp-cli-token".into(),
        }),
        exec: None,
    });
    assert_eq!(
        apply_dynamic(&live, &with_source, None, &auth).fields,
        vec!["auth"],
        "CLI 生效时新增 tokenSource 仍须报告 auth"
    );

    // ③ auth.method 真变 → auth。
    let mut oidc = raw.clone();
    oidc.auth.method = nfrp_common::security::AuthMethod::Oidc;
    assert_eq!(
        apply_dynamic(&live, &oidc, None, &auth).fields,
        vec!["auth"],
        "CLI 生效时 auth.method 变化仍须报告 auth"
    );
}

/// 没有 CLI 覆盖时：静态 token 真变仍报告；同一有效 token 只是换字段写法
/// 不再误报；`[auth].token` 优先于顶层 `token`。
#[test]
fn token_changes_without_cli_token_are_compared_by_effective_value() {
    let dir = TempDir::new("no-cli");
    let auth = empty_auth();
    let cfg_path = dir.write(
        "top.toml",
        &format!("{}token = {FILE_TOKEN:?}\n", base("info")),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载顶层 token 配置");

    // 未改文件：不报。
    assert!(
        apply_dynamic(&raw, &raw, None, &auth).fields.is_empty(),
        "未改文件不应报告任何字段"
    );

    // 顶层 token 真变 → token。
    let mut changed = raw.clone();
    changed.token = "another-file-token".into();
    assert_eq!(
        apply_dynamic(&raw, &changed, None, &auth).fields,
        vec!["token"],
        "无 CLI 时顶层 token 真变仍须报告 token"
    );

    // 同一有效 token 从顶层挪到 [auth] token → 运行期 token 未变，不报。
    let mut moved = raw.clone();
    moved.token.clear();
    moved.auth.token = FILE_TOKEN.into();
    assert!(
        apply_dynamic(&raw, &moved, None, &auth).fields.is_empty(),
        "有效 token 跨字段迁移且值不变不应报重启：{:?}",
        apply_dynamic(&raw, &moved, None, &auth).fields
    );

    // [auth] token 真变 → auth。
    let mut auth_changed = moved.clone();
    auth_changed.auth.token = "another-auth-token".into();
    assert_eq!(
        apply_dynamic(&moved, &auth_changed, None, &auth).fields,
        vec!["auth"],
        "无 CLI 时 [auth] token 真变仍须报告 auth"
    );
}

/// 官方 `[auth] token` 写法经 `ServerConfig::load` 后会同时写进顶层 token
/// 与 `auth.token`；没有 CLI 标记时仍按有效 token 比较，真变必须照报。
#[test]
fn auth_style_token_change_without_cli_is_still_reported() {
    let dir = TempDir::new("auth-style-change");
    let auth = empty_auth();
    let cfg_path = dir.write(
        "server.toml",
        &format!("{}[auth]\ntoken = {FILE_TOKEN:?}\n", base("info")),
    );
    let raw = ServerConfig::load(&cfg_path).expect("加载 [auth] token 配置");
    assert_eq!(raw.auth.token, FILE_TOKEN);
    assert_eq!(
        raw.token, FILE_TOKEN,
        "hoist 会把 [auth] token 同时放到顶层 token（与 CLI 覆盖形状相同）"
    );
    assert!(!raw.token_from_cli, "文件加载的配置不是 CLI 覆盖");
    assert!(
        apply_dynamic(&raw, &raw, None, &auth).fields.is_empty(),
        "未改文件不应报告任何字段"
    );

    let cfg_path = dir.write(
        "server.toml",
        &format!("{}[auth]\ntoken = \"new-auth-style-token\"\n", base("info")),
    );
    let changed = ServerConfig::load(&cfg_path).expect("加载改过 token 的配置");
    assert!(!changed.token_from_cli);
    assert_eq!(
        apply_dynamic(&raw, &changed, None, &auth).fields,
        vec!["token", "auth"],
        "无 CLI 标记时 [auth] token 真变必须照报 token/auth"
    );

    // 有 CLI 标记时同一文件 token 变化被 CLI 覆盖，token 值按固定处理。
    let live = with_cli_token(&raw, CLI_TOKEN);
    assert!(
        apply_dynamic(&live, &changed, None, &auth)
            .fields
            .is_empty(),
        "CLI 覆盖下文件 token 变化不应报告 token/auth：{:?}",
        apply_dynamic(&live, &changed, None, &auth).fields
    );
}
