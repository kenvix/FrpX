//! Round 24 finding 2：`auth.tokenSource` 存在时的热重载判定回归。
//!
//! 启动时 `main.rs` 把 `auth.tokenSource` 解析进 `auth.token` 并清空顶层
//! `token`；`watch` 之后每次 `ServerConfig::load` 读到的却是原始配置
//! （`auth.token` 为空）。旧实现直接比较整段 auth，于是任何一次重载
//! （甚至未改文件）都会报 `auth` 需重启，且因 auth 不吸收进 live 而永久误报。
//!
//! 这里只经公开 API `reload::apply_dynamic` 锁住行为：
//! * tokenSource 未变 → 不报 auth（未改文件 fields 为空；只改 log_level 只报
//!   log_level，接了 reload handle 时是干净的「配置已热重载」）；
//! * tokenSource 真变 / auth 其它字段真变 / 无 tokenSource 时 token 真变 →
//!   仍报告 auth 需重启。
//!
//! live 快照按启动后的实际形状构造（解析值在 `auth.token`，顶层 `token` 为
//! 空）；`reload_once` 的逐次快照演进由 `server/src/reload.rs` 的单元测试覆盖。

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use nfrp_common::config::ServerConfig;
use nfrp_server::dashboard::DashboardAuth;
use nfrp_server::reload::apply_dynamic;

const TOKEN_ONE: &str = "s3cret-token-one";
const TOKEN_TWO: &str = "s3cret-token-two";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-reload-token-source-it-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn write_token(&self, name: &str, value: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, format!("{value}\n")).expect("写 token 文件");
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

/// 写一份启用 `hot_reload` + `auth.tokenSource`(file) 的配置。
fn write_config(dir: &Path, name: &str, token_path: &Path, log_level: &str) -> PathBuf {
    let path = dir.join(name);
    let token_path = token_path.to_string_lossy().replace('\\', "/");
    let text = format!(
        concat!(
            "bind_port = 7000\n",
            "hot_reload = true\n",
            "log_level = {log_level:?}\n",
            "[auth.tokenSource]\n",
            "type = \"file\"\n",
            "[auth.tokenSource.file]\n",
            "path = {token_path:?}\n",
        ),
        log_level = log_level,
        token_path = token_path,
    );
    std::fs::write(&path, text).expect("写测试配置");
    path
}

/// 模拟 `main.rs` 的启动解析：tokenSource 的值写进 `auth.token`、清空顶层
/// `token`。（live 快照必须按这个形状构造，才是真实运行期状态。）
fn resolved_like_startup(raw: &ServerConfig) -> ServerConfig {
    let mut live = raw.clone();
    let resolved = live
        .auth
        .token_source
        .as_ref()
        .expect("配置应含 auth.tokenSource")
        .resolve()
        .expect("tokenSource 应可解析");
    live.auth.token = resolved;
    live.token.clear();
    live
}

/// 未改文件与只改 `log_level`：不能再捎带一个假的 `auth` 需重启。
#[test]
fn token_source_unchanged_does_not_report_auth_restart() {
    let dir = TempDir::new("unchanged");
    let token_file = dir.write_token("token.txt", TOKEN_ONE);
    let cfg_path = write_config(&dir.0, "server.toml", &token_file, "info");

    let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
    assert!(
        raw.auth.token.is_empty() && raw.token.is_empty(),
        "load 得到的原始配置 auth.token / 顶层 token 应为空（由启动期解析）"
    );
    assert!(raw.auth.token_source.is_some());
    let live = resolved_like_startup(&raw);
    assert_eq!(live.auth.token, TOKEN_ONE);
    assert!(live.token.is_empty(), "启动解析后会清空顶层 token");

    let auth = empty_auth();

    // ① 文件未改：旧实现固定 fields = ["auth"]。
    let pending = apply_dynamic(&live, &raw, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "tokenSource 未变时未改文件不应报告需重启：{:?}",
        pending.fields
    );
    assert!(pending.applied.is_empty());

    // ② 只改 log_level：旧实现固定 ["log_level", "auth"]。
    let cfg_path = write_config(&dir.0, "server.toml", &token_file, "debug");
    let raw2 = ServerConfig::load(&cfg_path).expect("加载改过 log_level 的配置");
    assert_eq!(raw2.log_level, "debug");
    let pending = apply_dynamic(&live, &raw2, None, &auth);
    assert_eq!(
        pending.fields,
        vec!["log_level"],
        "只改 log_level 时必须恰好只报 log_level，不能多报 auth"
    );
}

/// 接了真实日志热重载句柄时，只改 `log_level` 必须是干净的「配置已热重载」
/// （fields 为空、applied = ["log_level"]），之后同一份文件也不应再报变化。
#[test]
fn log_level_only_change_with_token_source_is_clean_hot_reload() {
    let handle = nfrp_common::util::init_tracing_reloadable("info", "", 3, true)
        .expect("应能初始化可热重载的日志订阅者");
    let dir = TempDir::new("clean-hot");
    let token_file = dir.write_token("token.txt", TOKEN_ONE);
    let cfg_path = write_config(&dir.0, "server.toml", &token_file, "info");
    let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
    let live = resolved_like_startup(&raw);
    let auth = empty_auth();

    let cfg_path = write_config(&dir.0, "server.toml", &token_file, "debug");
    let raw2 = ServerConfig::load(&cfg_path).expect("加载改过 log_level 的配置");
    let pending = apply_dynamic(&live, &raw2, Some(&handle), &auth);
    assert!(
        pending.fields.is_empty(),
        "只改 log_level 且句柄可用时应是干净的「配置已热重载」：{:?}",
        pending.fields
    );
    assert_eq!(pending.applied, vec!["log_level"]);

    // 模拟 watch 已把 log_level 吸收进 live：再比同一份文件应完全无变化。
    let mut live_after = live.clone();
    live_after.log_level = "debug".into();
    let pending = apply_dynamic(&live_after, &raw2, Some(&handle), &auth);
    assert!(
        pending.fields.is_empty(),
        "已吸收 log_level 的 live 与同一份文件比较不应报任何需重启字段：{:?}",
        pending.fields
    );
    assert!(pending.applied.is_empty());
}

/// 真的 tokenSource 变化（路径 / 类型 / exec 参数）、auth 其它字段变化、
/// 或删除 tokenSource 改成静态 token：都必须继续报 `auth` 需重启。
#[test]
fn real_token_source_changes_still_require_restart() {
    let dir = TempDir::new("changed");
    let token_a = dir.write_token("token-a.txt", TOKEN_ONE);
    let token_b = dir.write_token("token-b.txt", TOKEN_TWO);
    let cfg_a = write_config(&dir.0, "a.toml", &token_a, "info");
    let raw_a = ServerConfig::load(&cfg_a).expect("加载配置 A");
    let live = resolved_like_startup(&raw_a);
    let auth = empty_auth();

    // ① tokenSource.file.path 变化。
    let cfg_b = write_config(&dir.0, "b.toml", &token_b, "info");
    let raw_b = ServerConfig::load(&cfg_b).expect("加载配置 B");
    assert_eq!(
        apply_dynamic(&live, &raw_b, None, &auth).fields,
        vec!["auth"],
        "tokenSource 路径变化必须报告 auth 需重启"
    );

    // ② tokenSource 类型 / exec 参数变化（只比配置，不执行命令）。
    let mut exec = raw_a.clone();
    let src = exec
        .auth
        .token_source
        .as_mut()
        .expect("配置 A 含 tokenSource");
    src.kind = "exec".into();
    src.exec = Some(nfrp_common::security::ExecSource {
        command: "C:/nfrp-no-such-helper.exe".into(),
        args: vec!["--token".into()],
        env: Vec::new(),
    });
    assert_eq!(
        apply_dynamic(&live, &exec, None, &auth).fields,
        vec!["auth"],
        "tokenSource type / exec 参数变化必须报告 auth 需重启"
    );

    // ③ tokenSource 相同，但 auth 其它字段变化。
    let mut scopes = raw_a.clone();
    scopes.auth.additional_scopes.push("HeartBeats".into());
    assert_eq!(
        apply_dynamic(&live, &scopes, None, &auth).fields,
        vec!["auth"],
        "tokenSource 相同时 auth 其它字段变化不能漏报"
    );

    // ④ 去掉 tokenSource 改成静态 token。
    let mut static_token = raw_a.clone();
    static_token.auth.token_source = None;
    static_token.auth.token = TOKEN_TWO.into();
    assert_eq!(
        apply_dynamic(&live, &static_token, None, &auth).fields,
        vec!["auth"],
        "删除 tokenSource 改静态 token 必须报告 auth 需重启"
    );
}

/// 没有 tokenSource 时，`auth.token` / 顶层 `token` 的真实变化仍必须报告
/// （「只在 tokenSource 相同且存在时才抹平 token 差异」的边界）。
#[test]
fn real_token_changes_without_token_source_are_still_reported() {
    let auth = empty_auth();

    let old_auth = ServerConfig {
        auth: nfrp_common::security::ServerAuthConfig {
            token: "old-auth-token".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut new_auth = old_auth.clone();
    new_auth.auth.token = "new-auth-token".into();
    assert_eq!(
        apply_dynamic(&old_auth, &new_auth, None, &auth).fields,
        vec!["auth"],
        "无 tokenSource 时 auth.token 变化必须报告 auth"
    );

    let old_top = ServerConfig {
        token: "old-top-token".into(),
        ..Default::default()
    };
    let mut new_top = old_top.clone();
    new_top.token = "new-top-token".into();
    assert_eq!(
        apply_dynamic(&old_top, &new_top, None, &auth).fields,
        vec!["token"],
        "无 tokenSource 时顶层 token 变化必须报告 token"
    );
}
