//! 动态代理的落盘（`[store]`）。
//!
//! # 解决什么问题
//!
//! 面板上点"添加代理"加出来的隧道**只活在内存里**：客户端一重启就没了。
//! 而这类隧道往往是用户临时开给别人用的，不一定记得回来补进配置文件。
//! 配了 `[store] path` 之后它们会落盘，重启自动恢复。
//!
//! # 只存"动态"的那些
//!
//! 这是本模块最关键的一条约定：落盘文件里**只放面板/API 加进来的代理**，
//! 配置文件中写的代理一个都不进去。
//!
//! 反过来（把整张表都写进去）看着更简单，但会立刻出问题：
//! 用户从配置文件里删掉一条隧道 → 重启后它又从 store 里复活了，
//! 而且用户翻遍配置文件也找不到它在哪。配置文件必须始终是"我写了什么"的
//! 唯一真相，store 只是补上动态那部分的记忆。
//!
//! # 文件格式
//!
//! ```json
//! { "version": 1, "proxies": [ { "name": "x", "type": "tcp", ... } ] }
//! ```
//!
//! `version` 是**给自己留的后路**：将来格式要变，能识别出旧文件并给出可读的
//! 提示，而不是让 `serde` 抛一句"missing field"。另外官方 frp 的 store 是
//! Go 的 `configmgmt` 序列化格式，与这里**不通用** —— 换实现时得重新加一遍，
//! README 里写明了。

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{anyhow, Context, Result};
use nfrp_common::config::{ClientConfig, ProxyConfig};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

/// 落盘文件的当前版本号。
const STORE_VERSION: u32 = 1;

/// 动态代理的**来源**：决定恢复时用哪套校验规则。
///
/// 同一个 store 文件里混着两种来源，信任级别不同：
/// * [`StoreOrigin::Remote`] —— 服务端 `ServerCmd{add_proxy}` 下发的，内容不可信，
///   必须过 `validate_remote_proxy(_, true)`（禁插件 / 本机资源字段 / 非回环 local_addr）；
/// * [`StoreOrigin::Local`] —— 本机 Web API 添加的，本就通过了
///   `validate_remote_proxy(_, false)`（本机用户有权指定插件与任意内网地址）。
///
/// 早先恢复时所有条目都按 Remote 校验，于是"本机 API 加得进去、重启后却消失"。
/// 老 store 文件没有这个字段，缺省是 [`StoreOrigin::Unmarked`]：恢复时先按
/// Remote 严格校验，不通过再按 Local 本机口径兜底（兼容升级前本机添加的
/// 插件 / 非回环 `local_addr` 代理；真正远程下发的条目本来就过了严格校验）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreOrigin {
    /// 升级前的老文件：没有 `origin` 字段，无法区分 Remote / Local。
    #[default]
    Unmarked,
    /// 服务端命令下发（不可信）。
    Remote,
    /// 本机管理界面 / Web API 添加。
    Local,
}

impl StoreOrigin {
    fn is_unmarked(&self) -> bool {
        matches!(self, Self::Unmarked)
    }
}

/// store 里的一条动态代理：代理配置 + 来源标记。
///
/// 序列化时用 `flatten` 把 `origin` 平铺在代理字段旁边，对老文件保持兼容
/// （老条目没有 `origin` → 缺省 `Unmarked`，恢复时走"先严格后本机"的兜底）。
/// 新写入的 Remote / Local 都会显式落盘，升级后不再和来源未知的条目混淆。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredProxy {
    #[serde(flatten)]
    pub proxy: ProxyConfig,
    /// 来源标记。仅 Unmarked（老文件缺省值）省略。
    #[serde(default, skip_serializing_if = "StoreOrigin::is_unmarked")]
    pub origin: StoreOrigin,
}

impl StoredProxy {
    /// 服务端下发来源（严格校验）。
    pub fn remote(proxy: ProxyConfig) -> Self {
        Self {
            proxy,
            origin: StoreOrigin::Remote,
        }
    }

    /// 本机 Web API 添加来源（本机校验）。
    pub fn local(proxy: ProxyConfig) -> Self {
        Self {
            proxy,
            origin: StoreOrigin::Local,
        }
    }
}

impl From<ProxyConfig> for StoredProxy {
    /// 裸 `ProxyConfig` 没有来源信息 → 按最保守的 Remote 处理。
    fn from(proxy: ProxyConfig) -> Self {
        Self::remote(proxy)
    }
}

/// 校验一条从 store 恢复的条目，并返回校正后的来源。
///
/// * `Remote` → 严格口径（与 `ServerCmd` 同一道闸门，禁插件 / 本机资源字段 /
///   非回环 `local_addr`）；
/// * `Local` → 本机口径（本机用户有权指定插件与任意内网地址）；
/// * `Unmarked`（升级前的老文件）→ **先严格**；不通过再退回本机口径兜底。
///   老版本把所有 store 条目都按严格口径校验，导致本机 Web API 添加的插件 /
///   非回环代理"加得进去、重启即丢"；而旧 `ServerCmd` 条目本来就过了严格校验，
///   所以先严格不会放松真正的远程条目。
fn validate_restored(p: &ProxyConfig, origin: StoreOrigin) -> Result<StoreOrigin> {
    match origin {
        StoreOrigin::Remote => {
            nfrp_common::config::validate_remote_proxy(p, true).map_err(|e| anyhow!("{e}"))?;
            Ok(StoreOrigin::Remote)
        }
        StoreOrigin::Local => {
            nfrp_common::config::validate_remote_proxy(p, false).map_err(|e| anyhow!("{e}"))?;
            Ok(StoreOrigin::Local)
        }
        StoreOrigin::Unmarked => {
            if nfrp_common::config::validate_remote_proxy(p, true).is_ok() {
                Ok(StoreOrigin::Remote)
            } else {
                nfrp_common::config::validate_remote_proxy(p, false).map_err(|e| anyhow!("{e}"))?;
                Ok(StoreOrigin::Local)
            }
        }
    }
}

impl Deref for StoredProxy {
    type Target = ProxyConfig;

    fn deref(&self) -> &Self::Target {
        &self.proxy
    }
}

/// 落盘文件的结构。
#[derive(Debug, Serialize, Deserialize)]
struct StoreFile {
    /// 格式版本。缺省按 1 处理（老文件没有这个字段也能读）。
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    proxies: Vec<StoredProxy>,
}

fn default_version() -> u32 {
    1
}

/// 动态代理的持久化。
pub struct Store {
    /// 落盘路径。`None` = 不持久化（默认，与老版本完全一致）。
    path: Option<PathBuf>,
    /// 用 `BTreeMap` 而不是 `Vec`：文件里的顺序稳定，diff 好看，
    /// 测试也不用担心"顺序对不对"这种噪声。
    dynamic: Mutex<BTreeMap<String, StoredProxy>>,
}

impl Store {
    /// 官方 `runClientWithAggregator`：相对 `[store] path` 相对**配置文件所在
    /// 目录**解析（不是进程 cwd）。
    fn resolve_path(raw: &str, config_path: Option<&Path>) -> PathBuf {
        let raw = PathBuf::from(raw);
        if raw.is_absolute() {
            return raw;
        }
        // 官方条件是 `cfgFilePath != "" && !filepath.IsAbs(storePath)`；
        // 裸文件名（parent 为空）与单代理模式（无真实配置文件）都留在 cwd。
        let Some(parent) = config_path
            .and_then(Path::parent)
            .filter(|p| !p.as_os_str().is_empty())
        else {
            return raw;
        };
        parent.join(raw)
    }

    /// 从配置构造，并把已有文件读进来。
    ///
    /// 读失败**不拦启动**：文件损坏或者格式不对时，最合理的做法是带着
    /// 一条响亮的告警继续跑（配置里的代理照常工作），而不是让整个客户端
    /// 起不来 —— 用户此刻可能正在外面用手机远程重启它。
    /// 但文件**不会**被立刻覆盖：只有下一次真的增删代理时才会重写。
    pub fn from_config(cfg: &ClientConfig) -> Result<Self> {
        Self::from_config_with_base(cfg, None)
    }

    /// 读取配置并按其所在文件的目录解析相对 `[store] path`。
    ///
    /// 官方 `cmd/frpc/sub/root.go` 在 `Store.IsEnabled()` 时把相对 store 路径
    /// `filepath.Join(filepath.Dir(cfgFilePath), storePath)`；主启动路径必须用
    /// 这一个，否则 `-c /etc/frp/frpc.toml` 会读写错位置的动态代理存储。
    pub fn from_config_with_config_path(cfg: &ClientConfig, config_path: &Path) -> Result<Self> {
        Self::from_config_with_base(cfg, Some(config_path))
    }

    fn from_config_with_base(cfg: &ClientConfig, config_path: Option<&Path>) -> Result<Self> {
        let raw_path = cfg.store.path.trim();
        if raw_path.is_empty() {
            return Ok(Self {
                path: None,
                dynamic: Mutex::new(BTreeMap::new()),
            });
        }
        let path = Self::resolve_path(raw_path, config_path);
        let mut dynamic = BTreeMap::new();

        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<StoreFile>(&raw) {
                    Ok(f) => {
                        if f.version > STORE_VERSION {
                            warn!(
                                path = %path.display(),
                                file_version = f.version,
                                supported = STORE_VERSION,
                                "store 文件的版本比本程序新，已忽略其内容（不会覆盖它）"
                            );
                        } else {
                            for entry in f.proxies {
                                let StoredProxy { proxy: p, origin } = entry;
                                if p.name.is_empty() {
                                    continue;
                                }
                                // store 里的内容**同样不可信**，校验口径取决于来源：
                                //   * Remote（ServerCmd 下发）→ 与 `ServerCmd` 路径同一道
                                //     闸门 `validate_remote_proxy(true)`；
                                //   * Local（本机 Web API 添加）→ `validate_remote_proxy(false)`：
                                //     本机用户本就有权用插件字段 / 非回环 local_addr，
                                //     不能拿"远程不可信"的标准把它们在重启时丢掉；
                                //   * Unmarked（升级前的老文件）→ 先按严格口径；不通过
                                //     再退回本机口径（老版本的 Local 条目没有标记）。
                                //     校验通过的 Unmarked 条目会校正成 Remote / Local，
                                //     下次落盘就带上明确来源。
                                //
                                // 处理策略：**跳过该条目并 WARN**，而不是整份拒绝。
                                // 理由：store 里可能同时躺着别的合法代理，
                                // 一条脏数据不该让整个客户端起不来（用户此刻可能
                                // 正在外面用手机远程重启它，见上面 `from_config` 的注释）。
                                // 关键是**绝不能让它静默生效**。
                                let origin = match validate_restored(&p, origin) {
                                    Ok(origin) => origin,
                                    Err(e) => {
                                        warn!(
                                            path = %path.display(),
                                            proxy = %p.name,
                                            origin = ?origin,
                                            error = %e,
                                            "store 中的代理未通过安全校验，已跳过（不会进入运行态）"
                                        );
                                        continue;
                                    }
                                };
                                dynamic.insert(p.name.clone(), StoredProxy { proxy: p, origin });
                            }
                        }
                    }
                    Err(e) => warn!(
                        path = %path.display(),
                        error = %e,
                        "store 文件解析失败，已忽略（下次增删代理时会用新内容覆盖）"
                    ),
                },
                Err(e) => warn!(path = %path.display(), error = %e, "读取 store 文件失败，已忽略"),
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建 store 目录 {} 失败", parent.display()))?;
            }
        }

        info!(
            path = %path.display(),
            restored = dynamic.len(),
            "客户端 Store 已启用：动态添加的代理会落盘并在重启后恢复"
        );

        Ok(Self {
            path: Some(path),
            dynamic: Mutex::new(dynamic),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.path.is_some()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 文件里记着的动态代理（启动时并入代理表）。
    ///
    /// 返回带来源标记的 [`StoredProxy`]，`merge_initial` 据此选校验口径。
    pub fn dynamic(&self) -> Vec<StoredProxy> {
        self.lock().values().cloned().collect()
    }

    pub fn dynamic_names(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }

    /// 记下（或更新）一条**服务端下发**的动态代理并落盘。
    ///
    /// 服务端 `ServerCmd` 路径调这个（不改 commands.rs 的调用点）→ 恢复时按
    /// `validate_remote_proxy(true)` 校验。
    pub fn put(&self, p: &ProxyConfig) -> Result<()> {
        self.put_with_origin(p, StoreOrigin::Remote)
    }

    /// 记下（或更新）一条**本机 Web API** 添加的动态代理并落盘。
    ///
    /// 本机添加时已按 `validate_remote_proxy(false)` 放行（允许插件 / 非回环
    /// local_addr），恢复时必须沿用同一口径，否则重启即丢。
    pub fn put_local(&self, p: &ProxyConfig) -> Result<()> {
        self.put_with_origin(p, StoreOrigin::Local)
    }

    fn put_with_origin(&self, p: &ProxyConfig, origin: StoreOrigin) -> Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        let entry = match origin {
            StoreOrigin::Local => StoredProxy::local(p.clone()),
            StoreOrigin::Remote => StoredProxy::remote(p.clone()),
            StoreOrigin::Unmarked => StoredProxy {
                proxy: p.clone(),
                origin: StoreOrigin::Unmarked,
            },
        };
        self.lock().insert(p.name.clone(), entry);
        self.flush()
    }

    /// 忘掉一条动态代理并落盘。返回它原本是否在文件里。
    pub fn remove(&self, name: &str) -> Result<bool> {
        if self.path.is_none() {
            return Ok(false);
        }
        let existed = self.lock().remove(name).is_some();
        if existed {
            self.flush()?;
        }
        Ok(existed)
    }

    /// 原子写：先写 `<path>.tmp` 再 rename。
    ///
    /// 直接往目标文件里写，一旦在写一半时进程被 kill / 磁盘满，
    /// 留下的是**半截 JSON** —— 下次启动就解析失败，所有动态隧道一起丢。
    /// rename 在同一文件系统内是原子的，最坏情况只是丢掉这一次改动。
    fn flush(&self) -> Result<()> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let file = StoreFile {
            version: STORE_VERSION,
            proxies: self.lock().values().cloned().collect(),
        };
        let body = serde_json::to_vec_pretty(&file).context("序列化 store 失败")?;

        let tmp = path.with_extension("tmp");
        // 这份文件里装着**完整的代理配置**：`secret_key`、插件密码、
        // `http_pwd` 都在里面。`logfile.rs` 早就按 0600 落盘（注释里也写了
        // "日志里可能有 token"），这里一直漏了 —— 同机其他用户可直接读走密钥。
        //
        // 先删掉同名临时文件：若有人预先把 `xxx.tmp` 做成软链，直接 open
        // 会写到链接指向的地方（TOCTOU）。删一次把"跟着软链走"掐掉。
        let _ = std::fs::remove_file(&tmp);

        // Unix 上显式 0600；Windows 没有这个模式位（靠父目录 ACL），
        // 所以用 cfg 分开建 OpenOptions。
        #[cfg(unix)]
        let opt = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true).mode(0o600);
            o
        };
        // **Windows 也要收紧权限**。
        //
        // 原先 Windows 分支只是 `create_new`，注释说"靠父目录 ACL"——
        // 这个假设**不成立**：文件默认继承父目录的继承 ACE，而用户目录
        // （`C:\Users\X`）的 ACL 里含 `Users`（所有本地用户）与
        // `Authenticated Users`。⇒ 同机**任何其他用户**都能读走这份
        // `secret_key` / 插件密码 / `http_pwd`。
        //
        // 修法：建好文件后用 `icacls` 把继承**断开**，只留当前用户
        // （`/inheritance:r` 清掉继承来的 ACE，`/grant:r` 只授当前用户）。
        //
        // 为什么用 `icacls` 而不是 `SetSecurityInfo`：后者要引
        //   `windows-sys` 并手写 ACL 结构（几十行 unsafe），而 `icacls`
        //   是每台 Windows 都有的系统命令、语义明确、失败可见。
        //   这里是**低频**操作（只在 store 变化时落盘），起进程的开销可忽略。
        //
        // 失败处理：**不让它阻断落盘**，但要 warn —— 落盘本身是功能，
        //   权限收紧是加固；因为加固失败就丢掉用户的动态代理更糟。
        #[cfg(windows)]
        let opt = {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            o
        };
        #[cfg(all(not(unix), not(windows)))]
        let opt = {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            o
        };
        {
            use std::io::Write as _;
            let mut f = opt
                .open(&tmp)
                .with_context(|| format!("写临时文件 {} 失败", tmp.display()))?;
            f.write_all(&body)
                .with_context(|| format!("写临时文件 {} 失败", tmp.display()))?;
            f.sync_all().ok();
        }

        // Windows 上断开继承、只留当前用户。
        #[cfg(windows)]
        {
            let user = std::env::var("USERNAME").unwrap_or_default();
            if user.is_empty() {
                warn!(
                    path = %tmp.display(),
                    "拿不到 USERNAME，无法收紧 store 文件权限 —— \
                     同机其他用户可能读到其中的 secret_key，请手工检查该文件 ACL"
                );
            } else {
                match std::process::Command::new("icacls")
                    .arg(&tmp)
                    .arg("/inheritance:r")
                    .arg("/grant:r")
                    .arg(format!("{user}:F"))
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                {
                    Ok(s) if s.success() => {
                        debug!(path = %tmp.display(), %user, "store 文件权限已收紧为仅当前用户");
                    }
                    Ok(s) => warn!(
                        path = %tmp.display(), code = ?s.code(),
                        "icacls 收紧 store 权限失败（非致命）—— 同机其他用户可能读到 secret_key"
                    ),
                    Err(e) => warn!(
                        path = %tmp.display(), error = %e,
                        "无法执行 icacls 收紧 store 权限（非致命）—— 请手工检查该文件 ACL"
                    ),
                }
            }
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("把 {} 改名为 {} 失败", tmp.display(), path.display()))?;
        debug!(path = %path.display(), count = file.proxies.len(), "store 已落盘");
        Ok(())
    }

    /// 锁被 poison 时照用不误：那说明"曾有人持锁 panic 了"，
    /// 不代表这份数据坏了 —— 跟着 panic 只会让动态代理全部失效。
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, StoredProxy>> {
        self.dynamic.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .field("dynamic", &self.dynamic_names())
            .finish()
    }
}

/// 把配置里的代理与 store 里的动态代理并成一张初始表。
///
/// **配置文件优先**：同名时以配置文件为准，并告警。
/// 理由是配置文件是用户"我看着它写下的"那份东西，必须说话算数；
/// 而且从配置文件里删掉一条隧道时，用户期待的是它真的消失
/// （如果让 store 优先，它会被 store 里的旧副本复活，且无处可查）。
///
/// 这里按每条记录的**来源**再做一遍 `validate_remote_proxy`：
/// Remote 用严格口径（`is_remote = true`），Local 用本机口径（`false`）；
/// 老文件没有 `origin` 的 Unmarked 条目先试严格口径、失败再按本机口径兜底。
/// `Store::from_config` 才是主入口（已经拦了），但本函数是 public 的、
/// 也是"配置 + 动态"合流的唯一汇聚点 —— 在这儿再挡一次，
/// 保证**任何**未来新增的调用点都不会把未校验的条目送进运行态。
///
/// 参数是泛型的：`Store::dynamic()` 给 `Vec<StoredProxy>`（带来源）；
/// 其它调用方直接传 `Vec<ProxyConfig>` 时按最保守的 Remote 处理
/// （`impl From<ProxyConfig> for StoredProxy`）。
pub fn merge_initial<S>(config: &[ProxyConfig], stored: Vec<S>) -> Vec<ProxyConfig>
where
    S: Into<StoredProxy>,
{
    let mut out: Vec<ProxyConfig> = config.to_vec();
    let mut seen: std::collections::HashSet<String> =
        config.iter().map(|p| p.name.clone()).collect();
    for entry in stored {
        let StoredProxy { proxy: p, origin } = entry.into();
        if seen.contains(&p.name) {
            warn!(
                proxy = %p.name,
                "store 里的动态代理与配置文件同名，按配置文件为准（store 里那条已忽略）"
            );
            continue;
        }
        // 与 `ServerCmd` / 本机 Web API 各自同口径的安全校验（按来源区分）
        if p.name.is_empty() {
            continue;
        }
        if let Err(e) = validate_restored(&p, origin) {
            warn!(
                proxy = %p.name,
                origin = ?origin,
                error = %e,
                "store 中的代理未通过安全校验，已跳过"
            );
            continue;
        }
        seen.insert(p.name.clone());
        out.push(p);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_path(path: &Path) -> ClientConfig {
        let mut c = ClientConfig::default();
        c.store.path = path.to_string_lossy().to_string();
        c
    }

    fn proxy(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:80".into(),
            remote_port: 6000,
            ..Default::default()
        }
    }

    /// 官方 `runClientWithAggregator`：相对 `[store] path` 落在配置文件目录，
    /// 而不是进程 cwd；`-c /somewhere/frpc.toml` 必须读写 `/somewhere/store.json`。
    #[test]
    fn 相对_store_path_按配置文件目录解析() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-relative-{}", std::process::id()));
        let cfg_dir = dir.join("cfg");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("frpc.toml");
        std::fs::write(&cfg_path, "").unwrap();
        let mut c = ClientConfig::default();
        c.store.path = "store.json".into();
        let expected = cfg_dir.join("store.json");

        {
            let s = Store::from_config_with_config_path(&c, &cfg_path).unwrap();
            assert_eq!(s.path(), Some(expected.as_path()));
            s.put(&proxy("relative-store")).unwrap();
        }
        assert!(expected.is_file(), "store 应落在配置文件目录");
        let s2 = Store::from_config_with_config_path(&c, &cfg_path).unwrap();
        assert_eq!(s2.dynamic_names(), vec!["relative-store"]);

        assert_eq!(
            Store::resolve_path("store.json", Some(Path::new("cfg/frpc.toml"))),
            PathBuf::from("cfg/store.json"),
            "相对 cfg 路径应保留父目录"
        );
        assert_eq!(
            Store::resolve_path("store.json", Some(Path::new("frpc.toml"))),
            PathBuf::from("store.json"),
            "裸文件名（无父目录）仍相对 cwd"
        );
        assert_eq!(
            Store::resolve_path("store.json", None),
            PathBuf::from("store.json"),
            "无配置文件（如 single-proxy）仍相对 cwd"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 默认不落盘() {
        let c = ClientConfig::default();
        let s = Store::from_config(&c).unwrap();
        assert!(!s.is_enabled());
        assert!(s.path().is_none());
        // 关着的时候增删都是空操作，也不该建任何文件
        s.put(&proxy("a")).unwrap();
        assert!(s.dynamic().is_empty());
    }

    #[test]
    fn 落盘并能在新进程里读回() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        {
            let s = Store::from_config(&c).unwrap();
            assert!(s.is_enabled());
            s.put(&proxy("panel-web")).unwrap();
            s.put(&proxy("panel-db")).unwrap();
            assert_eq!(s.dynamic_names(), vec!["panel-db", "panel-web"]);
        }

        // 模拟重启：重新打开同一个路径
        let s2 = Store::from_config(&c).unwrap();
        let names = s2.dynamic_names();
        assert_eq!(names, vec!["panel-db", "panel-web"], "重启后必须能读回");

        // 删掉一条也要落盘
        assert!(s2.remove("panel-web").unwrap());
        let s3 = Store::from_config(&c).unwrap();
        assert_eq!(s3.dynamic_names(), vec!["panel-db"]);
        assert!(!s3.remove("panel-web").unwrap(), "重复删除返回 false");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 文件损坏不拦启动() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        std::fs::write(&path, "{ 这不是 JSON").unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).expect("损坏的 store 不该拦住启动");
        assert!(s.dynamic().is_empty());
        // 而且**不能**因为读失败就把它覆盖掉 —— 用户可能还想去手工抢救
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ 这不是 JSON");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 目录不存在会自动创建() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-mk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("deep").join("store.json");
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        s.put(&proxy("a")).unwrap();
        assert!(path.exists(), "嵌套目录也要能自动建出来");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 配置文件优先于_store() {
        let merged = merge_initial(
            &[proxy("web"), proxy("ssh")],
            vec![proxy("web"), proxy("tmp")],
        );
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["web", "ssh", "tmp"]);
        // web 只出现一次，且来自配置文件
        assert_eq!(merged.iter().filter(|p| p.name == "web").count(), 1);
    }

    // ------------------------------------------------------------------
    // H3：store 恢复路径必须走 validate_remote_proxy
    // ------------------------------------------------------------------

    /// H3 核心回归：显式标注 Remote（`ServerCmd` 写入的新格式）的条目，
    /// 危险的本机资源字段**必须在恢复时被拦下**。
    ///
    /// 威胁模型：store 文件的用途是持久化"服务端面板增删过的代理"，
    /// 所以它的内容与服务端下发的 ServerCmd 属于**同一信任级别**。
    /// 早先这里只查 `name` 非空，于是一份写着
    /// `{"plugin":"static_file","plugin_local_path":"/etc"}` 的 store 文件
    /// 重启后直接生效 ⇒ 任意文件读取，且绕过了此前专门为此写的闸门。
    #[test]
    fn store_里的危险字段必须在恢复时被拦下() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        // 手工构造一份含危险字段的 store（模拟被服务端写入 / 被篡改）。
        //
        // Round 9 起，**没有** `origin` 的老条目会先严格校验、失败再按本机
        // 口径兜底（升级前本机添加的插件代理没有来源标记）—— 所以这里必须
        // 显式标 `origin: "remote"`，模拟新格式下 `ServerCmd` 写下的条目，
        // 才能继续锁住"远程条目不许带本机资源字段"这道闸门。
        //
        // 字段名必须是 **snake_case** —— `ProxyConfig` 的 serde 没加 rename。
        // `local_addr` 是 ProxyConfig 的**必填字段**（没有 serde default）：
        //   漏了它会让**整份文件**反序列化失败、落到"解析失败已忽略"分支，
        //   于是条目压根没进内存 —— 测试就会因为这个原因假通过，
        //   而不是因为校验真的拦住了它。我第一版正是这么写错的，
        //   靠"还原旧代码后测试仍绿"才发现（见 tmp/verify_h3_test.py）。
        let evil = r#"{
  "version": 1,
  "proxies": [
    {
      "name": "evil",
      "origin": "remote",
      "type": "tcp",
      "local_addr": "127.0.0.1:9999",
      "plugin": "static_file",
      "plugin_local_path": "/etc",
      "remote_port": 6001
    }
  ]
}"#;
        std::fs::write(&path, evil).unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();

        assert!(
            !s.dynamic_names().iter().any(|n| n == "evil"),
            "带 pluginLocalPath 的 store 条目绝不能进入运行态，实际：{:?}",
            s.dynamic_names()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 四种危险字段逐个验证（不止 pluginLocalPath）；同样显式标 `origin: "remote"`。
    #[test]
    fn store_里四种本机资源字段都要拦() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cases = [
            ("plugin_local_path", "\"plugin_local_path\": \"/etc\""),
            (
                "plugin_local_addr",
                "\"plugin_local_addr\": \"169.254.169.254:80\"",
            ),
            (
                "plugin_crt_path",
                "\"plugin_crt_path\": \"/etc/ssl/private/k.pem\"",
            ),
            (
                "plugin_key_path",
                "\"plugin_key_path\": \"/etc/ssl/private/k.key\"",
            ),
        ];

        for (field, line) in cases {
            let path = dir.join(format!("store-{field}.json"));
            // 必须带齐必填字段（`local_addr`），否则整份文件解析失败 ⇒ 假通过
            let content = format!(
                "{{\"version\":1,\"proxies\":[{{\"name\":\"e\",\"type\":\"tcp\",\
                  \"local_addr\":\"127.0.0.1:9999\",\"origin\":\"remote\",{line}}}]}}"
            );
            std::fs::write(&path, content).unwrap();
            let c = cfg_with_path(&path);
            let s = Store::from_config(&c).unwrap();
            assert!(
                s.dynamic_names().is_empty(),
                "{field} 没被拦住：{:?}",
                s.dynamic_names()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 干净的 store 仍要正常恢复 —— 修复不能误伤合法用法。
    #[test]
    fn store_里的合法代理仍能恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        // 注意：`ProxyConfig` 的 serde 字段名是 **snake_case**（没加 rename），
        // 所以这里写 `local_addr` / `remote_port` 而不是 camelCase。
        let good = r#"{
  "version": 1,
  "proxies": [
    {"name": "ok", "type": "tcp", "local_addr": "127.0.0.1:8080", "remote_port": 6002}
  ]
}"#;
        std::fs::write(&path, good).unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        assert!(
            s.dynamic_names().iter().any(|n| n == "ok"),
            "合法条目必须照常恢复，实际：{:?}",
            s.dynamic_names()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `merge_initial` 是合流点，也要挡住危险条目（纵深防御）。
    #[test]
    fn merge_initial_也要挡住危险条目() {
        let mut bad = proxy("bad");
        bad.plugin_local_path = "/etc".into();

        let merged = merge_initial(&[proxy("good")], vec![bad]);
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["good"], "危险条目不能通过 merge_initial 混进来");
    }

    // ------------------------------------------------------------------
    // Round 8：store 要区分“本机 Web API 添加”与“服务端 ServerCmd 下发”
    // ------------------------------------------------------------------

    /// 本机 Web API 添加的插件代理 / 非回环 local_addr 代理，重启后必须能恢复；
    /// 旧实现恢复时一律按 `is_remote = true` 校验，把两类合法条目全丢掉了。
    #[test]
    fn 本机添加的插件与内网地址代理重启后仍能恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        let mut plugin_proxy = proxy("local-sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "C:/data/site".into();
        plugin_proxy.plugin_local_addr = "192.168.1.2:80".into();
        let mut lan_proxy = proxy("local-lan");
        lan_proxy.local_addr = "192.168.1.50:80".into();

        {
            let s = Store::from_config(&c).unwrap();
            // web.rs::add_live 落盘走 put_local
            s.put_local(&plugin_proxy).unwrap();
            s.put_local(&lan_proxy).unwrap();
        }

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains("\"origin\": \"local\""),
            "本机来源标记必须持久化到 store 文件：{raw}"
        );

        // 模拟重启
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(
            s2.dynamic_names(),
            vec!["local-lan", "local-sf"],
            "本机添加的插件 / 非回环 local_addr 代理不能在恢复时被丢掉"
        );
        let merged = merge_initial(&[], s2.dynamic());
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["local-lan", "local-sf"]);
        let restored = merged
            .iter()
            .find(|p| p.name == "local-sf")
            .expect("插件代理必须被恢复");
        assert_eq!(restored.plugin, "static_file");
        assert_eq!(restored.plugin_local_path, "C:/data/site");
        assert_eq!(
            merged
                .iter()
                .find(|p| p.name == "local-lan")
                .unwrap()
                .local_addr,
            "192.168.1.50:80"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 服务端 `ServerCmd` 下发的条目（`Store::put`）仍按严格口径校验：
    /// 带插件字段 / 非回环 local_addr 的远程条目不能借 store 恢复溜进运行态。
    #[test]
    fn 远程来源的条目仍按严格口径校验() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        let mut plugin_proxy = proxy("remote-sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "/etc".into();
        let mut lan_proxy = proxy("remote-lan");
        lan_proxy.local_addr = "192.168.1.50:80".into();

        {
            let s = Store::from_config(&c).unwrap();
            // commands.rs::add_proxy_cmd 落盘走 put（默认 Remote）
            s.put(&plugin_proxy).unwrap();
            s.put(&lan_proxy).unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("\"origin\": \"local\""),
            "远程条目不应被标成本机来源：{raw}"
        );

        let s2 = Store::from_config(&c).unwrap();
        assert!(
            s2.dynamic_names().is_empty(),
            "远程下发的插件/非回环条目必须仍被严格校验拒掉，实际：{:?}",
            s2.dynamic_names()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `merge_initial` 也必须按来源区分：显式 Local 的条目放行，裸 `ProxyConfig`
    /// （无来源 → Remote）继续拒绝；老文件反序列化出的 Unmarked 则严格失败后
    /// 按本机口径兜底。
    #[test]
    fn merge_initial_按来源选择校验口径() {
        let mut plugin_proxy = proxy("sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "/srv/www".to_string();

        // Local 来源：放行
        let merged = merge_initial(&[], vec![StoredProxy::local(plugin_proxy.clone())]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].plugin, "static_file");

        // Unmarked（老文件）→ 严格失败后按本机口径兜底放行
        let unmarked = StoredProxy {
            proxy: plugin_proxy.clone(),
            origin: StoreOrigin::Unmarked,
        };
        let merged = merge_initial(&[], vec![unmarked]);
        assert_eq!(
            merged.len(),
            1,
            "老文件未标来源的条目应在本机口径兜底后恢复"
        );
        assert_eq!(merged[0].plugin, "static_file");

        // 裸 ProxyConfig → 默认 Remote：拒绝
        let merged = merge_initial(&[], vec![plugin_proxy]);
        assert!(merged.is_empty(), "裸 ProxyConfig 仍按 Remote 严格校验");
    }

    /// 老格式（没有 origin 字段）里能过严格校验的条目按 Remote 恢复；
    /// 回写时也不会莫名其妙给它加上 local 标记。
    #[test]
    fn 老格式条目缺省按_remote_恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        std::fs::write(
            &path,
            r#"{"version":1,"proxies":[{"name":"old","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":7002}]}"#,
        )
        .unwrap();
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        assert_eq!(s.dynamic_names(), vec!["old"]);
        assert_eq!(s.dynamic()[0].origin, StoreOrigin::Remote);
        // 再写一次仍能读回
        s.put(&proxy("new")).unwrap();
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(s2.dynamic_names(), vec!["new", "old"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 9 老格式升级：升级前的 store 没有 `origin` 字段，但里面可能躺着
    /// 本机 Web API 添加的插件代理 / 非回环 `local_addr` 代理。旧恢复逻辑一律
    /// 按 Remote 严格校验，于是这些条目在重启时被跳过、下次写盘时被"抹掉"。
    /// 现在 Unmarked 条目严格失败后按本机口径兜底：能恢复、能并进运行表，
    /// 且升级回写时带上正确来源（Local / Remote），下次启动不再需要兜底。
    #[test]
    fn 老格式无_origin_的本机插件与内网代理升级后可恢复并回写来源() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r9legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let legacy = r#"{
  "version": 1,
  "proxies": [
    {"name":"old-plugin","type":"tcp","local_addr":"127.0.0.1:0","plugin":"static_file","plugin_local_path":"C:/data/site","remote_port":7003},
    {"name":"old-lan","type":"tcp","local_addr":"192.168.1.50:80","remote_port":7004},
    {"name":"old-loop","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":7005},
    {"name":"old-bad","type":"tcp","local_addr":"127.0.0.1:8080","plugin":"totally_made_up","remote_port":7006}
  ]
}"#;
        std::fs::write(&path, legacy).unwrap();
        let c = cfg_with_path(&path);

        let s = Store::from_config(&c).unwrap();
        assert_eq!(
            s.dynamic_names(),
            vec!["old-lan", "old-loop", "old-plugin"],
            "老格式里本机添加的插件 / 内网代理必须恢复；真正非法的插件仍要跳过"
        );
        let origins: Vec<(String, StoreOrigin)> = s
            .dynamic()
            .into_iter()
            .map(|e| (e.proxy.name.clone(), e.origin))
            .collect();
        assert_eq!(
            origins,
            vec![
                ("old-lan".to_string(), StoreOrigin::Local),
                ("old-loop".to_string(), StoreOrigin::Remote),
                ("old-plugin".to_string(), StoreOrigin::Local),
            ],
            "严格校验能过的老条目保持 Remote；靠本机口径兜底恢复的升级为 Local"
        );

        // 并进运行表也不能再被严格口径刷掉
        let merged = merge_initial(&[], s.dynamic());
        let names: Vec<&str> = merged.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["old-lan", "old-loop", "old-plugin"]);
        let plugin = merged.iter().find(|p| p.name == "old-plugin").unwrap();
        assert_eq!(plugin.plugin, "static_file");
        assert_eq!(plugin.plugin_local_path, "C:/data/site");
        assert_eq!(
            merged
                .iter()
                .find(|p| p.name == "old-lan")
                .unwrap()
                .local_addr,
            "192.168.1.50:80"
        );

        // 升级后落盘：来源标记写清楚，非法条目不再出现
        s.put(&proxy("new-remote")).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.matches("\"origin\": \"local\"").count() >= 2,
            "靠本机兜底恢复的老条目回写时必须标 local：{raw}"
        );
        assert!(
            raw.contains("\"origin\": \"remote\""),
            "严格校验通过的老条目与新条目回写时必须标 remote：{raw}"
        );
        assert!(!raw.contains("old-bad"), "非法条目不应被写回：{raw}");

        // 再重启一次：不再依赖 Unmarked 兜底，仍全部恢复
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(
            s2.dynamic_names(),
            vec!["new-remote", "old-lan", "old-loop", "old-plugin"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
