//! 原版 frp 的 **legacy INI** 配置格式兼容层（`frpc.ini` / `frps.ini`）。
//!
//! # 为什么还要支持 INI
//!
//! frp 从 0.52 起主推 TOML，但 **INI 从来没有被删掉** —— 官方 frpc 至今仍然
//! 先做一次「内容嗅探」：只要文件里能解析出 `[common]` 段，就按 INI 走
//! （`pkg/config/load.go` 的 `DetectLegacyINIFormat`）。这不是历史包袱，
//! 而是**平台生态的现实**：
//!
//! * 各种 frp 面板 / 启动器会拿 `frpc -v` 的结果去问服务端"要哪种格式的配置"；
//!   NetTool 里樱花（SakuraFrp）就是这么协商的 —— 报告老版本就下发 INI，
//!   报告 0.52+ 才给 TOML；
//! * 存量用户的机器上到处都是 `frpc.ini`。
//!
//! NFrp 之前只认 TOML，于是 Sakura 那条路会直接死在解析阶段，报错还
//! 完全看不出原因：
//!
//! ```text
//! Error: 读取配置 29104209.ini 失败
//! Caused by: toml error: TOML parse error at line 2, column 8
//!   2 | user = 2ko6vise7hy1nyuyyekm4ek5t75a0pc5
//!     |        ^
//!   expected newline, `#`
//! ```
//!
//! （INI 的 `user = <裸值>` 不带引号，TOML 解析器把 `2` 当数字读完之后就撞上了
//! `k`，于是抱怨"期望换行"。）
//!
//! # 做法：按 Go 源码逐条搬，不做"看起来差不多"的猜测
//!
//! 对应 `pkg/config/legacy/`：
//!
//! | 官方文件 | 这里对应的部分 |
//! |---|---|
//! | `load.go: DetectLegacyINIFormat` | [`is_legacy_ini`] |
//! | `legacy/client.go: ClientCommonConf` | [`common_section_to_table`] |
//! | `legacy/client.go: LoadAllProxyConfsFromIni` | [`legacy_client_to_toml`] |
//! | `legacy/proxy.go: NewProxyConfFromIni` / `decorate` | [`proxy_section_to_table`] |
//! | `legacy/visitor.go: BaseVisitorConf` | [`visitor_section_to_table`] |
//! | `legacy/client.go: renderRangeProxyTemplates` | [`expand_range_sections`] |
//! | `util.ParseRangeNumbers` | [`parse_range_numbers`] |
//! | `legacy/conversion.go: Convert_*_To_v1` | 全部键名映射（见下） |
//!
//! 中间产物是一棵 **NFrp 原生键名**的 [`toml::Value`] 值树，再交给
//! `config::ClientConfig` 反序列化 —— 这样 INI 与 TOML 两条路最终汇进同一个结构体，
//! 不会出现"两条路行为不一致"的漂移。
//!
//! # 几处**必须显式写默认值**的地方（照抄 frp 的默认值，别跟着 NFrp 走）
//!
//! frp 的 legacy 路径是「先用 [`GetDefaultClientConf`] 填默认值，再把 INI 覆盖上去」，
//! 而 NFrp 自己的默认值有几处和它**不一致甚至相反**：
//!
//! | 配置项 | frp legacy 默认 | NFrp 自身默认 | 处理 |
//! |---|---|---|---|
//! | `tls_enable` | **true**（v0.50 起） | false | 缺省时显式补 true |
//! | `disable_custom_tls_first_byte` | **true** | `tls_custom_first_byte = true`（语义相反） | 缺省时显式补 `!true` |
//! | `login_fail_exit` | true | true | 显式写一遍，免得以后漂 |
//! | `local_ip` | 空 → `Complete()` 补 `127.0.0.1` | — | 合并 `local_addr` 时补 |
//!
//! 漏掉前两条的后果很具体：樱花那种不给 `tls_enable` 的 INI，官方 frpc 是**带 TLS**
//! 去握手的，我们要是不补就成了明文握手 —— 服务端直接不认。

use std::collections::HashSet;

use toml::Value;

use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// 极简 INI 解析器
// ---------------------------------------------------------------------------

/// 一个 INI 文件（保序）。
///
/// 只实现 `gopkg.in/ini.v1` 在 frp 这条链路里**真正用到**的行为，不追求全兼容：
///
/// * **段名保留原始拼写**（官方 `InsensitiveSections: false`）—— `[MyProxy]`
///   产出的代理名就是 `MyProxy`，`start` / `serverName` 也按原始大小写精确匹配；
///   只有 `[common]` / `DEFAULT` 这两个特殊段名额外接受大小写变体（NFRP 兼容扩展）；
/// * **键名折叠为 ASCII 小写**后再查（官方 `InsensitiveKeys: false` 其实区分大小写，
///   但 NFRP 一直把 `Server_Addr` 当 `server_addr`，是更宽容的兼容扩展）；
/// * `IgnoreInlineComment: true` —— **不**剥行内注释（`a = b # c` 的值就是 `b # c`）；
/// * 段前的裸键归 `DEFAULT` 段（对齐 ini.v1），而 `DEFAULT` 段会被当成"不是代理"跳过；
/// * 同名段/键重复出现时**合并/覆盖**（取最后一个），与 ini.v1 的 `KeysHash()` 一致。
#[derive(Debug, Clone, Default)]
pub struct Ini {
    sections: Vec<IniSection>,
}

/// INI 里的一个 `[section]`。
#[derive(Debug, Clone)]
pub struct IniSection {
    /// 段名（不含方括号，**保留原始大小写**；代理/访客/range 的名字直接由它决定）。
    pub name: String,
    /// `(折叠小写的键, 原始写法的键, 值)`，保序；值已 trim。
    ///
    /// 查表一律用折叠后的那份（大小写不敏感）；原始那份只给
    /// `plugin_header_*` 这类**值本身带大小写语义**的键用 —— 官方把
    /// `plugin_header_X-From-Where` 去掉前缀后原样当 HTTP 头名，
    /// 不能跟着 INI 键名一起被折成 `x-from-where`。
    keys: Vec<(String, String, String)>,
}

impl IniSection {
    /// 取键值（不存在返回 `None`）。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.keys
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, v)| v.as_str())
    }

    /// 取**非空**键值 —— frp 里大量出现 `if v == "" 就当没配` 的判断，
    /// 统一走这里，免得每处都写一遍 `filter(|s| !s.is_empty())`。
    fn non_empty(&self, key: &str) -> Option<&str> {
        self.get(key).map(str::trim).filter(|s| !s.is_empty())
    }

    /// 写/改一个键（`range:` 模板展开用）。
    fn set(&mut self, key: &str, value: String) {
        if let Some(slot) = self.keys.iter_mut().find(|(k, _, _)| k == key) {
            slot.2 = value;
        } else {
            self.keys.push((key.to_string(), key.to_string(), value));
        }
    }

    /// 所有以 `prefix` 开头的键，返回**去掉前缀**后的 `(键, 值)`。
    ///
    /// 对应 frp 的 `GetMapWithoutPrefix` / `GetMapByPrefix`（`meta_xxx`、`plugin_xxx`）。
    fn with_prefix(&self, prefix: &str) -> Vec<(String, String)> {
        self.keys
            .iter()
            .filter_map(|(k, _, v)| {
                k.strip_prefix(prefix)
                    .filter(|rest| !rest.is_empty())
                    .map(|rest| (rest.to_string(), v.clone()))
            })
            .collect()
    }

    /// 同 [`Self::with_prefix`]，但返回**保留原始大小写**的后缀。
    ///
    /// 只用于 `plugin_header_*` → HTTP 请求头：官方
    /// `transformHeadersFromPluginParams` 剥掉 `plugin_header_` 之后把剩下的
    /// 名字原样放进 `requestHeaders.set`，所以 `plugin_header_X-From-Where`
    /// 应当产出 `X-From-Where`。
    fn with_prefix_preserve_case(&self, prefix: &str) -> Vec<(String, String)> {
        self.keys
            .iter()
            .filter_map(|(k, raw, v)| {
                k.strip_prefix(prefix)
                    .filter(|rest| !rest.is_empty())
                    .map(|rest| {
                        let original = raw
                            .get(prefix.len()..)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(rest);
                        (original.to_string(), v.clone())
                    })
            })
            .collect()
    }
}

impl Ini {
    /// 按**原始大小写**取段（官方 legacy 加载用 `InsensitiveSections: false`）。
    ///
    /// 特殊段 `[common]` 走 [`Self::common_section`]；命名代理/访客段不折叠大小写。
    pub fn section(&self, name: &str) -> Option<&IniSection> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// 取 `[common]` 段。
    ///
    /// 先精确找小写 `common`（官方 `GetSection("common")` 只认这个写法）；
    /// 没有时再按 ASCII 大小写不敏感找 `[Common]` / `[COMMON]`（NFRP 兼容扩展）。
    /// 两种写法同时存在时，`[common]` 是 common 段，其它大小写变体仍是普通代理段
    /// （与官方只把精确小写 `common` 当公共段的语义一致）。
    pub fn common_section(&self) -> Option<&IniSection> {
        self.section("common").or_else(|| {
            self.sections
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case("common"))
        })
    }

    /// 全部段（保序）。
    pub fn sections(&self) -> &[IniSection] {
        &self.sections
    }
}

/// go-ini 的 `DEFAULT` 段名（段前裸键）。
const DEFAULT_SECTION: &str = "DEFAULT";

/// go-ini `hasSurroundedQuote`：首尾是同一个引号字节，且中间不再出现该字节。
///
/// 注意官方**不**做 `\"` 反转义（`UnescapeValueDoubleQuotes` 默认 false）：
/// 值里有内嵌同种引号时整串保持原样，不会剥外层引号。
fn has_surrounded_quote(s: &str, quote: u8) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0] == quote && b[b.len() - 1] == quote && !b[1..b.len() - 1].contains(&quote)
}

/// 对应 go-ini `readValue` 的 "Trim single and double quotes"。
///
/// `PreserveSurroundedQuote` 默认 false：只剥**一对**匹配的外层单/双引号。
/// 剥完后引号内的空白原样保留（外层空白在调用方已经 trim 过）。
fn strip_surrounded_quotes(value: &str) -> &str {
    if has_surrounded_quote(value, b'\'') || has_surrounded_quote(value, b'"') {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

/// 拆 `key = value` 或 `key : value`（以先出现的那个分隔符为准）。
///
/// 值**不做行内注释剥离** —— frp 用的是 `IgnoreInlineComment: true`；
/// 但会像 go-ini `readValue` 一样剥掉一对外层匹配引号（`"7000"` → `7000`）。
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let eq = line.find('=');
    let colon = line.find(':');
    let pos = match (eq, colon) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    let (k, v) = line.split_at(pos);
    let value = strip_surrounded_quotes(v[1..].trim());
    Some((k.trim(), value))
}

// ---------------------------------------------------------------------------
// 内容嗅探
// ---------------------------------------------------------------------------

/// 这份文本是不是原版 frp 的 legacy INI 配置。
///
/// 判定规则对应 `pkg/config/load.go: DetectLegacyINIFormat`：能被 INI 解析，
/// 且存在 `[common]` 段（官方精确匹配小写；只写 `[Common]` 时官方会落入 TOML
/// 分支并报错，NFRP 作为兼容扩展仍按 legacy 解析）。
///
/// 注意官方是**先嗅探 INI、再考虑 TOML**（`LoadClientConfigResult` 里第一个分支
/// 就是它），所以一份"恰好有 `[common]` 段"的 TOML 也会被当成 INI —— 我们保持
/// 同样的顺序，不做"更聪明"的判断，否则两边行为会分叉。
pub fn is_legacy_ini(text: &str) -> bool {
    parse_ini(text)
        .map(|i| i.common_section().is_some())
        .unwrap_or(false)
}

/// 解析 INI（内部入口，带游标实现）。
pub fn parse_ini(text: &str) -> Option<Ini> {
    // go-ini `parser.BOM()`：Windows 编辑器加的 UTF-8 BOM 不是配置内容。
    // 不剥掉会把 `\u{feff}[common]` 当成一行无法解析的键值，整份 INI 被误判成 TOML。
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    let mut sections: Vec<IniSection> = Vec::new();
    let mut cur: Option<usize> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.rsplit_once(']')?.0.trim().to_string();
            if name.is_empty() {
                return None;
            }
            // **段名保留原始大小写**。
            //
            // 官方 legacy 加载用 `ini.LoadSources(LoadOptions{InsensitiveSections:
            // false, ...})`，`SectionStrings()` / `section.Name()` 返回的就是原始
            // 段名：`[MyProxy]` 才是代理名 `MyProxy`。旧实现把段名统一小写，导致
            // `start = MyProxy` 匹配不上、线上注册名也变成 `myproxy`，还会把
            // `[MyProxy]` 与 `[myproxy]` 合并成一条。这里只按**精确**段名合并重复段；
            // `[common]` / `DEFAULT` 的特殊匹配见 `Ini::common_section` 与入口处。
            cur = Some(match sections.iter().position(|s| s.name == name) {
                Some(i) => i,
                None => {
                    sections.push(IniSection {
                        name,
                        keys: Vec::new(),
                    });
                    sections.len() - 1
                }
            });
            continue;
        }

        let (raw_key, value) = split_key_value(line)?;
        if raw_key.is_empty() {
            return None;
        }

        // **键名统一小写**（NFRP 兼容扩展；官方 `InsensitiveKeys: false` 其实
        // 只认 `ini` tag 里的小写键名，但 `Server_Addr` 在 NFRP 历来可用）。
        // 而这里原先严格区分大小写，于是 `admin_addr` / `Admin_Addr` /
        // `ADMIN_ADDR` 只有一种写法能生效。
        //
        // 特别注意**安全键**：`authentication_method`、`privilege_token`、
        //   `tls_enable` 这些键名写错大小写时，取值返回 `None` ⇒
        //   落到各自的默认值 ⇒ **安全配置静默失效**，而配置看起来"配了"。
        //   这与 TOML 路径的 `deny_unknown_fields`（拼错就报错）
        //   形成鲜明对比 —— INI 路径既大小写敏感、又不报未知键，
        //   两个特性叠加就成了"静默失效"的温床。
        //
        // `.truncate` 前的 `key` 已由 `split_key_value` 做过 trim；这里再做一次
        // `to_ascii_lowercase` 是幂等的，对已是小写的输入零影响。段名不再折小写。
        let key = raw_key.to_ascii_lowercase();

        // 段前内容归 DEFAULT 段（ini.v1 语义），它不会被当作代理
        let idx = match cur {
            Some(i) => i,
            None => {
                let i = sections.len();
                sections.push(IniSection {
                    name: DEFAULT_SECTION.to_string(),
                    keys: Vec::new(),
                });
                cur = Some(i);
                i
            }
        };
        let sec = &mut sections[idx];
        if let Some(slot) = sec.keys.iter_mut().find(|(k, _, _)| *k == key) {
            slot.2 = value.to_string(); // 键重复 → 取最后一个
        } else {
            sec.keys.push((key, raw_key.to_string(), value.to_string()));
        }
    }

    Some(Ini { sections })
}

// ---------------------------------------------------------------------------
// 取值助手
// ---------------------------------------------------------------------------

fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "y" | "on" => Some(true),
        "0" | "f" | "false" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

fn err(section: &str, key: &str, why: &str) -> Error {
    Error::Protocol(format!("ini 配置 [{section}] 的 {key} {why}"))
}

/// 字符串键：非空才写入。
fn put_str(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) {
    if let Some(v) = sec.non_empty(ini_key) {
        out.insert(native.to_string(), Value::String(v.to_string()));
    }
}

/// 官方 legacy INI 的整数解析是 go-ini `MapTo` → mapstructure **弱类型**：
///
/// * `server_port = 7000` / `"7000"` → 7000；
/// * `server_port = 7000.0` / `1e3` → go-ini 传字符串，mapstructure 先
///   `ParseInt(s, 0, 64)`，失败再 `ParseFloat` 后截断 → 7000 / 1000；
/// * `0x10` / `7_000` → `ParseInt` base 0（0x 十六进制、下划线）→ 16 / 7000；
/// * `7000.5` → 截断成 7000（不是报错）。
///
/// NFRP 原先直接 `str::parse::<i64>()`，只认纯十进制整数，上面这些官方
/// `frpc verify` 都过的写法会被拒。这里按 mapstructure WeakDecode 的顺序
/// 复刻：base-0 整数 → 整值/浮点截断 → 否则 `None`（调用方报"需要整数"）。
/// 非数字（`abc`）仍然报错、不会静默退回默认值。
fn parse_weak_int(raw: &str) -> Option<i64> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    // 纯十进制（含符号）；Rust 的 parse 不接受下划线，留给下面的 base-0 分支。
    if let Ok(n) = t.parse::<i64>() {
        return Some(n);
    }
    // Go `strconv.ParseInt(s, 0, 64)`：可选符号 + 0x/0o/0b/前导 0 八进制，
    // 数字之间允许下划线。
    let (neg, body) = match t.strip_prefix('-') {
        Some(b) => (true, b),
        None => match t.strip_prefix('+') {
            Some(b) => (false, b),
            None => (false, t),
        },
    };
    let clean: String = body.chars().filter(|c| *c != '_').collect();
    let prefixed = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
        .map(|d| (16, d))
        .or_else(|| {
            clean
                .strip_prefix("0o")
                .or_else(|| clean.strip_prefix("0O"))
                .map(|d| (8, d))
        })
        .or_else(|| {
            clean
                .strip_prefix("0b")
                .or_else(|| clean.strip_prefix("0B"))
                .map(|d| (2, d))
        })
        .or_else(|| {
            (clean.len() > 1 && clean.starts_with('0') && clean.chars().all(|c| c.is_digit(8)))
                .then(|| (8, &clean[1..]))
        });
    // `ParseInt(s, 0, 64)` 也接受十进制下划线写法（`7_000`）。
    let decimal_underscored = prefixed.is_none()
        && clean != body
        && !clean.is_empty()
        && clean.chars().all(|c| c.is_ascii_digit());
    let parsed = match prefixed {
        Some((radix, digits)) if !digits.is_empty() => i64::from_str_radix(digits, radix).ok(),
        _ if decimal_underscored => clean.parse::<i64>().ok(),
        _ => None,
    };
    if let Some(n) = parsed {
        return if neg { n.checked_neg() } else { Some(n) };
    }
    // mapstructure 回退到 `ParseFloat` 后转 `int64`（向零截断）。
    let f = t.parse::<f64>().ok()?;
    if f.is_finite() && f >= i64::MIN as f64 && f < 9_223_372_036_854_775_808.0 {
        Some(f.trunc() as i64)
    } else {
        None
    }
}

/// 整数键：非空才写入，写不进去就报错（对齐 ini 的 `MapTo` 行为：
/// 类型不对是**错误**，不是静默忽略）。
fn put_int(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) -> Result<()> {
    let Some(raw) = sec.non_empty(ini_key) else {
        return Ok(());
    };
    let n: i64 = parse_weak_int(raw)
        .ok_or_else(|| err(&sec.name, ini_key, &format!("需要整数，实际是 {raw:?}")))?;
    out.insert(native.to_string(), Value::Integer(n));
    Ok(())
}

/// 整数键，接受多个候选的 INI 键名（按顺序优先，第一个非空者生效）。
///
/// `IniSection` 的键名在解析时折叠成 ASCII 小写，所以 camelCase 的键要以
/// 全小写形式传入（`maxClockSkewSecs` → `maxclockskewsecs`）。同一配置项
/// 同时有 camelCase 与 snake_case 两种写法时，调用方把原生 snake_case 放
/// 前面即可保持「原生键优先」。
fn put_int_any(
    out: &mut toml::Table,
    sec: &IniSection,
    ini_keys: &[&str],
    native: &str,
) -> Result<()> {
    let Some((ini_key, raw)) = ini_keys
        .iter()
        .find_map(|key| sec.non_empty(key).map(|raw| (*key, raw)))
    else {
        return Ok(());
    };
    let n: i64 = parse_weak_int(raw)
        .ok_or_else(|| err(&sec.name, ini_key, &format!("需要整数，实际是 {raw:?}")))?;
    out.insert(native.to_string(), Value::Integer(n));
    Ok(())
}

/// 布尔键：非空才写入。
fn put_bool(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) -> Result<()> {
    let Some(raw) = sec.non_empty(ini_key) else {
        return Ok(());
    };
    let b =
        parse_bool(raw).ok_or_else(|| err(&sec.name, ini_key, &format!("不是布尔值：{raw:?}")))?;
    out.insert(native.to_string(), Value::Boolean(b));
    Ok(())
}

/// 取布尔键，缺省时用 `default` —— 给"frp 默认值与 NFrp 不同"的几项用。
fn bool_or(sec: &IniSection, ini_key: &str, default: bool) -> Result<bool> {
    match sec.non_empty(ini_key) {
        Some(raw) => {
            parse_bool(raw).ok_or_else(|| err(&sec.name, ini_key, &format!("不是布尔值：{raw:?}")))
        }
        None => Ok(default),
    }
}

/// 逗号分隔列表（对齐 ini.v1 把 `[]string` 按 `,` 切开的行为）。
fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// 取逗号分隔列表键。
fn put_list(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) {
    if let Some(raw) = sec.non_empty(ini_key) {
        let items = split_list(raw);
        if !items.is_empty() {
            out.insert(
                native.to_string(),
                Value::Array(items.into_iter().map(Value::String).collect()),
            );
        }
    }
}

/// 取 `前缀_xxx` 形式的键，产出一张子表（`meta_*` / `plugin_*`）。
fn collect_prefixed(sec: &IniSection, prefix: &str) -> toml::Table {
    sec.with_prefix(prefix)
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect()
}

/// IPv6 字面量必须带方括号（`::1` + `22` → `[::1]:22`）。
fn join_host_port(host: &str, port: i64) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

// ---------------------------------------------------------------------------
// [common] → NFrp 原生顶层配置
// ---------------------------------------------------------------------------

/// 把 `[common]` 段搬成 NFrp 原生的客户端顶层键。
///
/// 对应 `legacy.ClientCommonConf` + `Convert_ClientCommonConf_To_v1`，**只搬
/// NFrp 真正有对应字段的部分**；剩下的（`admin_*` 面板、`quic_*` 之类）按
/// frp 的 `strict=false` 语义忽略。`start` 现已映射到 `ClientConfig.start`
/// （`parse_client_rendered` 会按它过滤代理 / 访客），`includes` 也已支持。
///
/// 专门说明两个**不能照搬 NFrp 默认值**的项，理由见模块文档。
fn common_section_to_table(sec: &IniSection, out: &mut toml::Table) -> Result<()> {
    put_str(out, sec, "server_addr", "server_addr");
    put_int(out, sec, "server_port", "server_port")?;
    put_str(out, sec, "user", "user");
    put_str(out, sec, "token", "token");
    put_str(out, sec, "nat_hole_stun_server", "nat_hole_stun_server");
    put_str(out, sec, "http_proxy", "proxy_url");
    put_str(out, sec, "dns_server", "dns_server");
    put_int(out, sec, "udp_packet_size", "udp_packet_size")?;
    put_list(out, sec, "includes", "includes");
    // 官方 legacy `[common] start = name1,name2`：非空时只启动点名的代理/访客。
    put_list(out, sec, "start", "start");
    put_str(out, sec, "tls_cert_file", "certFile");
    put_str(out, sec, "tls_key_file", "keyFile");
    put_str(out, sec, "tls_trusted_ca_file", "trustedCaFile");

    // 官方 `Convert_ClientCommonConf_To_v1`：认证方式与 OIDC 客户端字段
    // 全部进入 native `auth` 表。原先这里只写了 token，导致 OIDC 配置
    // 悄悄退化成空 token（等同无认证）。
    let mut auth = toml::Table::new();
    put_str(&mut auth, sec, "authentication_method", "method");
    put_str(&mut auth, sec, "token", "token");
    let mut scopes: Vec<Value> = Vec::new();
    if bool_or(sec, "authenticate_heartbeats", false)? {
        scopes.push(Value::String("HeartBeats".to_string()));
    }
    if bool_or(sec, "authenticate_new_work_conns", false)? {
        scopes.push(Value::String("NewWorkConns".to_string()));
    }
    if !scopes.is_empty() {
        auth.insert("additionalScopes".to_string(), Value::Array(scopes));
    }
    let mut oidc = toml::Table::new();
    put_str(&mut oidc, sec, "oidc_client_id", "clientID");
    put_str(&mut oidc, sec, "oidc_client_secret", "clientSecret");
    put_str(&mut oidc, sec, "oidc_audience", "audience");
    put_str(&mut oidc, sec, "oidc_scope", "scope");
    put_str(
        &mut oidc,
        sec,
        "oidc_token_endpoint_url",
        "tokenEndpointURL",
    );
    let extra_params = collect_prefixed(sec, "oidc_additional_");
    if !extra_params.is_empty() {
        oidc.insert(
            "additionalEndpointParams".to_string(),
            Value::Table(extra_params),
        );
    }
    if !oidc.is_empty() {
        auth.insert("oidc".to_string(), Value::Table(oidc));
    }
    if !auth.is_empty() {
        out.insert("auth".to_string(), Value::Table(auth));
    }

    // 官方 legacy 的 `admin_*` 面板字段 → native `[webServer]`。
    let mut web = toml::Table::new();
    put_str(&mut web, sec, "admin_addr", "addr");
    put_int(&mut web, sec, "admin_port", "port")?;
    put_str(&mut web, sec, "admin_user", "user");
    put_str(&mut web, sec, "admin_pwd", "password");
    put_str(&mut web, sec, "assets_dir", "assets_dir");
    put_bool(&mut web, sec, "pprof_enable", "pprof_enable")?;
    if !web.is_empty() {
        out.insert("webServer".to_string(), Value::Table(web));
    }

    put_int(out, sec, "heartbeat_interval", "heartbeat_interval")?;
    put_int(out, sec, "heartbeat_timeout", "heartbeat_timeout")?;
    put_int(out, sec, "reconnect_interval", "reconnect_interval")?;
    // 连接服务端的超时与本机出口绑定（官方 legacy 同名键，
    // 见 `legacy/conversion.go` 的 `out.Transport.DialServerTimeout` /
    // `ConnectServerLocalIP` 两行）。
    put_int(out, sec, "dial_server_timeout", "dial_server_timeout")?;
    put_str(
        out,
        sec,
        "connect_server_local_ip",
        "connect_server_local_ip",
    );
    // TCP keepalive / yamux 保活（官方 legacy 同名键，
    // 见 `legacy/conversion.go` 的 `out.Transport.DialServerKeepAlive` /
    // `TCPMuxKeepaliveInterval` 两行）。
    put_int(out, sec, "dial_server_keepalive", "dial_server_keepalive")?;
    put_int(
        out,
        sec,
        "tcp_mux_keepalive_interval",
        "tcp_mux_keepalive_interval",
    )?;
    put_int(out, sec, "pool_count", "pool_count")?;
    put_bool(out, sec, "tcp_mux", "tcp_mux")?;
    put_str(out, sec, "log_level", "log_level");
    // 日志落盘：官方 `Convert_ClientCommonConf_To_v1` 里是
    // `out.Log.To = conf.LogFile`（LogFile 默认 "console"），**完全不看** `log_way`
    // —— 所以这里也只认 `log_file`，语义与官方逐字一致。
    put_str(out, sec, "log_file", "log_to");
    put_int(out, sec, "log_max_days", "max_days")?;
    // 官方 legacy 的 `disable_log_color` → v1 的 `log.disablePrintColor`
    // （`conversion.go:70` 同一行）。
    put_bool(out, sec, "disable_log_color", "disable_print_color")?;
    put_str(out, sec, "tls_server_name", "tls_server_name");

    // 传输协议：INI 里叫 `protocol`（tcp / kcp / quic / websocket / wss），
    // NFrp 叫 `transport_protocol`（只实现了 tcp / quic）。
    put_str(out, sec, "protocol", "transport_protocol");

    // frp legacy 的 `tls_enable` 默认 **true**（v0.50 起），NFrp 自身默认 false。
    //   缺省时必须显式补 true，否则樱花那种不写 tls_enable 的配置会变成明文握手。
    let tls_enable = bool_or(sec, "tls_enable", true)?;
    out.insert("tls_enable".to_string(), Value::Boolean(tls_enable));

    // `disable_custom_tls_first_byte` 默认 true，而 NFrp 的
    //   `tls_custom_first_byte` **语义相反**，所以取反后写。
    let disable_first_byte = bool_or(sec, "disable_custom_tls_first_byte", true)?;
    out.insert(
        "tls_custom_first_byte".to_string(),
        Value::Boolean(!disable_first_byte),
    );

    // `login_fail_exit` 两边默认值恰好都是 true，但仍显式写一遍，
    // 免得将来某一边改了默认值就悄悄漂掉。
    let login_fail_exit = bool_or(sec, "login_fail_exit", true)?;
    out.insert(
        "login_fail_exit".to_string(),
        Value::Boolean(login_fail_exit),
    );

    // `meta_xxx` → Login.metas（frp 的 `GetMapWithoutPrefix(keys, "meta_")`）
    let metas = collect_prefixed(sec, "meta_");
    if !metas.is_empty() {
        out.insert("metas".to_string(), Value::Table(metas));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 代理段 → NFrp 原生 [[proxies]]
// ---------------------------------------------------------------------------

/// 官方 `legacy.proxyConfTypeMap` 里承认的代理类型。
const LEGACY_PROXY_TYPES: &[&str] = &[
    "tcp", "udp", "tcpmux", "http", "https", "stcp", "xtcp", "sudp",
];

/// 把一条代理段搬成 NFrp 原生的 `[[proxies]]` 记录。
///
/// 对应 `legacy.NewProxyConfFromIni` + `BaseProxyConf.decorate` +
/// `Convert_ProxyConf_To_v1`。要点：
///
/// * 段名就是代理名（`decorate` 里的 `cfg.ProxyName = name`）；
/// * `type` 缺省是 **tcp**（不是 NFrp 的"必填"）；
/// * `local_ip` + `local_port` 两段 → `local_addr = "ip:port"`；
///   `local_ip` 缺省补 `127.0.0.1`（对齐 v1 的 `Complete()`）；
/// * `meta_xxx` → 代理级 `metas`（进 `NewProxy.metas`，**不是**登录 metas）；
/// * `plugin_xxx` → NFrp 的 `plugin_*` 平铺字段。
fn proxy_section_to_table(sec: &IniSection) -> Result<toml::Table> {
    let mut t = toml::Table::new();

    t.insert("name".to_string(), Value::String(sec.name.clone()));

    // `type` 缺省按 frp 取 tcp
    let ty = sec.non_empty("type").unwrap_or("tcp").to_ascii_lowercase();
    if !LEGACY_PROXY_TYPES.contains(&ty.as_str()) {
        return Err(err(
            &sec.name,
            "type",
            &format!("不是合法的代理类型：{ty:?}"),
        ));
    }
    // Round 23：tcpmux 早就在 TOML 路径实现了（`reject_bad_tcpmux` /
    // `server/src/serve/register.rs` 都按 `tcpmux = "httpconnect"` 处理），
    // 但 INI 转换这里一直留着建项目初期的"尚未实现"硬拦截 —— 于是官方
    // `conf/legacy/frpc_legacy_full.ini` 的 `[tcpmuxhttpconnect]` 段被
    // `nfrp-client verify` 拒掉（官方 rc0）。这里只做**结构映射**，真正的
    // 必填约束（multiplexer / 域名）由随后统一的 TOML 结构化校验报，口径与
    // 官方一致，不会再出现"INI 说自己不支持、TOML 却能跑"的分叉。
    t.insert("type".to_string(), Value::String(ty));

    // 本机地址：两段合并成一段。`local_port` 缺省按 0（插件代理用不到它）。
    let host = sec.non_empty("local_ip").unwrap_or("127.0.0.1");
    let port: i64 = match sec.non_empty("local_port") {
        Some(raw) => parse_weak_int(raw).ok_or_else(|| {
            err(
                &sec.name,
                "local_port",
                &format!("需要整数，实际是 {raw:?}"),
            )
        })?,
        None => 0,
    };
    t.insert(
        "local_addr".to_string(),
        Value::String(join_host_port(host, port)),
    );

    put_int(&mut t, sec, "remote_port", "remote_port")?;
    put_list(&mut t, sec, "custom_domains", "custom_domains");
    put_str(&mut t, sec, "subdomain", "subdomain");
    put_list(&mut t, sec, "locations", "locations");
    put_str(&mut t, sec, "http_user", "http_user");
    put_str(&mut t, sec, "http_pwd", "http_pwd");
    put_str(&mut t, sec, "host_header_rewrite", "host_header_rewrite");
    // 官方 INI 里 http 与 tcpmux 都认 `route_by_http_user`，tcpmux 还要 `multiplexer`
    // （`pkg/config/legacy/proxy.go` 的 `HTTPProxyConf` / `TCPMuxProxyConf`）
    put_str(&mut t, sec, "route_by_http_user", "route_by_http_user");
    put_str(&mut t, sec, "multiplexer", "multiplexer");

    put_str(&mut t, sec, "group", "group");
    put_str(&mut t, sec, "group_key", "group_key");

    put_str(&mut t, sec, "bandwidth_limit", "bandwidth_limit");
    put_str(&mut t, sec, "bandwidth_limit_mode", "bandwidth_limit_mode");

    // 数据面加密 / 压缩 / PROXY protocol（官方 `Convert_ProxyConf_To_v1_Base`
    // 的 `out.Transport.UseEncryption / UseCompression / ProxyProtocolVersion`）。
    //
    // NFrp 的 `ProxyConfig` 把 `use_encryption` / `use_compression` 存在代理顶层
    // （官方 TOML 的 `[proxies.transport]` 由 `frp_config` 归一化搬到这里），
    // 所以 INI 转换产物必须写顶层：若照抄官方嵌套 `transport`，这两个键会被
    // serde 当成未知字段静默丢掉。`proxyProtocolVersion` 则按官方放进 transport。
    t.insert(
        "use_encryption".to_string(),
        Value::Boolean(bool_or(sec, "use_encryption", false)?),
    );
    t.insert(
        "use_compression".to_string(),
        Value::Boolean(bool_or(sec, "use_compression", false)?),
    );
    if let Some(v) = sec.non_empty("proxy_protocol_version") {
        let mut transport = toml::Table::new();
        transport.insert(
            "proxyProtocolVersion".to_string(),
            Value::String(v.to_string()),
        );
        t.insert("transport".to_string(), Value::Table(transport));
    }

    put_str(&mut t, sec, "health_check_type", "health_check_type");
    put_int(
        &mut t,
        sec,
        "health_check_timeout_s",
        "health_check_timeout_s",
    )?;
    put_int(
        &mut t,
        sec,
        "health_check_max_failed",
        "health_check_max_failed",
    )?;
    put_int(
        &mut t,
        sec,
        "health_check_interval_s",
        "health_check_interval_s",
    )?;
    put_str(&mut t, sec, "health_check_url", "health_check_url");

    // stcp / xtcp：`sk` → `secret_key`，`allow_users` 是逗号分隔
    put_str(&mut t, sec, "sk", "secret_key");
    put_list(&mut t, sec, "allow_users", "allow_users");

    // 代理级 metas（`meta_xxx`，进 NewProxy.metas）
    let metas = collect_prefixed(sec, "meta_");
    if !metas.is_empty() {
        t.insert("metas".to_string(), Value::Table(metas));
    }

    // 插件：`plugin = socks5` + `plugin_xxx` 参数。
    // NFrp 的插件字段是平铺的，所以要把 frp 那套按插件不同的参数名
    // （socks5 用 plugin_user / http_proxy 用 plugin_http_user）归一到同一组字段。
    put_str(&mut t, sec, "plugin", "plugin");
    if let Some(v) = sec.non_empty("plugin_local_path") {
        t.insert(
            "plugin_local_path".to_string(),
            Value::String(v.to_string()),
        );
    }
    if let Some(v) = sec.non_empty("plugin_strip_prefix") {
        t.insert(
            "plugin_strip_prefix".to_string(),
            Value::String(v.to_string()),
        );
    }
    // unix_domain_socket 插件用 plugin_unix_path 指套接字
    if !t.contains_key("plugin_local_path") {
        if let Some(v) = sec.non_empty("plugin_unix_path") {
            t.insert(
                "plugin_local_path".to_string(),
                Value::String(v.to_string()),
            );
        }
    }
    // 用户名/密码：优先 socks5 的 `plugin_user`，退回 http_proxy / static_file 的 `plugin_http_user`
    if let Some(v) = sec
        .non_empty("plugin_user")
        .or_else(|| sec.non_empty("plugin_http_user"))
    {
        t.insert("plugin_user".to_string(), Value::String(v.to_string()));
    }
    if let Some(v) = sec
        .non_empty("plugin_passwd")
        .or_else(|| sec.non_empty("plugin_http_passwd"))
    {
        t.insert("plugin_passwd".to_string(), Value::String(v.to_string()));
    }

    // 桥接插件（`http2https` / `https2http` / `https2https`）的其余参数。
    //
    // 官方 `Convert_ProxyConf_To_v1_Base`（legacy/conversion.go）对这三类插件
    // 还会搬 `LocalAddr` / `CrtPath` / `KeyPath` / `HostHeaderRewrite`，并把
    // `plugin_header_<Name>` 变成 `RequestHeaders.Set`。漏掉它们时 `verify`
    // 照样通过，但每条工作连接都会失败（localAddr 为空 / 证书路径为空），
    // 或者后端收到错误的 Host、缺少必要的请求头。
    put_str(&mut t, sec, "plugin_local_addr", "plugin_local_addr");
    put_str(&mut t, sec, "plugin_crt_path", "plugin_crt_path");
    put_str(&mut t, sec, "plugin_key_path", "plugin_key_path");
    put_str(
        &mut t,
        sec,
        "plugin_host_header_rewrite",
        "plugin_host_header_rewrite",
    );
    // `plugin_header_<Name>` → `plugin_request_headers`（官方 requestHeaders.set）。
    // 头名保留原始大小写（`plugin_header_X-From-Where` → `X-From-Where`）。
    let headers = sec.with_prefix_preserve_case("plugin_header_");
    if !headers.is_empty() {
        let headers: toml::Table = headers
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        t.insert("plugin_request_headers".to_string(), Value::Table(headers));
    }

    Ok(t)
}

// ---------------------------------------------------------------------------
// 访客段 → NFrp 原生 [[visitors]]
// ---------------------------------------------------------------------------

/// 官方 `legacy.visitorConfTypeMap` 里承认的访客类型。
const LEGACY_VISITOR_TYPES: &[&str] = &["stcp", "xtcp", "sudp"];

/// 把一条 `role = visitor` 的段搬成 `[[visitors]]`。
///
/// 对应 `legacy.BaseVisitorConf` + `Convert_VisitorConf_To_v1`。
/// `bind_addr` 缺省补 `127.0.0.1`（frp 的 `unmarshalFromIni` 就是这么干的）。
fn visitor_section_to_table(sec: &IniSection) -> Result<toml::Table> {
    let mut t = toml::Table::new();

    t.insert("name".to_string(), Value::String(sec.name.clone()));

    let ty = sec.non_empty("type").unwrap_or("").to_ascii_lowercase();
    if !LEGACY_VISITOR_TYPES.contains(&ty.as_str()) {
        return Err(err(
            &sec.name,
            "type",
            &format!("不是合法的访客类型（stcp/xtcp/sudp）：{ty:?}"),
        ));
    }
    let is_xtcp = ty == "xtcp";
    t.insert("type".to_string(), Value::String(ty));

    put_str(&mut t, sec, "server_name", "server_name");
    put_str(&mut t, sec, "server_user", "server_user");
    put_str(&mut t, sec, "sk", "secret_key");
    put_int(&mut t, sec, "bind_port", "bind_port")?;

    let bind_addr = sec.non_empty("bind_addr").unwrap_or("127.0.0.1");
    t.insert(
        "bind_addr".to_string(),
        Value::String(bind_addr.to_string()),
    );
    // 官方 `legacy.XTCPVisitorConf` 的 fallback_to / fallback_timeout_ms
    // （`Convert_VisitorConf_To_v1` 会原样搬进 v1 visitor 的 fallback 字段）。
    put_str(&mut t, sec, "fallback_to", "fallback_to");
    put_int(&mut t, sec, "fallback_timeout_ms", "fallback_timeout_ms")?;
    // 官方 `legacy.XTCPVisitorConf` 的其余调优字段（v0.72.1 运行时已接通）。
    if is_xtcp {
        put_str(&mut t, sec, "protocol", "protocol");
        put_bool(&mut t, sec, "keep_tunnel_open", "keep_tunnel_open")?;
        put_int(&mut t, sec, "max_retries_an_hour", "max_retries_an_hour")?;
        put_int(&mut t, sec, "min_retry_interval", "min_retry_interval")?;
    }

    // 官方 `Convert_VisitorConf_To_v1_Base`：visitor 的加密/压缩进
    // `[visitors.transport]`（`VisitorTransportConfig`）。漏掉这两个键时
    // 配置照样能解析，但访客到 frps 的数据面会静默变成明文/未压缩。
    let mut transport = toml::Table::new();
    transport.insert(
        "useEncryption".to_string(),
        Value::Boolean(bool_or(sec, "use_encryption", false)?),
    );
    transport.insert(
        "useCompression".to_string(),
        Value::Boolean(bool_or(sec, "use_compression", false)?),
    );
    t.insert("transport".to_string(), Value::Table(transport));

    Ok(t)
}

// ---------------------------------------------------------------------------
// range: 模板
// ---------------------------------------------------------------------------

/// 解析端口区间串：`6000`、`6000-6005`、`6000-6005,7000`。
///
/// 迁移自 `pkg/util/util.ParseRangeNumbers`，行为逐条对齐：
/// 以 `,` 分段、每段再以 `-` 切 1 或 2 个数、区间为闭区间、`max < min` 视为非法。
pub fn parse_range_numbers(range_str: &str) -> Result<Vec<i64>> {
    let mut numbers = Vec::new();
    for num_range in range_str.trim().split(',') {
        let parts: Vec<&str> = num_range.split('-').collect();
        match parts.len() {
            1 => {
                let n: i64 = parts[0]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                numbers.push(n);
            }
            2 => {
                let min: i64 = parts[0]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                let max: i64 = parts[1]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                if max < min {
                    return Err(Error::Protocol(format!(
                        "端口区间非法（上界小于下界）：{num_range:?}"
                    )));
                }
                numbers.extend(min..=max);
            }
            _ => {
                return Err(Error::Protocol(format!("端口区间非法：{num_range:?}")));
            }
        }
    }
    Ok(numbers)
}

/// 是否 `[range:...]` 模板段。与官方 `strings.HasPrefix(name, "range:")` 一样
/// **区分大小写**：段名保留原始拼写后，`[Range:Web]` 在官方不是模板段，这里也不当模板。
fn is_range_section_name(name: &str) -> bool {
    name.starts_with("range:")
}

/// 展开 `[range:名字]` 模板段。
///
/// 迁移自 `legacy.renderRangeProxyTemplates`：把 `local_port` / `remote_port`
/// 的区间**按位配对**，生成 `名字_0`、`名字_1`… 这些新段（追加在文件末尾，
/// 与官方的 `f.NewSection` 一致），原 `range:` 段本身不参与后续遍历。
/// 前缀保留段名里的原始大小写（`[range:Web]` → `Web_0`）。
fn expand_range_sections(ini: &Ini) -> Result<Vec<IniSection>> {
    let mut out: Vec<IniSection> = ini.sections().to_vec();

    for sec in ini
        .sections()
        .iter()
        .filter(|s| is_range_section_name(&s.name))
    {
        let local_raw = sec.non_empty("local_port").unwrap_or("");
        let remote_raw = sec.non_empty("remote_port").unwrap_or("");
        if local_raw.is_empty() || remote_raw.is_empty() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port 或 remote_port 为空，range 模板必须两个都给",
                sec.name
            )));
        }

        let locals = parse_range_numbers(local_raw)?;
        let remotes = parse_range_numbers(remote_raw)?;
        if locals.len() != remotes.len() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port 与 remote_port 数量不一致（{} vs {}）",
                sec.name,
                locals.len(),
                remotes.len()
            )));
        }
        if locals.is_empty() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port / remote_port 为空区间",
                sec.name
            )));
        }

        let prefix = sec
            .name
            .strip_prefix("range:")
            .unwrap_or(&sec.name)
            .trim()
            .to_string();
        for i in 0..locals.len() {
            let mut t = sec.clone();
            t.name = format!("{prefix}_{i}");
            t.set("local_port", locals[i].to_string());
            t.set("remote_port", remotes[i].to_string());
            out.push(t);
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// 入口：INI 文本 → 原生值树
// ---------------------------------------------------------------------------

/// 一份 legacy INI 客户端配置 → NFrp 原生键名的 [`toml::Value`]。
///
/// 对应 `legacy.ParseClientConfig` → `Convert_*_To_v1` 的整条链路。
pub fn legacy_client_to_value(text: &str) -> Result<Value> {
    let ini = parse_ini(text)
        .ok_or_else(|| Error::Protocol("不是合法的 ini 配置（存在无法解析的行）".to_string()))?;
    let common = ini
        .common_section()
        .ok_or_else(|| Error::Protocol("配置里找不到 [common] 段".to_string()))?;
    // 真正被选中的 common 段名：优先精确小写 `common`，否则是兼容扩展的
    // `[Common]` / `[COMMON]`。`[common]` 与 `[Common]` 同时存在时只跳过前者，
    // 后者仍是一条普通代理（与官方只把小写 `common` 当公共段一致）。
    let common_name = common.name.clone();

    let mut root = toml::Table::new();
    common_section_to_table(common, &mut root)?;

    let sections = expand_range_sections(&ini)?;

    let mut proxies: Vec<Value> = Vec::new();
    let mut visitors: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for sec in &sections {
        // `DEFAULT`（段前裸键）、被选中的 common 段与 `range:` 模板不是代理。
        if sec.name == common_name
            || sec.name == DEFAULT_SECTION
            || is_range_section_name(&sec.name)
        {
            continue;
        }

        // 对齐官方 `validateNoDuplicateNames`：同名代理会被静默覆盖、
        // 永远不启动，所以宁可报错。
        if !seen.insert(sec.name.clone()) {
            return Err(Error::Protocol(format!(
                "代理名 [{}] 重复（原版 frp 会拒绝这种配置）",
                sec.name
            )));
        }

        // `role` 缺省是 server（= 代理）
        match sec.non_empty("role").unwrap_or("server") {
            "server" => proxies.push(Value::Table(proxy_section_to_table(sec)?)),
            "visitor" => visitors.push(Value::Table(visitor_section_to_table(sec)?)),
            other => {
                return Err(Error::Protocol(format!(
                    "[{}] 的 role 只能是 server 或 visitor，实际是 {other:?}",
                    sec.name
                )))
            }
        }
    }

    if !proxies.is_empty() {
        root.insert("proxies".to_string(), Value::Array(proxies));
    }
    if !visitors.is_empty() {
        root.insert("visitors".to_string(), Value::Array(visitors));
    }

    Ok(Value::Table(root))
}

/// 一份 legacy INI 服务端配置 → NFrp 原生键名的 [`toml::Value`]。
///
/// 对应 `legacy.ServerCommonConf` + `Convert_ServerCommonConf_To_v1`。
/// 同样只搬 NFrp 有对应字段的部分；`[plugin.<name>]` 段按官方
/// `UnmarshalServerConfFromIni` 转成 `httpPlugins`。
pub fn legacy_server_to_value(text: &str) -> Result<Value> {
    let ini = parse_ini(text)
        .ok_or_else(|| Error::Protocol("不是合法的 ini 配置（存在无法解析的行）".to_string()))?;
    let common = ini
        .common_section()
        .ok_or_else(|| Error::Protocol("配置里找不到 [common] 段".to_string()))?;

    let mut root = toml::Table::new();
    let out = &mut root;

    put_str(out, common, "bind_addr", "bind_addr");
    // 数据面监听地址（官方 `conversion.go:111`：
    // `out.ProxyBindAddr = conf.ProxyBindAddr`）。
    put_str(out, common, "proxy_bind_addr", "proxy_bind_addr");
    put_int(out, common, "bind_port", "bind_port")?;
    put_str(out, common, "token", "token");
    put_int(out, common, "kcp_bind_port", "kcp_bind_port")?;
    put_int(out, common, "quic_bind_port", "quic_bind_port")?;
    put_int(out, common, "udp_packet_size", "udp_packet_size")?;
    put_int(
        out,
        common,
        "nat_hole_analysis_data_reserve_hours",
        "nathole_analysis_data_reserve_hours",
    )?;
    put_str(out, common, "tls_cert_file", "certFile");
    put_str(out, common, "tls_key_file", "keyFile");
    put_str(out, common, "tls_trusted_ca_file", "trustedCaFile");

    // 官方 legacy → v1 的认证转换：method / additionalScopes / OIDC。
    let mut auth = toml::Table::new();
    put_str(&mut auth, common, "authentication_method", "method");
    put_str(&mut auth, common, "token", "token");
    let mut scopes: Vec<Value> = Vec::new();
    if bool_or(common, "authenticate_heartbeats", false)? {
        scopes.push(Value::String("HeartBeats".to_string()));
    }
    if bool_or(common, "authenticate_new_work_conns", false)? {
        scopes.push(Value::String("NewWorkConns".to_string()));
    }
    if !scopes.is_empty() {
        auth.insert("additionalScopes".to_string(), Value::Array(scopes));
    }
    let mut oidc = toml::Table::new();
    put_str(&mut oidc, common, "oidc_issuer", "issuer");
    put_str(&mut oidc, common, "oidc_audience", "audience");
    put_bool(
        &mut oidc,
        common,
        "oidc_skip_expiry_check",
        "skipExpiryCheck",
    )?;
    put_bool(
        &mut oidc,
        common,
        "oidc_skip_issuer_check",
        "skipIssuerCheck",
    )?;
    if !oidc.is_empty() {
        auth.insert("oidc".to_string(), Value::Table(oidc));
    }
    if !auth.is_empty() {
        out.insert("auth".to_string(), Value::Table(auth));
    }
    put_str(out, common, "log_level", "log_level");
    put_int(out, common, "vhost_http_port", "vhost_http_port")?;
    put_int(out, common, "vhost_https_port", "vhost_https_port")?;
    put_str(out, common, "subdomain_host", "subdomain_host");
    put_bool(out, common, "tcp_mux", "tcp_mux")?;
    put_int(out, common, "heartbeat_timeout", "heartbeat_timeout")?;
    // 等用户连接配工作连接的超时 + 单客户端空闲池上限（
    // 官方 `conversion.go:140/147`）。
    put_int(out, common, "user_conn_timeout", "user_conn_timeout")?;
    put_int(out, common, "max_pool_count", "max_pool_count")?;
    // yamux 保活间隔 + 主端口 TCP keepalive（
    // 官方 `conversion.go:145/146`）。
    put_int(
        out,
        common,
        "tcp_mux_keepalive_interval",
        "tcp_mux_keepalive_interval",
    )?;
    put_int(out, common, "tcp_keepalive", "tcp_keepalive")?;
    // frp 的 `tls_only`（强制客户端走 TLS）对应 NFrp 的 `tls_force`
    put_bool(out, common, "tls_only", "tls_force")?;

    // ---- 虚拟主机 ----
    put_int(out, common, "vhost_http_timeout", "vhost_http_timeout")?;
    put_str(out, common, "custom_404_page", "custom_404_page");
    // tcpmux： INI 里的键是 `tcpmux_httpconnect_port`（`http` 与 `connect`
    // 之间**没有**下划线），照 TOML 的 `tcpmux_http_connect_port` 去查会一个都
    // 匹配不到 —— 于是老 frps.ini 的 tcpmux 端口被静默丢掉，tcpmux 代理全部注册失败。
    put_int(
        out,
        common,
        "tcpmux_httpconnect_port",
        "tcpmux_http_connect_port",
    )?;
    put_bool(out, common, "tcpmux_passthrough", "tcpmux_passthrough")?;

    // ---- 端口管控（安全相关）----
    //
    // 官方这里写的是 `out.AllowPorts, _ = types.NewPortsRangeSliceFromString(...)`
    //   —— 解析错误被**吞掉**，AllowPorts 变成空集合，语义正好是"所有端口都允许"。
    //   一份把 `allow_ports = 22,3306` 写错一个字符的 frps.ini，在官方那边会
    //   **静默放开全部端口**。这里反过来：解析失败直接报错，绝不降级成"不限制"。
    if let Some(s) = common.non_empty("allow_ports") {
        let rs = crate::config::parse_port_ranges(s)
            .map_err(|e| Error::Protocol(format!("[common] allow_ports 解析失败：{e}")))?;
        let arr: Vec<Value> = rs
            .iter()
            .map(|r| {
                let mut t = toml::Table::new();
                if r.start == r.end {
                    t.insert("single".to_string(), Value::Integer(r.start as i64));
                } else {
                    t.insert("start".to_string(), Value::Integer(r.start as i64));
                    t.insert("end".to_string(), Value::Integer(r.end as i64));
                }
                Value::Table(t)
            })
            .collect();
        out.insert("allow_ports".to_string(), Value::Array(arr));
    }
    put_int(out, common, "max_ports_per_client", "max_ports_per_client")?;
    // 登录时间戳允许偏差：文档与 `check_freshness` 的报错文案写 camelCase
    // `maxClockSkewSecs`，NFrp 原生是 `max_clock_skew_secs`。legacy INI 的
    // 键名会折成小写，所以 camelCase 按 `maxclockskewsecs` 查。此前这里没有
    // 映射：两种写法都被静默丢弃，运维照着报错改 INI 也不生效。
    put_int_any(
        out,
        common,
        &["max_clock_skew_secs", "maxclockskewsecs"],
        "max_clock_skew_secs",
    )?;
    put_bool(
        out,
        common,
        "detailed_errors_to_client",
        "detailed_errors_to_client",
    )?;

    // ---- 日志 ----
    // 同客户端：官方 `out.Log.To = conf.LogFile`，不看 `log_way`。
    put_str(out, common, "log_file", "log_to");
    put_int(out, common, "log_max_days", "max_days")?;
    // `disable_log_color` → `log.disablePrintColor`（`conversion.go:135`）。
    put_bool(out, common, "disable_log_color", "disable_print_color")?;

    // 内置面板：frp 叫 dashboard_*，NFrp 也叫 dashboard_*
    put_int(out, common, "dashboard_port", "dashboard_port")?;
    put_str(out, common, "dashboard_user", "dashboard_user");
    put_str(out, common, "dashboard_pwd", "dashboard_pwd");
    put_bool(out, common, "enable_prometheus", "enable_prometheus")?;
    put_str(out, common, "assets_dir", "assets_dir");
    put_bool(out, common, "pprof_enable", "pprofEnable")?;

    // 官方 `WebServer.Addr = conf.DashboardAddr` 等字段。即使旧测试仍看
    // 顶层 dashboard_*，实际监听的地址/HTTPS/pprof 由 `[webServer]` 生效。
    let has_dashboard_fields = common.non_empty("dashboard_addr").is_some()
        || common.non_empty("dashboard_port").is_some()
        || common.non_empty("dashboard_user").is_some()
        || common.non_empty("dashboard_pwd").is_some()
        || common.non_empty("dashboard_tls_mode").is_some();
    if has_dashboard_fields {
        let mut web = toml::Table::new();
        // 官方 legacy 的 DashboardAddr 默认 0.0.0.0（与非 legacy 的
        // WebServerConfig 默认 127.0.0.1 不同）。
        let dash_addr = common
            .non_empty("dashboard_addr")
            .unwrap_or("0.0.0.0")
            .to_string();
        web.insert("addr".to_string(), Value::String(dash_addr));
        put_int(&mut web, common, "dashboard_port", "port")?;
        put_str(&mut web, common, "dashboard_user", "user");
        put_str(&mut web, common, "dashboard_pwd", "password");
        if bool_or(common, "dashboard_tls_mode", false)? {
            let mut tls = toml::Table::new();
            put_str(&mut tls, common, "dashboard_tls_cert_file", "certFile");
            put_str(&mut tls, common, "dashboard_tls_key_file", "keyFile");
            web.insert("tls".to_string(), Value::Table(tls));
        }
        out.insert("webServer".to_string(), Value::Table(web));
    }

    // ---- HTTP 插件：`[plugin.<name>]` 段 ----
    //
    // 官方 `legacy.UnmarshalServerConfFromIni`（pkg/config/legacy/server.go）
    // 遍历所有 `plugin.` 前缀的段，每段转成一项 `HTTPPluginOptions`：
    // name 取段名去掉 `plugin.` 后的后缀，其余读 `addr` / `path` / `ops` /
    // `tlsVerify`；`Convert_ServerCommonConf_To_v1` 再放进 `httpPlugins`。
    //
    // 漏掉这一步，老 frps.ini 里的 user-manager / port-manager 等登录、注册
    // 门禁会**静默不生效**，而 `--check` 与官方 `verify` 都仍报合法。
    // 段名保留原始大小写后，`plugin.` 前缀与后缀都和官方 `strings.HasPrefix` /
    // `section.Name()[len("plugin."):]` 一样区分大小写（`[Plugin.x]` 不是插件段）。
    let mut http_plugins: Vec<Value> = Vec::new();
    for sec in ini.sections() {
        let Some(suffix) = sec.name.strip_prefix("plugin.") else {
            continue;
        };
        let mut p = toml::Table::new();
        // 与官方一致：插件名取段名后缀（段内即使写了 name 也以段名为准）。
        p.insert("name".to_string(), Value::String(suffix.trim().to_string()));
        put_str(&mut p, sec, "addr", "addr");
        put_str(&mut p, sec, "path", "path");
        // go-ini 把 `[]string` 按逗号切开；与其它 INI 列表键共用 put_list，
        // 兼容值里带空格的写法。
        put_list(&mut p, sec, "ops", "ops");
        // INI 里的键名是 `tlsVerify`；解析器已把键折叠成小写，所以查
        // `tlsverify`。同时接受 TOML 字段的 snake_case 别名 `tls_verify`
        // （HttpPluginConfig 的 serde alias 就是它），避免写别名时静默变 false。
        if sec.non_empty("tlsverify").is_some() {
            put_bool(&mut p, sec, "tlsverify", "tlsVerify")?;
        } else if sec.non_empty("tls_verify").is_some() {
            put_bool(&mut p, sec, "tls_verify", "tlsVerify")?;
        }
        http_plugins.push(Value::Table(p));
    }
    if !http_plugins.is_empty() {
        // 用与 TOML 相同的 `httpPlugins` 键名（ServerConfig 的 serde 名，
        // 也接受 `http_plugins` 别名）。
        out.insert("httpPlugins".to_string(), Value::Array(http_plugins));
    }

    // 传输协议：INI 里没有 `protocol`，但老配置有 `kcp_bind_port` / `quic_bind_port`
    // 这类"用端口开协议"的写法。NFrp 只实现了 tcp/quic，这里只在
    // 明确开了 quic 端口时映射，其余保持默认。
    Ok(Value::Table(root))
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{parse_client, parse_client_toml, parse_server};

    /// legacy INI 里的新字段（官方同名键）要能搬进来 ——
    /// 客户端 `dial_server_timeout` / `connect_server_local_ip` /
    /// `disable_log_color`，服务端 `proxy_bind_addr` / `user_conn_timeout` /
    /// `max_pool_count` / `disable_log_color`。
    #[test]
    fn ini_批次1字段映射到位() {
        let client = r#"[common]
server_addr = 127.0.0.1
server_port = 7000
dial_server_timeout = 7
connect_server_local_ip = 192.168.1.5
disable_log_color = true
"#;
        let cfg = parse_client(client).unwrap();
        assert_eq!(cfg.dial_server_timeout, 7);
        assert_eq!(cfg.connect_server_local_ip, "192.168.1.5");
        assert!(cfg.disable_print_color);

        let server = r#"[common]
bind_port = 7000
proxy_bind_addr = 192.168.1.5
user_conn_timeout = 3
max_pool_count = 4
disable_log_color = true
"#;
        let cfg = parse_server(server).unwrap();
        assert_eq!(cfg.proxy_bind_addr, "192.168.1.5");
        assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(3));
        assert_eq!(cfg.max_pool_count, 4);
        assert!(cfg.disable_print_color);
    }

    /// keepalive 组在 legacy INI 里的同名键也要能搬进来 ——
    /// 客户端 `dial_server_keepalive` / `tcp_mux_keepalive_interval`，
    /// 服务端 `tcp_mux_keepalive_interval` / `tcp_keepalive`。
    #[test]
    fn ini_批次2字段映射到位() {
        let client = r#"[common]
server_addr = 127.0.0.1
server_port = 7000
dial_server_keepalive = 111
tcp_mux_keepalive_interval = 22
"#;
        let cfg = parse_client(client).unwrap();
        assert_eq!(cfg.dial_server_keepalive, 111);
        assert_eq!(cfg.tcp_mux_keepalive_interval, 22);

        let server = r#"[common]
bind_port = 7000
tcp_mux_keepalive_interval = 33
tcp_keepalive = 444
"#;
        let cfg = parse_server(server).unwrap();
        assert_eq!(cfg.tcp_mux_keepalive_interval, 33);
        assert_eq!(cfg.tcp_keepalive, 444);
    }

    /// 樱花（SakuraFrp）真实下发的 INI —— 结构与线上那份**逐字一致**，
    /// 只把 token 换成了占位值。
    ///
    /// 这份就是报 `line 2, column 8 / expected newline` 的元凶。
    const SAKURA_INI: &str = r#"[common]
user = 2ko6vise7hy1nyuyyekm4ek5t75a0pc5

sakura_mode = true
login_fail_exit = false

server_addr = frp-gap.com
server_port = 8088

[MCCC]
# id = 29104209
type = tcp
local_ip = 127.0.0.1
local_port = 25565
remote_port = 27064
"#;

    #[test]
    fn 樱花下发的_ini_能被识别并解析() {
        assert!(
            is_legacy_ini(SAKURA_INI),
            "有 [common] 段 → 判定为 legacy ini"
        );
        assert!(
            !is_legacy_ini("serverAddr = \"x\"\n"),
            "TOML 不该被认成 ini"
        );

        let cfg = parse_client(SAKURA_INI).unwrap();
        assert_eq!(cfg.server_addr, "frp-gap.com");
        assert_eq!(cfg.server_port, 8088);
        assert_eq!(cfg.user, "2ko6vise7hy1nyuyyekm4ek5t75a0pc5");
        // 樱花把凭证放在 user 里，token 没有 → 不能凭空造一个
        assert!(cfg.token.is_empty());
        // `login_fail_exit = false` 必须被读到（否则启动器会误判隧道已起）
        assert!(!cfg.login_fail_exit);

        assert_eq!(cfg.proxies.len(), 1);
        let p = &cfg.proxies[0];
        // 段名**保留原始大小写**。
        //
        // 这份 INI 里写的是 `[MCCC]`。官方 legacy 加载显式传
        // `InsensitiveSections: false`，`section.Name()` 就是 `MCCC`；
        // 官方注册到 frps 的代理名也是 `MCCC`（Round 21 实测）。
        assert_eq!(p.name, "MCCC", "段名保留原始大小写，与官方 go-ini 一致");
        assert_eq!(p.proxy_type, "tcp");
        assert_eq!(p.local_addr, "127.0.0.1:25565");
        assert_eq!(p.remote_port, 27064);
    }

    /// INI 的**键名大小写不敏感**（NFRP 兼容扩展），但**段名保留原始大小写**
    /// （官方 `InsensitiveSections: false`）。
    ///
    /// 旧实现把段名也折成小写，`[Web01]` 于是变成 `web01`：`start` / 访客
    /// `serverName` 匹配不上，线上注册名也跟着改名（Round 21）。
    #[test]
    fn ini_键名大小写不敏感且段名保留原始大小写() {
        // 键名的大小写变体都要认（官方 legacy 其实只认小写 tag，NFRP 更宽容）
        for key in ["server_addr", "Server_Addr", "SERVER_ADDR", "sErVeR_aDdR"] {
            let text = format!("[common]\n{key} = example.com\n");
            let cfg = parse_client(&text).expect("应能解析");
            assert_eq!(cfg.server_addr, "example.com", "键名 {key} 必须被识别");
        }

        // 段名不再折叠：`[proxy]` / `[Proxy]` / `[PROXY]` 各自保留原样。
        for sec in ["proxy", "Proxy", "PROXY"] {
            let text = format!(
                "[common]\nserver_addr = x\n\n[{sec}]\ntype = tcp\nlocal_port = 80\nremote_port = 8080\n"
            );
            let cfg = parse_client(&text).expect("应能解析");
            assert_eq!(cfg.proxies.len(), 1, "段 [{sec}] 必须被识别为一条代理");
            assert_eq!(
                cfg.proxies[0].name, sec,
                "段 [{sec}] 的代理名必须保留原始大小写"
            );
        }

        // 安全键的拼写变体：`tls_enable` 写错大小写时原先会静默走默认值
        let text = "[common]\nserver_addr = x\nTLS_Enable = true\n";
        let cfg = parse_client(text).expect("应能解析");
        assert!(cfg.tls_enable, "TLS_Enable 必须等同于 tls_enable");

        // 反向：段前的裸键仍归 `DEFAULT` 段、**不得**被当成代理
        //
        // 注意 `[common]` 仍要写全（server_addr 从它读），裸键那份只是
        // 用来验证"不会被当成一条代理"。
        let text = "local_port = 1234\n\n[common]\nserver_addr = x\n";
        let cfg = parse_client(text).expect("应能解析");
        assert!(
            cfg.proxies.is_empty(),
            "段前裸键不得产出代理，实际得到 {:?}",
            cfg.proxies.iter().map(|p| &p.name).collect::<Vec<_>>()
        );

        // 键名可混写，但代理名仍按 `[Web01]` 的原始拼写保留。
        let mixed = "[common]\nServer_Addr = frp.example.com\nServer_Port = 7000\nLogin_Fail_Exit = false\n\n[Web01]\nTYPE = tcp\nLocal_IP = 127.0.0.1\nLocal_Port = 80\nRemote_Port = 8080\n";
        let cfg = parse_client(mixed).expect("混写大小写的配置必须能解析");
        assert_eq!(cfg.server_addr, "frp.example.com");
        assert_eq!(cfg.server_port, 7000);
        assert!(!cfg.login_fail_exit);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "Web01");
        assert_eq!(cfg.proxies[0].proxy_type, "tcp");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:80");
        assert_eq!(cfg.proxies[0].remote_port, 8080);
    }

    /// `[Common]` 仅作为 NFRP 兼容扩展保留：官方 `GetSection("common")` 精确
    /// 匹配小写，只写 `[Common]` 时官方会走 TOML 分支并报错；NFRP 没有小写
    /// `[common]` 时仍把它当公共段。两种写法同时存在时，`[common]` 才是公共段，
    /// `[Common]` 按官方语义是一条普通代理，不能一并吞掉。
    #[test]
    fn ini_common_段兼容大小写但优先精确小写() {
        // 只有 `[Common]`：兼容扩展仍按 legacy 解析。
        let only_upper = "[Common]\nServer_Addr = 127.0.0.1\nServer_Port = 7000\n";
        assert!(is_legacy_ini(only_upper));
        let cfg = parse_client(only_upper).expect("仅 [Common] 的配置应能解析");
        assert_eq!(cfg.server_port, 7000);
        assert!(cfg.proxies.is_empty());

        // 两者同时存在：小写 `[common]` 提供公共配置，`[Common]` 是名为 Common
        // 的代理（它自己的 `server_addr` 等键不影响公共段）。
        let both = "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\n[Common]\nserver_addr = 10.0.0.1\nserver_port = 9999\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 80\nremote_port = 8080\n";
        let cfg = parse_client(both).expect("[common] + [Common] 应能解析");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "Common");
        assert_eq!(cfg.proxies[0].remote_port, 8080);

        // `DEFAULT` 仍被跳过；小写 `[default]` 在官方不是默认段，而是普通代理名。
        let default_case = "[common]\nserver_addr = x\n\n[DEFAULT]\ntype = tcp\nlocal_port = 1\n\n[default]\ntype = tcp\nlocal_port = 2\nremote_port = 8080\n";
        let cfg = parse_client(default_case).expect("[default] 作为代理名应能解析");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["default"]
        );
    }

    /// Round 21：`[MyProxy]` 的原始段名必须一路保留到 `start` 匹配与线路报文
    /// （`NewProxy.proxy_name`）。`start` / `serverName` 与官方一样区分大小写。
    #[test]
    fn ini_混合大小写代理名_start_精确匹配且线上名保留() {
        use crate::frp::msg::NewProxy;

        let start_exact = "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\nstart = MyProxy\n\n[MyProxy]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 80\nremote_port = 18080\n\n[drop]\ntype = tcp\nlocal_port = 81\nremote_port = 18081\n";
        let cfg = parse_client(start_exact).expect("混合大小写代理名 + start 应能解析");
        assert_eq!(cfg.start, vec!["MyProxy".to_string()]);
        assert_eq!(cfg.proxies.len(), 1, "start = MyProxy 必须选中 [MyProxy]");
        assert_eq!(cfg.proxies[0].name, "MyProxy");
        // 不设 user 时线上名就是代理名；设 user 时按官方规则拼 `{user}.{name}`，
        // 大小写不能被折掉。
        assert_eq!(
            NewProxy::from_config(&cfg.proxies[0], "").proxy_name,
            "MyProxy"
        );
        assert_eq!(
            NewProxy::from_config(&cfg.proxies[0], "alice").proxy_name,
            "alice.MyProxy"
        );

        // `start` 区分大小写：小写 `myproxy` 匹配不到 `[MyProxy]`（官方同样如此）。
        let start_lower = start_exact.replace("start = MyProxy", "start = myproxy");
        let cfg = parse_client(&start_lower).expect("start 大小写不匹配也应能解析");
        assert!(
            cfg.proxies.is_empty(),
            "start = myproxy 不应匹配 [MyProxy]（官方按原始段名精确匹配）"
        );

        // 不写 start：`[MyProxy]` 与 `[myproxy]` 是两个独立代理，不能合并成一个。
        let both_cases = "[common]\nserver_addr = x\n\n[MyProxy]\ntype = tcp\nlocal_port = 80\nremote_port = 18080\n\n[myproxy]\ntype = tcp\nlocal_port = 81\nremote_port = 18081\n";
        let cfg = parse_client(both_cases).expect("大小写不同的两个代理段应能解析");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["MyProxy", "myproxy"]
        );
        assert_eq!(cfg.proxies[0].remote_port, 18080);
        assert_eq!(cfg.proxies[1].remote_port, 18081);

        // 访客名与 `serverName` 同样保留原始大小写，`start` 精确匹配。
        let visitor = "[common]\nserver_addr = x\nstart = MyVisitor,MyProxy\n\n[MyVisitor]\ntype = stcp\nrole = visitor\nserver_name = MyProxy\nbind_port = 9001\n\n[MyProxy]\ntype = stcp\nsk = s\n";
        let cfg = parse_client(visitor).expect("混合大小写访客 + start 应能解析");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "MyProxy");
        assert_eq!(cfg.visitors.len(), 1);
        assert_eq!(cfg.visitors[0].name, "MyVisitor");
        assert_eq!(
            cfg.visitors[0].server_name, "MyProxy",
            "访客 serverName 必须保留 provider 的原始大小写"
        );
    }

    /// 混合大小写代理名经过 `enabled` 过滤后仍保持原名；被禁用的条目照常移除。
    ///
    /// 说明：官方 legacy `BaseProxyConf` 没有 `enabled` 字段，NFRP 的 legacy
    /// 转换也未映射它（两者行为一致）；这里验证的是公共过滤路径不会把名字改小写。
    #[test]
    fn ini_混合大小写名字经过_enabled_过滤保持原名() {
        let mut cfg = parse_client(
            "[common]\nserver_addr = x\n\n[MyProxy]\ntype = tcp\nlocal_port = 80\nremote_port = 8080\n",
        )
        .expect("应能解析");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "MyProxy");
        assert_eq!(cfg.proxies[0].enabled, None);

        cfg.apply_enabled_filter();
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "MyProxy", "enabled 过滤不得改动代理名");

        cfg.proxies[0].enabled = Some(false);
        cfg.apply_enabled_filter();
        assert!(cfg.proxies.is_empty(), "enabled=false 的代理应被移除");
    }

    /// `[range:Web]` 展开出的 `Web_0` / `Web_1` 也保留原始大小写，`start` 精确匹配。
    #[test]
    fn ini_range_展开的名字保留原始大小写() {
        let raw = "[common]\nserver_addr = x\nstart = Web_0\n\n[range:Web]\ntype = tcp\nlocal_port = 8000-8001\nremote_port = 6000-6001\n";
        let cfg = parse_client(raw).expect("混合大小写 range 名应能解析");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Web_0"],
            "range 前缀保留大小写，start 精确匹配 Web_0"
        );
        assert_eq!(cfg.proxies[0].remote_port, 6000);

        // 官方只看精确小写 `range:`：`[Range:Web]` 是普通代理名，不展开。
        let not_range = "[common]\nserver_addr = x\n\n[Range:Web]\ntype = tcp\nlocal_port = 8000\nremote_port = 6000\n";
        let cfg = parse_client(not_range).expect("非小写 range: 段按普通代理解析");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "Range:Web");
    }

    /// Round 21（config-template-legacy）：go-ini `readValue` 会剥掉一对外层
    /// 匹配的单/双引号（`PreserveSurroundedQuote` 默认 false），再交给类型转换。
    /// 引号内的字符串/整数/布尔/列表都要按官方行为生效。
    #[test]
    fn ini_值的一对外层引号按_go_ini_规则剥掉() {
        let raw = r#"[common]
server_addr = "127.0.0.1"
server_port = "7000"
tls_enable = "true"
token = "s3cr3t"
start = "MyProxy"

[MyProxy]
type = "http"
local_ip = "127.0.0.1"
local_port = "80"
remote_port = "8080"
custom_domains = "a.example.com, b.example.com"
"#;
        let cfg = parse_client(raw).expect("带外层引号的 legacy INI 应能解析");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
        assert!(
            cfg.tls_enable,
            "tls_enable = \"true\" 应等价于 tls_enable = true"
        );
        assert_eq!(cfg.effective_token(), "s3cr3t");
        assert_eq!(cfg.start, vec!["MyProxy".to_string()]);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "MyProxy");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:80");
        assert_eq!(cfg.proxies[0].remote_port, 8080);
        assert_eq!(
            cfg.proxies[0].custom_domains,
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );

        // 单引号同样剥；引号里的 `=`、`:`、空格按 go-ini 语义保留。
        let ini = parse_ini("[common]\ntoken = 's3cr3t'\nuser = \" a=b:c \"\nplugin = \"\"\n")
            .expect("引号边界值应能解析");
        let common = ini.section("common").expect("common");
        assert_eq!(common.get("token"), Some("s3cr3t"));
        assert_eq!(common.get("user"), Some(" a=b:c "));
        assert_eq!(common.get("plugin"), Some(""));

        // 官方不剥不匹配/内嵌同种引号的值：保持字面量（含外层引号）。
        let cases = [
            ("token = \"a\"b\"", "\"a\"b\""),
            ("token = \"abc'", "\"abc'"),
            ("token = 'abc\"", "'abc\""),
            ("token = \"", "\""),
            ("token = \"a\\\"b\"", "\"a\\\"b\""),
        ];
        for (line, expected) in cases {
            let ini = parse_ini(&format!("[common]\n{line}\n")).expect("应能解析");
            assert_eq!(
                ini.section("common").unwrap().get("token"),
                Some(expected),
                "非法/内嵌引号的值应保持字面量：{line}"
            );
        }
    }

    /// Round 21（config-template-legacy）：go-ini `parser.BOM()` 会吃掉 UTF-8 BOM；
    /// 否则 `\u{feff}[common]` 嗅探不到，整份 legacy 配置会掉进 TOML 报错。
    #[test]
    fn ini_带_utf8_bom_的配置仍按_legacy_解析() {
        let text = "\u{feff}[common]\nserver_addr = \"127.0.0.1\"\nserver_port = \"7000\"\n\n[MyProxy]\ntype = tcp\nlocal_port = 80\nremote_port = 8080\n";
        assert!(
            is_legacy_ini(text),
            "带 BOM 且含 [common] 的文本应按 legacy 嗅探"
        );
        let cfg = parse_client(text).expect("带 BOM 的 legacy 配置应能解析");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "MyProxy");

        let srv = parse_server("\u{feff}[common]\nbind_port = \"7000\"\n")
            .expect("带 BOM 的 frps.ini 应能解析");
        assert_eq!(srv.bind_port, Some(7000));
    }

    /// 关键默认值：INI 不写 `tls_enable` 时，官方 frpc 是**开 TLS** 的
    /// （v0.50 起默认 true），而 NFrp 自身默认 false。
    /// 不显式补这一项，樱花这种配置就会明文握手、被服务端拒掉。
    #[test]
    fn ini_缺省_tls_enable_时按官方默认开_tls() {
        let cfg = parse_client(SAKURA_INI).unwrap();
        assert!(cfg.tls_enable, "legacy ini 缺省 tls_enable = true");
        // NFrp 的 `tls_custom_first_byte` 与 frp 的 `disable_custom_tls_first_byte` 相反；
        // frp 默认 disable=true → 我们应为 false
        assert!(
            !cfg.tls_custom_first_byte,
            "legacy ini 缺省 disable_custom_tls_first_byte = true，取反后应是 false"
        );

        // 显式写 false 时要能覆盖
        let off = parse_client("[common]\nserver_addr = x\ntls_enable = false\n").unwrap();
        assert!(!off.tls_enable);

        // 显式写 disable=true/false 也都要对
        let d1 = parse_client("[common]\nserver_addr = x\ndisable_custom_tls_first_byte = false\n")
            .unwrap();
        assert!(d1.tls_custom_first_byte);
    }

    /// 老配置里没有 `type` 时默认 tcp（对齐 `NewProxyConfFromIni`）。
    #[test]
    fn ini_缺省_type_按官方默认取_tcp() {
        let cfg = parse_client(
            "[common]\nserver_addr = x\n\n[web]\nlocal_port = 80\nremote_port = 6000\n",
        )
        .unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, "tcp");
        // local_ip 缺省补 127.0.0.1（对齐 v1 的 Complete()）
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:80");
    }

    /// `meta_xxx` 进 Login.metas；代理段里的 `meta_xxx` 进 NewProxy.metas。
    /// 两者不能串台（线上就是靠它认隧道）。
    #[test]
    fn ini_的_meta_前缀分顶层与代理级() {
        let text = r#"
[common]
server_addr = x
meta_token = login-token

[web]
type = tcp
local_port = 80
remote_port = 6000
meta_role = proxy-role
"#;
        let cfg = parse_client(text).unwrap();
        assert_eq!(
            cfg.metas.get("token").map(String::as_str),
            Some("login-token")
        );
        assert_eq!(
            cfg.proxies[0].metas.get("role").map(String::as_str),
            Some("proxy-role")
        );
        assert!(!cfg.metas.contains_key("role"));
        assert!(!cfg.proxies[0].metas.contains_key("token"));
    }

    /// 插件：`plugin_*` 前缀参数要归一到 NFrp 的平铺字段；
    /// socks5 用 `plugin_user`、http_proxy/static_file 用 `plugin_http_user`。
    #[test]
    fn ini_的插件参数要归一化() {
        let socks = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nremote_port = 1080\nplugin = socks5\nplugin_user = u\nplugin_passwd = p\n",
        )
        .unwrap();
        assert_eq!(socks.proxies[0].plugin, "socks5");
        assert_eq!(socks.proxies[0].plugin_user, "u");
        assert_eq!(socks.proxies[0].plugin_passwd, "p");

        let stat = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nremote_port = 8080\nplugin = static_file\nplugin_local_path = /srv/www\nplugin_strip_prefix = /static\nplugin_http_user = hu\nplugin_http_passwd = hp\n",
        )
        .unwrap();
        let p = &stat.proxies[0];
        assert_eq!(p.plugin_local_path, "/srv/www");
        assert_eq!(p.plugin_strip_prefix, "/static");
        assert_eq!(p.plugin_user, "hu");
        assert_eq!(p.plugin_passwd, "hp");
    }

    /// 回归（Round 6）：legacy `frpc.ini` 的桥接插件参数不能丢。
    ///
    /// 官方 `Convert_ProxyConf_To_v1_Base` 对 `http2https` / `https2http` /
    /// `https2https` 会搬 `plugin_local_addr`、`plugin_crt_path`、
    /// `plugin_key_path`、`plugin_host_header_rewrite`，并把
    /// `plugin_header_<Name>` 转成 `requestHeaders.set`。
    /// 只映射旧的那几个 `plugin_*` 字段时 `verify` 照样通过，但工作连接全失败。
    #[test]
    fn ini_的桥接插件参数要映射到位() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x

[http2https]
type = http
custom_domains = a.example.com
plugin = http2https
plugin_local_addr = 127.0.0.1:443
plugin_host_header_rewrite = backend.internal
plugin_header_X-From-Where = frp
plugin_header_Authorization = Bearer abc

[https2http]
type = tcp
remote_port = 16002
plugin = https2http
plugin_local_addr = 127.0.0.1:8080
plugin_crt_path = ./server.crt
plugin_key_path = ./server.key
plugin_host_header_rewrite = backend.internal

[https2https]
type = https
custom_domains = b.example.com
plugin = https2https
plugin_local_addr = 127.0.0.1:8443
plugin_crt_path = ./client.crt
plugin_key_path = ./client.key
"#,
        )
        .unwrap();

        let http2https = &cfg.proxies[0];
        assert_eq!(http2https.plugin, "http2https");
        assert_eq!(http2https.plugin_local_addr, "127.0.0.1:443");
        assert_eq!(http2https.plugin_host_header_rewrite, "backend.internal");
        assert_eq!(
            http2https
                .plugin_request_headers
                .get("X-From-Where")
                .map(String::as_str),
            Some("frp"),
            "plugin_header_* 的**头名**要保留原始大小写（官方原样剥前缀）"
        );
        assert_eq!(
            http2https
                .plugin_request_headers
                .get("Authorization")
                .map(String::as_str),
            Some("Bearer abc")
        );

        let https2http = &cfg.proxies[1];
        assert_eq!(https2http.plugin, "https2http");
        assert_eq!(https2http.plugin_local_addr, "127.0.0.1:8080");
        assert_eq!(https2http.plugin_crt_path, "./server.crt");
        assert_eq!(https2http.plugin_key_path, "./server.key");
        assert_eq!(https2http.plugin_host_header_rewrite, "backend.internal");

        let https2https = &cfg.proxies[2];
        assert_eq!(https2https.plugin, "https2https");
        assert_eq!(https2https.plugin_local_addr, "127.0.0.1:8443");
        assert_eq!(https2https.plugin_crt_path, "./client.crt");
        assert_eq!(https2https.plugin_key_path, "./client.key");
    }

    /// 同一份桥接插件配置，legacy INI 与官方 TOML 应产出相同的 `ProxyConfig`。
    #[test]
    fn ini_的桥接插件参数与_toml_等价() {
        let ini = r#"
[common]
server_addr = x

[https2http]
type = tcp
remote_port = 16002
plugin = https2http
plugin_local_addr = 127.0.0.1:8080
plugin_crt_path = ./server.crt
plugin_key_path = ./server.key
plugin_host_header_rewrite = backend.internal
plugin_header_X-From-Where = frp
"#;
        let toml = r#"
serverAddr = "x"

[[proxies]]
name = "https2http"
type = "tcp"
remotePort = 16002
[proxies.plugin]
type = "https2http"
localAddr = "127.0.0.1:8080"
crtPath = "./server.crt"
keyPath = "./server.key"
hostHeaderRewrite = "backend.internal"
[proxies.plugin.requestHeaders.set]
"X-From-Where" = "frp"
"#;

        let legacy = parse_client(ini).expect("legacy INI 应能解析");
        let native = parse_client(toml).expect("等价 TOML 应能解析");
        assert_eq!(legacy.proxies.len(), 1);
        assert_eq!(native.proxies.len(), 1);
        let (p, q) = (&legacy.proxies[0], &native.proxies[0]);

        assert_eq!(p.name, q.name);
        assert_eq!(p.proxy_type, q.proxy_type);
        assert_eq!(p.remote_port, q.remote_port);
        assert_eq!(p.local_addr, q.local_addr);
        assert_eq!(p.plugin, q.plugin);
        assert_eq!(p.plugin_local_addr, q.plugin_local_addr);
        assert_eq!(p.plugin_crt_path, q.plugin_crt_path);
        assert_eq!(p.plugin_key_path, q.plugin_key_path);
        assert_eq!(p.plugin_host_header_rewrite, q.plugin_host_header_rewrite);
        assert_eq!(
            p.plugin_request_headers, q.plugin_request_headers,
            "legacy 的 plugin_header_* 应与 TOML requestHeaders.set 完全一致"
        );
    }

    /// http 代理的路由类字段 + 逗号分隔列表。
    #[test]
    fn ini_的_http_代理字段() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x

[web]
type = http
local_port = 8080
custom_domains = a.example.com, b.example.com
subdomain = sub
locations = /api, /v2
http_user = u
http_pwd = p
host_header_rewrite = backend.internal
group = g1
group_key = k1
health_check_type = http
health_check_url = /healthz
bandwidth_limit = 25MB
bandwidth_limit_mode = server
"#,
        )
        .unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, "http");
        assert_eq!(p.custom_domains, vec!["a.example.com", "b.example.com"]);
        assert_eq!(p.subdomain, "sub");
        assert_eq!(p.locations, vec!["/api", "/v2"]);
        assert_eq!(p.http_user, "u");
        assert_eq!(p.http_pwd, "p");
        assert_eq!(p.host_header_rewrite, "backend.internal");
        assert_eq!(p.group, "g1");
        assert_eq!(p.group_key, "k1");
        assert_eq!(p.health_check_type, "http");
        assert_eq!(p.health_check_url, "/healthz");
        assert_eq!(p.bandwidth_limit, "25MB");
        assert_eq!(p.bandwidth_limit_mode, "server");
    }

    /// 回归（Round 5）：legacy `frpc.ini` 的数据面开关不能被静默丢掉。
    ///
    /// 官方 `Convert_ProxyConf_To_v1_Base` 会把 `use_encryption` /
    /// `use_compression` / `proxy_protocol_version` 搬进 transport，
    /// `Convert_VisitorConf_To_v1_Base` 则搬 visitor 的加密/压缩。
    /// 漏掉时配置能解析、进程能启动，但流量实际是明文、未压缩、没有 PROXY 头。
    #[test]
    fn ini_的数据面加密压缩与_proxy_protocol_必须生效() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x

[enc]
type = tcp
local_port = 22
remote_port = 6000
use_encryption = true
use_compression = true
proxy_protocol_version = v2

[plain]
type = tcp
local_port = 23
remote_port = 6001

[vis]
type = stcp
role = visitor
server_name = enc
sk = s3cret
bind_port = 9001
use_encryption = true
use_compression = true
"#,
        )
        .unwrap();

        let enc = &cfg.proxies[0];
        assert!(enc.use_encryption, "proxy 的 use_encryption 不能丢");
        assert!(enc.use_compression, "proxy 的 use_compression 不能丢");
        assert_eq!(
            enc.proxy_protocol_version(),
            Some("v2"),
            "proxy 的 proxy_protocol_version 不能丢"
        );

        // 未配置的代理必须保持默认值（不能把上一条的开关串过来）。
        let plain = &cfg.proxies[1];
        assert!(!plain.use_encryption);
        assert!(!plain.use_compression);
        assert_eq!(plain.proxy_protocol_version(), None);

        let vis = &cfg.visitors[0];
        assert!(
            vis.transport.use_encryption,
            "visitor 的 use_encryption 必须进 [[visitors.transport]]"
        );
        assert!(
            vis.transport.use_compression,
            "visitor 的 use_compression 必须进 [[visitors.transport]]"
        );
    }

    /// sudp：与 stcp 同一套鉴权（`sk` / `allow_users`），但没有公网端口。
    ///
    /// 真机验证抓到的回归：sudp 是后加的类型，凡是"按类型分派"的地方都要
    /// 记得把它带上 —— 漏了的特征是**配置能解析、注册却被拒**（服务端报
    /// "必须配置 secret_key"），只在真跑一遍时才暴露。
    #[test]
    fn ini_的_sudp() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x
user = alice

[p]
type = sudp
local_ip = 127.0.0.1
local_port = 18089
sk = s3cret
allow_users = bob

[v]
type = sudp
role = visitor
server_name = p
sk = s3cret
bind_addr = 127.0.0.1
bind_port = 19088
"#,
        )
        .unwrap();

        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].proxy_type, "sudp");
        assert_eq!(cfg.proxies[0].secret_key, "s3cret");
        assert_eq!(cfg.proxies[0].allow_users, vec!["bob"]);

        assert_eq!(cfg.visitors.len(), 1);
        assert_eq!(cfg.visitors[0].visitor_type, "sudp");
        assert_eq!(cfg.visitors[0].secret_key, "s3cret");
    }

    /// stcp / xtcp：`sk` → `secret_key`，`allow_users` 逗号分隔。
    #[test]
    fn ini_的_stcp_与_xtcp() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x
user = alice

[secret]
type = stcp
local_port = 22
sk = s3cret
allow_users = bob, carol

[vis]
type = stcp
role = visitor
server_name = secret
server_user = alice
sk = s3cret
bind_addr = 127.0.0.1
bind_port = 9001
"#,
        )
        .unwrap();

        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].secret_key, "s3cret");
        assert_eq!(cfg.proxies[0].allow_users, vec!["bob", "carol"]);

        assert_eq!(cfg.visitors.len(), 1);
        let v = &cfg.visitors[0];
        assert_eq!(v.visitor_type, "stcp");
        assert_eq!(v.server_name, "secret");
        assert_eq!(v.server_user, "alice");
        assert_eq!(v.secret_key, "s3cret");
        assert_eq!(v.bind_port, 9001);
    }

    /// 访客的 `bind_addr` 缺省补 127.0.0.1（对齐 frp 的 `unmarshalFromIni`）。
    #[test]
    fn ini_访客缺省_bind_addr() {
        let cfg = parse_client(
            "[common]\nserver_addr = x\n\n[v]\ntype = stcp\nrole = visitor\nserver_name = p\nbind_port = 9001\n",
        )
        .unwrap();
        assert_eq!(cfg.visitors[0].bind_addr, "127.0.0.1");
    }

    /// 官方 legacy `XTCPVisitorConf` 的调优字段在 INI 里也要映射到 v1 字段。
    #[test]
    fn ini_的_xtcp_visitor_调优字段() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x

[p2p]
type = xtcp
sk = s3cret
local_port = 22

[p2p_visitor]
role = visitor
type = xtcp
server_name = p2p
sk = s3cret
bind_port = 9001
protocol = kcp
keep_tunnel_open = true
max_retries_an_hour = 4
min_retry_interval = 30
"#,
        )
        .unwrap();
        let v = &cfg.visitors[0];
        assert_eq!(v.protocol, "kcp");
        assert!(v.keep_tunnel_open);
        assert_eq!(v.max_retries_an_hour, 4);
        assert_eq!(v.min_retry_interval, 30);
        assert_eq!(v.effective_max_retries_an_hour(), 4);
        assert_eq!(
            v.effective_min_retry_interval(),
            std::time::Duration::from_secs(30)
        );
    }

    /// `[range:名字]` 模板：按位配对展开成 `名字_0` / `名字_1`…
    /// （迁移自 `renderRangeProxyTemplates`）
    #[test]
    fn ini_的_range_模板要展开() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x

[range:web]
type = tcp
local_port = 8000-8002
remote_port = 6000,7000,8000
"#,
        )
        .unwrap();

        assert_eq!(cfg.proxies.len(), 3);
        assert_eq!(cfg.proxies[0].name, "web_0");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:8000");
        assert_eq!(cfg.proxies[0].remote_port, 6000);
        assert_eq!(cfg.proxies[1].name, "web_1");
        assert_eq!(cfg.proxies[1].local_addr, "127.0.0.1:8001");
        assert_eq!(cfg.proxies[1].remote_port, 7000);
        assert_eq!(cfg.proxies[2].name, "web_2");
        assert_eq!(cfg.proxies[2].remote_port, 8000);
    }

    #[test]
    fn range_端口区间解析对齐官方() {
        assert_eq!(parse_range_numbers("6000").unwrap(), vec![6000]);
        assert_eq!(
            parse_range_numbers("6000-6002").unwrap(),
            vec![6000, 6001, 6002]
        );
        assert_eq!(
            parse_range_numbers("1000-1001,2000").unwrap(),
            vec![1000, 1001, 2000]
        );
        // 上界小于下界 → 官方也是报错
        assert!(parse_range_numbers("6002-6000").is_err());
        assert!(parse_range_numbers("abc").is_err());
    }

    /// range 模板两段数量不一致要报错（官方：`local ports number should be same...`）
    #[test]
    fn range_模板数量不一致要报错() {
        let e = parse_client(
            "[common]\nserver_addr = x\n\n[range:web]\nlocal_port = 8000-8002\nremote_port = 6000\n",
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("数量不一致"), "实际报错：{e:#}");
    }

    /// INI 的行内注释**不剥离**（frp 用的是 `IgnoreInlineComment: true`），
    /// 而整行注释要跳过。这条容易"顺手做对"却和官方行为分叉，
    /// 所以直接断言原始值长什么样。
    #[test]
    fn ini_的行内注释不剥离而整行注释跳过() {
        let ini = parse_ini(
            "[common]\n; 整行注释\n# 也是整行注释\nserver_addr = x\n\n[web]\nremote_port = 6000 # 注释是值的一部分\n",
        )
        .unwrap();

        assert_eq!(ini.section("common").unwrap().get("server_addr"), Some("x"));
        assert_eq!(
            ini.section("web").unwrap().get("remote_port"),
            Some("6000 # 注释是值的一部分"),
            "行内注释必须原样留在值里，与 frp 的 IgnoreInlineComment 一致"
        );
    }

    /// `local_port = 80 # 注释` 在官方 INI 下值就是 `80 # 注释`，解析成整数会失败。
    /// 这里确认我们会报出**看得懂**的错误，而不是悄悄当成 0。
    #[test]
    fn ini_端口值带注释时报错要看得懂() {
        let e = parse_client(
            "[common]\nserver_addr = x\n\n[web]\ntype = tcp\nlocal_port = 80 # c\nremote_port = 6000\n",
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("local_port"), "实际报错：{e:#}");
    }

    /// 官方不认的类型要报错；官方认的 8 种（含 tcpmux）都得能读进来。
    #[test]
    fn ini_类型校验() {
        let bad =
            parse_client("[common]\nserver_addr = x\n\n[p]\ntype = nonsense\nlocal_port = 1\n");
        assert!(bad.is_err());

        // Round 23：tcpmux 在 TOML 路径早已实现，INI 转换却仍写着"尚未实现"，
        // 官方 `legacy/frpc_legacy_full.ini` 的 `[tcpmuxhttpconnect]` 因此被
        // 误拒。转换必须把 multiplexer / custom_domains 原样搬过去，交给
        // 与 TOML 相同的结构化校验。
        let tcpmux = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcpmux\nmultiplexer = httpconnect\n\
             local_port = 22\ncustom_domains = tunnel1\n",
        )
        .expect("含 multiplexer / custom_domains 的 legacy tcpmux 应能解析");
        assert_eq!(tcpmux.proxies.len(), 1);
        assert_eq!(tcpmux.proxies[0].proxy_type, "tcpmux");
        assert_eq!(tcpmux.proxies[0].multiplexer, "httpconnect");
        assert_eq!(
            tcpmux.proxies[0].custom_domains,
            vec!["tunnel1".to_string()]
        );

        // 缺 multiplexer / 域名的 tcpmux 仍要报错（走 TOML 同一条校验）。
        let missing = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcpmux\nlocal_port = 22\n\
             custom_domains = tunnel1\n",
        )
        .unwrap_err();
        assert!(
            format!("{missing:#}").contains("multiplexer"),
            "{missing:#}"
        );

        let bad_role = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nrole = neither\nlocal_port = 1\n",
        )
        .unwrap_err();
        assert!(format!("{bad_role:#}").contains("role"));
    }

    /// 整数键写错必须**报错**，绝不能静默退回默认值。
    ///
    /// 这条测试是有来历的：`put_int` 一开始漏了 `?`，于是 `server_port = abc`
    /// 会被悄悄忽略、继续用默认的 7000 去连 —— 表面"能起来"，实际连到了别的
    /// 端口。表驱动地把每个整数键都点一遍，以后新增字段忘了处理也会红。
    #[test]
    fn ini_整数键写错要报错不能静默用默认值() {
        // 顶层 [common]
        for key in [
            "server_port",
            "heartbeat_interval",
            "heartbeat_timeout",
            "pool_count",
        ] {
            let text = format!("[common]\nserver_addr = x\n{key} = abc\n");
            let e = parse_client(&text)
                .map_err(|e| format!("{e:#}"))
                .expect_err(&format!("[{key}] 写错必须报错，不能静默用默认值"));
            assert!(e.contains("整数"), "[{key}] 的报错要说得清：{e}");
        }

        // 代理段
        for key in ["local_port", "remote_port"] {
            let text = format!("[common]\nserver_addr = x\n\n[p]\ntype = tcp\n{key} = abc\n");
            let e = parse_client(&text)
                .map_err(|e| format!("{e:#}"))
                .expect_err(&format!("[p] {key} 写错必须报错"));
            assert!(e.contains("整数"), "[p] {key} 的报错要说得清：{e}");
        }

        // 布尔键同样不能静默
        let e = parse_client("[common]\nserver_addr = x\ntls_enable = maybe\n").unwrap_err();
        assert!(format!("{e:#}").contains("布尔"), "实际报错：{e:#}");

        // 服务端也点一遍
        let e = parse_server("[common]\nbind_port = abc\n").unwrap_err();
        assert!(format!("{e:#}").contains("整数"), "实际报错：{e:#}");
    }

    /// 正方向检查：这些键**确实写进去了**（和上面那条互为补集，
    /// 光有"写错报错"是发现不了"整项被跳过"的）。
    #[test]
    fn ini_的整数与布尔键真的生效() {
        let cfg = parse_client(
            "[common]\nserver_addr = x\nserver_port = 8088\nheartbeat_interval = 11\nheartbeat_timeout = 33\npool_count = 4\ntcp_mux = false\n",
        )
        .unwrap();
        assert_eq!(cfg.server_port, 8088);
        assert_eq!(cfg.heartbeat_interval, 11);
        assert_eq!(cfg.heartbeat_timeout, 33);
        assert_eq!(cfg.pool_count, 4);
        assert!(!cfg.tcp_mux);
    }

    /// 官方 legacy INI 的整数是 go-ini `MapTo` → mapstructure **弱类型**：
    /// `7000.0` / `1e3` / `7000.5`（截断）/ `0x10` / `7_000` / 带引号的
    /// `"7000.0"` 官方 `frpc verify` 全部接受。NFRP 原先只认纯十进制整数。
    #[test]
    fn ini_整数允许_mapstructure_弱类型写法() {
        for (raw, expected) in [
            ("7000.0", 7000i64),
            ("-1.0", -1),
            ("1e3", 1000),
            ("7000.5", 7000),
            ("0x10", 16),
            ("7_000", 7000),
            ("\"7000.0\"", 7000),
            ("\"7000\"", 7000),
            (" 7000 ", 7000),
        ] {
            let text = format!("[common]\nserver_addr = 127.0.0.1\nserver_port = {raw}\n");
            let cfg = parse_client(&text).unwrap_or_else(|e| panic!("server_port={raw}: {e:#}"));
            assert_eq!(cfg.server_port, expected, "server_port={raw}");
        }

        // 代理段的 local_port / remote_port 走同一套弱类型解析。
        let cfg = parse_client(
            "[common]\nserver_addr = 127.0.0.1\n\n[p]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22.0\nremote_port = 6000.0\n",
        )
        .expect("local_port/remote_port 的整值 float 应接受");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
        assert_eq!(cfg.proxies[0].remote_port, 6000);

        // 负值（官方 int/int64 字段）在 legacy INI 里同样保留。
        let cfg = parse_client(
            "[common]\nserver_addr = 127.0.0.1\nserver_port = -1\ndial_server_timeout = -1\ndial_server_keepalive = -1\ntcp_mux_keepalive_interval = -1\nudp_packet_size = -1\n",
        )
        .expect("legacy INI 的负数应接受");
        assert_eq!(cfg.server_port, -1);
        assert_eq!(cfg.dial_server_timeout, -1);
        assert_eq!(cfg.dial_server_keepalive, -1);
        assert_eq!(cfg.tcp_mux_keepalive_interval, -1);
        assert_eq!(cfg.udp_packet_size, -1);

        let cfg = parse_server(
            "[common]\nbind_port = 7096.0\nvhost_http_timeout = -1\ntcp_keepalive = -1\ntcp_mux_keepalive_interval = -1\nuser_conn_timeout = -1\nudp_packet_size = -1\nnat_hole_analysis_data_reserve_hours = -1\n",
        )
        .expect("服务端 legacy INI 的整值 float 与负数应接受");
        assert_eq!(cfg.frp_bind_port(), 7096);
        assert_eq!(cfg.vhost_http_timeout, -1);
        assert_eq!(cfg.tcp_keepalive, -1);
        assert_eq!(cfg.tcp_mux_keepalive_interval, -1);
        assert_eq!(cfg.user_conn_timeout, -1);
        assert_eq!(cfg.udp_packet_size, -1);
        assert_eq!(cfg.nathole_analysis_data_reserve_hours, -1);
    }

    /// 没有 `[common]` 段 → 不是 legacy ini，退回 TOML 解析（对齐官方嗅探顺序）
    #[test]
    fn 没有_common_段的文本不当_ini() {
        assert!(!is_legacy_ini("[web]\ntype = tcp\n"));
        // 于是这份文本会走 TOML 路径并失败（TOML 里 `[web]` 是合法表，
        // 但没有 `server_addr` → 缺字段报错）
        assert!(parse_client("[web]\ntype = tcp\n").is_err());
    }

    /// 同名段/键重复：段合并、键取最后一个（对齐 ini.v1 的 `KeysHash()`）
    #[test]
    fn ini_重复段与重复键() {
        let ini = parse_ini("[common]\nserver_addr = a\nserver_addr = b\n[web]\ntype = tcp\n[web]\nlocal_port = 80\n").unwrap();
        let common = ini.section("common").unwrap();
        assert_eq!(common.get("server_addr"), Some("b"));
        let web = ini.section("web").unwrap();
        assert_eq!(web.get("type"), Some("tcp"));
        assert_eq!(web.get("local_port"), Some("80"));
    }

    /// `key : value` 也是合法分隔符（ini.v1 支持冒号）
    #[test]
    fn ini_支持冒号分隔() {
        let cfg = parse_client("[common]\nserver_addr : x\nserver_port : 7000\n").unwrap();
        assert_eq!(cfg.server_addr, "x");
        assert_eq!(cfg.server_port, 7000);
    }

    /// 段前的裸键归 DEFAULT 段，且**不会**被当成代理。
    #[test]
    fn ini_段前内容不会变成代理() {
        let cfg = parse_client("loose = 1\n\n[common]\nserver_addr = x\n").unwrap();
        assert!(cfg.proxies.is_empty(), "DEFAULT 段不该产出代理");
    }

    /// NFrp 原生 TOML 完全不受影响（两条入口各走各的）
    #[test]
    fn 原生_toml_仍走_toml_路径() {
        let cfg = parse_client_toml(
            "server_addr = \"127.0.0.1\"\nserver_port = 17000\n\n[[proxies]]\nname = \"ssh\"\ntype = \"tcp\"\nlocal_addr = \"127.0.0.1:22\"\nremote_port = 6000\n",
        )
        .unwrap();
        assert_eq!(cfg.server_port, 17000);
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    }

    /// 原版 frps 的 ini 也要能认
    #[test]
    fn ini_服务端配置() {
        let cfg = parse_server(
            r#"
[common]
bind_addr = 0.0.0.0
bind_port = 7000
vhost_http_port = 8080
subdomain_host = example.com
token = st
log_level = info
tls_only = true

dashboard_addr = 0.0.0.0
dashboard_port = 7500
dashboard_user = admin
dashboard_pwd = pw
"#,
        )
        .unwrap();
        assert_eq!(cfg.bind_addr, "0.0.0.0");
        assert_eq!(cfg.bind_port, Some(7000));
        assert_eq!(cfg.vhost_http_port, Some(8080));
        assert_eq!(cfg.subdomain_host, "example.com");
        assert_eq!(cfg.token, "st");
        assert!(cfg.tls_force);
        assert_eq!(cfg.dashboard_port, Some(7500));
        assert_eq!(cfg.dashboard_user, "admin");
        assert_eq!(cfg.dashboard_pwd, "pw");
    }

    /// IPv6 的 local_ip 合并要带方括号
    #[test]
    fn ini_ipv6_本机地址() {
        let cfg = parse_client(
            "[common]\nserver_addr = x\n\n[v6]\ntype = tcp\nlocal_ip = ::1\nlocal_port = 22\nremote_port = 6000\n",
        )
        .unwrap();
        assert_eq!(cfg.proxies[0].local_addr, "[::1]:22");
    }

    /// 未实现的键（面板、`start`、`includes`、OIDC…）按 frp 的 `strict=false` 忽略，
    /// 不能把整份配置弄挂。
    #[test]
    fn ini_未知键要忽略() {
        let cfg = parse_client(
            r#"
[common]
server_addr = x
sakura_mode = true
dns_server = 8.8.8.8
admin_port = 7400
authentication_method = oidc
start = web
udp_packet_size = 1500
"#,
        )
        .unwrap();
        assert_eq!(cfg.server_addr, "x");
    }

    /// 回归（Round 6）：legacy `frps.ini` 的 `[plugin.<name>]` 段要变成 `httpPlugins`。
    ///
    /// 官方 `UnmarshalServerConfFromIni` 扫描所有 `plugin.` 前缀段：
    /// name = 段名后缀，`addr` / `path` / `ops` / `tlsVerify` 进 `HTTPPluginOptions`。
    /// 漏掉时登录 / 注册 / 心跳的 HTTP 钩子全部静默不触发，`--check` 却仍报合法。
    #[test]
    fn ini_的_http_plugins_段要与_toml_等价() {
        let ini = r#"
[common]
bind_addr = 127.0.0.1
bind_port = 7000

[plugin.user-manager]
addr = 127.0.0.1:19000
path = /handler
ops = Login, NewProxy
tlsVerify = true

[plugin.port-manager]
addr = 127.0.0.1:19001
path = /ports
ops = NewProxy
"#;
        let toml = r#"
bindAddr = "127.0.0.1"
bindPort = 7000

[[httpPlugins]]
name = "user-manager"
addr = "127.0.0.1:19000"
path = "/handler"
ops = ["Login", "NewProxy"]
tlsVerify = true

[[httpPlugins]]
name = "port-manager"
addr = "127.0.0.1:19001"
path = "/ports"
ops = ["NewProxy"]
"#;
        let legacy = parse_server(ini).expect("legacy frps.ini 应能解析");
        let native = parse_server(toml).expect("等价 TOML 应能解析");

        assert_eq!(
            legacy.http_plugins.len(),
            2,
            "两个 [plugin.*] 段都要变成 httpPlugins"
        );
        assert_eq!(legacy.http_plugins.len(), native.http_plugins.len());
        for expected in &native.http_plugins {
            let got = legacy
                .http_plugins
                .iter()
                .find(|p| p.name == expected.name)
                .unwrap_or_else(|| panic!("legacy 少了 httpPlugin {}", expected.name));
            assert_eq!(got.addr, expected.addr);
            assert_eq!(got.path, expected.path);
            assert_eq!(got.ops, expected.ops);
            assert_eq!(got.tls_verify, expected.tls_verify);
        }
        assert!(
            legacy
                .http_plugins
                .iter()
                .find(|p| p.name == "user-manager")
                .expect("user-manager")
                .tls_verify
        );
        assert!(
            !legacy
                .http_plugins
                .iter()
                .find(|p| p.name == "port-manager")
                .expect("port-manager")
                .tls_verify
        );
        assert!(legacy.unsupported_fields.is_empty());
    }

    /// `tls_verify` 是 `HttpPluginConfig` 的 serde snake_case 别名；
    /// legacy INI 里写它也应与 `tlsVerify` 等价（键名已被折叠为小写）。
    #[test]
    fn ini_http_plugins_支持_tls_verify_别名() {
        let cfg = parse_server(
            r#"
[common]
bind_port = 7000

[plugin.port-manager]
addr = 127.0.0.1:19001
path = /ports
ops = NewProxy
tls_verify = true
"#,
        )
        .expect("legacy frps.ini 应能解析");
        assert_eq!(cfg.http_plugins.len(), 1);
        assert_eq!(cfg.http_plugins[0].name, "port-manager");
        assert!(cfg.http_plugins[0].tls_verify);
    }

    #[test]
    fn ini_0721_conversion_gaps_are_mapped() {
        let c = parse_client(
            r#"
[common]
server_addr = 127.0.0.1
authentication_method = oidc
authenticate_heartbeats = true
authenticate_new_work_conns = true
oidc_client_id = cid
oidc_client_secret = sec
oidc_audience = aud
oidc_scope = scope
oidc_token_endpoint_url = https://idp/token
oidc_additional_foo = bar
tls_cert_file = c.pem
tls_key_file = k.pem
tls_trusted_ca_file = ca.pem
dns_server = 8.8.8.8
http_proxy = http://127.0.0.1:8080
nat_hole_stun_server = stun.example:3478
udp_packet_size = 1400
includes = a.toml,b.toml
admin_addr = 127.0.0.1
admin_port = 7400
admin_user = u
admin_pwd = p
assets_dir = /srv/assets
pprof_enable = true
"#,
        )
        .unwrap();
        assert_eq!(c.auth.method, crate::security::AuthMethod::Oidc);
        assert_eq!(c.auth.additional_scopes.len(), 2);
        assert_eq!(c.auth.oidc.client_id, "cid");
        assert_eq!(c.auth.oidc.client_secret, "sec");
        assert_eq!(c.auth.oidc.token_endpoint_url, "https://idp/token");
        assert_eq!(
            c.auth.oidc.additional_endpoint_params.get("foo"),
            Some(&"bar".to_string())
        );
        assert_eq!(c.tls_cert_file, "c.pem");
        assert_eq!(c.tls_key_file, "k.pem");
        assert_eq!(c.tls_trusted_ca_file, "ca.pem");
        assert_eq!(c.dns_server, "8.8.8.8");
        assert_eq!(c.proxy_url, "http://127.0.0.1:8080");
        assert_eq!(c.nat_hole_stun_server, "stun.example:3478");
        assert_eq!(c.udp_packet_size, 1400);
        assert_eq!(c.includes, vec!["a.toml".to_string(), "b.toml".to_string()]);
        assert_eq!(c.web_server.port, 7400);
        assert_eq!(c.web_server.user, "u");
        assert!(c.web_server.pprof_enable);

        let s = parse_server(
            r#"
[common]
bind_addr = 127.0.0.1
bind_port = 7000
authentication_method = oidc
oidc_issuer = https://idp
oidc_audience = aud
oidc_skip_expiry_check = true
authenticate_heartbeats = true
tls_cert_file = s.pem
tls_key_file = sk.pem
tls_trusted_ca_file = ca.pem
tls_only = true
kcp_bind_port = 7001
quic_bind_port = 7002
udp_packet_size = 1400
nat_hole_analysis_data_reserve_hours = 24
dashboard_addr = 127.0.0.1
dashboard_port = 7500
dashboard_user = admin
dashboard_pwd = pw
enable_prometheus = true
pprof_enable = true
dashboard_tls_mode = true
dashboard_tls_cert_file = /tmp/dc.pem
dashboard_tls_key_file = /tmp/dk.pem
"#,
        )
        .unwrap();
        assert_eq!(s.auth.method, crate::security::AuthMethod::Oidc);
        assert_eq!(s.auth.oidc.issuer, "https://idp");
        assert_eq!(s.auth.oidc.audience, "aud");
        assert!(s.auth.oidc.skip_expiry_check);
        assert!(s.auth.check_heartbeats());
        assert_eq!(s.tls_cert_file, "s.pem");
        assert_eq!(s.tls_key_file, "sk.pem");
        assert_eq!(s.tls_trusted_ca_file, "ca.pem");
        assert!(s.effective_tls_force());
        assert_eq!(s.kcp_bind_port, Some(7001));
        assert_eq!(s.quic_bind_port, Some(7002));
        assert_eq!(s.udp_packet_size, 1400);
        assert_eq!(s.nathole_analysis_data_reserve_hours, 24);
        assert_eq!(s.effective_dashboard_addr(), "127.0.0.1");
        assert_eq!(s.effective_dashboard_port(), Some(7500));
        assert!(s.enable_prometheus);
        assert!(s.effective_pprof_enable());
        assert!(s.web_server.tls.is_configured());
        assert_eq!(s.web_server.tls.cert_file, "/tmp/dc.pem");
        assert_eq!(s.web_server.tls.key_file, "/tmp/dk.pem");
    }

    /// Round 21 auth-token：legacy INI 也要认文档/报错文案里的
    /// `maxClockSkewSecs` 与原生 `max_clock_skew_secs`，且值真的落到配置里
    /// （此前两种写法都被静默丢弃）。同时写时原生 snake_case 优先。
    #[test]
    fn ini_的_max_clock_skew_secs_两种写法都生效() {
        for (key, expected) in [
            ("max_clock_skew_secs", 0u64),
            ("maxClockSkewSecs", 0),
            ("maxClockSkewSecs", 900),
            ("MAXCLOCKSKEWSECS", 120),
        ] {
            let text = format!("[common]\nbind_port = 7000\n{key} = {expected}\n");
            let cfg = parse_server(&text).unwrap_or_else(|e| panic!("INI 键 {key} 应能解析：{e}"));
            assert_eq!(cfg.max_clock_skew_secs, expected, "INI 键 {key} 未生效");
        }

        for text in [
            "[common]\nbind_port = 7000\nmax_clock_skew_secs = 30\nmaxClockSkewSecs = 900\n",
            "[common]\nbind_port = 7000\nmaxClockSkewSecs = 900\nmax_clock_skew_secs = 30\n",
        ] {
            let cfg = parse_server(text).expect("两套写法同时出现不应报错");
            assert_eq!(cfg.max_clock_skew_secs, 30, "原生 snake_case 优先");
        }

        // 类型错误不能静默忽略（与其他整数键同口径）。
        let err = parse_server("[common]\nbind_port = 7000\nmaxClockSkewSecs = abc\n")
            .expect_err("非整数必须报错")
            .to_string();
        assert!(err.contains("需要整数"), "{err}");
    }
}
