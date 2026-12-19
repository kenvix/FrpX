//! YAML 1.1 配置解码（对齐官方 frp v0.72.1 的 YAML 解析路径）。
//!
//! # 为什么要自己解 YAML
//!
//! 官方 `pkg/config/load.go` 用 `k8s.io/apimachinery/pkg/util/yaml.Unmarshal`，
//! 它内部是 `sigs.k8s.io/yaml` → `go.yaml.in/yaml/v2`：
//!
//! * 标量按 **YAML 1.1** 解析：未加引号的 `y`/`Y`/`yes`/`Yes`/`YES`、`on`/`On`/`ON`
//!   是 `true`，`n`/`N`/`no`/`nO`、`off` 等是 `false`；`010` 是八进制 8；
//!   `1_000` 是数字 1000；只有 `true/false` 三种大小写是布尔。
//! * 解析结果先转成 JSON，再用 `encoding/json` 严格解码进 Go 结构体：所以未加
//!   引号的 `name: y` 是 bool，解码到 `name`（string）会失败；加了引号的
//!   `name: "y"` 仍是字符串。Go 的 JSON 编码还会把「整数值的 float」输出成
//!   整数字面量（`7000.0` → `7000`），因此 `serverPort: 7000.0` 在官方是合法的。
//! * `yaml.v2` 的 merge key（`<<: *anchor`）在 strict 模式下仍然生效。
//!
//! `serde_norway` 是 YAML 1.2 语义（`y` 是字符串、`010` 是字符串、`1_000`
//! 是字符串），而且它的公开 API 不保留「plain / quoted」样式：反序列化到
//! `serde_json::Value` 后已经分不清 `y` 和 `"y"`，无法只对未加引号的标量做
//! 1.1 解析。因此这里直接用 `unsafe-libyaml-norway` 的事件流（它本来就是
//! `serde_norway` 的依赖）建树，按 `go.yaml.in/yaml/v2` 的 resolve 规则做标量
//! 解析，再照 `sigs.k8s.io/yaml` 的转换规则变成 [`serde_json::Value`]。
//!
//! 之后仍然复用 `parse.rs` 的 `json_value_to_toml` → normalize → strict
//! 反序列化 → defaults 管线，不另写字段映射。
//!
//! # 覆盖的 YAML 语义
//!
//! 对齐官方 strict 路径（`parseYAMLWithDotFieldsHandling`）实际生效的行为：
//! 引号/块标量保持字符串；显式 `!!str` / `!!int` / `!!float` / `!!bool` /
//! `!!null` / `!!binary` / `!!timestamp` 标签按 go-yaml v2 规则校验与转换；
//! `!` 与自定义标签按字符串处理；`!!merge <<` 与未加引号的 `<<` 是 merge key；
//! anchor/alias 展开，merge 的顺序语义与 yaml.v2 一致（合并写入会覆盖先前的
//! 同名键，显式键后写则覆盖合并值；序列 merge 中靠前的映射优先）；重复 key
//! 后者覆盖前者（yaml.v2 的 map 解码语义，非 strict duplicate 报错）；只取
//! 第一个 YAML document；顶层 `.` 开头的键被丢弃（上游用于放 anchor 的
//! `.common`，见 `TestYAMLMergeInStrictMode`），嵌套的 `.foo` 仍按未知字段报错；
//! map 键按 sigs.k8s.io/yaml 的规则转成字符串（bool → `true`/`false`、int →
//! 十进制、float → `FormatFloat('g', -1, 32)`），`null` 键报错；非标量键报错。
//!
//! # 与官方仍有差异的已知边界
//!
//! * `sigs.k8s.io/yaml` 把 `map[interface{}]interface{}` 转成 `map[string]any`
//!   时，若两个**不同类型**的 YAML 键转成同一个字符串（如 `y` 与 `"true"`），
//!   Go 的 map 遍历顺序不确定，结果不确定；这里固定为「后出现者胜」。
//! * 极端浮点（`1e400` 之类的溢出）按 go-yaml v2 的 `ParseFloat` ErrRange
//!   回落成字符串；下溢到 0 仍算数字（与官方实测一致）。
//! * 时间戳在 `interface{}` 目标下保持原始字符串（go-yaml v2 为向后兼容
//!   特意这样处理），因此 `2024-01-02` 仍是 `2024-01-02` 而不是 RFC3339。
//! * 显式 `!!binary` 解码为标准 base64（忽略 `\r`/`\n`，与 Go 一致）。

use std::collections::HashMap;
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::raw::c_char;

use base64::Engine as _;
use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};
// clippy 认为别名把 `unsafe` 从 crate 名里去掉了；这里只是沿用 serde_norway
// 内部的 `sys` 习惯，unsafe 语义由模块内的 SAFETY 注释与封装负责。
#[allow(clippy::unsafe_removed_from_name)]
use unsafe_libyaml_norway as sys;

/// 解析一份 YAML 配置文本为 JSON 数据模型。
///
/// 只处理第一个 document（`yaml.Unmarshal` 的语义），其余 document 忽略。
/// 顶层 `null`（空文档、只有注释、`~`）返回 [`JsonValue::Null`]，由调用方按
/// 「空配置」处理。语法/标量标签/merge 错误返回以 `yaml:` 开头的字符串。
pub(super) fn from_str(input: &str) -> Result<JsonValue, String> {
    let root = parse_first_document(input)?;
    let mut value = match root {
        Some(node) => convert_node(&node)?,
        None => JsonValue::Null,
    };
    // 官方 strict YAML 路径在转 JSON 之前删掉顶层 `.` 开头的键（用于放 anchor
    // 的 `.common`）。注意必须等整棵树建好后再删，因为 anchor 可能在别处被引用。
    if let JsonValue::Object(map) = &mut value {
        map.retain(|key, _| !key.starts_with('.'));
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// libyaml 事件流 -> YAML 节点树
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    Literal,
    Folded,
}

#[derive(Debug, Clone)]
enum Node {
    Scalar {
        value: String,
        style: ScalarStyle,
        tag: Option<String>,
    },
    Sequence(Vec<Node>),
    Mapping(Vec<(Node, Node)>),
}

enum Event {
    StreamStart,
    StreamEnd,
    DocumentStart,
    DocumentEnd,
    Alias(String),
    Scalar {
        anchor: Option<String>,
        tag: Option<String>,
        value: String,
        style: ScalarStyle,
    },
    SequenceStart {
        anchor: Option<String>,
    },
    SequenceEnd,
    MappingStart {
        anchor: Option<String>,
    },
    MappingEnd,
}

/// 解析器的 RAII 清理：任何提前返回都要 `yaml_parser_delete`。
struct ParserGuard(*mut sys::yaml_parser_t);

impl Drop for ParserGuard {
    fn drop(&mut self) {
        // SAFETY: guard 只在 yaml_parser_initialize 成功之后创建，且 parser
        // 位于堆上（Box<MaybeUninit<...>>），地址在生命周期内稳定。
        unsafe { sys::yaml_parser_delete(self.0) };
    }
}

/// 读取第一个 document 的节点树；没有根节点（空文档 / 只有注释）返回 `None`。
fn parse_first_document(input: &str) -> Result<Option<Node>, String> {
    // yaml_parser_t 内部有指向自身字段的指针，初始化后不能按值移动。
    // 放进 Box 保证地址稳定（与 serde_norway 的 Owned pin 等价）。
    let mut parser = Box::new(MaybeUninit::<sys::yaml_parser_t>::uninit());
    let parser_ptr = parser.as_mut_ptr();
    // SAFETY: 未初始化内存交给 libyaml 初始化；失败时返回错误且不创建 guard。
    unsafe {
        if sys::yaml_parser_initialize(parser_ptr).fail {
            return Err("yaml: failed to initialize parser".to_string());
        }
    }
    let _guard = ParserGuard(parser_ptr);
    // SAFETY: parser 已初始化，input 在本函数期间存活。
    unsafe {
        sys::yaml_parser_set_encoding(parser_ptr, sys::YAML_UTF8_ENCODING);
        sys::yaml_parser_set_input_string(parser_ptr, input.as_ptr(), input.len() as u64);
    }

    let mut builder = TreeBuilder::default();
    loop {
        let mut event = MaybeUninit::<sys::yaml_event_t>::uninit();
        let event_ptr = event.as_mut_ptr();
        // SAFETY: parser 与 event 指针都有效。
        let failed = unsafe { sys::yaml_parser_parse(parser_ptr, event_ptr).fail };
        if failed {
            // SAFETY: parser 初始化成功，problem/problem_mark 在出错后可用。
            return Err(unsafe { parser_error(parser_ptr) });
        }
        // SAFETY: yaml_parser_parse 成功，event 已初始化。
        let event = unsafe { take_event(&*event_ptr) };
        // SAFETY: event 由 yaml_parser_parse 初始化，必须且只能 delete 一次。
        unsafe { sys::yaml_event_delete(event_ptr) };

        let document_finished = match event {
            Event::StreamStart => false,
            Event::DocumentStart => false,
            Event::DocumentEnd => true,
            // 空流（理论上至少有一个空文档）：直接结束，根为 None。
            Event::StreamEnd => true,
            Event::Alias(anchor) => {
                builder.alias(&anchor)?;
                false
            }
            Event::Scalar {
                anchor,
                tag,
                value,
                style,
            } => {
                builder.scalar(anchor, tag, value, style)?;
                false
            }
            Event::SequenceStart { anchor } => {
                builder.sequence_start(anchor);
                false
            }
            Event::SequenceEnd => {
                builder.sequence_end()?;
                false
            }
            Event::MappingStart { anchor } => {
                builder.mapping_start(anchor);
                false
            }
            Event::MappingEnd => {
                builder.mapping_end()?;
                false
            }
        };
        if document_finished {
            break;
        }
    }
    builder.finish()
}

/// SAFETY: `event` 必须是 `yaml_parser_parse` 刚产生的有效事件。
unsafe fn take_event(event: &sys::yaml_event_t) -> Event {
    match event.type_ {
        sys::YAML_STREAM_START_EVENT => Event::StreamStart,
        sys::YAML_STREAM_END_EVENT => Event::StreamEnd,
        sys::YAML_DOCUMENT_START_EVENT => Event::DocumentStart,
        sys::YAML_DOCUMENT_END_EVENT => Event::DocumentEnd,
        sys::YAML_ALIAS_EVENT => {
            Event::Alias(unsafe { anchor_string(event.data.alias.anchor) }.unwrap_or_default())
        }
        sys::YAML_SCALAR_EVENT => {
            // SAFETY: 标量事件的 value 指向 length 个有效字节。
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    event.data.scalar.value,
                    event.data.scalar.length as usize,
                )
            };
            Event::Scalar {
                anchor: unsafe { anchor_string(event.data.scalar.anchor) },
                tag: unsafe { anchor_string(event.data.scalar.tag) },
                value: String::from_utf8_lossy(bytes).into_owned(),
                style: match event.data.scalar.style {
                    sys::YAML_PLAIN_SCALAR_STYLE => ScalarStyle::Plain,
                    sys::YAML_SINGLE_QUOTED_SCALAR_STYLE => ScalarStyle::SingleQuoted,
                    sys::YAML_DOUBLE_QUOTED_SCALAR_STYLE => ScalarStyle::DoubleQuoted,
                    sys::YAML_LITERAL_SCALAR_STYLE => ScalarStyle::Literal,
                    sys::YAML_FOLDED_SCALAR_STYLE => ScalarStyle::Folded,
                    // 解析器产出的标量样式总是上面几种；ANY 只用于 emitter。
                    _ => ScalarStyle::Plain,
                },
            }
        }
        sys::YAML_SEQUENCE_START_EVENT => Event::SequenceStart {
            anchor: unsafe { anchor_string(event.data.sequence_start.anchor) },
        },
        sys::YAML_SEQUENCE_END_EVENT => Event::SequenceEnd,
        sys::YAML_MAPPING_START_EVENT => Event::MappingStart {
            anchor: unsafe { anchor_string(event.data.mapping_start.anchor) },
        },
        sys::YAML_MAPPING_END_EVENT => Event::MappingEnd,
        _ => Event::StreamEnd,
    }
}

/// SAFETY: `ptr` 要么为空，要么是 libyaml 拥有的以 NUL 结尾的字符串。
unsafe fn anchor_string(ptr: *const u8) -> Option<String> {
    if ptr.is_null() {
        None
    } else {
        // SAFETY: libyaml 的 anchor/tag 都是 NUL 结尾的 UTF-8 字符串。
        Some(
            unsafe { CStr::from_ptr(ptr.cast::<c_char>()) }
                .to_string_lossy()
                .into_owned(),
        )
    }
}

/// SAFETY: `parser_ptr` 来自成功初始化的 yaml_parser_t。
unsafe fn parser_error(parser_ptr: *mut sys::yaml_parser_t) -> String {
    let parser = unsafe { &*parser_ptr };
    let problem = if parser.problem.is_null() {
        "unknown error".to_string()
    } else {
        // SAFETY: problem 是 libyaml 拥有的 NUL 结尾字符串。
        unsafe { CStr::from_ptr(parser.problem.cast::<c_char>()) }
            .to_string_lossy()
            .into_owned()
    };
    let mark = parser.problem_mark;
    format!(
        "yaml: {problem} at line {} column {}",
        mark.line + 1,
        mark.column + 1
    )
}

#[derive(Default)]
struct TreeBuilder {
    stack: Vec<Frame>,
    anchors: HashMap<String, Node>,
    root: Option<Node>,
}

enum Frame {
    Sequence {
        anchor: Option<String>,
        items: Vec<Node>,
    },
    Mapping {
        anchor: Option<String>,
        pairs: Vec<(Node, Node)>,
        key: Option<Node>,
    },
}

impl TreeBuilder {
    /// 把完成的节点挂到父容器（或根）上。
    fn attach(&mut self, node: Node) -> Result<(), String> {
        match self.stack.last_mut() {
            Some(Frame::Sequence { items, .. }) => items.push(node),
            Some(Frame::Mapping { pairs, key, .. }) => match key.take() {
                Some(k) => pairs.push((k, node)),
                None => *key = Some(node),
            },
            None => {
                if self.root.is_some() {
                    return Err("yaml: unexpected extra root node".to_string());
                }
                self.root = Some(node);
            }
        }
        Ok(())
    }

    /// 记录 anchor（后定义的同名 anchor 覆盖前者，与 go-yaml 的 map 语义一致）。
    fn register_anchor(&mut self, anchor: Option<String>, node: &Node) {
        if let Some(name) = anchor {
            self.anchors.insert(name, node.clone());
        }
    }

    fn scalar(
        &mut self,
        anchor: Option<String>,
        tag: Option<String>,
        value: String,
        style: ScalarStyle,
    ) -> Result<(), String> {
        let node = Node::Scalar { value, style, tag };
        self.register_anchor(anchor, &node);
        self.attach(node)
    }

    fn alias(&mut self, anchor: &str) -> Result<(), String> {
        let node = self
            .anchors
            .get(anchor)
            .cloned()
            .ok_or_else(|| format!("yaml: unknown anchor {anchor} referenced"))?;
        self.attach(node)
    }

    fn sequence_start(&mut self, anchor: Option<String>) {
        self.stack.push(Frame::Sequence {
            anchor,
            items: Vec::new(),
        });
    }

    fn sequence_end(&mut self) -> Result<(), String> {
        let Some(Frame::Sequence { anchor, items }) = self.stack.pop() else {
            return Err("yaml: unexpected sequence end".to_string());
        };
        let node = Node::Sequence(items);
        self.register_anchor(anchor, &node);
        self.attach(node)
    }

    fn mapping_start(&mut self, anchor: Option<String>) {
        self.stack.push(Frame::Mapping {
            anchor,
            pairs: Vec::new(),
            key: None,
        });
    }

    fn mapping_end(&mut self) -> Result<(), String> {
        let Some(Frame::Mapping { anchor, pairs, key }) = self.stack.pop() else {
            return Err("yaml: unexpected mapping end".to_string());
        };
        if let Some(key) = key {
            // 只有 key 没有 value（例如 `a:` 后面跟文档结束）时 libyaml 会给出
            // 空的 scalar 值，正常不会走到这里；保底把它当作 null 值。
            let mut pairs = pairs;
            pairs.push((key, empty_scalar()));
            let node = Node::Mapping(pairs);
            self.register_anchor(anchor, &node);
            return self.attach(node);
        }
        let node = Node::Mapping(pairs);
        self.register_anchor(anchor, &node);
        self.attach(node)
    }

    fn finish(self) -> Result<Option<Node>, String> {
        if !self.stack.is_empty() {
            return Err("yaml: unterminated collection".to_string());
        }
        Ok(self.root)
    }
}

fn empty_scalar() -> Node {
    Node::Scalar {
        value: String::new(),
        style: ScalarStyle::Plain,
        tag: None,
    }
}

// ---------------------------------------------------------------------------
// YAML 节点 -> JSON（go-yaml v2 resolve + sigs.k8s.io/yaml 的 JSON 兼容转换）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Kind {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
}

#[derive(Debug, Clone)]
struct Resolved {
    kind: Kind,
    /// go-yaml v2 resolve 之后的 tag（`null`/`bool`/`int`/`float`/`str`/
    /// `timestamp`/`merge`/`binary`），用于显式标签的兼容性检查与 merge 判定。
    tag: &'static str,
}

impl Resolved {
    fn string(value: String, tag: &'static str) -> Self {
        Resolved {
            kind: Kind::Str(value),
            tag,
        }
    }
}

fn convert_node(node: &Node) -> Result<JsonValue, String> {
    match node {
        Node::Scalar { value, style, tag } => {
            let resolved = resolve_scalar(tag.as_deref(), *style, value)
                .map_err(|err| format!("yaml: {err}"))?;
            resolved_to_json(resolved)
        }
        Node::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(convert_node(item)?);
            }
            Ok(JsonValue::Array(out))
        }
        Node::Mapping(pairs) => build_mapping(pairs),
    }
}

/// 把解析后的标量转成 JSON 值，模拟 sigs.k8s.io/yaml 的 `convertToJSONableObject`
/// 加 `encoding/json` 的数值编码：整数值的 float 会被输出成整数字面量，所以
/// `7000.0` / `1e3` 在后续 JSON 解码里等价于整数；`.inf` / `.nan` 则会让
/// `json.Marshal` 报 `unsupported value`。
fn resolved_to_json(resolved: Resolved) -> Result<JsonValue, String> {
    let value = match resolved.kind {
        Kind::Null => JsonValue::Null,
        Kind::Bool(v) => JsonValue::Bool(v),
        Kind::Int(v) => JsonValue::Number(JsonNumber::from(v)),
        Kind::Uint(v) => JsonValue::Number(JsonNumber::from(v)),
        Kind::Str(v) => JsonValue::String(v),
        Kind::Float(f) => {
            if f.is_nan() {
                return Err(
                    "yaml: json: unsupported value: NaN (go-yaml resolves .nan to NaN)".to_string(),
                );
            }
            if f.is_infinite() {
                let label = if f.is_sign_positive() { "+Inf" } else { "-Inf" };
                return Err(format!(
                    "yaml: json: unsupported value: {label} (go-yaml resolves .inf to Infinity)"
                ));
            }
            // Go encoding/json 的 floatEncoder：|f| < 1e21 时用 'f' 格式；整数值
            // 输出没有小数点（1.0 → "1"，1e3 → "1000"），于是 JSON 解码到 int
            // 字段时能过。这里按同样的规则折叠成 i64；放不下 i64 的保留 float
            // （Go 那边 JSON 数字同样会溢出 int64）。
            let integral = f.fract() == 0.0 && f.abs() < 1e21;
            if integral {
                let text = format!("{f}");
                if let Ok(i) = text.parse::<i64>() {
                    return Ok(JsonValue::Number(JsonNumber::from(i)));
                }
            }
            match JsonNumber::from_f64(f) {
                Some(n) => JsonValue::Number(n),
                None => return Err(format!("yaml: json: unsupported value: {f}")),
            }
        }
    };
    Ok(value)
}

fn build_mapping(pairs: &[(Node, Node)]) -> Result<JsonValue, String> {
    // Vec 而非 BTreeMap：保留文档顺序（同名键后写覆盖先写），同时 merge 的
    // 顺序语义才和 go-yaml v2 的 decode 顺序一致。
    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    apply_pairs(pairs, &mut entries)?;
    let mut map = JsonMap::new();
    for (key, value) in entries {
        map.insert(key, value);
    }
    Ok(JsonValue::Object(map))
}

fn apply_pairs(
    pairs: &[(Node, Node)],
    entries: &mut Vec<(String, JsonValue)>,
) -> Result<(), String> {
    for (key_node, value_node) in pairs {
        if is_merge_key(key_node)? {
            merge_into(value_node, entries)?;
        } else {
            let key = node_to_key(key_node)?;
            let value = convert_node(value_node)?;
            upsert(entries, key, value);
        }
    }
    Ok(())
}

/// go-yaml v2：`<<`（plain 或 `!!merge`）在映射里是 merge key。
fn is_merge_key(node: &Node) -> Result<bool, String> {
    let Node::Scalar { value, style, tag } = node else {
        return Ok(false);
    };
    if value != "<<" {
        return Ok(false);
    }
    // 非 plain 且没有显式 tag（如 `"<<"`）按字符串；显式 `!!str <<` 也不是 merge。
    let resolved =
        resolve_scalar(tag.as_deref(), *style, value).map_err(|err| format!("yaml: {err}"))?;
    Ok(resolved.tag == "merge")
}

/// 把一个 merge 值（映射、别名展开后的映射、或映射序列）按 yaml.v2 的顺序
/// 语义写入当前映射：映射项按文档顺序覆盖已有键；序列从后往前合并，因此
/// 排在前面的映射优先。
fn merge_into(node: &Node, entries: &mut Vec<(String, JsonValue)>) -> Result<(), String> {
    match node {
        Node::Mapping(pairs) => apply_pairs(pairs, entries),
        Node::Sequence(items) => {
            for item in items.iter().rev() {
                merge_into(item, entries)?;
            }
            Ok(())
        }
        Node::Scalar { .. } => {
            Err("yaml: map merge requires map or sequence of maps as the value".to_string())
        }
    }
}

fn upsert(entries: &mut Vec<(String, JsonValue)>, key: String, value: JsonValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| *k == key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

/// 映射键转字符串，规则同 sigs.k8s.io/yaml 的 `convertToJSONableObject`：
/// string 原样，bool → `true`/`false`，int → 十进制，float → Go
/// `FormatFloat(f, 'g', -1, 32)`，binary → 解码后的字符串；null 键报错，
/// 非标量键报错。
fn node_to_key(node: &Node) -> Result<String, String> {
    let Node::Scalar { value, style, tag } = node else {
        return Err("yaml: invalid map key (must be a scalar)".to_string());
    };
    let resolved =
        resolve_scalar(tag.as_deref(), *style, value).map_err(|err| format!("yaml: {err}"))?;
    let key = match resolved.kind {
        Kind::Null => {
            return Err(
                "yaml: unsupported map key of type: <nil> (YAML null keys cannot become JSON object keys)"
                    .to_string(),
            )
        }
        Kind::Bool(v) => if v { "true" } else { "false" }.to_string(),
        Kind::Int(v) => v.to_string(),
        Kind::Uint(v) => v.to_string(),
        Kind::Float(f) => go_format_float_key(f),
        Kind::Str(v) => v,
    };
    Ok(key)
}

// ---------------------------------------------------------------------------
// go-yaml v2 `resolve` 的可移植实现
// ---------------------------------------------------------------------------

/// go-yaml v2 `resolve(tag, in)`：先查固定表，再按首字节尝试 timestamp /
/// 整数 / 浮点。返回的 `Resolved` 保留实际命中的 tag，供显式标签校验。
fn resolve_scalar(
    explicit_tag: Option<&str>,
    style: ScalarStyle,
    raw: &str,
) -> Result<Resolved, String> {
    if let Some(tag) = explicit_tag {
        let tag = short_tag(tag);
        return match tag {
            // `!!str` / `!!binary` 接受任意标量内容。
            "str" => Ok(Resolved::string(raw.to_string(), "str")),
            "binary" => decode_binary(raw).map(|v| Resolved::string(v, "binary")),
            // resolve() 对 non-resolvable tag 直接返回 (tag, in)：值就是原始
            // 字符串；`!!merge` 只影响 key 判定（且值必须恰好是 `<<`）。
            "merge" => Ok(Resolved::string(raw.to_string(), "merge")),
            "bool" | "int" | "float" | "null" | "timestamp" => resolve_tagged(tag, raw),
            // `!` 非特定标签与自定义标签：按字符串处理。
            _ => Ok(Resolved::string(raw.to_string(), "str")),
        };
    }
    // 非 plain 样式（单双引号、`|` / `>`）的 implicit tag 是 !!str，不做解析。
    if style != ScalarStyle::Plain {
        return Ok(Resolved::string(raw.to_string(), "str"));
    }
    Ok(resolve_core("", raw))
}

fn resolve_tagged(tag: &str, raw: &str) -> Result<Resolved, String> {
    let resolved = resolve_core(tag, raw);
    if tag == resolved.tag {
        return Ok(resolved);
    }
    // go-yaml v2 允许 !!float 接收 !!int（转成 float64）。
    if tag == "float" && resolved.tag == "int" {
        let f = match resolved.kind {
            Kind::Int(v) => v as f64,
            Kind::Uint(v) => v as f64,
            _ => unreachable!(),
        };
        return Ok(Resolved {
            kind: Kind::Float(f),
            tag: "float",
        });
    }
    Err(format!(
        "cannot decode !!{} {raw} as a !!{}",
        resolved.tag, tag
    ))
}

fn short_tag(tag: &str) -> &str {
    tag.strip_prefix("tag:yaml.org,2002:").unwrap_or(tag)
}

/// go-yaml v2 `resolve` 主体。`tag` 为 `""`（implicit）或标准短标签。
fn resolve_core(tag: &str, raw: &str) -> Resolved {
    // go-yaml v2 的 resolveTable 里没有 '<'，所以 `<<` 会被 resolve 成普通
    // 字符串；merge key 是 decode 阶段按「plain 值恰好为 `<<`」额外判定的
    // （isMerge: n.value == "<<" && (n.implicit || n.tag == MERGE_TAG)）。
    // 这里用 tag == "merge" 表示它（显式 `!!merge` 在 resolve_scalar 已处理）。
    if tag.is_empty() && raw == "<<" {
        return Resolved::string("<<".to_string(), "merge");
    }
    let mut hint = if raw.is_empty() { b'N' } else { 0 };
    if let Some(first) = raw.as_bytes().first() {
        hint = match first {
            b'+' | b'-' => b'S',
            b'0'..=b'9' => b'D',
            b'y' | b'Y' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'o' | b'O' | b'~' => b'M',
            b'.' => b'.',
            _ => 0,
        };
    }

    if hint != 0 && tag != "str" && tag != "binary" {
        if let Some(resolved) = resolve_map_lookup(raw) {
            return resolved;
        }
        match hint {
            b'M' => {}
            b'.' => {
                if let Some(f) = parse_yaml_float(raw) {
                    return Resolved {
                        kind: Kind::Float(f),
                        tag: "float",
                    };
                }
            }
            b'D' | b'S' => {
                // go-yaml v2：只有未加引号（implicit）或显式 !!timestamp 才尝试
                // timestamp；时间戳进入 interface{} 时保持原字符串。
                if (tag.is_empty() || tag == "timestamp") && is_go_timestamp(raw) {
                    return Resolved::string(raw.to_string(), "timestamp");
                }
                let plain: String = raw.chars().filter(|c| *c != '_').collect();
                if let Some(value) = go_parse_int(&plain) {
                    let kind = match value {
                        GoInt::I(v) => Kind::Int(v),
                        GoInt::U(v) => Kind::Uint(v),
                    };
                    return Resolved { kind, tag: "int" };
                }
                if let Some(f) = parse_yaml_float(&plain) {
                    return Resolved {
                        kind: Kind::Float(f),
                        tag: "float",
                    };
                }
            }
            _ => {}
        }
    }
    Resolved::string(raw.to_string(), "str")
}

/// go-yaml v2 的固定 resolveMap：YAML 1.1 布尔、null、`.inf`/`.nan`、`<<`。
fn resolve_map_lookup(raw: &str) -> Option<Resolved> {
    let kind = match raw {
        "y" | "Y" | "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            Kind::Bool(true)
        }
        "n" | "N" | "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            Kind::Bool(false)
        }
        "" | "~" | "null" | "Null" | "NULL" => Kind::Null,
        ".nan" | ".NaN" | ".NAN" => Kind::Float(f64::NAN),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => Kind::Float(f64::INFINITY),
        "-.inf" | "-.Inf" | "-.INF" => Kind::Float(f64::NEG_INFINITY),
        _ => return None,
    };
    let tag = match kind {
        Kind::Null => "null",
        Kind::Bool(_) => "bool",
        Kind::Float(_) => "float",
        _ => "str",
    };
    Some(Resolved { kind, tag })
}

#[derive(Debug, Clone, Copy)]
enum GoInt {
    I(i64),
    U(u64),
}

/// `strconv.ParseInt(s, 0, 64)` 失败后再 `strconv.ParseUint(s, 0, 64)` 的等价物。
/// 调用方已按 go-yaml v2 的做法去掉所有 `_`。
fn go_parse_int(s: &str) -> Option<GoInt> {
    if s.is_empty() {
        return None;
    }
    let (negative, body) = match s.as_bytes()[0] {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    if body.is_empty() {
        return None;
    }
    // Go base 0：0b/0B 二进制、0o/0O 八进制、0x/0X 十六进制，前导 0 为八进制。
    let (radix, digits) =
        if let Some(rest) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
            (16, rest)
        } else if let Some(rest) = body.strip_prefix("0o").or_else(|| body.strip_prefix("0O")) {
            (8, rest)
        } else if let Some(rest) = body.strip_prefix("0b").or_else(|| body.strip_prefix("0B")) {
            (2, rest)
        } else if body.len() > 1 && body.starts_with('0') {
            (8, &body[1..])
        } else {
            (10, body)
        };
    if digits.is_empty() {
        return None;
    }
    let mut acc: u128 = 0;
    for byte in digits.bytes() {
        let digit = match byte {
            b'0'..=b'9' => u32::from(byte - b'0'),
            b'a'..=b'f' => u32::from(byte - b'a') + 10,
            b'A'..=b'F' => u32::from(byte - b'A') + 10,
            _ => return None,
        };
        if digit >= radix {
            return None;
        }
        acc = acc
            .checked_mul(u128::from(radix))?
            .checked_add(u128::from(digit))?;
    }
    if negative {
        // strconv.ParseInt 的负数范围是 [-2^63, -1]。
        let limit = i64::MAX as u128 + 1;
        if acc > limit {
            return None;
        }
        let value = if acc == limit {
            i64::MIN
        } else {
            -(acc as i64)
        };
        Some(GoInt::I(value))
    } else if acc <= i64::MAX as u128 {
        Some(GoInt::I(acc as i64))
    } else if acc <= u64::MAX as u128 {
        // parseInt 溢出后 parseInt64 失败、ParseUint 成功。
        Some(GoInt::U(acc as u64))
    } else {
        None
    }
}

/// 把 go-yaml v2 的 `yamlStyleFloat` 语法（可带下划线，已先去掉）规范化成
/// Rust `f64::from_str` 能接受的形式，并模拟 `strconv.ParseFloat` 的 ErrRange：
/// 上溢成 ±Inf 时 go-yaml 回落到字符串；下溢到 0 仍是数字。
fn parse_yaml_float(s: &str) -> Option<f64> {
    let normalized = normalize_float(s)?;
    let value: f64 = normalized.parse().ok()?;
    if value.is_infinite() {
        return None;
    }
    Some(value)
}

/// 校验 `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$` 并补成 Rust
/// 一定接受的 `digits.digits[e±digits]`。
fn normalize_float(s: &str) -> Option<String> {
    let (sign, body) = match s.as_bytes().first() {
        Some(b'+') => ("", &s[1..]),
        Some(b'-') => ("-", &s[1..]),
        _ => ("", s),
    };
    if body.is_empty() {
        return None;
    }
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(idx) => (&mantissa[..idx], Some(&mantissa[idx + 1..])),
        None => (mantissa, None),
    };
    if !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(frac) = frac_part {
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if int_part.is_empty() && frac_part.is_none_or(str::is_empty) {
        return None;
    }
    let mut out = String::new();
    out.push_str(sign);
    out.push_str(if int_part.is_empty() { "0" } else { int_part });
    out.push('.');
    match frac_part {
        Some(frac) if !frac.is_empty() => out.push_str(frac),
        _ => out.push('0'),
    }
    if let Some(exp) = exponent {
        let (exp_sign, exp_digits) = match exp.as_bytes().first() {
            Some(b'+') => ("+", &exp[1..]),
            Some(b'-') => ("-", &exp[1..]),
            _ => ("", exp),
        };
        if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push('e');
        out.push_str(exp_sign);
        out.push_str(exp_digits);
    }
    Some(out)
}

/// 近似 `strconv.FormatFloat(f, 'g', -1, 32)`（sigs.k8s.io/yaml 对 float key 的
/// 转换）。普通 key 值（如 1.5、0.5）与原版一致；指数阈值按 Go 的 `%g`
/// 最短表示（exp < -4 或 exp >= 6）。
fn go_format_float_key(f: f64) -> String {
    if f.is_nan() {
        return ".nan".to_string();
    }
    if f == f64::INFINITY {
        return ".inf".to_string();
    }
    if f == f64::NEG_INFINITY {
        return "-.inf".to_string();
    }
    let v = f as f32;
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let plain = format!("{v}");
    let negative = plain.starts_with('-');
    let unsigned = plain.strip_prefix('-').unwrap_or(&plain);
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    // 十进制指数：第一个非零有效数字相对于小数点的位置。
    let exp: i32 = if int_part != "0" {
        int_part.len() as i32 - 1
    } else {
        let zeros = frac_part.bytes().take_while(|b| *b == b'0').count();
        -(zeros as i32) - 1
    };
    if !(-4..6).contains(&exp) {
        let mut digits = String::new();
        digits.push_str(int_part);
        digits.push_str(frac_part);
        let trimmed = digits.trim_start_matches('0');
        let significant = trimmed.trim_end_matches('0');
        let significant = if significant.is_empty() {
            "0"
        } else {
            significant
        };
        let mut out = String::new();
        if negative {
            out.push('-');
        }
        let mut chars = significant.chars();
        if let Some(first) = chars.next() {
            out.push(first);
            let rest: String = chars.collect();
            if !rest.is_empty() {
                out.push('.');
                out.push_str(&rest);
            }
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.unsigned_abs()));
        return out;
    }
    plain
}

/// 解码 `!!binary`（标准 base64；Go 的 `StdEncoding.DecodeString` 会忽略 `\r`/`\n`）。
fn decode_binary(raw: &str) -> Result<String, String> {
    let cleaned: String = raw.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|_| "yaml: !!binary value contains invalid base64 data".to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// ---------------------------------------------------------------------------
// go-yaml v2 `parseTimestamp` 的可移植实现（只用于 !!timestamp 显式标签校验）
// ---------------------------------------------------------------------------

/// `go.yaml.in/yaml/v2` 的 `allowedTimestampFormats`：
/// `2006-1-2T15:4:5.999999999Z07:00`、小写 `t`、空格分隔无时区、仅日期。
fn is_go_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    // 前 4 个字符必须是数字且第 5 个是 '-'（parseTimestamp 的快速检查）。
    if b.len() < 8 || !b[..4].iter().all(u8::is_ascii_digit) || b[4] != b'-' {
        return false;
    }
    let year: i64 = s[..4].parse().unwrap_or(0);
    let mut i = 5;
    let Some(month) = read_1_or_2_digits(b, &mut i) else {
        return false;
    };
    if !(1..=12).contains(&month) || b.get(i) != Some(&b'-') {
        return false;
    }
    i += 1;
    let Some(day) = read_1_or_2_digits(b, &mut i) else {
        return false;
    };
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return false;
    }
    if i == b.len() {
        return true;
    }
    let separator = b[i];
    if separator != b'T' && separator != b't' && separator != b' ' {
        return false;
    }
    i += 1;
    let Some(hour) = read_1_or_2_digits(b, &mut i) else {
        return false;
    };
    if hour > 23 || b.get(i) != Some(&b':') {
        return false;
    }
    i += 1;
    let Some(minute) = read_1_or_2_digits(b, &mut i) else {
        return false;
    };
    if minute > 59 || b.get(i) != Some(&b':') {
        return false;
    }
    i += 1;
    let Some(second) = read_1_or_2_digits(b, &mut i) else {
        return false;
    };
    if second > 59 {
        return false;
    }
    // 可选的秒小数（'.' 或 ',' 后跟 1..=9 位数字；Go 最多接受 9 位 nanoseconds）。
    if matches!(b.get(i), Some(b'.' | b',')) {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() && i - start < 10 {
            i += 1;
        }
        if i == start || i - start > 9 {
            return false;
        }
    }
    if i == b.len() {
        // 空格分隔的格式没有时区；T/t 格式必须带时区。
        return separator == b' ';
    }
    if separator == b' ' {
        return false;
    }
    // Z07:00：'Z' 或 ±HH:MM。
    match b[i] {
        b'Z' => i + 1 == b.len(),
        b'+' | b'-' => {
            if i + 6 != b.len() || b[i + 3] != b':' {
                return false;
            }
            let Some(off_hour) = parse_digits(&b[i + 1..i + 3]) else {
                return false;
            };
            let Some(off_min) = parse_digits(&b[i + 4..i + 6]) else {
                return false;
            };
            off_hour <= 23 && off_min <= 59
        }
        _ => false,
    }
}

fn read_1_or_2_digits(b: &[u8], i: &mut usize) -> Option<i64> {
    let start = *i;
    let mut end = start;
    while end < b.len() && end - start < 2 && b[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        return None;
    }
    *i = end;
    parse_digits(&b[start..end])
}

fn parse_digits(bytes: &[u8]) -> Option<i64> {
    let mut value: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(b - b'0');
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(input: &str) -> Result<JsonValue, String> {
        from_str(input)
    }

    #[test]
    fn yaml11_boolean_words_resolve() {
        for (word, expected) in [
            ("y", true),
            ("Y", true),
            ("yes", true),
            ("Yes", true),
            ("YES", true),
            ("on", true),
            ("On", true),
            ("ON", true),
            ("n", false),
            ("N", false),
            ("no", false),
            ("No", false),
            ("NO", false),
            ("off", false),
            ("Off", false),
            ("OFF", false),
        ] {
            let v = json(&format!("a: {word}\n")).unwrap();
            assert_eq!(v["a"], JsonValue::Bool(expected), "word {word}");
        }
        // 只有表里列出的精确大小写才是布尔；混合大小写仍是字符串。
        for word in ["yEs", "TrUe", "YES!", "oN", "nO"] {
            let v = json(&format!("a: {word}\n")).unwrap();
            assert_eq!(v["a"], JsonValue::String(word.to_string()), "word {word}");
        }
    }

    #[test]
    fn quotes_and_block_scalars_stay_strings() {
        let v = json("a: \"y\"\nb: 'yes'\nc: |\n  true\nd: >\n  off\n").unwrap();
        assert_eq!(v["a"], "y");
        assert_eq!(v["b"], "yes");
        assert_eq!(v["c"], "true\n");
        assert_eq!(v["d"], "off\n");
    }

    #[test]
    fn go_yaml_v2_integers_and_floats_resolve() {
        let v = json(
            "a: 010\nb: 0123\nc: 00\nd: 08\ne: 018\nf: 0x10\ng: 0o10\nh: 0b101\ni: 1_000\nj: 1__2\nk: +22\nl: -0x10\n",
        )
        .unwrap();
        for (key, want) in [
            ("a", 8),
            ("b", 83),
            ("c", 0),
            ("d", 8),
            ("e", 18),
            ("f", 16),
            ("g", 8),
            ("h", 5),
            ("i", 1000),
            ("j", 12),
            ("k", 22),
            ("l", -16),
        ] {
            assert_eq!(v[key], want, "key {key}");
            assert!(v[key].is_i64(), "key {key} should be integer JSON");
        }
        // 整数值的 float 经 JSON 编码后折成整数（7000.0 → 7000）。
        let v =
            json("a: 1.0\nb: 1e3\nc: 1.5e1\nd: 1.5\ne: .5\nf: 1.\ng: 1_0.5\nh: 1:30\n").unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"], 1000);
        assert_eq!(v["c"], 15);
        assert_eq!(v["d"], 1.5);
        assert_eq!(v["e"], 0.5);
        assert_eq!(v["f"], 1);
        assert_eq!(v["g"], 10.5);
        assert_eq!(v["h"], "1:30");
    }

    #[test]
    fn explicit_tags_validate_like_go_yaml_v2() {
        assert_eq!(json("a: !!str y\nb: !!str 010\n").unwrap()["a"], "y");
        assert_eq!(json("a: !!str y\nb: !!str 010\n").unwrap()["b"], "010");
        assert_eq!(
            json("a: !!int \"010\"\nb: !!int \"0x10\"\n").unwrap()["a"],
            8
        );
        assert_eq!(
            json("a: !!int \"010\"\nb: !!int \"0x10\"\n").unwrap()["b"],
            16
        );
        assert_eq!(json("a: !!float 1\nb: !!float \"1.5\"\n").unwrap()["a"], 1);
        assert_eq!(
            json("a: !!float 1\nb: !!float \"1.5\"\n").unwrap()["b"],
            1.5
        );
        assert_eq!(json("a: !!bool \"yes\"\n").unwrap()["a"], true);
        assert_eq!(json("a: !!null \"~\"\n").unwrap()["a"], JsonValue::Null);
        assert_eq!(json("a: ! y\nb: ! 123\n").unwrap()["a"], "y");
        assert_eq!(json("a: ! y\nb: ! 123\n").unwrap()["b"], "123");
        for bad in [
            "a: !!int abc\n",
            "a: !!int true\n",
            "a: !!bool 1\n",
            "a: !!bool \"TrUe\"\n",
            "a: !!float true\n",
            "a: !!null 0\n",
            "a: !!timestamp abc\n",
            "a: !!timestamp 2024-13-45\n",
        ] {
            assert!(json(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn merge_keys_and_anchors_follow_yaml_v2_order() {
        // 与 upstream TestYAMLMergeInStrictMode 同形：顶层 `.common` 提供 anchor，
        // 两个 proxy 用 `<<` 继承。
        let src = "
serverAddr: 127.0.0.1
.common: &common
  type: stcp
  secretKey: test-secret
  localIP: 127.0.0.1
proxies:
- name: ssh
  localPort: 22
  <<: *common
- name: web
  localPort: 80
  <<: *common
";
        let v = json(src).unwrap();
        assert!(v.get(".common").is_none(), "top-level dot keys are dropped");
        assert_eq!(v["proxies"][0]["type"], "stcp");
        assert_eq!(v["proxies"][1]["secretKey"], "test-secret");

        // merge 写入覆盖先前的显式键；merge 之后写的显式键覆盖 merge 值。
        let v = json("base: &b\n  name: merged\n  localPort: 22\nproxy:\n  name: explicit\n  <<: *b\n  localPort: 23\n").unwrap();
        assert_eq!(v["proxy"]["name"], "merged");
        assert_eq!(v["proxy"]["localPort"], 23);

        // 序列 merge：靠前的映射优先。
        let v =
            json("a: &a\n  x: 1\n  z: 1\nb: &b\n  x: 2\n  w: 2\nproxy:\n  <<: [*a, *b]\n").unwrap();
        assert_eq!(v["proxy"]["x"], 1);
        assert_eq!(v["proxy"]["w"], 2);
        assert_eq!(v["proxy"]["z"], 1);

        // 引号包起来的 "<<" 不是 merge key；!!merge 显式标签才是。
        let v = json("base: &b\n  x: 1\nproxy:\n  \"<<\": *b\n  y: 2\n").unwrap();
        assert_eq!(v["proxy"]["<<"]["x"], 1);
        let v = json("base: &b\n  x: 1\nproxy:\n  !!merge \"<<\": *b\n  y: 2\n").unwrap();
        assert_eq!(v["proxy"]["x"], 1);
        assert!(v["proxy"].get("<<").is_none());

        assert!(json("proxy:\n  <<: plain\n").is_err());
    }

    #[test]
    fn duplicate_and_merged_keys_are_last_wins() {
        assert_eq!(json("a: 1\na: 2\n").unwrap()["a"], 2);
        assert_eq!(json("a: y\na: \"y\"\n").unwrap()["a"], "y");
        let v = json("a: y\na: true\n").unwrap();
        assert_eq!(v["a"], true);
        // YAML 1.1 布尔 key 在 JSON 里是 "true"/"false"；整数值 key 是十进制字符串。
        let v = json("y: 1\nn: 2\ntrue: 3\n\"y\": 4\n").unwrap();
        assert_eq!(v["true"], 3);
        assert_eq!(v["false"], 2);
        assert_eq!(v["y"], 4);
        let v = json("010: a\n0x10: b\n").unwrap();
        assert_eq!(v["8"], "a");
        assert_eq!(v["16"], "b");
    }

    #[test]
    fn null_root_and_multiple_documents() {
        assert_eq!(json("").unwrap(), JsonValue::Null);
        assert_eq!(json("# only a comment\n").unwrap(), JsonValue::Null);
        assert_eq!(json("null\n").unwrap(), JsonValue::Null);
        assert_eq!(json("~\n").unwrap(), JsonValue::Null);
        // 只取第一个 document。
        let v = json("a: 1\n---\nb: 2\n").unwrap();
        assert_eq!(v["a"], 1);
        assert!(v.get("b").is_none());
    }

    #[test]
    fn nonfinite_numbers_error_like_json_marshal() {
        for (src, needle) in [
            ("a: .inf\n", "+Inf"),
            ("a: -.inf\n", "-Inf"),
            ("a: .nan\n", "NaN"),
        ] {
            let err = json(src).unwrap_err();
            assert!(
                err.contains("unsupported value") && err.contains(needle),
                "{err}"
            );
        }
        // 上溢成 Inf 的普通浮点按 go-yaml 的 ParseFloat ErrRange 回落为字符串。
        let v = json("a: 1e400\nb: 1e-400\nc: 0e400\n").unwrap();
        assert_eq!(v["a"], "1e400");
        assert_eq!(v["b"], 0);
        assert_eq!(v["c"], 0);
    }

    #[test]
    fn special_keys_and_tags() {
        assert!(json("~: 1\n").is_err());
        assert!(json("[1, 2]: a\n").is_err());
        assert_eq!(json("y: 1\n").unwrap()["true"], 1);
        assert_eq!(json("a: !!binary aGk=\n").unwrap()["a"], "hi");
        assert_eq!(
            json("a: !!timestamp 2024-01-02\n").unwrap()["a"],
            "2024-01-02"
        );
        assert_eq!(
            json("a: !!timestamp 2001-12-14T21:59:43.10-05:00\n").unwrap()["a"],
            "2001-12-14T21:59:43.10-05:00"
        );
    }
}
