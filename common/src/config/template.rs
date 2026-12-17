//! Go `text/template` 兼容子集：frp 配置模板渲染。
//!
//! 上游 frp 在读**任何**配置文件（TOML / YAML / JSON / legacy INI，含 `includes`）
//! 之前都会先做一遍 Go 模板渲染（`pkg/config/load.go: RenderWithTemplate`、
//! `pkg/config/legacy/value.go: RenderContent`）。官方文档里最常见的两种用法是：
//!
//! * 用环境变量注入敏感值 / 端口：`token = "{{ .Envs.FRP_TOKEN }}"`
//!   （README "Using Environment Variables"）；
//! * 用 `parseNumberRange` / `parseNumberRangePair` 生成端口区间代理
//!   （README "Port range mapping"）：
//!
//! ```toml
//! {{- range $_, $v := parseNumberRangePair "6000-6002" "7000-7002" }}
//! [[proxies]]
//! name = "tcp-{{ $v.First }}"
//! type = "tcp"
//! localPort = {{ $v.First }}
//! remotePort = {{ $v.Second }}
//! {{- end }}
//! ```
//!
//! 这里不引入模板 crate（`minijinja` 等都不是 Go 语法），只实现配置场景真正会
//! 用到的 Go 模板子集：
//!
//! | 语法 | 支持 |
//! |---|---|
//! | `{{ .Envs.NAME }}` / `{{ .Envs }}` / `{{ $ }}` | ✅ 读进程环境变量 |
//! | 字段链 `.First` / `$v.First`、map 索引 `index .Envs "NAME"` | ✅ |
//! | `{{- ... -}}` 空白裁剪、`{{/* 注释 */}}` | ✅ |
//! | `range`（含 `$v :=`、`$i, $v :=`、`else`） | ✅ 列表 / map / 整数 |
//! | `if` / `else if` / `else`、`with` | ✅ |
//! | `{{ $x := ... }}` / `{{ $x = ... }}` | ✅ |
//! | 管道 `{{ .Envs.X | printf "%q" }}` | ✅ |
//! | 函数 `parseNumberRange` / `parseNumberRangePair` | ✅ |
//! | 内建 `printf` / `print` / `println` / `len` / `index` / `eq` 等比较 / `and` / `or` / `not` | ✅ |
//! | `define` / `template` / `block` | ❌ 配置里不用，报错提示 |
//!
//! **缺失环境变量的行为与上游一致**：Go `text/template` 对
//! `map[string]string` 里不存在的 key 取到 nil，默认渲染为 `<no value>`、
//! 在 `if` 里为假；因此 `serverPort = {{ .Envs.MISSING }}` 会像官方一样
//! 在后续 TOML 解析阶段报语法错误，而不是悄悄用 0。
//!
//! 注意：Go 模板**不做自动转义**（`text/template`），环境变量的内容原样插进
//! 配置文本 —— 这与上游一致，也意味着在 TOML 字符串值里注入带引号/换行的
//! 环境变量时，需要用户自己保证内容合法。`printf "%q"` 可用来转义。

use std::collections::BTreeMap;

use crate::error::{Error, Result};

/// 渲染一份配置模板（使用当前进程的环境变量）。
///
/// 只做文本替换；解析（TOML / INI）由调用方在渲染之后进行。
pub fn render_config_template(input: &str) -> Result<String> {
    // 绝大多数配置没有模板动作：无需快照整个进程环境。
    if !input.contains("{{") {
        return Ok(input.to_string());
    }
    let envs: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let k = k.into_string().ok()?;
            Some((k, v.to_string_lossy().into_owned()))
        })
        .collect();
    render_with_envs(input, &envs)
}

fn template_err(message: impl AsRef<str>) -> Error {
    Error::Protocol(format!("config template: {}", message.as_ref()))
}

fn template_err_at(line: usize, message: impl AsRef<str>) -> Error {
    Error::Protocol(format!(
        "config template: line {line}: {}",
        message.as_ref()
    ))
}

// ---------------------------------------------------------------------------
// 值 / 表达式 / AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Value {
    /// Go 模板里的 nil / `<no value>`。缺失的 `.Envs.NAME` 就是它。
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    List(Vec<Value>),
    /// `parseNumberRangePair` 返回的 `NumberPair`（字段 `First` / `Second`）。
    Pair(i64, i64),
    Map(BTreeMap<String, Value>),
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::None => false,
            Value::Bool(b) => *b,
            Value::Int(n) => *n != 0,
            Value::Float(f) => *f != 0.0,
            Value::String(s) => !s.is_empty(),
            Value::List(items) => !items.is_empty(),
            Value::Map(map) => !map.is_empty(),
            Value::Pair(_, _) => true,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Value::None => "nil",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float64",
            Value::String(_) => "string",
            Value::List(_) => "[]interface {}",
            Value::Pair(_, _) => "config.NumberPair",
            Value::Map(_) => "map[string]interface {}",
        }
    }
}

/// 模板动作里的表达式。
#[derive(Debug, Clone)]
enum Expr {
    Literal(Value),
    /// 当前 dot。
    Dot,
    /// `$`：模板根数据（`.Envs` 所在的那张 map）。
    Root,
    /// `$name`。
    Var(String),
    /// `base.Field`。
    Field(Box<Expr>, String),
    /// 裸函数名（零参调用）。
    Ident(String),
    /// `name arg1 arg2 ...`。
    Command {
        name: String,
        args: Vec<Expr>,
    },
    /// `cmd1 | cmd2 | ...`。
    Pipeline(Vec<Expr>),
}

#[derive(Debug, Clone)]
enum ActionKind {
    Comment,
    Range {
        vars: Vec<String>,
        expr: Expr,
    },
    If {
        decl: Option<PipelineDecl>,
        expr: Expr,
    },
    With {
        decl: Option<PipelineDecl>,
        expr: Expr,
    },
    Else,
    ElseIf {
        decl: Option<PipelineDecl>,
        expr: Expr,
    },
    End,
    SetVar {
        name: String,
        declare: bool,
        expr: Expr,
    },
    Output(Expr),
}

/// `if` / `with` / `else if` 管道前的可选变量声明 / 赋值（`$x := ...` / `$x = ...`）。
///
/// Go 模板的 `if` / `with` 只允许一个变量（`range` 才允许两个）；`declare`
/// 区分 `:=`（在该控制结构的临时作用域里声明）与 `=`（给外层已有变量赋值）。
#[derive(Debug, Clone)]
struct PipelineDecl {
    name: String,
    declare: bool,
}

#[derive(Debug)]
enum Seg {
    Text(String),
    Action { kind: ActionKind, line: usize },
}

#[derive(Debug)]
enum Node {
    Text(String),
    Output(Expr),
    SetVar {
        name: String,
        declare: bool,
        expr: Expr,
    },
    If {
        decl: Option<PipelineDecl>,
        cond: Expr,
        then_nodes: Vec<Node>,
        else_nodes: Vec<Node>,
    },
    With {
        decl: Option<PipelineDecl>,
        expr: Expr,
        then_nodes: Vec<Node>,
        else_nodes: Vec<Node>,
    },
    Range {
        vars: Vec<String>,
        expr: Expr,
        body: Vec<Node>,
        else_nodes: Vec<Node>,
    },
}

// ---------------------------------------------------------------------------
// 词法分析（表达式）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Tok {
    /// `.` 紧贴前一个 token（`$v.First` / `.Envs.A` 里的字段分隔符）。
    Dot,
    /// 前面有空白的 `.`（`and .Envs.A .Envs.B` 里第二个 `.Envs` 的开头）。
    /// Go 模板里字段链必须紧贴（`$v .First` 会被当作把 `.First` 当参数）。
    SpaceDot,
    LParen,
    RParen,
    Pipe,
    Comma,
    DeclAssign,
    Assign,
    Var(String),
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Nil,
}

fn is_ident_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn lex(src: &str, line: usize) -> Result<Vec<Tok>> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut had_space = false;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            had_space = true;
            i += 1;
            continue;
        }
        match c {
            '.' => {
                // 数字 `.5` 在本实现里不需要；`.` 一律当字段/当前值操作符。
                out.push(if had_space { Tok::SpaceDot } else { Tok::Dot });
                i += 1;
            }
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '|' => {
                out.push(Tok::Pipe);
                i += 1;
            }
            ',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            ':' if chars.get(i + 1) == Some(&'=') => {
                out.push(Tok::DeclAssign);
                i += 2;
            }
            '=' => {
                out.push(Tok::Assign);
                i += 1;
            }
            '$' => {
                i += 1;
                let start = i;
                while i < chars.len() && is_ident_continue(chars[i]) {
                    i += 1;
                }
                out.push(Tok::Var(chars[start..i].iter().collect()));
            }
            '"' => {
                let (s, next) = lex_quoted(&chars, i + 1, '"', line)?;
                out.push(Tok::Str(s));
                i = next;
            }
            '`' => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j] != '`' {
                    j += 1;
                }
                if j >= chars.len() {
                    return Err(template_err_at(line, "unterminated raw string"));
                }
                out.push(Tok::Str(chars[start..j].iter().collect()));
                i = j + 1;
            }
            '\'' => {
                let (s, next) = lex_quoted(&chars, i + 1, '\'', line)?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| template_err_at(line, "empty character constant"))?;
                out.push(Tok::Int(ch as i64));
                i = next;
            }
            c if c.is_ascii_digit()
                || ((c == '-' || c == '+')
                    && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())) =>
            {
                let (tok, next) = lex_number(&chars, i, line)?;
                out.push(tok);
                i = next;
            }
            c if is_ident_start(c) => {
                let start = i;
                i += 1;
                while i < chars.len() && is_ident_continue(chars[i]) {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                out.push(match word.as_str() {
                    "true" => Tok::Bool(true),
                    "false" => Tok::Bool(false),
                    "nil" => Tok::Nil,
                    _ => Tok::Ident(word),
                });
            }
            other => {
                return Err(template_err_at(
                    line,
                    format!("unexpected character {other:?} in action"),
                ))
            }
        }
        had_space = false;
    }
    Ok(out)
}

fn lex_quoted(chars: &[char], mut i: usize, quote: char, line: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    while i < chars.len() {
        let c = chars[i];
        if c == quote {
            return Ok((out, i + 1));
        }
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        let esc = chars
            .get(i)
            .copied()
            .ok_or_else(|| template_err_at(line, "unterminated escape sequence"))?;
        i += 1;
        match esc {
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            'x' => {
                let code = take_hex(chars, &mut i, 2, line)?;
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            'u' => {
                let code = take_hex(chars, &mut i, 4, line)?;
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            'U' => {
                let code = take_hex(chars, &mut i, 8, line)?;
                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
            }
            '0'..='7' => {
                let mut value = esc.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    if let Some(d) = chars.get(i).and_then(|c| c.to_digit(8)) {
                        value = value * 8 + d;
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
            }
            '\n' => {}
            other => {
                return Err(template_err_at(
                    line,
                    format!("unknown escape sequence \\{other}"),
                ))
            }
        }
    }
    Err(template_err_at(line, "unterminated quoted string"))
}

fn take_hex(chars: &[char], i: &mut usize, n: usize, line: usize) -> Result<u32> {
    let mut value = 0u32;
    for _ in 0..n {
        let c = chars
            .get(*i)
            .copied()
            .ok_or_else(|| template_err_at(line, "short hex escape"))?;
        let d = c
            .to_digit(16)
            .ok_or_else(|| template_err_at(line, format!("invalid hex digit {c:?}")))?;
        value = value * 16 + d;
        *i += 1;
    }
    Ok(value)
}

fn lex_number(chars: &[char], start: usize, line: usize) -> Result<(Tok, usize)> {
    let mut i = start;
    let negative = chars.get(i) == Some(&'-');
    if matches!(chars.get(i), Some('-') | Some('+')) {
        i += 1;
    }
    let digits_start = i;
    // 支持 0x / 0o / 0b（Go 整数字面量）；其余按十进制。
    let radix = if chars.get(i) == Some(&'0') {
        match chars.get(i + 1) {
            Some('x') | Some('X') => {
                i += 2;
                16
            }
            Some('o') | Some('O') => {
                i += 2;
                8
            }
            Some('b') | Some('B') => {
                i += 2;
                2
            }
            _ => 10,
        }
    } else {
        10
    };
    if radix != 10 {
        let begin = i;
        while i < chars.len() && (chars[i].is_digit(radix) || chars[i] == '_') {
            i += 1;
        }
        let text: String = chars[begin..i].iter().filter(|c| **c != '_').collect();
        if text.is_empty() {
            return Err(template_err_at(line, "invalid integer literal"));
        }
        let mag = i64::from_str_radix(&text, radix)
            .map_err(|_| template_err_at(line, format!("invalid integer literal {text:?}")))?;
        return Ok((Tok::Int(if negative { -mag } else { mag }), i));
    }
    let mut is_float = false;
    while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
        i += 1;
    }
    if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
        is_float = true;
        i += 1;
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '_') {
            i += 1;
        }
    }
    if matches!(chars.get(i), Some('e') | Some('E')) {
        is_float = true;
        i += 1;
        if matches!(chars.get(i), Some('-') | Some('+')) {
            i += 1;
        }
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
    }
    let text: String = chars[digits_start..i]
        .iter()
        .filter(|c| **c != '_')
        .collect();
    if text.is_empty() {
        return Err(template_err_at(line, "invalid number literal"));
    }
    if is_float {
        let f: f64 = text
            .parse()
            .map_err(|_| template_err_at(line, format!("invalid float literal {text:?}")))?;
        Ok((Tok::Float(if negative { -f } else { f }), i))
    } else {
        let n: i64 = text
            .parse()
            .map_err(|_| template_err_at(line, format!("invalid integer literal {text:?}")))?;
        Ok((Tok::Int(if negative { -n } else { n }), i))
    }
}

// ---------------------------------------------------------------------------
// 语法分析（表达式）
// ---------------------------------------------------------------------------

struct ExprParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    line: usize,
}

impl<'a> ExprParser<'a> {
    fn new(toks: &'a [Tok], line: usize) -> Self {
        Self { toks, pos: 0, line }
    }

    fn err(&self, message: impl AsRef<str>) -> Error {
        template_err_at(self.line, message)
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let tok = self.toks.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn eat_comma(&mut self) -> bool {
        if matches!(self.peek(), Some(Tok::Comma)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_pipeline_all(&mut self) -> Result<Expr> {
        let expr = self.parse_pipeline()?;
        if self.pos != self.toks.len() {
            return Err(self.err(format!(
                "unexpected trailing token {:?}",
                self.toks[self.pos]
            )));
        }
        Ok(expr)
    }

    fn parse_pipeline(&mut self) -> Result<Expr> {
        let mut commands = vec![self.parse_command()?];
        while matches!(self.peek(), Some(Tok::Pipe)) {
            self.pos += 1;
            commands.push(self.parse_command()?);
        }
        Ok(if commands.len() == 1 {
            commands.pop().expect("non-empty")
        } else {
            Expr::Pipeline(commands)
        })
    }

    fn can_start_operand(&self) -> bool {
        matches!(
            self.peek(),
            Some(
                Tok::Dot
                    | Tok::SpaceDot
                    | Tok::Var(_)
                    | Tok::Ident(_)
                    | Tok::Str(_)
                    | Tok::Int(_)
                    | Tok::Float(_)
                    | Tok::Bool(_)
                    | Tok::Nil
                    | Tok::LParen
            )
        )
    }

    fn parse_command(&mut self) -> Result<Expr> {
        let first = self.parse_operand()?;
        let mut args = Vec::new();
        while self.can_start_operand() {
            args.push(self.parse_operand()?);
        }
        if args.is_empty() {
            Ok(first)
        } else {
            match first {
                Expr::Ident(name) => Ok(Expr::Command { name, args }),
                _ => Err(self.err("unexpected argument after non-function expression")),
            }
        }
    }

    fn parse_operand(&mut self) -> Result<Expr> {
        let tok = self
            .next()
            .ok_or_else(|| self.err("unexpected end of expression"))?;
        // 与 Go 模板一致：字段链只附着在 `.` / `$var` / `(pipeline)` 上。
        // 字面量与裸函数名后面出现 `.Field` 时，那是命令的下一个参数
        // （如 `len .Envs.A` / `printf "%q" .Envs.X`），不是字段访问。
        let allows_chain = matches!(&tok, Tok::Dot | Tok::SpaceDot | Tok::Var(_) | Tok::LParen);
        let mut expr = match tok {
            Tok::Dot | Tok::SpaceDot => {
                // `.Envs`：开头的 `.` 表示当前 dot，紧跟的标识符是它的字段；
                // 后面的 `.Field` 继续走下面的字段链循环。
                if let Some(Tok::Ident(name)) = self.peek() {
                    let name = name.clone();
                    self.pos += 1;
                    Expr::Field(Box::new(Expr::Dot), name)
                } else {
                    Expr::Dot
                }
            }
            Tok::Var(name) => {
                if name.is_empty() {
                    Expr::Root
                } else {
                    Expr::Var(name)
                }
            }
            Tok::Ident(name) => Expr::Ident(name),
            Tok::Str(s) => Expr::Literal(Value::String(s)),
            Tok::Int(n) => Expr::Literal(Value::Int(n)),
            Tok::Float(f) => Expr::Literal(Value::Float(f)),
            Tok::Bool(b) => Expr::Literal(Value::Bool(b)),
            Tok::Nil => Expr::Literal(Value::None),
            Tok::LParen => {
                let inner = self.parse_pipeline()?;
                if !matches!(self.next(), Some(Tok::RParen)) {
                    return Err(self.err("missing ')' in expression"));
                }
                inner
            }
            other => return Err(self.err(format!("unexpected token {other:?}"))),
        };
        while allows_chain && matches!(self.peek(), Some(Tok::Dot)) {
            self.pos += 1;
            let field = match self.next() {
                Some(Tok::Ident(n)) => n,
                _ => return Err(self.err("expected a field name after '.'")),
            };
            expr = Expr::Field(Box::new(expr), field);
        }
        Ok(expr)
    }
}

/// 解析 `if` / `with` / `else if` 后面的管道，支持可选的 `$var :=` / `$var =`
/// 初始化器（Go 模板语法）。
///
/// 与 `range` 的差别：`if` / `with` 只允许声明一个变量（Go 的
/// `too many declarations in if`）；两个变量只有 `range` 合法。
fn parse_control_pipeline(
    p: &mut ExprParser<'_>,
    context: &str,
) -> Result<(Option<PipelineDecl>, Expr)> {
    if let Some(Tok::Var(name)) = p.peek().cloned() {
        let next = p.toks.get(p.pos + 1);
        if matches!(next, Some(Tok::DeclAssign) | Some(Tok::Assign)) {
            let declare = matches!(next, Some(Tok::DeclAssign));
            p.pos += 2;
            let expr = p.parse_pipeline_all()?;
            return Ok((Some(PipelineDecl { name, declare }), expr));
        }
        if matches!(next, Some(Tok::Comma)) {
            return Err(p.err(format!("too many declarations in {context}")));
        }
    }
    let expr = p.parse_pipeline_all()?;
    Ok((None, expr))
}

fn parse_action_kind(content: &str, line: usize) -> Result<ActionKind> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(template_err_at(line, "empty action"));
    }
    if trimmed.starts_with("/*") {
        if trimmed.ends_with("*/") {
            return Ok(ActionKind::Comment);
        }
        return Err(template_err_at(line, "unterminated template comment"));
    }
    let toks = lex(trimmed, line)?;
    let Some(first) = toks.first() else {
        return Err(template_err_at(line, "empty action"));
    };
    if let Tok::Ident(keyword) = first {
        match keyword.as_str() {
            "range" => {
                let mut p = ExprParser::new(&toks, line);
                p.pos = 1;
                let mut vars = Vec::new();
                if let Some(Tok::Var(v)) = p.peek() {
                    vars.push(v.clone());
                    p.pos += 1;
                    if p.eat_comma() {
                        match p.next() {
                            Some(Tok::Var(v)) => vars.push(v),
                            _ => return Err(p.err("expected a variable name after ','")),
                        }
                    }
                    if !matches!(p.peek(), Some(Tok::DeclAssign) | Some(Tok::Assign)) {
                        return Err(p.err("expected ':=' after range variables"));
                    }
                    p.pos += 1;
                }
                let expr = p.parse_pipeline_all()?;
                return Ok(ActionKind::Range { vars, expr });
            }
            "if" => {
                let mut p = ExprParser::new(&toks, line);
                p.pos = 1;
                let (decl, expr) = parse_control_pipeline(&mut p, "if")?;
                return Ok(ActionKind::If { decl, expr });
            }
            "with" => {
                let mut p = ExprParser::new(&toks, line);
                p.pos = 1;
                let (decl, expr) = parse_control_pipeline(&mut p, "with")?;
                return Ok(ActionKind::With { decl, expr });
            }
            "else" => {
                let mut p = ExprParser::new(&toks, line);
                p.pos = 1;
                if matches!(p.peek(), Some(Tok::Ident(k)) if k == "if") {
                    p.pos += 1;
                    let (decl, expr) = parse_control_pipeline(&mut p, "if")?;
                    return Ok(ActionKind::ElseIf { decl, expr });
                }
                if p.pos != toks.len() {
                    return Err(p.err("unexpected tokens after 'else'"));
                }
                return Ok(ActionKind::Else);
            }
            "end" => {
                if toks.len() != 1 {
                    return Err(template_err_at(line, "unexpected tokens after 'end'"));
                }
                return Ok(ActionKind::End);
            }
            "define" | "template" | "block" => {
                return Err(template_err_at(
                    line,
                    format!("template action '{keyword}' is not supported in config templates"),
                ));
            }
            "break" | "continue" => {
                return Err(template_err_at(
                    line,
                    format!("template action '{keyword}' is not supported in config templates"),
                ));
            }
            _ => {}
        }
    }
    if let Tok::Var(name) = first {
        if name.is_empty() {
            return Err(template_err_at(line, "cannot assign to '$'"));
        }
        if let Some(kind @ (Tok::DeclAssign | Tok::Assign)) = toks.get(1) {
            let mut p = ExprParser::new(&toks, line);
            p.pos = 2;
            let expr = p.parse_pipeline_all()?;
            return Ok(ActionKind::SetVar {
                name: name.clone(),
                declare: matches!(kind, Tok::DeclAssign),
                expr,
            });
        }
    }
    let mut p = ExprParser::new(&toks, line);
    let expr = p.parse_pipeline_all()?;
    Ok(ActionKind::Output(expr))
}

// ---------------------------------------------------------------------------
// 扫描模板文本 → 片段
// ---------------------------------------------------------------------------

fn is_trim_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn find_action_end(chars: &[char], mut i: usize, line: usize) -> Result<(usize, usize)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Quote {
        None,
        Double,
        Single,
        Raw,
    }
    let mut quote = Quote::None;
    // 只在整个动作的开头（可选空白之后）识别 `/* ... */` 注释 —— 与 Go 的
    // `text/template` 一致：注释在 `{{` / `{{-` 之后紧跟 `/*` 开始，一直吃到
    // 第一个 `*/`；注释里的引号、内层 `}}` 都不参与扫描。
    let mut at_start = true;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Quote::None => {
                if at_start {
                    if is_trim_space(c) {
                        i += 1;
                        continue;
                    }
                    at_start = false;
                    if c == '/' && chars.get(i + 1) == Some(&'*') {
                        // Go 用 `strings.Index` 找第一个 `*/`；找不到才是错误。
                        let mut k = i + 2;
                        loop {
                            if k + 1 >= chars.len() {
                                return Err(template_err_at(line, "unterminated template comment"));
                            }
                            if chars[k] == '*' && chars[k + 1] == '/' {
                                i = k + 2;
                                break;
                            }
                            k += 1;
                        }
                        continue;
                    }
                }
                if c == '}' && chars.get(i + 1) == Some(&'}') {
                    return Ok((i, i + 2));
                }
                match c {
                    '"' => quote = Quote::Double,
                    '\'' => quote = Quote::Single,
                    '`' => quote = Quote::Raw,
                    _ => {}
                }
                i += 1;
            }
            Quote::Double => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == '"' {
                    quote = Quote::None;
                }
                i += 1;
            }
            Quote::Single => {
                if c == '\\' {
                    i += 2;
                    continue;
                }
                if c == '\'' {
                    quote = Quote::None;
                }
                i += 1;
            }
            Quote::Raw => {
                if c == '`' {
                    quote = Quote::None;
                }
                i += 1;
            }
        }
    }
    Err(template_err_at(line, "unterminated action (missing '}}')"))
}

/// 把模板切成「文本 / 动作」片段，并按 `{{-` / `-}}` 裁剪相邻空白。
fn split_segments(input: &str) -> Result<Vec<Seg>> {
    let chars: Vec<char> = input.chars().collect();
    let mut raw: Vec<(bool, Seg)> = Vec::new();
    let mut text = String::new();
    let mut line = 1usize;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '{' && chars.get(i + 1) == Some(&'{') {
            let action_line = line;
            let mut j = i + 2;
            let mut trim_left = false;
            if chars.get(j) == Some(&'-') && chars.get(j + 1).is_some_and(|c| is_trim_space(*c)) {
                trim_left = true;
                j += 1;
            }
            let (content_end, after) = find_action_end(&chars, j, action_line)?;
            let mut content_end2 = content_end;
            let mut trim_right = false;
            if content_end2 > j
                && chars.get(content_end2 - 1) == Some(&'-')
                && chars
                    .get(content_end2 - 2)
                    .is_some_and(|c| is_trim_space(*c))
            {
                trim_right = true;
                content_end2 -= 1;
            }
            // 动作内部的换行也要计入行号，后面的报错才准。
            line += chars[i..after].iter().filter(|c| **c == '\n').count();
            raw.push((true, Seg::Text(std::mem::take(&mut text))));
            let content: String = chars[j..content_end2].iter().collect();
            let kind = parse_action_kind(&content, action_line)?;
            raw.push((
                trim_right,
                Seg::Action {
                    kind,
                    line: action_line,
                },
            ));
            // 左裁剪：trim_left 记录在 action 前一个 text 上；为了统一处理，这里
            // 直接把上一段 Text 标记为待裁剪：用一个占位 bool 编码在元组里不直观，
            // 所以通过下面的后处理完成。
            if trim_left {
                let prev_idx = raw.len() - 2;
                if let Some((_, Seg::Text(prev))) = raw.get_mut(prev_idx) {
                    let trimmed = prev.trim_end_matches(is_trim_space).to_string();
                    *prev = trimmed;
                }
            }
            i = after;
            continue;
        }
        text.push(chars[i]);
        if chars[i] == '\n' {
            line += 1;
        }
        i += 1;
    }
    raw.push((false, Seg::Text(text)));

    // 应用右裁剪（`-}}`）：去掉紧邻其后的文本段的前导空白。
    let mut out = Vec::with_capacity(raw.len());
    let mut trim_next = false;
    for (action_trim_right, seg) in raw {
        match seg {
            Seg::Text(mut s) => {
                if trim_next {
                    s = s.trim_start_matches(is_trim_space).to_string();
                    trim_next = false;
                }
                if !s.is_empty() {
                    out.push(Seg::Text(s));
                }
            }
            action @ Seg::Action { .. } => {
                out.push(action);
                trim_next = action_trim_right;
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 块结构
// ---------------------------------------------------------------------------

enum Term {
    Eof,
    End,
    Else,
    ElseIf {
        decl: Option<PipelineDecl>,
        expr: Expr,
    },
}

struct Builder<'a> {
    segs: &'a [Seg],
    pos: usize,
}

impl<'a> Builder<'a> {
    fn new(segs: &'a [Seg]) -> Self {
        Self { segs, pos: 0 }
    }

    fn err(&self, line: usize, message: impl AsRef<str>) -> Error {
        template_err_at(line, message)
    }

    fn parse_root(&mut self) -> Result<Vec<Node>> {
        let (nodes, term) = self.parse_nodes()?;
        match term {
            Term::Eof => Ok(nodes),
            Term::End => Err(template_err(
                "unexpected '{{ end }}' without a matching block",
            )),
            Term::Else => Err(template_err(
                "unexpected '{{ else }}' without a matching block",
            )),
            Term::ElseIf { .. } => Err(template_err(
                "unexpected '{{ else if }}' without a matching block",
            )),
        }
    }

    fn parse_nodes(&mut self) -> Result<(Vec<Node>, Term)> {
        let mut nodes = Vec::new();
        while self.pos < self.segs.len() {
            match &self.segs[self.pos] {
                Seg::Text(t) => {
                    nodes.push(Node::Text(t.clone()));
                    self.pos += 1;
                }
                Seg::Action { kind, line } => match kind {
                    ActionKind::Comment => {
                        self.pos += 1;
                    }
                    ActionKind::End => {
                        self.pos += 1;
                        return Ok((nodes, Term::End));
                    }
                    ActionKind::Else => {
                        self.pos += 1;
                        return Ok((nodes, Term::Else));
                    }
                    ActionKind::ElseIf { decl, expr } => {
                        let decl = decl.clone();
                        let expr = expr.clone();
                        self.pos += 1;
                        return Ok((nodes, Term::ElseIf { decl, expr }));
                    }
                    ActionKind::Output(expr) => {
                        nodes.push(Node::Output(expr.clone()));
                        self.pos += 1;
                    }
                    ActionKind::SetVar {
                        name,
                        declare,
                        expr,
                    } => {
                        nodes.push(Node::SetVar {
                            name: name.clone(),
                            declare: *declare,
                            expr: expr.clone(),
                        });
                        self.pos += 1;
                    }
                    ActionKind::If { decl, expr: cond } => {
                        let decl = decl.clone();
                        let cond = cond.clone();
                        let line = *line;
                        self.pos += 1;
                        nodes.push(self.parse_if(decl, cond, line)?);
                    }
                    ActionKind::With { decl, expr } => {
                        let decl = decl.clone();
                        let expr = expr.clone();
                        let line = *line;
                        self.pos += 1;
                        nodes.push(self.parse_with(decl, expr, line)?);
                    }
                    ActionKind::Range { vars, expr } => {
                        let vars = vars.clone();
                        let expr = expr.clone();
                        let line = *line;
                        self.pos += 1;
                        nodes.push(self.parse_range(vars, expr, line)?);
                    }
                },
            }
        }
        Ok((nodes, Term::Eof))
    }

    fn parse_if(&mut self, decl: Option<PipelineDecl>, cond: Expr, line: usize) -> Result<Node> {
        let (then_nodes, term) = self.parse_nodes()?;
        let else_nodes = match term {
            Term::End => Vec::new(),
            Term::Else => {
                let (else_nodes, term) = self.parse_nodes()?;
                if !matches!(term, Term::End) {
                    return Err(self.err(line, "missing '{{ end }}' for '{{ if }}'"));
                }
                else_nodes
            }
            Term::ElseIf {
                decl: decl2,
                expr: cond2,
            } => vec![self.parse_if(decl2, cond2, line)?],
            Term::Eof => return Err(self.err(line, "missing '{{ end }}' for '{{ if }}'")),
        };
        Ok(Node::If {
            decl,
            cond,
            then_nodes,
            else_nodes,
        })
    }

    fn parse_with(&mut self, decl: Option<PipelineDecl>, expr: Expr, line: usize) -> Result<Node> {
        let (then_nodes, term) = self.parse_nodes()?;
        let else_nodes = match term {
            Term::End => Vec::new(),
            Term::Else => {
                let (else_nodes, term) = self.parse_nodes()?;
                if !matches!(term, Term::End) {
                    return Err(self.err(line, "missing '{{ end }}' for '{{ with }}'"));
                }
                else_nodes
            }
            Term::ElseIf {
                decl: decl2,
                expr: cond2,
            } => vec![self.parse_if(decl2, cond2, line)?],
            Term::Eof => return Err(self.err(line, "missing '{{ end }}' for '{{ with }}'")),
        };
        Ok(Node::With {
            decl,
            expr,
            then_nodes,
            else_nodes,
        })
    }

    fn parse_range(&mut self, vars: Vec<String>, expr: Expr, line: usize) -> Result<Node> {
        let (body, term) = self.parse_nodes()?;
        let else_nodes = match term {
            Term::End => Vec::new(),
            Term::Else => {
                let (else_nodes, term) = self.parse_nodes()?;
                if !matches!(term, Term::End) {
                    return Err(self.err(line, "missing '{{ end }}' for '{{ range }}'"));
                }
                else_nodes
            }
            Term::ElseIf { .. } => {
                return Err(self.err(line, "'else if' is not allowed in '{{ range }}'"))
            }
            Term::Eof => return Err(self.err(line, "missing '{{ end }}' for '{{ range }}'")),
        };
        Ok(Node::Range {
            vars,
            expr,
            body,
            else_nodes,
        })
    }
}

// ---------------------------------------------------------------------------
// 求值 / 渲染
// ---------------------------------------------------------------------------

struct Renderer<'a> {
    root: Value,
    scopes: Vec<BTreeMap<String, Value>>,
    out: String,
    _envs: &'a BTreeMap<String, String>,
}

impl<'a> Renderer<'a> {
    fn new(envs: &'a BTreeMap<String, String>) -> Self {
        let env_values: BTreeMap<String, Value> = envs
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        let mut root = BTreeMap::new();
        root.insert("Envs".to_string(), Value::Map(env_values));
        Self {
            root: Value::Map(root),
            scopes: vec![BTreeMap::new()],
            out: String::new(),
            _envs: envs,
        }
    }

    fn run_nodes(&mut self, nodes: &[Node], dot: &Value) -> Result<()> {
        for node in nodes {
            match node {
                Node::Text(t) => self.out.push_str(t),
                Node::Output(expr) => {
                    let value = self.eval(expr, dot)?;
                    self.out.push_str(&format_output(&value));
                }
                Node::SetVar {
                    name,
                    declare,
                    expr,
                } => {
                    let value = self.eval(expr, dot)?;
                    if *declare {
                        if let Some(scope) = self.scopes.last_mut() {
                            scope.insert(name.clone(), value);
                        }
                    } else if let Some(scope) = self
                        .scopes
                        .iter_mut()
                        .rev()
                        .find(|scope| scope.contains_key(name))
                    {
                        scope.insert(name.clone(), value);
                    } else {
                        return Err(template_err(format!("undefined variable ${name}")));
                    }
                }
                Node::If {
                    decl,
                    cond,
                    then_nodes,
                    else_nodes,
                } => {
                    self.scopes.push(BTreeMap::new());
                    let result = match self.eval(cond, dot) {
                        Ok(value) => match self.bind_pipeline_decl(decl, &value) {
                            Ok(()) => {
                                if value.truthy() {
                                    self.run_nodes(then_nodes, dot)
                                } else {
                                    self.run_nodes(else_nodes, dot)
                                }
                            }
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    };
                    self.scopes.pop();
                    result?;
                }
                Node::With {
                    decl,
                    expr,
                    then_nodes,
                    else_nodes,
                } => {
                    self.scopes.push(BTreeMap::new());
                    let result = match self.eval(expr, dot) {
                        Ok(value) => match self.bind_pipeline_decl(decl, &value) {
                            Ok(()) => {
                                if value.truthy() {
                                    self.run_nodes(then_nodes, &value)
                                } else {
                                    self.run_nodes(else_nodes, dot)
                                }
                            }
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    };
                    self.scopes.pop();
                    result?;
                }
                Node::Range {
                    vars,
                    expr,
                    body,
                    else_nodes,
                } => {
                    let value = self.eval(expr, dot)?;
                    let items = self.range_items(&value)?;
                    if items.is_empty() {
                        self.scopes.push(BTreeMap::new());
                        let result = self.run_nodes(else_nodes, dot);
                        self.scopes.pop();
                        result?;
                        continue;
                    }
                    for (key, item) in items {
                        self.scopes.push(BTreeMap::new());
                        if let Some(scope) = self.scopes.last_mut() {
                            match vars.as_slice() {
                                [v] => {
                                    scope.insert(v.clone(), item.clone());
                                }
                                [k, v] => {
                                    scope.insert(k.clone(), key);
                                    scope.insert(v.clone(), item.clone());
                                }
                                [] => {}
                                _ => {
                                    self.scopes.pop();
                                    return Err(template_err(
                                        "too many variables in '{{ range }}'",
                                    ));
                                }
                            }
                        }
                        let result = self.run_nodes(body, &item);
                        self.scopes.pop();
                        result?;
                    }
                }
            }
        }
        Ok(())
    }

    /// 把 `if` / `with` 管道前的 `$x :=` / `$x =` 初始化器绑定到当前作用域。
    ///
    /// `declare = true` 写进刚刚为这个控制结构压入的临时作用域（`end` 时弹出）；
    /// `=` 则沿作用域链找已有变量并就地更新（找不到按 Go 的运行时错误报告）。
    fn bind_pipeline_decl(&mut self, decl: &Option<PipelineDecl>, value: &Value) -> Result<()> {
        let Some(PipelineDecl { name, declare }) = decl else {
            return Ok(());
        };
        if *declare {
            if let Some(scope) = self.scopes.last_mut() {
                scope.insert(name.clone(), value.clone());
            }
            return Ok(());
        }
        if let Some(scope) = self
            .scopes
            .iter_mut()
            .rev()
            .find(|scope| scope.contains_key(name))
        {
            scope.insert(name.clone(), value.clone());
            Ok(())
        } else {
            Err(template_err(format!("undefined variable ${name}")))
        }
    }

    fn range_items(&self, value: &Value) -> Result<Vec<(Value, Value)>> {
        match value {
            Value::None => Ok(Vec::new()),
            Value::List(items) => Ok(items
                .iter()
                .enumerate()
                .map(|(i, v)| (Value::Int(i as i64), v.clone()))
                .collect()),
            Value::Map(map) => Ok(map
                .iter()
                .map(|(k, v)| (Value::String(k.clone()), v.clone()))
                .collect()),
            Value::Int(n) if *n >= 0 => {
                Ok((0..*n).map(|i| (Value::Int(i), Value::Int(i))).collect())
            }
            other => Err(template_err(format!(
                "range can't iterate over {}",
                other.type_name()
            ))),
        }
    }

    fn eval(&self, expr: &Expr, dot: &Value) -> Result<Value> {
        match expr {
            Expr::Literal(v) => Ok(v.clone()),
            Expr::Dot => Ok(dot.clone()),
            Expr::Root => Ok(self.root.clone()),
            Expr::Var(name) => self
                .scopes
                .iter()
                .rev()
                .find_map(|scope| scope.get(name).cloned())
                .ok_or_else(|| template_err(format!("undefined variable ${name}"))),
            Expr::Ident(name) => self.call(name, Vec::new()),
            Expr::Field(base, field) => {
                let base = self.eval(base, dot)?;
                self.eval_field(&base, field)
            }
            Expr::Command { name, args } => {
                if name == "and" || name == "or" {
                    if args.is_empty() {
                        return Err(template_err(format!(
                            "wrong number of args for {name}: want at least 1"
                        )));
                    }
                    let mut last = Value::None;
                    for arg in args {
                        last = self.eval(arg, dot)?;
                        if name == "and" && !last.truthy() {
                            return Ok(last);
                        }
                        if name == "or" && last.truthy() {
                            return Ok(last);
                        }
                    }
                    return Ok(last);
                }
                let mut values = Vec::with_capacity(args.len());
                for arg in args {
                    values.push(self.eval(arg, dot)?);
                }
                self.call(name, values)
            }
            Expr::Pipeline(commands) => {
                let mut iter = commands.iter();
                let first = iter.next().ok_or_else(|| template_err("empty pipeline"))?;
                let mut value = self.eval(first, dot)?;
                for command in iter {
                    match command {
                        Expr::Command { name, args } => {
                            let mut values = Vec::with_capacity(args.len() + 1);
                            for arg in args {
                                values.push(self.eval(arg, dot)?);
                            }
                            values.push(value);
                            value = self.call(name, values)?;
                        }
                        Expr::Ident(name) => {
                            value = self.call(name, vec![value])?;
                        }
                        _ => return Err(template_err("pipeline stage must be a function call")),
                    }
                }
                Ok(value)
            }
        }
    }

    fn eval_field(&self, base: &Value, field: &str) -> Result<Value> {
        match base {
            Value::Map(map) => Ok(map.get(field).cloned().unwrap_or(Value::None)),
            Value::Pair(first, second) => match field {
                "First" => Ok(Value::Int(*first)),
                "Second" => Ok(Value::Int(*second)),
                _ => Err(template_err(format!(
                    "can't evaluate field {field} in type config.NumberPair"
                ))),
            },
            Value::None => Ok(Value::None),
            other => Err(template_err(format!(
                "can't evaluate field {field} in type {}",
                other.type_name()
            ))),
        }
    }

    fn call(&self, name: &str, args: Vec<Value>) -> Result<Value> {
        match name {
            "parseNumberRange" => {
                let s = expect_string("parseNumberRange", &args, 0)?;
                let numbers = crate::frp_legacy::parse_range_numbers(s)
                    .map_err(|e| template_err(format!("error calling parseNumberRange: {e}")))?;
                Ok(Value::List(numbers.into_iter().map(Value::Int).collect()))
            }
            "parseNumberRangePair" => {
                if args.len() != 2 {
                    return Err(template_err(format!(
                        "wrong number of args for parseNumberRangePair: want 2 got {}",
                        args.len()
                    )));
                }
                let first = expect_string("parseNumberRangePair", &args[..1], 0)?;
                let second = expect_string("parseNumberRangePair", &args[1..], 0)?;
                let first_numbers = crate::frp_legacy::parse_range_numbers(first).map_err(|e| {
                    template_err(format!("error calling parseNumberRangePair: {e}"))
                })?;
                let second_numbers =
                    crate::frp_legacy::parse_range_numbers(second).map_err(|e| {
                        template_err(format!("error calling parseNumberRangePair: {e}"))
                    })?;
                if first_numbers.len() != second_numbers.len() {
                    return Err(template_err(
                        "error calling parseNumberRangePair: first and second range numbers are not in pairs",
                    ));
                }
                Ok(Value::List(
                    first_numbers
                        .into_iter()
                        .zip(second_numbers)
                        .map(|(a, b)| Value::Pair(a, b))
                        .collect(),
                ))
            }
            "printf" => {
                let fmt = expect_string("printf", &args, 0)?;
                Ok(Value::String(printf(fmt, &args[1..])))
            }
            "print" => Ok(Value::String(print_values(&args, false))),
            "println" => Ok(Value::String(print_values(&args, true))),
            "len" => {
                if args.len() != 1 {
                    return Err(template_err(format!(
                        "wrong number of args for len: want 1 got {}",
                        args.len()
                    )));
                }
                let n = match &args[0] {
                    Value::String(s) => s.len(),
                    Value::List(items) => items.len(),
                    Value::Map(map) => map.len(),
                    Value::None => 0,
                    other => {
                        return Err(template_err(format!(
                            "error calling len: len of type {}",
                            other.type_name()
                        )))
                    }
                };
                Ok(Value::Int(n as i64))
            }
            "index" => {
                if args.is_empty() {
                    return Err(template_err(
                        "wrong number of args for index: want at least 1",
                    ));
                }
                let mut cur = args[0].clone();
                for key in &args[1..] {
                    cur = index_value(&cur, key)?;
                }
                Ok(cur)
            }
            "eq" | "ne" | "lt" | "le" | "gt" | "ge" => {
                if args.len() < 2 {
                    return Err(template_err(format!(
                        "wrong number of args for {name}: want at least 2 got {}",
                        args.len()
                    )));
                }
                let result = match name {
                    "eq" => args[1..].iter().any(|arg| values_equal(&args[0], arg)),
                    "ne" => !values_equal(&args[0], &args[1]),
                    "lt" => compare_values(&args[0], &args[1])? < 0,
                    "le" => compare_values(&args[0], &args[1])? <= 0,
                    "gt" => compare_values(&args[0], &args[1])? > 0,
                    "ge" => compare_values(&args[0], &args[1])? >= 0,
                    _ => unreachable!(),
                };
                Ok(Value::Bool(result))
            }
            "not" => {
                if args.len() != 1 {
                    return Err(template_err(format!(
                        "wrong number of args for not: want 1 got {}",
                        args.len()
                    )));
                }
                Ok(Value::Bool(!args[0].truthy()))
            }
            "and" | "or" => {
                if args.is_empty() {
                    return Err(template_err(format!(
                        "wrong number of args for {name}: want at least 1"
                    )));
                }
                let mut last = Value::None;
                for value in args {
                    last = value;
                    if name == "and" && !last.truthy() {
                        return Ok(last);
                    }
                    if name == "or" && last.truthy() {
                        return Ok(last);
                    }
                }
                Ok(last)
            }
            "urlquery" => {
                if args.len() != 1 {
                    return Err(template_err("wrong number of args for urlquery: want 1"));
                }
                Ok(Value::String(url_query(&format_printf_value(&args[0]))))
            }
            "html" => {
                if args.len() != 1 {
                    return Err(template_err("wrong number of args for html: want 1"));
                }
                let s = format_printf_value(&args[0]);
                let mut out = String::with_capacity(s.len());
                for c in s.chars() {
                    match c {
                        '<' => out.push_str("&lt;"),
                        '>' => out.push_str("&gt;"),
                        '&' => out.push_str("&amp;"),
                        '\'' => out.push_str("&#39;"),
                        '"' => out.push_str("&#34;"),
                        other => out.push(other),
                    }
                }
                Ok(Value::String(out))
            }
            other => Err(template_err(format!("function \"{other}\" not defined"))),
        }
    }
}

fn expect_string<'a>(func: &str, args: &'a [Value], idx: usize) -> Result<&'a str> {
    match args.get(idx) {
        Some(Value::String(s)) => Ok(s),
        Some(other) => Err(template_err(format!(
            "error calling {func}: expected string; got {}",
            other.type_name()
        ))),
        None => Err(template_err(format!("wrong number of args for {func}"))),
    }
}

fn index_value(cur: &Value, key: &Value) -> Result<Value> {
    match cur {
        Value::Map(map) => {
            let k = match key {
                Value::String(s) => s.clone(),
                Value::Int(n) => n.to_string(),
                other => {
                    return Err(template_err(format!(
                        "error calling index: {k} is not a valid map key",
                        k = other.type_name()
                    )))
                }
            };
            Ok(map.get(&k).cloned().unwrap_or(Value::None))
        }
        Value::List(items) => {
            let i = match key {
                Value::Int(n) => *n,
                other => {
                    return Err(template_err(format!(
                        "error calling index: index must be integer; got {}",
                        other.type_name()
                    )))
                }
            };
            if i < 0 || i as usize >= items.len() {
                return Err(template_err(format!(
                    "error calling index: index out of range: {i}"
                )));
            }
            Ok(items[i as usize].clone())
        }
        Value::String(s) => {
            let i = match key {
                Value::Int(n) => *n,
                other => {
                    return Err(template_err(format!(
                        "error calling index: index must be integer; got {}",
                        other.type_name()
                    )))
                }
            };
            if i < 0 || i as usize >= s.len() {
                return Err(template_err(format!(
                    "error calling index: index out of range: {i}"
                )));
            }
            Ok(Value::Int(s.as_bytes()[i as usize] as i64))
        }
        Value::None => Ok(Value::None),
        other => Err(template_err(format!(
            "error calling index: can't index item of type {}",
            other.type_name()
        ))),
    }
}

fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::None, Value::None) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::Int(x), Value::Float(y)) => (*x as f64) == *y,
        (Value::Float(x), Value::Int(y)) => *x == (*y as f64),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Pair(a1, b1), Value::Pair(a2, b2)) => a1 == a2 && b1 == b2,
        (Value::List(x), Value::List(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| values_equal(a, b))
        }
        (Value::Map(x), Value::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|other| values_equal(v, other)))
        }
        _ => false,
    }
}

fn compare_values(a: &Value, b: &Value) -> Result<i32> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(x.cmp(y) as i32),
        (Value::Float(x), Value::Float(y)) => Ok(if x < y {
            -1
        } else if x > y {
            1
        } else {
            0
        }),
        (Value::Int(x), Value::Float(y)) => {
            compare_values(&Value::Float(*x as f64), &Value::Float(*y))
        }
        (Value::Float(x), Value::Int(y)) => {
            compare_values(&Value::Float(*x), &Value::Float(*y as f64))
        }
        (Value::String(x), Value::String(y)) => Ok(match x.cmp(y) {
            std::cmp::Ordering::Less => -1,
            std::cmp::Ordering::Equal => 0,
            std::cmp::Ordering::Greater => 1,
        }),
        (x, y) => Err(template_err(format!(
            "incompatible types for comparison: {} and {}",
            x.type_name(),
            y.type_name()
        ))),
    }
}

// ---------------------------------------------------------------------------
// 输出格式化
// ---------------------------------------------------------------------------

/// 模板 `{{ expr }}` 的默认输出（对应 text/template 的 printableValue）。
fn format_output(value: &Value) -> String {
    match value {
        Value::None => "<no value>".to_string(),
        Value::String(s) => s.clone(),
        other => format_printf_value(other),
    }
}

/// `fmt` 的 `%v` 格式（也用于 `print`）。
fn format_printf_value(value: &Value) -> String {
    match value {
        Value::None => "<nil>".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Float(f) => {
            if f.fract() == 0.0 && f.is_finite() {
                format!("{f:.0}")
            } else {
                format!("{f}")
            }
        }
        Value::String(s) => s.clone(),
        Value::List(items) => {
            let parts: Vec<String> = items.iter().map(format_printf_value).collect();
            format!("[{}]", parts.join(" "))
        }
        Value::Pair(a, b) => format!("{{{a} {b}}}"),
        Value::Map(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{k}:{}", format_printf_value(v)))
                .collect();
            format!("map[{}]", parts.join(" "))
        }
    }
}

fn quote_go_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn print_values(args: &[Value], newline: bool) -> String {
    let mut out = String::new();
    for (i, value) in args.iter().enumerate() {
        if i > 0 && !matches!(value, Value::String(_)) && !matches!(args[i - 1], Value::String(_)) {
            out.push(' ');
        }
        out.push_str(&format_printf_value(value));
    }
    if newline {
        out.push('\n');
    }
    out
}

/// 极简 `fmt.Sprintf`：支持常见动词与 `%q`（`printf "%q"` 是官方模板示例和
/// 测试里唯一使用的格式），忽略宽度/精度标志。
fn printf(fmt: &str, args: &[Value]) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'%') {
            out.push('%');
            i += 2;
            continue;
        }
        i += 1;
        // flags
        while matches!(chars.get(i), Some('-' | '+' | '#' | ' ' | '0')) {
            i += 1;
        }
        // width
        while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
            i += 1;
        }
        // precision
        if chars.get(i) == Some(&'.') {
            i += 1;
            while chars.get(i).is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
        }
        let Some(verb) = chars.get(i).copied() else {
            out.push('%');
            break;
        };
        i += 1;
        let Some(arg) = args.get(arg_idx) else {
            out.push_str(&format!("%!{verb}(MISSING)"));
            continue;
        };
        arg_idx += 1;
        out.push_str(&format_verb(arg, verb));
    }
    out
}

fn format_verb(arg: &Value, verb: char) -> String {
    match arg {
        Value::None => format!("%!{verb}(<nil>)"),
        _ => match verb {
            'v' => format_printf_value(arg),
            's' => match arg {
                Value::String(s) => s.clone(),
                Value::List(items) => {
                    let parts: Vec<String> = items.iter().map(format_printf_value).collect();
                    format!("[{}]", parts.join(" "))
                }
                other => format_printf_value(other),
            },
            'q' => match arg {
                Value::String(s) => quote_go_string(s),
                Value::Int(n) => {
                    if let Some(c) = char::from_u32(*n as u32) {
                        format!("'{}'", c.escape_default())
                    } else {
                        format!("{n}")
                    }
                }
                other => quote_go_string(&format_printf_value(other)),
            },
            'd' => match arg {
                Value::Int(n) => n.to_string(),
                Value::Float(f) => format!("{f:.0}"),
                other => format!("%!d({}={})", other.type_name(), format_printf_value(other)),
            },
            't' => match arg {
                Value::Bool(b) => b.to_string(),
                other => format!("%!t({}={})", other.type_name(), format_printf_value(other)),
            },
            'x' => match arg {
                Value::Int(n) => format!("{n:x}"),
                Value::String(s) => s
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                other => format!("%!x({}={})", other.type_name(), format_printf_value(other)),
            },
            'X' => match arg {
                Value::Int(n) => format!("{n:X}"),
                Value::String(s) => s
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                other => format!("%!X({}={})", other.type_name(), format_printf_value(other)),
            },
            'c' => match arg {
                Value::Int(n) => char::from_u32(*n as u32)
                    .map(|c| c.to_string())
                    .unwrap_or_default(),
                other => format!("%!c({}={})", other.type_name(), format_printf_value(other)),
            },
            'f' | 'F' | 'g' | 'G' | 'e' | 'E' => match arg {
                Value::Float(f) => format!("{f}"),
                Value::Int(n) => format!("{n}"),
                other => format!(
                    "%!{verb}({}={})",
                    other.type_name(),
                    format_printf_value(other)
                ),
            },
            other => format!("%!{other}({})", format_printf_value(arg)),
        },
    }
}

fn url_query(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn render_with_envs(input: &str, envs: &BTreeMap<String, String>) -> Result<String> {
    let segs = split_segments(input)?;
    let mut builder = Builder::new(&segs);
    let nodes = builder.parse_root()?;
    let mut renderer = Renderer::new(envs);
    let root = renderer.root.clone();
    renderer.run_nodes(&nodes, &root)?;
    Ok(renderer.out)
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn envs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn render(input: &str) -> Result<String> {
        render_with_envs(input, &envs(&[]))
    }

    /// 官方 `pkg/config/load_test.go: TestRenderWithTemplate` 的等价用例。
    #[test]
    fn 与上游_render_with_template_用例一致() {
        assert_eq!(render("key = {{ 123 }}").unwrap(), "key = 123");
        assert_eq!(render(r#"key = {{ "xyz" }}"#).unwrap(), "key = xyz");
        assert_eq!(
            render(r#"key = {{ printf "%q" "with space" }}"#).unwrap(),
            r#"key = "with space""#
        );
        // 没有模板动作的文本原样输出。
        let plain = "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\n";
        assert_eq!(render(plain).unwrap(), plain);
    }

    #[test]
    fn 环境变量_token_与数字插值() {
        let e = envs(&[("FRP_AUDIT_TOKEN", "round07-secret"), ("FRP_PORT", "27070")]);
        assert_eq!(
            render_with_envs(r#"auth.token = "{{ .Envs.FRP_AUDIT_TOKEN }}""#, &e).unwrap(),
            r#"auth.token = "round07-secret""#
        );
        assert_eq!(
            render_with_envs("serverPort = {{ .Envs.FRP_PORT }}", &e).unwrap(),
            "serverPort = 27070"
        );
        // 管道与 printf %q
        assert_eq!(
            render_with_envs(r#"token = {{ .Envs.FRP_AUDIT_TOKEN | printf "%q" }}"#, &e).unwrap(),
            r#"token = "round07-secret""#
        );
    }

    /// 缺失环境变量必须按 Go 的语义渲染成 `<no value>`（上游实测如此）：
    /// 字符串字段得到字面量，数字字段会在后续解析阶段报错。
    #[test]
    fn 缺失环境变量与上游一致() {
        let e = envs(&[]);
        assert_eq!(
            render_with_envs(r#"token = "{{ .Envs.NOPE }}""#, &e).unwrap(),
            r#"token = "<no value>""#
        );
        assert_eq!(
            render_with_envs("serverPort = {{ .Envs.NOPE }}", &e).unwrap(),
            "serverPort = <no value>"
        );
        // if 里为假；printf "%q" 得到 Go 的 %!q(<nil>)。
        assert_eq!(
            render_with_envs("{{ if .Envs.NOPE }}yes{{ else }}no{{ end }}", &e).unwrap(),
            "no"
        );
        assert_eq!(
            render_with_envs(r#"{{ printf "%q" .Envs.NOPE }}"#, &e).unwrap(),
            "%!q(<nil>)"
        );
    }

    #[test]
    fn range_与_parse_number_range_pair_生成端口代理() {
        let input = r#"{{- range $_, $v := parseNumberRangePair "6000-6001,6007" "7000-7001,7008" }}
[[proxies]]
name = "tcp-{{ $v.First }}"
type = "tcp"
localPort = {{ $v.First }}
remotePort = {{ $v.Second }}
{{- end }}
"#;
        let out = render(input).unwrap();
        let expected = r#"
[[proxies]]
name = "tcp-6000"
type = "tcp"
localPort = 6000
remotePort = 7000
[[proxies]]
name = "tcp-6001"
type = "tcp"
localPort = 6001
remotePort = 7001
[[proxies]]
name = "tcp-6007"
type = "tcp"
localPort = 6007
remotePort = 7008
"#;
        assert_eq!(out, expected);
    }

    #[test]
    fn range_单变量与_map_索引() {
        let out =
            render(r#"{{- range $v := parseNumberRange "80,443" }}[{{ $v }}]{{- end }}"#).unwrap();
        assert_eq!(out, "[80][443]");

        // 两个变量：第一个是下标，第二个才是元素。
        let e = envs(&[("A", "1"), ("B", "2")]);
        let out = render_with_envs(
            r#"{{- range $i, $v := .Envs }}{{ $i }}={{ $v }};{{- end }}"#,
            &e,
        )
        .unwrap();
        assert_eq!(out, "A=1;B=2;");

        // range 的 else 分支（缺失 env 取到 nil ⇒ 零次迭代）
        assert_eq!(
            render(r#"{{ range $v := .Envs.MISSING }}x{{ else }}empty{{ end }}"#).unwrap(),
            "empty"
        );
    }

    #[test]
    fn if_elseif_with_与变量声明() {
        let e = envs(&[("MODE", "b")]);
        let out = render_with_envs(
            r#"{{ $m := .Envs.MODE }}{{ if eq $m "a" }}A{{ else if eq $m "b" }}B{{ else }}C{{ end }}"#,
            &e,
        )
        .unwrap();
        assert_eq!(out, "B");

        let out = render_with_envs(
            r#"{{ with .Envs.MODE }}mode={{ . }}{{ else }}none{{ end }}"#,
            &e,
        )
        .unwrap();
        assert_eq!(out, "mode=b");

        let out = render_with_envs(
            r#"{{ if and .Envs.A .Envs.B }}both{{ end }}{{ if or .Envs.NOPE "x" }}or{{ end }}"#,
            &envs(&[("A", "1"), ("B", "2")]),
        )
        .unwrap();
        assert_eq!(out, "bothor");
    }

    /// Go `text/template` 允许 `if` / `with` 管道前带一个 `$x :=` 初始化器
    /// （`else if $x := ...` 也一样）；作用域到对应 `end` 为止，`=` 赋值外层变量。
    #[test]
    fn if_with_管道初始化器与赋值() {
        let e = envs(&[("X", "abc")]);
        assert_eq!(
            render_with_envs("{{ if $x := .Envs.X }}[{{ $x }}]{{ end }}", &e).unwrap(),
            "[abc]"
        );
        assert_eq!(
            render_with_envs(
                "{{ if $x := .Envs.NOPE }}yes{{ else }}no:{{ $x }}{{ end }}",
                &e
            )
            .unwrap(),
            "no:<no value>"
        );
        assert_eq!(
            render_with_envs("{{ with $x := .Envs.X }}[{{ $x }}|{{ . }}]{{ end }}", &e).unwrap(),
            "[abc|abc]"
        );
        assert_eq!(
            render_with_envs(
                "{{ if .Envs.NOPE }}a{{ else if $y := .Envs.X }}[{{ $y }}]{{ end }}",
                &e
            )
            .unwrap(),
            "[abc]"
        );
        // `$x :=` 在 if 的临时作用域里遮蔽外层同名变量，end 后外层不变。
        assert_eq!(
            render_with_envs(
                "{{ $x := \"outer\" }}{{ if $x := .Envs.X }}[{{ $x }}]{{ end }}{{ $x }}",
                &e
            )
            .unwrap(),
            "[abc]outer"
        );
        // `=` 赋给外层已有变量，end 之后仍然生效。
        assert_eq!(
            render_with_envs(
                "{{ $x := \"old\" }}{{ if $x = .Envs.X }}[{{ $x }}]{{ end }}{{ $x }}",
                &e
            )
            .unwrap(),
            "[abc]abc"
        );
        assert_eq!(
            render_with_envs(
                "{{ $x := \"old\" }}{{ with $x = .Envs.X }}[{{ $x }}]{{ end }}{{ $x }}",
                &e
            )
            .unwrap(),
            "[abc]abc"
        );
        // Go 对 if/with 只允许一个声明变量；两个要报错（range 才允许两个）。
        let err = render_with_envs("{{ if $i, $v := .Envs.X }}x{{ end }}", &e)
            .unwrap_err()
            .to_string();
        assert!(err.contains("too many declarations in if"), "{err}");
        // 声明的作用域出 if 就结束（Go 在解析期就报 undefined variable）。
        let err = render_with_envs("{{ if $x := .Envs.X }}[{{ $x }}]{{ end }}{{ $x }}", &e)
            .unwrap_err()
            .to_string();
        assert!(err.contains("undefined variable $x"), "{err}");
    }

    /// 注释动作（`{{/* ... */}}`）里出现引号 / 内嵌 `}}` 都是合法的：Go 的
    /// lexer 从 `/*` 一直吃到第一个 `*/`，不解析里面的引号或右分隔符。
    #[test]
    fn 模板注释里的引号与内嵌_右分隔符不影响扫描() {
        let e = envs(&[("X", "abc")]);
        assert_eq!(
            render_with_envs("a{{/* don't edit this template */}}b", &e).unwrap(),
            "ab"
        );
        assert_eq!(
            render_with_envs("a{{/* double \"quote\" */}}b", &e).unwrap(),
            "ab"
        );
        assert_eq!(
            render_with_envs("a{{/* example: {{ .Envs.X }} */}}b", &e).unwrap(),
            "ab"
        );
        // `{{- /* ... */ -}}` 的裁剪标记 + 多行注释里的换行。
        assert_eq!(
            render_with_envs("a  {{- /* line1\nline2 ' {{ .Envs.X }} */ -}}  b", &e).unwrap(),
            "ab"
        );
        // 注释后面紧跟正常动作 / 文本。
        assert_eq!(
            render_with_envs("{{/* c {{ x }} */}}{{ .Envs.X }}", &e).unwrap(),
            "abc"
        );
        // 没闭合的注释要报错而不是把后面整份配置吃掉。
        let err = render("{{/* not closed }}").unwrap_err().to_string();
        assert!(err.contains("unterminated template comment"), "{err}");
        // 注释里的换行也计入行号（后续动作报错时行号要准）。
        let err = render("{{/* a\nb\nc */}}\n{{ if .Envs.X }}no end")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 4"), "{err}");
    }

    #[test]
    fn 空白裁剪_注释_与反引号转义() {
        assert_eq!(render("a  {{- \"b\" -}}  c").unwrap(), "abc");
        assert_eq!(render("a{{/* comment */}}b").unwrap(), "ab");
        // 官方 e2e 用 `{{ `{{ ... }}` }}` 生成字面量模板，不应再被渲染一次。
        assert_eq!(
            render("token = \"{{ `{{ .Envs.FRP_TOKEN }}` }}\"").unwrap(),
            "token = \"{{ .Envs.FRP_TOKEN }}\""
        );
    }

    #[test]
    fn 内置函数_len_index_比较() {
        let e = envs(&[("A", "abc")]);
        assert_eq!(render_with_envs(r#"{{ len .Envs.A }}"#, &e).unwrap(), "3");
        assert_eq!(
            render_with_envs(r#"{{ index .Envs "A" }}"#, &e).unwrap(),
            "abc"
        );
        assert_eq!(
            render_with_envs(r#"{{ if gt (len .Envs.A) 2 }}long{{ end }}"#, &e).unwrap(),
            "long"
        );
    }

    #[test]
    fn 模板语法错误会报行号且不静默() {
        let err = render("line1\n{{ if .Envs.X }}no end")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 2"), "{err}");
        assert!(err.contains("missing '{{ end }}'"), "{err}");

        let err = render("{{ .Envs.X ").unwrap_err().to_string();
        assert!(err.contains("unterminated action"), "{err}");

        let err = render(r#"{{ range $v := parseNumberRange "3-a" }}{{ end }}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("parseNumberRange"), "{err}");

        let err = render(r#"{{ parseNumberRangePair "1-2" "3" }}"#)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not in pairs"), "{err}");
    }
}
