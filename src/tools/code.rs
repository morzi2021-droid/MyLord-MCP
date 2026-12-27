//! 경량 코드 아웃라인 및 심볼 조회 도구(`code_read`).
//! 외부 파서 의존성 없이 Rust · Python · JavaScript/TypeScript 선언과 줄 범위를 추출한다.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use super::path::{checked_workspace_path, decode_bytes, truncate_middle};
use super::{ToolCtx, err_text, has_only_options, ok_text, opt_usize, tool_error};
use crate::audit::AuditMeta;

const MAX_CODE_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lang {
    Rust,
    Python,
    JsTs,
}

impl Lang {
    fn label(self) -> &'static str {
        match self {
            Lang::Rust => "rust",
            Lang::Python => "python",
            Lang::JsTs => "js/ts",
        }
    }

    fn sep(self) -> &'static str {
        match self {
            Lang::Rust => "::",
            Lang::Python | Lang::JsTs => ".",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Symbol {
    pub(super) kind: &'static str,
    pub(super) name: String,
    pub(super) scope: Option<String>,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) estimated: bool,
    pub(super) depth: usize,
}

impl Symbol {
    pub(super) fn qualified_name(&self, lang: Lang) -> String {
        match &self.scope {
            Some(sc) if !sc.is_empty() => format!("{sc}{}{}", lang.sep(), self.name),
            _ => self.name.clone(),
        }
    }

    fn range_str(&self) -> String {
        if self.estimated {
            format!("{}-{} (est)", self.start_line, self.end_line)
        } else {
            format!("{}-{}", self.start_line, self.end_line)
        }
    }
}

fn detect_lang(path: &Path) -> Option<Lang> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => Some(Lang::Rust),
        "py" | "pyi" => Some(Lang::Python),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Some(Lang::JsTs),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Open,
    Close,
    Semi,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Arrow,
    TypePunct(char),
    Code,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BraceState {
    Normal,
    BlockComment(usize),
    Str(char),
    RawStr(usize),
    Template,
}

struct LineLex {
    starts_normal: bool,
    ends_normal: bool,
    tokens: Vec<Tok>,
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_js_regex_prefix(prev: Option<char>, prev_ident: Option<&str>) -> bool {
    if matches!(
        prev_ident,
        Some(
            "return"
                | "throw"
                | "case"
                | "yield"
                | "await"
                | "typeof"
                | "void"
                | "delete"
                | "in"
                | "of"
                | "else"
                | "do"
                | "new"
                | "instanceof"
        )
    ) {
        return true;
    }
    matches!(
        prev,
        None | Some(
            '=' | '('
                | ','
                | '['
                | '!'
                | '&'
                | '|'
                | '?'
                | ':'
                | ';'
                | '{'
                | '}'
                | '~'
                | '^'
                | '+'
                | '-'
                | '*'
                | '%'
        )
    )
}

fn lex_brace_lines(lines: &[&str], lang: Lang) -> (Vec<LineLex>, bool) {
    let mut state = BraceState::Normal;
    let mut tmpl_braces: Vec<usize> = Vec::new();
    let mut brace_depth = 0usize;
    let mut out = Vec::with_capacity(lines.len());
    let mut saw_ambiguous_regex = false;

    for line in lines {
        let starts_normal = state == BraceState::Normal;
        let mut tokens = Vec::new();
        let push_code = |tokens: &mut Vec<Tok>| {
            if lang == Lang::JsTs && tokens.last() != Some(&Tok::Code) {
                tokens.push(Tok::Code);
            }
        };
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        let mut prev_non_space: Option<char> = None;
        let mut prev_ident: Option<String> = None;

        while i < chars.len() {
            let ch = chars[i];
            match state {
                BraceState::Normal => {
                    if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
                        break;
                    }
                    if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
                        state = BraceState::BlockComment(1);
                        prev_ident = None;
                        i += 2;
                        continue;
                    }
                    if lang == Lang::Rust {
                        // Rust raw string: r"...", r#"..."#, br#"..."#
                        let prev_is_ident = i > 0 && is_ident_char(chars[i - 1]);
                        let raw_start = if !prev_is_ident && ch == 'r' {
                            Some(i + 1)
                        } else if !prev_is_ident
                            && ch == 'b'
                            && i + 1 < chars.len()
                            && chars[i + 1] == 'r'
                        {
                            Some(i + 2)
                        } else {
                            None
                        };
                        if let Some(mut k) = raw_start {
                            let mut hashes = 0usize;
                            while k < chars.len() && chars[k] == '#' {
                                hashes += 1;
                                k += 1;
                            }
                            if k < chars.len() && chars[k] == '"' {
                                state = BraceState::RawStr(hashes);
                                i = k + 1;
                                continue;
                            }
                        }
                        // Rust char literal vs lifetime ('a / 'static)
                        if ch == '\'' {
                            if i + 1 < chars.len() && chars[i + 1] == '\\' {
                                // Escaped char literal: '\n', '\'', '\x7b', '\u{7b}'
                                let mut k = i + 3;
                                while k < chars.len() && chars[k] != '\'' && k - i <= 12 {
                                    k += 1;
                                }
                                if k < chars.len() && chars[k] == '\'' {
                                    i = k + 1;
                                    prev_non_space = Some('\'');
                                    continue;
                                }
                            } else if i + 2 < chars.len()
                                && chars[i + 1] != '\''
                                && chars[i + 2] == '\''
                            {
                                i += 3;
                                prev_non_space = Some('\'');
                                continue;
                            }
                        }
                    } else if lang == Lang::JsTs {
                        if ch == '`' {
                            push_code(&mut tokens);
                            state = BraceState::Template;
                            prev_ident = None;
                            i += 1;
                            continue;
                        }
                        if is_ident_char(ch) || ch == '$' {
                            push_code(&mut tokens);
                            let start = i;
                            while i < chars.len() && (is_ident_char(chars[i]) || chars[i] == '$') {
                                i += 1;
                            }
                            prev_ident = if prev_non_space == Some('.') {
                                None
                            } else {
                                Some(chars[start..i].iter().collect())
                            };
                            prev_non_space = Some(chars[i - 1]);
                            continue;
                        }
                        if ch == '/' && is_js_regex_prefix(prev_non_space, prev_ident.as_deref()) {
                            let mut k = i + 1;
                            let mut in_class = false;
                            let mut closed = false;
                            while k < chars.len() {
                                let rc = chars[k];
                                if rc == '\\' {
                                    k += 2;
                                    continue;
                                }
                                if rc == '[' {
                                    in_class = true;
                                } else if rc == ']' {
                                    in_class = false;
                                } else if rc == '/' && !in_class {
                                    closed = true;
                                    break;
                                }
                                k += 1;
                            }
                            if closed {
                                push_code(&mut tokens);
                                saw_ambiguous_regex = true;
                                i = k + 1;
                                prev_non_space = Some('/');
                                prev_ident = None;
                                continue;
                            }
                        }
                    }

                    if ch == '"' || (lang == Lang::JsTs && ch == '\'') {
                        push_code(&mut tokens);
                        state = BraceState::Str(ch);
                        prev_ident = None;
                        i += 1;
                        continue;
                    }

                    if lang == Lang::JsTs && ch == '=' && i + 1 < chars.len() && chars[i + 1] == '>'
                    {
                        tokens.push(Tok::Arrow);
                        prev_non_space = Some('>');
                        prev_ident = None;
                        i += 2;
                        continue;
                    }

                    match ch {
                        '{' => {
                            brace_depth += 1;
                            tokens.push(Tok::Open);
                        }
                        '}' => {
                            if lang == Lang::JsTs
                                && let Some(&td) = tmpl_braces.last()
                                && brace_depth == td
                            {
                                tmpl_braces.pop();
                                brace_depth = brace_depth.saturating_sub(1);
                                state = BraceState::Template;
                                prev_ident = None;
                                i += 1;
                                continue;
                            }
                            brace_depth = brace_depth.saturating_sub(1);
                            tokens.push(Tok::Close);
                        }
                        ';' => tokens.push(Tok::Semi),
                        '(' => tokens.push(Tok::LParen),
                        ')' => tokens.push(Tok::RParen),
                        '[' => tokens.push(Tok::LBracket),
                        ']' => tokens.push(Tok::RBracket),
                        ':' | '<' | '>' | '&' | '|' | '?' if lang == Lang::JsTs => {
                            tokens.push(Tok::TypePunct(ch));
                        }
                        _ if !ch.is_whitespace() => push_code(&mut tokens),
                        _ => {}
                    }
                    if !ch.is_whitespace() {
                        prev_non_space = Some(ch);
                        prev_ident = None;
                    }
                    i += 1;
                }
                BraceState::BlockComment(depth) => {
                    if lang == Lang::Rust && ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*'
                    {
                        state = BraceState::BlockComment(depth + 1);
                        i += 2;
                    } else if ch == '*' && i + 1 < chars.len() && chars[i + 1] == '/' {
                        state = if depth <= 1 {
                            BraceState::Normal
                        } else {
                            BraceState::BlockComment(depth - 1)
                        };
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                BraceState::Str(q) => {
                    if ch == '\\' {
                        i += 2;
                    } else if ch == q {
                        state = BraceState::Normal;
                        prev_non_space = Some(q);
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                BraceState::RawStr(hashes) => {
                    if ch == '"' {
                        let mut matched = true;
                        if i + hashes < chars.len() {
                            for h in 1..=hashes {
                                if chars[i + h] != '#' {
                                    matched = false;
                                    break;
                                }
                            }
                        } else {
                            matched = false;
                        }
                        if matched {
                            state = BraceState::Normal;
                            prev_non_space = Some('"');
                            i += 1 + hashes;
                            continue;
                        }
                    }
                    i += 1;
                }
                BraceState::Template => {
                    if ch == '\\' {
                        i += 2;
                    } else if ch == '`' {
                        state = BraceState::Normal;
                        prev_non_space = Some('`');
                        i += 1;
                    } else if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '{' {
                        brace_depth += 1;
                        tmpl_braces.push(brace_depth);
                        state = BraceState::Normal;
                        prev_non_space = Some('{');
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        out.push(LineLex {
            starts_normal,
            ends_normal: state == BraceState::Normal,
            tokens,
        });
    }
    let unclosed = state != BraceState::Normal || !tmpl_braces.is_empty();
    (out, unclosed || saw_ambiguous_regex)
}

/// 선언 줄부터 시작해 `{ ... }` 또는 `;` 끝 줄(1-based)을 계산한다.
/// 반환: `(end_line_1based, estimated, open_line_idx_opt)`
fn find_brace_item_end(lex: &[LineLex], start_idx: usize) -> (usize, bool, Option<usize>) {
    brace_item_end(lex, start_idx, false)
}

// JS 함수·메서드의 반환 타입에 들어간 객체 리터럴은 함수 본문과 별개로 닫힌다.
fn brace_item_end(
    lex: &[LineLex],
    start_idx: usize,
    js_function: bool,
) -> (usize, bool, Option<usize>) {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut entered = false;
    let mut depth = 0usize;
    let mut open_line = None;
    let mut prev = None;
    let mut in_return_annotation = false;
    let mut type_literal = false;
    let mut type_end = None;

    for (j, ll) in lex.iter().enumerate().skip(start_idx) {
        for &tok in &ll.tokens {
            let previous = prev.replace(tok);
            if let Some(end) = type_end {
                match tok {
                    Tok::Open | Tok::Semi => type_end = None,
                    Tok::TypePunct('>') => continue,
                    // 복합 타입/세미콜론 없는 오버로드: 다음 선언까지 삼키지 않는다.
                    _ => return (end, true, None),
                }
            }
            if !entered {
                match tok {
                    Tok::LParen => paren += 1,
                    Tok::RParen => paren = paren.saturating_sub(1),
                    Tok::LBracket => bracket += 1,
                    Tok::RBracket => bracket = bracket.saturating_sub(1),
                    Tok::TypePunct(':')
                        if js_function
                            && paren == 0
                            && bracket == 0
                            && previous == Some(Tok::RParen) =>
                    {
                        in_return_annotation = true;
                    }
                    Tok::Semi if paren == 0 && bracket == 0 => return (j + 1, false, None),
                    Tok::Open if paren == 0 && bracket == 0 => {
                        entered = true;
                        depth = 1;
                        type_literal = in_return_annotation
                            && matches!(
                                previous,
                                Some(Tok::TypePunct(':' | '<' | '|' | '&' | '?') | Tok::Arrow)
                            );
                        if !type_literal {
                            open_line = Some(j);
                        }
                    }
                    _ => {}
                }
            } else {
                match tok {
                    Tok::Open => depth += 1,
                    Tok::Close => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if type_literal {
                                entered = false;
                                type_end = Some(j + 1);
                            } else {
                                return (j + 1, false, open_line);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if entered {
        (lex.len(), true, open_line)
    } else {
        (type_end.unwrap_or(start_idx + 1), true, open_line)
    }
}

/// JS/TS 화살표 함수(`=>`) 및 `const f = function(...)` 선언의 끝 줄(1-based)을 계산한다.
/// 매개변수 구조 분해(`({a})`)나 객체 반환 타입(`(): {a: number}`) 안의 `{}`를 본문으로 오인하지 않도록
/// 최상위 `=>` 이후의 토큰만 검사하며, `=>` 직후 줄바꿈 본문도 추적한다.
fn find_js_arrow_end(lex: &[LineLex], start_idx: usize, is_fn_expr: bool) -> (usize, bool) {
    if is_fn_expr {
        let (e, b_est, _) = brace_item_end(lex, start_idx, true);
        return (e, b_est);
    }

    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut last_arrow: Option<usize> = None;

    for (idx, &tok) in lex[start_idx].tokens.iter().enumerate() {
        match tok {
            Tok::LParen => paren += 1,
            Tok::RParen => paren = paren.saturating_sub(1),
            Tok::LBracket => bracket += 1,
            Tok::RBracket => bracket = bracket.saturating_sub(1),
            Tok::Open => brace += 1,
            Tok::Close => brace = brace.saturating_sub(1),
            Tok::Semi if paren == 0 && bracket == 0 && brace == 0 && last_arrow.is_some() => {
                break;
            }
            Tok::Arrow if paren == 0 && bracket == 0 && brace == 0 => {
                last_arrow = Some(idx);
            }
            Tok::Arrow | Tok::Semi | Tok::TypePunct(_) | Tok::Code => {}
        }
    }

    // 화살표 함수인데 최상위 `=>`를 찾지 못하면 다음 블록을 삼키지 않도록 선언 줄로 추정 종료한다.
    let Some(arrow_idx) = last_arrow else {
        return (start_idx + 1, true);
    };

    let mut body_paren = 0usize;
    let mut body_bracket = 0usize;
    let mut entered = false;
    let mut saw_body = false;
    let mut depth = 0usize;

    for (j, ll) in lex.iter().enumerate().skip(start_idx) {
        let slice = if j == start_idx {
            &ll.tokens[arrow_idx + 1..]
        } else {
            &ll.tokens[..]
        };
        for &tok in slice {
            if !entered {
                saw_body = true;
                match tok {
                    Tok::LParen => body_paren += 1,
                    Tok::RParen => body_paren = body_paren.saturating_sub(1),
                    Tok::LBracket => body_bracket += 1,
                    Tok::RBracket => body_bracket = body_bracket.saturating_sub(1),
                    Tok::Semi if body_paren == 0 && body_bracket == 0 => {
                        return (j + 1, false);
                    }
                    Tok::Open if body_paren == 0 && body_bracket == 0 => {
                        entered = true;
                        depth = 1;
                    }
                    _ => {}
                }
            } else {
                match tok {
                    Tok::Open => depth += 1,
                    Tok::Close => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return (j + 1, false);
                        }
                    }
                    _ => {}
                }
            }
        }
        if !entered && saw_body && body_paren == 0 && body_bracket == 0 && ll.ends_normal {
            return (j + 1, true);
        }
    }

    if entered {
        (lex.len(), true)
    } else {
        (start_idx + 1, true)
    }
}

fn strip_generics(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    let mut prev = '\0';
    for ch in s.chars() {
        match ch {
            '<' => depth += 1,
            '>' if depth > 0 && prev != '-' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
        prev = ch;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rs_fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(?:pub(?:\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+(?:"[^"]*"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"#,
        )
        .unwrap()
    })
}

fn rs_type_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(struct|enum|trait|union|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        )
        .unwrap()
    })
}

/// `impl` 선언 줄에서 중첩 제네릭 파라미터 `<...>`를 건너뛴 뒤 타깃(`Trait for Type` 또는 `Type`)을 추출한다.
fn parse_rust_impl_target(trimmed: &str) -> Option<&str> {
    let mut rest = trimmed;
    loop {
        if let Some(after) = rest.strip_prefix("unsafe")
            && after.starts_with(char::is_whitespace)
        {
            rest = after.trim_start();
        } else if let Some(after) = rest.strip_prefix("default")
            && after.starts_with(char::is_whitespace)
        {
            rest = after.trim_start();
        } else {
            break;
        }
    }
    let after_impl = rest.strip_prefix("impl")?;
    let first = after_impl.chars().next()?;
    if !first.is_whitespace() && first != '<' {
        return None;
    }
    let mut target = after_impl.trim_start();
    if target.starts_with('<') {
        let mut angle = 0usize;
        let mut prev = '\0';
        let mut end_idx = None;
        for (idx, ch) in target.char_indices() {
            match ch {
                '<' => angle += 1,
                '>' if prev != '-' => {
                    angle = angle.saturating_sub(1);
                    if angle == 0 {
                        end_idx = Some(idx + ch.len_utf8());
                        break;
                    }
                }
                _ => {}
            }
            prev = ch;
        }
        target = target[end_idx?..].trim_start();
    }
    if target.is_empty() {
        return None;
    }
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut prev = '\0';
    let mut end = target.len();
    let bytes = target.as_bytes();
    for (idx, ch) in target.char_indices() {
        if ch == '/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
            end = idx;
            break;
        }
        if angle == 0 && paren == 0 && bracket == 0 {
            if ch == '{' {
                end = idx;
                break;
            }
            if prev.is_whitespace()
                && let Some(after_where) = target[idx..].strip_prefix("where")
                && after_where
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_whitespace() || c == '{')
            {
                end = idx;
                break;
            }
        }
        match ch {
            '<' => angle += 1,
            '>' if angle > 0 && prev != '-' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            _ => {}
        }
        prev = ch;
    }
    let out = target[..end].trim();
    (!out.is_empty()).then_some(out)
}

fn rs_macro_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^macro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\b").unwrap())
}

fn parse_rust(lines: &[&str]) -> Vec<Symbol> {
    let (lex, file_est) = lex_brace_lines(lines, Lang::Rust);
    let mut symbols = Vec::new();
    // (opening_depth, scope_name, kind)
    let mut scopes: Vec<(usize, String, &'static str)> = Vec::new();
    let mut pending_scope: Option<(String, &'static str)> = None;
    let mut macro_depth: Option<usize> = None;
    let mut depth = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;

    for (i, line) in lines.iter().enumerate() {
        let ll = &lex[i];
        let trimmed = line.trim();
        let in_macro = macro_depth.is_some();

        if ll.starts_normal && !in_macro && !trimmed.is_empty() && !trimmed.starts_with("//") {
            let scope = scopes.last().map(|(_, n, _)| n.clone());
            let sym_depth = scopes.len();

            if let Some(cap) = rs_macro_re().captures(trimmed) {
                let name = cap[1].to_string();
                let (end_line, est, open_l) = find_brace_item_end(&lex, i);
                symbols.push(Symbol {
                    kind: "macro",
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
                if open_l.is_some() {
                    macro_depth = Some(depth + 1);
                }
            } else if let Some(raw_target) = parse_rust_impl_target(trimmed) {
                let cleaned = strip_generics(raw_target);
                let scope_name = cleaned
                    .rsplit(" for ")
                    .next()
                    .unwrap_or(&cleaned)
                    .trim()
                    .to_string();
                let (end_line, est, open_l) = find_brace_item_end(&lex, i);
                symbols.push(Symbol {
                    kind: "impl",
                    name: cleaned,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
                if open_l.is_some() && !scope_name.is_empty() {
                    pending_scope = Some((scope_name, "impl"));
                }
            } else if let Some(cap) = rs_type_re().captures(trimmed) {
                let kind_str = &cap[1];
                let kind: &'static str = match kind_str {
                    "struct" => "struct",
                    "enum" => "enum",
                    "trait" => "trait",
                    "union" => "union",
                    "type" => "type",
                    "mod" => "mod",
                    _ => "type",
                };
                let name = cap[2].to_string();
                let (end_line, est, open_l) = find_brace_item_end(&lex, i);
                symbols.push(Symbol {
                    kind,
                    name: name.clone(),
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
                if matches!(kind, "trait" | "mod") && open_l.is_some() {
                    pending_scope = Some((name, kind));
                }
            } else if let Some(cap) = rs_fn_re().captures(trimmed) {
                let name = cap[1].to_string();
                let (end_line, est, _) = find_brace_item_end(&lex, i);
                symbols.push(Symbol {
                    kind: "fn",
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
            }
        }

        // Track brace depth and container scope stack
        for &tok in &ll.tokens {
            match tok {
                Tok::LParen if macro_depth.is_none() => paren += 1,
                Tok::RParen if macro_depth.is_none() => paren = paren.saturating_sub(1),
                Tok::LBracket if macro_depth.is_none() => bracket += 1,
                Tok::RBracket if macro_depth.is_none() => bracket = bracket.saturating_sub(1),
                Tok::LParen
                | Tok::RParen
                | Tok::LBracket
                | Tok::RBracket
                | Tok::Arrow
                | Tok::TypePunct(_)
                | Tok::Code => {}
                Tok::Semi if macro_depth.is_none() && paren == 0 && bracket == 0 => {
                    pending_scope = None;
                }
                Tok::Semi => {}
                Tok::Open => {
                    depth += 1;
                    if macro_depth.is_none()
                        && paren == 0
                        && bracket == 0
                        && let Some((sc_name, sc_kind)) = pending_scope.take()
                    {
                        scopes.push((depth, sc_name, sc_kind));
                    }
                }
                Tok::Close => {
                    if let Some(md) = macro_depth
                        && depth == md
                    {
                        macro_depth = None;
                    }
                    while scopes.last().is_some_and(|(sd, _, _)| depth <= *sd) {
                        scopes.pop();
                    }
                    depth = depth.saturating_sub(1);
                }
            }
        }
    }
    symbols
}

fn js_class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b",
        )
        .unwrap()
    })
}

fn js_fn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(",
        )
        .unwrap()
    })
}

fn js_ts_type_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b",
        )
        .unwrap()
    })
}

fn js_arrow_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:(function)\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)",
        )
        .unwrap()
    })
}

fn js_method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:(?:public|private|protected|static|readonly|override|abstract|async|get|set)\s+)*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(",
        )
        .unwrap()
    })
}

fn is_js_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "with"
            | "return"
            | "function"
            | "class"
            | "super"
            | "new"
            | "else"
            | "do"
            | "try"
            | "finally"
    )
}

fn parse_jsts(lines: &[&str]) -> Vec<Symbol> {
    let (lex, file_est) = lex_brace_lines(lines, Lang::JsTs);
    let mut symbols = Vec::new();
    let mut scopes: Vec<(usize, String, &'static str)> = Vec::new();
    let mut pending_scope: Option<(String, &'static str)> = None;
    let mut depth = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;

    for (i, line) in lines.iter().enumerate() {
        let ll = &lex[i];
        let trimmed = line.trim();

        if ll.starts_normal && !trimmed.is_empty() && !trimmed.starts_with("//") {
            let scope = scopes.last().map(|(_, n, _)| n.clone());
            let sym_depth = scopes.len();
            let in_class_body = scopes
                .last()
                .is_some_and(|(sd, _, k)| *k == "class" && depth == *sd);

            if let Some(cap) = js_class_re().captures(trimmed) {
                let name = cap[1].to_string();
                let (end_line, est, open_l) = find_brace_item_end(&lex, i);
                symbols.push(Symbol {
                    kind: "class",
                    name: name.clone(),
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
                if open_l.is_some() {
                    pending_scope = Some((name, "class"));
                }
            } else if let Some(cap) = js_fn_re().captures(trimmed) {
                let name = cap[1].to_string();
                let (end_line, est, _) = brace_item_end(&lex, i, true);
                symbols.push(Symbol {
                    kind: "fn",
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
            } else if let Some(cap) = js_ts_type_re().captures(trimmed) {
                let kind: &'static str = match &cap[1] {
                    "interface" => "interface",
                    "enum" => "enum",
                    _ => "type",
                };
                let name = cap[2].to_string();
                let (end_line, est, _) = find_brace_item_end(&lex, i);
                let final_est =
                    if kind == "type" && !trimmed.contains('{') && !trimmed.contains(';') {
                        true
                    } else {
                        est
                    };
                symbols.push(Symbol {
                    kind,
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: final_est || file_est,
                    depth: sym_depth,
                });
            } else if let Some(cap) = js_arrow_re().captures(trimmed) {
                let name = cap[1].to_string();
                let is_fn_expr = cap.get(2).is_some();
                let (end_line, est) = find_js_arrow_end(&lex, i, is_fn_expr);
                symbols.push(Symbol {
                    kind: "fn",
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
            } else if in_class_body
                && let Some(cap) = js_method_re().captures(trimmed)
                && !is_js_keyword(&cap[1])
            {
                let name = cap[1].to_string();
                let (end_line, est, _) = brace_item_end(&lex, i, true);
                symbols.push(Symbol {
                    kind: "method",
                    name,
                    scope,
                    start_line: i + 1,
                    end_line,
                    estimated: est || file_est,
                    depth: sym_depth,
                });
            }
        }

        for &tok in &ll.tokens {
            match tok {
                Tok::LParen => paren += 1,
                Tok::RParen => paren = paren.saturating_sub(1),
                Tok::LBracket => bracket += 1,
                Tok::RBracket => bracket = bracket.saturating_sub(1),
                Tok::Semi if paren == 0 && bracket == 0 => {
                    pending_scope = None;
                }
                Tok::Semi | Tok::Arrow | Tok::TypePunct(_) | Tok::Code => {}
                Tok::Open => {
                    depth += 1;
                    if paren == 0
                        && bracket == 0
                        && let Some((sc_name, sc_kind)) = pending_scope.take()
                    {
                        scopes.push((depth, sc_name, sc_kind));
                    }
                }
                Tok::Close => {
                    while scopes.last().is_some_and(|(sd, _, _)| depth <= *sd) {
                        scopes.pop();
                    }
                    depth = depth.saturating_sub(1);
                }
            }
        }
    }
    symbols
}

fn py_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\(").unwrap()
    })
}

fn py_class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap())
}

fn py_indent(line: &str) -> (usize, bool, bool) {
    let mut col = 0usize;
    let mut has_tab = false;
    let mut has_space = false;
    for ch in line.chars() {
        match ch {
            ' ' => {
                col += 1;
                has_space = true;
            }
            '\t' => {
                col = (col / 8 + 1) * 8;
                has_tab = true;
            }
            _ => break,
        }
    }
    (col, has_tab, has_space)
}

struct PyLineMeta {
    indent: usize,
    is_code: bool,
    starts_clean: bool,
    ends_paren_depth: usize,
    ends_triple: Option<&'static str>,
    has_header_colon: bool,
    inline_after_colon: bool,
}

fn scan_python_lines(lines: &[&str]) -> (Vec<PyLineMeta>, bool) {
    let mut triple: Option<&'static str> = None;
    let mut paren = 0usize;
    let mut any_tab = false;
    let mut any_space = false;
    let mut metas = Vec::with_capacity(lines.len());

    for line in lines {
        let starts_clean = triple.is_none() && paren == 0;
        let (indent, ht, hs) = py_indent(line);
        any_tab |= ht;
        any_space |= hs;
        let trimmed = line.trim();
        let is_code = !trimmed.is_empty() && !trimmed.starts_with('#');
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut str_q: Option<u8> = None;
        let mut has_header_colon = false;
        let mut inline_after_colon = false;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(tq) = triple {
                let tqb = tq.as_bytes();
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if i + 3 <= bytes.len() && &bytes[i..i + 3] == tqb {
                    triple = None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if let Some(q) = str_q {
                if b == b'\\' {
                    i += 2;
                } else if b == q {
                    str_q = None;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if b == b'#' {
                break;
            }
            if i + 3 <= bytes.len() && (&bytes[i..i + 3] == b"\"\"\"" || &bytes[i..i + 3] == b"'''")
            {
                triple = Some(if bytes[i] == b'"' { "\"\"\"" } else { "'''" });
                i += 3;
                continue;
            }
            if b == b'"' || b == b'\'' {
                str_q = Some(b);
                i += 1;
                continue;
            }
            match b {
                b'(' | b'[' | b'{' => paren += 1,
                b')' | b']' | b'}' => paren = paren.saturating_sub(1),
                b':' if paren == 0 && !has_header_colon => {
                    has_header_colon = true;
                    let after = &line[i + 1..];
                    let after_trim = after.trim();
                    inline_after_colon = !after_trim.is_empty() && !after_trim.starts_with('#');
                }
                _ => {}
            }
            i += 1;
        }
        metas.push(PyLineMeta {
            indent,
            is_code,
            starts_clean,
            ends_paren_depth: paren,
            ends_triple: triple,
            has_header_colon,
            inline_after_colon,
        });
    }
    let mixed_or_unclosed = (any_tab && any_space) || triple.is_some() || paren > 0;
    (metas, mixed_or_unclosed)
}

fn find_python_end(lines: &[&str], metas: &[PyLineMeta], start_idx: usize) -> (usize, bool) {
    let decl_indent = metas[start_idx].indent;
    let mut header_end = None;
    for (j, m) in metas.iter().enumerate().skip(start_idx) {
        if m.has_header_colon && m.ends_paren_depth == 0 {
            header_end = Some(j);
            break;
        }
        if j == start_idx && lines[j].trim().ends_with(':') && m.ends_paren_depth == 0 {
            header_end = Some(j);
            break;
        }
    }
    let Some(hdr) = header_end else {
        return (start_idx + 1, true);
    };
    if metas[hdr].inline_after_colon {
        return (hdr + 1, false);
    }
    let mut last_body = None;
    let mut prev_in_multi = metas[hdr].ends_triple.is_some() || metas[hdr].ends_paren_depth > 0;
    for (j, m) in metas.iter().enumerate().skip(hdr + 1) {
        if prev_in_multi {
            last_body = Some(j + 1);
            prev_in_multi = m.ends_triple.is_some() || m.ends_paren_depth > 0;
            continue;
        }
        if !m.is_code {
            continue;
        }
        if m.indent <= decl_indent {
            break;
        }
        last_body = Some(j + 1);
        prev_in_multi = m.ends_triple.is_some() || m.ends_paren_depth > 0;
    }
    match last_body {
        Some(end) => (end, false),
        None => (hdr + 1, true),
    }
}

fn parse_python(lines: &[&str]) -> Vec<Symbol> {
    let (metas, file_est) = scan_python_lines(lines);
    let mut symbols = Vec::new();
    let mut scopes: Vec<(usize, String, &'static str)> = Vec::new();

    for (i, line) in lines.iter().enumerate() {
        let m = &metas[i];
        if !m.starts_clean || !m.is_code {
            continue;
        }
        while scopes.last().is_some_and(|(si, _, _)| *si >= m.indent) {
            scopes.pop();
        }
        let trimmed = line.trim();
        let is_class = py_class_re().captures(trimmed);
        let is_def = if is_class.is_none() {
            py_def_re().captures(trimmed)
        } else {
            None
        };
        if is_class.is_none() && is_def.is_none() {
            continue;
        }

        let (kind, name) = if let Some(cap) = is_class {
            ("class", cap[1].to_string())
        } else if let Some(cap) = is_def {
            let k = if scopes.last().is_some_and(|(_, _, sk)| *sk == "class") {
                "method"
            } else {
                "fn"
            };
            (k, cap[1].to_string())
        } else {
            unreachable!()
        };
        let scope = scopes.last().map(|(_, n, _)| n.clone());
        let sym_depth = scopes.len();
        let (end_line, est) = find_python_end(lines, &metas, i);
        symbols.push(Symbol {
            kind,
            name: name.clone(),
            scope,
            start_line: i + 1,
            end_line,
            estimated: est || file_est,
            depth: sym_depth,
        });
        scopes.push((m.indent, name, kind));
    }
    symbols
}

pub(super) fn parse_outline(lang: Lang, text: &str) -> Vec<Symbol> {
    let lines: Vec<&str> = text.lines().collect();
    match lang {
        Lang::Rust => parse_rust(&lines),
        Lang::Python => parse_python(&lines),
        Lang::JsTs => parse_jsts(&lines),
    }
}

fn load_source_file(
    args: &Value,
    ctx: &ToolCtx,
) -> Result<(std::path::PathBuf, Lang, String, &'static str), String> {
    let path = checked_workspace_path(
        args.get("file_path").and_then(|v| v.as_str()),
        &ctx.workspace,
    )?;
    if !path.exists() {
        return Err(format!("not found: {}", path.display()));
    }
    if !path.is_file() {
        return Err(format!("not a file: {}", path.display()));
    }
    let Some(lang) = detect_lang(&path) else {
        return Err(format!(
            "unsupported language: {} (supported: Rust, Python, JS/TS)",
            path.display()
        ));
    };
    let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if len > MAX_CODE_FILE_BYTES {
        return Err(format!(
            "file too large ({len} bytes > {MAX_CODE_FILE_BYTES} bytes limit)"
        ));
    }
    let raw = std::fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
    let (text, enc) = decode_bytes(&raw);
    Ok((path, lang, text, enc))
}

pub(super) fn tool_code_outline(args: &Value, ctx: &ToolCtx) -> Value {
    let (path, lang, text, enc) = match load_source_file(args, ctx) {
        Ok(v) => v,
        Err(e) => return err_text(e),
    };
    let symbols = parse_outline(lang, &text);
    let enc_note = if enc == "utf-8" {
        String::new()
    } else {
        format!(", {enc}")
    };
    let mut out = format!(
        "# {} ({}, {} symbol(s){enc_note})\n",
        path.display(),
        lang.label(),
        symbols.len()
    );
    for s in &symbols {
        let indent = "  ".repeat(s.depth);
        out.push_str(&format!(
            "{indent}{} {}: {}\n",
            s.kind,
            s.name,
            s.range_str()
        ));
    }
    ok_text(truncate_middle(out, ctx.max_output))
}

pub(super) fn tool_code_read_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    if args.get("name").is_some() || args.get("names").is_some() {
        return tool_read_symbol_audited(args, ctx);
    }
    if !has_only_options(args, &["file_path"]) {
        return tool_error("unexpected option for this action");
    }
    tool_code_outline_audited(args, ctx)
}

pub(super) fn tool_code_outline_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let path_arg = args
        .get("file_path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let val = tool_code_outline(args, ctx);
    (
        val,
        AuditMeta {
            path: path_arg,
            handler: Some("code_outline".into()),
            ..AuditMeta::default()
        },
    )
}

fn split_symbol_at_line(name: &str) -> (&str, Option<usize>) {
    if let Some((base, suffix)) = name.rsplit_once('@')
        && !base.trim().is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && let Ok(line) = suffix.parse::<usize>()
        && line > 0
    {
        return (base.trim(), Some(line));
    }
    (name, None)
}

enum SymbolOutcome {
    /// 단일 심볼 본문이 생성됨 (단일/다중 조회 모두 성공).
    Body(String),
    /// 동명 심볼이 여러 개라 후보 안내만 반환됨 (단일 조회는 ok_text 유지).
    Ambiguous(String),
    /// 미발견·범위 오류 등 해당 항목 실패.
    Failed(String),
}

impl SymbolOutcome {
    fn into_text(self) -> String {
        match self {
            Self::Body(s) | Self::Ambiguous(s) | Self::Failed(s) => s,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lookup_symbol_section(
    raw_name: &str,
    name: &str,
    line_filter: Option<usize>,
    path: &Path,
    lang: Lang,
    symbols: &[Symbol],
    lines: &[&str],
    enc: &str,
) -> SymbolOutcome {
    let mut matches: Vec<&Symbol> = symbols.iter().filter(|s| s.name == name).collect();
    if matches.is_empty() {
        matches = symbols
            .iter()
            .filter(|s| {
                let qn = s.qualified_name(lang);
                qn == name
                    || format!("{} {}", s.kind, s.name) == name
                    || format!("{} {}", s.kind, qn) == name
            })
            .collect();
    }
    if let Some(line) = line_filter {
        matches.retain(|s| s.start_line == line);
    }
    if matches.is_empty() {
        let needle = name.to_ascii_lowercase();
        let mut candidates: Vec<(&Symbol, u8, usize)> = Vec::new();
        if !needle.is_empty() {
            for (idx, s) in symbols.iter().enumerate() {
                let qn = s.qualified_name(lang);
                let forms = [
                    s.name.to_ascii_lowercase(),
                    qn.to_ascii_lowercase(),
                    format!("{} {}", s.kind, s.name).to_ascii_lowercase(),
                    format!("{} {}", s.kind, qn).to_ascii_lowercase(),
                ];
                let priority = if forms.iter().any(|f| f == &needle) {
                    0u8
                } else if forms.iter().any(|f| f.starts_with(&needle)) {
                    1u8
                } else if forms.iter().any(|f| f.contains(&needle)) {
                    2u8
                } else {
                    continue;
                };
                candidates.push((s, priority, idx));
            }
        }
        if candidates.is_empty() {
            return SymbolOutcome::Failed(format!(
                "symbol not found: '{raw_name}' in {}",
                path.display()
            ));
        }
        candidates.sort_by_key(|(s, priority, idx)| (*priority, s.start_line, *idx));
        let mut msg = format!(
            "symbol not found: '{raw_name}' in {}\nsimilar symbols:",
            path.display()
        );
        for (s, _, _) in candidates.iter().take(8) {
            msg.push_str(&format!(
                "\n- {} {}: {}",
                s.kind,
                s.qualified_name(lang),
                s.range_str()
            ));
        }
        return SymbolOutcome::Failed(msg);
    }
    if matches.len() > 1 {
        let mut out = format!(
            "multiple symbols named '{raw_name}' in {} ({} matches):\n",
            path.display(),
            matches.len()
        );
        for s in matches {
            out.push_str(&format!(
                "- {} {}: {}\n",
                s.kind,
                s.qualified_name(lang),
                s.range_str()
            ));
        }
        out.push_str("Use a qualified name, 'kind name', 'name@start_line', or pass start_line.");
        return SymbolOutcome::Ambiguous(out);
    }

    let sym = matches[0];
    if lines.is_empty() || sym.start_line == 0 || sym.start_line > lines.len() {
        return SymbolOutcome::Failed(format!(
            "symbol range out of bounds for '{name}' ({}-{})",
            sym.start_line, sym.end_line
        ));
    }
    let start = sym.start_line;
    let end = sym.end_line.min(lines.len()).max(start);
    let est_note = if sym.estimated { " (est)" } else { "" };
    let enc_note = if enc == "utf-8" {
        String::new()
    } else {
        format!(" [{enc}]")
    };
    let mut out = format!(
        "# {} {} {} lines {}-{}{est_note}{enc_note}\n",
        path.display(),
        sym.kind,
        sym.qualified_name(lang),
        start,
        end
    );
    for (idx, line) in lines[(start - 1)..end].iter().enumerate() {
        out.push_str(&format!("{}: {}", start + idx, line));
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    SymbolOutcome::Body(out)
}

const MAX_READ_SYMBOL_NAMES: usize = 16;

fn truncate_section_preserving_header(section: &str, budget: usize) -> String {
    if section.len() <= budget {
        return section.to_string();
    }
    let header_end = section.find('\n').map(|i| i + 1).unwrap_or(section.len());
    if budget < header_end {
        return truncate_middle(section.to_string(), budget);
    }
    let header = &section[..header_end];
    let rest_budget = budget.saturating_sub(header_end);
    let mut out = String::with_capacity(budget);
    out.push_str(header);
    if rest_budget > 0 {
        out.push_str(&truncate_middle(
            section[header_end..].to_string(),
            rest_budget,
        ));
    }
    out
}

/// 배치 섹션들을 구분자와 함께 합치되, 전체가 max_output을 넘으면 짧은 섹션은 그대로 두고
/// 남은 예산을 긴 섹션들에 균등 배분(water-filling)해 각 섹션의 첫 줄을 보존한다.
fn join_budgeted_sections(sections: Vec<String>, max_output: usize) -> String {
    let sep = "\n\n";
    let render = |parts: &[String]| -> String {
        let mut s = parts.join(sep);
        if !parts.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s
    };
    let full = render(&sections);
    if full.len() <= max_output || sections.is_empty() {
        return full;
    }
    let overhead = sep.len() * (sections.len() - 1) + 1;
    let Some(available) = max_output.checked_sub(overhead) else {
        return full;
    };
    let header_lens: Vec<usize> = sections
        .iter()
        .map(|s| s.find('\n').map(|i| i + 1).unwrap_or(s.len()))
        .collect();
    let min_total: usize = header_lens.iter().sum();
    if min_total > available {
        return full;
    }
    let mut budgets = vec![0usize; sections.len()];
    let mut pool = available;
    let mut pending: Vec<usize> = Vec::with_capacity(sections.len());
    for (i, header_len) in header_lens.into_iter().enumerate() {
        budgets[i] = header_len;
        pool -= header_len;
        if budgets[i] < sections[i].len() {
            pending.push(i);
        }
    }
    while !pending.is_empty() && pool > 0 {
        let share = pool / pending.len();
        if share == 0 {
            for &i in &pending {
                if pool == 0 {
                    break;
                }
                if budgets[i] < sections[i].len() {
                    budgets[i] += 1;
                    pool -= 1;
                }
            }
            break;
        }
        let mut next_pending = Vec::new();
        let mut any_finished = false;
        for &i in &pending {
            let need = sections[i].len() - budgets[i];
            if need <= share {
                budgets[i] = sections[i].len();
                pool -= need;
                any_finished = true;
            } else {
                next_pending.push(i);
            }
        }
        if any_finished {
            pending = next_pending;
        } else {
            let count = pending.len();
            for &i in &pending {
                budgets[i] += share;
            }
            pool -= share * count;
            for &i in &pending {
                if pool == 0 {
                    break;
                }
                budgets[i] += 1;
                pool -= 1;
            }
            break;
        }
    }
    let parts: Vec<String> = sections
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            if s.len() <= budgets[i] {
                s
            } else {
                truncate_section_preserving_header(&s, budgets[i])
            }
        })
        .collect();
    render(&parts)
}

pub(super) fn tool_read_symbol(args: &Value, ctx: &ToolCtx) -> Value {
    let has_name = args.get("name").is_some_and(|v| !v.is_null());
    let has_names = args.get("names").is_some_and(|v| !v.is_null());
    if has_name && has_names {
        return err_text("name and names cannot be combined".into());
    }
    if !has_name && !has_names {
        return err_text("name or names is required".into());
    }

    if has_names {
        if args.get("start_line").is_some_and(|v| !v.is_null()) {
            return err_text(
                "start_line cannot be combined with names; use 'name@start_line'".into(),
            );
        }
        let Some(arr) = args.get("names").and_then(|v| v.as_array()) else {
            return err_text("names must be an array of strings".into());
        };
        if arr.is_empty() {
            return err_text("names is empty".into());
        }
        if arr.len() > MAX_READ_SYMBOL_NAMES {
            return err_text(format!(
                "names supports at most {MAX_READ_SYMBOL_NAMES} symbols (got {})",
                arr.len()
            ));
        }
        let mut names: Vec<String> = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return err_text("names entries must be strings".into());
            };
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return err_text("names entries must not be empty".into());
            }
            names.push(trimmed.to_string());
        }

        let (path, lang, text, enc) = match load_source_file(args, ctx) {
            Ok(v) => v,
            Err(e) => return err_text(e),
        };
        let symbols = parse_outline(lang, &text);
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let mut sections: Vec<String> = Vec::with_capacity(names.len());
        let mut body_count = 0usize;
        for raw_name in &names {
            let (name, at_line) = split_symbol_at_line(raw_name);
            let outcome =
                lookup_symbol_section(raw_name, name, at_line, &path, lang, &symbols, &lines, enc);
            if matches!(outcome, SymbolOutcome::Body(_)) {
                body_count += 1;
            }
            sections.push(outcome.into_text().trim_end().to_string());
        }
        let out = join_budgeted_sections(sections, ctx.max_output);
        let out = if out.len() > ctx.max_output {
            truncate_middle(out, ctx.max_output)
        } else {
            out
        };
        return if body_count > 0 {
            ok_text(out)
        } else {
            err_text(out)
        };
    }

    let raw_name = args
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if raw_name.is_empty() {
        return err_text("name is empty".into());
    }
    let start_line_arg = match opt_usize(args, "start_line", "") {
        Ok(Some(0)) => return err_text("start_line must be >= 1".into()),
        Ok(v) => v,
        Err(e) => return err_text(e),
    };
    let (name, at_line) = split_symbol_at_line(raw_name);
    if let (Some(a), Some(b)) = (start_line_arg, at_line)
        && a != b
    {
        return err_text(format!(
            "conflicting start_line ({a}) and '@{b}' in symbol name"
        ));
    }
    let line_filter = start_line_arg.or(at_line);

    let (path, lang, text, enc) = match load_source_file(args, ctx) {
        Ok(v) => v,
        Err(e) => return err_text(e),
    };
    let symbols = parse_outline(lang, &text);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let outcome = lookup_symbol_section(
        raw_name,
        name,
        line_filter,
        &path,
        lang,
        &symbols,
        &lines,
        enc,
    );
    match outcome {
        SymbolOutcome::Body(s) | SymbolOutcome::Ambiguous(s) => {
            ok_text(truncate_middle(s, ctx.max_output))
        }
        SymbolOutcome::Failed(s) => err_text(truncate_middle(s, ctx.max_output)),
    }
}

pub(super) fn tool_read_symbol_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let path_arg = args
        .get("file_path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let name_arg = args
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let val = tool_read_symbol(args, ctx);
    (
        val,
        AuditMeta {
            path: path_arg,
            query: name_arg,
            handler: Some("read_symbol".into()),
            ..AuditMeta::default()
        },
    )
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn rust_escaped_quote_char_literal_keeps_brace_balance() {
        let src = "fn alpha() {\n    let q = '\\'';\n    let b = '{';\n}\nfn beta() {}\n";
        let lines: Vec<&str> = src.lines().collect();
        let syms = parse_rust(&lines);
        assert_eq!(syms.len(), 2, "syms={syms:?}");
        assert_eq!(syms[0].name, "alpha");
        assert_eq!(syms[0].end_line, 4);
        assert_eq!(syms[1].name, "beta");
    }

    #[test]
    fn python_dedent_non_def_exits_class_scope() {
        let src =
            "class Foo:\n    def m(self):\n        return 1\n\nX = 1\ndef top():\n    return X\n";
        let lines: Vec<&str> = src.lines().collect();
        let syms = parse_python(&lines);
        let top = syms
            .iter()
            .find(|s| s.name == "top")
            .expect("top fn missing");
        assert_eq!(top.kind, "fn");
        assert_eq!(top.scope, None);
    }
}
