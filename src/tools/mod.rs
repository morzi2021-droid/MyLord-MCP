//! MyLord MCP 내장 도구 (읽기 7개, 쓰기 5개).
//! - `path`: 워크스페이스 경로 가드, 인코딩 디코딩, 출력 절단, 글롭/필터 유틸
//! - `file`: `view_file`, `write_to_file`, `edit_file`, `list_files`
//! - `code`: `code_read` (Rust/Python/JS·TS 경량 심볼 추출)
//! - `search`: 이름 글롭 검색과 `grep_search` (무상태 DFS 커서 페이징)
//! - `jobs`: `run_command`, `job_read`, `job_control`, 대화형 REPL과 로그
//! - `git`: `git_read`, `git_commit`

mod code;
mod file;
mod git;
mod jobs;
mod path;
mod search;
#[cfg(test)]
mod tests;

pub use jobs::{
    active_job_pgids, prune_idle_interactive_jobs, prune_job_logs, run_housekeeping,
    shutdown_all_jobs,
};
pub(crate) use path::truncate_middle;

use std::{borrow::Cow, collections::HashSet, path::PathBuf, sync::LazyLock};

use chrono::Local;
use serde_json::{Value, json};

use crate::audit::{AuditMeta, mask_secrets_limit};

use self::code::tool_code_read_audited;
use self::file::{
    tool_edit_file_audited, tool_list_files_audited, tool_view_file_audited,
    tool_write_file_audited,
};
use self::git::{tool_git_commit_audited, tool_git_read_audited};
use self::jobs::{tool_job_control_audited, tool_job_read_audited, tool_run_command_audited};
use self::search::tool_grep_search_audited;

pub const SERVER_NAME: &str = "mylord-mcp";
pub const SERVER_VERSION: &str = crate::version::VERSION;
pub const PROTOCOL_VERSION: &str = "2025-11-25";

pub const ALL_TOOLS: &[&str] = &[
    "get_workspace_info",
    "list_files",
    "grep_search",
    "view_file",
    "code_read",
    "job_read",
    "git_read",
    "write_to_file",
    "edit_file",
    "run_command",
    "job_control",
    "git_commit",
];

/// read_only 모드에서 비활성화되는 도구.
pub const WRITE_TOOLS: &[&str] = &[
    "write_to_file",
    "edit_file",
    "run_command",
    "job_control",
    "git_commit",
];

const LEGACY_TOOL_REPLACEMENTS: &[(&str, &str)] = &[
    ("list_dir", "list_files"),
    ("find_by_name", "list_files"),
    ("code_outline", "code_read"),
    ("read_symbol", "code_read"),
    ("replace_file_content", "edit_file"),
    ("multi_replace", "edit_file"),
    ("job_list", "job_read"),
    ("job_status", "job_read / job_control"),
    ("job_kill", "job_control"),
    ("git_status", "git_read"),
    ("git_diff", "git_read"),
    ("git_log", "git_read"),
];

pub fn legacy_tool_replacement(name: &str) -> Option<&'static str> {
    LEGACY_TOOL_REPLACEMENTS
        .iter()
        .find_map(|&(old, new)| (old == name).then_some(new))
}

pub fn legacy_disabled_tools(disabled_tools: &[String]) -> Vec<(&str, &'static str)> {
    let mut seen = HashSet::new();
    disabled_tools
        .iter()
        .filter_map(|raw| {
            let name = raw.trim();
            let replacement = legacy_tool_replacement(name)?;
            seen.insert(name).then_some((name, replacement))
        })
        .collect()
}

pub fn enabled_tools(disabled: &HashSet<String>) -> Vec<String> {
    ALL_TOOLS
        .iter()
        .copied()
        .filter(|name| !disabled.contains(*name))
        .map(str::to_owned)
        .collect()
}

#[derive(Clone)]
pub struct ToolCtx {
    pub workspace: PathBuf,
    pub data_dir: PathBuf,
    pub shell: String,
    pub shell_login: bool,
    pub max_timeout: u64,
    pub max_sync_wait_secs: u64,
    pub max_output: usize,
    pub enabled: Vec<String>,
    pub job_query: Option<&'static str>,
    pub read_only: bool,
}

/// 순수 로컬 읽기 전용 도구용 최소 MCP 어노테이션
/// (MCP 명세상 readOnlyHint=true일 때 destructive/idempotent는 무시되므로 생략).
fn ann_readonly_local() -> Value {
    json!({
        "readOnlyHint": true,
        "openWorldHint": false
    })
}

/// 상태 변경·실행 가능 도구용 MCP 어노테이션.
fn ann_mutating(destructive: bool, idempotent: bool, open_world: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world
    })
}

/// 내장 도구의 MCP ToolAnnotations 매핑.
fn builtin_annotations(name: &str, read_only: bool) -> Value {
    match name {
        "git_read" if !read_only => ann_mutating(true, false, true),
        "get_workspace_info" | "list_files" | "grep_search" | "view_file" | "code_read"
        | "job_read" | "git_read" => ann_readonly_local(),
        "git_commit" => ann_mutating(false, false, false),
        "write_to_file" => ann_mutating(true, true, false),
        "edit_file" => ann_mutating(true, false, false),
        "run_command" | "job_control" => ann_mutating(true, false, true),
        other => unreachable!("missing MCP annotations for builtin tool: {other}"),
    }
}

fn replace_edit_item_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target_content": {"type": "string"},
            "replacement_content": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "allow_multiple": {"type": "boolean"}
        },
        "required": ["target_content", "replacement_content"]
    })
}

/// MCP tools/list 응답용 도구 정의 (짧은 영어).
pub fn tools_registry(read_only: bool) -> Vec<Value> {
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": { "type": "object", "properties": properties, "required": required },
            "annotations": builtin_annotations(name, read_only)
        })
    };
    vec![
        tool(
            "get_workspace_info",
            "Server status, hardware, active tools, and bridges. Call this first in a new conversation.",
            json!({}),
            &[],
        ),
        tool(
            "list_files",
            "List path, or search recursively by name glob (no depth options with pattern).",
            json!({
                "path": {"type": "string"},
                "recursive": {"type": "boolean", "description": "max 1000 entries"},
                "max_depth": {"type": "integer", "description": "max traversal depth >= 1 (implies recursive when >= 2)"},
                "pattern": {"type": "string"}
            }),
            &[],
        ),
        tool(
            "grep_search",
            "Search file contents (150 hits/page; search_dir may be a file).",
            json!({
                "query": {"type": "string"},
                "search_dir": {"type": "string"},
                "case_sensitive": {"type": "boolean"},
                "is_regex": {"type": "boolean"},
                "include": {"type": "string", "description": "comma-separated filename globs, e.g. *.rs,Cargo.*"},
                "context": {"type": "integer", "description": "context lines around hit (0-5)"},
                "files_only": {"type": "boolean", "description": "matched files with counts only (max 500, no cursor/context)"},
                "cursor": {"type": "string", "description": "next_cursor to resume (rel_path:line)"}
            }),
            &["query"],
        ),
        tool(
            "view_file",
            "Read file(s) with line numbers (auto UTF-8/CP949/UTF-16). Supports line range, tail, or batch files[].",
            json!({
                "file_path": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "tail": {"type": "integer", "description": "last N lines (max 5000; ignored with start_line)"},
                "files": {
                    "type": "array",
                    "description": "batch slices (max 16; exclusive with file_path/range/tail)",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "start_line": {"type": "integer"},
                            "end_line": {"type": "integer"},
                            "tail": {"type": "integer"}
                        },
                        "required": ["file_path"]
                    }
                }
            }),
            &[],
        ),
        tool(
            "code_read",
            "Outline file or read symbols by name or names.",
            json!({
                "file_path": {"type": "string"},
                "name": {"type": "string", "description": "symbol name, qualified name, 'kind name', or 'name@start_line'"},
                "names": {"type": "array", "items": {"type": "string"}, "description": "multiple symbol names to read in one call (max 16, cannot combine with name/start_line)"},
                "start_line": {"type": "integer", "description": "optional 1-based start line to disambiguate duplicate symbols"}
            }),
            &["file_path"],
        ),
        tool(
            "job_read",
            "List jobs or get status and logs by job_id.",
            json!({
                "job_id": {"type": "string"},
                "wait_secs": {"type": "integer", "description": "default 0; max config cap"},
                "tail_lines": {"type": "integer", "description": "last N lines (max 2000)"},
                "log_offset": {"type": "integer", "description": "byte offset in log"},
                "idle_ms": {"type": "integer", "description": "REPL idle ms (default 250, max 10000)"},
                "full": {"type": "boolean", "description": "full tail up to max_output_bytes"}
            }),
            &[],
        ),
        tool(
            "git_read",
            "Read repository. Use only action-specific options.",
            json!({
                "action": {"type": "string", "enum": ["status", "diff", "log"]},
                "repo_path": {"type": "string"},
                "include_head": {"type": "boolean", "description": "prepend current HEAD short sha (default false)"},
                "file_path": {"type": "string"},
                "staged": {"type": "boolean"},
                "stat_only": {"type": "boolean", "description": "show stat summary only (default false)"},
                "base_ref": {"type": "string", "description": "base commit/ref to diff against (not with staged)"},
                "max_count": {"type": "integer", "description": "default 10, max 100"}
            }),
            &["action"],
        ),
        tool(
            "write_to_file",
            "Create or overwrite a file atomically. Parent dirs are created.",
            json!({
                "file_path": {"type": "string"},
                "content": {"type": "string"},
                "overwrite": {"type": "boolean", "description": "default true"}
            }),
            &["file_path", "content"],
        ),
        tool(
            "edit_file",
            "Exact edits in one or more files. Validate all before writing; best-effort rollback.",
            json!({
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "edits": {
                                "type": "array",
                                "items": replace_edit_item_schema()
                            }
                        },
                        "required": ["file_path", "edits"]
                    }
                }
            }),
            &["files"],
        ),
        tool(
            "run_command",
            "Run bash command; backgrounds after wait_secs. Summarizes long output unless full=true.",
            json!({
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "wait_secs": {"type": "integer", "description": "sync wait (default 20, 5 interactive; max config cap)"},
                "interactive": {"type": "boolean", "description": "keep stdin open for REPL"},
                "idle_ms": {"type": "integer", "description": "REPL idle return ms (default 250, max 10000)"},
                "full": {"type": "boolean", "description": "untruncated output up to max_output_bytes"}
            }),
            &["command"],
        ),
        tool(
            "job_control",
            "Send input and/or eof and return status, or kill job by job_id.",
            json!({
                "action": {"type": "string", "enum": ["stdin", "kill"]},
                "job_id": {"type": "string"},
                "wait_secs": {"type": "integer", "description": "wait secs (default 0, 5 with input/eof; max config cap)"},
                "tail_lines": {"type": "integer", "description": "last N lines (max 2000)"},
                "log_offset": {"type": "integer", "description": "byte offset in log"},
                "input": {"type": "string", "description": "stdin text (use \\n for Enter)"},
                "eof": {"type": "boolean", "description": "close stdin"},
                "idle_ms": {"type": "integer", "description": "REPL idle ms (default 250, max 10000)"},
                "full": {"type": "boolean", "description": "full tail up to max_output_bytes"}
            }),
            &["action", "job_id"],
        ),
        tool(
            "git_commit",
            "Create a local git commit. Pass files:[...] to stage specific files, or stage_all:true to stage all (sensitive files blocked unless explicitly listed in files).",
            json!({
                "message": {"type": "string"},
                "repo_path": {"type": "string"},
                "init": {"type": "boolean"},
                "files": {"type": "array", "items": {"type": "string"}},
                "stage_all": {"type": "boolean", "description": "default false"}
            }),
            &["message"],
        ),
    ]
}

pub fn is_known_tool(name: &str) -> bool {
    ALL_TOOLS.contains(&name)
}

/// 로그용 인자 요약 — 파일 내용 같은 민감 데이터는 남기지 않고 비밀값은 정밀 마스킹한다.
pub fn summarize_args(tool_name: &str, args: &Value) -> String {
    let keys: &[&str] = match tool_name {
        "run_command" => &["command", "cwd"],
        "job_read" => &["job_id"],
        "job_control" => &["action", "job_id"],
        "view_file" | "write_to_file" => &["file_path"],
        "code_read" => &["file_path", "name"],
        "list_files" => &["path", "pattern"],
        "grep_search" => &["query", "search_dir", "include", "cursor"],
        "git_commit" => &["message", "repo_path"],
        "git_read" => &["action", "repo_path", "file_path", "base_ref"],
        _ => &[],
    };
    let mut parts = Vec::new();
    for k in keys {
        if let Some(v) = args.get(*k).and_then(|v| v.as_str()) {
            let shown = if matches!(*k, "command" | "query" | "pattern") {
                mask_secrets_limit(v, 200)
            } else {
                v.chars().take(200).collect()
            };
            parts.push(format!("{k}={shown:?}"));
        }
    }
    if matches!(tool_name, "run_command" | "job_read" | "job_control")
        && let Some(w) = args.get("wait_secs").and_then(|v| v.as_u64())
    {
        parts.push(format!("wait_secs={w}"));
    }
    if tool_name == "run_command"
        && args
            .get("interactive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        parts.push("interactive=true".to_string());
    }
    if matches!(tool_name, "run_command" | "job_read" | "job_control")
        && args.get("full").and_then(|v| v.as_bool()).unwrap_or(false)
    {
        parts.push("full=true".to_string());
    }
    if tool_name == "job_control" {
        if let Some(inp) = args.get("input").and_then(|v| v.as_str()) {
            parts.push(format!("input_bytes={}", inp.len()));
        }
        if args.get("eof").and_then(|v| v.as_bool()).unwrap_or(false) {
            parts.push("eof=true".to_string());
        }
    }
    if tool_name == "code_read"
        && let Some(names) = args.get("names").and_then(|v| v.as_array())
    {
        parts.push(format!("names={}", names.len()));
    }
    if tool_name == "view_file"
        && let Some(files) = args.get("files").and_then(|v| v.as_array())
    {
        parts.push(format!("files={}", files.len()));
    }
    if tool_name == "git_read"
        && args
            .get("stat_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        parts.push("stat_only=true".to_string());
    }
    if tool_name == "git_read"
        && args
            .get("include_head")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        parts.push("include_head=true".to_string());
    }
    if tool_name == "grep_search"
        && args
            .get("files_only")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        parts.push("files_only=true".to_string());
    }
    if tool_name == "list_files"
        && let Some(depth) = args.get("max_depth").and_then(|v| v.as_u64())
    {
        parts.push(format!("max_depth={depth}"));
    }
    if tool_name == "edit_file"
        && let Some(files) = args.get("files").and_then(|v| v.as_array())
    {
        let total_edits: usize = files
            .iter()
            .filter_map(|f| f.get("edits").and_then(|e| e.as_array()).map(Vec::len))
            .sum();
        parts.push(format!("files={} edits={total_edits}", files.len()));
    }
    parts.join(" ")
}

pub(crate) fn ok_text(text: String) -> Value {
    json!({ "content": [{ "type": "text", "text": text }] })
}

pub(crate) fn err_text(text: String) -> Value {
    json!({ "isError": true, "content": [{ "type": "text", "text": text }] })
}

/// 선택적 숫자 파라미터를 엄격히 파싱한다.
/// - 키가 없거나 null 이면 `Ok(None)`
/// - 음수/실수/문자열/불린 등 잘못된 타입이면 명시적 `Err` 반환 (조용히 무시 방지)
pub(crate) fn opt_u64(args: &Value, key: &str, label: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{label}{key} must be a non-negative integer")),
    }
}

pub(crate) fn opt_usize(args: &Value, key: &str, label: &str) -> Result<Option<usize>, String> {
    match opt_u64(args, key, label)? {
        None => Ok(None),
        Some(n) => usize::try_from(n)
            .map(Some)
            .map_err(|_| format!("{label}{key} is out of range")),
    }
}

pub(crate) fn detect_x11_display(x11_dir: &std::path::Path) -> Option<String> {
    if x11_dir.join("X0").exists() {
        return Some(":0".to_string());
    }
    let rd = std::fs::read_dir(x11_dir).ok()?;
    let mut nums: Vec<u32> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| {
            let rest = n.strip_prefix('X')?;
            if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            rest.parse::<u32>().ok()
        })
        .collect();
    nums.sort_unstable();
    nums.first().map(|n| format!(":{n}"))
}

/// GUI 앱을 띄우는 명령이 DISPLAY/WAYLAND_DISPLAY 없이 실행되는 경우를 보정한다.
/// (systemd 사용자 서비스가 그래픽 환경변수를 못 받았을 때 대비)
pub(crate) fn apply_gui_env(cmd: &mut tokio::process::Command) {
    let have = |k: &str| std::env::var_os(k).map(|v| !v.is_empty()).unwrap_or(false);
    if have("DISPLAY") || have("WAYLAND_DISPLAY") {
        return;
    }
    // SAFETY: getuid 는 항상 안전하다
    let uid = unsafe { libc::getuid() };
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    cmd.env("XDG_RUNTIME_DIR", &runtime);
    if let Some(disp) = detect_x11_display(std::path::Path::new("/tmp/.X11-unix")) {
        cmd.env("DISPLAY", disp);
    }
    if let Ok(rd) = std::fs::read_dir(&runtime) {
        let mut socks: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("wayland-") && !n.ends_with(".lock"))
            .collect();
        socks.sort();
        if let Some(s) = socks.first() {
            cmd.env("WAYLAND_DISPLAY", s);
        }
    }
}

static TOOL_SCHEMAS: LazyLock<Vec<Value>> = LazyLock::new(|| tools_registry(false));

fn contains_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(contains_null),
        Value::Object(map) => map.values().any(contains_null),
        _ => false,
    }
}

/// 스키마에 정의된 선택 프로퍼티의 `null` 값을 중첩 객체/배열까지 재귀 제거한다.
/// 스키마 밖의 키와 `required` 키의 `null`은 남겨 두어 `validate_schema`가 거절하도록 한다.
fn strip_optional_nulls(value: &mut Value, spec: &Value) {
    match (spec["type"].as_str(), value) {
        (Some("object"), Value::Object(map)) => {
            let required = spec["required"].as_array();
            let props = &spec["properties"];
            map.retain(|key, val| {
                if !val.is_null() {
                    return true;
                }
                let is_required = required.is_some_and(|arr| arr.iter().any(|item| item == key));
                props.get(key).is_none() || is_required
            });
            for (key, val) in map.iter_mut() {
                if let Some(sub) = props.get(key) {
                    strip_optional_nulls(val, sub);
                }
            }
        }
        (Some("array"), Value::Array(items)) => {
            let item_spec = &spec["items"];
            for item in items {
                strip_optional_nulls(item, item_spec);
            }
        }
        _ => {}
    }
}

pub(super) fn normalize_arguments<'a>(
    name: &str,
    args: &'a Value,
) -> Result<Cow<'a, Value>, String> {
    let schema = &TOOL_SCHEMAS
        .iter()
        .find(|tool| tool["name"] == name)
        .ok_or_else(|| format!("unknown tool: {name}"))?["inputSchema"];
    let mut args =
        if args.is_null() && matches!(name, "list_files" | "job_read" | "get_workspace_info") {
            Cow::Owned(json!({}))
        } else {
            Cow::Borrowed(args)
        };
    let object = args.as_object().ok_or("arguments must be an object")?;
    match name {
        "list_files" if object.contains_key("dir_path") || object.contains_key("search_dir") => {
            return Err("use path".into());
        }
        "job_read" if object.contains_key("input") || object.contains_key("eof") => {
            return Err("job_read accepts query options only".into());
        }
        "git_read" if !matches!(args["action"].as_str(), Some("status" | "diff" | "log")) => {
            return Err("invalid git_read action".into());
        }
        _ => {}
    }
    if contains_null(&args) {
        strip_optional_nulls(args.to_mut(), schema);
    }
    validate_schema(&args, schema)?;
    Ok(args)
}

// 노출 스키마에서 필수 값, 등록된 프로퍼티, 배열 항목과 타입을 검증한다.
fn validate_schema(value: &Value, spec: &Value) -> Result<(), String> {
    match spec["type"].as_str() {
        Some("object") if let Some(object) = value.as_object() => {
            if let Some(required) = spec["required"].as_array() {
                for key in required {
                    let key = key.as_str().expect("required key");
                    if object.get(key).is_none_or(Value::is_null) {
                        return Err(format!("{key} is required"));
                    }
                }
            }
            for (key, value) in object {
                let sub = spec["properties"]
                    .get(key)
                    .ok_or("unexpected option for this action")?;
                validate_schema(value, sub)?;
            }
        }
        Some("array") if let Some(items) = value.as_array() => {
            for item in items {
                validate_schema(item, &spec["items"])?;
            }
        }
        Some("string") if value.is_string() => (),
        Some("boolean") if value.is_boolean() => (),
        Some("integer") if value.is_u64() => (),
        _ => return Err(format!("expected {}", spec["type"])),
    }
    Ok(())
}

fn has_only_options(args: &Value, allowed: &[&str]) -> bool {
    args.as_object()
        .expect("validated arguments")
        .keys()
        .all(|key| allowed.contains(&key.as_str()))
}

fn tool_error(message: impl Into<String>) -> (Value, AuditMeta) {
    (err_text(message.into()), AuditMeta::default())
}

/// 비동기 MCP 도구 실행기. `(MCP 응답 Value, 감사 로그 메타데이터)`를 돌려준다.
pub async fn execute_tool(tool_name: &str, args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    if ctx.read_only && WRITE_TOOLS.contains(&tool_name) {
        return tool_error(format!("read_only mode: tool not enabled: {tool_name}"));
    }
    let args = match normalize_arguments(tool_name, args) {
        Ok(args) => args,
        Err(message) => return tool_error(message),
    };
    macro_rules! blocking {
        ($f:expr_2021) => {{
            let ctx = ctx.clone();
            let args = args.into_owned();
            tokio::task::spawn_blocking(move || $f(&args, &ctx))
                .await
                .unwrap_or_else(|e| tool_error(format!("internal error: {e}")))
        }};
    }
    match tool_name {
        "get_workspace_info" => blocking!(|_: &Value, ctx: &ToolCtx| {
            (ok_text(workspace_info(ctx)), AuditMeta::default())
        }),
        "list_files" => blocking!(tool_list_files_audited),
        "grep_search" => blocking!(tool_grep_search_audited),
        "view_file" => blocking!(tool_view_file_audited),
        "code_read" => blocking!(tool_code_read_audited),
        "job_read" => tool_job_read_audited(&args, ctx).await,
        "git_read" => tool_git_read_audited(&args, ctx).await,
        "write_to_file" => blocking!(tool_write_file_audited),
        "edit_file" => blocking!(tool_edit_file_audited),
        "run_command" => tool_run_command_audited(&args, ctx).await,
        "job_control" => tool_job_control_audited(&args, ctx).await,
        "git_commit" => tool_git_commit_audited(&args, ctx).await,
        _ => tool_error(format!("unknown tool: {tool_name}")),
    }
}

fn os_pretty_name() -> String {
    let Ok(raw) = std::fs::read_to_string("/etc/os-release") else {
        return String::new();
    };
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
            return v.trim().trim_matches('"').to_string();
        }
    }
    String::new()
}

fn read_trim(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(super) fn workspace_info(ctx: &ToolCtx) -> String {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let uptime = read_trim("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|f| format!("{}h", (f as u64) / 3600))
        .unwrap_or_default();
    let hw_line = crate::sysprobe::SysSnapshot::collect(&ctx.workspace).format_compact_line();
    let mut lines = vec![
        format!("{SERVER_NAME} {}", crate::version::version_full()),
        format!("workspace: {}", ctx.workspace.display()),
        format!(
            "os: {} / kernel {} / {}",
            os_pretty_name(),
            read_trim("/proc/sys/kernel/osrelease"),
            std::env::consts::ARCH
        ),
        hw_line,
        format!(
            "host: {} user: {} home: {}",
            read_trim("/etc/hostname"),
            env("USER"),
            dirs::home_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        ),
        format!(
            "session: {} {} wayland={} display={}",
            env("XDG_SESSION_TYPE"),
            env("XDG_CURRENT_DESKTOP"),
            env("WAYLAND_DISPLAY"),
            env("DISPLAY")
        ),
        format!("command shell: {}", ctx.shell),
        {
            // SAFETY: prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)은 읽기 전용 조회
            let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
            match nnp {
                1 => "no_new_privs: yes (sudo blocked)".to_string(),
                0 => "no_new_privs: no".to_string(),
                _ => "no_new_privs: unknown".to_string(),
            }
        },
        format!("read_only: {}", ctx.read_only),
        format!(
            "uptime: {uptime}  time: {}",
            Local::now().format("%Y-%m-%d %H:%M:%S %z")
        ),
    ];
    let enabled = &ctx.enabled;
    lines.push(format!(
        "enabled tools ({}): {}",
        enabled.len(),
        enabled.join(", ")
    ));
    lines.join("\n")
}
