//! 단일 호출/명령 감사 로그(`commands.jsonl`) 및 정밀 비밀값 마스킹.
//! - 경로: `<data_dir>/commands.jsonl` (0600, 부모 0700)
//! - 쓰기 전 파일 크기가 `max_bytes` 초과 시 `commands.jsonl.1` 으로 단일 로테이션(최대 2파일).
//! - `max_bytes == 0` 이면 기록하지 않는다.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::Local;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;

pub const MAX_MASKED_CHARS: usize = 500;

/// 도구 실행 중 수집한 감사 로그용 부가 메타데이터.
#[derive(Debug, Default, Clone)]
pub struct AuditMeta {
    pub status: Option<&'static str>,
    pub path: Option<String>,
    pub old_bytes: Option<usize>,
    pub new_bytes: Option<usize>,
    pub edits_count: Option<usize>,
    pub cmd: Option<String>,
    pub cwd: Option<String>,
    pub wait_secs: Option<u64>,
    pub job_id: Option<String>,
    pub exit: Option<String>,
    pub pattern: Option<String>,
    pub query: Option<String>,
    pub repo_path: Option<String>,
    pub bridge: Option<String>,
    pub handler: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuditEntry<'a> {
    ts: String,
    ver: &'static str,
    tool: &'a str,
    status: &'static str,
    ms: u64,
    result_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edits_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cmd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handler: Option<String>,
}

#[derive(Default)]
struct AuditFailures {
    total: u64,
    last_warning: Option<Instant>,
}

impl AuditFailures {
    fn note(&mut self, now: Instant) -> Option<u64> {
        self.total = self.total.saturating_add(1);
        if self
            .last_warning
            .is_some_and(|t| now.duration_since(t) < Duration::from_secs(60))
        {
            return None;
        }
        self.last_warning = Some(now);
        Some(self.total)
    }

    fn warn(&mut self, stage: &'static str) {
        if let Some(total) = self.note(Instant::now()) {
            // 원본 인자·경로·오류 메시지는 비밀값을 포함할 수 있다.
            let _ = writeln!(
                std::io::stderr().lock(),
                "경고: 감사 로그 기록 실패 ({stage}, 누적 {total}회). commands.jsonl 저장 위치와 권한을 확인하세요."
            );
        }
    }
}

pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    writer: tokio::sync::Mutex<AuditFailures>,
}

impl AuditLogger {
    pub fn new(data_dir: &Path, max_bytes: u64) -> Self {
        Self {
            path: data_dir.join("commands.jsonl"),
            max_bytes,
            writer: tokio::sync::Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 1회 `tools/call` 결과를 JSONL 1줄로 직렬화해 안전하게 기록한다.
    pub async fn record(
        &self,
        tool: &str,
        status: &'static str,
        ms: u64,
        result_bytes: usize,
        meta: AuditMeta,
    ) {
        if self.max_bytes == 0 {
            return;
        }
        let entry = AuditEntry {
            ts: Local::now().to_rfc3339(),
            ver: crate::version::VERSION,
            tool,
            status,
            ms,
            result_bytes,
            path: meta.path,
            old_bytes: meta.old_bytes,
            new_bytes: meta.new_bytes,
            edits_count: meta.edits_count,
            cmd: meta.cmd.map(|s| mask_secrets(&s)),
            cwd: meta.cwd,
            wait_secs: meta.wait_secs,
            job_id: meta.job_id,
            exit: meta.exit,
            pattern: meta.pattern.map(|s| mask_secrets(&s)),
            query: meta.query.map(|s| mask_secrets(&s)),
            repo_path: meta.repo_path,
            bridge: meta.bridge,
            handler: meta.handler,
        };
        let Ok(mut line) = serde_json::to_string(&entry) else {
            self.writer.lock().await.warn("serialize");
            return;
        };
        line.push('\n');

        let mut writer = self.writer.lock().await;
        let path = self.path.clone();
        let max_bytes = self.max_bytes;
        match tokio::task::spawn_blocking(move || write_jsonl_line(&path, max_bytes, &line)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => writer.warn("write"),
            Err(_) => writer.warn("worker"),
        }
    }
}

fn write_jsonl_line(path: &Path, max_bytes: u64, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    if let Ok(meta) = std::fs::metadata(path)
        && meta.len() > max_bytes
    {
        let rotated = path.with_file_name("commands.jsonl.1");
        std::fs::rename(path, rotated)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(line.as_bytes())?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// 마스킹 대상 `KEY=VALUE`의 키 이름인지 판별한다(대소문자 무시).
fn is_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "TOKEN"
            | "PASSWORD"
            | "PASSWD"
            | "SECRET"
            | "API_KEY"
            | "APIKEY"
            | "ACCESS_KEY"
            | "PRIVATE_KEY"
            | "CLIENT_SECRET"
    ) || [
        "_TOKEN",
        "_PASSWORD",
        "_PASSWD",
        "_SECRET",
        "_API_KEY",
        "_APIKEY",
        "_ACCESS_KEY",
        "_PRIVATE_KEY",
    ]
    .iter()
    .any(|suf| upper.ends_with(suf))
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_shell_var_ref(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('$') else {
        return false;
    };
    if let Some(inner) = rest.strip_prefix('{') {
        let Some(name) = inner.strip_suffix('}') else {
            return false;
        };
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        return (first.is_ascii_alphabetic() || first == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    }
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_secret_flag(flag: &str) -> bool {
    matches!(
        flag.to_ascii_lowercase().as_str(),
        "--token" | "--password" | "--passwd" | "--api-key" | "--client-secret" | "--secret"
    )
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => s[..byte_idx].to_string(),
        None => s.to_string(),
    }
}

/// 1) 명확한 `KEY=VALUE` 비밀 대입 마스킹 (따옴표 유지, 빈 값/`$VAR`/`${VAR}` 유지).
fn mask_kv_assignments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_is_key = i > 0 && is_key_char(bytes[i - 1]);
        if !prev_is_key && is_key_char(bytes[i]) {
            let key_start = i;
            let mut key_end = i;
            while key_end < bytes.len() && is_key_char(bytes[key_end]) {
                key_end += 1;
            }
            if key_end < bytes.len()
                && bytes[key_end] == b'='
                && is_secret_key(&input[key_start..key_end])
            {
                let val_start = key_end + 1;
                out.push_str(&input[key_start..val_start]);
                i = mask_value_token(input, val_start, false, &mut out);
                continue;
            }
            out.push_str(&input[key_start..key_end]);
            i = key_end;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// 따옴표/비따옴표 비밀값 토큰 하나를 마스킹하고 다음 바이트 인덱스를 돌려준다.
/// 비따옴표 값은 셸 구분자(`;`, `&`, `|`, `)`, `(`, `<`, `>`, `` ` ``) 앞에서 멈춘다.
fn mask_value_token(
    input: &str,
    val_start: usize,
    skip_flag_dash: bool,
    out: &mut String,
) -> usize {
    let bytes = input.as_bytes();
    if val_start >= bytes.len() {
        return val_start;
    }
    let first = bytes[val_start];
    if matches!(first, b'"' | b'\'') {
        let quote = first;
        let inner_start = val_start + 1;
        let mut j = inner_start;
        while j < bytes.len() {
            if quote == b'"' && bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == quote {
                break;
            }
            j += 1;
        }
        let inner = &input[inner_start..j];
        out.push(quote as char);
        let preserve_var = quote == b'"' && is_shell_var_ref(inner);
        if inner.is_empty() || preserve_var {
            out.push_str(inner);
        } else {
            out.push_str("***");
        }
        if j < bytes.len() {
            out.push(quote as char);
            j + 1
        } else {
            j
        }
    } else {
        let mut j = val_start;
        while j < bytes.len()
            && !bytes[j].is_ascii_whitespace()
            && !matches!(
                bytes[j],
                b';' | b'&' | b'|' | b')' | b'(' | b'<' | b'>' | b'`' | b'"' | b'\''
            )
        {
            j += 1;
        }
        let val = &input[val_start..j];
        if val.is_empty() || is_shell_var_ref(val) || (skip_flag_dash && val.starts_with('-')) {
            out.push_str(val);
        } else {
            out.push_str("***");
        }
        j
    }
}

/// 2) HTTP `(Proxy-)Authorization: Bearer|Basic|Token <val>` 및 `X-API-Key: <val>` 마스킹.
fn mask_auth_headers(input: &str) -> String {
    static AUTH_RE: OnceLock<Regex> = OnceLock::new();
    static API_KEY_RE: OnceLock<Regex> = OnceLock::new();
    let auth_re = AUTH_RE.get_or_init(|| {
        Regex::new(r#"(?i)((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)([^\s"'\\;]+)"#)
            .unwrap()
    });
    let api_key_re =
        API_KEY_RE.get_or_init(|| Regex::new(r#"(?i)(X-API-Key\s*:\s*)([^\s"'\\;]+)"#).unwrap());
    let mask_cap = |caps: &regex::Captures| {
        let prefix = &caps[1];
        let val = &caps[2];
        if is_shell_var_ref(val) {
            format!("{prefix}{val}")
        } else {
            format!("{prefix}***")
        }
    };
    let s = auth_re.replace_all(input, mask_cap);
    api_key_re.replace_all(&s, mask_cap).into_owned()
}

/// `user:pass` 토큰에서 비밀번호 부분만 마스킹한다 (단일 따옴표는 `$` 예외 미적용).
fn mask_user_pass_token(input: &str, val_start: usize, out: &mut String) -> usize {
    let bytes = input.as_bytes();
    if val_start >= bytes.len() {
        return val_start;
    }
    let first = bytes[val_start];
    let (quote, inner_start, inner_end, next_idx) = if matches!(first, b'"' | b'\'') {
        let q = first;
        let start = val_start + 1;
        let mut j = start;
        while j < bytes.len() {
            if q == b'"' && bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == q {
                break;
            }
            j += 1;
        }
        let next = if j < bytes.len() { j + 1 } else { j };
        (Some(q), start, j, next)
    } else {
        let mut j = val_start;
        while j < bytes.len()
            && !bytes[j].is_ascii_whitespace()
            && !matches!(
                bytes[j],
                b';' | b'&' | b'|' | b')' | b'(' | b'<' | b'>' | b'`' | b'"' | b'\''
            )
        {
            j += 1;
        }
        (None, val_start, j, j)
    };
    let inner = &input[inner_start..inner_end];
    if let Some((user, pass)) = inner.split_once(':') {
        let valid_user = !user.is_empty()
            && user.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b'+')
            });
        let preserve_var = quote != Some(b'\'') && is_shell_var_ref(pass);
        if valid_user && !pass.is_empty() && !pass.starts_with('%') && !preserve_var {
            if let Some(q) = quote {
                out.push(q as char);
            }
            out.push_str(user);
            out.push_str(":***");
            if let Some(q) = quote
                && inner_end < bytes.len()
            {
                out.push(q as char);
            }
            return next_idx;
        }
    }
    out.push_str(&input[val_start..next_idx]);
    next_idx
}

/// 3) `--token`, `--password`, `--passwd`, `--api-key`, `--client-secret`, `--secret`, `--user`, `-u` 인자 값 마스킹.
fn mask_cli_flags(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let at_word_start =
            i == 0 || bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b'\'' | b'"');
        if at_word_start && i + 2 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            let mut flag_end = i;
            while flag_end < bytes.len()
                && (bytes[flag_end].is_ascii_alphanumeric()
                    || matches!(bytes[flag_end], b'-' | b'_'))
            {
                flag_end += 1;
            }
            let flag = &input[i..flag_end];
            if flag.eq_ignore_ascii_case("--user") {
                if flag_end < bytes.len() && bytes[flag_end] == b'=' {
                    let val_start = flag_end + 1;
                    out.push_str(&input[i..val_start]);
                    i = mask_user_pass_token(input, val_start, &mut out);
                    continue;
                } else if flag_end < bytes.len() && bytes[flag_end].is_ascii_whitespace() {
                    let mut ws_end = flag_end;
                    while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                        ws_end += 1;
                    }
                    out.push_str(&input[i..ws_end]);
                    i = mask_user_pass_token(input, ws_end, &mut out);
                    continue;
                }
            } else if is_secret_flag(flag) {
                if flag_end < bytes.len() && bytes[flag_end] == b'=' {
                    let val_start = flag_end + 1;
                    out.push_str(&input[i..val_start]);
                    i = mask_value_token(input, val_start, false, &mut out);
                    continue;
                } else if flag_end < bytes.len() && bytes[flag_end].is_ascii_whitespace() {
                    let mut ws_end = flag_end;
                    while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                        ws_end += 1;
                    }
                    out.push_str(&input[i..ws_end]);
                    i = mask_value_token(input, ws_end, true, &mut out);
                    continue;
                }
            }
            out.push_str(flag);
            i = flag_end;
        } else if at_word_start && i + 2 <= bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'u'
        {
            let flag_end = i + 2;
            if flag_end < bytes.len() && bytes[flag_end].is_ascii_whitespace() {
                let mut ws_end = flag_end;
                while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
                    ws_end += 1;
                }
                out.push_str(&input[i..ws_end]);
                i = mask_user_pass_token(input, ws_end, &mut out);
                continue;
            }
            out.push_str(&input[i..flag_end]);
            i = flag_end;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// 4) URL `scheme://user:pass@host` 의 `:pass` 만 `:***@` 로 치환.
fn mask_url_passwords(input: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]+:)([^\s/@]+)(@)").unwrap()
    });
    re.replace_all(input, |caps: &regex::Captures| {
        let prefix = &caps[1];
        let pass = &caps[2];
        let at = &caps[3];
        if is_shell_var_ref(pass) {
            format!("{prefix}{pass}{at}")
        } else {
            format!("{prefix}***{at}")
        }
    })
    .into_owned()
}

/// 비밀값만 정밀 마스킹하고 UTF-8 문자 경계 기준 최대 `max_chars`자로 자른다.
pub fn mask_secrets_limit(input: &str, max_chars: usize) -> String {
    let s = mask_kv_assignments(input);
    let s = mask_auth_headers(&s);
    let s = mask_cli_flags(&s);
    let s = mask_url_passwords(&s);
    truncate_chars(&s, max_chars)
}

/// 비밀값만 정밀 마스킹하고 UTF-8 문자 경계 기준 최대 500자로 자른다.
pub fn mask_secrets(input: &str) -> String {
    mask_secrets_limit(input, MAX_MASKED_CHARS)
}

fn sanitize_log_field(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            for esc in c.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// JSONL 한 줄을 사람이 읽기 쉬운 1줄 요약으로 바꾼다(파싱 실패 시 원문 반환).
pub fn format_log_line(raw_json: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(raw_json.trim()) else {
        return sanitize_log_field(raw_json.trim_end());
    };
    let ts_raw = v["ts"].as_str().unwrap_or("");
    let ts = sanitize_log_field(
        ts_raw
            .split('T')
            .nth(1)
            .and_then(|t| t.get(..8))
            .unwrap_or(ts_raw),
    );
    let tool = sanitize_log_field(v["tool"].as_str().unwrap_or("?"));
    let status = v["status"].as_str().unwrap_or("?");
    let ms = v["ms"].as_u64().unwrap_or(0);
    let bytes = v["result_bytes"].as_u64().unwrap_or(0);

    let mut detail = Vec::new();
    if let Some(b) = v["bridge"].as_str() {
        detail.push(format!("bridge={}", sanitize_log_field(b)));
    }
    if let Some(cmd) = v["cmd"].as_str() {
        detail.push(format!("cmd={cmd:?}"));
    }
    if let Some(p) = v["path"].as_str() {
        detail.push(format!("path={}", sanitize_log_field(p)));
    }
    if let Some(n) = v["edits_count"].as_u64() {
        detail.push(format!("edits={n}"));
    }
    if let Some(q) = v["query"].as_str() {
        detail.push(format!("query={q:?}"));
    }
    if let Some(pat) = v["pattern"].as_str() {
        detail.push(format!("pattern={pat:?}"));
    }
    if let Some(j) = v["job_id"].as_str() {
        detail.push(format!("job={}", sanitize_log_field(&truncate_chars(j, 8))));
    }
    if let Some(exit) = v["exit"].as_str() {
        detail.push(sanitize_log_field(exit));
    }

    let badge = match status {
        "ok" => "OK",
        "job" => "JOB",
        _ => "ERR",
    };
    if detail.is_empty() {
        format!("{ts} [{badge}] {tool} ({ms}ms, {bytes}B)")
    } else {
        format!(
            "{ts} [{badge}] {tool} ({ms}ms, {bytes}B) {}",
            detail.join(" ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    #[test]
    fn masks_only_targeted_secrets() {
        // 마스킹 대상
        assert_eq!(
            mask_secrets("TOKEN=abc123def456 curl https://example.com"),
            "TOKEN=*** curl https://example.com"
        );
        assert_eq!(
            mask_secrets(r#"PLAYWRIGHT_MCP_EXTENSION_TOKEN="xyz789" npx @playwright/mcp"#),
            r#"PLAYWRIGHT_MCP_EXTENSION_TOKEN="***" npx @playwright/mcp"#
        );
        assert_eq!(
            mask_secrets(
                r#"curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9" https://api.test"#
            ),
            r#"curl -H "Authorization: Bearer ***" https://api.test"#
        );
        assert_eq!(
            mask_secrets("curl --token mysecretvalue https://api.test"),
            "curl --token *** https://api.test"
        );
        assert_eq!(
            mask_secrets("curl --api-key=secret123 https://api.test"),
            "curl --api-key=*** https://api.test"
        );
        assert_eq!(
            mask_secrets("curl https://alice:s3cr3t@example.com/api"),
            "curl https://alice:***@example.com/api"
        );

        // 원문 보존
        let preserve = [
            "echo AUTHOR=kim",
            "SORT_KEY=name cargo test",
            "MAX_TOKENS=4096 python run.py",
            "AUTH_METHOD=none curl https://example.com",
            "TOKEN=$MY_TOKEN curl https://example.com",
            "grep -n token src/http.rs",
            "mylord-mcp token --rotate",
            "git commit -m \"fix auth header\"",
            "cargo test --locked",
            "echo Bearer",
        ];
        for s in preserve {
            assert_eq!(mask_secrets(s), s, "과잉 마스킹 발생: {s}");
        }
    }

    #[test]
    fn mask_secrets_truncates_on_utf8_boundary() {
        let long = "가".repeat(600);
        let masked = mask_secrets(&long);
        assert_eq!(masked.chars().count(), MAX_MASKED_CHARS);
    }

    #[tokio::test]
    async fn logger_writes_rotates_and_disables_when_zero() {
        let dir = TempDir::new("mylord-audit-test");
        let disabled = AuditLogger::new(dir.path(), 0);
        disabled
            .record("run_command", "ok", 10, 5, AuditMeta::default())
            .await;
        assert!(!disabled.path().exists());

        let logger = AuditLogger::new(dir.path(), 64);
        logger
            .record(
                "run_command",
                "ok",
                142,
                512,
                AuditMeta {
                    cmd: Some("TOKEN=abc123 cargo test".into()),
                    cwd: Some(".".into()),
                    wait_secs: Some(20),
                    exit: Some("exit code 0".into()),
                    ..AuditMeta::default()
                },
            )
            .await;
        let first = std::fs::read_to_string(logger.path()).unwrap();
        assert_eq!(first.lines().count(), 1);
        assert!(first.contains("TOKEN=***"));
        assert!(!first.contains("abc123"));
        assert_eq!(
            std::fs::metadata(logger.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let pretty = format_log_line(&first);
        assert!(pretty.contains("[OK] run_command"), "{pretty}");
        assert!(pretty.contains("TOKEN=***"), "{pretty}");
        assert_eq!(format_log_line("not json"), "not json");

        // 크기 초과 후 다음 쓰기 시 .1 으로 단일 로테이션
        logger
            .record(
                "view_file",
                "ok",
                5,
                100,
                AuditMeta {
                    path: Some("src/main.rs".into()),
                    ..AuditMeta::default()
                },
            )
            .await;
        assert!(dir.join("commands.jsonl.1").exists());
        assert!(dir.join("commands.jsonl").exists());
        let rotated = std::fs::read_to_string(dir.join("commands.jsonl.1")).unwrap();
        assert!(rotated.contains("run_command"));
        let current = std::fs::read_to_string(dir.join("commands.jsonl")).unwrap();
        assert!(current.contains("view_file"));
    }

    #[tokio::test]
    async fn failed_write_is_counted_and_does_not_prevent_later_records() {
        let dir = TempDir::new("mylord-audit-fail");
        let parent = dir.join("data");
        std::fs::write(&parent, b"not a directory").unwrap();
        let logger = AuditLogger::new(&parent, 1024);
        for _ in 0..2 {
            logger
                .record("example", "ok", 0, 0, AuditMeta::default())
                .await;
        }
        {
            let failures = logger.writer.lock().await;
            assert_eq!(failures.total, 2);
            assert!(failures.last_warning.is_some());
        }
        std::fs::remove_file(&parent).unwrap();
        logger
            .record("example", "ok", 0, 0, AuditMeta::default())
            .await;
        assert!(
            std::fs::read_to_string(logger.path())
                .unwrap()
                .contains("example")
        );
        assert_eq!(logger.writer.lock().await.total, 2);
    }

    #[test]
    fn warnings_count_all_failures_but_are_rate_limited() {
        let mut failures = AuditFailures::default();
        let t = Instant::now();
        assert_eq!(failures.note(t), Some(1));
        assert_eq!(failures.note(t + Duration::from_secs(59)), None);
        assert_eq!(failures.note(t + Duration::from_secs(60)), Some(3));
    }

    #[test]
    fn mask_cli_flags_preserves_shell_separators() {
        assert_eq!(
            mask_secrets("curl --token secret123; echo hi"),
            "curl --token ***; echo hi"
        );
        assert_eq!(
            mask_secrets("curl --token=secret123&& echo ok"),
            "curl --token=***&& echo ok"
        );
        assert_eq!(
            mask_secrets("curl --api-key secret|cat"),
            "curl --api-key ***|cat"
        );
        assert_eq!(mask_secrets("(curl --secret abc)"), "(curl --secret ***)");
    }

    #[test]
    fn format_log_line_handles_non_ascii_job_id_without_panic() {
        let non_ascii = serde_json::json!({
            "ts": "2026-12-21T20:00:00+09:00",
            "tool": "job_status",
            "status": "error",
            "ms": 1,
            "result_bytes": 10,
            "job_id": "한글작업아이디테스트"
        })
        .to_string();
        let line = format_log_line(&non_ascii);
        assert!(line.contains("job=한글작업아이디테"), "{line}");

        let short = serde_json::json!({
            "ts": "2026-12-21T20:00:00+09:00",
            "tool": "job_status",
            "status": "ok",
            "ms": 1,
            "result_bytes": 10,
            "job_id": "가나"
        })
        .to_string();
        assert!(format_log_line(&short).contains("job=가나"));

        let ascii = serde_json::json!({
            "ts": "2026-12-21T20:00:00+09:00",
            "tool": "job_status",
            "status": "ok",
            "ms": 1,
            "result_bytes": 10,
            "job_id": "1234567890abcdef"
        })
        .to_string();
        assert!(format_log_line(&ascii).contains("job=12345678"));
    }

    #[test]
    fn masks_single_quoted_dollar_x_api_key_and_curl_user() {
        assert_eq!(
            mask_secrets("PASSWORD='$uperSecret' ./run"),
            "PASSWORD='***' ./run"
        );
        assert_eq!(
            mask_secrets(r#"PASSWORD="$1$salt$hash" ./run"#),
            r#"PASSWORD="***" ./run"#
        );
        assert_eq!(
            mask_secrets(r#"curl -H "X-API-Key: mykey123" https://api.test"#),
            r#"curl -H "X-API-Key: ***" https://api.test"#
        );
        assert_eq!(
            mask_secrets(r#"curl -H "Authorization: Token ghp_xxx" https://api.test"#),
            r#"curl -H "Authorization: Token ***" https://api.test"#
        );
        assert_eq!(
            mask_secrets("curl -u alice:s3cr3t https://x"),
            "curl -u alice:*** https://x"
        );
        assert_eq!(
            mask_secrets(r#"curl --user="bob:pw" https://x"#),
            r#"curl --user="bob:***" https://x"#
        );
        assert_eq!(
            mask_secrets("curl -u 'alice:$literal' https://x"),
            "curl -u 'alice:***' https://x"
        );

        let preserve = [
            r#"PASSWORD="$MY_PASS" ./run"#,
            "PASSWORD=${MY_PASS} ./run",
            "python3 -i -u",
            "git push -u origin main",
            "date -u +%H:%M:%S",
            "curl -u alice:$API_PASS https://x",
        ];
        for s in preserve {
            assert_eq!(mask_secrets(s), s, "과잉 마스킹 발생: {s}");
        }
    }

    #[test]
    fn masks_apikey_suffix_and_preserves_closing_quote_in_url_token() {
        assert_eq!(
            mask_secrets("OPENAI_APIKEY=sk-secret-123 ./run"),
            "OPENAI_APIKEY=*** ./run"
        );
        assert_eq!(
            mask_secrets(r#"curl "https://example.com/mcp?token=abc123""#),
            r#"curl "https://example.com/mcp?token=***""#
        );
        assert_eq!(
            mask_secrets("curl 'https://example.com/mcp?token=abc123'"),
            "curl 'https://example.com/mcp?token=***'"
        );
    }

    #[test]
    fn masks_email_basic_auth_default_var_and_dash_prefixed_secrets() {
        assert_eq!(
            mask_secrets("curl -u user@example.com:s3cr3t https://example.com"),
            "curl -u user@example.com:*** https://example.com"
        );
        assert_eq!(
            mask_secrets("API_KEY=${API_KEY:-fallback_secret} ./run"),
            "API_KEY=*** ./run"
        );
        assert_eq!(
            mask_secrets("cli --api-key=-dashsecret --token \"-quotedsecret\""),
            "cli --api-key=*** --token \"***\""
        );
        let line = format_log_line(
            r#"{"ts":"2026-12-25T10:00:00Z","tool":"view_file","status":"ok","ms":1,"result_bytes":2,"path":"a\nb\u001b[31m"}"#,
        );
        assert!(!line.contains('\n'), "newline must be escaped: {line:?}");
        assert!(!line.contains('\x1b'), "ESC must be escaped: {line:?}");
    }
}
