//! 워크스페이스 경로 가드, 텍스트 인코딩 자동 감지, 출력 절단, 글롭/탐색 필터 공용 유틸.

use std::path::{Component, Path, PathBuf};

use encoding_rs::{EUC_KR, UTF_16BE, UTF_16LE};
use regex::RegexBuilder;

/// Resolve a tool path and reject paths that escape the configured workspace.
/// Follow existing symlinks and reject dangling ones.
pub(crate) fn checked_workspace_path(
    target: Option<&str>,
    workspace: &Path,
) -> Result<PathBuf, String> {
    let base = workspace
        .canonicalize()
        .map_err(|e| format!("workspace cannot be resolved: {e}"))?;

    resolve_workspace_path(target, &base, false)
}

pub(super) fn resolve_workspace_path(
    target: Option<&str>,
    base: &Path,
    preserve_final_link: bool,
) -> Result<PathBuf, String> {
    // Linux 파일명의 양끝 공백도 경로의 일부다. 빈 문자열만 기본 경로로 해석한다.
    let raw = target.filter(|s| !s.is_empty());
    let requested = match raw {
        Some("~") => dirs::home_dir().unwrap_or_else(|| PathBuf::from("/")),
        Some(s) if s.starts_with("~/") => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("/"))
            .join(&s[2..]),
        Some(s) if Path::new(s).is_absolute() => PathBuf::from(s),
        Some(s) => base.join(s),
        None => base.to_path_buf(),
    };

    let outside = || {
        format!(
            "path is outside workspace: {} (workspace: {})",
            requested.display(),
            base.display()
        )
    };
    let relative = requested.strip_prefix(base).map_err(|_| outside())?;
    let mut parts = relative.components().peekable();
    let mut path = base.to_path_buf();
    while let Some(part) = parts.next() {
        match part {
            Component::ParentDir => {
                if path == base {
                    return Err(outside());
                }
                path.pop();
                continue;
            }
            Component::Normal(name) => path.push(name),
            Component::CurDir => continue,
            _ => return Err(outside()),
        }
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot inspect path {}: {e}", path.display())),
        };
        if meta.is_symlink() {
            // Git은 마지막 링크의 대상 파일이 아니라 링크 자체를 추적한다.
            // 중간 링크와 일반 파일 도구에는 기존 경계 검사를 그대로 적용한다.
            if preserve_final_link && parts.peek().is_none() {
                return Ok(path);
            }
            let real = path
                .canonicalize()
                .map_err(|e| format!("cannot resolve path {}: {e}", path.display()))?;
            if !real.starts_with(base) {
                return Err(format!(
                    "symlink escapes workspace: {}",
                    requested.display()
                ));
            }
            path = real;
        }
        if parts.peek().is_some() && !path.is_dir() {
            return Err(format!("not a directory: {}", path.display()));
        }
    }
    Ok(path)
}

/// UTF-8 → UTF-16(BOM) → CP949 → lossy UTF-8 순으로 디코딩한다.
pub(super) fn decode_bytes(raw: &[u8]) -> (String, &'static str) {
    // BOM을 이미 제거했으므로 본문 첫 코드 단위를 다시 BOM으로 해석하면 안 된다.
    for (bom, decoder, valid, lossy) in [
        ([0xFF, 0xFE], UTF_16LE, "utf-16le", "utf-16le-lossy"),
        ([0xFE, 0xFF], UTF_16BE, "utf-16be", "utf-16be-lossy"),
    ] {
        if let Some(body) = raw.strip_prefix(&bom) {
            let (text, had_errors) = decoder.decode_without_bom_handling(body);
            return (text.into_owned(), if had_errors { lossy } else { valid });
        }
    }
    if let Some(body) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(body) {
            Ok(s) => (s.to_owned(), "utf-8-bom"),
            Err(_) => (String::from_utf8_lossy(body).into_owned(), "utf-8-lossy"),
        };
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return (s.to_string(), "utf-8");
    }
    let (cow, _, had_err) = EUC_KR.decode(raw);
    if !had_err {
        return (cow.into_owned(), "cp949");
    }
    (String::from_utf8_lossy(raw).into_owned(), "utf-8-lossy")
}

pub(super) fn decode_console_bytes(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (cow, _, had_err) = EUC_KR.decode(raw);
    if !had_err {
        return cow.into_owned();
    }
    String::from_utf8_lossy(raw).into_owned()
}

pub(super) fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

pub(super) fn ceil_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i.min(s.len())
}

/// 단일 긴 줄을 UTF-8 문자 경계를 지키며 `max_bytes` 이내로 축약한다.
#[cfg(test)]
pub(super) fn truncate_line_utf8(s: &str, max_bytes: usize) -> (std::borrow::Cow<'_, str>, bool) {
    if s.len() <= max_bytes {
        return (std::borrow::Cow::Borrowed(s), false);
    }
    let marker_overhead = 24;
    if max_bytes <= marker_overhead {
        let end = floor_boundary(s, max_bytes);
        return (std::borrow::Cow::Borrowed(&s[..end]), true);
    }
    let keep = max_bytes - marker_overhead;
    let head_end = floor_boundary(s, keep * 2 / 3);
    let tail_start = ceil_boundary(s, s.len().saturating_sub(keep / 3));
    if tail_start <= head_end {
        return (std::borrow::Cow::Borrowed(s), false);
    }
    let omitted = tail_start.saturating_sub(head_end);
    let out = format!(
        "{}... [+{omitted}B] ...{}",
        &s[..head_end],
        &s[tail_start..]
    );
    if out.len() >= s.len() {
        let end = floor_boundary(s, max_bytes);
        (std::borrow::Cow::Borrowed(&s[..end]), true)
    } else {
        (std::borrow::Cow::Owned(out), true)
    }
}

/// 너무 긴 출력은 앞/뒤만 남기고 가운데를 생략한다.
/// 결과 문자열이 원문보다 길어지지 않도록 보호한다.
pub(crate) fn truncate_middle(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let marker_overhead = 36;
    if max <= marker_overhead {
        let end = floor_boundary(&s, max);
        return s[..end].to_string();
    }
    let keep = max - marker_overhead;
    let head_end = floor_boundary(&s, keep / 2);
    let tail_start = ceil_boundary(&s, s.len().saturating_sub(keep / 2));
    if tail_start <= head_end {
        return s;
    }
    let out = format!(
        "{}\n... [{} bytes omitted] ...\n{}",
        &s[..head_end],
        tail_start.saturating_sub(head_end),
        &s[tail_start..]
    );
    if out.len() >= s.len() { s } else { out }
}

pub(super) fn compile_glob_ci(pattern: &str) -> Option<regex::Regex> {
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            other => re.push_str(&regex::escape(&other.to_string())),
        }
    }
    re.push('$');
    RegexBuilder::new(&re).case_insensitive(true).build().ok()
}

/// 단순 글롭(`*`, `?`) → 대소문자 무시 정규식.
#[cfg(test)]
pub(super) fn glob_match_ci(pattern: &str, text: &str) -> bool {
    compile_glob_ci(pattern)
        .map(|r| r.is_match(text))
        .unwrap_or(false)
}

/// 탐색 시 건너뛸 대용량/스냅샷/캐시 폴더 (btrfs .snapshots 포함).
pub(super) fn should_skip_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "__pycache__"
            | "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | ".cache"
            | ".snapshots"
            | ".cargo"
            | ".rustup"
            | ".npm"
            | ".pnpm-store"
            | "Trash"
    )
}

pub(super) fn is_searchable_text_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "py" | "rs"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "json"
            | "toml"
            | "txt"
            | "md"
            | "html"
            | "css"
            | "sh"
            | "bash"
            | "fish"
            | "zsh"
            | "yml"
            | "yaml"
            | "sql"
            | "xml"
            | "ini"
            | "conf"
            | "cfg"
            | "srt"
            | "vtt"
            | "log"
            | "service"
            | "timer"
            | "desktop"
            | "c"
            | "h"
            | "cpp"
            | "hpp"
            | "go"
            | "java"
            | "kt"
            | "lua"
            | "kdl"
            | "m3u"
            | "m3u8"
            | "csv"
            | "tsv"
            | "diff"
            | "patch"
            | "vue"
            | "svelte"
            | "scss"
            | "sass"
            | "less"
            | "php"
            | "rb"
            | "pl"
            | "pm"
            | "swift"
            | "dart"
            | "gradle"
            | "properties"
            | "tex"
            | "rst"
            | "proto"
            | "tf"
            | "nix"
            | "cmake"
            | "mk"
            | "rules"
            | "in"
            | "mdx"
            | "adoc"
    )
}

pub(super) fn rel_display(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .to_string()
}
