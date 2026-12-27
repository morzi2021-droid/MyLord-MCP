//! 파일명 검색(`list_files`의 pattern 옵션) 및 무상태 DFS 커서 페이징 코드 검색(`grep_search`).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::RegexBuilder;
use serde_json::Value;

use super::path::{
    checked_workspace_path, compile_glob_ci, decode_bytes, is_searchable_text_ext, rel_display,
    should_skip_dir_name, truncate_middle,
};
use super::{ToolCtx, err_text, ok_text, opt_u64};
use crate::audit::AuditMeta;

pub(super) fn tool_find_by_name_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let pattern = args
        .get("pattern")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let path = args
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (
        tool_find_by_name(args, ctx),
        AuditMeta {
            pattern,
            path,
            handler: Some("find_by_name".into()),
            ..AuditMeta::default()
        },
    )
}

fn tool_find_by_name(args: &Value, ctx: &ToolCtx) -> Value {
    let pattern = args.get("pattern").and_then(|v| v.as_str()).unwrap_or("*");
    let Some(glob_re) = compile_glob_ci(pattern) else {
        return err_text(format!("invalid pattern: {pattern}"));
    };
    let search_dir =
        match checked_workspace_path(args.get("path").and_then(|v| v.as_str()), &ctx.workspace) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
    if !search_dir.exists() {
        return err_text(format!("not found: {}", search_dir.display()));
    }
    if !search_dir.is_dir() {
        return err_text(format!("not a directory: {}", search_dir.display()));
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    find_by_name_with_limit(&search_dir, &glob_re, ctx.max_output, || {
        Instant::now() >= deadline
    })
}

pub(super) fn find_by_name_with_limit<F>(
    search_dir: &Path,
    glob_re: &regex::Regex,
    max_output: usize,
    mut is_expired: F,
) -> Value
where
    F: FnMut() -> bool,
{
    enum FindWork {
        Dir(PathBuf),
        File(PathBuf),
    }
    let mut timed_out = false;
    let mut capped = false;
    let mut found: Vec<String> = Vec::new();
    let mut stack = vec![FindWork::Dir(search_dir.to_path_buf())];
    'walk: while let Some(item) = stack.pop() {
        let cur = match item {
            FindWork::Dir(p) => p,
            FindWork::File(p) => {
                if found.len() >= 100 {
                    capped = true;
                    break;
                }
                found.push(rel_display(&p, search_dir));
                continue;
            }
        };
        if is_expired() {
            timed_out = true;
            break;
        }
        let rd = match std::fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if cur == search_dir => {
                return err_text(format!("cannot read directory {}: {e}", cur.display()));
            }
            Err(_) => continue,
        };
        let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
        for entry in rd.flatten() {
            if is_expired() {
                timed_out = true;
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                if !should_skip_dir_name(&name) {
                    entries.push((name, entry.path(), true));
                }
            } else if glob_re.is_match(&name) {
                entries.push((name, entry.path(), false));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if timed_out {
            // 타임아웃 시 현재 디렉터리에서 이미 수집한 매칭 파일을 버리지 않고 부분 결과로 보존한다.
            for (_, p, is_dir) in entries {
                if !is_dir {
                    if found.len() >= 100 {
                        capped = true;
                        break;
                    }
                    found.push(rel_display(&p, search_dir));
                }
            }
            break 'walk;
        }
        for (_, p, is_dir) in entries.into_iter().rev() {
            if is_dir {
                stack.push(FindWork::Dir(p));
            } else {
                stack.push(FindWork::File(p));
            }
        }
    }
    if timed_out && !capped {
        // 스택에 대기 중이던 상위 디렉터리의 매칭 파일도 함께 회수한다.
        while let Some(item) = stack.pop() {
            if let FindWork::File(p) = item {
                if found.len() >= 100 {
                    capped = true;
                    break;
                }
                found.push(rel_display(&p, search_dir));
            }
        }
    }
    found.sort();
    if found.is_empty() {
        return if timed_out {
            ok_text("search time limit reached after 15s; no matches found before the limit".into())
        } else {
            ok_text("no matches".into())
        };
    }
    let mut out = format!(
        "{} match(es) under {}:\n{}",
        found.len(),
        search_dir.display(),
        found.join("\n")
    );
    if capped {
        out.push_str("\n... capped at 100");
    }
    if timed_out {
        out.push_str("\n... search time limit reached after 15s; showing partial results");
    }
    ok_text(truncate_middle(out, max_output))
}

/// 확장자 없는 파일 중 검색 대상으로 삼을 이름 (Makefile, Dockerfile, LICENSE 등).
/// 점으로 시작하는 설정 파일(.env, .bashrc 등)은 비밀이 들어 있을 수 있어 기본 검색에서 제외한다.
fn is_known_text_name(name: &str) -> bool {
    matches!(
        name,
        "Makefile"
            | "makefile"
            | "GNUmakefile"
            | "Dockerfile"
            | "Containerfile"
            | "Justfile"
            | "Procfile"
            | "PKGBUILD"
            | "LICENSE"
            | "COPYING"
            | "README"
            | "CHANGELOG"
            | "AUTHORS"
            | "NOTICE"
            | "CODEOWNERS"
            | ".gitignore"
            | ".gitattributes"
            | ".editorconfig"
            | ".dockerignore"
    )
}

/// 기본 검색 대상 여부: 알려진 텍스트 확장자이거나 알려진 확장자 없는 파일 이름.
fn is_searchable_text_file(p: &Path) -> bool {
    if is_searchable_text_ext(p) {
        return true;
    }
    p.extension().is_none()
        && p.file_name()
            .and_then(|n| n.to_str())
            .map(is_known_text_name)
            .unwrap_or(false)
}

/// 앞 4KB 에 NUL 바이트가 없으면 텍스트로 본다. (UTF-16 BOM 은 텍스트로 인정)
fn looks_like_text(p: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(p) else {
        return false;
    };
    let mut buf = [0u8; 4096];
    let n = f.read(&mut buf).unwrap_or(0);
    let head = &buf[..n];
    head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) || !head.contains(&0)
}

const GREP_MAX_HITS: usize = 150;
const GREP_MAX_FILES: usize = 500;

#[derive(Default)]
pub(super) struct GrepState {
    out: Vec<String>,
    bytes: usize,
    hits: usize,
    files: usize,
    /// 출력에 실제로 기록된 일치 건수/파일 수 (st.full 시 헤더와 일치시키기 위해 사용)
    shown_hits: usize,
    shown_files: usize,
    skipped_large: usize,
    /// 150 개를 넘는 일치가 더 있었는지
    capped: bool,
    /// files_only 모드에서 매칭 파일이 상한(500)에 도달했는지
    files_capped: bool,
    /// 출력 크기 상한에 도달했는지
    full: bool,
    /// 15초 검색 제한에 도달했는지
    pub(super) timed_out: bool,
    /// 출력에 실제로 기록된 마지막 일치 위치 (rel_path, 1-based line)
    last_cursor: Option<(String, usize)>,
    /// 0건 타임아웃 또는 스캔 진행 중 재개 지점을 알리기 위한 마지막 스캔 위치 (rel_path, 1-based line)
    pub(super) last_scanned_pos: Option<(String, usize)>,
}

pub(super) fn parse_grep_cursor(raw: &str) -> Result<(String, usize), String> {
    let (path_part, line_part) = raw
        .rsplit_once(':')
        .ok_or_else(|| "invalid cursor format (expected rel_path:line)".to_string())?;
    if path_part.starts_with('/') {
        return Err("invalid cursor path".to_string());
    }
    let clean_path = path_part.trim_start_matches("./");
    if clean_path.is_empty()
        || clean_path.starts_with('/')
        || clean_path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("invalid cursor path".to_string());
    }
    let line: usize = line_part
        .trim()
        .parse()
        .map_err(|_| "invalid cursor line number".to_string())?;
    Ok((clean_path.to_string(), line))
}

impl GrepState {
    fn push(&mut self, line: String, max_output: usize) -> bool {
        if self.full {
            return false;
        }
        if self.bytes + line.len() + 1 > max_output && !self.out.is_empty() {
            self.full = true;
            return false;
        }
        self.bytes += line.len() + 1;
        self.out.push(line);
        true
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn grep_one_file(
    fp: &Path,
    base: &Path,
    re: &regex::Regex,
    context: usize,
    max_output: usize,
    deadline: Instant,
    after_line: Option<usize>,
    st: &mut GrepState,
) {
    let rel = rel_display(fp, base);
    st.last_scanned_pos = Some((rel.clone(), 0));

    let Ok(meta) = std::fs::metadata(fp) else {
        return;
    };
    if meta.len() > 10 * 1024 * 1024 {
        st.skipped_large += 1;
        return;
    }
    let Ok(raw) = std::fs::read(fp) else { return };
    let (text, _) = decode_bytes(&raw);
    let lines: Vec<&str> = text.lines().collect();

    let mut matches: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if let Some(after) = after_line
            && idx < after
        {
            continue;
        }
        if Instant::now() >= deadline {
            st.timed_out = true;
            st.last_scanned_pos = Some((rel.clone(), idx));
            break;
        }
        if re.is_match(line) {
            if st.hits + matches.len() >= GREP_MAX_HITS {
                st.capped = true;
                break;
            }
            matches.push(idx);
        }
    }
    if !st.timed_out && !st.capped {
        st.last_scanned_pos = Some((rel.clone(), lines.len()));
    }
    if matches.is_empty() {
        return;
    }
    st.files += 1;
    st.hits += matches.len();

    // 일치 줄 ± context 를 겹치지 않게 합친다
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for &m in &matches {
        let a = m.saturating_sub(context);
        let b = (m + context).min(lines.len() - 1);
        match ranges.last_mut() {
            Some(last) if a <= last.1 + 1 => last.1 = last.1.max(b),
            _ => ranges.push((a, b)),
        }
    }
    let mut file_shown = 0usize;
    for (a, b) in ranges {
        let out_ckpt = st.out.len();
        let bytes_ckpt = st.bytes;
        let mut range_hits = 0usize;
        if context > 0 && !st.out.is_empty() && !st.push("--".into(), max_output) {
            break;
        }
        for (j, line) in lines.iter().enumerate().take(b + 1).skip(a) {
            let is_hit = matches.binary_search(&j).is_ok();
            let sep = if is_hit { ':' } else { '-' };
            let shown: String = line.trim().chars().take(240).collect();
            if !st.push(format!("{rel}{sep}{}{sep} {shown}", j + 1), max_output) {
                break;
            }
            if is_hit {
                range_hits += 1;
                file_shown += 1;
                st.last_cursor = Some((rel.clone(), j + 1));
            }
        }
        if st.full {
            if range_hits == 0 {
                st.out.truncate(out_ckpt);
                st.bytes = bytes_ckpt;
            }
            break;
        }
    }
    if st.full && st.shown_hits == 0 && file_shown == 0 {
        // 선행 컨텍스트만으로 출력 상한에 도달한 경우 첫 히트 줄은 컨텍스트 없이 반드시 반환한다.
        let m = matches[0];
        let shown: String = lines[m].trim().chars().take(240).collect();
        st.full = false;
        if st.push(format!("{rel}:{}: {shown}", m + 1), max_output) {
            file_shown = 1;
            st.last_cursor = Some((rel.clone(), m + 1));
        }
        st.full = true;
    }
    if file_shown > 0 {
        st.shown_files += 1;
        st.shown_hits += file_shown;
    }
}

/// files_only 모드: 파일 하나의 매칭 줄 수만 센다 (파일당 줄 수 상한 없음).
fn grep_count_file(
    fp: &Path,
    base: &Path,
    re: &regex::Regex,
    deadline: Instant,
    st: &mut GrepState,
) -> usize {
    let rel = rel_display(fp, base);
    st.last_scanned_pos = Some((rel.clone(), 0));
    let Ok(meta) = std::fs::metadata(fp) else {
        return 0;
    };
    if meta.len() > 10 * 1024 * 1024 {
        st.skipped_large += 1;
        return 0;
    }
    let Ok(raw) = std::fs::read(fp) else {
        return 0;
    };
    let (text, _) = decode_bytes(&raw);
    let mut count = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if Instant::now() >= deadline {
            st.timed_out = true;
            st.last_scanned_pos = Some((rel.clone(), idx));
            break;
        }
        if re.is_match(line) {
            count += 1;
        }
    }
    if !st.timed_out {
        st.last_scanned_pos = Some((rel.clone(), text.lines().count()));
    }
    count
}

fn grep_record_file_count(
    fp: &Path,
    base: &Path,
    re: &regex::Regex,
    max_output: usize,
    deadline: Instant,
    st: &mut GrepState,
) {
    let count = grep_count_file(fp, base, re, deadline, st);
    if count == 0 {
        return;
    }
    let rel = rel_display(fp, base);
    st.hits += count;
    st.files += 1;
    if st.push(format!("{rel} ({count} hit(s))"), max_output) {
        st.shown_hits += count;
        st.shown_files += 1;
    }
    if st.files >= GREP_MAX_FILES {
        st.files_capped = true;
    }
}

pub(super) fn tool_grep_search_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let query = args
        .get("query")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let path = args
        .get("search_dir")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (
        tool_grep_search(args, ctx),
        AuditMeta {
            query,
            path,
            ..AuditMeta::default()
        },
    )
}

pub(super) fn tool_grep_search(args: &Value, ctx: &ToolCtx) -> Value {
    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
    if query.is_empty() {
        return err_text("query is empty".into());
    }
    let search_dir = match checked_workspace_path(
        args.get("search_dir").and_then(|v| v.as_str()),
        &ctx.workspace,
    ) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    let case_sens = args
        .get("case_sensitive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_regex = args
        .get("is_regex")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let files_only = args
        .get("files_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let context = if files_only {
        0
    } else {
        match opt_u64(args, "context", "") {
            Ok(v) => v.unwrap_or(0).min(5) as usize,
            Err(e) => return err_text(e),
        }
    };
    // include: "*.rs,Cargo.*" 처럼 쉼표/공백으로 구분한 파일 이름 글롭 (루프 밖에서 1회 컴파일)
    let include_tokens: Vec<&str> = args
        .get("include")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let mut include_res = Vec::with_capacity(include_tokens.len());
    for tok in include_tokens {
        let Some(re) = compile_glob_ci(tok) else {
            return err_text(format!("invalid include glob: {tok}"));
        };
        include_res.push(re);
    }
    let matches_include = |name: &str| include_res.iter().any(|glob| glob.is_match(name));

    let pat_str = if is_regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    let re = match RegexBuilder::new(&pat_str)
        .case_insensitive(!case_sens)
        .build()
    {
        Ok(r) => r,
        Err(e) => return err_text(format!("bad regex: {e}")),
    };

    let base = if search_dir.is_file() {
        search_dir.parent().unwrap_or(&ctx.workspace).to_path_buf()
    } else if search_dir.is_dir() {
        search_dir.clone()
    } else {
        return err_text(format!("not found: {}", search_dir.display()));
    };

    let cursor_requested = args
        .get("cursor")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if files_only && cursor_requested {
        return err_text("cursor cannot be combined with files_only".into());
    }
    let cursor = if files_only {
        None
    } else {
        match args
            .get("cursor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            Some(raw) => match parse_grep_cursor(raw) {
                Ok(c) => Some(c),
                Err(e) => return err_text(e),
            },
            None => None,
        }
    };

    let deadline = Instant::now() + Duration::from_secs(15);
    let mut st = GrepState::default();
    if search_dir.is_file() {
        let rel = rel_display(&search_dir, &base);
        let after_line = match &cursor {
            Some((cp, cl)) if cp == &rel => Some(*cl),
            Some(_) | None => None,
        };
        let should_scan = cursor.as_ref().map(|(cp, _)| cp == &rel).unwrap_or(true);
        // 단일 파일의 base는 부모이므로 rel은 디렉터리 탐색 때와 같은 파일 이름이다.
        if should_scan
            && (include_res.is_empty() || matches_include(&rel))
            && looks_like_text(&search_dir)
        {
            if files_only {
                grep_record_file_count(&search_dir, &base, &re, ctx.max_output, deadline, &mut st);
            } else {
                grep_one_file(
                    &search_dir,
                    &base,
                    &re,
                    context,
                    ctx.max_output,
                    deadline,
                    after_line,
                    &mut st,
                );
            }
        }
    } else {
        let wanted = |p: &Path, name: &str| -> bool {
            if include_res.is_empty() {
                is_searchable_text_file(p)
            } else {
                matches_include(name) && looks_like_text(p)
            }
        };
        let cursor_parts: Vec<&str> = cursor
            .as_ref()
            .map(|(p, _)| p.split('/').collect())
            .unwrap_or_default();
        let cursor_line = cursor.as_ref().map(|(_, l)| *l).unwrap_or(0);
        let mut reached_cursor = cursor.is_none();

        let mut stack = vec![search_dir.clone()];
        'walk: while let Some(cur) = stack.pop() {
            if Instant::now() >= deadline {
                st.timed_out = true;
                break;
            }
            let cur_rel = rel_display(&cur, &base);
            let cur_parts: Vec<&str> = if cur_rel.is_empty() {
                Vec::new()
            } else {
                cur_rel.split('/').collect()
            };

            if !reached_cursor && !cursor_parts.starts_with(&cur_parts) {
                reached_cursor = true;
            }
            let target_subdir: Option<&str> = if !reached_cursor {
                let rem = &cursor_parts[cur_parts.len()..];
                if rem.len() > 1 { Some(rem[0]) } else { None }
            } else {
                None
            };
            let target_file: Option<&str> = if !reached_cursor {
                let rem = &cursor_parts[cur_parts.len()..];
                if rem.len() == 1 { Some(rem[0]) } else { None }
            } else {
                None
            };
            if !reached_cursor && target_subdir.is_none() && target_file.is_none() {
                reached_cursor = true;
            }

            let Ok(rd) = std::fs::read_dir(&cur) else {
                continue;
            };
            let mut dirs: Vec<(String, PathBuf)> = Vec::new();
            let mut files: Vec<(String, PathBuf)> = Vec::new();
            for entry in rd.flatten() {
                if Instant::now() >= deadline {
                    st.timed_out = true;
                    break 'walk;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_dir() {
                    if !should_skip_dir_name(&name) && !matches!(name.as_str(), "backups" | "dist")
                    {
                        if let Some(sub) = target_subdir
                            && name.as_str() < sub
                        {
                            continue;
                        }
                        dirs.push((name, p));
                    }
                } else if ft.is_file() {
                    if target_subdir.is_some() {
                        continue;
                    }
                    if let Some(tf) = target_file
                        && name.as_str() < tf
                    {
                        continue;
                    }
                    if wanted(&p, &name) {
                        files.push((name, p));
                    }
                }
            }
            if target_subdir.is_none() {
                files.sort_by(|a, b| a.0.cmp(&b.0));
                for (fname, fp) in files {
                    if Instant::now() >= deadline {
                        st.timed_out = true;
                        break 'walk;
                    }
                    if files_only {
                        grep_record_file_count(&fp, &base, &re, ctx.max_output, deadline, &mut st);
                        if st.files_capped || st.full || st.timed_out {
                            break 'walk;
                        }
                        continue;
                    }
                    let after_line = if !reached_cursor {
                        reached_cursor = true;
                        if target_file == Some(fname.as_str()) {
                            Some(cursor_line)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    grep_one_file(
                        &fp,
                        &base,
                        &re,
                        context,
                        ctx.max_output,
                        deadline,
                        after_line,
                        &mut st,
                    );
                    if !files_only && (st.capped || st.full || st.timed_out) {
                        break 'walk;
                    }
                }
                if target_file.is_some() {
                    reached_cursor = true;
                }
            }
            dirs.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, d) in dirs.into_iter().rev() {
                stack.push(d);
            }
        }
    }
    if st.hits == 0 {
        let mut msg = if st.timed_out {
            "search time limit reached after 15s; no matches found before the limit".to_string()
        } else {
            "no matches".to_string()
        };
        if st.skipped_large > 0 {
            msg.push_str(&format!(" ({} file(s) > 10MB skipped)", st.skipped_large));
        }
        if st.timed_out
            && !files_only
            && let Some((ref p, l)) = st.last_scanned_pos
        {
            msg.push_str(&format!("\nnext_cursor: {p}:{l}"));
        }
        return ok_text(msg);
    }
    let (hdr_hits, hdr_files) = if st.full {
        (st.shown_hits, st.shown_files)
    } else {
        (st.hits, st.files)
    };
    let mut out = format!("{hdr_hits} hit(s) in {hdr_files} file(s)\n");
    out.push_str(&st.out.join("\n"));
    if files_only {
        if st.full {
            out.push_str("\n... output limit reached (narrow with search_dir/include/query)");
        }
        if st.files_capped {
            out.push_str(&format!(
                "\n... capped at {GREP_MAX_FILES} files (narrow with search_dir/include/query)"
            ));
        }
        if st.timed_out {
            out.push_str("\n... search time limit reached after 15s; showing partial results");
        }
    } else {
        if st.full {
            out.push_str("\n... output limit reached (narrow with search_dir/include/query)");
        } else if st.capped {
            out.push_str(&format!(
                "\n... capped at {GREP_MAX_HITS} hits (narrow with search_dir/include/query)"
            ));
        }
        if st.timed_out {
            out.push_str("\n... search time limit reached after 15s; showing partial results");
        }
        if st.capped || st.full {
            if let Some((ref p, l)) = st.last_cursor {
                out.push_str(&format!("\nnext_cursor: {p}:{l}"));
            }
        } else if st.timed_out {
            if let Some((ref p, l)) = st.last_scanned_pos {
                out.push_str(&format!("\nnext_cursor: {p}:{l}"));
            } else if let Some((ref p, l)) = st.last_cursor {
                out.push_str(&format!("\nnext_cursor: {p}:{l}"));
            }
        }
    }
    if st.skipped_large > 0 {
        out.push_str(&format!(
            "\n... skipped {} file(s) larger than 10MB",
            st.skipped_large
        ));
    }
    ok_text(out)
}
