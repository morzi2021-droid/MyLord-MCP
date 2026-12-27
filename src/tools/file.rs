//! 파일 조회·생성·원자적 치환(`edits[]` 지원)·디렉터리 목록 도구.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use encoding_rs::EUC_KR;
use serde_json::Value;

use super::path::{
    checked_workspace_path, decode_bytes, decode_console_bytes, floor_boundary, rel_display,
    should_skip_dir_name, truncate_middle,
};
use super::search::tool_find_by_name_audited;
use super::{ToolCtx, err_text, has_only_options, ok_text, opt_u64, opt_usize, tool_error};
use crate::audit::AuditMeta;
use crate::util::atomic_write;

/// `reader`에서 `\n` 또는 EOF까지 소비하되 `buf`에는 최대 `cap` 바이트만 저장한다.
/// 반환: `(소비한 전체 바이트 수, cap 초과로 잘렸는지 여부, 개행 포함 여부)`
fn read_line_capped<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<(usize, bool, bool)> {
    buf.clear();
    let mut total = 0usize;
    let mut truncated = false;
    let mut found_nl = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        let (take, nl) = match chunk.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (chunk.len(), false),
        };
        let keep = cap.saturating_sub(buf.len()).min(take);
        buf.extend_from_slice(&chunk[..keep]);
        if keep < take {
            truncated = true;
        }
        total += take;
        reader.consume(take);
        if nl {
            found_nl = true;
            break;
        }
    }
    Ok((total, truncated, found_nl))
}

fn view_one_file(args: &Value, ctx: &ToolCtx) -> Result<String, String> {
    use std::io::{BufReader, Read};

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
    let start_opt = opt_usize(args, "start_line", "")?.map(|n| n.max(1));
    let end_opt = opt_usize(args, "end_line", "")?;
    let tail_opt = opt_u64(args, "tail", "")?;
    let file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

    // tail=N: 파일 끝 N줄 (로그 확인용). start_line 이 있으면 무시한다.
    if start_opt.is_none()
        && let Some(n) = tail_opt
    {
        return view_tail(&path, n.clamp(1, 5000) as usize, file_len, ctx);
    }

    // 2MB 초과 파일은 전체를 메모리에 올리지 않고 스트리밍으로 필요한 줄만 읽는다.
    if file_len > 2 * 1024 * 1024 {
        let Ok(mut f) = std::fs::File::open(&path) else {
            return Err(format!("read failed: {}", path.display()));
        };
        let mut bom = [0u8; 3];
        let n = f.read(&mut bom).unwrap_or(0);
        if n >= 2 && (bom[..2] == [0xFF, 0xFE] || bom[..2] == [0xFE, 0xFF]) {
            return Err(format!(
                "file too large ({file_len} bytes) for UTF-16 decoding"
            ));
        }
        drop(f);
        let Ok(f) = std::fs::File::open(&path) else {
            return Err(format!("read failed: {}", path.display()));
        };
        let mut reader = BufReader::with_capacity(64 * 1024, f);
        let line_cap = ctx.max_output.saturating_mul(2).max(8192);
        let mut buf = Vec::with_capacity(512);
        let start = start_opt.unwrap_or(1);
        let end = end_opt.unwrap_or(usize::MAX).max(start);
        let mut total = 0usize;
        let mut last = start - 1;
        let mut body = String::new();
        let mut truncated = false;
        let mut first_line = true;
        loop {
            if total > end || truncated {
                // 필요한 범위 출력 이후에는 줄 버퍼 할당 없이 남은 줄 수만 빠르게 계산한다.
                let mut skip_buf = [0u8; 64 * 1024];
                let mut rem_newlines = 0usize;
                let mut last_byte = b'\n';
                while let Ok(k) = reader.read(&mut skip_buf) {
                    if k == 0 {
                        break;
                    }
                    rem_newlines += skip_buf[..k].iter().filter(|&&b| b == b'\n').count();
                    last_byte = skip_buf[k - 1];
                }
                total += rem_newlines + usize::from(last_byte != b'\n');
                break;
            }
            let Ok((read_n, line_truncated, _found_nl)) =
                read_line_capped(&mut reader, &mut buf, line_cap)
            else {
                break;
            };
            if read_n == 0 {
                break;
            }
            total += 1;
            let slice = if first_line && buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                &buf[3..]
            } else {
                &buf[..]
            };
            first_line = false;
            if total >= start && total <= end && !truncated {
                let line = decode_console_bytes(slice);
                let prefix = format!("{total}: ");
                if line_truncated || (body.len() + prefix.len() + line.len() > ctx.max_output) {
                    if body.is_empty() {
                        let clipped = truncate_middle(format!("{prefix}{line}"), ctx.max_output);
                        body.push_str(&clipped);
                        last = total;
                    }
                    truncated = true;
                } else {
                    body.push_str(&prefix);
                    body.push_str(&line);
                    last = total;
                }
            }
        }
        if total == 0 {
            return Ok(format!("# {} (empty file)", path.display()));
        }
        if start > total {
            return Err(format!("start_line {start} > total lines {total}"));
        }
        if !body.ends_with('\n') {
            body.push('\n');
        }
        let mut out = format!(
            "# {} lines {}-{}/{}\n{}",
            path.display(),
            start,
            last,
            total,
            body
        );
        if truncated {
            if last < total {
                out.push_str(&format!(
                    "... truncated at {} bytes; continue with start_line={}\n",
                    ctx.max_output,
                    last + 1
                ));
            } else {
                out.push_str(&format!(
                    "... truncated at {} bytes (end of file reached)\n",
                    ctx.max_output
                ));
            }
        }
        return Ok(out);
    }

    let raw = std::fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
    let (text, enc) = decode_bytes(&raw);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let total = lines.len();
    if total == 0 {
        return Ok(format!("# {} (empty file)", path.display()));
    }
    let start = start_opt.unwrap_or(1);
    let end = end_opt.map(|v| v.min(total)).unwrap_or(total);
    if start > total {
        return Err(format!("start_line {start} > total lines {total}"));
    }
    let end = end.max(start).min(total);
    let mut body = String::new();
    let mut last = start - 1;
    let mut truncated = false;
    for (idx, line) in lines[(start - 1)..end].iter().enumerate() {
        let formatted = format!("{}: {}", start + idx, line);
        if body.len() + formatted.len() > ctx.max_output {
            if body.is_empty() {
                body.push_str(&truncate_middle(formatted, ctx.max_output));
                last = start + idx;
            }
            truncated = true;
            break;
        }
        body.push_str(&formatted);
        last = start + idx;
    }
    if !body.ends_with('\n') {
        body.push('\n');
    }
    let enc_note = if enc == "utf-8" {
        String::new()
    } else {
        format!(" [{enc}]")
    };
    let mut out = format!(
        "# {} lines {}-{}/{}{}\n{}",
        path.display(),
        start,
        last,
        total,
        enc_note,
        body
    );
    if truncated {
        if last < total {
            out.push_str(&format!(
                "... truncated at {} bytes; continue with start_line={}\n",
                ctx.max_output,
                last + 1
            ));
        } else {
            out.push_str(&format!(
                "... truncated at {} bytes (end of file reached)\n",
                ctx.max_output
            ));
        }
    }
    Ok(out)
}

/// 2MB 초과 파일의 끝 n줄을 읽는다. 반환: (첫 줄 번호, 줄 목록, 전체 줄 수, 창 상한 도달 여부)
/// file_len 시점의 내용만 대상으로 하므로, 읽는 도중 로그가 늘어나도 줄 번호가 어긋나지 않는다.
fn tail_lines_large(
    path: &Path,
    n: usize,
    file_len: u64,
) -> Result<(usize, Vec<String>, usize, bool), String> {
    use std::io::{Read, Seek, SeekFrom};

    const MAX_TAIL_WINDOW: u64 = 16 * 1024 * 1024;
    let io_err = |e: std::io::Error| format!("read failed: {e}");
    let mut f = std::fs::File::open(path).map_err(io_err)?;
    let mut bom = [0u8; 2];
    let got = f.read(&mut bom).unwrap_or(0);
    if got == 2 && (bom == [0xFF, 0xFE] || bom == [0xFE, 0xFF]) {
        return Err(format!(
            "file too large ({file_len} bytes) for UTF-16 decoding"
        ));
    }
    f.seek(SeekFrom::Start(0)).map_err(io_err)?;

    // 전체 줄 수 — 스트리밍으로 센다
    let mut newlines = 0usize;
    let mut last_byte = b'\n';
    let mut seen = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];
    while seen < file_len {
        let k = f.read(&mut chunk).map_err(io_err)?;
        if k == 0 {
            break;
        }
        let take = (file_len - seen).min(k as u64) as usize;
        newlines += chunk[..take].iter().filter(|&&b| b == b'\n').count();
        last_byte = chunk[take - 1];
        seen += take as u64;
    }
    let total = newlines + usize::from(last_byte != b'\n');

    // 끝에서부터 읽는 창을 넓혀 가며 n줄 + 잘린 첫 줄 하나를 확보한다 (최대 16 MiB)
    let mut window = (64 * 1024u64).max(n as u64 * 256).min(MAX_TAIL_WINDOW);
    let mut window_capped = false;
    loop {
        let w = window.min(file_len).min(MAX_TAIL_WINDOW);
        f.seek(SeekFrom::Start(file_len - w)).map_err(io_err)?;
        let mut buf = vec![0u8; w as usize];
        f.read_exact(&mut buf).map_err(io_err)?;
        let nl = buf.iter().filter(|&&b| b == b'\n').count();
        if w < file_len && nl <= n {
            if w >= MAX_TAIL_WINDOW {
                window_capped = true;
            } else {
                window = window.saturating_mul(4).min(MAX_TAIL_WINDOW);
                continue;
            }
        }
        let body: &[u8] = if w < file_len && !window_capped {
            // 창이 줄 중간에서 시작했으므로 잘린 첫 줄은 버린다
            let cut = buf
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| i + 1)
                .unwrap_or(0);
            &buf[cut..]
        } else if w < file_len && window_capped {
            buf.iter()
                .position(|&b| b == b'\n')
                .filter(|&i| i + 1 < buf.len())
                .map(|i| &buf[i + 1..])
                .unwrap_or(&buf)
        } else {
            buf.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(&buf)
        };
        let text = decode_console_bytes(body);
        let all: Vec<&str> = text.split_inclusive('\n').collect();
        let from = all.len().saturating_sub(n);
        let lines: Vec<String> = all[from..].iter().map(|s| s.to_string()).collect();
        let first_no = total.saturating_sub(lines.len()) + 1;
        return Ok((first_no, lines, total, window_capped));
    }
}

/// view_file tail=N — 파일 끝 N줄. 크기 상한을 넘으면 오래된 줄부터 버려 최신 줄을 보존한다.
fn view_tail(path: &Path, n: usize, file_len: u64, ctx: &ToolCtx) -> Result<String, String> {
    let (first_no, lines, total, enc_note, window_capped) = if file_len <= 2 * 1024 * 1024 {
        let raw = std::fs::read(path).map_err(|e| format!("read failed: {e}"))?;
        let (text, enc) = decode_bytes(&raw);
        let all: Vec<&str> = text.split_inclusive('\n').collect();
        let total = all.len();
        let from = total.saturating_sub(n);
        let note = if enc == "utf-8" {
            String::new()
        } else {
            format!(" [{enc}]")
        };
        let lines: Vec<String> = all[from..].iter().map(|s| s.to_string()).collect();
        (from + 1, lines, total, note, false)
    } else {
        let (first_no, lines, total, capped) = tail_lines_large(path, n, file_len)?;
        (first_no, lines, total, String::new(), capped)
    };
    if lines.is_empty() {
        return Ok(format!("# {} (empty file)", path.display()));
    }

    // 뒤(최신)에서부터 max_output 한도까지만 담는다
    let mut size = 0usize;
    let mut keep = 0usize;
    for (i, l) in lines.iter().enumerate().rev() {
        let cost = (first_no + i).to_string().len() + 2 + l.len() + usize::from(!l.ends_with('\n'));
        if size + cost > ctx.max_output && keep > 0 {
            break;
        }
        size += cost;
        keep += 1;
    }
    let skip = lines.len() - keep;
    let mut body = String::new();
    for (i, l) in lines.iter().enumerate().skip(skip) {
        let formatted = format!("{}: {}", first_no + i, l);
        if keep == 1 && formatted.len() > ctx.max_output {
            body.push_str(&truncate_middle(formatted, ctx.max_output));
        } else {
            body.push_str(&formatted);
        }
        if !body.ends_with('\n') {
            body.push('\n');
        }
    }
    let mut out = format!(
        "# {} lines {}-{}/{} (tail){}\n",
        path.display(),
        first_no + skip,
        first_no + lines.len() - 1,
        total,
        enc_note
    );
    if window_capped {
        out.push_str("... tail scan window capped at 16 MiB (showing trailing portion)\n");
    }
    if skip > 0 {
        out.push_str(&format!(
            "... {skip} older line(s) omitted (size limit {} bytes)\n",
            ctx.max_output
        ));
    }
    out.push_str(&body);
    Ok(out)
}

const MAX_VIEW_FILES: usize = 16;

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

pub(super) fn tool_view_file(args: &Value, ctx: &ToolCtx) -> Value {
    let has_file_path = args.get("file_path").is_some_and(|v| !v.is_null());
    let has_files = args.get("files").is_some_and(|v| !v.is_null());
    if has_file_path && has_files {
        return err_text("file_path and files cannot be combined".into());
    }
    if !has_file_path && !has_files {
        return err_text("file_path or files is required".into());
    }
    if !has_files {
        return match view_one_file(args, ctx) {
            Ok(s) => ok_text(s),
            Err(e) => err_text(e),
        };
    }
    if ["start_line", "end_line", "tail"]
        .iter()
        .any(|k| args.get(*k).is_some_and(|v| !v.is_null()))
    {
        return err_text(
            "start_line/end_line/tail cannot be combined with files; set them per entry".into(),
        );
    }
    let Some(arr) = args.get("files").and_then(|v| v.as_array()) else {
        return err_text("files must be an array".into());
    };
    if arr.is_empty() {
        return err_text("files is empty".into());
    }
    if arr.len() > MAX_VIEW_FILES {
        return err_text(format!(
            "files supports at most {MAX_VIEW_FILES} entries (got {})",
            arr.len()
        ));
    }
    for item in arr {
        if !item.is_object() {
            return err_text("files entries must be objects".into());
        }
        let Some(fp) = item.get("file_path").and_then(|v| v.as_str()) else {
            return err_text("each files entry requires a string file_path".into());
        };
        if fp.trim().is_empty() {
            return err_text("each files entry requires a non-empty file_path".into());
        }
    }
    let mut sections: Vec<String> = Vec::with_capacity(arr.len());
    let mut ok_count = 0usize;
    for item in arr {
        let fp = item.get("file_path").and_then(|v| v.as_str()).unwrap_or("");
        match view_one_file(item, ctx) {
            Ok(text) => {
                ok_count += 1;
                sections.push(text.trim_end().to_string());
            }
            Err(e) => sections.push(format!("# {fp} [error]\n{e}")),
        }
    }
    let out = join_budgeted_sections(sections, ctx.max_output);
    let out = if out.len() > ctx.max_output {
        truncate_middle(out, ctx.max_output)
    } else {
        out
    };
    if ok_count > 0 {
        ok_text(out)
    } else {
        err_text(out)
    }
}

pub(super) fn tool_view_file_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let path_arg = if let Some(p) = args.get("file_path").and_then(|v| v.as_str()) {
        Some(p.to_string())
    } else if let Some(arr) = args.get("files").and_then(|v| v.as_array()) {
        let joined = arr
            .iter()
            .filter_map(|it| it.get("file_path").and_then(|v| v.as_str()))
            .collect::<Vec<_>>()
            .join(",");
        if joined.is_empty() {
            None
        } else {
            Some(joined)
        }
    } else {
        None
    };
    let val = tool_view_file(args, ctx);
    (
        val,
        AuditMeta {
            path: path_arg,
            ..AuditMeta::default()
        },
    )
}

pub(super) fn tool_write_file_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let path_arg = args
        .get("file_path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let content_len = args
        .get("content")
        .and_then(|v| v.as_str())
        .map(|s| s.len());
    let old_bytes = path_arg
        .as_deref()
        .and_then(|p| checked_workspace_path(Some(p), &ctx.workspace).ok())
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len() as usize);
    let val = tool_write_file(args, ctx);
    let ok = val.get("isError").is_none();
    (
        val,
        AuditMeta {
            path: path_arg,
            old_bytes: if ok { old_bytes } else { None },
            new_bytes: if ok { content_len } else { None },
            ..AuditMeta::default()
        },
    )
}

pub(super) fn tool_write_file(args: &Value, ctx: &ToolCtx) -> Value {
    let path = match checked_workspace_path(
        args.get("file_path").and_then(|v| v.as_str()),
        &ctx.workspace,
    ) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    let Some(content) = args.get("content").and_then(Value::as_str) else {
        return err_text("content must be a string".into());
    };
    let overwrite = match args.get("overwrite") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return err_text("overwrite must be a boolean".into()),
    };

    if path.is_dir() {
        return err_text(format!("is a directory: {}", path.display()));
    }
    if path.exists() && !overwrite {
        return err_text(format!(
            "already exists (set overwrite=true): {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        return err_text(format!("cannot create parent dir: {e}"));
    }
    if let Err(e) = atomic_write(&path, content.as_bytes()) {
        return err_text(format!("write aborted; original file preserved: {e}"));
    }
    ok_text(format!(
        "wrote {} ({} bytes)",
        path.display(),
        content.len()
    ))
}

struct ReplaceEdit {
    target: String,
    repl: String,
    start_line: Option<usize>,
    end_line: Option<usize>,
    allow_multiple: bool,
}

/// 원본 줄바꿈(혼합 CRLF/LF/단독 CR)을 보존하면서 `target`과 일치하는 바이트 범위를 찾는다.
/// target 안의 `\r\n`/`\n`은 haystack의 `\r\n` 또는 `\n`과 동등하게 매칭한다.
fn find_nl_insensitive_matches(haystack: &str, target: &str) -> Vec<(usize, usize)> {
    let h = haystack.as_bytes();
    let t_norm = target.replace("\r\n", "\n");
    let t = t_norm.as_bytes();
    if t.is_empty() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    let mut hi = 0usize;
    while hi < h.len() {
        let mut cur_h = hi;
        let mut cur_t = 0usize;
        let mut ok = true;
        while cur_t < t.len() {
            if cur_h >= h.len() {
                ok = false;
                break;
            }
            if t[cur_t] == b'\n' {
                if cur_h + 1 < h.len() && h[cur_h] == b'\r' && h[cur_h + 1] == b'\n' {
                    cur_h += 2;
                    cur_t += 1;
                } else if h[cur_h] == b'\n' {
                    cur_h += 1;
                    cur_t += 1;
                } else {
                    ok = false;
                    break;
                }
            } else if h[cur_h] == t[cur_t] {
                cur_h += 1;
                cur_t += 1;
            } else {
                ok = false;
                break;
            }
        }
        if ok && cur_t == t.len() {
            matches.push((hi, cur_h));
            hi = cur_h;
        } else {
            let step = haystack[hi..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            hi += step;
        }
    }
    matches
}

fn detect_file_prefers_crlf(text: &str) -> bool {
    let mut crlf = 0usize;
    let mut total_lf = 0usize;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            total_lf += 1;
            if i > 0 && bytes[i - 1] == b'\r' {
                crlf += 1;
            }
        }
    }
    crlf > 0 && crlf * 2 >= total_lf
}

fn adapt_repl_newlines(repl: &str, matched: &str, target: &str, fallback_crlf: bool) -> String {
    let repl_norm = repl.replace("\r\n", "\n");
    let use_crlf = if matched.contains("\r\n") {
        true
    } else if matched.contains('\n') {
        false
    } else if target.contains("\r\n") {
        true
    } else {
        fallback_crlf
    };
    if use_crlf {
        repl_norm.replace('\n', "\r\n")
    } else {
        repl_norm
    }
}

fn line_number_at(text: &str, byte_offset: usize) -> usize {
    let clamped = floor_boundary(text, byte_offset);
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn format_line_numbers(lines: &[usize], total: usize) -> String {
    let shown: Vec<String> = lines.iter().take(10).map(|n| n.to_string()).collect();
    let mut out = shown.join(", ");
    let actual_total = total.max(shown.len());
    if actual_total > shown.len() {
        out.push_str(&format!(", ... (+{} more)", actual_total - shown.len()));
    }
    out
}

fn clip_line_utf8(line: &str, max_bytes: usize) -> String {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.len() <= max_bytes {
        return line.to_string();
    }
    let end = floor_boundary(line, max_bytes);
    format!("{}...", &line[..end])
}

fn normalized_for_hint(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

const HINT_MAX_SCAN_BYTES: usize = 2 * 1024 * 1024;
const HINT_MAX_SCAN_LINES: usize = 20_000;
const HINT_MAX_LINE_BYTES: usize = 512;

fn whitespace_match_hint(text: &str, target: &str) -> Option<String> {
    let target_lines: Vec<&str> = target.lines().map(str::trim).collect();
    let first_pos = target_lines.iter().position(|l| !l.is_empty())?;
    let mut hay_lines: Vec<&str> = Vec::new();
    let mut scanned_bytes = 0usize;
    for line in text.split_inclusive('\n') {
        if hay_lines.len() >= HINT_MAX_SCAN_LINES || scanned_bytes >= HINT_MAX_SCAN_BYTES {
            break;
        }
        scanned_bytes = scanned_bytes.saturating_add(line.len());
        hay_lines.push(line);
    }
    if hay_lines.is_empty() {
        return None;
    }
    let mut hits: Vec<(usize, usize)> = Vec::new(); // (first 1-based line, start index 0-based)
    let mut fi = 0usize;
    while fi < hay_lines.len() && hits.len() < 3 {
        if hay_lines[fi].trim() == target_lines[first_pos] {
            let start = fi.saturating_sub(first_pos);
            if fi >= first_pos && start + target_lines.len() <= hay_lines.len() {
                let all_match =
                    (0..target_lines.len()).all(|k| hay_lines[start + k].trim() == target_lines[k]);
                if all_match {
                    hits.push((start + 1, start));
                    fi = start + target_lines.len();
                    continue;
                }
            }
        }
        fi += 1;
    }
    if hits.is_empty() {
        return None;
    }
    let mut snippet_lines = Vec::new();
    for k in 0..target_lines.len().min(3) {
        let idx = hits[0].1 + k;
        if idx >= hay_lines.len() {
            break;
        }
        snippet_lines.push(format!(
            "{}: {}",
            idx + 1,
            clip_line_utf8(hay_lines[idx], 120)
        ));
    }
    let snippet = truncate_middle(snippet_lines.join("\n"), 400);
    let line_list = hits.iter().map(|(ln, _)| *ln).collect::<Vec<_>>();
    Some(format!(
        "\nhint: no exact match, but whitespace/indentation differs at line(s) {}; first location near line {}:\n{}",
        format_line_numbers(&line_list, line_list.len()),
        hits[0].0,
        snippet
    ))
}

fn line_similarity_with_len(a: &str, a_len: usize, b: &str, b_len: usize) -> f64 {
    if a_len == 0 || b_len == 0 {
        return 0.0;
    }
    if a == b {
        return 1.0;
    }
    let max_chars = a_len.max(b_len);
    let min_chars = a_len.min(b_len);
    let common_prefix = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
    let common_suffix = a
        .chars()
        .rev()
        .zip(b.chars().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let affix = common_prefix.saturating_add(common_suffix).min(min_chars);
    let max_len = max_chars as f64;
    let mut score = affix as f64 / max_len;
    // 짧은 1~4자 줄("}", ";", "=")이 contains 로 오탐되지 않도록 최소 길이와 길이 비율을 요구한다.
    if min_chars >= 5
        && min_chars.saturating_mul(2) >= max_chars
        && (a.contains(b) || b.contains(a))
    {
        score = score.max(0.6 + 0.4 * (min_chars as f64 / max_len));
    }
    score
}

fn nearest_line_hint(text: &str, target: &str) -> Option<String> {
    let target_first = target.lines().map(str::trim).find(|l| !l.is_empty())?;
    let target_capped = &target_first[..floor_boundary(target_first, HINT_MAX_LINE_BYTES)];
    let needle = normalized_for_hint(target_capped);
    let needle_len = needle.chars().count();
    if needle_len == 0 {
        return None;
    }
    let mut best: Option<(usize, f64)> = None;
    let mut scanned_bytes = 0usize;
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        if idx >= HINT_MAX_SCAN_LINES || scanned_bytes >= HINT_MAX_SCAN_BYTES {
            break;
        }
        scanned_bytes = scanned_bytes.saturating_add(line.len());
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let capped = &trimmed[..floor_boundary(trimmed, HINT_MAX_LINE_BYTES)];
        let norm = normalized_for_hint(capped);
        let norm_len = norm.chars().count();
        if norm_len == 0 {
            continue;
        }
        let score = line_similarity_with_len(&needle, needle_len, &norm, norm_len);
        if best.is_none_or(|(_, bs)| score > bs) {
            best = Some((idx, score));
        }
    }
    let (best_idx, score) = best?;
    if score < 0.55 {
        return None;
    }
    let start = best_idx.saturating_sub(2);
    let mut snippet_lines = Vec::new();
    for (idx, line) in text
        .split_inclusive('\n')
        .enumerate()
        .skip(start)
        .take(best_idx + 3 - start)
    {
        snippet_lines.push(format!("{}: {}", idx + 1, clip_line_utf8(line, 120)));
    }
    let snippet = truncate_middle(snippet_lines.join("\n"), 400);
    Some(format!(
        "\nhint: closest line differs near line {}:\n{}",
        best_idx + 1,
        snippet
    ))
}

fn enc_bom_len(enc: &str) -> usize {
    match enc {
        "utf-8-bom" => 3,
        "utf-16le" | "utf-16be" => 2,
        _ => 0,
    }
}

fn encoded_len_for_enc(s: &str, enc: &str) -> usize {
    match enc {
        "utf-16le" | "utf-16be" => s.encode_utf16().count().saturating_mul(2),
        "cp949" => s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum(),
        _ => s.len(),
    }
}

fn apply_one_edit(
    text: &str,
    edit: &ReplaceEdit,
    label: &str,
    enc: &str,
    max_out_bytes: Option<usize>,
) -> Result<(String, usize), String> {
    if edit.target.is_empty() {
        return Err(format!("{label}target_content is empty"));
    }
    let has_range = edit.start_line.is_some() || edit.end_line.is_some();
    let (scope_start, scope_end, scope_desc, scope_range) = if has_range {
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let total = lines.len();
        if total == 0 {
            return Err(format!("{label}empty file"));
        }
        let s = edit.start_line.unwrap_or(1).max(1);
        if s > total {
            return Err(format!("{label}start_line {s} > total lines {total}"));
        }
        let e = edit.end_line.unwrap_or(total).min(total);
        if s > e {
            return Err(format!(
                "{label}bad line range {s}-{e} (file has {total} lines)"
            ));
        }
        let start_byte: usize = lines[..(s - 1)].iter().map(|l| l.len()).sum();
        let end_byte: usize = lines[..e].iter().map(|l| l.len()).sum();
        (
            start_byte,
            end_byte,
            format!(" in lines {s}-{e}"),
            format!("lines {s}-{e}"),
        )
    } else {
        (0, text.len(), String::new(), String::new())
    };

    let scope = &text[scope_start..scope_end];
    let matches = find_nl_insensitive_matches(scope, &edit.target);
    let count = matches.len();
    if count == 0 {
        let mut msg = format!("{label}target_content not found{scope_desc}");
        let mut hint_added = false;
        if has_range {
            let full_matches = find_nl_insensitive_matches(text, &edit.target);
            if !full_matches.is_empty() {
                let lines: Vec<usize> = full_matches
                    .iter()
                    .take(10)
                    .map(|(s, _)| line_number_at(text, *s))
                    .collect();
                msg.push_str(&format!(
                    "\nhint: exact match found in full file (outside or crossing {scope_range}) at line(s) {}",
                    format_line_numbers(&lines, full_matches.len())
                ));
                hint_added = true;
            }
        }
        if !hint_added && let Some(h) = whitespace_match_hint(text, &edit.target) {
            msg.push_str(&h);
            hint_added = true;
        }
        if !hint_added && let Some(h) = nearest_line_hint(text, &edit.target) {
            msg.push_str(&h);
        }
        return Err(msg);
    }
    if count > 1 && !edit.allow_multiple {
        let lines: Vec<usize> = matches
            .iter()
            .take(10)
            .map(|(m_start, _)| line_number_at(text, scope_start + *m_start))
            .collect();
        return Err(format!(
            "{label}target_content matches {count} times{scope_desc} (at lines {}); narrow the range or set allow_multiple",
            format_line_numbers(&lines, count)
        ));
    }

    let apply_count = if edit.allow_multiple { count } else { 1 };
    let init_cap = max_out_bytes.map_or(text.len(), |max| text.len().min(max));
    let mut out = String::with_capacity(init_cap);
    let mut est_out_bytes =
        max_out_bytes.map(|_| enc_bom_len(enc).saturating_add(encoded_len_for_enc(text, enc)));
    out.push_str(&text[..scope_start]);
    let mut cursor = 0usize;
    let file_prefers_crlf = detect_file_prefers_crlf(text);
    for &(m_start, m_end) in matches.iter().take(apply_count) {
        let matched = &scope[m_start..m_end];
        out.push_str(&scope[cursor..m_start]);
        let after = &text[scope_start + m_end..];
        let fallback_crlf = if after.starts_with("\r\n") {
            true
        } else if after.starts_with('\n') {
            false
        } else {
            file_prefers_crlf
        };
        let adapted = adapt_repl_newlines(&edit.repl, matched, &edit.target, fallback_crlf);
        if let (Some(max), Some(est)) = (max_out_bytes, est_out_bytes.as_mut()) {
            let old_len = encoded_len_for_enc(matched, enc);
            let new_len = encoded_len_for_enc(&adapted, enc);
            let next = est.saturating_sub(old_len).checked_add(new_len);
            match next {
                Some(v) if v <= max => *est = v,
                _ => {
                    return Err(format!(
                        "{label}replacement output size exceeds limit of {max} bytes"
                    ));
                }
            }
        }
        out.push_str(&adapted);
        cursor = m_end;
    }
    out.push_str(&scope[cursor..]);
    out.push_str(&text[scope_end..]);
    Ok((out, apply_count))
}

fn parse_replace_edit(obj: &Value, idx_label: &str) -> Result<ReplaceEdit, String> {
    let target = obj
        .get("target_content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{idx_label}target_content is required"))?
        .to_string();
    let repl = obj
        .get("replacement_content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{idx_label}replacement_content is required"))?
        .to_string();
    let start_line = opt_usize(obj, "start_line", idx_label)?;
    let end_line = opt_usize(obj, "end_line", idx_label)?;
    let allow_multiple = obj
        .get("allow_multiple")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(ReplaceEdit {
        target,
        repl,
        start_line,
        end_line,
        allow_multiple,
    })
}

fn encode_with_source_enc(text: &str, enc: &str) -> Result<Vec<u8>, String> {
    match enc {
        "cp949" => {
            let (cow, _, had_unmappable) = EUC_KR.encode(text);
            if had_unmappable {
                return Err(
                    "replacement aborted: content contains characters not representable in CP949/EUC-KR (original file preserved)".into(),
                );
            }
            Ok(cow.into_owned())
        }
        "utf-8-bom" => {
            let mut v = vec![0xEF, 0xBB, 0xBF];
            v.extend_from_slice(text.as_bytes());
            Ok(v)
        }
        "utf-16le" => {
            let mut v = vec![0xFF, 0xFE];
            for u in text.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            Ok(v)
        }
        "utf-16be" => {
            let mut v = vec![0xFE, 0xFF];
            for u in text.encode_utf16() {
                v.extend_from_slice(&u.to_be_bytes());
            }
            Ok(v)
        }
        _ => Ok(text.as_bytes().to_vec()),
    }
}

pub(super) struct ReadFileResult {
    raw: Vec<u8>,
    orig_len: u64,
    orig_mtime: Option<std::time::SystemTime>,
    orig_dev: u64,
    orig_ino: u64,
}

pub(super) fn read_file_for_edit(
    path: &Path,
    max_raw_bytes: Option<usize>,
) -> Result<ReadFileResult, String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let file = std::fs::File::open(path).map_err(|e| format!("read failed: {e}"))?;
    let md = file
        .metadata()
        .map_err(|e| format!("metadata failed: {e}"))?;
    if !md.is_file() {
        return Err(format!("not a file: {}", path.display()));
    }
    let mut raw = Vec::new();
    if let Some(max) = max_raw_bytes {
        let cap = (max as u64).saturating_add(1);
        file.take(cap)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read failed: {e}"))?;
        if raw.len() > max {
            return Err(format!("raw size exceeds limit of {max} bytes"));
        }
    } else {
        let mut file = file;
        file.read_to_end(&mut raw)
            .map_err(|e| format!("read failed: {e}"))?;
    }
    Ok(ReadFileResult {
        raw,
        orig_len: md.len(),
        orig_mtime: md.modified().ok(),
        orig_dev: md.dev(),
        orig_ino: md.ino(),
    })
}

pub(super) struct PreparedFile {
    pub(super) display_path: String,
    pub(super) path: PathBuf,
    pub(super) raw: Vec<u8>,
    pub(super) out_bytes: Vec<u8>,
    pub(super) edits_count: usize,
    pub(super) total_replaced: usize,
    pub(super) orig_len: u64,
    pub(super) orig_mtime: Option<std::time::SystemTime>,
    pub(super) orig_dev: u64,
    pub(super) orig_ino: u64,
}

fn prepare_file_edits(
    path: PathBuf,
    display_path: String,
    edits: &[ReplaceEdit],
    file_label: &str,
    max_raw_bytes: Option<usize>,
    max_out_bytes: Option<usize>,
) -> Result<PreparedFile, String> {
    let prefix = format!("{file_label}: ");
    let read_res = read_file_for_edit(&path, max_raw_bytes).map_err(|e| format!("{prefix}{e}"))?;
    let (mut current_text, enc) = decode_bytes(&read_res.raw);
    if enc.ends_with("-lossy") {
        return Err(format!(
            "{prefix}replacement aborted: file is not valid UTF-8, UTF-16, or CP949/EUC-KR (original file preserved)"
        ));
    }
    let edits_count = edits.len();
    let mut total_replaced = 0usize;
    for (i, edit) in edits.iter().enumerate() {
        let label = if edits_count > 1 {
            format!("{file_label} edit #{}: ", i + 1)
        } else {
            prefix.clone()
        };
        let (next, n) = apply_one_edit(&current_text, edit, &label, enc, max_out_bytes)?;
        current_text = next;
        total_replaced += n;
    }
    let out_bytes =
        encode_with_source_enc(&current_text, enc).map_err(|e| format!("{prefix}{e}"))?;
    if let Some(max) = max_out_bytes
        && out_bytes.len() > max
    {
        return Err(format!(
            "{prefix}replacement output size {} bytes exceeds limit of {} bytes",
            out_bytes.len(),
            max
        ));
    }
    Ok(PreparedFile {
        display_path,
        path,
        raw: read_res.raw,
        out_bytes,
        edits_count,
        total_replaced,
        orig_len: read_res.orig_len,
        orig_mtime: read_res.orig_mtime,
        orig_dev: read_res.orig_dev,
        orig_ino: read_res.orig_ino,
    })
}

pub(super) fn verify_plans_fresh(plans: &[PreparedFile]) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    for plan in plans {
        if plan.raw == plan.out_bytes {
            continue;
        }
        let md = std::fs::metadata(&plan.path).map_err(|e| {
            format!(
                "edit_file aborted: cannot stat {} before write ({e}); no files written",
                plan.display_path
            )
        })?;
        let changed = md.len() != plan.orig_len
            || md.modified().ok() != plan.orig_mtime
            || md.dev() != plan.orig_dev
            || md.ino() != plan.orig_ino;
        if changed {
            return Err(format!(
                "edit_file aborted: file changed on disk during validation ({}); no files written",
                plan.display_path
            ));
        }
    }
    Ok(())
}

pub(super) const MAX_EDIT_FILES: usize = 64;
pub(super) const MAX_EDIT_TOTAL_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct WriteBatchFailure {
    pub(super) failed_path: String,
    pub(super) err: String,
    pub(super) rolled_back: usize,
    pub(super) rollback_failures: Vec<(String, String)>,
}

pub(super) fn write_prepared_files_with<F>(
    plans: &[PreparedFile],
    mut write_fn: F,
) -> Result<Vec<usize>, WriteBatchFailure>
where
    F: FnMut(&Path, &[u8]) -> Result<(), String>,
{
    let mut applied: Vec<usize> = Vec::new();
    for (idx, plan) in plans.iter().enumerate() {
        if plan.raw == plan.out_bytes {
            continue;
        }
        if let Err(err) = write_fn(&plan.path, &plan.out_bytes) {
            let failed_path = plan.display_path.clone();
            let mut rolled_back = 0usize;
            let mut rollback_failures = Vec::new();
            for &prev_idx in applied.iter().rev() {
                let prev = &plans[prev_idx];
                match write_fn(&prev.path, &prev.raw) {
                    Ok(()) => rolled_back += 1,
                    Err(re) => rollback_failures.push((prev.display_path.clone(), re)),
                }
            }
            return Err(WriteBatchFailure {
                failed_path,
                err,
                rolled_back,
                rollback_failures,
            });
        }
        applied.push(idx);
    }
    Ok(applied)
}

pub(super) fn tool_edit_file_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let mut meta = AuditMeta::default();
    let val = tool_edit_file_impl(args, ctx, &mut meta);
    (val, meta)
}

fn tool_edit_file_impl(args: &Value, ctx: &ToolCtx, meta: &mut AuditMeta) -> Value {
    use std::os::unix::fs::MetadataExt;

    let Some(files) = args.get("files").and_then(|v| v.as_array()) else {
        return err_text("edit_file aborted: files must be a non-empty array".into());
    };
    if files.is_empty() {
        return err_text("edit_file aborted: files must be a non-empty array".into());
    }
    if files.len() > MAX_EDIT_FILES {
        return err_text(format!(
            "edit_file aborted: too many files ({} > {MAX_EDIT_FILES})",
            files.len()
        ));
    }

    let mut plans: Vec<PreparedFile> = Vec::with_capacity(files.len());
    let mut seen_paths: HashMap<PathBuf, (usize, String)> = HashMap::new();
    let mut seen_inodes: HashMap<(u64, u64), (usize, String)> = HashMap::new();
    let mut total_raw_bytes = 0usize;
    let mut total_out_bytes = 0usize;

    for (idx, item) in files.iter().enumerate() {
        let i = idx + 1;
        let Some(obj) = item.as_object() else {
            return err_text(format!("file #{i} must be an object"));
        };
        let raw_path = obj
            .get("file_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        let Some(raw_path) = raw_path else {
            return err_text(format!("file #{i}: file_path is required"));
        };
        let edits_arr = obj
            .get("edits")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty());
        let Some(edits_arr) = edits_arr else {
            return err_text(format!("file #{i}: edits must be a non-empty array"));
        };
        let mut edits = Vec::with_capacity(edits_arr.len());
        for (jdx, edit_val) in edits_arr.iter().enumerate() {
            let j = jdx + 1;
            if !edit_val.is_object() {
                return err_text(format!("file #{i} edit #{j} must be an object"));
            }
            match parse_replace_edit(edit_val, &format!("file #{i} edit #{j}: ")) {
                Ok(e) => edits.push(e),
                Err(e) => return err_text(e),
            }
        }
        let path = match checked_workspace_path(Some(raw_path), &ctx.workspace) {
            Ok(p) => p,
            Err(e) => return err_text(format!("file #{i}: {e}")),
        };
        if !path.is_file() {
            return err_text(format!("file #{i}: not found: {}", path.display()));
        }
        let display_path = rel_display(&path, &ctx.workspace);
        let dup_msg = |prev_idx: usize, prev_display: &str| {
            format!(
                "file #{i} ({display_path}): duplicate target file (same as file #{prev_idx} {prev_display}); combine all edits for this file into one entry"
            )
        };
        if let Some((prev_idx, prev_display)) = seen_paths.get(&path) {
            return err_text(dup_msg(*prev_idx, prev_display));
        }
        let md = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) => return err_text(format!("file #{i}: metadata failed: {e}")),
        };
        let inode_key = (md.dev(), md.ino());
        if let Some((prev_idx, prev_display)) = seen_inodes.get(&inode_key) {
            return err_text(dup_msg(*prev_idx, prev_display));
        }
        seen_paths.insert(path.clone(), (i, display_path.clone()));
        seen_inodes.insert(inode_key, (i, display_path.clone()));

        let remaining_raw = MAX_EDIT_TOTAL_BYTES.saturating_sub(total_raw_bytes);
        let remaining_out = MAX_EDIT_TOTAL_BYTES.saturating_sub(total_out_bytes);
        let meta_len = usize::try_from(md.len()).unwrap_or(usize::MAX);
        if meta_len > remaining_raw {
            return err_text(format!(
                "edit_file aborted: total raw bytes exceed limit ({MAX_EDIT_TOTAL_BYTES} bytes) at file #{i} ({display_path})"
            ));
        }
        let file_label = format!("file #{i} ({display_path})");
        let plan = match prepare_file_edits(
            path,
            display_path,
            &edits,
            &file_label,
            Some(remaining_raw),
            Some(remaining_out),
        ) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
        total_raw_bytes = match total_raw_bytes.checked_add(plan.raw.len()) {
            Some(v) if v <= MAX_EDIT_TOTAL_BYTES => v,
            _ => {
                return err_text(format!(
                    "edit_file aborted: total raw bytes exceed limit ({MAX_EDIT_TOTAL_BYTES} bytes)"
                ));
            }
        };
        total_out_bytes = match total_out_bytes.checked_add(plan.out_bytes.len()) {
            Some(v) if v <= MAX_EDIT_TOTAL_BYTES => v,
            _ => {
                return err_text(format!(
                    "edit_file aborted: total replacement output bytes exceed limit ({MAX_EDIT_TOTAL_BYTES} bytes)"
                ));
            }
        };
        plans.push(plan);
    }

    if let Err(e) = verify_plans_fresh(&plans) {
        return err_text(e);
    }
    let result = write_prepared_files_with(&plans, atomic_write);
    finish_edit_file(&plans, result, meta)
}

pub(super) fn finish_edit_file(
    plans: &[PreparedFile],
    result: Result<Vec<usize>, WriteBatchFailure>,
    meta: &mut AuditMeta,
) -> Value {
    let total_edits: usize = plans.iter().map(|p| p.edits_count).sum();
    let total_replaced: usize = plans.iter().map(|p| p.total_replaced).sum();
    match result {
        Ok(_) => {
            let total_raw_bytes: usize = plans.iter().map(|p| p.raw.len()).sum();
            let total_out_bytes: usize = plans.iter().map(|p| p.out_bytes.len()).sum();
            meta.path = Some(format!("{} file(s)", plans.len()));
            meta.old_bytes = Some(total_raw_bytes);
            meta.new_bytes = Some(total_out_bytes);
            meta.edits_count = Some(total_edits);
            let mut out = format!(
                "applied {total_edits} edit(s) ({total_replaced} replacement(s)) across {} file(s):",
                plans.len()
            );
            for plan in plans {
                out.push_str(&format!(
                    "\n- {}: {} edit(s), {} replacement(s){}",
                    plan.display_path,
                    plan.edits_count,
                    plan.total_replaced,
                    if plan.raw == plan.out_bytes {
                        " (unchanged)"
                    } else {
                        ""
                    }
                ));
            }
            ok_text(out)
        }
        Err(failure) => {
            meta.path = Some(format!("{} file(s) [aborted]", plans.len()));
            meta.edits_count = Some(total_edits);
            let mut msg = format!(
                "edit_file aborted: {} ({}; target unchanged via atomic write); rolled back {} previously written file(s)",
                failure.failed_path, failure.err, failure.rolled_back
            );
            if !failure.rollback_failures.is_empty() {
                let details: Vec<String> = failure
                    .rollback_failures
                    .iter()
                    .map(|(p, e)| format!("{p}: {e}"))
                    .collect();
                msg.push_str(&format!(
                    "; rollback failed for {} file(s): {}",
                    failure.rollback_failures.len(),
                    details.join("; ")
                ));
            }
            err_text(msg)
        }
    }
}

pub(super) fn tool_list_files_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    if args.get("pattern").is_some() {
        if !has_only_options(args, &["path", "pattern"]) {
            return tool_error("unexpected option for this action");
        }
        return tool_find_by_name_audited(args, ctx);
    }
    tool_list_dir_audited(args, ctx)
}

pub(super) fn tool_list_dir_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let path_arg = args
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (
        tool_list_dir(args, ctx),
        AuditMeta {
            path: path_arg,
            handler: Some("list_dir".into()),
            ..AuditMeta::default()
        },
    )
}

fn tool_list_dir(args: &Value, ctx: &ToolCtx) -> Value {
    let dir_path =
        match checked_workspace_path(args.get("path").and_then(|v| v.as_str()), &ctx.workspace) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
    let recursive = args
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let max_depth = match opt_usize(args, "max_depth", "") {
        Ok(v) => v,
        Err(e) => return err_text(e),
    };
    if max_depth == Some(0) {
        return err_text("max_depth must be >= 1".into());
    }
    if !dir_path.is_dir() {
        return err_text(format!("not a directory: {}", dir_path.display()));
    }
    // (정렬용 경로, 표시 문자열)
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut truncated = false;
    // max_depth와 recursive 모두 디렉터리별 정렬 BFS로 순회해,
    // 앞쪽 거대 하위 폴더가 1,000건 상한을 소진해도 루트·얕은 형제 항목이 누락되지 않게 한다.
    if let Some(md) = max_depth.or_else(|| recursive.then_some(usize::MAX)) {
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        queue.push_back((dir_path.clone(), 1));
        'walk: while let Some((cur, depth)) = queue.pop_front() {
            let rd = match std::fs::read_dir(&cur) {
                Ok(rd) => rd,
                Err(e) if cur == dir_path => {
                    return err_text(format!("cannot read directory {}: {e}", cur.display()));
                }
                Err(_) => continue,
            };
            let mut entries: Vec<(String, std::fs::DirEntry)> = rd
                .flatten()
                .map(|e| (e.file_name().to_string_lossy().to_string(), e))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, entry) in entries {
                let p = entry.path();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_dir() && should_skip_dir_name(&name) {
                    continue;
                }
                if rows.len() >= 1000 {
                    truncated = true;
                    break 'walk;
                }
                let rel = rel_display(&p, &dir_path);
                if ft.is_dir() {
                    rows.push((rel.clone(), format!("{rel}/")));
                    if depth < md {
                        queue.push_back((p, depth + 1));
                    }
                } else {
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    rows.push((rel.clone(), format!("{rel} ({size})")));
                }
            }
        }
    } else {
        let rd = match std::fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(e) => {
                return err_text(format!("cannot read directory {}: {e}", dir_path.display()));
            }
        };
        // 정렬 후 상위 1,000건만 남겨 파일시스템 해시 순서 의존성을 없애고,
        // 탈락 항목에 대한 불필요한 metadata 조회도 피한다.
        let mut items: Vec<(String, String, PathBuf, bool)> = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if matches!(name.as_str(), ".git" | "__pycache__") {
                continue;
            }
            let p = entry.path();
            let is_dir = match entry.file_type() {
                Ok(ft) if ft.is_dir() => true,
                Ok(ft) if ft.is_symlink() => p.is_dir(),
                Ok(_) => false,
                Err(_) => p.is_dir(),
            };
            let sort_key = format!(
                "{}{}\0{}",
                if is_dir { '0' } else { '1' },
                name.to_lowercase(),
                name
            );
            items.push((sort_key, name, p, is_dir));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        if items.len() > 1000 {
            truncated = true;
            items.truncate(1000);
        }
        for (sort_key, name, p, is_dir) in items {
            if is_dir {
                rows.push((sort_key, format!("{name}/")));
            } else {
                let size = std::fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                rows.push((sort_key, format!("{name} ({size})")));
            }
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = format!("{}:\n", dir_path.display());
    if rows.is_empty() {
        out.push_str("(empty)\n");
    }
    for (_, line) in rows {
        out.push_str(&line);
        out.push('\n');
    }
    if truncated {
        out.push_str("... truncated at 1000 entries\n");
    }
    ok_text(truncate_middle(out, ctx.max_output))
}
