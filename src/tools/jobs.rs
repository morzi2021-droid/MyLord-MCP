//! 백그라운드 Job·대화형 파이프 REPL·지연 로그 파일(`jobs/<job_id>.log`) 관리자.

use std::collections::HashMap;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use super::path::{
    ceil_boundary, checked_workspace_path, decode_console_bytes, floor_boundary, truncate_middle,
};
use super::{ToolCtx, apply_gui_env, err_text, has_only_options, ok_text, opt_u64, tool_error};
use crate::audit::{AuditMeta, mask_secrets_limit};
use crate::process_group::{self, Stop};

/// 오래된 Job 로그(*.log)를 정리한다. 실행 중이거나 보관 중인 Job 의 로그는 건너뛴다.
pub fn prune_job_logs(dir: &Path, keep_days: u64) -> usize {
    let Ok(mgr) = job_manager().try_lock() else {
        return 0;
    };
    let mut active_logs = std::collections::HashSet::new();
    for (id, job_ref) in mgr.iter() {
        active_logs.insert(dir.join(format!("{id}.log")));
        if let Ok(job) = job_ref.try_lock() {
            active_logs.insert(job.log_path.clone());
        }
    }
    drop(mgr);
    prune_old_files(dir, keep_days, "log", &active_logs)
}

fn prune_old_files(
    dir: &Path,
    keep_days: u64,
    ext: &str,
    skip_paths: &std::collections::HashSet<PathBuf>,
) -> usize {
    if keep_days == 0 || !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let limit = Duration::from_secs(keep_days.saturating_mul(86_400));
    let mut n = 0;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file()
            || p.extension().and_then(|x| x.to_str()) != Some(ext)
            || skip_paths.contains(&p)
        {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|age| age > limit)
            .unwrap_or(false);
        if old && std::fs::remove_file(&p).is_ok() {
            n += 1;
        }
    }
    n
}

/// 스트림 종류 (지연 Job 로그 전환 시 헤더 중복 방지용).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum StreamKind {
    Stdout,
    Stderr,
}

impl StreamKind {
    fn header(self) -> &'static [u8] {
        match self {
            StreamKind::Stdout => b"\n[stdout]\n",
            StreamKind::Stderr => b"\n[stderr]\n",
        }
    }
}

const LOG_FLUSH_BYTES: usize = 256 * 1024;
const LOG_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

pub(super) enum LogSink {
    Memory {
        chunks: Vec<(StreamKind, Vec<u8>)>,
        bytes: usize,
        cap: usize,
        dropped: bool,
    },
    File {
        file: std::io::BufWriter<std::fs::File>,
        last_stream: Option<StreamKind>,
        bytes_since_flush: usize,
        last_flush: Instant,
    },
}

impl LogSink {
    pub(super) fn new_memory(cap: usize) -> Self {
        Self::Memory {
            chunks: Vec::new(),
            bytes: 0,
            cap,
            dropped: false,
        }
    }

    pub(super) fn write_chunk(&mut self, stream: StreamKind, data: &[u8]) {
        use std::io::Write;
        match self {
            LogSink::Memory {
                chunks,
                bytes,
                cap,
                dropped,
            } => {
                if *cap == 0 {
                    return;
                }
                if data.len() >= *cap {
                    chunks.clear();
                    chunks.push((stream, data[data.len() - *cap..].to_vec()));
                    *bytes = *cap;
                    *dropped = true;
                    return;
                }
                while bytes.saturating_add(data.len()) > *cap {
                    let overflow = bytes.saturating_add(data.len()) - *cap;
                    if let Some((_, first)) = chunks.first_mut() {
                        if first.len() <= overflow {
                            *bytes = bytes.saturating_sub(first.len());
                            chunks.remove(0);
                            *dropped = true;
                        } else {
                            first.drain(..overflow);
                            *bytes = bytes.saturating_sub(overflow);
                            *dropped = true;
                        }
                    } else {
                        break;
                    }
                }
                if let Some((last_s, last_buf)) = chunks.last_mut()
                    && *last_s == stream
                {
                    last_buf.extend_from_slice(data);
                } else {
                    chunks.push((stream, data.to_vec()));
                }
                *bytes += data.len();
            }
            LogSink::File {
                file,
                last_stream,
                bytes_since_flush,
                last_flush,
            } => {
                let switched = *last_stream != Some(stream);
                if switched && file.write_all(stream.header()).is_ok() {
                    *bytes_since_flush += stream.header().len();
                    *last_stream = Some(stream);
                }
                if file.write_all(data).is_err() {
                    return;
                }
                *bytes_since_flush += data.len();
                if switched
                    || *bytes_since_flush >= LOG_FLUSH_BYTES
                    || last_flush.elapsed() >= LOG_FLUSH_INTERVAL
                {
                    let _ = file.flush();
                    *bytes_since_flush = 0;
                    *last_flush = Instant::now();
                }
            }
        }
    }

    fn flush_if_file(&mut self) {
        use std::io::Write;
        if let LogSink::File {
            file,
            bytes_since_flush,
            last_flush,
            ..
        } = self
            && *bytes_since_flush > 0
        {
            let _ = file.flush();
            *bytes_since_flush = 0;
            *last_flush = Instant::now();
        }
    }

    fn is_file(&self) -> bool {
        matches!(self, LogSink::File { .. })
    }

    /// 메모리 버퍼를 `log_path` 파일로 전환하고, 기존 청크를 스트림 전환 시점에만 헤더와 함께 기록한다.
    fn materialize_file(&mut self, log_path: &Path) -> Result<(), String> {
        use std::io::Write;
        if self.is_file() {
            return Ok(());
        }
        if let Some(parent) = log_path.parent() {
            crate::util::private_leaf_dir(parent, true).map_err(|e| {
                format!("cannot create job log directory {}: {e}", parent.display())
            })?;
        }
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(log_path)
            .map_err(|e| format!("cannot create job log {}: {e}", log_path.display()))?;
        let mut file = std::io::BufWriter::with_capacity(64 * 1024, file);
        let mut last_stream: Option<StreamKind> = None;
        if let LogSink::Memory {
            chunks, dropped, ..
        } = self
        {
            if *dropped {
                let _ = file
                    .write_all(b"[note: earlier output truncated before background transition]\n");
            }
            for (stream, buf) in chunks.iter() {
                if buf.is_empty() {
                    continue;
                }
                if last_stream != Some(*stream) {
                    let _ = file.write_all(stream.header());
                    last_stream = Some(*stream);
                }
                let _ = file.write_all(buf);
            }
        }
        let _ = file.flush();
        *self = LogSink::File {
            file,
            last_stream,
            bytes_since_flush: 0,
            last_flush: Instant::now(),
        };
        Ok(())
    }

    fn render_memory_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let LogSink::Memory { chunks, .. } = self {
            let mut last: Option<StreamKind> = None;
            for (stream, buf) in chunks {
                if buf.is_empty() {
                    continue;
                }
                if last != Some(*stream) {
                    out.extend_from_slice(stream.header());
                    last = Some(*stream);
                }
                out.extend_from_slice(buf);
            }
        }
        out
    }
}

pub(super) const SHORT_OUTPUT_LINES: usize = 200;
pub(super) const SHORT_OUTPUT_BYTES: usize = 16 * 1024;
const SUMMARY_HEAD_LINES: usize = 20;
const SUMMARY_TAIL_LINES: usize = 40;
const RUNNING_TAIL_LINES: usize = 10;
const SUMMARY_CTX_LINES: usize = 2;
const SUMMARY_MAX_ERROR_LINES: usize = 120;
const SUMMARY_MAX_LINE_BYTES: usize = 512;
const SUMMARY_LINE_ACC_CAP: usize = 8 * 1024;
const SUMMARY_LINE_HALF_CAP: usize = SUMMARY_LINE_ACC_CAP / 2;

fn error_keyword_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"(?i)error|warning|failed|panic").unwrap())
}

/// UTF-8 멀티바이트 문자 중간에서 잘린 꼬리 조각 선두의 연속 바이트를 최대 3바이트까지만 건너뛴다.
fn utf8_skip_leading_cont(slice: &[u8]) -> usize {
    let max_skip = slice.len().min(3);
    let mut skip = 0;
    while skip < max_skip && (slice[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    skip
}

struct DecodedSegment {
    text: String,
    /// 각 문자 경계의 `(raw_offset, utf8_offset)` 목록(끝 센티넬 `(raw_end, text.len())` 포함).
    /// `None`이면 유효 UTF-8(원본 1B == UTF-8 1B).
    bounds: Option<Vec<(usize, usize)>>,
    raw_end: usize,
}

impl DecodedSegment {
    fn take_head(&self, budget: usize) -> (&str, usize) {
        match &self.bounds {
            None => {
                let end = floor_boundary(&self.text, budget);
                (&self.text[..end], end)
            }
            Some(bounds) => {
                let &(raw_off, utf8_off) = bounds
                    .iter()
                    .rev()
                    .find(|&&(_, u)| u <= budget)
                    .unwrap_or(&(0, 0));
                (&self.text[..utf8_off], raw_off)
            }
        }
    }

    fn take_tail(&self, budget: usize) -> (&str, usize) {
        let target = self.text.len().saturating_sub(budget);
        match &self.bounds {
            None => {
                let start = ceil_boundary(&self.text, target);
                (&self.text[start..], self.text.len() - start)
            }
            Some(bounds) => {
                if let Some(&(raw_off, utf8_off)) = bounds.iter().find(|&&(_, u)| u >= target) {
                    (&self.text[utf8_off..], self.raw_end.saturating_sub(raw_off))
                } else {
                    ("", 0)
                }
            }
        }
    }
}

fn decode_cp949_with_bounds(raw: &[u8], last: bool) -> (String, Vec<(usize, usize)>, usize, bool) {
    let mut dec = encoding_rs::EUC_KR.new_decoder_without_bom_handling();
    let mut decoded = String::with_capacity(raw.len().saturating_mul(3) / 2 + 4);
    let mut bounds: Vec<(usize, usize)> = Vec::new();
    let mut ch_buf = String::with_capacity(16);
    let mut any_err = false;
    let mut pending_start: Option<usize> = None;
    for (i, &b) in raw.iter().enumerate() {
        let is_last_byte = last && (i + 1 == raw.len());
        let start = pending_start.unwrap_or(i);
        ch_buf.clear();
        let (_res, _read, had_err) =
            dec.decode_to_string(std::slice::from_ref(&b), &mut ch_buf, is_last_byte);
        debug_assert_eq!(_read, 1);
        any_err |= had_err;
        if ch_buf.is_empty() {
            pending_start = Some(start);
        } else {
            let mut chars = ch_buf.chars();
            if let Some(first) = chars.next() {
                bounds.push((start, decoded.len()));
                decoded.push(first);
                for extra in chars {
                    bounds.push((i, decoded.len()));
                    decoded.push(extra);
                }
            }
            pending_start = None;
        }
    }
    let raw_end = pending_start.unwrap_or(raw.len());
    (decoded, bounds, raw_end, any_err)
}

fn decode_utf8_lossy_with_bounds(raw: &[u8]) -> DecodedSegment {
    let mut decoded = String::with_capacity(raw.len());
    let mut bounds: Vec<(usize, usize)> = Vec::new();
    let mut raw_pos = 0usize;
    for chunk in raw.utf8_chunks() {
        let valid = chunk.valid();
        for (rel, ch) in valid.char_indices() {
            bounds.push((raw_pos + rel, decoded.len()));
            decoded.push(ch);
        }
        raw_pos += valid.len();
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            bounds.push((raw_pos, decoded.len()));
            decoded.push('\u{FFFD}');
            raw_pos += invalid.len();
        }
    }
    bounds.push((raw_pos, decoded.len()));
    DecodedSegment {
        text: decoded,
        bounds: Some(bounds),
        raw_end: raw_pos,
    }
}

fn decode_segment_with_bounds(raw: &[u8], is_head: bool, truncated: bool) -> DecodedSegment {
    let utf8_slice = if !truncated {
        raw
    } else if is_head {
        &raw[..utf8_trim_incomplete_tail(raw, false)]
    } else {
        &raw[utf8_skip_leading_cont(raw)..]
    };
    if let Ok(s) = std::str::from_utf8(utf8_slice) {
        return DecodedSegment {
            text: s.to_string(),
            bounds: None,
            raw_end: utf8_slice.len(),
        };
    }
    let cp949_last = !truncated || !is_head;
    let (cp_text, mut cp_bounds, cp_raw_end, cp_err) = decode_cp949_with_bounds(raw, cp949_last);
    if !cp_err {
        cp_bounds.push((cp_raw_end, cp_text.len()));
        return DecodedSegment {
            text: cp_text,
            bounds: Some(cp_bounds),
            raw_end: cp_raw_end,
        };
    }
    let lossy_slice = if truncated && is_head {
        utf8_slice
    } else {
        raw
    };
    decode_utf8_lossy_with_bounds(lossy_slice)
}

#[derive(Clone)]
pub(super) struct StreamSummarizer {
    total_bytes: usize,
    total_lines: usize,
    clipped_any_line: bool,
    head: Vec<(usize, String)>,
    middle: Vec<(usize, String)>,
    tail: std::collections::VecDeque<(usize, String)>,
    prev_ctx: std::collections::VecDeque<(usize, String)>,
    after_rem: usize,
    extra_match_lines: usize,
    error_line_count: usize,
    last_middle_idx: Option<usize>,
    cur_line_head: Vec<u8>,
    cur_line_tail: std::collections::VecDeque<u8>,
    cur_line_total: usize,
    cur_line_truncated: bool,
}

impl StreamSummarizer {
    pub(super) fn new() -> Self {
        Self {
            total_bytes: 0,
            total_lines: 0,
            clipped_any_line: false,
            head: Vec::with_capacity(SUMMARY_HEAD_LINES),
            middle: Vec::new(),
            tail: std::collections::VecDeque::with_capacity(SUMMARY_TAIL_LINES),
            prev_ctx: std::collections::VecDeque::with_capacity(SUMMARY_CTX_LINES),
            after_rem: 0,
            extra_match_lines: 0,
            error_line_count: 0,
            last_middle_idx: None,
            cur_line_head: Vec::new(),
            cur_line_tail: std::collections::VecDeque::new(),
            cur_line_total: 0,
            cur_line_truncated: false,
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        let mut rest = data;
        while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            self.append_line_bytes(&rest[..pos]);
            self.commit_line();
            rest = &rest[pos + 1..];
        }
        if !rest.is_empty() {
            self.append_line_bytes(rest);
        }
    }

    fn append_line_bytes(&mut self, data: &[u8]) {
        self.cur_line_total = self.cur_line_total.saturating_add(data.len());
        let mut rest = data;
        if self.cur_line_head.len() < SUMMARY_LINE_HALF_CAP {
            let take = (SUMMARY_LINE_HALF_CAP - self.cur_line_head.len()).min(rest.len());
            self.cur_line_head.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        if !rest.is_empty() {
            self.cur_line_truncated = true;
            if rest.len() >= SUMMARY_LINE_HALF_CAP {
                self.cur_line_tail.clear();
                self.cur_line_tail
                    .extend(&rest[rest.len() - SUMMARY_LINE_HALF_CAP..]);
            } else {
                let overflow = self
                    .cur_line_tail
                    .len()
                    .saturating_add(rest.len())
                    .saturating_sub(SUMMARY_LINE_HALF_CAP);
                if overflow > 0 {
                    self.cur_line_tail.drain(..overflow);
                }
                self.cur_line_tail.extend(rest);
            }
        }
    }

    fn commit_line(&mut self) {
        // 선제적으로 모든 trailing '\r'을 제거하고 제거한 바이트 수만큼 원본 길이에서 차감한다.
        let mut effective_total = self.cur_line_total;
        let mut truncated = self.cur_line_truncated;
        if truncated {
            while self.cur_line_tail.back() == Some(&b'\r') {
                self.cur_line_tail.pop_back();
                effective_total = effective_total.saturating_sub(1);
            }
            if self.cur_line_tail.is_empty() && effective_total <= self.cur_line_head.len() {
                truncated = false;
            }
        }
        if !truncated {
            while self.cur_line_head.last() == Some(&b'\r') {
                self.cur_line_head.pop();
                effective_total = effective_total.saturating_sub(1);
            }
        }

        // 최종 512B 절단 전(짧은 줄은 전체, 긴 줄은 앞·뒤 4KB)에서 오류 키워드를 검사하고,
        // 절단이 필요한 줄은 원본 바이트 기준 [+NB]로 여기서 단 한 번만 자른다.
        let keep = SUMMARY_MAX_LINE_BYTES - 24;
        let (line, is_match) = if !truncated {
            let seg = decode_segment_with_bounds(&self.cur_line_head, true, false);
            let is_match = error_keyword_re().is_match(&seg.text);
            let line = if seg.text.len() <= SUMMARY_MAX_LINE_BYTES {
                seg.text
            } else {
                self.clipped_any_line = true;
                let (h_part, h_raw) = seg.take_head(keep * 2 / 3);
                let (t_part, t_raw) = seg.take_tail(keep / 3);
                let omitted = effective_total.saturating_sub(h_raw.saturating_add(t_raw));
                format!("{h_part}... [+{omitted}B] ...{t_part}")
            };
            (line, is_match)
        } else {
            self.clipped_any_line = true;
            let tail_vec: Vec<u8> = self.cur_line_tail.iter().copied().collect();
            let h_seg = decode_segment_with_bounds(&self.cur_line_head, true, true);
            let t_seg = decode_segment_with_bounds(&tail_vec, false, true);
            let is_match = error_keyword_re().is_match(&h_seg.text)
                || error_keyword_re().is_match(&t_seg.text);
            let (h_part, h_raw) = h_seg.take_head(keep * 2 / 3);
            let (t_part, t_raw) = t_seg.take_tail(keep / 3);
            let omitted = effective_total.saturating_sub(h_raw.saturating_add(t_raw));
            (format!("{h_part}... [+{omitted}B] ...{t_part}"), is_match)
        };

        let idx = self.total_lines;
        self.total_lines += 1;
        self.cur_line_head.clear();
        self.cur_line_tail.clear();
        self.cur_line_total = 0;
        self.cur_line_truncated = false;

        let mut add_middle = |li: usize, text: &str| {
            if li < SUMMARY_HEAD_LINES {
                return;
            }
            if let Some(last) = self.last_middle_idx
                && li <= last
            {
                return;
            }
            if self.middle.len() >= SUMMARY_MAX_ERROR_LINES {
                self.extra_match_lines += 1;
                return;
            }
            self.middle.push((li, text.to_string()));
            self.last_middle_idx = Some(li);
        };
        if is_match {
            self.error_line_count = self.error_line_count.saturating_add(1);
            for (pi, pl) in &self.prev_ctx {
                add_middle(*pi, pl);
            }
            add_middle(idx, &line);
            self.after_rem = SUMMARY_CTX_LINES;
        } else if self.after_rem > 0 {
            add_middle(idx, &line);
            self.after_rem -= 1;
        }
        if self.head.len() < SUMMARY_HEAD_LINES {
            self.head.push((idx, line.clone()));
        }
        if self.tail.len() == SUMMARY_TAIL_LINES {
            self.tail.pop_front();
        }
        self.tail.push_back((idx, line.clone()));
        if self.prev_ctx.len() == SUMMARY_CTX_LINES {
            self.prev_ctx.pop_front();
        }
        self.prev_ctx.push_back((idx, line));
    }

    fn finish(&mut self) {
        if self.cur_line_total > 0 {
            self.commit_line();
        }
    }

    fn is_short(&self) -> bool {
        self.total_lines <= SHORT_OUTPUT_LINES && self.total_bytes <= SHORT_OUTPUT_BYTES
    }

    fn exceeds_short_live(&self) -> bool {
        let live_lines = self.total_lines + usize::from(self.cur_line_total > 0);
        live_lines > SHORT_OUTPUT_LINES || self.total_bytes > SHORT_OUTPUT_BYTES
    }

    fn is_running_short(&self) -> bool {
        self.total_lines <= RUNNING_TAIL_LINES && self.total_bytes <= SHORT_OUTPUT_BYTES
    }

    fn render_running_tail(&self, max_output: usize) -> String {
        let total = self.total_lines;
        let take = self.tail.len().min(RUNNING_TAIL_LINES);
        let start = self.tail.len() - take;
        let mut body = String::new();
        let clipped = self.clipped_any_line;
        for (_, s) in self.tail.iter().skip(start) {
            body.push_str(s);
            body.push('\n');
        }
        let omitted = total.saturating_sub(take);
        let mut notes = String::new();
        if omitted > 0 {
            notes.push_str(&format!(", {omitted} earlier lines omitted"));
        }
        if self.error_line_count > 0 {
            notes.push_str(&format!(
                ", {} error/warn line(s) seen",
                self.error_line_count
            ));
        }
        if clipped {
            notes.push_str(", long lines clipped");
        }
        let header = format!("[running: last {take}/{total} lines{notes}]\n");
        truncate_middle(format!("{header}{body}"), max_output.max(1024))
    }

    fn render_summary(&self, log_label: Option<&str>, max_output: usize) -> String {
        let tail_start = self.total_lines.saturating_sub(SUMMARY_TAIL_LINES);
        let mut kept: Vec<(usize, &str)> = Vec::new();
        for (i, s) in &self.head {
            kept.push((*i, s.as_str()));
        }
        for (i, s) in &self.middle {
            if *i >= SUMMARY_HEAD_LINES && *i < tail_start {
                kept.push((*i, s.as_str()));
            }
        }
        for (i, s) in &self.tail {
            if *i >= SUMMARY_HEAD_LINES {
                kept.push((*i, s.as_str()));
            }
        }
        let clipped = self.clipped_any_line;
        let mut body = String::new();
        let mut prev_idx: Option<usize> = None;
        for (i, s) in &kept {
            if let Some(p) = prev_idx
                && *i > p + 1
            {
                body.push_str(&format!("... [{} lines omitted] ...\n", *i - p - 1));
            }
            body.push_str(s);
            body.push('\n');
            prev_idx = Some(*i);
        }
        if let Some(last) = prev_idx
            && last + 1 < self.total_lines
        {
            body.push_str(&format!(
                "... [{} lines omitted] ...\n",
                self.total_lines - last - 1
            ));
        }
        let omitted = self.total_lines.saturating_sub(kept.len());
        let mut notes = String::new();
        if clipped {
            notes.push_str(", long lines clipped");
        }
        if self.extra_match_lines > 0 {
            notes.push_str(", error match window capped");
        }
        let log_part = log_label
            .map(|p| format!("; full log: {p}"))
            .unwrap_or_default();
        let header = format!(
            "[summarized: {} lines ({} bytes) -> {} shown, {} lines omitted{notes}{log_part}]\n",
            self.total_lines,
            self.total_bytes,
            kept.len(),
            omitted
        );
        let full = format!("{header}{body}");
        truncate_middle(full, max_output.max(1024))
    }
}

#[cfg(test)]
pub(super) fn summarize_output_bytes(
    bytes: &[u8],
    log_label: Option<&str>,
    max_output: usize,
) -> Option<String> {
    let mut s = StreamSummarizer::new();
    s.push_bytes(bytes);
    s.finish();
    if s.is_short() {
        None
    } else {
        Some(s.render_summary(log_label, max_output))
    }
}

#[cfg(test)]
pub(super) fn summarize_running_tail_bytes(bytes: &[u8], max_output: usize) -> Option<String> {
    let mut s = StreamSummarizer::new();
    s.push_bytes(bytes);
    s.finish();
    if s.is_running_short() {
        None
    } else {
        Some(s.render_running_tail(max_output))
    }
}

#[cfg(test)]
pub(super) fn summarize_synthetic_huge_line(
    head_bytes: &[u8],
    tail_bytes: &[u8],
    total_bytes: usize,
    max_output: usize,
) -> (String, String) {
    let mut s = StreamSummarizer::new();
    s.total_bytes = total_bytes;
    s.cur_line_head.extend_from_slice(head_bytes);
    s.cur_line_tail.extend(tail_bytes.iter().copied());
    s.cur_line_total = total_bytes;
    s.cur_line_truncated = true;
    s.commit_line();
    (
        s.render_summary(None, max_output),
        s.render_running_tail(max_output),
    )
}

fn snapshot_summarizer(sum: &Arc<Mutex<StreamSummarizer>>) -> StreamSummarizer {
    let mut snap = sum.lock().unwrap().clone();
    snap.finish();
    snap
}

struct FormattedJobStreams {
    stdout: String,
    stderr: String,
    mat_err: Option<String>,
    summarized: bool,
}

async fn format_job_streams(
    job_ref: &ManagedJobRef,
    max_output: usize,
    full: bool,
) -> FormattedJobStreams {
    format_job_streams_mode(job_ref, max_output, full, false).await
}

async fn format_job_streams_mode(
    job_ref: &ManagedJobRef,
    max_output: usize,
    full: bool,
    running_compact: bool,
) -> FormattedJobStreams {
    if full {
        let (stdout, stderr, truncated, log_sink, log_path) = {
            let job = job_ref.lock().await;
            let (stdout, stderr, truncated) = job_output_tail(&job, max_output);
            (
                stdout,
                stderr,
                truncated,
                job.log_sink.clone(),
                job.log_path.clone(),
            )
        };
        let mut mat_err = None;
        if truncated {
            let mut has_file = log_sink.lock().unwrap().is_file();
            if !has_file {
                let sink_bg = log_sink.clone();
                let lp_bg = log_path.clone();
                mat_err = tokio::task::spawn_blocking(move || {
                    sink_bg.lock().unwrap().materialize_file(&lp_bg).err()
                })
                .await
                .unwrap_or_else(|e| Some(format!("log materialization task failed: {e}")));
                has_file = log_sink.lock().unwrap().is_file();
            }
            if has_file {
                flush_log_sink(&log_sink).await;
            }
        }
        return FormattedJobStreams {
            stdout,
            stderr,
            mat_err,
            summarized: truncated,
        };
    }

    let (log_sink, log_path, stdout_mem, stderr_mem, stdout_sum, stderr_sum) = {
        let job = job_ref.lock().await;
        (
            job.log_sink.clone(),
            job.log_path.clone(),
            job.stdout.lock().unwrap().clone(),
            job.stderr.lock().unwrap().clone(),
            job.stdout_summary.clone(),
            job.stderr_summary.clone(),
        )
    };
    let out_sum = snapshot_summarizer(&stdout_sum);
    let err_sum = snapshot_summarizer(&stderr_sum);

    if running_compact {
        let render_running = |sum: &StreamSummarizer, mem: &[u8]| -> String {
            if sum.is_running_short() {
                decode_console_bytes(mem)
            } else {
                sum.render_running_tail(max_output)
            }
        };
        return FormattedJobStreams {
            stdout: render_running(&out_sum, &stdout_mem),
            stderr: render_running(&err_sum, &stderr_mem),
            mat_err: None,
            summarized: false,
        };
    }

    let need_out_summary = !out_sum.is_short() || out_sum.total_bytes > max_output;
    let need_err_summary = !err_sum.is_short() || err_sum.total_bytes > max_output;
    let summarized = need_out_summary || need_err_summary;

    if !summarized {
        return FormattedJobStreams {
            stdout: decode_console_bytes(&stdout_mem),
            stderr: decode_console_bytes(&stderr_mem),
            mat_err: None,
            summarized: false,
        };
    }

    let mut mat_err = None;
    let mut has_file = log_sink.lock().unwrap().is_file();
    if !has_file {
        let sink_bg = log_sink.clone();
        let lp_bg = log_path.clone();
        mat_err = tokio::task::spawn_blocking(move || {
            sink_bg.lock().unwrap().materialize_file(&lp_bg).err()
        })
        .await
        .unwrap_or_else(|e| Some(format!("log materialization task failed: {e}")));
        has_file = log_sink.lock().unwrap().is_file();
    }
    if has_file {
        flush_log_sink(&log_sink).await;
    }

    let log_label = has_file.then(|| log_path.display().to_string());
    let stdout = if need_out_summary {
        out_sum.render_summary(log_label.as_deref(), max_output)
    } else {
        decode_console_bytes(&stdout_mem)
    };
    let stderr = if need_err_summary {
        err_sum.render_summary(log_label.as_deref(), max_output)
    } else {
        decode_console_bytes(&stderr_mem)
    };
    FormattedJobStreams {
        stdout,
        stderr,
        mat_err,
        summarized: true,
    }
}

async fn cleanup_unused_job_log(log_sink: &Arc<Mutex<LogSink>>, log_path: &Path) {
    let had_file = {
        let mut sink = log_sink.lock().unwrap();
        let was_file = sink.is_file();
        if was_file {
            *sink = LogSink::new_memory(0);
        }
        was_file
    };
    if had_file || log_path.exists() {
        let _ = tokio::fs::remove_file(log_path).await;
    }
}

pub(super) const MAX_INTERACTIVE_JOBS: usize = 4;
const INTERACTIVE_IDLE_TTL: Duration = Duration::from_secs(30 * 60);
const DEFAULT_INTERACTIVE_WAIT_SECS: u64 = 5;
/// 1회 MCP 동기 대기 상한(초). 웹 AI 클라이언트/프록시 타임아웃(통상 30초 전후) 전에
/// 안전하게 백그라운드 전환 또는 `running` 상태를 돌려준다.
/// 실제 상한은 `config.toml` 의 `max_sync_wait_secs`(기본값 25)로 조정한다.
#[allow(dead_code)]
pub(super) const MAX_SYNC_WAIT_SECS: u64 = 25;

pub(super) fn effective_sync_wait_secs(
    requested: u64,
    max_timeout: u64,
    max_sync_wait: u64,
    min_secs: u64,
) -> (u64, bool) {
    let sync_cap = max_sync_wait.clamp(1, 120);
    let cap = max_timeout.clamp(1, sync_cap);
    let clamped = requested.clamp(min_secs, cap);
    let capped_by_sync = requested > sync_cap && sync_cap < max_timeout.max(1);
    (clamped, capped_by_sync)
}
const DEFAULT_INTERACTIVE_IDLE_MS: u64 = 250;
const MAX_INTERACTIVE_IDLE_MS: u64 = 10_000;
const MAX_STDIN_BYTES: usize = 256 * 1024;

/// 백그라운드 Job은 프로세스 소유권을 서버 수명 동안 보관한다.
pub(super) struct ManagedJob {
    pub(super) pid: u32,
    pub(super) cmd_preview: String,
    pub(super) interactive: bool,
    pub(super) child: Option<tokio::process::Child>,
    pub(super) stdin: Option<tokio::process::ChildStdin>,
    pub(super) stdin_closed: Arc<AtomicBool>,
    pub(super) output_notify: Arc<Notify>,
    pub(super) last_output_at: Arc<Mutex<Instant>>,
    pub(super) last_activity: Instant,
    pub(super) log_path: PathBuf,
    pub(super) log_sink: Arc<Mutex<LogSink>>,
    pub(super) stdout: Arc<Mutex<Vec<u8>>>,
    pub(super) stderr: Arc<Mutex<Vec<u8>>>,
    pub(super) stdout_summary: Arc<Mutex<StreamSummarizer>>,
    pub(super) stderr_summary: Arc<Mutex<StreamSummarizer>>,
    pub(super) readers: Vec<tokio::task::JoinHandle<()>>,
    pub(super) started: Instant,
    pub(super) finished_at: Option<Instant>,
    pub(super) exit_code: Option<i32>,
    pub(super) detached_readers: bool,
}

impl ManagedJob {
    fn elapsed_secs(&self) -> f64 {
        self.finished_at
            .map(|f| f.saturating_duration_since(self.started))
            .unwrap_or_else(|| self.started.elapsed())
            .as_secs_f64()
    }
}

/// 락 밖 `stdin` 쓰기 중 Future가 취소(drop)되어도 파이프를 닫고 `stdin_closed=true`를 동기적으로 보장한다.
struct StdinWriteGuard {
    stdin: Option<tokio::process::ChildStdin>,
    closed: Arc<AtomicBool>,
}

impl StdinWriteGuard {
    fn new(stdin: tokio::process::ChildStdin, closed: Arc<AtomicBool>) -> Self {
        Self {
            stdin: Some(stdin),
            closed,
        }
    }

    fn as_mut(&mut self) -> &mut tokio::process::ChildStdin {
        self.stdin.as_mut().expect("stdin guard already consumed")
    }

    fn into_inner(mut self) -> tokio::process::ChildStdin {
        self.stdin.take().expect("stdin guard already consumed")
    }
}

impl Drop for StdinWriteGuard {
    fn drop(&mut self) {
        if self.stdin.take().is_some() {
            self.closed.store(true, Ordering::SeqCst);
        }
    }
}

type ManagedJobRef = Arc<tokio::sync::Mutex<ManagedJob>>;
type JobMap = tokio::sync::Mutex<HashMap<String, ManagedJobRef>>;
static JOB_MANAGER: OnceLock<JobMap> = OnceLock::new();
static INTERACTIVE_SPAWN_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn interactive_spawn_lock() -> &'static tokio::sync::Mutex<()> {
    INTERACTIVE_SPAWN_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

const FINISHED_JOB_TTL: Duration = Duration::from_secs(3600);
pub(super) const MAX_FINISHED_JOBS: usize = 16;

pub(super) fn job_manager() -> &'static JobMap {
    JOB_MANAGER.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

/// 완료된 Job의 메모리 버퍼와 로그 파일이 누적되지 않도록 TTL(1시간) 및 보관 상한(16개) 초과분을 정리한다.
pub(super) async fn prune_finished_jobs() {
    let entries: Vec<(String, ManagedJobRef)> = {
        let mgr = job_manager().lock().await;
        mgr.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let now = Instant::now();
    let mut finished: Vec<(String, Instant)> = Vec::new();
    let mut to_remove: Vec<String> = Vec::new();
    for (id, job_ref) in entries {
        let _ = try_reap_managed_job(&job_ref).await;
        let Ok(job) = job_ref.try_lock() else {
            continue;
        };
        if job.exit_code.is_some() {
            let done_at = job.finished_at.unwrap_or(job.started);
            if now.saturating_duration_since(done_at) > FINISHED_JOB_TTL {
                to_remove.push(id);
            } else {
                finished.push((id, done_at));
            }
        }
    }
    if finished.len() > MAX_FINISHED_JOBS {
        finished.sort_by_key(|(_, ts)| *ts);
        let excess = finished.len() - MAX_FINISHED_JOBS;
        for (id, _) in finished.into_iter().take(excess) {
            to_remove.push(id);
        }
    }
    if !to_remove.is_empty() {
        let mut logs_to_delete = Vec::new();
        {
            let mut mgr = job_manager().lock().await;
            for id in to_remove {
                let remove_info = mgr.get(&id).and_then(|job_ref| {
                    job_ref
                        .try_lock()
                        .ok()
                        .filter(|j| j.exit_code.is_some())
                        .map(|j| j.log_path.clone())
                });
                if let Some(lp) = remove_info {
                    mgr.remove(&id);
                    logs_to_delete.push(lp);
                }
            }
        }
        for lp in logs_to_delete {
            let _ = tokio::fs::remove_file(lp).await;
        }
    }
}

/// 주기적 정리: 유휴 대화형 REPL 회수 + 완료된 Job 메모리/로그 퇴출 + 고아 `jobs/*.log` 삭제.
pub async fn run_housekeeping(jobs_dir: PathBuf, keep_days: u64) {
    prune_idle_interactive_jobs().await;
    prune_finished_jobs().await;
    if keep_days > 0 {
        let _ = tokio::task::spawn_blocking(move || prune_job_logs(&jobs_dir, keep_days)).await;
    }
}

/// 서버 종료 시 실행 중인 모든 백그라운드 Job 프로세스 그룹을 종료한다 (SIGTERM → 2초 대기 → SIGKILL).
pub async fn shutdown_all_jobs() {
    let jobs: Vec<_> = job_manager().lock().await.values().cloned().collect();
    futures_util::future::join_all(jobs.iter().map(|j| async move {
        if let Err(e) = stop_job_group(j, Duration::from_secs(2)).await {
            eprintln!("[job] shutdown incomplete: {e}");
        }
    }))
    .await;
}

/// Job 로그 폴더를 생성하고 권한을 0700으로 맞춘다 (테스트 및 지연 파일 전환용).
#[cfg(test)]
pub(super) fn job_log_dir(ctx: &ToolCtx) -> Result<PathBuf, String> {
    let dir = ctx.data_dir.join("jobs");
    crate::util::private_leaf_dir(&dir, true)
        .map_err(|e| format!("cannot create job log directory {}: {e}", dir.display()))?;
    Ok(dir)
}

async fn flush_log_sink(log_sink: &Arc<Mutex<LogSink>>) {
    let is_file = log_sink.lock().unwrap().is_file();
    if !is_file {
        return;
    }
    let sink = log_sink.clone();
    let _ = tokio::task::spawn_blocking(move || {
        sink.lock().unwrap().flush_if_file();
    })
    .await;
}

/// 실행 중인 백그라운드 Job의 프로세스 그룹 ID(= PID) 목록을 정렬·중복 제거하여 반환한다.
pub async fn active_job_pgids() -> Vec<u32> {
    let entries: Vec<ManagedJobRef> = {
        let mgr = job_manager().lock().await;
        mgr.values().cloned().collect()
    };
    let mut pgids = Vec::new();
    for job_ref in entries {
        let _ = try_reap_managed_job(&job_ref).await;
        let job = job_ref.lock().await;
        if job.exit_code.is_none()
            && let Some(pid) = job.child.as_ref().and_then(|c| c.id()).filter(|&p| p > 1)
        {
            pgids.push(pid);
        }
    }
    pgids.sort_unstable();
    pgids.dedup();
    pgids
}

/// 버퍼 제한을 넘으면 오래된 앞부분을 제거하고 항상 끝부분을 보존한다.
pub(super) fn append_tail(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) {
    if cap == 0 {
        return;
    }
    if chunk.len() >= cap {
        buf.clear();
        buf.extend_from_slice(&chunk[chunk.len() - cap..]);
        return;
    }
    let overflow = buf.len().saturating_add(chunk.len()).saturating_sub(cap);
    if overflow > 0 {
        buf.drain(..overflow);
    }
    buf.extend_from_slice(chunk);
}

struct StreamReaderCtx {
    buf: Arc<Mutex<Vec<u8>>>,
    cap: usize,
    sink: Arc<Mutex<LogSink>>,
    stream: StreamKind,
    summarizer: Arc<Mutex<StreamSummarizer>>,
    log_path: PathBuf,
    output_notify: Arc<Notify>,
    last_output_at: Arc<Mutex<Instant>>,
}

/// 파이프는 끝까지 읽어 자식이 막히지 않게 하면서, 메모리 tail·온라인 요약기·지연 LogSink에 기록한다.
async fn read_capped<R: AsyncRead + Unpin>(mut r: R, ctx: StreamReaderCtx) {
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => {
                ctx.summarizer.lock().unwrap().finish();
                flush_log_sink(&ctx.sink).await;
                ctx.output_notify.notify_waiters();
                break;
            }
            Ok(n) => {
                {
                    let mut g = ctx.buf.lock().unwrap();
                    append_tail(&mut g, &chunk[..n], ctx.cap);
                }
                let exceeds_short = {
                    let mut s = ctx.summarizer.lock().unwrap();
                    s.push_bytes(&chunk[..n]);
                    s.exceeds_short_live()
                };
                let (is_file, need_materialize) = {
                    let mut g = ctx.sink.lock().unwrap();
                    if g.is_file() {
                        (true, false)
                    } else {
                        g.write_chunk(ctx.stream, &chunk[..n]);
                        (false, exceeds_short)
                    }
                };
                if need_materialize {
                    let sink_bg = ctx.sink.clone();
                    let lp_bg = ctx.log_path.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = sink_bg.lock().unwrap().materialize_file(&lp_bg);
                    })
                    .await;
                } else if is_file {
                    let data = chunk[..n].to_vec();
                    let sink_bg = ctx.sink.clone();
                    let stream = ctx.stream;
                    let _ = tokio::task::spawn_blocking(move || {
                        sink_bg.lock().unwrap().write_chunk(stream, &data);
                    })
                    .await;
                }
                *ctx.last_output_at.lock().unwrap() = Instant::now();
                ctx.output_notify.notify_waiters();
            }
        }
    }
}

async fn finish_job_readers(readers: Vec<tokio::task::JoinHandle<()>>) -> bool {
    let mut detached = false;
    for mut handle in readers {
        if tokio::time::timeout(Duration::from_millis(500), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            detached = true;
        }
    }
    detached
}

/// 종료 코드. 시그널로 끝난 프로세스는 -(시그널 번호)로 표시한다.
fn exit_code_of(status: &std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(1))
}

fn signal_name(sig: i32) -> String {
    match sig {
        1 => "SIGHUP".into(),
        2 => "SIGINT".into(),
        3 => "SIGQUIT".into(),
        6 => "SIGABRT".into(),
        9 => "SIGKILL".into(),
        11 => "SIGSEGV".into(),
        13 => "SIGPIPE".into(),
        15 => "SIGTERM".into(),
        n => format!("SIG#{n}"),
    }
}

/// 사람이 읽는 종료 설명: "exit code 0" / "terminated by signal 15/SIGTERM"
pub(super) fn describe_exit(code: i32) -> String {
    if code < 0 {
        format!("terminated by signal {}/{}", -code, signal_name(-code))
    } else {
        format!("exit code {code}")
    }
}

/// 종료 여부를 비블로킹으로 확인하고, 종료 시 reader 드레인과 파일 flush까지 마친다.
async fn try_reap_managed_job(job_ref: &ManagedJobRef) -> Result<Option<i32>, String> {
    let (status, readers, log_sink) = {
        let mut job = job_ref.lock().await;
        if let Some(code) = job.exit_code {
            return Ok(Some(code));
        }
        let child = job
            .child
            .as_mut()
            .ok_or_else(|| "job child handle is unavailable".to_string())?;
        // 워커가 남으면 리더의 종료 상태를 소비하지 않는다. job_id와 안전한 PGID를 유지한다.
        if !process_group::group_quiet(child)
            .await
            .map_err(|e| format!("job group check failed: {e}"))?
        {
            return Ok(None);
        }
        let status = child
            .try_wait()
            .map_err(|e| format!("job wait failed: {e}"))?;
        if let Some(status) = status {
            let code = exit_code_of(&status);
            job.exit_code = Some(code);
            job.finished_at = Some(Instant::now());
            job.child.take();
            job.stdin.take();
            job.stdin_closed.store(true, Ordering::SeqCst);
            let readers = std::mem::take(&mut job.readers);
            (Some(code), readers, Some(job.log_sink.clone()))
        } else {
            (None, Vec::new(), None)
        }
    };
    if let Some(code) = status {
        let detached = finish_job_readers(readers).await;
        if let Some(sink) = log_sink {
            flush_log_sink(&sink).await;
        }
        let mut job = job_ref.lock().await;
        job.detached_readers |= detached;
        return Ok(Some(code));
    }
    Ok(None)
}

/// wait_secs 동안 주기적으로 확인한다. 잠깐씩 Job 잠금을 놓아 job_kill이 끼어들 수 있게 한다.
async fn wait_managed_job(job_ref: &ManagedJobRef, wait_secs: u64) -> Result<Option<i32>, String> {
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    loop {
        if let Some(code) = try_reap_managed_job(job_ref).await? {
            return Ok(Some(code));
        }
        if wait_secs == 0 || Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn job_output_tail(job: &ManagedJob, max_output: usize) -> (String, String, bool) {
    let cap = max_output.max(1024);
    let stdout_raw = decode_console_bytes(&job.stdout.lock().unwrap());
    let stderr_raw = decode_console_bytes(&job.stderr.lock().unwrap());
    let truncated = stdout_raw.len() > cap || stderr_raw.len() > cap;
    let stdout = truncate_middle(stdout_raw, cap);
    let stderr = truncate_middle(stderr_raw, cap);
    (stdout, stderr, truncated)
}

/// 30분 이상 입력/출력이 없는 대화형 REPL 프로세스를 자동 회수한다 (SIGTERM -> 1초 -> SIGKILL).
/// 회수(시그널 종료)한 Job 수를 반환한다.
pub async fn prune_idle_interactive_jobs() -> usize {
    let jobs: Vec<_> = job_manager().lock().await.values().cloned().collect();
    let now = Instant::now();
    futures_util::future::join_all(
        jobs.iter()
            .map(|j| stop_job_group_if(j, Duration::from_secs(1), Some(now))),
    )
    .await
    .into_iter()
    .filter(|r| matches!(r, Ok(Some((Stop::Graceful | Stop::Forced, _)))))
    .count()
}

async fn stop_job_group(job_ref: &ManagedJobRef, grace: Duration) -> Result<(Stop, i32), String> {
    stop_job_group_if(job_ref, grace, None)
        .await?
        .ok_or("job was not selected".into())
}

async fn stop_job_group_if(
    job_ref: &ManagedJobRef,
    grace: Duration,
    idle_at: Option<Instant>,
) -> Result<Option<(Stop, i32)>, String> {
    let stopped = {
        // 임의의 상태조회가 리더를 먼저 reap하지 못하도록 그룹 종료 동안 소유권을 고정한다.
        let mut job = job_ref.lock().await;
        if let Some(code) = job.exit_code {
            return Ok(Some((Stop::Finished, code)));
        }
        // 같은 락 안에서 유휴 여부와 종료를 결정한다. 그 사이 재개된 REPL을 종료하지 않는다.
        if let Some(now) = idle_at {
            let last = job.last_activity.max(*job.last_output_at.lock().unwrap());
            if !job.interactive || now.saturating_duration_since(last) <= INTERACTIVE_IDLE_TTL {
                return Ok(None);
            }
        }
        job.stdin.take();
        job.stdin_closed.store(true, Ordering::SeqCst);
        let child = job
            .child
            .as_ref()
            .ok_or("job child handle is unavailable")?;
        process_group::terminate(child, grace)
            .await
            .map_err(|e| e.to_string())?
    };
    let code = try_reap_managed_job(job_ref)
        .await?
        .ok_or("job group exit not confirmed")?;
    Ok(Some((stopped, code)))
}

async fn count_active_interactive_jobs() -> usize {
    let entries: Vec<ManagedJobRef> = {
        let mgr = job_manager().lock().await;
        mgr.values().cloned().collect()
    };
    let mut count = 0usize;
    for job_ref in entries {
        let _ = try_reap_managed_job(&job_ref).await;
        let job = job_ref.lock().await;
        if job.interactive && job.exit_code.is_none() {
            count += 1;
        }
    }
    count
}

async fn log_sink_current_len(log_sink: &Arc<Mutex<LogSink>>, log_path: &Path) -> u64 {
    let mem_len = {
        let sink = log_sink.lock().unwrap();
        if sink.is_file() {
            None
        } else {
            Some(sink.render_memory_bytes().len() as u64)
        }
    };
    if let Some(n) = mem_len {
        return n;
    }
    flush_log_sink(log_sink).await;
    tokio::fs::metadata(log_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0)
}

/// 대화형 Job 대기: 새 출력이 들어온 뒤 idle_ms 동안 정적이 유지되면 wait_secs를 다 쓰지 않고 즉시 반환한다.
async fn wait_managed_job_interactive(
    job_ref: &ManagedJobRef,
    wait_secs: u64,
    idle_ms: u64,
    since: Instant,
) -> Result<Option<i32>, String> {
    let (notify, last_output_at) = {
        let job = job_ref.lock().await;
        (job.output_notify.clone(), job.last_output_at.clone())
    };
    let hard_deadline = Instant::now() + Duration::from_secs(wait_secs);
    let idle_dur = Duration::from_millis(idle_ms.clamp(50, MAX_INTERACTIVE_IDLE_MS));

    loop {
        if let Some(code) = try_reap_managed_job(job_ref).await? {
            return Ok(Some(code));
        }
        let now = Instant::now();
        if wait_secs == 0 || now >= hard_deadline {
            return Ok(None);
        }

        // lost wakeup 방지: last_output_at 확인 전에 waiter 등록
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let last_out = *last_output_at.lock().unwrap();
        let sleep_until = if last_out > since {
            let settle_at = last_out + idle_dur;
            if now >= settle_at {
                return Ok(None);
            }
            settle_at.min(hard_deadline)
        } else {
            (now + Duration::from_millis(100)).min(hard_deadline)
        };

        let wait_for = sleep_until.saturating_duration_since(now);
        let _ = tokio::time::timeout(wait_for, notified).await;
    }
}

pub(super) async fn tool_run_command_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let cmd_str = args
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let cwd_str = args.get("cwd").and_then(|v| v.as_str()).map(str::to_string);
    let interactive = args
        .get("interactive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let requested_wait = args
        .get("wait_secs")
        .or_else(|| args.get("timeout"))
        .and_then(|v| v.as_u64())
        .unwrap_or(if interactive {
            DEFAULT_INTERACTIVE_WAIT_SECS
        } else {
            20
        });
    let (wait_secs, _) =
        effective_sync_wait_secs(requested_wait, ctx.max_timeout, ctx.max_sync_wait_secs, 1);
    let mut meta = AuditMeta {
        cmd: cmd_str,
        cwd: cwd_str,
        wait_secs: Some(wait_secs),
        ..AuditMeta::default()
    };
    let val = tool_run_command_impl(args, ctx, &mut meta).await;
    (val, meta)
}

#[cfg(test)]
pub(super) async fn tool_run_command(args: &Value, ctx: &ToolCtx) -> Value {
    let mut meta = AuditMeta::default();
    tool_run_command_impl(args, ctx, &mut meta).await
}

async fn tool_run_command_impl(args: &Value, ctx: &ToolCtx, meta: &mut AuditMeta) -> Value {
    let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
    if command.trim().is_empty() {
        return err_text("command is empty".into());
    }
    let cwd = match checked_workspace_path(args.get("cwd").and_then(|v| v.as_str()), &ctx.workspace)
    {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    if !cwd.is_dir() {
        return err_text(format!("cwd not found: {}", cwd.display()));
    }
    let interactive = args
        .get("interactive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let idle_ms = match opt_u64(args, "idle_ms", "") {
        Ok(v) => v
            .unwrap_or(DEFAULT_INTERACTIVE_IDLE_MS)
            .clamp(50, MAX_INTERACTIVE_IDLE_MS),
        Err(e) => return err_text(e),
    };
    // timeout은 이전 클라이언트와의 호환용 별칭이다.
    let wait_opt = match opt_u64(args, "wait_secs", "") {
        Ok(Some(v)) => Some(v),
        Ok(None) => match opt_u64(args, "timeout", "") {
            Ok(v) => v,
            Err(e) => return err_text(e),
        },
        Err(e) => return err_text(e),
    };
    let requested_wait = wait_opt.unwrap_or(if interactive {
        DEFAULT_INTERACTIVE_WAIT_SECS
    } else {
        20
    });
    let (wait_secs, wait_capped) =
        effective_sync_wait_secs(requested_wait, ctx.max_timeout, ctx.max_sync_wait_secs, 1);

    let interactive_guard = if interactive {
        let guard = interactive_spawn_lock().lock().await;
        prune_idle_interactive_jobs().await;
        if count_active_interactive_jobs().await >= MAX_INTERACTIVE_JOBS {
            return err_text(format!(
                "too many active interactive jobs (max {MAX_INTERACTIVE_JOBS}); stop an existing job with job_control(action=\"kill\") first"
            ));
        }
        Some(guard)
    } else {
        None
    };

    let job_id = uuid::Uuid::new_v4().to_string();
    let log_path = ctx.data_dir.join("jobs").join(format!("{job_id}.log"));
    let cap = (ctx.max_output * 4).max(64 * 1024);
    let log_sink = Arc::new(Mutex::new(LogSink::new_memory(cap)));
    let cmd_preview = mask_secrets_limit(command, 120);

    let mut cmd = tokio::process::Command::new(&ctx.shell);
    cmd.arg(if ctx.shell_login { "-lc" } else { "-c" })
        .arg(command)
        .current_dir(&cwd)
        .stdin(if interactive {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("TERM", "dumb")
        .env("PAGER", "cat")
        .env("GIT_PAGER", "cat")
        .env("GIT_TERMINAL_PROMPT", "0")
        // Child가 Job 관리자 맵에 보관되므로 이 함수가 반환되어도 종료되지 않는다.
        .kill_on_drop(false)
        .process_group(0);
    if interactive {
        cmd.env("PYTHONUNBUFFERED", "1");
    }
    apply_gui_env(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return err_text(format!("spawn failed ({}): {e}", ctx.shell));
        }
    };
    let pid = child.id().unwrap_or(0);
    let stdin = child.stdin.take();
    let stdin_closed = Arc::new(AtomicBool::new(stdin.is_none()));
    let output_notify = Arc::new(Notify::new());
    let now = Instant::now();
    let last_output_at = Arc::new(Mutex::new(now));
    let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let out_sum = Arc::new(Mutex::new(StreamSummarizer::new()));
    let err_sum = Arc::new(Mutex::new(StreamSummarizer::new()));
    let mut readers = Vec::new();
    if let Some(s) = child.stdout.take() {
        readers.push(tokio::spawn(read_capped(
            s,
            StreamReaderCtx {
                buf: out_buf.clone(),
                cap,
                sink: log_sink.clone(),
                stream: StreamKind::Stdout,
                summarizer: out_sum.clone(),
                log_path: log_path.clone(),
                output_notify: output_notify.clone(),
                last_output_at: last_output_at.clone(),
            },
        )));
    }
    if let Some(s) = child.stderr.take() {
        readers.push(tokio::spawn(read_capped(
            s,
            StreamReaderCtx {
                buf: err_buf.clone(),
                cap,
                sink: log_sink.clone(),
                stream: StreamKind::Stderr,
                summarizer: err_sum.clone(),
                log_path: log_path.clone(),
                output_notify: output_notify.clone(),
                last_output_at: last_output_at.clone(),
            },
        )));
    }

    let job_ref = Arc::new(tokio::sync::Mutex::new(ManagedJob {
        pid,
        cmd_preview,
        interactive,
        child: Some(child),
        stdin,
        stdin_closed,
        output_notify,
        last_output_at,
        last_activity: now,
        log_path: log_path.clone(),
        log_sink: log_sink.clone(),
        stdout: out_buf,
        stderr: err_buf,
        stdout_summary: out_sum,
        stderr_summary: err_sum,
        readers,
        started: now,
        finished_at: None,
        exit_code: None,
        detached_readers: false,
    }));
    prune_finished_jobs().await;
    // 요청 코루틴이 취소되어도 Child 소유권이 여기 남아 orphan이 되지 않는다.
    job_manager()
        .lock()
        .await
        .insert(job_id.clone(), job_ref.clone());
    drop(interactive_guard);

    let wait_res = if interactive {
        wait_managed_job_interactive(&job_ref, wait_secs, idle_ms, now).await
    } else {
        wait_managed_job(&job_ref, wait_secs).await
    };
    match wait_res {
        Ok(Some(code)) => {
            meta.exit = Some(describe_exit(code));
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);
            let FormattedJobStreams {
                stdout: mut text,
                stderr,
                mat_err,
                summarized,
            } = format_job_streams(&job_ref, ctx.max_output, full).await;
            let detached = job_ref.lock().await.detached_readers;
            if let Some(e) = mat_err {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&format!("[warning: could not save full log: {e}]"));
            }
            if !stderr.trim().is_empty() {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str("[stderr]\n");
                text.push_str(&stderr);
            }
            if code != 0 {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                if code < 0 {
                    text.push_str(&format!("[{}]", describe_exit(code)));
                } else {
                    text.push_str(&format!("[exit {code}]"));
                }
            }
            if detached {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(
                    "[note: a background process still holds the output pipe; returned early]",
                );
            }
            // 최종 stdout+stderr+메타데이터가 잘리는 경우 메모리/파일 원본을 job_read로 보존한다.
            if summarized || text.len() > ctx.max_output {
                meta.job_id = Some(job_id.clone());
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                if let Some(query) = ctx.job_query {
                    text.push_str(&format!(
                        "[job_id: {job_id}; use {query}(job_id, tail_lines/log_offset/full=true) to inspect full log]"
                    ));
                } else {
                    text.push_str(&format!("[job_id: {job_id}]"));
                }
                prune_finished_jobs().await;
            } else {
                job_manager().lock().await.remove(&job_id);
                cleanup_unused_job_log(&log_sink, &log_path).await;
            }
            if text.trim().is_empty() {
                text = "(no output)".into();
            }
            ok_text(truncate_middle(text, ctx.max_output))
        }
        Ok(None) => {
            // 백그라운드 Job 전환 시점에만 지연 로그 파일(0600)과 jobs/ 폴더를 생성한다.
            let sink_bg = log_sink.clone();
            let lp_bg = log_path.clone();
            let mat_err = tokio::task::spawn_blocking(move || {
                sink_bg.lock().unwrap().materialize_file(&lp_bg).err()
            })
            .await
            .unwrap_or_else(|e| Some(format!("log materialization task failed: {e}")));
            meta.status = Some("job");
            meta.job_id = Some(job_id.clone());
            let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);
            let FormattedJobStreams { stdout, stderr, .. } =
                format_job_streams(&job_ref, ctx.max_output / 2, full).await;
            let (pid, job_log_path) = {
                let job = job_ref.lock().await;
                (job.pid, job.log_path.clone())
            };
            let mut msg = format!(
                "command is still running; moved to background job\njob_id: {job_id}\npid: {pid}\nlog: {}",
                job_log_path.display()
            );
            if wait_capped {
                msg.push_str(&format!(
                    "\n[note: wait_secs capped at {}s (requested {requested_wait}s) to avoid MCP timeout]",
                    ctx.max_sync_wait_secs.clamp(1, 120)
                ));
            }
            if interactive {
                let next_offset = log_sink_current_len(&log_sink, &log_path).await;
                msg.push_str(&format!("\ninteractive: true\nnext_offset: {next_offset}"));
            }
            if let Some(e) = mat_err {
                msg.push_str(&format!("\n[warning: could not create log file: {e}]"));
            }
            if !stdout.trim().is_empty() {
                msg.push_str(&format!("\npartial stdout:\n{stdout}"));
            }
            if !stderr.trim().is_empty() {
                msg.push_str(&format!("\npartial stderr:\n{stderr}"));
            }
            ok_text(truncate_middle(msg, ctx.max_output))
        }
        Err(e) => {
            if stop_job_group(&job_ref, Duration::from_millis(100))
                .await
                .is_ok()
            {
                job_manager().lock().await.remove(&job_id);
                cleanup_unused_job_log(&log_sink, &log_path).await;
            }
            err_text(format!("job {job_id} wait failed: {e}"))
        }
    }
}

pub(super) async fn find_managed_job(job_id: &str) -> Option<ManagedJobRef> {
    job_manager().lock().await.get(job_id).cloned()
}

pub(super) async fn tool_job_read_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    if args.get("job_id").is_some() {
        return tool_job_status_audited(args, ctx).await;
    }
    if !has_only_options(args, &[]) {
        return tool_error("unexpected option for this action");
    }
    let meta = AuditMeta {
        handler: Some("job_list".into()),
        ..AuditMeta::default()
    };
    (tool_job_list(ctx.max_output).await, meta)
}

pub(super) async fn tool_job_control_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    match args["action"].as_str() {
        Some("kill") if has_only_options(args, &["action", "job_id"]) => {
            tool_job_kill_audited(args, ctx).await
        }
        Some("kill") => tool_error("unexpected option for this action"),
        Some("stdin") if args["input"].is_string() || args["eof"] == true => {
            tool_job_status_audited(args, ctx).await
        }
        _ => tool_error("expected kill or stdin with input and/or eof=true"),
    }
}

pub(super) async fn tool_job_list(max_output: usize) -> Value {
    let entries: Vec<(String, ManagedJobRef)> = {
        let mgr = job_manager().lock().await;
        mgr.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    if entries.is_empty() {
        return ok_text("(no jobs)".into());
    }
    struct JobRow {
        running: bool,
        sort_key: Instant,
        line: String,
    }
    let mut rows = Vec::with_capacity(entries.len());
    for (id, job_ref) in entries {
        let _ = try_reap_managed_job(&job_ref).await;
        let job = job_ref.lock().await;
        let running = job.exit_code.is_none();
        let status = match job.exit_code {
            Some(code) => format!("finished ({})", describe_exit(code)),
            None => "running".to_string(),
        };
        let elapsed = job.elapsed_secs();
        let has_log = job.log_sink.lock().unwrap().is_file();
        let sort_key = job.finished_at.unwrap_or(job.started);
        let mode_col = if job.interactive { " | mode=repl" } else { "" };
        rows.push(JobRow {
            running,
            sort_key,
            line: format!(
                "{id} | pid={} | {status} | {elapsed:.1}s | log={}{mode_col} | cmd={}",
                job.pid,
                if has_log { "file" } else { "memory" },
                job.cmd_preview
            ),
        });
    }
    rows.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then_with(|| b.sort_key.cmp(&a.sort_key))
    });
    let out: Vec<String> = rows.into_iter().map(|r| r.line).collect();
    ok_text(truncate_middle(out.join("\n"), max_output))
}

pub(super) async fn tool_job_status_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let job_id = args
        .get("job_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let has_io = args.get("input").and_then(|v| v.as_str()).is_some()
        || args.get("eof").and_then(|v| v.as_bool()).unwrap_or(false);
    let wait_secs = args
        .get("wait_secs")
        .and_then(|v| v.as_u64())
        .map(|v| effective_sync_wait_secs(v, ctx.max_timeout, ctx.max_sync_wait_secs, 0).0)
        .or(if has_io {
            Some(
                effective_sync_wait_secs(
                    DEFAULT_INTERACTIVE_WAIT_SECS,
                    ctx.max_timeout,
                    ctx.max_sync_wait_secs,
                    0,
                )
                .0,
            )
        } else {
            None
        });
    let mut meta = AuditMeta {
        job_id,
        wait_secs,
        handler: Some("job_status".into()),
        ..AuditMeta::default()
    };
    let val = tool_job_status_impl(args, ctx, &mut meta).await;
    (val, meta)
}

pub(super) fn read_job_log_tail_lines(
    bytes: &[u8],
    tail_lines: usize,
    max_output: usize,
) -> String {
    let text = decode_console_bytes(bytes);
    let all: Vec<&str> = text.split_inclusive('\n').collect();
    if all.is_empty() {
        return "(empty log)".into();
    }
    let from = all.len().saturating_sub(tail_lines);
    let slice = &all[from..];
    let mut size = 0usize;
    let mut keep = 0usize;
    for l in slice.iter().rev() {
        if size + l.len() > max_output && keep > 0 {
            break;
        }
        size += l.len();
        keep += 1;
    }
    let skip = slice.len() - keep;
    let mut out = String::new();
    if skip > 0 {
        out.push_str(&format!(
            "... {skip} older line(s) omitted (size limit {max_output} bytes)\n"
        ));
    }
    for l in &slice[skip..] {
        if keep == 1 && l.len() > max_output {
            out.push_str(&truncate_middle((*l).to_string(), max_output));
        } else {
            out.push_str(l);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

const JOB_TAIL_SCAN_CAP: u64 = 16 * 1024 * 1024;

/// 청크 끝이 불완전한 멀티바이트 UTF-8 시퀀스로 잘려 있으면 그 직전 바이트 길이를 돌려준다.
fn utf8_trim_incomplete_tail(slice: &[u8], at_eof: bool) -> usize {
    if at_eof || slice.is_empty() {
        return slice.len();
    }
    let max_back = slice.len().min(3);
    for back in 1..=max_back {
        let idx = slice.len() - back;
        let b = slice[idx];
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let expected = match b {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => 0,
        };
        if expected > back && idx > 0 && slice[idx + 1..].iter().all(|&c| (c & 0xC0) == 0x80) {
            return idx;
        }
        break;
    }
    slice.len()
}

#[cfg(test)]
pub(super) fn slice_job_log_chunk(
    bytes: &[u8],
    offset: u64,
    max_output: usize,
) -> (String, u64, u64, bool) {
    let total = bytes.len() as u64;
    let start = offset.min(total) as usize;
    let raw_end = (start + max_output.max(1)).min(bytes.len());
    let at_eof = raw_end >= bytes.len();
    let valid_len = utf8_trim_incomplete_tail(&bytes[start..raw_end], at_eof);
    let end = start + valid_len;
    let text = decode_console_bytes(&bytes[start..end]);
    let next = end as u64;
    let eof = next >= total;
    (text, next, total, eof)
}

async fn read_job_log_chunk_from_source(
    log_sink: &Arc<Mutex<LogSink>>,
    log_path: &Path,
    offset: u64,
    max_output: usize,
) -> Result<(String, u64, u64, bool), String> {
    let mem_bytes = {
        let sink = log_sink.lock().unwrap();
        if sink.is_file() {
            None
        } else {
            Some(sink.render_memory_bytes())
        }
    };
    if let Some(bytes) = mem_bytes {
        let total = bytes.len() as u64;
        let start = offset.min(total) as usize;
        let raw_end = (start + max_output.max(1)).min(bytes.len());
        let valid_len = utf8_trim_incomplete_tail(&bytes[start..raw_end], raw_end >= bytes.len());
        let end = start + valid_len;
        let text = decode_console_bytes(&bytes[start..end]);
        let next = end as u64;
        return Ok((text, next, total, next >= total));
    }

    flush_log_sink(log_sink).await;
    let lp = log_path.to_path_buf();
    let want = max_output.max(1);
    tokio::task::spawn_blocking(move || -> Result<(String, u64, u64, bool), String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&lp)
            .map_err(|e| format!("cannot read job log {}: {e}", lp.display()))?;
        let total = f
            .metadata()
            .map_err(|e| format!("cannot stat job log {}: {e}", lp.display()))?
            .len();
        let start = offset.min(total);
        f.seek(SeekFrom::Start(start))
            .map_err(|e| format!("cannot seek job log {}: {e}", lp.display()))?;
        let mut buf = Vec::with_capacity(want.min(64 * 1024));
        f.take(want as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read job log {}: {e}", lp.display()))?;
        let at_eof = start.saturating_add(buf.len() as u64) >= total;
        let valid_len = utf8_trim_incomplete_tail(&buf, at_eof);
        let text = decode_console_bytes(&buf[..valid_len]);
        let next = start.saturating_add(valid_len as u64);
        Ok((text, next, total, next >= total))
    })
    .await
    .map_err(|e| format!("job log reader task failed: {e}"))?
}

pub(super) async fn read_job_log_tail_from_source(
    log_sink: &Arc<Mutex<LogSink>>,
    log_path: &Path,
    tail_lines: usize,
    max_output: usize,
) -> Result<String, String> {
    let mem_bytes = {
        let sink = log_sink.lock().unwrap();
        if sink.is_file() {
            None
        } else {
            Some(sink.render_memory_bytes())
        }
    };
    if let Some(bytes) = mem_bytes {
        return Ok(read_job_log_tail_lines(&bytes, tail_lines, max_output));
    }

    flush_log_sink(log_sink).await;
    let lp = log_path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(&lp)
            .map_err(|e| format!("cannot read job log {}: {e}", lp.display()))?;
        let total = f
            .metadata()
            .map_err(|e| format!("cannot stat job log {}: {e}", lp.display()))?
            .len();
        if total == 0 {
            return Ok("(empty log)".into());
        }
        let mut window = ((max_output.saturating_mul(2)).max(64 * 1024) as u64)
            .min(total)
            .min(JOB_TAIL_SCAN_CAP);
        loop {
            let seek_pos = total.saturating_sub(window);
            f.seek(SeekFrom::Start(seek_pos))
                .map_err(|e| format!("cannot seek job log {}: {e}", lp.display()))?;
            let mut buf = Vec::with_capacity(window as usize);
            f.by_ref()
                .take(window)
                .read_to_end(&mut buf)
                .map_err(|e| format!("cannot read job log {}: {e}", lp.display()))?;
            let nl_count = buf.iter().filter(|&&b| b == b'\n').count();
            if nl_count >= tail_lines.saturating_add(1)
                || seek_pos == 0
                || window >= JOB_TAIL_SCAN_CAP
            {
                let slice = if seek_pos > 0
                    && let Some(pos) = buf.iter().position(|&b| b == b'\n')
                {
                    &buf[pos + 1..]
                } else {
                    &buf[..]
                };
                return Ok(read_job_log_tail_lines(slice, tail_lines, max_output));
            }
            let next_window = window.saturating_mul(2).min(total).min(JOB_TAIL_SCAN_CAP);
            if next_window == window {
                return Ok(read_job_log_tail_lines(&buf, tail_lines, max_output));
            }
            window = next_window;
        }
    })
    .await
    .map_err(|e| format!("job log tail reader task failed: {e}"))?
}

async fn tool_job_status_impl(args: &Value, ctx: &ToolCtx, meta: &mut AuditMeta) -> Value {
    let job_id = args
        .get("job_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    if job_id.is_empty() {
        return err_text("job_id is empty".into());
    }
    let input_opt = args.get("input").and_then(|v| v.as_str());
    let send_eof = args.get("eof").and_then(|v| v.as_bool()).unwrap_or(false);
    let has_io = input_opt.is_some() || send_eof;
    if has_io && ctx.read_only {
        return err_text("read_only mode: cannot send input or eof to a job".into());
    }
    if let Some(inp) = input_opt
        && inp.len() > MAX_STDIN_BYTES
    {
        return err_text(format!("input too large (max {MAX_STDIN_BYTES} bytes)"));
    }
    let (wait_secs, requested_wait_capped) = match opt_u64(args, "wait_secs", "") {
        Ok(v) => {
            let req = v.unwrap_or(if has_io {
                DEFAULT_INTERACTIVE_WAIT_SECS
            } else {
                0
            });
            let (eff, capped_by_sync) =
                effective_sync_wait_secs(req, ctx.max_timeout, ctx.max_sync_wait_secs, 0);
            (eff, capped_by_sync.then_some(req))
        }
        Err(e) => return err_text(e),
    };
    let idle_ms = match opt_u64(args, "idle_ms", "") {
        Ok(v) => v
            .unwrap_or(DEFAULT_INTERACTIVE_IDLE_MS)
            .clamp(50, MAX_INTERACTIVE_IDLE_MS),
        Err(e) => return err_text(e),
    };
    let tail_lines_opt = match opt_u64(args, "tail_lines", "") {
        Ok(v) => v.map(|n| n.clamp(1, 2000) as usize),
        Err(e) => return err_text(e),
    };
    let log_offset_opt = match opt_u64(args, "log_offset", "") {
        Ok(v) => v,
        Err(e) => return err_text(e),
    };

    let Some(job_ref) = find_managed_job(job_id).await else {
        return err_text(format!("unknown job_id: {job_id}"));
    };

    let mut auto_offset: Option<u64> = None;
    let mut wait_since = Instant::now();
    let is_interactive = { job_ref.lock().await.interactive };

    if has_io {
        let _ = try_reap_managed_job(&job_ref).await;
        let (log_sink_pre, log_path_pre) = {
            let job = job_ref.lock().await;
            if !job.interactive {
                return err_text(format!(
                    "job {job_id} is not interactive (start run_command with interactive=true)"
                ));
            }
            if let Some(code) = job.exit_code {
                return err_text(format!(
                    "job {job_id} already finished ({})",
                    describe_exit(code)
                ));
            }
            (job.log_sink.clone(), job.log_path.clone())
        };

        if tail_lines_opt.is_none() && log_offset_opt.is_none() {
            auto_offset = Some(log_sink_current_len(&log_sink_pre, &log_path_pre).await);
        }

        // stdin을 잠시 소유권 이전해 락 밖에서 write/flush 수행 (job_kill 블로킹 방지).
        // Future가 중간 취소되어도 Drop 가드가 파이프를 닫고 stdin_closed=true를 동기적으로 기록한다.
        let mut stdin_guard = {
            let mut job = job_ref.lock().await;
            if job.stdin_closed.load(Ordering::SeqCst) {
                return err_text(format!("job {job_id} stdin is already closed"));
            }
            let Some(s) = job.stdin.take() else {
                return err_text(format!("job {job_id} stdin is busy with another write"));
            };
            job.last_activity = Instant::now();
            StdinWriteGuard::new(s, job.stdin_closed.clone())
        };

        wait_since = Instant::now();
        let write_res: Result<(), String> = if let Some(inp) = input_opt {
            let stdin_handle = stdin_guard.as_mut();
            match tokio::time::timeout(Duration::from_secs(5), async {
                stdin_handle.write_all(inp.as_bytes()).await?;
                stdin_handle.flush().await
            })
            .await
            {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("failed to write to job {job_id} stdin: {e}")),
                Err(_) => Err(format!("timed out writing to job {job_id} stdin")),
            }
        } else {
            Ok(())
        };

        if let Err(e) = write_res {
            drop(stdin_guard);
            return err_text(e);
        }

        if send_eof {
            drop(stdin_guard);
            let mut job = job_ref.lock().await;
            job.last_activity = Instant::now();
        } else {
            let mut job = job_ref.lock().await;
            if job.exit_code.is_none() && !job.stdin_closed.load(Ordering::SeqCst) {
                job.stdin = Some(stdin_guard.into_inner());
            } else {
                drop(stdin_guard);
            }
            job.last_activity = Instant::now();
        }
    }

    let exit_code = if is_interactive && wait_secs > 0 {
        match wait_managed_job_interactive(&job_ref, wait_secs, idle_ms, wait_since).await {
            Ok(code) => code,
            Err(e) => return err_text(e),
        }
    } else {
        match wait_managed_job(&job_ref, wait_secs).await {
            Ok(code) => code,
            Err(e) => return err_text(e),
        }
    };
    if let Some(code) = exit_code {
        meta.exit = Some(describe_exit(code));
    }

    let effective_offset = log_offset_opt.or(auto_offset);
    let full = args.get("full").and_then(|v| v.as_bool()).unwrap_or(false);
    let need_summary_streams = tail_lines_opt.is_none() && effective_offset.is_none();
    let is_running = exit_code.is_none();
    let FormattedJobStreams {
        stdout,
        stderr,
        mat_err,
        ..
    } = if need_summary_streams {
        format_job_streams_mode(&job_ref, ctx.max_output / 2, full, is_running).await
    } else {
        FormattedJobStreams {
            stdout: String::new(),
            stderr: String::new(),
            mat_err: None,
            summarized: false,
        }
    };
    let (pid, state, elapsed, log_path, log_sink, detached, interactive, stdin_closed) = {
        let job = job_ref.lock().await;
        let elapsed = job.elapsed_secs();
        let state = match exit_code {
            Some(code) => format!("finished ({})", describe_exit(code)),
            None => "running".to_string(),
        };
        (
            job.pid,
            state,
            elapsed,
            job.log_path.clone(),
            job.log_sink.clone(),
            job.detached_readers,
            job.interactive,
            job.stdin_closed.load(Ordering::SeqCst),
        )
    };
    let source = if log_sink.lock().unwrap().is_file() {
        log_path.display().to_string()
    } else {
        "(memory)".to_string()
    };
    let mut text = format!(
        "job_id: {job_id}\npid: {pid}\nstatus: {state}\nelapsed: {elapsed:.1}s\nlog: {source}"
    );
    if interactive {
        let stdin_state = if stdin_closed { "closed" } else { "open" };
        text.push_str(&format!("\ninteractive: true\nstdin: {stdin_state}"));
    }
    if is_running && let Some(req) = requested_wait_capped {
        text.push_str(&format!(
            "\n[note: wait_secs capped at {}s (requested {req}s) to avoid MCP timeout]",
            ctx.max_sync_wait_secs.clamp(1, 120)
        ));
    }
    if let Some(e) = mat_err {
        text.push_str(&format!("\n[warning: could not save full log: {e}]"));
    }

    if let Some(offset) = effective_offset {
        // 커서 메타데이터와 UTF-8 변환(최악 3배) 예산을 먼저 남긴다.
        // 이미 발행한 next_offset 안의 원문을 마지막 truncation에서 잃지 않는다.
        text = truncate_middle(text, ctx.max_output / 2);
        let raw_budget = ctx.max_output.saturating_sub(text.len() + 256) / 3;
        let (chunk, next_offset, total_bytes, eof) =
            match read_job_log_chunk_from_source(&log_sink, &log_path, offset, raw_budget).await {
                Ok(v) => v,
                Err(e) => return err_text(e),
            };
        text.push_str(&format!(
            "\nlog_offset: {offset}\nnext_offset: {next_offset}\ntotal_bytes: {total_bytes}\neof: {eof}"
        ));
        if !chunk.is_empty() {
            text.push_str(&format!("\nlog chunk:\n{chunk}"));
        }
    } else if let Some(n) = tail_lines_opt {
        let tail_body =
            match read_job_log_tail_from_source(&log_sink, &log_path, n, ctx.max_output).await {
                Ok(b) => b,
                Err(e) => return err_text(e),
            };
        text.push_str(&format!("\nlog tail ({n} lines max):\n{tail_body}"));
    } else {
        if !stdout.trim().is_empty() {
            text.push_str(&format!("\nstdout tail:\n{stdout}"));
        }
        if !stderr.trim().is_empty() {
            text.push_str(&format!("\nstderr tail:\n{stderr}"));
        }
    }
    if detached {
        text.push_str("\n[note: output reader detached after the process ended]");
    }
    ok_text(truncate_middle(text, ctx.max_output))
}

async fn tool_job_kill_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let job_id = args
        .get("job_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut meta = AuditMeta {
        job_id,
        handler: Some("job_kill".into()),
        ..AuditMeta::default()
    };
    let val = tool_job_kill_impl(args, ctx, &mut meta).await;
    (val, meta)
}

async fn tool_job_kill_impl(args: &Value, _ctx: &ToolCtx, meta: &mut AuditMeta) -> Value {
    let job_id = args
        .get("job_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    if job_id.is_empty() {
        return err_text("job_id is empty".into());
    }
    let Some(job_ref) = find_managed_job(job_id).await else {
        return err_text(format!("unknown job_id: {job_id}"));
    };

    match stop_job_group(&job_ref, Duration::from_secs(1)).await {
        Ok((stopped, code)) => {
            meta.exit = Some(describe_exit(code));
            let status = match stopped {
                Stop::Finished => "already finished",
                Stop::Graceful => "stopped",
                Stop::Forced => "force-stopped",
            };
            let path = job_ref.lock().await.log_path.clone();
            ok_text(format!(
                "job {job_id} {status}; {}; log: {}",
                describe_exit(code),
                path.display()
            ))
        }
        Err(e) => err_text(format!("could not stop job {job_id}: {e}")),
    }
}
