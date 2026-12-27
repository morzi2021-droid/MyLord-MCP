//! Git 조회/커밋 도구 (`git_read`, `git_commit`) 및 민감 파일 차단.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncReadExt;

use super::jobs::append_tail;
use super::path::{checked_workspace_path, decode_console_bytes, truncate_middle};
use super::{ToolCtx, err_text, has_only_options, ok_text, opt_u64, tool_error};
use crate::audit::AuditMeta;
use tokio::io::AsyncRead;

const GIT_RAW_STDOUT_CAP: usize = 32 * 1024 * 1024;

// ── Git ─────────────────────────────────────────────────────────────

/// 스트림을 EOF까지 드레인(SIGPIPE 방지)하면서 앞/뒤만 최대 `cap` 바이트 보관한다.
pub(super) async fn read_head_tail_capped<R: AsyncRead + Unpin>(mut r: R, cap: usize) -> Vec<u8> {
    let head_cap = cap / 2;
    let tail_cap = cap.saturating_sub(head_cap);
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let mut total = 0u64;
    let mut chunk = [0u8; 8192];
    while let Ok(n) = r.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        let data = &chunk[..n];
        total = total.saturating_add(n as u64);
        let head_room = head_cap.saturating_sub(head.len());
        let to_head = head_room.min(data.len());
        if to_head > 0 {
            head.extend_from_slice(&data[..to_head]);
        }
        let rest = &data[to_head..];
        if !rest.is_empty() && tail_cap > 0 {
            append_tail(&mut tail, rest, tail_cap);
        }
    }
    let kept = (head.len() + tail.len()) as u64;
    if total > kept {
        let omitted = total - kept;
        let marker = format!("\n... [{omitted} bytes omitted] ...\n");
        let mut out = Vec::with_capacity(head.len() + marker.len() + tail.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(marker.as_bytes());
        out.extend_from_slice(&tail);
        out
    } else {
        head.extend_from_slice(&tail);
        head
    }
}

fn git_ceiling_dir(workspace: &Path) -> Option<PathBuf> {
    workspace
        .canonicalize()
        .ok()
        .and_then(|ws| ws.parent().map(Path::to_path_buf))
}

fn configure_git_cmd(cmd: &mut tokio::process::Command, cwd: &Path, workspace: Option<&Path>) {
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("GIT_LITERAL_PATHSPECS", "1")
        // git 메시지가 로캘(한국어 등)에 따라 달라지면 "nothing to commit" 같은 판별이 깨지므로 영어로 고정한다
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .process_group(0);
    if let Some(ceiling) = workspace.and_then(git_ceiling_dir) {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        // ssh 패스프레이즈/호스트 확인 프롬프트로 멈추지 않도록
        cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
    }
}

/// git 실행 → (성공 여부, 합친 출력)
async fn git(
    git_args: &[String],
    cwd: &Path,
    workspace: &Path,
    max_output: usize,
) -> Result<(bool, String), String> {
    if !cwd.is_dir() {
        return Err(format!("not found: {}", cwd.display()));
    }
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(git_args);
    configure_git_cmd(&mut cmd, cwd, Some(workspace));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("git failed to start: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_cap = max_output
        .saturating_mul(4)
        .clamp(256 * 1024, 4 * 1024 * 1024);
    let out_task = tokio::spawn(async move {
        match stdout {
            Some(s) => read_head_tail_capped(s, out_cap).await,
            None => Vec::new(),
        }
    });
    let err_task = tokio::spawn(async move {
        match stderr {
            Some(s) => read_head_tail_capped(s, 256 * 1024).await,
            None => Vec::new(),
        }
    });
    match tokio::time::timeout(Duration::from_secs(60), child.wait()).await {
        Ok(Ok(status)) => {
            let out_bytes = out_task.await.unwrap_or_default();
            let err_bytes = err_task.await.unwrap_or_default();
            let mut text = decode_console_bytes(&out_bytes);
            let stderr_txt = decode_console_bytes(&err_bytes);
            if !stderr_txt.trim().is_empty() {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&stderr_txt);
            }
            Ok((
                status.success(),
                truncate_middle(text.trim_end().to_string(), max_output),
            ))
        }
        Ok(Err(e)) => {
            out_task.abort();
            err_task.abort();
            Err(format!("git failed: {e}"))
        }
        Err(_) => {
            if let Some(pid) = child.id().filter(|&p| p > 0) {
                // SAFETY: 아직 회수되지 않은 git 자식 프로세스 그룹이다.
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            Err("git timed out (60s)".into())
        }
    }
}

fn git_value(res: Result<(bool, String), String>, empty_ok: &str) -> Value {
    match res {
        Ok((true, t)) if t.trim().is_empty() => ok_text(empty_ok.into()),
        Ok((true, t)) => ok_text(t),
        Ok((false, t)) => err_text(format!("git error: {t}")),
        Err(e) => err_text(e),
    }
}

fn repo_of(args: &Value, ctx: &ToolCtx) -> Result<PathBuf, String> {
    checked_workspace_path(
        args.get("repo_path").and_then(|v| v.as_str()),
        &ctx.workspace,
    )
}

/// `file_path`를 `repo` 기준으로 해석하고 `workspace` 및 `repo` 경계를 모두 검증한다.
/// 반환값은 `repo` 기준 상대 경로 문자열이다.
pub(super) fn checked_repo_file(fp: &str, repo: &Path, workspace: &Path) -> Result<String, String> {
    if fp.is_empty() {
        return Err("file_path is empty".into());
    }
    let repo_canon = repo
        .canonicalize()
        .map_err(|e| format!("repo cannot be resolved: {e}"))?;
    let ws_canon = workspace
        .canonicalize()
        .map_err(|e| format!("workspace cannot be resolved: {e}"))?;
    if !repo_canon.starts_with(&ws_canon) {
        return Err("repo is outside workspace".into());
    }
    let abs = super::path::resolve_workspace_path(Some(fp), &repo_canon, true)?;
    if !abs.starts_with(&ws_canon) {
        return Err(format!("path is outside workspace: {}", abs.display()));
    }
    let rel = abs
        .strip_prefix(&repo_canon)
        .map_err(|_| format!("path is outside repo: {}", abs.display()))?;
    if rel.as_os_str().is_empty() {
        Ok(".".to_string())
    } else {
        Ok(rel.to_string_lossy().to_string())
    }
}

/// git 실행 → (성공 여부, stdout 원본 바이트, stderr 문자열).
#[cfg(test)]
pub(super) async fn git_raw_stdout(
    git_args: &[String],
    cwd: &Path,
) -> Result<(bool, Vec<u8>, String), String> {
    git_raw_stdout_in(git_args, cwd, None).await
}

async fn git_raw_stdout_in(
    git_args: &[String],
    cwd: &Path,
    workspace: Option<&Path>,
) -> Result<(bool, Vec<u8>, String), String> {
    if !cwd.is_dir() {
        return Err(format!("not found: {}", cwd.display()));
    }
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(git_args);
    configure_git_cmd(&mut cmd, cwd, workspace);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("git failed to start: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(s) = stdout {
            let mut limited = s.take((GIT_RAW_STDOUT_CAP + 1) as u64);
            let _ = limited.read_to_end(&mut buf).await;
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    match tokio::time::timeout(Duration::from_secs(60), child.wait()).await {
        Ok(Ok(status)) => {
            let out_bytes = out_task.await.unwrap_or_default();
            if out_bytes.len() > GIT_RAW_STDOUT_CAP {
                return Err("git output exceeded 32 MiB safety limit".into());
            }
            let err_bytes = err_task.await.unwrap_or_default();
            Ok((
                status.success(),
                out_bytes,
                decode_console_bytes(&err_bytes),
            ))
        }
        Ok(Err(e)) => {
            out_task.abort();
            err_task.abort();
            Err(format!("git failed: {e}"))
        }
        Err(_) => {
            if let Some(pid) = child.id().filter(|&p| p > 0) {
                // SAFETY: 아직 회수되지 않은 git 자식 프로세스 그룹이다.
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            Err("git timed out (60s)".into())
        }
    }
}

fn is_sensitive_git_path(rel_path: &str) -> bool {
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_path);
    let lower = file_name.to_ascii_lowercase();
    let is_safe_env_template = matches!(
        lower.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    );
    if is_safe_env_template {
        return false;
    }
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.ends_with(".pem")
        || lower == "id_rsa"
        || lower == "id_ed25519"
}

fn parse_porcelain_z_paths(raw: &[u8]) -> Vec<([u8; 2], String)> {
    let mut out = Vec::new();
    let mut fields = raw.split(|&b| b == b'\0');
    while let Some(rec) = fields.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let xy = [rec[0], rec[1]];
        let path = String::from_utf8_lossy(&rec[3..]).into_owned();
        if matches!(xy[0], b'R' | b'C') || matches!(xy[1], b'R' | b'C') {
            // porcelain -z 는 rename/copy 시 다음 NUL 필드에 원본 경로를 덧붙인다.
            let _ = fields.next();
        }
        out.push((xy, path));
    }
    out
}

pub(super) fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

pub(super) async fn tool_git_read_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let (value, handler) = match args["action"].as_str() {
        Some("status") if has_only_options(args, &["action", "repo_path", "include_head"]) => {
            (tool_git_status(args, ctx).await, "git_status")
        }
        Some("diff")
            if has_only_options(
                args,
                &[
                    "action",
                    "repo_path",
                    "file_path",
                    "staged",
                    "stat_only",
                    "base_ref",
                ],
            ) =>
        {
            (tool_git_diff(args, ctx).await, "git_diff")
        }
        Some("log")
            if has_only_options(args, &["action", "repo_path", "file_path", "max_count"]) =>
        {
            (tool_git_log(args, ctx).await, "git_log")
        }
        Some("status" | "diff" | "log") => return tool_error("unexpected option for this action"),
        _ => return tool_error("invalid git_read action"),
    };
    let meta = AuditMeta {
        repo_path: args["repo_path"].as_str().map(str::to_owned),
        path: args["file_path"].as_str().map(str::to_owned),
        handler: Some(handler.into()),
        ..AuditMeta::default()
    };
    (value, meta)
}

/// 읽기 전용 git 실행: 인덱스 락/갱신 및 fsmonitor 기동을 비활성화한다.
async fn git_ro(
    git_args: &[String],
    cwd: &Path,
    ctx: &ToolCtx,
    max_output: usize,
) -> Result<(bool, String), String> {
    git(&git_ro_args(git_args, ctx), cwd, &ctx.workspace, max_output).await
}

fn git_ro_args(git_args: &[String], ctx: &ToolCtx) -> Vec<String> {
    let mut args = Vec::with_capacity(git_args.len() + 4);
    if ctx.read_only {
        // 전역 옵션을 모르는 구버전도 안전장치 없이 재시도하지 않는다.
        args.push("--no-lazy-fetch".to_string());
    }
    args.push("--no-optional-locks".to_string());
    args.push("-c".to_string());
    args.push("core.fsmonitor=false".to_string());
    args.extend(git_args.iter().cloned());
    args
}

/// 엄격한 읽기 전용 모드에서 작업 트리의 clean/process 필터 실행을 방지한다.
async fn git_worktree_read_allowed(repo: &Path, ctx: &ToolCtx) -> Result<(), String> {
    if !ctx.read_only {
        return Ok(());
    }
    let args = sv(&["config", "--includes", "--null", "--name-only", "--list"]);
    let (ok, names, _) = git_raw_stdout_in(&args, repo, Some(&ctx.workspace)).await?;
    if !ok {
        return Err("read_only: cannot verify Git filter configuration".into());
    }
    if names.split(|&b| b == 0).any(|key| {
        key.starts_with(b"filter.") && (key.ends_with(b".clean") || key.ends_with(b".process"))
    }) {
        return Err("read_only: Git worktree read blocked because external clean/process filters are configured".into());
    }
    Ok(())
}

/// `repo`가 속한 git 저장소 루트(`--show-toplevel`)가 `workspace` 안에 있는지 검증한다.
async fn ensure_repo_inside_workspace(repo: &Path, ctx: &ToolCtx) -> Result<PathBuf, String> {
    let ws_canon = ctx
        .workspace
        .canonicalize()
        .map_err(|e| format!("workspace cannot be resolved: {e}"))?;
    // rev-parse outputs the path's raw bytes plus precisely one LF. In particular
    // a trailing space (or newline) in the working tree name is part of the path.
    use std::os::unix::ffi::OsStrExt;
    let args = git_ro_args(&sv(&["rev-parse", "--show-toplevel"]), ctx);
    let (ok, raw, stderr) = git_raw_stdout_in(&args, repo, Some(&ctx.workspace)).await?;
    if !ok {
        return Err(format!("git error: {stderr}"));
    }
    let top = Path::new(std::ffi::OsStr::from_bytes(
        raw.strip_suffix(b"\n")
            .ok_or("invalid git repository root output")?,
    ));
    let top_canon = top
        .canonicalize()
        .map_err(|e| format!("git repository root cannot be resolved: {e}"))?;
    if !top_canon.starts_with(&ws_canon) {
        return Err("git repository root is outside workspace".into());
    }
    Ok(top_canon)
}

pub(super) async fn tool_git_status(args: &Value, ctx: &ToolCtx) -> Value {
    let repo = match repo_of(args, ctx) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    if let Err(e) = ensure_repo_inside_workspace(&repo, ctx).await {
        return err_text(e);
    }
    if let Err(e) = git_worktree_read_allowed(&repo, ctx).await {
        return err_text(e);
    }
    let mut status_args = sv(&["status", "-sb"]);
    if ctx.read_only {
        // 서브모듈 내부 작업 트리의 별도 필터 설정은 검사할 수 없으므로 들어가지 않는다.
        status_args.push("--ignore-submodules=dirty".into());
    }
    let include_head = args
        .get("include_head")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !include_head {
        return git_value(
            git_ro(&status_args, &repo, ctx, ctx.max_output).await,
            "(clean)",
        );
    }
    let head = match git_ro(&sv(&["rev-parse", "--short", "HEAD"]), &repo, ctx, 2000).await {
        Ok((true, t)) if !t.trim().is_empty() => t.trim().to_string(),
        _ => "(unborn)".to_string(),
    };
    let body = match git_ro(&status_args, &repo, ctx, ctx.max_output).await {
        Ok((true, t)) if t.trim().is_empty() => "(clean)".to_string(),
        Ok((true, t)) => t,
        Ok((false, t)) => return err_text(format!("git error: {t}")),
        Err(e) => return err_text(e),
    };
    ok_text(format!("HEAD: {head}\n{body}"))
}

pub(super) async fn tool_git_diff(args: &Value, ctx: &ToolCtx) -> Value {
    let repo = match repo_of(args, ctx) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    if let Err(e) = ensure_repo_inside_workspace(&repo, ctx).await {
        return err_text(e);
    }
    let staged = args
        .get("staged")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let stat_only = args
        .get("stat_only")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let base_ref = match args.get("base_ref") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => match v.as_str() {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            }
            None => return err_text("base_ref must be a string".into()),
        },
    };
    if let Some(br) = base_ref {
        if br.starts_with('-') || br.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return err_text(format!("invalid base_ref: {br:?}"));
        }
        if staged {
            return err_text("staged and base_ref cannot be combined".into());
        }
    }
    // --staged compares HEAD (or the empty tree) with the index, not the worktree.
    if !staged && let Err(e) = git_worktree_read_allowed(&repo, ctx).await {
        return err_text(e);
    }
    let mut g = sv(&["diff", "--no-ext-diff", "--no-textconv"]);
    if ctx.read_only {
        g.extend(sv(&["--ignore-submodules=dirty", "--submodule=short"]));
    }
    if stat_only {
        g.push("--stat".into());
    }
    if staged {
        g.push("--staged".into());
    }
    let mut has_path_sep = false;
    if let Some(br) = base_ref {
        g.push(br.to_string());
        g.push("--".into());
        has_path_sep = true;
    }
    if let Some(fp) = args
        .get("file_path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let rel = match checked_repo_file(fp, &repo, &ctx.workspace) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
        if !has_path_sep {
            g.push("--".into());
        }
        g.push(rel);
    }
    git_value(git_ro(&g, &repo, ctx, ctx.max_output).await, "(no changes)")
}

/// 최근 커밋 목록 (읽기 전용). file_path 를 주면 그 파일의 이력만 보여 준다.
pub(super) async fn tool_git_log(args: &Value, ctx: &ToolCtx) -> Value {
    let repo = match repo_of(args, ctx) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    if let Err(e) = ensure_repo_inside_workspace(&repo, ctx).await {
        return err_text(e);
    }
    let n = match opt_u64(args, "max_count", "") {
        Ok(v) => v.unwrap_or(10).clamp(1, 100),
        Err(e) => return err_text(e),
    };
    let mut g = sv(&[
        "log",
        "--no-show-signature",
        "--date=short",
        "--pretty=format:%h %ad %an  %s%d",
    ]);
    g.push(format!("--max-count={n}"));
    if let Some(fp) = args
        .get("file_path")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        let rel = match checked_repo_file(fp, &repo, &ctx.workspace) {
            Ok(p) => p,
            Err(e) => return err_text(e),
        };
        g.push("--".into());
        g.push(rel);
    }
    match git_ro(&g, &repo, ctx, ctx.max_output).await {
        // 커밋이 하나도 없는 새 저장소는 오류 대신 안내로 처리한다
        Ok((false, t)) if t.contains("does not have any commits") => {
            ok_text("(no commits yet)".into())
        }
        other => git_value(other, "(no commits)"),
    }
}

pub(super) async fn tool_git_commit_audited(args: &Value, ctx: &ToolCtx) -> (Value, AuditMeta) {
    let repo_path = args
        .get("repo_path")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (
        tool_git_commit(args, ctx).await,
        AuditMeta {
            repo_path,
            ..AuditMeta::default()
        },
    )
}

fn individual_file_error(path: &str) -> String {
    format!(
        "files entries must be individual files, not directories ({path}); use stage_all:true to stage a directory safely"
    )
}

/// Literal git pathspecs still select all tracked descendants of a missing directory.
/// Check the complete NUL-delimited index selection *before* any change to the index.
async fn ensure_individual_files(
    files: &[String],
    repo: &Path,
    workspace: &Path,
) -> Result<(), String> {
    let mut args = sv(&["ls-files", "--stage", "-z", "--"]);
    args.extend_from_slice(files);
    let (ok, raw, stderr) = git_raw_stdout_in(&args, repo, Some(workspace)).await?;
    if !ok {
        return Err(format!("git ls-files failed: {stderr}"));
    }
    let mut tracked = std::collections::BTreeMap::new();
    for record in raw.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let tab = record
            .iter()
            .position(|&b| b == b'\t')
            .ok_or("invalid Git index entry")?;
        tracked.insert(&record[tab + 1..], record[..tab].starts_with(b"160000 "));
    }
    for rel in files {
        let prefix = format!("{rel}/");
        if tracked
            .range::<[u8], _>((
                std::ops::Bound::Included(prefix.as_bytes()),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .is_some_and(|(name, _)| name.starts_with(prefix.as_bytes()))
        {
            return Err(individual_file_error(rel));
        }
        let entry = tracked.get(rel.as_bytes());
        match repo.join(rel).symlink_metadata() {
            Ok(meta)
                if meta.is_file()
                    || meta.is_symlink()
                    || (meta.is_dir() && entry == Some(&true)) => {}
            Ok(_) => return Err(individual_file_error(rel)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && entry.is_some() => {}
            Err(e) => return Err(format!("cannot stage {rel:?}: {e}")),
        }
    }
    Ok(())
}

pub(super) async fn tool_git_commit(args: &Value, ctx: &ToolCtx) -> Value {
    let msg = args
        .get("message")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Update via MyLord MCP");
    let repo = match repo_of(args, ctx) {
        Ok(p) => p,
        Err(e) => return err_text(e),
    };
    let want_init = args.get("init").and_then(|v| v.as_bool()).unwrap_or(false);
    let stage_all = args
        .get("stage_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let files_opt: Option<Vec<String>> = match args.get("files") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let Some(arr) = v.as_array() else {
                return err_text("files must be an array of strings".into());
            };
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return err_text("files entries must be strings".into());
                };
                list.push(s.to_string());
            }
            Some(list)
        }
    };

    let is_repo = ensure_repo_inside_workspace(&repo, ctx).await.is_ok();
    if !is_repo {
        if !want_init {
            return err_text("not a git repository (pass init=true to create one)".into());
        }
        match git(&sv(&["init", "-q"]), &repo, &ctx.workspace, ctx.max_output).await {
            Ok((true, _)) => {}
            Ok((false, t)) => return err_text(format!("git init failed: {t}")),
            Err(e) => return err_text(e),
        }
    }

    if let Some(files) = files_opt {
        if files.is_empty() {
            return err_text("files array is empty".into());
        }
        let mut add_args = sv(&["add", "--"]);
        for f in &files {
            match checked_repo_file(f, &repo, &ctx.workspace) {
                Ok(rel) => {
                    if rel == "." {
                        return err_text(individual_file_error(f));
                    }
                    add_args.push(rel);
                }
                Err(e) => return err_text(e),
            }
        }
        if let Err(e) = ensure_individual_files(&add_args[2..], &repo, &ctx.workspace).await {
            return err_text(e);
        }
        match git(&add_args, &repo, &ctx.workspace, ctx.max_output).await {
            Ok((true, _)) => {}
            Ok((false, t)) => return err_text(format!("git add failed: {t}")),
            Err(e) => return err_text(e),
        }
    } else if stage_all {
        // git add -A 전에 비ASCII 경로 무따옴표 + 무절단(-z) 목록으로 민감 파일을 먼저 차단한다.
        let status_args = sv(&[
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain",
            "-z",
            "-uall",
        ]);
        match git_raw_stdout_in(&status_args, &repo, Some(&ctx.workspace)).await {
            Ok((true, raw, _)) => {
                let mut blocked: Vec<String> = parse_porcelain_z_paths(&raw)
                    .into_iter()
                    .filter(|(xy, p)| {
                        !matches!(xy, b"D " | b" D" | b"DD") && is_sensitive_git_path(p)
                    })
                    .map(|(_, p)| p)
                    .collect();
                blocked.sort();
                blocked.dedup();
                if !blocked.is_empty() {
                    return err_text(format!(
                        "blocked sensitive file(s) from stage_all commit: {} (pass them explicitly in files:[...] if intended)",
                        blocked.join(", ")
                    ));
                }
            }
            Ok((false, _, err)) => {
                return err_text(format!("git status failed: {}", err.trim()));
            }
            Err(e) => return err_text(e),
        }
        match git(&sv(&["add", "-A"]), &repo, &ctx.workspace, ctx.max_output).await {
            Ok((true, _)) => {}
            Ok((false, t)) => return err_text(format!("git add failed: {t}")),
            Err(e) => return err_text(e),
        }
    } else {
        match git_raw_stdout_in(
            &sv(&["diff", "--cached", "--name-only", "-z"]),
            &repo,
            Some(&ctx.workspace),
        )
        .await
        {
            Ok((true, names, _)) if names.is_empty() => {
                return ok_text(
                    "nothing staged (pass files:[...] to stage specific files, or stage_all:true)"
                        .into(),
                );
            }
            Ok((true, _, _)) => {}
            Ok((false, _, t)) => return err_text(format!("git diff --cached failed: {t}")),
            Err(e) => return err_text(e),
        }
    }

    // 작성자 정보가 없으면 로컬 기본값으로 대신해 커밋이 실패하지 않게 한다 (GitHub 계정과 무관)
    let has_identity = matches!(
        git(&sv(&["config", "user.email"]), &repo, &ctx.workspace, 500).await,
        Ok((true, t)) if !t.trim().is_empty()
    );
    let mut g: Vec<String> = Vec::new();
    if !has_identity {
        g.extend(sv(&[
            "-c",
            "user.name=MyLord",
            "-c",
            "user.email=mylord@localhost",
        ]));
    }
    g.extend(sv(&["commit", "-m"]));
    g.push(msg.to_string());
    match git(&g, &repo, &ctx.workspace, ctx.max_output).await {
        Ok((false, t)) if t.contains("nothing to commit") => {
            ok_text("nothing to commit (working tree clean)".into())
        }
        other => git_value(other, "committed"),
    }
}
