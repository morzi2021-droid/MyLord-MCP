//! 서버 수명주기 제어 CLI: `start` / `restart` / `stop` / `logs`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, IsTerminal, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::Value;
use tokio::signal::unix::{SignalKind, signal};

use crate::audit::format_log_line;
use crate::config::{Config, Paths, set_top_level_bool, write_private};
use crate::doctor::{Health, probe_health};
use crate::util::{find_executable, is_pid_alive};

const SERVICE_NAME: &str = "mylord-mcp";

const START_HELP: &str = "\
사용법: mylord-mcp start [옵션]
       mylord-mcp restart [옵션]

  대화형 터미널에서 `start`를 실행하면 기동 직후 실시간 로그를 보여 주며,
  Ctrl+C 를 누르면 로그 보기와 MyLord MCP 서버를 함께 종료합니다.
  (백그라운드 유지 실행: --no-follow)

옵션:
  -f, --follow    기동 완료 직후 실시간 로그 추적 진입
  --no-follow     기동 완료 안내만 출력하고 즉시 셸로 복귀 (백그라운드 유지)
  --fg            systemd 서비스 대신 현재 터미널에서 직접 실행 (Ctrl+C 로 종료)
  --enable        로그인 시 자동 실행(systemd enable)도 함께 설정
  --no-copy       공개 MCP URL 을 클립보드에 복사하지 않음
  --bridges       기본 도구 + 설정된 외부 브리지 사용
  --no-bridges    기본 도구만 사용 (외부 브리지 연결 안 함)
  -y, --yes       질문 없이 현재 설정(또는 지정 옵션)으로 바로 시작 (--follow 미지정 시 백그라운드 유지)
  -h, --help      이 도움말
";

const STOP_HELP: &str = "\
사용법: mylord-mcp stop [--disable]
  실행 중인 MyLord MCP 서버를 안전하게 종료합니다.

옵션:
  --disable   로그인 시 자동 실행(systemd enable)까지 함께 해제합니다
  -h, --help  이 도움말
";

const LOGS_HELP: &str = "\
사용법: mylord-mcp logs [-c|--commands] [-f|--follow] [-n N|--lines N] [--raw]
  systemd 서비스 로그 또는 단일 감사 로그(commands.jsonl)를 조회합니다.
  (단독 logs -f 에서 Ctrl+C 는 로그 조회만 종료하고 서버는 유지됩니다.)

옵션:
  -c, --commands   단일 호출/명령 감사 로그(commands.jsonl) 조회
  -f, --follow     실시간 로그 추적 (Ctrl+C: 로그 조회만 종료, 서버 유지)
  -n, --lines N    최근 N줄 출력 (기본값: 50, -n100/--lines=100 지원)
  --raw            --commands 출력 시 원본 JSONL 그대로 출력
  -h, --help       이 도움말
";

#[derive(Debug, PartialEq, Eq)]
struct StartOpts {
    fg: bool,
    enable: bool,
    copy: bool,
    bridges: Option<bool>,
    yes: bool,
    follow: Option<bool>,
}

#[derive(Debug, PartialEq, Eq)]
struct StopOpts {
    disable: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct LogsOpts {
    commands: bool,
    follow: bool,
    lines: usize,
    raw: bool,
}

enum ParseOutcome<T> {
    Help,
    Ready(T),
}

fn parse_start_opts(args: Vec<String>, default_yes: bool) -> Result<ParseOutcome<StartOpts>> {
    let mut opts = StartOpts {
        fg: false,
        enable: false,
        copy: true,
        bridges: None,
        yes: default_yes,
        follow: None,
    };
    for arg in args {
        match arg.as_str() {
            "--fg" => opts.fg = true,
            "--enable" => opts.enable = true,
            "--no-copy" => opts.copy = false,
            "-f" | "--follow" => {
                if opts.follow == Some(false) {
                    bail!("--follow 와 --no-follow 는 함께 사용할 수 없습니다");
                }
                opts.follow = Some(true);
            }
            "--no-follow" => {
                if opts.follow == Some(true) {
                    bail!("--follow 와 --no-follow 는 함께 사용할 수 없습니다");
                }
                opts.follow = Some(false);
            }
            "--bridges" => {
                if opts.bridges == Some(false) {
                    bail!("--bridges 와 --no-bridges 는 함께 사용할 수 없습니다");
                }
                opts.bridges = Some(true);
            }
            "--no-bridges" => {
                if opts.bridges == Some(true) {
                    bail!("--bridges 와 --no-bridges 는 함께 사용할 수 없습니다");
                }
                opts.bridges = Some(false);
            }
            "-y" | "--yes" => opts.yes = true,
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            other => bail!("알 수 없는 옵션: {other}\n\n{START_HELP}"),
        }
    }
    Ok(ParseOutcome::Ready(opts))
}

fn parse_stop_opts(args: Vec<String>) -> Result<ParseOutcome<StopOpts>> {
    let mut disable = false;
    for arg in args {
        match arg.as_str() {
            "--disable" => disable = true,
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            other => bail!("알 수 없는 옵션: {other}\n\n{STOP_HELP}"),
        }
    }
    Ok(ParseOutcome::Ready(StopOpts { disable }))
}

fn parse_positive_usize(raw: &str) -> Result<usize> {
    raw.parse::<usize>()
        .ok()
        .filter(|&n| n > 0)
        .context("-n/--lines 는 1 이상의 정수여야 합니다")
}

fn parse_logs_opts(args: Vec<String>) -> Result<ParseOutcome<LogsOpts>> {
    let mut opts = LogsOpts {
        commands: false,
        follow: false,
        lines: 50,
        raw: false,
    };
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--commands" => opts.commands = true,
            "-f" | "--follow" => opts.follow = true,
            "--raw" => opts.raw = true,
            "-n" | "--lines" => {
                let v = it.next().context("-n/--lines 값이 필요합니다")?;
                opts.lines = parse_positive_usize(&v)?;
            }
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            s if s.starts_with("--lines=") => {
                opts.lines = parse_positive_usize(&s["--lines=".len()..])?;
            }
            s if s.starts_with("-n") && s.len() > 2 => {
                opts.lines = parse_positive_usize(&s[2..])?;
            }
            s if s.starts_with('-') && !s.starts_with("--") && s.len() > 2 => {
                for (idx, ch) in s[1..].char_indices() {
                    match ch {
                        'c' => opts.commands = true,
                        'f' => opts.follow = true,
                        'h' => return Ok(ParseOutcome::Help),
                        'n' => {
                            let rest = &s[1 + idx + ch.len_utf8()..];
                            let v = if !rest.is_empty() {
                                rest.to_string()
                            } else {
                                it.next().context("-n/--lines 값이 필요합니다")?
                            };
                            opts.lines = parse_positive_usize(&v)?;
                            break;
                        }
                        _ => bail!("알 수 없는 옵션: {s}\n\n{LOGS_HELP}"),
                    }
                }
            }
            other => bail!("알 수 없는 옵션: {other}\n\n{LOGS_HELP}"),
        }
    }
    if opts.raw && !opts.commands {
        bail!("--raw 옵션은 -c/--commands 와 함께 사용해야 합니다");
    }
    Ok(ParseOutcome::Ready(opts))
}

fn should_auto_follow(is_tty: bool, yes: bool, follow_flag: Option<bool>) -> bool {
    match follow_flag {
        Some(v) => v,
        None => is_tty && !yes,
    }
}

fn is_ctrl_c_exit(signal_num: Option<i32>, exit_code: Option<i32>) -> bool {
    signal_num == Some(libc::SIGINT) || exit_code == Some(130)
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    std::io::stdout().flush().context("표준 출력 flush 실패")?;
    let mut line = String::new();
    let n = std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("표준 입력 읽기 실패")?;
    if n == 0 {
        return Ok(String::new());
    }
    Ok(line.trim().to_string())
}

fn systemctl_ok(args: &[&str]) -> bool {
    Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn systemctl_run(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .status()
        .with_context(|| format!("systemctl --user {} 실행 실패", args.join(" ")))?;
    if !status.success() {
        bail!("systemctl --user {} 실패 ({status})", args.join(" "));
    }
    Ok(())
}

fn has_systemd_unit() -> bool {
    systemctl_ok(&["cat", &format!("{SERVICE_NAME}.service")])
}

fn is_service_active() -> bool {
    systemctl_ok(&["is-active", "--quiet", SERVICE_NAME])
}

fn is_service_stoppable() -> bool {
    let Ok(out) = Command::new("systemctl")
        .args(["--user", "is-active", SERVICE_NAME])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    matches!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "active" | "activating" | "reloading"
    )
}

fn is_service_enabled() -> bool {
    systemctl_ok(&["is-enabled", "--quiet", SERVICE_NAME])
}

fn service_main_pid() -> u64 {
    let Ok(out) = Command::new("systemctl")
        .args(["--user", "show", "-p", "MainPID", "--value", SERVICE_NAME])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return 0;
    };
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JournalStart {
    Cursor(String),
    Since(String),
}

fn parse_valid_invocation_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    if id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) && !id.chars().all(|c| c == '0')
    {
        Some(id.to_string())
    } else {
        None
    }
}

fn service_invocation_id() -> Option<String> {
    let out = Command::new("systemctl")
        .args([
            "--user",
            "show",
            "-p",
            "InvocationID",
            "--value",
            SERVICE_NAME,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_valid_invocation_id(&String::from_utf8_lossy(&out.stdout))
}

fn parse_first_journal_cursor(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(trimmed)
            && let Some(cursor) = v["__CURSOR"].as_str()
            && !cursor.is_empty()
        {
            return Some(cursor.to_string());
        }
    }
    None
}

fn first_invocation_journal_cursor(invocation_id: &str) -> Option<String> {
    let sys_match = format!("_SYSTEMD_INVOCATION_ID={invocation_id}");
    let user_match = format!("USER_INVOCATION_ID={invocation_id}");
    let mut child = Command::new("journalctl")
        .args([
            "--user",
            "--no-pager",
            "-q",
            "-o",
            "json",
            &sys_match,
            "+",
            &user_match,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut cursor = None;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        for _ in 0..8 {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(c) = parse_first_journal_cursor(&line) {
                        cursor = Some(c);
                        break;
                    }
                }
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    cursor
}

fn resolve_journal_start(start_ts: &str) -> JournalStart {
    if let Some(inv_id) = service_invocation_id()
        && let Some(cursor) = first_invocation_journal_cursor(&inv_id)
    {
        return JournalStart::Cursor(cursor);
    }
    JournalStart::Since(start_ts.to_string())
}

fn build_journal_args(start: &JournalStart, follow: bool) -> Vec<String> {
    let mut args = vec![
        "--user".to_string(),
        "-u".to_string(),
        SERVICE_NAME.to_string(),
    ];
    match start {
        JournalStart::Cursor(cursor) => {
            args.push("-c".to_string());
            args.push(cursor.clone());
        }
        JournalStart::Since(since) => {
            args.push("--since".to_string());
            args.push(since.clone());
        }
    }
    if follow {
        args.push("--no-tail".to_string());
        args.push("-f".to_string());
    } else {
        args.push("--no-pager".to_string());
    }
    args
}

fn print_recent_journal(lines: usize) {
    let Ok(out) = Command::new("journalctl")
        .args([
            "--user",
            "-u",
            SERVICE_NAME,
            "-n",
            &lines.to_string(),
            "--no-pager",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    if !text.trim().is_empty() {
        eprint!("{text}");
    }
}

fn recent_journal_warnings(start: &JournalStart) -> Vec<String> {
    let args = build_journal_args(start, false);
    let Ok(out) = Command::new("journalctl")
        .args(&args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut warns: Vec<String> = text
        .lines()
        .filter(|l| {
            (l.contains("bridge") || l.contains("⚠️") || l.contains("❌") || l.contains("오류"))
                && !l.contains("🔌")
        })
        .map(|l| l.trim().to_string())
        .collect();
    if warns.len() > 5 {
        warns = warns.split_off(warns.len() - 5);
    }
    warns
}

// ── /proc 기반 프로세스 탐색 및 정리 ───────────────────────────────

#[derive(Debug, Clone)]
struct ProcEntry {
    pid: u32,
    comm: String,
    args: Vec<String>,
    environ: Option<Vec<u8>>,
    cwd: Option<PathBuf>,
}

fn current_uid() -> u32 {
    // SAFETY: getuid() 는 항상 안전하다
    unsafe { libc::getuid() }
}

fn scan_user_procs() -> Vec<ProcEntry> {
    let my_pid = std::process::id();
    let my_uid = current_uid();
    let Ok(rd) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == my_pid {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if meta.uid() != my_uid {
            continue;
        }
        if let Ok(stat) = fs::read_to_string(p.join("stat"))
            && let Some((state, _)) = parse_proc_stat_state_and_pgrp(&stat)
            && matches!(state, 'Z' | 'X')
        {
            continue;
        }
        let comm = fs::read_to_string(p.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let raw_cmd = fs::read(p.join("cmdline")).unwrap_or_default();
        let args: Vec<String> = raw_cmd
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let (environ, cwd) = if comm == SERVICE_NAME {
            (
                fs::read(p.join("environ")).ok(),
                fs::read_link(p.join("cwd")).ok(),
            )
        } else {
            (None, None)
        };
        out.push(ProcEntry {
            pid,
            comm,
            args,
            environ,
            cwd,
        });
    }
    out
}

fn is_server_process(entry: &ProcEntry, state_pid: Option<u64>) -> bool {
    if entry.comm != SERVICE_NAME {
        return false;
    }
    if state_pid == Some(u64::from(entry.pid)) {
        return true;
    }
    match entry.args.get(1).map(String::as_str) {
        None => true,
        Some(a) if a.starts_with('-') => true,
        Some("run") => true,
        Some("start" | "restart") => entry.args.iter().skip(2).any(|a| a == "--fg"),
        _ => false,
    }
}

fn proc_matches_instance(
    entry: &ProcEntry,
    target: &Paths,
    state_pid: Option<u64>,
    fallback_home: &Path,
) -> bool {
    if !is_server_process(entry, state_pid) {
        return false;
    }
    if let Some(raw) = entry.environ.as_deref() {
        Paths::from_environ_bytes(raw, fallback_home, entry.cwd.as_deref()).matches_instance(target)
    } else {
        // /proc/<pid>/environ 을 읽지 못하면 이 인스턴스 state.json 이 명시한 PID 만 허용한다.
        state_pid == Some(u64::from(entry.pid))
    }
}

fn find_instance_server_pids(paths: &Paths, state_pid: Option<u64>) -> Vec<u32> {
    let fallback_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    scan_user_procs()
        .into_iter()
        .filter(|e| proc_matches_instance(e, paths, state_pid, &fallback_home))
        .map(|e| e.pid)
        .collect()
}

fn send_signal(pid: u32, sig: libc::c_int, expected_comm: Option<&str>) {
    if pid > 1 && is_pid_alive(pid, expected_comm) {
        // SAFETY: is_pid_alive 에서 현재 사용자 소유 프로세스임과 pid > 1 을 검증했다
        unsafe {
            libc::kill(pid as libc::pid_t, sig);
        }
    }
}

pub(crate) fn read_state_json(paths: &Paths) -> Option<Value> {
    let state: Value = serde_json::from_slice(&fs::read(&paths.state_file).ok()?).ok()?;
    if let Some(pid) = state["pid"].as_u64()
        && let Ok(pid) = u32::try_from(pid)
        && is_pid_alive(pid, Some(SERVICE_NAME))
    {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let raw = fs::read(proc.join("environ")).ok()?;
        let cwd = fs::read_link(proc.join("cwd")).ok();
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
        if !Paths::from_environ_bytes(&raw, &home, cwd.as_deref()).matches_instance(paths) {
            return None;
        }
    }
    Some(state)
}

async fn stop_direct_servers(
    paths: &Paths,
    state_pid: Option<u64>,
    wait_steps: usize,
) -> (bool, bool) {
    let pids = find_instance_server_pids(paths, state_pid);
    if pids.is_empty() {
        return (false, false);
    }
    for &pid in &pids {
        send_signal(pid, libc::SIGTERM, Some(SERVICE_NAME));
    }
    for _ in 0..wait_steps {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !pids.iter().any(|&p| is_pid_alive(p, Some(SERVICE_NAME))) {
            return (true, false);
        }
    }
    let remaining: Vec<u32> = pids
        .into_iter()
        .filter(|&p| is_pid_alive(p, Some(SERVICE_NAME)))
        .collect();
    if remaining.is_empty() {
        return (true, false);
    }
    let joined = remaining
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!("경고: 응답이 없어 강제 종료(SIGKILL)합니다: {joined}");
    for &pid in &remaining {
        send_signal(pid, libc::SIGKILL, Some(SERVICE_NAME));
    }
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !remaining
            .iter()
            .any(|&p| is_pid_alive(p, Some(SERVICE_NAME)))
        {
            break;
        }
    }
    (true, true)
}

fn parse_proc_stat_state_and_pgrp(raw: &str) -> Option<(char, u32)> {
    let close = raw.rfind(')')?;
    let mut fields = raw[close + 1..].split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<u32>().ok()?;
    Some((state, pgrp))
}

fn find_live_user_pgids() -> HashSet<u32> {
    let my_uid = current_uid();
    let mut out = HashSet::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in rd.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if meta.uid() != my_uid {
            continue;
        }
        let Ok(stat) = fs::read_to_string(p.join("stat")) else {
            continue;
        };
        if let Some((state, pgrp)) = parse_proc_stat_state_and_pgrp(&stat)
            && state != 'Z'
            && pgrp > 1
        {
            out.insert(pgrp);
        }
    }
    out
}

fn is_cloudflared_for_port(args: &[String], local_port: Option<u16>, is_default: bool) -> bool {
    if args.len() < 5
        || Path::new(&args[0]).file_name().and_then(|n| n.to_str()) != Some("cloudflared")
        || args[1] != "tunnel"
        || args[2] != "--no-autoupdate"
        || args[3] != "--url"
    {
        return false;
    }
    let url = args[4].as_str();
    match local_port {
        Some(port) => {
            let exact = format!("http://127.0.0.1:{port}");
            url == exact || url.starts_with(&format!("{exact}/"))
        }
        None if is_default => url.starts_with("http://127.0.0.1:"),
        None => false,
    }
}

async fn cleanup_leftovers(recorded_pgids: &[u32], local_port: Option<u16>, is_default: bool) {
    // SAFETY: getpgrp()는 항상 안전하다.
    let my_pgid = unsafe { libc::getpgrp() } as u32;
    let live_pgids = find_live_user_pgids();
    let mut signaled_pgids = Vec::new();
    for &pgid in recorded_pgids {
        if pgid > 1 && pgid != my_pgid && live_pgids.contains(&pgid) {
            // SAFETY: 현재 사용자 소유로 살아 있으며 자기 자신이 아닌 기록된 프로세스 그룹 ID만 정리한다.
            unsafe {
                libc::kill(-(pgid as libc::pid_t), libc::SIGTERM);
            }
            signaled_pgids.push(pgid);
        }
    }
    if !signaled_pgids.is_empty() {
        println!("  - 기록된 브리지/Job 프로세스 그룹 정리");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let still_live = find_live_user_pgids();
        for pgid in signaled_pgids {
            if still_live.contains(&pgid) {
                // SAFETY: 현재 사용자 소유로 여전히 살아 있는 기록된 프로세스 그룹 ID에 대한 강제 종료다.
                unsafe {
                    libc::kill(-(pgid as libc::pid_t), libc::SIGKILL);
                }
            }
        }
    }

    let procs = scan_user_procs();
    let mut cleaned_cf = false;
    for p in procs {
        if is_cloudflared_for_port(&p.args, local_port, is_default) {
            send_signal(p.pid, libc::SIGTERM, None);
            cleaned_cf = true;
        }
    }
    if cleaned_cf {
        println!("  - cloudflared 터널 프로세스 정리");
    }
}

// ── 클립보드 & 헬스 체크 ────────────────────────────────────────────

fn run_clipboard_tool(bin: &Path, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take()
        && stdin.write_all(text.as_bytes()).is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return false,
        }
    }
}

fn copy_to_clipboard(text: &str) -> bool {
    let has_env = |k: &str| std::env::var_os(k).map(|v| !v.is_empty()).unwrap_or(false);
    if has_env("WAYLAND_DISPLAY")
        && let Some(bin) = find_executable("wl-copy")
        && run_clipboard_tool(&bin, &[], text)
    {
        return true;
    }
    if has_env("DISPLAY") {
        if let Some(bin) = find_executable("xclip")
            && run_clipboard_tool(&bin, &["-selection", "clipboard"], text)
        {
            return true;
        }
        if let Some(bin) = find_executable("xsel")
            && run_clipboard_tool(&bin, &["--clipboard", "--input"], text)
        {
            return true;
        }
    }
    false
}

fn probe_health_with_retry(port: u16) -> Health {
    for i in 0..3 {
        let h = probe_health(port);
        if matches!(h, Health::Mylord(_)) || i == 2 {
            return h;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Health::Closed
}

// ── 공용 종료 로직 ──────────────────────────────────────────────────

fn recorded_pgids_for_boot(state: Option<&Value>, current_boot: Option<&str>) -> Vec<u32> {
    let Some(state) = state else {
        return Vec::new();
    };
    let Some(cur) = current_boot.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let recorded_boot = state["boot_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if recorded_boot != Some(cur) {
        return Vec::new();
    }
    state["pgids"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32))
                .collect()
        })
        .unwrap_or_default()
}

pub async fn stop_server_core(paths: &Paths, disable: bool) -> Result<()> {
    let state = read_state_json(paths);
    let cfg: Option<Config> = if paths.config_file.exists() {
        fs::read_to_string(&paths.config_file)
            .ok()
            .and_then(|r| toml::from_str(&r).ok())
    } else {
        None
    };

    let state_pid = state.as_ref().and_then(|v| v["pid"].as_u64());
    let recorded_pgids =
        recorded_pgids_for_boot(state.as_ref(), crate::util::current_boot_id().as_deref());

    let is_default = paths.is_default_instance();
    if !is_default && disable {
        bail!("분리된 설정/데이터 경로에서는 기본 systemd 서비스 자동 실행을 해제할 수 없습니다.");
    }
    let local_port = state
        .as_ref()
        .and_then(|v| v["port"].as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&p| p > 0)
        .or_else(|| cfg.as_ref().map(|c| c.port));

    let mut stopped_any = false;
    if is_default {
        if is_service_stoppable() {
            println!("==> MyLord MCP 서비스(systemd)를 종료합니다...");
            if disable {
                systemctl_run(&["disable", "--now", SERVICE_NAME])?;
            } else {
                systemctl_run(&["stop", SERVICE_NAME])?;
            }
            stopped_any = true;
        } else if disable && is_service_enabled() {
            println!("==> 자동 실행 설정을 해제합니다...");
            systemctl_run(&["disable", SERVICE_NAME])?;
        }
    } else {
        println!(
            "분리된 설정/데이터 경로입니다 — 기존 systemd 서비스({SERVICE_NAME})는 건드리지 않습니다."
        );
    }

    let mut forced = false;
    if !find_instance_server_pids(paths, state_pid).is_empty() {
        println!("==> 직접 실행 중인 mylord-mcp 프로세스에 종료 신호를 보냅니다...");
        let (stopped, was_forced) = stop_direct_servers(paths, state_pid, 16).await;
        stopped_any |= stopped;
        forced |= was_forced;
    }

    let stale_state =
        find_instance_server_pids(paths, state_pid).is_empty() && paths.state_file.exists();
    if forced || stale_state {
        let _lock = paths.lock_instance()?;
        if forced {
            println!("==> 강제 종료로 남았을 수 있는 항목을 정리합니다...");
        } else {
            println!("==> 이전 비정상 종료로 남은 상태 파일과 프로세스를 정리합니다...");
        }
        cleanup_leftovers(&recorded_pgids, local_port, is_default).await;
        if find_instance_server_pids(paths, state_pid).is_empty() {
            let _ = fs::remove_file(&paths.state_file);
        }
    }

    if stopped_any {
        println!("✅ MyLord MCP 서버 및 연결된 브리지/Job이 종료되었습니다.");
    } else {
        println!("ℹ️ 현재 실행 중인 MyLord MCP 서버가 없습니다.");
    }
    Ok(())
}

// ── 실시간 로그 추적 (start/restart -f: Ctrl+C 시 서버 동시 종료) ───

async fn follow_service_and_stop(paths: &Paths, start: &JournalStart) -> Result<()> {
    if find_executable("journalctl").is_none() {
        println!(
            "참고: journalctl 이 없어 실시간 로그 추적을 건너뜁니다 (서버는 백그라운드에서 계속 실행 중)."
        );
        return Ok(());
    }
    println!();
    println!(
        "==> 실시간 로그 추적 중 (Ctrl+C: 로그 보기 및 MyLord MCP 서버 함께 종료 | 백그라운드 유지 실행: --no-follow)"
    );
    println!("    명령 로그만 보기: mylord-mcp logs --commands -f");
    println!();

    // SIGINT 레이스 방지: journalctl spawn 전에 핸들러 등록
    let mut sigint = signal(SignalKind::interrupt()).context("SIGINT 핸들러 등록 실패")?;
    let journal_args = build_journal_args(start, true);
    let mut child = tokio::process::Command::new("journalctl")
        .args(&journal_args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("journalctl 실행 실패")?;

    let stop_server = tokio::select! {
        _ = sigint.recv() => true,
        res = child.wait() => match res {
            Ok(status) => is_ctrl_c_exit(status.signal(), status.code()),
            Err(_) => false,
        },
    };

    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    if stop_server {
        println!();
        stop_server_core(paths, false).await?;
        println!("==> 로그 보기와 MyLord MCP 서버를 함께 종료했습니다.");
    }
    Ok(())
}

// ── commands.jsonl tail / follow ────────────────────────────────────

fn read_last_lines_from_file(path: &Path, limit: usize) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let lines: Vec<String> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    let from = lines.len().saturating_sub(limit);
    lines[from..].to_vec()
}

fn read_last_command_lines_with_cursor(
    data_dir: &Path,
    n: usize,
) -> (Vec<String>, Option<(u64, u64)>, u64) {
    let current = data_dir.join("commands.jsonl");
    let rotated = data_dir.join("commands.jsonl.1");
    let (mut lines, inode, offset) = match fs::File::open(&current) {
        Ok(mut f) => {
            let inode = f.metadata().ok().map(|m| (m.dev(), m.ino()));
            let mut raw = Vec::new();
            let _ = f.read_to_end(&mut raw);
            let complete_end = raw
                .iter()
                .rposition(|&b| b == b'\n')
                .map(|p| p + 1)
                .unwrap_or(0);
            let text = String::from_utf8_lossy(&raw[..complete_end]);
            let parsed: Vec<String> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string)
                .collect();
            let from = parsed.len().saturating_sub(n);
            (parsed[from..].to_vec(), inode, complete_end as u64)
        }
        Err(_) => (Vec::new(), None, 0),
    };
    if lines.len() < n && rotated.is_file() {
        let need = n - lines.len();
        let mut older = read_last_lines_from_file(&rotated, need);
        older.append(&mut lines);
        return (older, inode, offset);
    }
    (lines, inode, offset)
}

#[cfg(test)]
fn read_last_command_lines(data_dir: &Path, n: usize) -> Vec<String> {
    read_last_command_lines_with_cursor(data_dir, n).0
}

struct CommandsFollower {
    path: PathBuf,
    inode: Option<(u64, u64)>,
    offset: u64,
    partial: Vec<u8>,
}

impl CommandsFollower {
    #[cfg(test)]
    fn new(path: PathBuf) -> Self {
        let (inode, offset) = match fs::metadata(&path) {
            Ok(m) => (Some((m.dev(), m.ino())), m.len()),
            Err(_) => (None, 0),
        };
        Self::from_cursor(path, inode, offset)
    }

    fn from_cursor(path: PathBuf, inode: Option<(u64, u64)>, offset: u64) -> Self {
        Self {
            path,
            inode,
            offset,
            partial: Vec::new(),
        }
    }

    fn drain_complete_lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        while let Some(pos) = self.partial.iter().position(|&b| b == b'\n') {
            let chunk: Vec<u8> = self.partial.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&chunk[..chunk.len() - 1])
                .trim_end_matches('\r')
                .to_string();
            if !line.is_empty() {
                lines.push(line);
            }
        }
        lines
    }

    fn poll_new_lines(&mut self) -> Vec<String> {
        let Ok(meta) = fs::metadata(&self.path) else {
            self.inode = None;
            self.offset = 0;
            self.partial.clear();
            return Vec::new();
        };
        let cur_id = (meta.dev(), meta.ino());
        let len = meta.len();
        let mut lines = Vec::new();
        if self.inode != Some(cur_id) {
            // 로테이션 직전 기존 inode가 commands.jsonl.1로 이동했으면 남은 줄을 먼저 드레인한다.
            if let Some(prev_id) = self.inode {
                let rotated = self.path.with_file_name("commands.jsonl.1");
                if let Ok(rmeta) = fs::metadata(&rotated)
                    && (rmeta.dev(), rmeta.ino()) == prev_id
                    && rmeta.len() > self.offset
                    && let Ok(mut rf) = File::open(&rotated)
                    && rf.seek(SeekFrom::Start(self.offset)).is_ok()
                {
                    let mut rbuf = Vec::new();
                    if rf.read_to_end(&mut rbuf).is_ok() {
                        self.partial.extend_from_slice(&rbuf);
                        lines.extend(self.drain_complete_lines());
                    }
                }
            }
            self.inode = Some(cur_id);
            self.offset = 0;
            self.partial.clear();
        } else if len < self.offset {
            self.offset = 0;
            self.partial.clear();
        }
        if len == self.offset {
            return lines;
        }
        let Ok(mut f) = File::open(&self.path) else {
            return lines;
        };
        if f.seek(SeekFrom::Start(self.offset)).is_err() {
            return lines;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            return lines;
        }
        self.offset += buf.len() as u64;
        self.partial.extend_from_slice(&buf);
        lines.extend(self.drain_complete_lines());
        lines
    }
}

fn print_command_line(line: &str, raw: bool) {
    if raw {
        println!("{line}");
    } else {
        println!("{}", format_log_line(line));
    }
}

async fn cmd_logs_commands(paths: &Paths, opts: &LogsOpts) -> Result<()> {
    let checked_data = || -> Result<PathBuf> {
        let dir = paths.access_runtime_data_dir(crate::config::RuntimeDirAccess::Inspect)?;
        for name in ["commands.jsonl", "commands.jsonl.1"] {
            Paths::inspect_optional_entry(&dir.join(name), false)?;
        }
        Ok(dir)
    };
    let runtime_data = checked_data()?;
    let log_path = runtime_data.join("commands.jsonl");
    let (lines, inode, offset) = read_last_command_lines_with_cursor(&runtime_data, opts.lines);
    if lines.is_empty() && !opts.follow {
        println!("(기록된 명령 로그 없음: {})", log_path.display());
        return Ok(());
    }
    for line in &lines {
        print_command_line(line, opts.raw);
    }
    if !opts.follow {
        return Ok(());
    }
    eprintln!("(Ctrl+C: 로그 조회만 종료, 서버 유지)");
    let mut follower = CommandsFollower::from_cursor(log_path, inode, offset);
    let mut sigint = signal(SignalKind::interrupt()).context("SIGINT 핸들러 등록 실패")?;
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = tick.tick() => {
                checked_data()?;
                for line in follower.poll_new_lines() {
                    print_command_line(&line, opts.raw);
                }
            }
        }
    }
    Ok(())
}

// ── 공개 명령: start / restart / stop / logs ──────────────────────

pub async fn cmd_start(args: Vec<String>, paths: Paths) -> Result<()> {
    start_impl(args, paths, false).await
}

pub async fn cmd_restart(args: Vec<String>, paths: Paths) -> Result<()> {
    start_impl(args, paths, true).await
}

async fn start_impl(args: Vec<String>, paths: Paths, default_yes: bool) -> Result<()> {
    let opts = match parse_start_opts(args, default_yes)? {
        ParseOutcome::Help => {
            print!("{START_HELP}");
            return Ok(());
        }
        ParseOutcome::Ready(o) => o,
    };

    let (mut cfg, created) = Config::load_or_create(&paths)?;
    if created {
        eprintln!(
            "설정 파일을 새로 만들었습니다: {}",
            paths.config_file.display()
        );
        eprintln!("인증 토큰 확인: mylord-mcp token");
    }

    let interactive = std::io::stdin().is_terminal() && !opts.yes;

    // 활성 [[bridge]]가 있고 대화형 TTY(--bridges/--no-bridges/--yes 미지정)일 때만 묻는다.
    let enabled_bridges: Vec<&str> = cfg
        .bridges
        .iter()
        .filter(|b| b.enabled)
        .map(|b| b.name.as_str())
        .collect();
    let bridge_choice: Option<bool> = if let Some(b) = opts.bridges {
        Some(b)
    } else if interactive && !cfg.read_only && !enabled_bridges.is_empty() {
        println!();
        println!("==========================================");
        println!("  외부 MCP 브리지 사용 여부");
        println!("  활성 [[bridge]]: {}", enabled_bridges.join(", "));
        println!(
            "  현재 설정: {}",
            if cfg.bridges_enabled {
                "브리지 사용"
            } else {
                "기본 도구만 사용"
            }
        );
        println!("==========================================");
        println!("  1) 기본 도구만 사용 (브리지 연결 안 함)");
        println!("  2) 기본 도구 + 설정된 외부 브리지 사용");
        println!("  Enter) 현재 설정 유지");
        let answer = prompt_line("선택 [1/2/Enter]: ")?;
        match answer.as_str() {
            "1" => Some(false),
            "2" => Some(true),
            "" => None,
            other => bail!("잘못된 브리지 선택입니다: {other} (1, 2 또는 Enter)"),
        }
    } else {
        None
    };

    let prev_bridges_enabled = cfg.bridges_enabled;
    if let Some(b) = bridge_choice {
        cfg.bridges_enabled = b;
    }
    // validate() 통과 후에만 실제로 바뀐 설정을 config.toml 에 기록한다.
    cfg.validate()?;
    if bridge_choice.is_some() && cfg.bridges_enabled != prev_bridges_enabled {
        set_top_level_bool(&paths.config_file, "bridges_enabled", cfg.bridges_enabled)?;
    }

    // ── 포그라운드 실행 (--fg 또는 systemd 유닛 없음) ────────────
    let is_default = paths.is_default_instance();
    let has_unit = has_systemd_unit();
    if opts.fg || !has_unit {
        if !opts.fg {
            println!(
                "참고: systemd 사용자 서비스가 등록되지 않아 현재 터미널에서 직접 실행합니다 (등록: bash install.sh)."
            );
        }
        if opts.enable {
            println!("참고: --enable 옵션은 systemd 서비스 모드에서만 적용됩니다.");
        }
        if is_default {
            if has_unit && is_service_stoppable() {
                println!("기존 백그라운드 서비스를 먼저 중지합니다...");
                systemctl_run(&["stop", SERVICE_NAME])?;
            }
        } else {
            println!(
                "분리된 설정/데이터 경로입니다 — 기존 systemd 서비스({SERVICE_NAME})는 건드리지 않습니다."
            );
        }
        let state = read_state_json(&paths);
        let state_pid = state.as_ref().and_then(|v| v["pid"].as_u64());
        let (stopped, was_forced) = stop_direct_servers(&paths, state_pid, 6).await;
        if stopped {
            println!("기존 직접 실행 프로세스를 정리했습니다.");
        }
        let lock = paths.lock_instance()?;
        let stale_state =
            find_instance_server_pids(&paths, state_pid).is_empty() && paths.state_file.exists();
        if was_forced || stale_state {
            let recorded_pgids =
                recorded_pgids_for_boot(state.as_ref(), crate::util::current_boot_id().as_deref());
            let prev_port = state
                .as_ref()
                .and_then(|v| v["port"].as_u64())
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&p| p > 0)
                .or(Some(cfg.port));
            cleanup_leftovers(&recorded_pgids, prev_port, is_default).await;
            let _ = fs::remove_file(&paths.state_file);
        }
        println!("==> 현재 터미널에서 직접 실행합니다 (종료하려면 Ctrl+C)...");
        if !opts.fg {
            // 상태 파일 없이도 로그 추적용 start/restart와 실제 서버를 구분한다.
            let err = Command::new(std::env::current_exe()?).arg("run").exec();
            return Err(err).context("직접 실행 서버로 전환 실패");
        }
        return crate::run_server(cfg, false, paths, lock).await;
    }

    // ── systemd 사용자 서비스로 (재)시작 ─────────────────────────
    if !is_default {
        bail!(
            "분리된 설정/데이터 경로(config={}, data={})에서는 기본 systemd 서비스를 조작할 수 없습니다. --fg 또는 run 을 사용하세요.",
            paths.config_file.display(),
            paths.data_dir.display()
        );
    }
    if !is_service_stoppable() {
        let state = read_state_json(&paths);
        let state_pid = state.as_ref().and_then(|v| v["pid"].as_u64());
        let mut was_forced = false;
        if !find_instance_server_pids(&paths, state_pid).is_empty() {
            println!("터미널에서 실행 중이던 기존 mylord-mcp 프로세스를 정리합니다...");
            let (_, forced) = stop_direct_servers(&paths, state_pid, 6).await;
            was_forced = forced;
        }
        let stale_state =
            find_instance_server_pids(&paths, state_pid).is_empty() && paths.state_file.exists();
        if was_forced || stale_state {
            let _lock = paths.lock_instance()?;
            let recorded_pgids =
                recorded_pgids_for_boot(state.as_ref(), crate::util::current_boot_id().as_deref());
            let prev_port = state
                .as_ref()
                .and_then(|v| v["port"].as_u64())
                .and_then(|n| u16::try_from(n).ok())
                .filter(|&p| p > 0)
                .or(Some(cfg.port));
            cleanup_leftovers(&recorded_pgids, prev_port, is_default).await;
            let _ = fs::remove_file(&paths.state_file);
        }
    }

    let start_ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    println!("==> MyLord MCP 서비스를 시작(재시작)합니다...");
    if let Err(e) = systemctl_run(&["restart", SERVICE_NAME]) {
        print_recent_journal(20);
        return Err(e);
    }
    if opts.enable && systemctl_ok(&["enable", SERVICE_NAME]) {
        println!("==> 로그인 시 자동 실행을 설정했습니다.");
    }

    print!("서버 준비 대기 중 (터널 모드는 공개 URL 발급까지 수 초 걸림)");
    let _ = std::io::stdout().flush();
    let mut ready_state: Option<Value> = None;
    for _ in 0..80 {
        if !is_service_active() {
            println!();
            eprintln!("오류: 서비스가 시작 중 종료되었습니다. 최근 로그:");
            print_recent_journal(20);
            std::process::exit(1);
        }
        let main_pid = service_main_pid();
        if main_pid > 0
            && let Some(st) = read_state_json(&paths)
            && st["pid"].as_u64() == Some(main_pid)
            && is_pid_alive(main_pid as u32, Some(SERVICE_NAME))
        {
            ready_state = Some(st);
            break;
        }
        print!(".");
        let _ = std::io::stdout().flush();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!();

    let Some(state) = ready_state else {
        println!("서버 준비가 지연되고 있습니다. 잠시 후 아래 명령으로 확인하세요:");
        println!("  mylord-mcp status");
        println!("  mylord-mcp logs -f");
        std::process::exit(1);
    };

    println!();
    let _ = crate::print_status(&paths, false)?;

    match probe_health_with_retry(cfg.port) {
        Health::Mylord(_) => {
            println!(
                "✅ 로컬 서버 응답 정상 (http://127.0.0.1:{}/health)",
                cfg.port
            );
        }
        _ => {
            println!(
                "⚠️ 로컬 서버가 /health 에 응답하지 않습니다. 로그를 확인하세요: mylord-mcp logs -f"
            );
        }
    }

    let mcp_url = state["mcp_url"].as_str().unwrap_or("");
    if !mcp_url.is_empty() {
        let runtime_data =
            paths.access_runtime_data_dir(crate::config::RuntimeDirAccess::Create)?;
        let last_file = runtime_data.join("last_url");
        let prev_url = fs::read_to_string(&last_file)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let _ = write_private(&last_file, &format!("{mcp_url}\n"));

        println!();
        if prev_url.is_empty() {
            println!("AI 클라이언트에 등록할 URL: {mcp_url}");
        } else if prev_url == mcp_url {
            println!("공개 URL 이 이전과 같습니다 — 클라이언트 재등록은 필요 없습니다.");
        } else {
            println!(
                "⚠️ 공개 URL 이 이전과 달라졌습니다 — AI 클라이언트에 새 URL 을 다시 등록하세요:"
            );
            println!("   {mcp_url}");
        }

        if opts.copy {
            if copy_to_clipboard(mcp_url) {
                println!("📋 공개 MCP URL 을 클립보드에 복사했습니다.");
            } else {
                let has_env = |k: &str| std::env::var_os(k).map(|v| !v.is_empty()).unwrap_or(false);
                if has_env("WAYLAND_DISPLAY") {
                    println!(
                        "(클립보드 복사를 쓰려면 wl-clipboard 를 설치하세요: sudo pacman -S wl-clipboard)"
                    );
                } else if has_env("DISPLAY") {
                    println!(
                        "(클립보드 복사를 쓰려면 xclip 또는 xsel 을 설치하세요: sudo pacman -S xclip)"
                    );
                } else {
                    println!("(클립보드 환경이 감지되지 않아 URL 자동 복사를 건너뛰었습니다.)");
                }
            }
        }
    }

    let journal_start = resolve_journal_start(&start_ts);
    let warns = recent_journal_warnings(&journal_start);
    if !warns.is_empty() {
        println!("\n시작 로그의 주의 사항:");
        for w in warns {
            println!("  {w}");
        }
    }

    let follow = should_auto_follow(std::io::stdin().is_terminal(), opts.yes, opts.follow);
    if follow {
        return follow_service_and_stop(&paths, &journal_start).await;
    }

    println!();
    println!("인증 토큰 확인 : mylord-mcp token");
    println!("서비스 로그    : mylord-mcp logs -f");
    println!("명령 로그      : mylord-mcp logs --commands -f");
    println!("종료           : mylord-mcp stop");
    Ok(())
}

pub async fn cmd_stop(args: Vec<String>, paths: Paths) -> Result<()> {
    let opts = match parse_stop_opts(args)? {
        ParseOutcome::Help => {
            print!("{STOP_HELP}");
            return Ok(());
        }
        ParseOutcome::Ready(o) => o,
    };
    stop_server_core(&paths, opts.disable).await
}

/// 자식 명령을 실행하되 Ctrl+C(SIGINT) 인터럽트 시 부모가 비정상 종료하지 않고 자식을 정리한 뒤 `Ok(())`로 마친다.
async fn run_child_allowing_ctrl_c<F>(program: &str, args: &[String], interrupt: F) -> Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("{program} 실행 실패"))?;

    tokio::pin!(interrupt);
    let interrupted = tokio::select! {
        _ = &mut interrupt => true,
        res = child.wait() => {
            let status = res.with_context(|| format!("{program} 대기 실패"))?;
            if !status.success() && !is_ctrl_c_exit(status.signal(), status.code()) {
                bail!("{program} 실행 오류 ({status})");
            }
            return Ok(());
        }
    };

    if interrupted {
        let _ = tokio::time::timeout(Duration::from_millis(150), child.wait()).await;
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
    Ok(())
}

pub async fn cmd_logs(args: Vec<String>, paths: Paths) -> Result<()> {
    let opts = match parse_logs_opts(args)? {
        ParseOutcome::Help => {
            print!("{LOGS_HELP}");
            return Ok(());
        }
        ParseOutcome::Ready(o) => o,
    };
    if opts.commands {
        return cmd_logs_commands(&paths, &opts).await;
    }
    if find_executable("journalctl").is_none() {
        bail!("journalctl 명령을 찾을 수 없습니다 (systemd 환경이 아닙니다)");
    }
    if opts.follow {
        eprintln!("(Ctrl+C: 로그 조회만 종료, 서버 유지)");
    }
    let mut jargs = vec![
        "--user".to_string(),
        "-u".to_string(),
        SERVICE_NAME.to_string(),
        "-n".to_string(),
        opts.lines.to_string(),
    ];
    if opts.follow {
        jargs.push("-f".to_string());
    } else {
        jargs.push("--no-pager".to_string());
    }
    // SIGINT 레이스 방지: journalctl spawn 전에 핸들러를 등록해 Ctrl+C 시 정상 종료 분기를 보장한다.
    let mut sigint = signal(SignalKind::interrupt()).context("SIGINT 핸들러 등록 실패")?;
    run_child_allowing_ctrl_c("journalctl", &jargs, async move {
        let _ = sigint.recv().await;
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parses_start_options_and_rejects_conflicts() {
        let ParseOutcome::Ready(o) = parse_start_opts(
            s(&["--fg", "--enable", "--no-copy", "--follow", "-y"]),
            false,
        )
        .unwrap() else {
            panic!("expected Ready");
        };
        assert!(o.fg && o.enable && !o.copy && o.yes && o.follow == Some(true));

        assert!(parse_start_opts(s(&["--bridges", "--no-bridges"]), false).is_err());
        assert!(parse_start_opts(s(&["--follow", "--no-follow"]), false).is_err());
        assert!(parse_start_opts(s(&["--unknown"]), false).is_err());
        assert!(parse_start_opts(s(&["coding"]), false).is_err());
        assert!(matches!(
            parse_start_opts(s(&["--help"]), false).unwrap(),
            ParseOutcome::Help
        ));
    }

    #[test]
    fn follow_and_ctrl_c_exit_policies() {
        assert!(should_auto_follow(true, false, None));
        assert!(!should_auto_follow(true, false, Some(false)));
        assert!(!should_auto_follow(true, true, None));
        assert!(should_auto_follow(true, true, Some(true)));
        assert!(!should_auto_follow(false, false, None));

        assert!(is_ctrl_c_exit(Some(libc::SIGINT), None));
        assert!(is_ctrl_c_exit(None, Some(130)));
        assert!(!is_ctrl_c_exit(None, Some(1)));
        assert!(!is_ctrl_c_exit(Some(libc::SIGTERM), None));
    }

    #[test]
    fn parses_logs_options_including_compact_lines_flags() {
        let ParseOutcome::Ready(o) = parse_logs_opts(s(&["--commands", "--raw", "-n100"])).unwrap()
        else {
            panic!("expected Ready");
        };
        assert!(o.commands && o.raw && o.lines == 100 && !o.follow);

        let ParseOutcome::Ready(o2) = parse_logs_opts(s(&["-cf", "--lines=20"])).unwrap() else {
            panic!("expected Ready");
        };
        assert!(o2.commands && o2.follow && o2.lines == 20);
        let ParseOutcome::Ready(o3) = parse_logs_opts(s(&["-fc", "-n15"])).unwrap() else {
            panic!("expected Ready");
        };
        assert!(o3.commands && o3.follow && o3.lines == 15);
        let ParseOutcome::Ready(o4) = parse_logs_opts(s(&["-cfn", "7"])).unwrap() else {
            panic!("expected Ready");
        };
        assert!(o4.commands && o4.follow && o4.lines == 7);
        assert!(parse_logs_opts(s(&["--raw"])).is_err());
        assert!(parse_logs_opts(s(&["-n", "0"])).is_err());
    }

    #[test]
    fn commands_snapshot_cursor_has_no_gap_with_follower() {
        let dir = TempDir::new("mylord-logs-cursor");
        let current = dir.join("commands.jsonl");
        fs::write(&current, "{\"tool\":\"one\"}\n{\"tool\":\"partial").unwrap();

        let (initial, inode, offset) = read_last_command_lines_with_cursor(dir.path(), 10);
        assert_eq!(initial.len(), 1);
        assert!(initial[0].contains("\"one\""));

        let mut follower = CommandsFollower::from_cursor(current.clone(), inode, offset);
        let mut f = fs::OpenOptions::new().append(true).open(&current).unwrap();
        f.write_all(b"\"}\n{\"tool\":\"two\"}\n").unwrap();
        drop(f);

        let polled = follower.poll_new_lines();
        assert_eq!(polled.len(), 2, "{polled:?}");
        assert!(polled[0].contains("\"partial\""));
        assert!(polled[1].contains("\"two\""));
    }

    #[test]
    fn commands_tail_spans_rotated_file_and_follower_handles_rotation_and_partial_lines() {
        let dir = TempDir::new("mylord-logs-test");
        let rotated = dir.join("commands.jsonl.1");
        let current = dir.join("commands.jsonl");
        fs::write(&rotated, "{\"tool\":\"a\"}\n{\"tool\":\"b\"}\n").unwrap();
        fs::write(&current, "{\"tool\":\"c\"}\n").unwrap();

        let last3 = read_last_command_lines(dir.path(), 3);
        assert_eq!(last3.len(), 3);
        assert!(last3[0].contains("\"a\"") && last3[2].contains("\"c\""));

        let mut follower = CommandsFollower::new(current.clone());
        // 부분 줄 기록 → 개행 전에는 반환하지 않음
        let mut f = fs::OpenOptions::new().append(true).open(&current).unwrap();
        f.write_all(b"{\"tool\":\"d").unwrap();
        drop(f);
        assert!(follower.poll_new_lines().is_empty());

        let mut f = fs::OpenOptions::new().append(true).open(&current).unwrap();
        f.write_all(b"\"}\n").unwrap();
        drop(f);
        assert_eq!(follower.poll_new_lines(), vec!["{\"tool\":\"d\"}"]);

        // 로테이션 시뮬레이션 (새 파일로 교체)
        let tmp = dir.join("commands.new");
        fs::write(&tmp, "{\"tool\":\"e\"}\n").unwrap();
        fs::rename(&current, &rotated).unwrap();
        fs::rename(&tmp, &current).unwrap();
        assert_eq!(follower.poll_new_lines(), vec!["{\"tool\":\"e\"}"]);
    }

    #[test]
    fn parses_stop_options() {
        assert_eq!(
            match parse_stop_opts(s(&["--disable"])).unwrap() {
                ParseOutcome::Ready(o) => o,
                ParseOutcome::Help => panic!("unexpected help"),
            },
            StopOpts { disable: true }
        );
        assert!(parse_stop_opts(s(&["--bad"])).is_err());
    }

    #[test]
    fn identifies_only_actual_server_processes() {
        let mk = |pid: u32, comm: &str, args: &[&str]| ProcEntry {
            pid,
            comm: comm.into(),
            args: s(args),
            environ: None,
            cwd: None,
        };
        assert!(is_server_process(
            &mk(10, "mylord-mcp", &["mylord-mcp"]),
            None
        ));
        assert!(is_server_process(
            &mk(11, "mylord-mcp", &["mylord-mcp", "run", "--port", "8780"]),
            None
        ));
        assert!(is_server_process(
            &mk(12, "mylord-mcp", &["mylord-mcp", "--read-only"]),
            None
        ));
        assert!(is_server_process(
            &mk(13, "mylord-mcp", &["mylord-mcp", "start", "--fg"]),
            None
        ));
        assert!(!is_server_process(
            &mk(14, "mylord-mcp", &["mylord-mcp", "status"]),
            None
        ));
        assert!(!is_server_process(
            &mk(15, "mylord-mcp", &["mylord-mcp", "start"]),
            None
        ));
        assert!(is_server_process(
            &mk(15, "mylord-mcp", &["mylord-mcp", "start"]),
            Some(15)
        ));
        assert!(!is_server_process(&mk(16, "bash", &["bash", "run"]), None));
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        let raw = "1234 (my (weird) proc) S 1 5678 5678 0 -1 4194304 100 0 0 0";
        assert_eq!(parse_proc_stat_state_and_pgrp(raw), Some(('S', 5678)));
        let zombie = "99 (dead proc) Z 1 2222 2222 0";
        assert_eq!(parse_proc_stat_state_and_pgrp(zombie), Some(('Z', 2222)));
        assert_eq!(parse_proc_stat_state_and_pgrp("malformed"), None);
    }

    #[test]
    fn commands_follower_drains_last_line_from_rotated_file() {
        let dir = TempDir::new("mylord-logs-rotate-drain");
        let rotated = dir.join("commands.jsonl.1");
        let current = dir.join("commands.jsonl");
        fs::write(&current, "{\"tool\":\"first\"}\n").unwrap();

        let mut follower = CommandsFollower::new(current.clone());
        assert!(follower.poll_new_lines().is_empty());

        // 폴링 사이 기존 파일 끝에 줄이 추가된 뒤 곧바로 로테이션된다.
        let mut f = fs::OpenOptions::new().append(true).open(&current).unwrap();
        f.write_all(b"{\"tool\":\"before-rotate\"}\n").unwrap();
        drop(f);
        let tmp = dir.join("commands.new");
        fs::write(&tmp, "{\"tool\":\"after-rotate\"}\n").unwrap();
        fs::rename(&current, &rotated).unwrap();
        fs::rename(&tmp, &current).unwrap();

        let lines = follower.poll_new_lines();
        assert_eq!(
            lines,
            vec![
                "{\"tool\":\"before-rotate\"}",
                "{\"tool\":\"after-rotate\"}"
            ]
        );
    }

    #[test]
    fn journal_start_helpers_scope_logs_to_current_invocation() {
        assert_eq!(
            parse_valid_invocation_id("c5897e00f831483d9ab2d328f13081d9\n"),
            Some("c5897e00f831483d9ab2d328f13081d9".to_string())
        );
        assert_eq!(
            parse_valid_invocation_id("00000000000000000000000000000000"),
            None
        );
        assert_eq!(parse_valid_invocation_id("short"), None);
        assert_eq!(
            parse_valid_invocation_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            None
        );

        assert_eq!(
            parse_first_journal_cursor(
                "\nnot-json\n{\"__CURSOR\":\"s=abc;i=1\",\"MESSAGE\":\"Started\"}\n"
            ),
            Some("s=abc;i=1".to_string())
        );
        assert_eq!(parse_first_journal_cursor("{\"__CURSOR\":\"\"}\n"), None);
        assert_eq!(parse_first_journal_cursor(""), None);

        let cur = JournalStart::Cursor("s=abc;i=1".to_string());
        assert_eq!(
            build_journal_args(&cur, true),
            s(&[
                "--user",
                "-u",
                "mylord-mcp",
                "-c",
                "s=abc;i=1",
                "--no-tail",
                "-f"
            ])
        );
        assert_eq!(
            build_journal_args(&cur, false),
            s(&[
                "--user",
                "-u",
                "mylord-mcp",
                "-c",
                "s=abc;i=1",
                "--no-pager"
            ])
        );

        let since = JournalStart::Since("2026-12-21 22:09:43".to_string());
        assert_eq!(
            build_journal_args(&since, true),
            s(&[
                "--user",
                "-u",
                "mylord-mcp",
                "--since",
                "2026-12-21 22:09:43",
                "--no-tail",
                "-f"
            ])
        );
        assert_eq!(
            build_journal_args(&since, false),
            s(&[
                "--user",
                "-u",
                "mylord-mcp",
                "--since",
                "2026-12-21 22:09:43",
                "--no-pager"
            ])
        );
    }

    #[test]
    fn recorded_pgids_filtered_by_boot_id() {
        let same = serde_json::json!({ "boot_id": "boot-a\n", "pgids": [101, 202] });
        let missing = serde_json::json!({ "pgids": [101, 202] });
        let null_id = serde_json::json!({ "boot_id": null, "pgids": [101, 202] });
        let empty_id = serde_json::json!({ "boot_id": "  ", "pgids": [101, 202] });

        assert_eq!(
            recorded_pgids_for_boot(Some(&same), Some("boot-a")),
            vec![101, 202]
        );
        assert!(recorded_pgids_for_boot(Some(&same), Some("boot-b")).is_empty());
        assert!(recorded_pgids_for_boot(Some(&same), None).is_empty());
        assert!(recorded_pgids_for_boot(Some(&missing), Some("boot-a")).is_empty());
        assert!(recorded_pgids_for_boot(Some(&null_id), Some("boot-a")).is_empty());
        assert!(recorded_pgids_for_boot(Some(&empty_id), Some("boot-a")).is_empty());
        assert!(recorded_pgids_for_boot(None, Some("boot-a")).is_empty());
    }

    #[test]
    fn instance_matching_isolates_custom_config_and_data_dirs() {
        let home = Path::new("/home/tester");
        let default = Paths::default_for_home(home);
        let alt = Paths {
            config_file: PathBuf::from("/tmp/alt/config.toml"),
            data_dir: PathBuf::from("/tmp/alt/data/mylord-mcp"),
            state_file: PathBuf::from("/tmp/alt/data/mylord-mcp/state.json"),
        };
        let other = Paths {
            config_file: PathBuf::from("/tmp/other/config.toml"),
            data_dir: PathBuf::from("/tmp/other/data/mylord-mcp"),
            state_file: PathBuf::from("/tmp/other/data/mylord-mcp/state.json"),
        };

        let def_proc = ProcEntry {
            pid: 100,
            comm: "mylord-mcp".into(),
            args: s(&["mylord-mcp", "run"]),
            environ: Some(b"HOME=/home/tester\0XDG_DATA_HOME=/home/tester/.local/share\0".to_vec()),
            cwd: None,
        };
        let alt_proc = ProcEntry {
            pid: 200,
            comm: "mylord-mcp".into(),
            args: s(&["mylord-mcp", "start", "--fg"]),
            environ: Some(
                b"HOME=/home/tester\0MYLORD_MCP_CONFIG=/tmp/alt/config.toml\0XDG_DATA_HOME=/tmp/alt/data\0"
                    .to_vec(),
            ),
            cwd: None,
        };
        let unreadable = ProcEntry {
            pid: 300,
            comm: "mylord-mcp".into(),
            args: s(&["mylord-mcp", "run"]),
            environ: None,
            cwd: None,
        };

        assert!(proc_matches_instance(&def_proc, &default, None, home));
        assert!(!proc_matches_instance(&def_proc, &alt, Some(100), home));

        assert!(proc_matches_instance(&alt_proc, &alt, None, home));
        assert!(!proc_matches_instance(&alt_proc, &default, Some(200), home));
        assert!(!proc_matches_instance(&alt_proc, &other, Some(200), home));

        // environ 을 읽지 못하면 state.json 이 명시한 PID 만 허용한다.
        assert!(!proc_matches_instance(&unreadable, &alt, None, home));
        assert!(proc_matches_instance(&unreadable, &alt, Some(300), home));
    }

    #[test]
    fn cloudflared_matcher_scopes_to_port_when_isolated() {
        let cf_878 = s(&[
            "/usr/bin/cloudflared",
            "tunnel",
            "--no-autoupdate",
            "--url",
            "http://127.0.0.1:878",
        ]);
        let cf_8780 = s(&[
            "cloudflared",
            "tunnel",
            "--no-autoupdate",
            "--url",
            "http://127.0.0.1:8780",
        ]);
        assert!(is_cloudflared_for_port(&cf_878, Some(878), false));
        assert!(!is_cloudflared_for_port(&cf_8780, Some(878), false));
        assert!(!is_cloudflared_for_port(&cf_8780, None, false));
        assert!(is_cloudflared_for_port(&cf_8780, None, true));
    }

    #[tokio::test]
    async fn run_child_allowing_ctrl_c_handles_interrupt_and_exit_codes() {
        // 1) 실행 중 인터럽트(Ctrl+C) 시 자식을 정리하고 Ok(())로 정상 종료해야 함
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let trigger = notify.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            trigger.notify_one();
        });
        let started = Instant::now();
        run_child_allowing_ctrl_c("sleep", &s(&["30"]), async move {
            notify.notified().await;
        })
        .await
        .expect("interrupt must return Ok");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "interrupted child should terminate promptly"
        );

        // 2) 종료 코드 0 및 130(SIGINT)은 정상 종료로 취급
        run_child_allowing_ctrl_c("sh", &s(&["-c", "exit 0"]), std::future::pending())
            .await
            .expect("exit 0 must succeed");
        run_child_allowing_ctrl_c("sh", &s(&["-c", "exit 130"]), std::future::pending())
            .await
            .expect("exit 130 must succeed as Ctrl+C");

        // 3) 일반 비정상 종료 코드(1)는 오류를 반환해야 함
        let err = run_child_allowing_ctrl_c("sh", &s(&["-c", "exit 1"]), std::future::pending())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("실행 오류"), "{err}");
    }
}
