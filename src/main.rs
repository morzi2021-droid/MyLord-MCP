//! MyLord MCP (mylord-mcp) — 웹 AI와 Linux PC에서 바이브 코딩하는 경량 원격 MCP 서버.

mod audit;
mod bridge;
mod config;
mod doctor;
mod http;
mod lifecycle;
mod process_group;
mod sysprobe;
mod tailscale;
mod tools;
mod tunnel;
mod util;
mod version;

use std::io::IsTerminal;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::{Config, Paths, random_hex, set_token_in_file, set_top_level_bool};
use crate::http::ServerShared;
use crate::tunnel::TunnelHandle;

const HELP_BODY: &str = "\
사용법:
  mylord-mcp start [--fg] [--follow|--no-follow] [--enable] [--no-copy] [--bridges|--no-bridges] [-y|--yes]
  mylord-mcp restart [옵션]               메뉴 없이 현재 설정(또는 지정 옵션)으로 서비스 재시작
  mylord-mcp stop [--disable]             실행 중인 서버 안전 종료 (--disable: 자동 실행 해제)
  mylord-mcp logs [-c|--commands] [-f] [-n N] [--raw]  서비스/명령 감사 로그 확인
  mylord-mcp [run] [--mode tunnel|tailscale|local] [--port N] [--workspace DIR] [--read-only]
  mylord-mcp token [--rotate]             인증 토큰 출력 / 새로 발급(기존 OAuth 연결 전부 무효화)
  mylord-mcp status [--porcelain]         실행 중인 서버 상태와 공개 MCP URL 확인 (실행 중 0 / 아님 1)
  mylord-mcp bridges [on|off|status]      외부 MCP 브리지 전체 사용 여부 설정/확인
  mylord-mcp oauth-clients [list|remove <id...>|prune [--dry-run] [--idle-days N]|clear]  등록된 OAuth 클라이언트 관리
  mylord-mcp tools                        현재 설정에서 노출될 기본 도구와 브리지 도구 목록
  mylord-mcp doctor                       설치·설정·실행 환경 진단 (읽기 전용, 문제 시 종료 코드 1)
  mylord-mcp config-path                  설정 파일 경로 출력
  mylord-mcp version | help
";

fn help_text() -> String {
    format!(
        "MyLord MCP v{} — 원격 MCP 서버\n\n{HELP_BODY}",
        crate::version::VERSION
    )
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match real_main().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("오류: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn real_main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let sub = match args.first().map(String::as_str) {
        Some(a @ ("--version" | "-V" | "--help" | "-h")) => {
            let s = a.to_string();
            args.remove(0);
            s
        }
        Some(a) if !a.starts_with('-') => args.remove(0),
        _ => "run".to_string(),
    };
    let paths = Paths::detect();
    if sub != "run" {
        // CLI 명령에서는 파이프가 먼저 닫힐 때 패닉 대신 기본 동작(SIG_DFL)으로 종료한다.
        // (start/restart 도 systemd 모드 CLI 출력이 파이프에 연결될 수 있으므로 포함)
        // SAFETY: 시그널 처리 방식만 바꾼다
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    match sub.as_str() {
        "start" => lifecycle::cmd_start(args, paths).await,
        "restart" => lifecycle::cmd_restart(args, paths).await,
        "stop" => lifecycle::cmd_stop(args, paths).await,
        "logs" => lifecycle::cmd_logs(args, paths).await,
        "run" => run(args, paths).await,
        "token" => cmd_token(args, paths),
        "status" => cmd_status(args, paths),
        "bridges" => cmd_bridges(args, paths),
        "oauth-clients" => cmd_oauth_clients(args, paths),
        "tools" => {
            ensure_no_extra_args(&args, "tools")?;
            cmd_tools(paths)
        }
        "doctor" => {
            ensure_no_extra_args(&args, "doctor")?;
            if doctor::run(&paths) {
                Ok(())
            } else {
                std::process::exit(1)
            }
        }
        "config-path" => {
            ensure_no_extra_args(&args, "config-path")?;
            println!("{}", paths.config_file.display());
            Ok(())
        }
        "version" | "--version" | "-V" => {
            ensure_no_extra_args(&args, "version")?;
            println!("mylord-mcp {}", crate::version::version_full());
            Ok(())
        }
        "help" | "--help" | "-h" => {
            ensure_no_extra_args(&args, "help")?;
            print!("{}", help_text());
            Ok(())
        }
        other => bail!("알 수 없는 명령: {other}\n\n{}", help_text()),
    }
}

fn ensure_no_extra_args(args: &[String], cmd: &str) -> Result<()> {
    if let Some(first) = args.first() {
        bail!("{cmd} 명령은 추가 인자({first})를 받지 않습니다");
    }
    Ok(())
}

fn cmd_token(args: Vec<String>, paths: Paths) -> Result<()> {
    let mut rotate = false;
    for a in args {
        match a.as_str() {
            "--rotate" => rotate = true,
            other => bail!("알 수 없는 token 옵션: {other} (사용 가능: --rotate)"),
        }
    }
    let (cfg, created) = Config::load_or_create(&paths)?;
    if rotate {
        let new_token = random_hex(32);
        set_token_in_file(&paths.config_file, &new_token)?;
        eprintln!(
            "새 토큰을 발급했습니다. 실행 중이면 재시작해야 적용되며, 기존 OAuth 연결은 모두 무효화됩니다."
        );
        println!("{new_token}");
        return Ok(());
    }
    if created {
        eprintln!(
            "설정 파일을 새로 만들었습니다: {}",
            paths.config_file.display()
        );
    }
    println!("{}", cfg.auth_token);
    Ok(())
}

pub(crate) fn print_status(paths: &Paths, porcelain: bool) -> Result<bool> {
    let v = lifecycle::read_state_json(paths);
    let pid = v.as_ref().and_then(|v| v["pid"].as_u64()).unwrap_or(0);
    let state_boot = v.as_ref().and_then(|v| v["boot_id"].as_str());
    let boot_ok = match (state_boot, crate::util::current_boot_id().as_deref()) {
        (Some(sb), Some(cb)) if !sb.is_empty() => sb == cb,
        _ => true,
    };
    // PID 재사용/좀비/타 사용자 프로세스를 피하려고 부팅 ID·소유권·생존·이름까지 확인한다.
    let alive = boot_ok && pid > 0 && crate::util::is_pid_alive(pid as u32, Some("mylord-mcp"));
    let s = |k: &str| -> String {
        v.as_ref()
            .and_then(|v| v[k].as_str())
            .unwrap_or("")
            .to_string()
    };
    let n = |k: &str| -> u64 { v.as_ref().and_then(|v| v[k].as_u64()).unwrap_or(0) };
    if porcelain {
        println!("running={}", if alive { 1 } else { 0 });
        println!("pid={pid}");
        println!("version={}", s("version"));
        println!("build={}", s("build_commit"));
        println!("build_date={}", s("build_date"));
        println!("mode={}", s("mode"));
        println!(
            "bridges_enabled={}",
            if v.as_ref()
                .and_then(|v| v["bridges_enabled"].as_bool())
                .unwrap_or(true)
            {
                "1"
            } else {
                "0"
            }
        );
        println!("port={}", n("port"));
        println!("tailscale_port={}", n("tailscale_port"));
        println!("local_url={}", s("local_url"));
        println!("mcp_url={}", s("mcp_url"));
        println!("started_at={}", s("started_at"));
    } else if v.is_none() {
        println!("상태      : 중지됨 (실행 기록 없음)");
        println!("시작: mylord-mcp start");
    } else {
        println!(
            "상태      : {}",
            if alive {
                "실행 중"
            } else {
                "중지됨 (이전 실행 기록)"
            }
        );
        println!("PID       : {pid}");
        let ver = s("version");
        let build = s("build_commit");
        if !ver.is_empty() {
            println!(
                "버전      : {}",
                version::label(&ver, &build, &s("build_date"))
            );
        }
        println!("모드      : {}", s("mode"));
        let bridges_enabled = v
            .as_ref()
            .and_then(|v| v["bridges_enabled"].as_bool())
            .unwrap_or(true);
        println!(
            "브리지    : {}",
            if bridges_enabled {
                "사용"
            } else {
                "미사용"
            }
        );
        if let Some(bridges) = v.as_ref().and_then(|v| v["bridges"].as_array())
            && !bridges.is_empty()
        {
            let summary: Vec<String> = bridges
                .iter()
                .map(|b| {
                    let name = b["name"].as_str().unwrap_or("?");
                    if b["up"].as_bool().unwrap_or(false) {
                        format!(
                            "{name}: 연결됨({}개)",
                            b["tools_count"].as_u64().unwrap_or(0)
                        )
                    } else {
                        format!("{name}: 실패")
                    }
                })
                .collect();
            println!("브리지상세: {}", summary.join(", "));
        }
        println!("로컬 MCP  : {}", s("local_url"));
        let mcp = s("mcp_url");
        println!(
            "공개 MCP  : {}",
            if mcp.is_empty() {
                "(없음 — local 모드)".to_string()
            } else {
                mcp
            }
        );
        println!("시작 시각 : {}", s("started_at"));
    }
    Ok(alive)
}

fn cmd_status(args: Vec<String>, paths: Paths) -> Result<()> {
    let mut porcelain = false;
    for a in args {
        match a.as_str() {
            "--porcelain" => porcelain = true,
            other => bail!("알 수 없는 status 옵션: {other} (사용 가능: --porcelain)"),
        }
    }
    let alive = print_status(&paths, porcelain)?;
    if !alive {
        std::process::exit(1);
    }
    Ok(())
}

/// 전체 브리지 사용 여부를 확인하거나 설정한다. 개별 [[bridge]].enabled 값은 변경하지 않는다.
fn cmd_bridges(args: Vec<String>, paths: Paths) -> Result<()> {
    if args.len() > 1 {
        bail!("bridges 는 인자를 최대 1개만 받습니다 (on | off | status)");
    }
    let (cfg, _) = Config::load_or_create(&paths)?;
    match args.first().map(String::as_str) {
        None | Some("status") => {
            println!("{}", if cfg.bridges_enabled { "on" } else { "off" });
            Ok(())
        }
        Some("on") | Some("off") => {
            let enabled = args[0] == "on";
            if cfg.bridges_enabled != enabled {
                set_top_level_bool(&paths.config_file, "bridges_enabled", enabled)?;
            }
            println!("{}", if enabled { "on" } else { "off" });
            Ok(())
        }
        Some(other) => bail!("bridges 는 on | off | status 중 하나여야 합니다 (입력: {other})"),
    }
}

fn parse_idle_days_secs(raw: &str) -> Result<u64> {
    let days: u64 = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("--idle-days 는 1 이상의 정수여야 합니다 (입력: {raw})"))?;
    if days == 0 {
        bail!("--idle-days 는 1 이상이어야 합니다");
    }
    days.checked_mul(86_400).ok_or_else(|| {
        anyhow::anyhow!("--idle-days 값이 너무 커서 초 단위로 변환할 수 없습니다: {days}")
    })
}

fn cmd_oauth_clients(args: Vec<String>, paths: Paths) -> Result<()> {
    use config::RuntimeDirAccess::{Inspect, SecureExisting};
    let store = |access| -> Result<std::path::PathBuf> {
        Ok(paths
            .access_runtime_data_dir(access)?
            .join("oauth-clients.json"))
    };
    match args.first().map(String::as_str) {
        None | Some("list") => {
            if args.len() > 1 {
                bail!("oauth-clients list 는 추가 인자를 받지 않습니다");
            }
            let clients = http::list_oauth_clients_detailed(&store(Inspect)?)?;
            if clients.is_empty() {
                println!("(등록된 OAuth 클라이언트 없음)");
            } else {
                for client in clients {
                    let state = if client.active { "active" } else { "inactive" };
                    println!(
                        "{}  auth={}  redirect_uris={}  state={state}",
                        client.id, client.auth_method, client.redirect_uri_count
                    );
                }
            }
            Ok(())
        }
        Some("remove") => {
            let ids = &args[1..];
            if ids.is_empty() {
                bail!("oauth-clients remove 는 삭제할 클라이언트 ID를 1개 이상 지정해야 합니다");
            }
            for id in ids {
                if id.starts_with('-') {
                    bail!("알 수 없는 oauth-clients remove 옵션: {id}");
                }
            }
            let removed = http::remove_oauth_clients(&store(SecureExisting)?, ids)?;
            println!(
                "OAuth 클라이언트 {}개를 삭제했습니다 ({}). (실행 중이면 재시작 시 메모리도 반영됩니다)",
                removed.len(),
                removed.join(", ")
            );
            Ok(())
        }
        Some("prune") => {
            let mut dry_run = false;
            let mut idle_ttl_secs: Option<u64> = None;
            let mut it = args[1..].iter();
            while let Some(arg) = it.next() {
                if arg == "--dry-run" {
                    if dry_run {
                        bail!("--dry-run 옵션이 중복되었습니다");
                    }
                    dry_run = true;
                } else if arg == "--idle-days" {
                    if idle_ttl_secs.is_some() {
                        bail!("--idle-days 옵션이 중복되었습니다");
                    }
                    let val = it
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("--idle-days 값이 필요합니다"))?;
                    idle_ttl_secs = Some(parse_idle_days_secs(val)?);
                } else if let Some(val) = arg.strip_prefix("--idle-days=") {
                    if idle_ttl_secs.is_some() {
                        bail!("--idle-days 옵션이 중복되었습니다");
                    }
                    idle_ttl_secs = Some(parse_idle_days_secs(val)?);
                } else {
                    bail!(
                        "알 수 없는 oauth-clients prune 인자: {arg} (사용 가능: --dry-run, --idle-days N)"
                    );
                }
            }
            let pruned = http::prune_oauth_clients(
                &store(if dry_run { Inspect } else { SecureExisting })?,
                idle_ttl_secs,
                dry_run,
            )?;
            if pruned.is_empty() {
                if dry_run {
                    println!("정리 대상 OAuth 클라이언트가 없습니다. (dry-run)");
                } else {
                    println!("정리 대상 OAuth 클라이언트가 없습니다.");
                }
            } else {
                for item in &pruned {
                    println!("{}  reason={}", item.id, item.reason.as_str());
                }
                if dry_run {
                    println!(
                        "(dry-run) 정리 예정 OAuth 클라이언트 {}개 — 실제 삭제하려면 --dry-run 없이 실행하세요.",
                        pruned.len()
                    );
                } else {
                    println!(
                        "OAuth 클라이언트 {}개를 정리했습니다. (실행 중이면 재시작 시 메모리도 반영됩니다)",
                        pruned.len()
                    );
                }
            }
            Ok(())
        }
        Some("clear") => {
            if args.len() > 1 {
                bail!("oauth-clients clear 는 추가 인자를 받지 않습니다");
            }
            let removed = http::clear_oauth_clients(&store(SecureExisting)?)?;
            println!(
                "OAuth 클라이언트 {removed}개를 삭제했습니다. (실행 중이면 재시작 시 메모리도 반영됩니다)"
            );
            Ok(())
        }
        Some(other) => {
            bail!(
                "oauth-clients 는 list | remove | prune | clear 중 하나여야 합니다 (입력: {other})"
            )
        }
    }
}

/// 현재 설정에서 실제로 노출할 기본 도구와 브리지의 허용 목록을 출력한다.
pub(crate) fn print_tools(cfg: &Config) {
    let disabled = cfg.disabled_set();
    let standard = tools::enabled_tools(&disabled);

    println!("기본 도구 ({}개)", standard.len());
    for name in &standard {
        println!("  - {name}");
    }

    println!();
    if !cfg.bridges_enabled {
        println!("외부 브리지: 미사용 (`mylord-mcp bridges on` 또는 시작 메뉴에서 선택)");
    } else if cfg.read_only {
        println!("외부 브리지: read_only 설정으로 비활성");
    } else {
        let configured: Vec<_> = cfg.bridges.iter().filter(|b| b.enabled).collect();
        if configured.is_empty() {
            println!("외부 브리지: 사용할 수 있도록 설정된 브리지가 없습니다.");
        } else {
            println!("외부 브리지: 사용 ({}개 서버)", configured.len());
            for bridge in configured {
                println!("  - {} (prefix={})", bridge.name, bridge.prefix);
                if bridge.only_tools.is_empty() {
                    println!("      도구: 서버가 제공하는 도구 전체 (실제 목록은 연결 후 표시)");
                } else {
                    for name in &bridge.only_tools {
                        let exposed = format!("{}{}", bridge.prefix, name);
                        if !bridge.disabled_tools.iter().any(|v| v == name)
                            && !disabled.contains(&exposed)
                            && !tools::is_known_tool(&exposed)
                        {
                            println!("      - {exposed}");
                        }
                    }
                }
            }
        }
    }
}

fn cmd_tools(paths: Paths) -> Result<()> {
    let (cfg, _) = Config::load_or_create(&paths)?;
    print_tools(&cfg);
    Ok(())
}

struct RunOpts {
    help: bool,
    mode: Option<String>,
    port: Option<u16>,
    workspace: Option<String>,
    read_only: bool,
}

fn parse_run_opts(args: Vec<String>) -> Result<RunOpts> {
    let mut o = RunOpts {
        help: false,
        mode: None,
        port: None,
        workspace: None,
        read_only: false,
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| -> Result<String> {
            it.next().with_context(|| format!("{name} 값이 필요합니다"))
        };
        match a.as_str() {
            "-h" | "--help" => {
                o.help = true;
                return Ok(o);
            }
            "--mode" => o.mode = Some(val("--mode")?),
            "--port" => {
                o.port = Some(
                    val("--port")?
                        .parse()
                        .context("--port 는 숫자여야 합니다")?,
                )
            }
            "--workspace" => o.workspace = Some(val("--workspace")?),
            "--read-only" => o.read_only = true,
            other => bail!("알 수 없는 옵션: {other}"),
        }
    }
    Ok(o)
}

async fn run(args: Vec<String>, paths: Paths) -> Result<()> {
    let opts = parse_run_opts(args)?;
    if opts.help {
        print!("{}", help_text());
        return Ok(());
    }
    let lock = paths.lock_instance()?;
    let (mut cfg, created) = Config::load_or_create(&paths)?;
    if let Some(m) = opts.mode {
        cfg.mode = m;
    }
    if let Some(p) = opts.port {
        cfg.port = p;
    }
    if let Some(w) = opts.workspace {
        cfg.workspace = w;
    }
    if opts.read_only {
        cfg.read_only = true;
    }
    run_server(cfg, created, paths, lock).await
}

pub(crate) async fn run_server(
    cfg: Config,
    created: bool,
    paths: Paths,
    _instance_lock: std::fs::File,
) -> Result<()> {
    // HTTP/SSE 소켓 쓰기 중 클라이언트 연결 끊김으로 프로세스가 죽지 않도록 SIGPIPE 를 무시한다
    // SAFETY: 시그널 처리 방식만 바꾼다
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    cfg.validate()?;
    if created {
        eprintln!(
            "설정 파일을 새로 만들었습니다: {}",
            paths.config_file.display()
        );
        if std::io::stderr().is_terminal() {
            eprintln!("인증 토큰 확인: mylord-mcp token");
        }
    }
    // 인스턴스 경로 및 OAuth 저장소 검증이 끝나기 전에는 로그를 정리하지 않는다.
    let shared = Arc::new(ServerShared::new(cfg.clone(), &paths)?);
    let jobs_dir = paths.runtime_data_dir().join("jobs");
    let pruned_jobs = tools::prune_job_logs(&jobs_dir, cfg.job_log_keep_days);
    if pruned_jobs > 0 {
        eprintln!(
            "오래된 Job 로그 {pruned_jobs}개를 정리했습니다 ({}일 초과)",
            cfg.job_log_keep_days
        );
    }

    let listener = TcpListener::bind(("127.0.0.1", cfg.port))
        .await
        .with_context(|| {
            format!(
                "127.0.0.1:{} 바인딩 실패 — 이미 실행 중이거나 포트가 사용 중입니다",
                cfg.port
            )
        })?;
    let (stop_tx, stop_rx) = watch::channel(false);
    // 기동 단계 중 수신한 종료 신호도 놓치지 않도록 브리지/터널 기동 전에 등록한다.
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("SIGINT 핸들러 등록 실패")?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("SIGTERM 핸들러 등록 실패")?;

    let server_task = tokio::spawn(http::serve(listener, shared.clone(), stop_rx));

    // 5분 주기 유휴 대화형 REPL 회수 + 1시간 주기 고아 jobs/*.log 및 완료된 Job 정리
    let hk_jobs_dir = jobs_dir.clone();
    let hk_keep_days = cfg.job_log_keep_days;
    let hk_shared = shared.clone();
    let housekeeping_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        interval.tick().await;
        let mut tick_count: u64 = 0;
        loop {
            tokio::select! {
                _ = hk_shared.wait_runtime_state_refresh() => {
                    hk_shared.refresh_state_file().await;
                    continue;
                }
                _ = interval.tick() => {}
            }
            tick_count += 1;
            if tick_count.is_multiple_of(12) {
                tools::run_housekeeping(hk_jobs_dir.clone(), hk_keep_days).await;
                hk_shared.refresh_state_file().await;
            } else if tools::prune_idle_interactive_jobs().await > 0 {
                hk_shared.refresh_state_file_if_pgids_changed().await;
            }
        }
    });

    let mut tunnel: Option<TunnelHandle> = None;

    tokio::select! {
        _ = shared.start_bridges() => {}
        _ = sigint.recv() => {
            eprintln!("기동 중 종료 신호(SIGINT) 수신");
            housekeeping_task.abort();
            shared.begin_shutdown();
            let _ = stop_tx.send(true);
            shared.stop_bridges().await;
            tools::shutdown_all_jobs().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            shared.remove_state_file().await;
            return Ok(());
        }
        _ = sigterm.recv() => {
            eprintln!("기동 중 종료 신호(SIGTERM) 수신");
            housekeeping_task.abort();
            shared.begin_shutdown();
            let _ = stop_tx.send(true);
            shared.stop_bridges().await;
            tools::shutdown_all_jobs().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            shared.remove_state_file().await;
            return Ok(());
        }
    }

    let local_url = format!("http://127.0.0.1:{}", cfg.port);

    let public_url: Option<Result<String>> = match cfg.mode.as_str() {
        "tunnel" => {
            let sh = shared.clone();
            tokio::select! {
                res = tunnel::start_quick_tunnel(&paths, &local_url, move |m| sh.log(m)) => {
                    Some(match res {
                        Ok(t) => {
                            let url = t.url.clone();
                            tunnel = Some(t);
                            Ok(url)
                        }
                        Err(e) => Err(e),
                    })
                }
                _ = sigint.recv() => {
                    eprintln!("기동 중 종료 신호(SIGINT) 수신");
                    None
                }
                _ = sigterm.recv() => {
                    eprintln!("기동 중 종료 신호(SIGTERM) 수신");
                    None
                }
            }
        }
        "tailscale" => {
            tokio::select! {
                res = tailscale::enable_funnel(cfg.port, cfg.tailscale_port) => {
                    Some(match res {
                        Ok(handle) => {
                            let url = handle.url.clone();
                            tunnel = Some(handle);
                            Ok(url)
                        }
                        Err(e) => Err(e),
                    })
                }
                _ = sigint.recv() => {
                    eprintln!("기동 중 종료 신호(SIGINT) 수신");
                    None
                }
                _ = sigterm.recv() => {
                    eprintln!("기동 중 종료 신호(SIGTERM) 수신");
                    None
                }
            }
        }
        _ => Some(Ok(cfg.public_url.trim().trim_end_matches('/').to_string())),
    };
    let public_url = match public_url {
        Some(Ok(u)) => u,
        Some(Err(e)) => {
            housekeeping_task.abort();
            shared.begin_shutdown();
            let _ = stop_tx.send(true);
            shared.stop_bridges().await;
            tools::shutdown_all_jobs().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            shared.remove_state_file().await;
            return Err(e);
        }
        None => {
            housekeeping_task.abort();
            shared.begin_shutdown();
            let _ = stop_tx.send(true);
            shared.stop_bridges().await;
            tools::shutdown_all_jobs().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
            shared.remove_state_file().await;
            return Ok(());
        }
    };
    if !public_url.is_empty() {
        shared.set_public_base(&public_url);
    }

    let mcp_url = if public_url.is_empty() {
        String::new()
    } else {
        format!("{public_url}/mcp")
    };
    let started_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    // A foreground Tailscale child already dies with this server and is owned
    // by TunnelHandle. Never persist its numeric PGID for later stale-state cleanup.
    let tunnel_pgid = if cfg.mode == "tunnel" {
        tunnel.as_ref().and_then(|t| t.pgid())
    } else {
        None
    };
    shared
        .set_runtime_state(
            format!("{local_url}/mcp"),
            mcp_url.clone(),
            started_at,
            tunnel_pgid,
        )
        .await;

    eprintln!("👑 MyLord MCP v{}", crate::version::version_full());
    eprintln!(
        "  모드        : {}{}",
        cfg.mode,
        if cfg.read_only { " (read_only)" } else { "" }
    );
    eprintln!("  워크스페이스: {}", cfg.workspace);
    eprintln!("  로컬 MCP    : {local_url}/mcp");
    if !mcp_url.is_empty() {
        eprintln!("  공개 MCP URL: {mcp_url}");
    }
    eprintln!("  인증 방식   : OAuth 2.1(PKCE) · Bearer 토큰 지원 (마스터 토큰: mylord-mcp token)");

    // 종료 대기: SIGINT / SIGTERM / 터널 프로세스 사망
    let mut exit_err: Option<String> = None;
    tokio::select! {
        _ = sigint.recv() => eprintln!("종료 신호(SIGINT) 수신"),
        _ = sigterm.recv() => eprintln!("종료 신호(SIGTERM) 수신"),
        why = async {
            match tunnel.as_mut() {
                Some(t) => t.wait_exit().await,
                None => std::future::pending::<String>().await,
            }
        } => {
            exit_err = Some(format!("{} 터널 프로세스가 종료되었습니다 ({why})", cfg.mode));
        }
    }

    housekeeping_task.abort();
    shared.begin_shutdown();
    let _ = stop_tx.send(true);
    shared.stop_bridges().await;
    tools::shutdown_all_jobs().await;
    if let Some(t) = tunnel.take() {
        t.stop().await;
    }
    // SSE 연결이 남아 있으면 graceful shutdown 이 끝나지 않으므로 짧게 기다린 뒤 강제 종료
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_task).await;
    shared.remove_state_file().await;
    match exit_err {
        Some(m) => bail!(m),
        None => Ok(()),
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use crate::util::TempDir;

    #[tokio::test]
    async fn failed_runtime_validation_precedes_job_pruning() {
        use std::fs::{self, File, FileTimes};
        use std::time::SystemTime;
        let tmp = TempDir::new("mylord-prune-order");
        let paths = Paths {
            config_file: tmp.join("config.toml"),
            data_dir: tmp.join("data"),
            state_file: tmp.join("data/state.json"),
        };
        let jobs = paths.data_dir.join("jobs");
        fs::create_dir_all(&jobs).unwrap();
        let old_log = jobs.join("old.log");
        File::create(&old_log)
            .unwrap()
            .set_times(FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            .unwrap();
        fs::write(paths.data_dir.join("oauth-clients.json"), b"invalid").unwrap();
        let cfg = Config {
            auth_token: config::random_hex(32),
            job_log_keep_days: 1,
            ..Config::default()
        };
        let lock = paths.lock_instance().unwrap();
        let err = run_server(cfg, false, paths, lock).await.unwrap_err();
        assert!(err.to_string().contains("OAuth"), "{err:#}");
        assert!(old_log.exists());
    }

    #[test]
    fn rejects_unknown_flags_on_strict_commands() {
        let dir = TempDir::new("mylord-cli-strict");
        let paths = Paths {
            config_file: dir.join("config.toml"),
            data_dir: dir.join("data"),
            state_file: dir.join("data/state.json"),
        };
        assert!(cmd_token(vec!["--rotat".into()], paths.clone()).is_err());
        assert!(cmd_status(vec!["--bad".into()], paths.clone()).is_err());
        assert!(cmd_bridges(vec!["--bad".into()], paths.clone()).is_err());
        assert!(cmd_oauth_clients(vec!["--bad".into()], paths).is_err());
        assert!(ensure_no_extra_args(&["extra".into()], "version").is_err());
        assert!(ensure_no_extra_args(&["extra".into()], "help").is_err());
        assert!(help_text().contains(&format!("v{}", crate::version::VERSION)));
    }

    #[test]
    fn oauth_clients_subcommands_validate_args_and_stay_readonly_on_missing_store() {
        let dir = TempDir::new("mylord-cli-oauth-clients");
        let paths = Paths {
            config_file: dir.join("config.toml"),
            data_dir: dir.join("data"),
            state_file: dir.join("data/state.json"),
        };
        let store_path = paths.runtime_data_dir().join("oauth-clients.json");
        let valid_missing_id = "nmcp_0123456789abcdef01234567";

        // list / clear / unknown subcommand
        assert!(cmd_oauth_clients(vec!["list".into(), "extra".into()], paths.clone()).is_err());
        assert!(cmd_oauth_clients(vec!["clear".into(), "extra".into()], paths.clone()).is_err());
        assert!(cmd_oauth_clients(vec!["unknown".into()], paths.clone()).is_err());

        // remove: missing ID, unknown flag, non-existent ID (must not create dir/file)
        assert!(cmd_oauth_clients(vec!["remove".into()], paths.clone()).is_err());
        assert!(cmd_oauth_clients(vec!["remove".into(), "--bad".into()], paths.clone()).is_err());
        assert!(
            cmd_oauth_clients(
                vec!["remove".into(), valid_missing_id.into(), "--bad".into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec!["remove".into(), valid_missing_id.into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(!paths.data_dir.exists());
        assert!(!store_path.exists());

        // prune: unknown flag/positional arg, duplicate flags, invalid --idle-days
        assert!(cmd_oauth_clients(vec!["prune".into(), "--bad".into()], paths.clone()).is_err());
        assert!(cmd_oauth_clients(vec!["prune".into(), "extra".into()], paths.clone()).is_err());
        assert!(
            cmd_oauth_clients(
                vec!["prune".into(), "--dry-run".into(), "--dry-run".into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(vec!["prune".into(), "--idle-days".into()], paths.clone()).is_err()
        );
        assert!(
            cmd_oauth_clients(vec!["prune".into(), "--idle-days=".into()], paths.clone()).is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec!["prune".into(), "--idle-days".into(), "0".into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(vec!["prune".into(), "--idle-days=0".into()], paths.clone()).is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec!["prune".into(), "--idle-days".into(), "abc".into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(vec!["prune".into(), "--idle-days=-1".into()], paths.clone())
                .is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec![
                    "prune".into(),
                    "--idle-days".into(),
                    "213503982334602".into()
                ],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec!["prune".into(), "--idle-days=213503982334602".into()],
                paths.clone()
            )
            .is_err()
        );
        assert!(
            cmd_oauth_clients(
                vec![
                    "prune".into(),
                    "--idle-days".into(),
                    "30".into(),
                    "--idle-days=60".into()
                ],
                paths.clone()
            )
            .is_err()
        );

        // prune: valid invocations on missing store succeed without creating dir/file
        assert!(cmd_oauth_clients(vec!["prune".into(), "--dry-run".into()], paths.clone()).is_ok());
        assert!(
            cmd_oauth_clients(vec!["prune".into(), "--idle-days=30".into()], paths.clone()).is_ok()
        );
        assert!(
            cmd_oauth_clients(
                vec![
                    "prune".into(),
                    "--idle-days".into(),
                    "30".into(),
                    "--dry-run".into()
                ],
                paths.clone()
            )
            .is_ok()
        );
        assert!(!paths.data_dir.exists());
        assert!(!store_path.exists());
        assert!(help_text().contains(
            "mylord-mcp oauth-clients [list|remove <id...>|prune [--dry-run] [--idle-days N]|clear]"
        ));
    }
}
