//! `mylord-mcp doctor` — 설치·설정·실행 환경 진단.
//! 읽기만 하며 설정 파일이나 상태 파일을 만들거나 바꾸지 않는다. (서버가 켜져 있어도 안전)

use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::config::{Config, Paths};
use crate::sysprobe::SysSnapshot;
use crate::util::find_executable;
use crate::version::{BUILD_COMMIT, BUILD_DATE, VERSION, version_full};

#[derive(Default)]
struct Doctor {
    warns: usize,
    fails: usize,
}

impl Doctor {
    fn ok(&self, msg: impl AsRef<str>) {
        println!("  ✓ {}", msg.as_ref());
    }
    fn info(&self, msg: impl AsRef<str>) {
        println!("  · {}", msg.as_ref());
    }
    fn warn(&mut self, msg: impl AsRef<str>) {
        self.warns += 1;
        println!("  ! {}", msg.as_ref());
    }
    fn fail(&mut self, msg: impl AsRef<str>) {
        self.fails += 1;
        println!("  ✗ {}", msg.as_ref());
    }
}

fn section(title: &str) {
    println!("\n[{title}]");
}

fn writable(p: &Path) -> bool {
    CString::new(p.as_os_str().as_bytes())
        // SAFETY: c 는 NUL 로 끝나는 유효한 C 문자열이다
        .map(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
        .unwrap_or(false)
}

/// 폴더 아래 파일 수와 전체 크기(바이트).
fn dir_stats(root: &Path) -> (usize, u64) {
    let (mut files, mut bytes) = (0usize, 0u64);
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for e in rd.flatten() {
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(t) if t.is_file() => {
                    files += 1;
                    bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                }
                _ => {}
            }
        }
    }
    (files, bytes)
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n}B")
    } else {
        format!("{v:.1}{}", UNITS[i])
    }
}

/// systemctl --user 출력(한 단어 상태). systemctl 이 없거나 실행에 실패하면 None.
fn systemctl_user(args: &[&str]) -> Option<String> {
    let out = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub enum Health {
    /// 포트에 아무도 없음
    Closed,
    /// 연결은 되지만 MyLord 의 /health 응답이 아님
    Other(String),
    /// MyLord 서버의 /health 응답
    Mylord(serde_json::Value),
}

pub fn probe_health(port: u16) -> Health {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(700)) else {
        return Health::Closed;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    if s.write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .is_err()
    {
        return Health::Other("요청을 보내지 못했습니다".into());
    }
    let mut buf = Vec::new();
    let _ = s.take(64 * 1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let first = text.lines().next().unwrap_or("").trim().to_string();
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) if v["server"] == "mylord-mcp" => Health::Mylord(v),
        _ if first.is_empty() => Health::Other("응답 없음".into()),
        _ => Health::Other(first),
    }
}

/// 진단을 실행하고 출력한다. 오류가 하나도 없으면 true.
pub fn run(paths: &Paths) -> bool {
    let mut d = Doctor::default();
    println!("MyLord MCP 진단 — mylord-mcp {}", version_full());
    // 상태·감사·Job 파일 조회 전에 런타임 경로를 읽기 전용으로 검증한다.
    let inspect = || -> anyhow::Result<PathBuf> {
        let runtime = paths.access_runtime_data_dir(crate::config::RuntimeDirAccess::Inspect)?;
        Paths::inspect_optional_entry(&paths.state_file, false)?;
        for name in ["commands.jsonl", "oauth-clients.json"] {
            Paths::inspect_optional_entry(&runtime.join(name), false)?;
        }
        Paths::inspect_optional_entry(&runtime.join("jobs"), true)?;
        Ok(runtime)
    };
    let runtime_data = match inspect() {
        Ok(path) => path,
        Err(e) => {
            d.fail(format!("런타임 데이터 진단 중단: {e:#}"));
            return false;
        }
    };

    // ── 설치 ────────────────────────────────────────────────
    section("설치");
    match std::env::current_exe() {
        Ok(p) => d.ok(format!("실행 파일: {}", p.display())),
        Err(_) => d.info("실행 파일 경로를 알 수 없습니다"),
    }
    if let Some(home) = dirs::home_dir() {
        let local_bin = home.join(".local/bin");
        let in_path = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).any(|dir| dir == local_bin))
            .unwrap_or(false);
        if in_path {
            d.ok("~/.local/bin 이 PATH 에 있습니다");
        } else {
            d.warn("~/.local/bin 이 PATH 에 없습니다 (fish: fish_add_path ~/.local/bin)");
        }
        let installed = local_bin.join("mylord-mcp");
        if installed.is_file() {
            d.ok(format!("설치본: {}", installed.display()));
        } else {
            d.info("~/.local/bin/mylord-mcp 설치본 없음 (install.sh 로 설치)");
        }
    }

    // ── 설정 ────────────────────────────────────────────────
    section("설정");
    let mut cfg: Option<Config> = None;
    if !paths.config_file.exists() {
        d.warn(format!(
            "설정 파일이 아직 없습니다: {} (`mylord-mcp token` 을 실행하면 자동 생성)",
            paths.config_file.display()
        ));
    } else {
        d.ok(format!("설정 파일: {}", paths.config_file.display()));
        if let Ok(meta) = std::fs::metadata(&paths.config_file) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                d.warn(format!(
                    "설정 파일 권한이 {mode:o} 입니다 — 인증 토큰이 들어 있으니 chmod 600 권장"
                ));
            }
        }
        match std::fs::read_to_string(&paths.config_file) {
            Err(e) => d.fail(format!("설정을 읽을 수 없습니다: {e}")),
            Ok(raw) => match Config::parse_toml(&raw) {
                Err(e) => d.fail(format!("설정 파싱 실패: {e:#}")),
                Ok(c) => {
                    match c.validate() {
                        Ok(()) => d.ok(format!(
                            "설정 검증 통과 (mode={}, read_only={})",
                            c.mode, c.read_only
                        )),
                        Err(e) => d.fail(format!("설정 오류: {e}")),
                    }
                    cfg = Some(c);
                }
            },
        }
    }
    // ── 시스템 사양 ─────────────────────────────────────────
    section("시스템 사양");
    let probe_target = cfg
        .as_ref()
        .map(|c| crate::config::expand_tilde(&c.workspace))
        .unwrap_or_else(|| PathBuf::from("/"));
    let snap = SysSnapshot::collect(&probe_target);
    d.info(format!(
        "CPU: {} ({}스레드, load {})",
        snap.cpu_model, snap.cpu_threads, snap.load_avg
    ));
    let swap_kind = if snap.has_zram { "zram" } else { "Swap" };
    let mem_msg = format!(
        "메모리 가용 {}MiB / {}MiB ({swap_kind} 가용 {}MiB / {}MiB)",
        snap.mem_avail_mb, snap.mem_total_mb, snap.swap_free_mb, snap.swap_total_mb
    );
    if snap.mem_avail_mb > 0 && snap.mem_avail_mb < 512 {
        d.warn(format!(
            "{mem_msg} — 가용 RAM이 부족합니다 (Rust 빌드 시 부하 주의)"
        ));
    } else {
        d.ok(mem_msg);
    }
    if snap.disk_total_bytes > 0 {
        let fs_label = if snap.disk_fs.is_empty() {
            "disk"
        } else {
            snap.disk_fs.as_str()
        };
        let disk_msg = format!(
            "디스크({fs_label}): {} 여유 / {}",
            human_size(snap.disk_avail_bytes),
            human_size(snap.disk_total_bytes)
        );
        if snap.disk_avail_bytes < 5 * 1024 * 1024 * 1024 {
            d.warn(format!("{disk_msg} — 여유 공간이 5GB 미만입니다"));
        } else {
            d.ok(disk_msg);
        }
    }
    if !snap.pkg_tools.is_empty() {
        d.info(format!("시스템 도구: {}", snap.pkg_tools.join(", ")));
    }

    if let Some(cfg) = &cfg {
        let ws = crate::config::expand_tilde(&cfg.workspace);
        if ws.is_dir() {
            if writable(&ws) {
                d.ok(format!("작업 폴더: {}", ws.display()));
            } else if cfg.read_only {
                d.ok(format!("작업 폴더(읽기 전용): {}", ws.display()));
            } else {
                d.warn(format!(
                    "작업 폴더에 쓰기 권한이 없습니다: {}",
                    ws.display()
                ));
            }
        } else {
            d.fail(format!(
                "작업 폴더가 존재하지 않거나 디렉터리가 아닙니다: {}",
                ws.display()
            ));
        }

        // ── 도구 의존성 ─────────────────────────────────────
        section("도구");
        let disabled = cfg.disabled_set();
        let enabled = crate::tools::enabled_tools(&disabled);
        d.info(format!(
            "노출 도구 {}개: {}",
            enabled.len(),
            enabled.join(", ")
        ));
        for raw in &cfg.disabled_tools {
            let name = raw.trim();
            if name.is_empty() || crate::tools::is_known_tool(name) {
                continue;
            }
            if let Some(replacement) = crate::tools::legacy_tool_replacement(name) {
                d.fail(format!(
                    "disabled_tools에 v0.8.0에서 제거된 구 도구 이름이 있습니다 (시작 차단됨): {name} -> {replacement}"
                ));
                continue;
            }
            let matches_bridge = cfg.bridges.iter().any(|b| {
                (!b.prefix.is_empty() && name.starts_with(&b.prefix))
                    || (b.prefix.is_empty() && b.only_tools.iter().any(|t| t.trim() == name))
            });
            if !matches_bridge {
                d.warn(format!(
                    "disabled_tools 에 알 수 없는 도구 이름이 있습니다 (오타 확인): {name}"
                ));
            }
        }
        if enabled.iter().any(|t| t.starts_with("git_")) {
            match find_executable("git") {
                Some(p) => d.ok(format!("git: {}", p.display())),
                None => d.warn("git 이 없어 git_* 도구가 동작하지 않습니다 (sudo pacman -S git)"),
            }
        }
        if cfg.bridges_enabled && !cfg.read_only {
            for b in cfg.bridges.iter().filter(|b| b.enabled) {
                match find_executable(&b.command) {
                    Some(p) => d.ok(format!("브리지 {}: {}", b.name, p.display())),
                    None => d.warn(format!(
                        "브리지 {} 의 실행 파일을 찾을 수 없습니다: {}",
                        b.name, b.command
                    )),
                }
            }
        }

        // ── 접속 모드 ───────────────────────────────────────
        section("접속 모드");
        match cfg.mode.as_str() {
            "tunnel" => match crate::tunnel::find_cloudflared(paths) {
                Some(p) => d.ok(format!("cloudflared: {}", p.display())),
                None => {
                    d.fail("cloudflared 가 없습니다 (sudo pacman -S cloudflared, 또는 mode 변경)")
                }
            },
            "tailscale" => match crate::tailscale::find_tailscale() {
                Some(p) => d.ok(format!("tailscale: {}", p.display())),
                None => d.fail("tailscale 이 없습니다 (sudo pacman -S tailscale, 또는 mode 변경)"),
            },
            _ => {
                if cfg.public_url.is_empty() {
                    d.ok("local 모드 — 이 PC(127.0.0.1)에서만 접속");
                } else {
                    d.ok(format!("local 모드 — public_url={}", cfg.public_url));
                }
            }
        }

        // ── 실행 상태 ───────────────────────────────────────
        section("실행 상태");
        let state: Option<serde_json::Value> = std::fs::read_to_string(&paths.state_file)
            .ok()
            .and_then(|r| serde_json::from_str(&r).ok());
        let pid = state.as_ref().and_then(|v| v["pid"].as_u64()).unwrap_or(0);
        let state_boot = state.as_ref().and_then(|v| v["boot_id"].as_str());
        let boot_ok = match (state_boot, crate::util::current_boot_id().as_deref()) {
            (Some(sb), Some(cb)) if !sb.is_empty() => sb == cb,
            _ => true,
        };
        let alive = boot_ok && pid > 0 && crate::util::is_pid_alive(pid as u32, Some("mylord-mcp"));
        match probe_health(cfg.port) {
            Health::Mylord(v) => {
                let ver = v["version"].as_str().unwrap_or("?");
                let commit = v["build_commit"].as_str().unwrap_or("unknown");
                let build_date = v["build_date"].as_str().unwrap_or("");
                d.ok(format!(
                    "서버 실행 중 — 포트 {}, 버전 {}, 도구 {}개",
                    cfg.port,
                    crate::version::label(ver, commit, build_date),
                    v["tools_count"]
                ));
                if is_build_mismatch(ver, commit, build_date, VERSION, BUILD_COMMIT, BUILD_DATE) {
                    d.warn(format!(
                        "실행 중인 서버({})와 이 바이너리({})의 버전/빌드가 다릅니다 — 새 버전을 쓰려면 재설치 후 재시작",
                        crate::version::label(ver, commit, build_date),
                        version_full()
                    ));
                }
                if alive
                    && let Some(url) = state.as_ref().and_then(|v| v["mcp_url"].as_str())
                    && !url.is_empty()
                {
                    d.ok(format!("공개 MCP 주소: {url}"));
                }
            }
            Health::Other(why) => d.fail(format!(
                "포트 {} 를 MyLord 가 아닌 다른 프로세스가 쓰고 있습니다 ({why})",
                cfg.port
            )),
            Health::Closed => {
                if alive {
                    d.warn(format!(
                        "상태 파일에는 실행 중(PID {pid})이지만 포트 {} 가 응답하지 않습니다",
                        cfg.port
                    ));
                } else {
                    d.info(format!(
                        "서버가 실행 중이 아닙니다 (포트 {} 비어 있음) — mylord-mcp start",
                        cfg.port
                    ));
                }
            }
        }
        match (
            systemctl_user(&["is-active", "mylord-mcp"]),
            systemctl_user(&["is-enabled", "mylord-mcp"]),
        ) {
            (Some(active), Some(enabled)) => d.info(format!(
                "systemd 사용자 서비스: {active} / 자동 시작: {enabled}"
            )),
            _ => d.info("systemctl --user 를 쓸 수 없어 서비스 상태는 확인하지 않았습니다"),
        }
    }

    // ── 데이터 ──────────────────────────────────────────────
    section("데이터");
    let audit_log = runtime_data.join("commands.jsonl");
    if audit_log.is_file() {
        let len = std::fs::metadata(&audit_log).map(|m| m.len()).unwrap_or(0);
        d.ok(format!("명령 감사 로그: {}", human_size(len)));
    } else {
        d.info("명령 감사 로그 없음 (첫 도구 호출 시 생성)");
    }
    let oauth_store = runtime_data.join("oauth-clients.json");
    if oauth_store.exists() {
        if let Ok(meta) = std::fs::metadata(&oauth_store) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                d.warn(format!(
                    "oauth-clients.json 권한이 {mode:o} 입니다 — chmod 600 권장"
                ));
            }
        }
        match crate::http::list_oauth_clients(&oauth_store) {
            Ok(clients) => d.ok(format!("OAuth 클라이언트: {}개", clients.len())),
            Err(e) => d.fail(format!("oauth-clients.json 손상: {e}")),
        }
    } else {
        d.info("OAuth 클라이언트 저장소 없음 (첫 DCR 등록 시 생성)");
    }
    let jobs_dir = runtime_data.join("jobs");
    if !jobs_dir.is_dir() {
        d.info("Job 로그 폴더 없음 (백그라운드 전환 시 생성)");
    } else {
        let (files, bytes) = dir_stats(&jobs_dir);
        if bytes > 200u64 * 1024 * 1024 {
            d.warn(format!(
                "Job 로그 {files}개 {} — job_log_keep_days 를 줄이거나 오래된 파일을 정리하세요",
                human_size(bytes)
            ));
        } else {
            d.ok(format!("Job 로그 {files}개 {}", human_size(bytes)));
        }
    }

    println!();
    if d.fails > 0 {
        println!("진단 결과: 오류 {}건, 주의 {}건", d.fails, d.warns);
    } else if d.warns > 0 {
        println!("진단 결과: 오류 없음, 주의 {}건", d.warns);
    } else {
        println!("진단 결과: 문제 없음");
    }
    d.fails == 0
}

fn is_build_mismatch(
    live_ver: &str,
    live_commit: &str,
    live_date: &str,
    bin_ver: &str,
    bin_commit: &str,
    bin_date: &str,
) -> bool {
    if live_ver != bin_ver || live_commit != bin_commit {
        return true;
    }
    let known = |s: &str| !s.is_empty() && s != "unknown";
    live_commit == "unknown"
        && bin_commit == "unknown"
        && known(live_date)
        && known(bin_date)
        && live_date != bin_date
}

#[cfg(test)]
mod tests {
    use super::{dir_stats, human_size, is_build_mismatch};
    use crate::util::TempDir;

    #[test]
    fn human_size_formats_units() {
        assert_eq!(human_size(512), "512B");
        assert_eq!(human_size(2048), "2.0KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0MB");
    }

    #[test]
    fn dir_stats_counts_nested_files() {
        let root = TempDir::new("mylord-doctor-test");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.log"), "12345").unwrap();
        std::fs::write(root.join("sub/b.log"), "123").unwrap();
        assert_eq!(dir_stats(root.path()), (2, 8));
        assert_eq!(dir_stats(&root.join("missing")), (0, 0));
    }

    #[test]
    fn is_build_mismatch_handles_git_and_nongit_dates() {
        // 1. git 동일 버전·동일 커밋·다른 날짜 -> false (오탐 없음)
        assert!(!is_build_mismatch(
            "0.6.3",
            "a1b2c3d",
            "2026-12-22",
            "0.6.3",
            "a1b2c3d",
            "2026-12-23"
        ));
        // 2. git <-> 비-git -> true
        assert!(is_build_mismatch(
            "0.6.3",
            "a1b2c3d",
            "2026-12-22",
            "0.6.3",
            "unknown",
            "2026-12-22"
        ));
        assert!(is_build_mismatch(
            "0.6.3",
            "unknown",
            "2026-12-22",
            "0.6.3",
            "a1b2c3d",
            "2026-12-22"
        ));
        // 3. 비-git 동일 버전·같은 날짜 -> false
        assert!(!is_build_mismatch(
            "0.6.3",
            "unknown",
            "2026-12-22",
            "0.6.3",
            "unknown",
            "2026-12-22"
        ));
        // 4. 비-git 동일 버전·다른 날짜 -> true (기존 미탐 해소)
        assert!(is_build_mismatch(
            "0.6.3",
            "unknown",
            "2026-12-22",
            "0.6.3",
            "unknown",
            "2026-12-23"
        ));
        // 5. 비-git 날짜 누락/빈 문자열/"unknown" -> false (오탐 없음)
        assert!(!is_build_mismatch(
            "0.6.3",
            "unknown",
            "",
            "0.6.3",
            "unknown",
            "2026-12-22"
        ));
        assert!(!is_build_mismatch(
            "0.6.3",
            "unknown",
            "unknown",
            "0.6.3",
            "unknown",
            "2026-12-22"
        ));
        assert!(!is_build_mismatch(
            "0.6.3",
            "unknown",
            "2026-12-22",
            "0.6.3",
            "unknown",
            ""
        ));
        // 6. 버전 번호 자체 불일치 -> true
        assert!(is_build_mismatch(
            "0.6.2",
            "unknown",
            "2026-12-22",
            "0.6.3",
            "unknown",
            "2026-12-22"
        ));
    }
}
