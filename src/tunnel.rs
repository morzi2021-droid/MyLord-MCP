//! Cloudflare Quick Tunnel (`cloudflared`) 프로세스 관리.
//! - 탐색 순서: PATH → ~/.local/share/mylord-mcp/bin/cloudflared
//! - 자동 다운로드는 하지 않는다. Arch/CachyOS 는 `sudo pacman -S cloudflared` (서명된 패키지) 를 권장한다.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use regex::Regex;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot};

use crate::config::Paths;

pub struct TunnelHandle {
    pub url: String,
    child: Child,
    pgid: Option<u32>,
}

impl Drop for TunnelHandle {
    fn drop(&mut self) {
        let cached = self.pgid.take();
        if let Some(pid) = self.child.id().filter(|&p| p > 0).and(cached) {
            // SAFETY: process_group(0)으로 기동된 미회수 터널의 프로세스 그룹이다.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
}

impl TunnelHandle {
    /// The caller started the child with process_group(0) and kill_on_drop(true).
    pub(crate) fn new(url: String, child: Child) -> Self {
        let pgid = child.id().filter(|&p| p > 0);
        Self { url, child, pgid }
    }

    pub fn pgid(&self) -> Option<u32> {
        self.child.id().filter(|&p| p > 0).and(self.pgid)
    }

    pub async fn stop(mut self) {
        let cached = self.pgid.take();
        let pid = self.child.id().filter(|&p| p > 0).and(cached);
        if let Some(pid) = pid {
            // SAFETY: process_group(0)으로 기동된 이 터널의 프로세스 그룹이다.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_secs(2), self.child.wait())
                .await
                .is_err()
            {
                // SAFETY: 아직 회수되지 않은 이 터널의 프로세스 그룹이다.
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
                let _ = self.child.kill().await;
                let _ = self.child.wait().await;
            }
        } else {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }

    /// cloudflared 가 종료될 때까지 대기한다 (터널이 죽으면 서버도 재시작되도록 main 에서 사용).
    pub async fn wait_exit(&mut self) -> String {
        let res = self.child.wait().await;
        self.pgid.take();
        match res {
            Ok(st) => format!("{st}"),
            Err(e) => e.to_string(),
        }
    }
}

pub fn find_cloudflared(paths: &Paths) -> Option<PathBuf> {
    if let Some(p) = crate::util::find_executable("cloudflared") {
        return Some(p);
    }
    let local = paths.data_dir.join("bin").join("cloudflared");
    crate::util::is_executable_file(&local).then_some(local)
}

struct PgidDropGuard(Option<u32>);

impl PgidDropGuard {
    fn new(pid: Option<u32>) -> Self {
        Self(pid.filter(|&p| p > 0))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for PgidDropGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            // SAFETY: process_group(0)으로 기동된 이 터널의 프로세스 그룹이다.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
    }
}

async fn kill_child_process_group(child: &mut Child) {
    if let Some(pid) = child.id().filter(|&p| p > 0) {
        // SAFETY: process_group(0)으로 기동된 이 터널의 프로세스 그룹이다.
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Cloudflare Quick Tunnel(`trycloudflare.com`)을 기동하고 공개 HTTPS URL 을 반환한다.
pub async fn start_quick_tunnel<F>(
    paths: &Paths,
    target_url: &str,
    on_log: F,
) -> Result<TunnelHandle>
where
    F: Fn(String) + Send + Sync + 'static,
{
    let exe = find_cloudflared(paths).ok_or_else(|| {
        anyhow!("cloudflared 를 찾을 수 없습니다. 설치: sudo pacman -S cloudflared  (또는 mode = \"tailscale\"/\"local\" 사용)")
    })?;
    start_quick_tunnel_with_exe(&exe, target_url, Duration::from_secs(35), on_log).await
}

async fn start_quick_tunnel_with_exe<F>(
    exe: &Path,
    target_url: &str,
    timeout: Duration,
    on_log: F,
) -> Result<TunnelHandle>
where
    F: Fn(String) + Send + Sync + 'static,
{
    let mut cmd = Command::new(exe);
    cmd.args(["tunnel", "--no-autoupdate", "--url", target_url])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("cloudflared 실행 실패: {e}"))?;
    let mut guard = PgidDropGuard::new(child.id());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, rx) = oneshot::channel::<String>();
    let tx_shared = Arc::new(Mutex::new(Some(tx)));
    let recent_logs = Arc::new(Mutex::new(
        std::collections::VecDeque::<String>::with_capacity(8),
    ));
    let on_log = Arc::new(on_log);
    type Reader = Box<dyn tokio::io::AsyncBufRead + Unpin + Send>;
    let readers: [Option<Reader>; 2] = [
        stdout.map(|s| Box::new(BufReader::new(s)) as Reader),
        stderr.map(|s| Box::new(BufReader::new(s)) as Reader),
    ];
    let mut reader_tasks = Vec::new();
    for mut reader in readers.into_iter().flatten() {
        let tx_s = tx_shared.clone();
        let logs = recent_logs.clone();
        let logger = on_log.clone();
        reader_tasks.push(tokio::spawn(async move {
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let line = String::from_utf8_lossy(&buf);
                let trimmed = line.trim();
                if let Some(url) = extract_quick_tunnel_url(trimmed) {
                    if let Some(sender) = tx_s.lock().await.take() {
                        let _ = sender.send(url);
                        logs.lock().await.clear();
                    }
                } else if tx_s.lock().await.is_some() && !trimmed.is_empty() {
                    let mut q = logs.lock().await;
                    if q.len() >= 8 {
                        q.pop_front();
                    }
                    q.push_back(trimmed.to_string());
                }
                if trimmed.contains("ERR") || trimmed.contains("WRN") {
                    logger(format!("☁️ [cloudflared] {trimmed}"));
                }
            }
        }));
    }
    // reader 태스크들이 모두 끝날 때 oneshot sender가 닫히도록 로컬 참조를 즉시 해제한다.
    drop(tx_shared);

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(url)) => {
            guard.disarm();
            Ok(TunnelHandle::new(url, child))
        }
        Ok(Err(_)) => {
            guard.disarm();
            kill_child_process_group(&mut child).await;
            let detail = recent_logs
                .lock()
                .await
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            if detail.is_empty() {
                bail!("Cloudflare Quick Tunnel 이 URL 발급 전에 종료되었습니다")
            } else {
                bail!("Cloudflare Quick Tunnel 이 URL 발급 전에 종료되었습니다: {detail}")
            }
        }
        Err(_) => {
            guard.disarm();
            kill_child_process_group(&mut child).await;
            for task in reader_tasks {
                task.abort();
            }
            let detail = recent_logs
                .lock()
                .await
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ");
            let secs = timeout.as_secs();
            if detail.is_empty() {
                bail!(
                    "Cloudflare Quick Tunnel URL 발급 시간 초과 ({secs}초) — 네트워크/방화벽을 확인하세요"
                )
            } else {
                bail!("Cloudflare Quick Tunnel URL 발급 시간 초과 ({secs}초): {detail}")
            }
        }
    }
}

fn extract_quick_tunnel_url(line: &str) -> Option<String> {
    static URL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let url_re =
        URL_RE.get_or_init(|| Regex::new(r"https://([a-zA-Z0-9-]+)\.trycloudflare\.com").unwrap());
    for caps in url_re.captures_iter(line) {
        let full = caps.get(0)?;
        let sub = caps.get(1)?.as_str();
        if sub.eq_ignore_ascii_case("api") {
            continue;
        }
        // 호스트 경계 및 경로 미포함 확인 (예: https://api.trycloudflare.com/tunnel 또는 서브도메인 접두어 오매칭 방지)
        let after = &line[full.end()..];
        let boundary_ok = match after.chars().next() {
            None => true,
            Some(c) => {
                c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | '>' | ',' | ';' | ']')
            }
        };
        if boundary_ok {
            return Some(full.as_str().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    #[test]
    fn quick_tunnel_url_rejects_api_endpoint_and_paths() {
        assert_eq!(
            extract_quick_tunnel_url(
                "ERR failed to request quick Tunnel: Post \"https://api.trycloudflare.com/tunnel\": context deadline exceeded"
            ),
            None
        );
        assert_eq!(
            extract_quick_tunnel_url("https://api.trycloudflare.com"),
            None
        );
        assert_eq!(
            extract_quick_tunnel_url("https://foo-bar-123.trycloudflare.com.evil.example"),
            None
        );
        assert_eq!(
            extract_quick_tunnel_url("https://foo-bar-123.trycloudflare.com/some/path"),
            None
        );
        assert_eq!(
            extract_quick_tunnel_url(
                "2026-12-25T00:00:00Z INF |  https://warm-river-42.trycloudflare.com  |"
            ),
            Some("https://warm-river-42.trycloudflare.com".to_string())
        );
    }

    #[tokio::test]
    async fn early_exit_fails_immediately_without_waiting_for_timeout() {
        let dir = TempDir::new("mylord-tunnel-early-exit");
        let exe = dir.join("fake-cloudflared.sh");
        std::fs::write(
            &exe,
            "#!/bin/sh\necho 'ERR bad tunnel config' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let t0 = Instant::now();
        let err = start_quick_tunnel_with_exe(
            &exe,
            "http://127.0.0.1:8780",
            Duration::from_secs(10),
            |_| {},
        )
        .await
        .err()
        .expect("early exit should return Err")
        .to_string();

        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "should fail immediately, took {:?}: {err}",
            t0.elapsed()
        );
        assert!(
            err.contains("URL 발급 전에 종료되었습니다") && err.contains("ERR bad tunnel config"),
            "{err}"
        );
    }
}
