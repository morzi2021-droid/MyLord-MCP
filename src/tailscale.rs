//! Tailscale Funnel 연동 (`tailscale funnel`) — 고정 HTTPS URL(https://<기기명>.<tailnet>.ts.net[:포트]).
//! 사전 준비(Arch/CachyOS):
//!   sudo pacman -S tailscale && sudo systemctl enable --now tailscaled && sudo tailscale up
//!   sudo tailscale set --operator=$USER      # 일반 사용자 서비스가 funnel 을 설정하려면 필요
//!   관리 콘솔에서 MagicDNS + HTTPS Certificates 활성화, ACL 에서 Funnel 허용

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::tunnel::TunnelHandle;
use anyhow::{Result, anyhow, bail};
use regex::Regex;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{Mutex, oneshot};

pub fn find_tailscale() -> Option<PathBuf> {
    crate::util::find_executable("tailscale")
}

pub fn build_funnel_url(dns_name: &str, funnel_port: u16) -> String {
    let host = dns_name.trim().trim_end_matches('.');
    if host.is_empty() {
        return String::new();
    }
    if funnel_port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{funnel_port}")
    }
}

/// `tailscale status --json` 로 (실행 중 여부, DNS 이름) 을 얻는다.
async fn status(exe: &Path) -> Result<(bool, String)> {
    let out = tokio::time::timeout(
        Duration::from_secs(6),
        Command::new(exe)
            .args(["status", "--json"])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| anyhow!("tailscale status 시간 초과"))?
    .map_err(|e| anyhow!("tailscale 실행 실패: {e}"))?;
    if !out.status.success() {
        bail!(
            "tailscale status 실패: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
        anyhow!("tailscale status 출력을 해석할 수 없습니다 (tailscaled 가 실행 중인가요?)")
    })?;
    let running = v.get("BackendState").and_then(|s| s.as_str()) == Some("Running");
    let dns = v
        .pointer("/Self/DNSName")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    Ok((running, dns))
}

/// Never overwrite any existing mapping on this node port, even if its target matches.
fn port_in_use(config: &Value, port: u16) -> Result<bool> {
    if config.is_null() {
        return Ok(false);
    }
    let config = config
        .as_object()
        .ok_or_else(|| anyhow!("invalid Funnel status"))?;
    for kind in ["TCP", "Web", "AllowFunnel", "Foreground"] {
        let Some(value) = config.get(kind).filter(|v| !v.is_null()) else {
            continue;
        };
        let entries = value
            .as_object()
            .ok_or_else(|| anyhow!("invalid Funnel status: {kind}"))?;
        for (key, value) in entries {
            let matches = match kind {
                "TCP" => key.parse::<u16>() == Ok(port),
                "Foreground" => port_in_use(value, port)?,
                _ => key
                    .rsplit_once(':')
                    .is_some_and(|(_, p)| p.parse::<u16>() == Ok(port)),
            };
            if matches {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Foreground Funnel configuration belongs to the CLI's daemon session. Closing only
/// our child releases only our mapping; no best-effort "funnel ... off" by port.
///
/// Keep this future polled inline by `run_server` on the `#[tokio::main]` thread. Linux
/// `PR_SET_PDEATHSIG` watches the thread that spawns the child, not the entire process:
/// moving the spawn to a short-lived worker could terminate a healthy Funnel session.
pub async fn enable_funnel(mcp_port: u16, funnel_port: u16) -> Result<TunnelHandle> {
    let exe = find_tailscale()
        .ok_or_else(|| anyhow!("tailscale 이 설치되어 있지 않습니다: sudo pacman -S tailscale"))?;
    let (running, dns) = status(&exe).await?;
    if !running {
        bail!("Tailscale 이 로그인/연결 상태가 아닙니다: sudo tailscale up");
    }
    if dns.trim().is_empty() {
        bail!(
            "MagicDNS 이름을 알 수 없습니다. 관리 콘솔(https://login.tailscale.com/admin/dns)에서 MagicDNS/HTTPS Certificates 를 켜세요."
        );
    }

    let existing = tokio::time::timeout(
        Duration::from_secs(6),
        Command::new(&exe)
            .args(["funnel", "status", "--json"])
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if !existing.status.success() {
        bail!(
            "기존 Funnel 설정을 확인할 수 없습니다: {}",
            String::from_utf8_lossy(&existing.stderr).trim()
        );
    }
    if port_in_use(&serde_json::from_slice(&existing.stdout)?, funnel_port)? {
        bail!(
            "Tailscale 포트 {funnel_port}에 기존 매핑이 있습니다. 기존 설정을 변경하지 않습니다."
        );
    }

    let url = build_funnel_url(&dns, funnel_port);
    let https_arg = format!("--https={funnel_port}");
    let target = format!("http://127.0.0.1:{mcp_port}");
    let mut cmd = Command::new(&exe);
    cmd.args(["funnel", "--yes", &https_arg, &target])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    let parent = std::process::id() as libc::pid_t;
    // SAFETY: only async-signal-safe syscalls before exec. Do not orphan the
    // foreground session on SIGKILL, even before runtime state has been published.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("tailscale funnel 실행 실패: {e}"))?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let handle = TunnelHandle::new(url.clone(), child);
    let (tx, rx) = oneshot::channel();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let recent = Arc::new(Mutex::new(String::new()));
    type Reader = Box<dyn tokio::io::AsyncBufRead + Unpin + Send>;
    let readers: [Reader; 2] = [
        Box::new(BufReader::new(stdout)),
        Box::new(BufReader::new(stderr)),
    ];
    for (stream, reader) in readers.into_iter().enumerate() {
        let tx = Arc::clone(&tx);
        let recent = Arc::clone(&recent);
        let url = url.clone();
        tokio::spawn(async move {
            let mut lines = reader.lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut pending = tx.lock().await;
                if pending.is_none() {
                    continue;
                }
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                *recent.lock().await = line.chars().take(1024).collect();
                let signal = if let Some(approval) = extract_approval_url(line) {
                    Some(Err(anyhow!(
                        "Tailscale Funnel 승인이 필요합니다: {approval}"
                    )))
                } else if stream == 0 && line.trim_end_matches('/') == url {
                    Some(Ok(()))
                } else {
                    None
                };
                if let Some(signal) = signal
                    && let Some(sender) = pending.take()
                {
                    let _ = sender.send(signal);
                }
            }
        });
    }
    drop(tx);
    match tokio::time::timeout(Duration::from_secs(25), rx).await {
        Ok(Ok(result)) => result?,
        Ok(Err(_)) => bail!("Tailscale Funnel 기동 실패: {}", recent.lock().await),
        Err(_) => bail!("Tailscale Funnel 기동 시간 초과: {}", recent.lock().await),
    }
    Ok(handle)
}

fn extract_approval_url(line: &str) -> Option<String> {
    static URL_RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let url_re = URL_RE.get_or_init(|| Regex::new(r"https://login\.tailscale\.com/f/\S+").unwrap());
    let m = url_re.find(line)?;
    let trimmed = m.as_str().trim_end_matches(|c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | ')' | ']' | '>' | '"' | '\'' | '`'
        )
    });
    if trimmed == "https://login.tailscale.com/f/" || trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::extract_approval_url;

    #[test]
    fn extract_approval_url_matches_funnel_and_trims_punctuation() {
        assert_eq!(
            extract_approval_url(
                "To enable Funnel, visit (https://login.tailscale.com/f/funnel?node=n123)."
            ),
            Some("https://login.tailscale.com/f/funnel?node=n123".to_string())
        );
        assert_eq!(
            extract_approval_url("See https://login.tailscale.com/f/serve,"),
            Some("https://login.tailscale.com/f/serve".to_string())
        );
        assert_eq!(
            extract_approval_url("Enable MagicDNS at https://login.tailscale.com/admin/dns."),
            None
        );
        assert_eq!(
            extract_approval_url("Malformed https://login.tailscale.com/f/."),
            None
        );
    }
}
