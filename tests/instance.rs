use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

#[test]
fn doctor_and_command_logs_reject_symlinks_without_creating_or_chmodding_data() {
    use std::os::unix::fs::symlink;
    let home = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let base = home.join("xdg");
    let data = base.join("mylord-mcp");
    let outside = home.join("unrelated");
    fs::create_dir_all(&base).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_mylord-mcp"))
            .env_clear()
            .env("HOME", &home)
            .env("XDG_DATA_HOME", &base)
            .env("PATH", &home)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["logs", "-c"]).status.success());
    assert!(!data.exists());
    fs::write(outside.join("commands.jsonl"), b"outside-marker\\n").unwrap();
    for args in [&["doctor"][..], &["logs", "-c"]] {
        symlink(&outside, &data).unwrap();
        let out = run(args);
        assert!(!out.status.success());
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(msg.contains("런타임"), "{msg}");
        assert!(!msg.contains("outside-marker"));
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_file(&data).unwrap();
    }
    fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn direct_server_is_isolated_and_stoppable_without_state() {
    let home = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&home).unwrap();
    let cfg = home.join("custom.toml");
    let command = |action: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mylord-mcp"));
        cmd.env_clear()
            .env("HOME", &home)
            .env("PATH", &home)
            .env("MYLORD_MCP_CONFIG", &cfg)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .arg(action);
        cmd
    };
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    fs::write(
        &cfg,
        format!(
            "mode='local'\nport={port}\nauth_token='{}'\n",
            uuid::Uuid::new_v4()
        ),
    )
    .unwrap();
    let mut child = command("start").stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    timeout(Duration::from_secs(10), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("로컬 MCP") {
                return;
            }
        }
        panic!("server exited before startup");
    })
    .await
    .unwrap();
    let status = || {
        let mut cmd = command("status");
        cmd.arg("--porcelain");
        cmd
    };
    assert!(status().status().await.unwrap().success());
    let data = home.join(".local/share/mylord-mcp");
    let instances = data.join("instances");
    let leaf = fs::read_dir(&instances)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for path in [&data, &instances, &leaf] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            0o700,
            "{path:?}"
        );
    }
    assert!(
        !leaf.join("last_url").exists(),
        "direct start does not record URL history"
    );
    let state = fs::read_dir(&data)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("state-")
        })
        .unwrap();
    fs::rename(state, data.join("state.json")).unwrap();
    let other = status()
        .env_remove("MYLORD_MCP_CONFIG")
        .status()
        .await
        .unwrap();
    assert!(command("stop").status().await.unwrap().success());
    let stopped = child.try_wait().unwrap();
    if stopped.is_none() {
        child.kill().await.unwrap();
    }
    fs::remove_dir_all(home).unwrap();
    assert!(
        stopped.is_some_and(|s| s.success()),
        "stop missed direct server"
    );
    assert_eq!(other.code(), Some(1));
}

struct Isolated(std::path::PathBuf);

impl Isolated {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir_all(dir.join(".config/mylord-mcp")).unwrap();
        Self(dir)
    }

    fn config(&self) -> std::path::PathBuf {
        self.0.join(".config/mylord-mcp/config.toml")
    }

    fn cli(&self, action: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mylord-mcp"));
        // Only explicitly installed fixture commands can be found.
        cmd.env_clear()
            .env("HOME", &self.0)
            .env("PATH", &self.0)
            .env("TOKIO_WORKER_THREADS", "2")
            .kill_on_drop(true)
            .arg(action)
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        cmd
    }

    fn write_cfg(&self, mode: &str) {
        fs::write(
            self.config(),
            format!(
                "mode='{mode}'\nauth_token='{}'\ntailscale_port=8443\n",
                uuid::Uuid::new_v4()
            ),
        )
        .unwrap();
    }

    fn state(&self) -> std::path::PathBuf {
        self.0.join(".local/share/mylord-mcp/state.json")
    }

    fn run(&self) -> Command {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cmd = self.cli("run");
        cmd.args(["--port", &port.to_string()]);
        cmd
    }
}

impl Drop for Isolated {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn ready(child: &mut tokio::process::Child) {
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut log = String::new();
    timeout(Duration::from_secs(8), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("로컬 MCP") {
                return;
            }
            log.push_str(&line);
        }
        panic!("server exited before ready: {log}");
    })
    .await
    .unwrap();
    // Keep the server stderr pipe open until shutdown.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
}

async fn terminate(child: &mut tokio::process::Child) {
    // SAFETY: this fixture owns the unreaped child process.
    assert_eq!(
        unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) },
        0
    );
    assert!(
        timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn same_instance_rejects_second_port_preserving_state_and_releases_lock_on_crash() {
    let fixture = Isolated::new();
    fixture.write_cfg("local");
    let mut owner = fixture.run().spawn().unwrap();
    ready(&mut owner).await;
    let state = fs::read(fixture.state()).unwrap();
    let blocked = timeout(Duration::from_secs(5), fixture.run().output())
        .await
        .unwrap()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("인스턴스 잠금"));
    assert_eq!(fs::read(fixture.state()).unwrap(), state);
    // A different config can run beside the first, including a separate state.
    let other = fixture.0.join("other.toml");
    fs::copy(fixture.config(), &other).unwrap();
    let mut separate = fixture
        .run()
        .env("MYLORD_MCP_CONFIG", other)
        .spawn()
        .unwrap();
    ready(&mut separate).await;
    terminate(&mut separate).await;
    assert_eq!(fs::read(fixture.state()).unwrap(), state);
    owner.kill().await.unwrap();
    let mut successor = fixture.run().spawn().unwrap();
    ready(&mut successor).await;
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    assert_eq!(state["pid"], successor.id().unwrap());
    terminate(&mut successor).await;
    assert!(!fixture.state().exists());
}

#[tokio::test]
async fn quoted_bridges_cli_preserves_format_and_values() {
    let f = Isolated::new();
    let initial = format!(
        "# keep\r\nauth_token = '{}'\r\n\"bridges_enabled\"  =  true # inline\r\n",
        uuid::Uuid::new_v4()
    );
    fs::write(f.config(), &initial).unwrap();
    assert!(
        f.cli("bridges")
            .arg("off")
            .status()
            .await
            .unwrap()
            .success()
    );
    assert_eq!(
        fs::read_to_string(f.config()).unwrap(),
        initial.replace("  true", "  false")
    );
}

#[tokio::test]
async fn funnel_cancellation_conflict_and_shutdown_never_remove_unowned_mappings() {
    let f = Isolated::new();
    f.write_cfg("tailscale");
    // Foreground mock owns only its unreaped child. No real Tailscale/socket/daemon.
    let mock = f.0.join("tailscale");
    fs::write(&mock, r#"#!/bin/sh
printf '%s\n' "$*" >> "$HOME/calls"
case "$*" in
  'status --json')
    [ "$scenario" != cancel ] || exec /bin/sleep 30
    printf '%s\n' '{"BackendState":"Running","Self":{"DNSName":"fixture.test."}}' ;;
  'funnel status --json')
    if [ "$scenario" = invalid ]; then echo failed; exit 1; fi
    if [ "$scenario" = conflict ]; then echo '{"TCP":{"8443":{"HTTPS":true}}}'; else echo '{}'; fi ;;
  'funnel --yes --https=8443 http://127.0.0.1:'*)
    printf '%s\n' "$$" > "$HOME/child"
    [ "$scenario" = activating ] || echo 'https://fixture.test:8443/'
    exec /bin/sleep 30 ;;
  *) exit 91 ;;
esac
"#).unwrap();
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
    let calls = f.0.join("calls");
    let child_pid = f.0.join("child");
    for scenario in ["cancel", "invalid", "conflict", "activating", "ok", "crash"] {
        fs::write(&calls, "").unwrap();
        let mut server = f.run().env("scenario", scenario).spawn().unwrap();
        match scenario {
            "invalid" | "conflict" => {
                assert!(
                    !timeout(Duration::from_secs(5), server.wait())
                        .await
                        .unwrap()
                        .unwrap()
                        .success()
                );
            }
            "ok" | "crash" => {
                ready(&mut server).await;
                let state: serde_json::Value =
                    serde_json::from_slice(&fs::read(f.state()).unwrap()).unwrap();
                let foreground_pid: u32 = fs::read_to_string(&child_pid)
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                assert!(
                    !state["pgids"]
                        .as_array()
                        .unwrap()
                        .contains(&serde_json::json!(foreground_pid)),
                    "foreground Tailscale PID must not survive as a stale cleanup PGID"
                );
                if scenario == "crash" {
                    server.kill().await.unwrap();
                } else {
                    terminate(&mut server).await;
                }
            }
            _ => {
                timeout(Duration::from_secs(5), async {
                    while if scenario == "activating" {
                        !child_pid.exists()
                    } else {
                        fs::read_to_string(&calls).unwrap().is_empty()
                    } {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                })
                .await
                .unwrap();
                terminate(&mut server).await;
            }
        }
        let log = fs::read_to_string(&calls).unwrap();
        assert!(!log.contains(" off") && !log.contains("--bg"), "{log}");
        if scenario == "cancel" {
            assert_eq!(log, "status --json\n");
        } else if matches!(scenario, "invalid" | "conflict") {
            assert_eq!(log, "status --json\nfunnel status --json\n");
        } else {
            let pid = fs::read_to_string(&child_pid).unwrap();
            // No running mock session remains, even if the OS is still reaping a zombie.
            timeout(Duration::from_secs(3), async {
                let proc = format!("/proc/{}/stat", pid.trim());
                while fs::read_to_string(&proc).is_ok_and(|s| !s.contains(") Z ")) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            fs::remove_file(&child_pid).unwrap();
        }
    }
    // Even when forced exit left a state file, stop must not issue a global port "off".
    assert!(f.state().exists());
    fs::write(&calls, "").unwrap();
    assert!(f.cli("stop").status().await.unwrap().success());
    assert_eq!(fs::read_to_string(&calls).unwrap(), "");
    assert!(!f.state().exists());
}
