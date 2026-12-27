//! Linux: 직접 생성한 process_group(0)의 리더를 회수하기 전까지만 그룹에 시그널을 보낸다.
use std::io;
use std::time::Duration;

use tokio::process::Child;
use tokio::time::{Instant, sleep};

fn owned_pid(child: &Child) -> io::Result<i32> {
    child
        .id()
        .and_then(|n| i32::try_from(n).ok())
        .filter(|n| *n > 1)
        .ok_or_else(|| io::Error::other("group leader no longer owned"))
}

/// try_wait와 달리 종료된 리더를 좀비로 유지해 숫자 PID/PGID의 재사용을 막는다.
pub(crate) fn leader_exited(child: &Child) -> io::Result<bool> {
    let pid = owned_pid(child)?;
    let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
    // SAFETY: WNOWAIT는 자식 상태를 소비하지 않는다. info는 쓰기 가능한 유효한 공간이다.
    if unsafe {
        libc::waitid(
            libc::P_PID,
            pid as _,
            info.as_mut_ptr(),
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: 위 시스템 호출 성공, si_pid는 이 waitid 응답의 유효 필드다.
    Ok(unsafe { info.assume_init().si_pid() } != 0)
}

/// 리더가 종료됐을 때에만 같은 그룹에 좀비가 아닌 워커가 남았는지 확인한다.
pub(crate) async fn group_quiet(child: &Child) -> io::Result<bool> {
    if !leader_exited(child)? {
        return Ok(false);
    }
    let group = owned_pid(child)?;
    tokio::task::spawn_blocking(move || {
        for entry in std::fs::read_dir("/proc")? {
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            else {
                continue;
            };
            // SAFETY: 관찰 전용. 다른 그룹의 비공개 proc 데이터를 읽지 않는다.
            if pid == group || unsafe { libc::getpgid(pid) } != group {
                continue;
            }
            let stat = match std::fs::read(entry.path().join("stat")) {
                Ok(s) => s,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => continue,
                Err(e) => return Err(e),
            };
            // comm에는 공백, 괄호, 비 UTF-8 바이트도 허용된다.
            let fields = stat.rsplitn(2, |b| *b == b')').next().unwrap_or(&[]);
            let mut fields = fields
                .split(|b| b.is_ascii_whitespace())
                .filter(|f| !f.is_empty());
            let state = fields
                .next()
                .ok_or_else(|| io::Error::other("invalid /proc stat"))?;
            let pgid = fields
                .nth(1)
                .and_then(|f| std::str::from_utf8(f).ok()?.parse::<i32>().ok())
                .ok_or_else(|| io::Error::other("missing /proc process group"))?;
            if pgid == group && !matches!(state, b"Z" | b"X" | b"x") {
                return Ok(false);
            }
        }
        Ok(true)
    })
    .await?
}

pub(crate) fn signal(child: &Child, sig: i32) -> io::Result<()> {
    let pid = owned_pid(child)?;
    // ECHILD/예외 시 소유권을 입증할 수 없으므로 숫자 PGID에 신호를 보내지 않는다.
    leader_exited(child)?;
    // SAFETY: 관찰 전용. process_group(0)으로 생성된 리더 이외에는 그룹 신호 금지.
    if unsafe { libc::getpgid(pid) } != pid {
        return Err(io::Error::other(
            "owned child is not the expected group leader",
        ));
    }
    // SAFETY: 호출자가 대여 중인 미회수 리더가 PID를 점유하며 최초 PGID == PID이다.
    if unsafe { libc::kill(-pid, sig) } < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ESRCH) {
            return Err(e);
        }
    }
    Ok(())
}

async fn wait_quiet(child: &Child, duration: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + duration;
    loop {
        if tokio::time::timeout_at(deadline, group_quiet(child))
            .await
            .unwrap_or(Ok(false))?
        {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        sleep(Duration::from_millis(40)).await;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Finished,
    Graceful,
    Forced,
}

/// 회수는 호출자가 완료 결과를 확인한 뒤 수행한다. 실패/취소 시에도 소유권이 유지된다.
pub(crate) async fn terminate(child: &Child, grace: Duration) -> io::Result<Stop> {
    if tokio::time::timeout(Duration::from_millis(200), group_quiet(child))
        .await
        .unwrap_or(Ok(false))?
    {
        return Ok(Stop::Finished);
    }
    signal(child, libc::SIGTERM)?;
    if wait_quiet(child, grace).await? {
        return Ok(Stop::Graceful);
    }
    signal(child, libc::SIGKILL)?;
    if wait_quiet(child, Duration::from_secs(1)).await? {
        return Ok(Stop::Forced);
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "process group exit not confirmed",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refuses_unowned_or_already_reaped_group_identity() {
        let mut outsider = tokio::process::Command::new("sleep")
            .arg("5")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // 시그널 0은 존재 여부만 확인한다. 별도 그룹을 부여하지 않은 자식은 거부한다.
        assert!(signal(&outsider, 0).is_err());
        outsider.kill().await.unwrap();
        assert!(signal(&outsider, 0).is_err());
    }
}
