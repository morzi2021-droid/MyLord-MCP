//! 공용 유틸리티: 실행 파일 탐색, 원자적 파일 쓰기, 테스트용 RAII TempDir.

use std::ffi::{CString, OsStr};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 신뢰한 상위 디렉터리 FD 기준으로 단일 자식만 연다. 기존 링크는 따라가지 않는다.
pub(crate) fn runtime_child_dir(
    parent: &std::fs::File,
    name: &OsStr,
    create: bool,
    secure: bool,
) -> std::io::Result<std::fs::File> {
    use std::io::{Error, ErrorKind};
    if Path::new(name).file_name() != Some(name) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "invalid directory component",
        ));
    }
    let name = CString::new(name.as_bytes())?;
    let fd = parent.as_raw_fd();
    if create {
        // SAFETY: fd는 살아 있는 디렉터리이며 name은 단일 NUL 종료 구성요소이다.
        if unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) } < 0 {
            let err = Error::last_os_error();
            if err.kind() != ErrorKind::AlreadyExists {
                return Err(err);
            }
        }
    }
    // SAFETY: 위와 같은 fd와 이름으로 실제 디렉터리만 연다.
    let child = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if child < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: 성공한 openat의 새 FD 소유권을 정확히 한 번 이전한다.
    let child = unsafe { std::fs::File::from_raw_fd(child) };
    if secure {
        child.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(child)
}

/// 런타임 경로 안의 직속 하위 폴더만 0700으로 준비한다. 임의 상위 폴더를 만들지 않는다.
pub(crate) fn private_leaf_dir(dir: &Path, create: bool) -> std::io::Result<()> {
    let parent = dir.parent().unwrap_or(Path::new("."));
    let name = dir.file_name().ok_or(std::io::ErrorKind::InvalidInput)?;
    let parent = std::fs::File::open(parent)?;
    runtime_child_dir(&parent, name, create, true).map(drop)
}

/// 일반 파일이며 현재 사용자가 실행 권한(`X_OK`)을 갖고 있는지 확인한다.
pub fn is_executable_file(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    CString::new(p.as_os_str().as_bytes())
        // SAFETY: c 는 NUL 로 끝나는 유효한 C 문자열이다.
        .map(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0)
        .unwrap_or(false)
}

/// 현재 Linux 부팅 식별자(`/proc/sys/kernel/random/boot_id`)를 trim해 반환한다.
pub fn current_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 현재 사용자 소유이며 좀비(`Z`)가 아닌 살아 있는 프로세스인지 확인한다.
/// `expected_comm`이 지정되면 `/proc/{pid}/comm` 이름까지 검증한다.
pub fn is_pid_alive(pid: u32, expected_comm: Option<&str>) -> bool {
    if pid == 0 {
        return false;
    }
    let p = PathBuf::from(format!("/proc/{pid}"));
    let Ok(meta) = std::fs::metadata(&p) else {
        return false;
    };
    // SAFETY: getuid() 는 항상 안전하다.
    let my_uid = unsafe { libc::getuid() };
    if meta.uid() != my_uid {
        return false;
    }
    let is_zombie = std::fs::read_to_string(p.join("status"))
        .map(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("State:"))
                .map(|v| v.trim_start().starts_with('Z'))
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if is_zombie {
        return false;
    }
    match expected_comm {
        Some(name) => std::fs::read_to_string(p.join("comm"))
            .map(|c| c.trim() == name)
            .unwrap_or(false),
        None => true,
    }
}

/// 실행 파일을 찾는다. `~/`, 절대/상대 경로는 직접 검사하고, 그렇지 않으면 `PATH`를 탐색한다.
pub fn find_executable(name: &str) -> Option<PathBuf> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.contains('/') {
        let p = crate::config::expand_tilde(trimmed);
        return is_executable_file(&p).then_some(p);
    }
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|d| d.join(trimmed))
        .find(|p| is_executable_file(p))
}

/// 같은 디렉터리 임시 파일(0600) → sync → 권한 적용(고정 또는 기존 보존) → rename → 부모 디렉터리 sync.
/// 실패 시 임시 파일을 정리한다.
fn atomic_write_with_mode(
    file_path: &Path,
    contents: &[u8],
    fixed_mode: Option<u32>,
) -> Result<(), String> {
    let parent = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = file_path
        .file_name()
        .ok_or_else(|| "target path has no file name".to_string())?;
    let old_permissions = if fixed_mode.is_none() {
        std::fs::metadata(file_path).ok().map(|m| m.permissions())
    } else {
        None
    };
    // 비밀 파일/기존 파일 덮어쓰기는 임시 단계부터 0600을 유지하고,
    // 일반 신규 파일은 0644 (world-writable 방지 + 프로세스 umask 반영)를 사용한다.
    let create_mode = if fixed_mode.is_some() || old_permissions.is_some() {
        0o600
    } else {
        0o644
    };

    let mut tmp = None;
    let mut file = None;
    for _ in 0..32 {
        let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let cand = parent.join(format!(
            ".{}.mylord-{}-{id}.tmp",
            name.to_string_lossy(),
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(create_mode)
            .open(&cand)
        {
            Ok(f) => {
                tmp = Some(cand);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create temporary file: {e}")),
        }
    }
    let (Some(tmp), Some(mut file)) = (tmp, file) else {
        return Err("cannot allocate unique temporary file".into());
    };

    let result = (|| -> Result<(), String> {
        file.write_all(contents)
            .map_err(|e| format!("temporary write failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("temporary file sync failed: {e}"))?;
        drop(file);

        if let Some(mode) = fixed_mode {
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
                .map_err(|e| format!("cannot set file permissions: {e}"))?;
        } else if let Some(permissions) = old_permissions {
            std::fs::set_permissions(&tmp, permissions)
                .map_err(|e| format!("cannot preserve file permissions: {e}"))?;
        }
        std::fs::rename(&tmp, file_path).map_err(|e| format!("atomic replacement failed: {e}"))?;
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// 기존 파일 권한을 보존하며 원자적으로 파일을 교체한다.
pub fn atomic_write(file_path: &Path, contents: &[u8]) -> Result<(), String> {
    atomic_write_with_mode(file_path, contents, None)
}

/// rename 이전 임시 파일 단계부터 0600 권한을 적용하여 TOCTOU 없이 원자적으로 쓴다.
pub fn atomic_write_private(file_path: &Path, contents: &[u8]) -> Result<(), String> {
    atomic_write_with_mode(file_path, contents, Some(0o600))
}

/// 테스트 종료 시 임시 디렉터리를 자동 삭제한다.
#[cfg(test)]
pub struct TempDir(PathBuf);

#[cfg(test)]
impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("temp dir creation failed");
        let canon = path.canonicalize().unwrap_or(path);
        Self(canon)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_executable_checks_exec_bit() {
        let dir = TempDir::new("mylord-util-exec");
        let non_exec = dir.join("plain.sh");
        std::fs::write(&non_exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(find_executable(&non_exec.to_string_lossy()).is_none());

        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(find_executable(&non_exec.to_string_lossy()), Some(non_exec));
        assert!(find_executable("sh").is_some());
        assert!(find_executable("definitely-not-a-real-command-xyz").is_none());
    }

    #[test]
    fn atomic_write_replaces_contents_and_preserves_permissions() {
        let dir = TempDir::new("mylord-util-atomic");
        let file = dir.join("config.txt");
        std::fs::write(&file, b"old contents").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();

        atomic_write(&file, b"new complete contents").unwrap();

        assert_eq!(std::fs::read(&file).unwrap(), b"new complete contents");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(
            !std::fs::read_dir(dir.path()).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
    }

    #[test]
    fn atomic_write_private_enforces_0600_over_existing_0644_file() {
        let dir = TempDir::new("mylord-util-atomic-priv");
        let file = dir.join("secret.txt");
        std::fs::write(&file, b"old").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write_private(&file, b"new-secret").unwrap();

        assert_eq!(std::fs::read(&file).unwrap(), b"new-secret");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn atomic_write_new_file_respects_umask_not_hardcoded_0600() {
        let dir = TempDir::new("mylord-util-atomic-umask");
        let ref_file = dir.join("ref.txt");
        let atomic_file = dir.join("new.txt");

        std::fs::write(&ref_file, b"hello").unwrap();
        atomic_write(&atomic_file, b"hello").unwrap();

        let ref_mode = std::fs::metadata(&ref_file).unwrap().permissions().mode() & 0o777;
        let atomic_mode = std::fs::metadata(&atomic_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(atomic_mode, ref_mode & 0o644);
    }
}
