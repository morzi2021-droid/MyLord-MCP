//! 경량 시스템/하드웨어 프로브 (추가 크레이트 없이 /proc 과 libc::statvfs 만 사용).
//! Linux 시스템의 CPU·메모리·스왑·파일시스템 정보를 수집한다.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct SysSnapshot {
    pub cpu_model: String,
    pub cpu_threads: usize,
    pub load_avg: String,
    pub mem_total_mb: u64,
    pub mem_avail_mb: u64,
    pub swap_total_mb: u64,
    pub swap_free_mb: u64,
    pub has_zram: bool,
    pub disk_fs: String,
    pub disk_avail_bytes: u64,
    pub disk_total_bytes: u64,
    pub pkg_tools: Vec<&'static str>,
}

impl SysSnapshot {
    pub fn collect(path: &Path) -> Self {
        let (cpu_model, cpu_threads) = read_cpu_info();
        let load_avg = read_load_avg();

        let mem_raw = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let mem_total_mb = parse_meminfo_kb(&mem_raw, "MemTotal") / 1024;
        let mem_avail_mb = parse_meminfo_kb(&mem_raw, "MemAvailable") / 1024;
        let swap_total_mb = parse_meminfo_kb(&mem_raw, "SwapTotal") / 1024;
        let swap_free_mb = parse_meminfo_kb(&mem_raw, "SwapFree") / 1024;

        let swaps_raw = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
        let has_zram = detect_zram_from_swaps(&swaps_raw);

        let probe_path = if path.exists() { path } else { Path::new("/") };
        let disk_fs = detect_fs_type(probe_path);
        let (disk_avail_bytes, disk_total_bytes) = disk_usage(probe_path).unwrap_or((0, 0));

        let pkg_tools = ["pacman", "paru", "yay", "btrfs", "flatpak"]
            .into_iter()
            .filter(|name| crate::util::find_executable(name).is_some())
            .collect();

        Self {
            cpu_model,
            cpu_threads,
            load_avg,
            mem_total_mb,
            mem_avail_mb,
            swap_total_mb,
            swap_free_mb,
            has_zram,
            disk_fs,
            disk_avail_bytes,
            disk_total_bytes,
            pkg_tools,
        }
    }

    pub fn format_compact_line(&self) -> String {
        let swap_kind = if self.has_zram { "zram" } else { "swap" };
        let fs = if self.disk_fs.is_empty() {
            "disk"
        } else {
            self.disk_fs.as_str()
        };
        let avail_gb = self.disk_avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let total_gb = self.disk_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        format!(
            "hw: {} ({}t, load {}) | ram {}/{}MiB free | {swap_kind} {}/{}MiB free | {fs} {avail_gb:.1}/{total_gb:.1}GiB free | pkg: {}",
            self.cpu_model,
            self.cpu_threads,
            self.load_avg,
            self.mem_avail_mb,
            self.mem_total_mb,
            self.swap_free_mb,
            self.swap_total_mb,
            if self.pkg_tools.is_empty() {
                "none".to_string()
            } else {
                self.pkg_tools.join(",")
            }
        )
    }
}

fn parse_cpu_info(raw: &str) -> (String, usize) {
    let mut model = String::new();
    let mut arm_model = String::new();
    let mut hardware = String::new();
    let mut count = 0usize;
    for line in raw.lines() {
        if line.starts_with("processor") {
            count += 1;
        } else if model.is_empty()
            && let Some(rest) = line.strip_prefix("model name")
            && let Some((_, val)) = rest.split_once(':')
        {
            model = val.trim().to_string();
        } else if arm_model.is_empty()
            && line.starts_with("Model")
            && let Some((_, val)) = line.split_once(':')
        {
            arm_model = val.trim().to_string();
        } else if hardware.is_empty()
            && line.starts_with("Hardware")
            && let Some((_, val)) = line.split_once(':')
        {
            hardware = val.trim().to_string();
        }
    }
    if count == 0 {
        count = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
    }
    let resolved = if !model.is_empty() {
        model
    } else if !arm_model.is_empty() {
        arm_model
    } else if !hardware.is_empty() {
        hardware
    } else {
        "unknown".into()
    };
    (resolved, count)
}

fn read_cpu_info() -> (String, usize) {
    let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") else {
        let n = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        return ("unknown".into(), n);
    };
    parse_cpu_info(&raw)
}

fn read_load_avg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "?".into())
}

fn parse_meminfo_kb(raw: &str, key: &str) -> u64 {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key)
            && let Some(val_part) = rest.strip_prefix(':')
        {
            return val_part
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn detect_zram_from_swaps(raw: &str) -> bool {
    raw.lines().skip(1).any(|line| line.contains("zram"))
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn detect_fs_type(path: &Path) -> String {
    let target = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let Ok(raw) = std::fs::read_to_string("/proc/mounts") else {
        return String::new();
    };
    let mut best_len = 0usize;
    let mut best_fs = String::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(_dev) = parts.next() else { continue };
        let Some(mp_raw) = parts.next() else { continue };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        if fs_type == "rootfs" {
            continue;
        }
        let mp = unescape_mount_path(mp_raw);
        if target.starts_with(Path::new(&mp)) && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = fs_type.to_string();
        }
    }
    best_fs
}

#[allow(clippy::unnecessary_cast)]
fn disk_usage(path: &Path) -> Option<(u64, u64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: libc::statvfs 는 포인터만 채우는 C 구조체다.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: c_path 는 NUL 종료 문자열이며 st 는 유효한 출력 버퍼다.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    Some((avail, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_and_zram_swaps() {
        let mem = "MemTotal:        5980160 kB\nMemAvailable:    3100000 kB\nSwapTotal:       5980160 kB\nSwapFree:        5980160 kB\n";
        assert_eq!(parse_meminfo_kb(mem, "MemTotal"), 5_980_160);
        assert_eq!(parse_meminfo_kb(mem, "MemAvailable"), 3_100_000);
        assert_eq!(parse_meminfo_kb(mem, "MissingKey"), 0);

        let swaps = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/zram0                              partition\t5980156\t\t0\t\t100\n";
        assert!(detect_zram_from_swaps(swaps));
        assert!(!detect_zram_from_swaps("Filename\tType\n"));
    }

    #[test]
    fn parses_arm_cpu_fallback_and_mount_unescape() {
        let arm = "processor\t: 0\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B\n";
        assert_eq!(parse_cpu_info(arm), ("Raspberry Pi 4 Model B".into(), 1));
        assert_eq!(
            unescape_mount_path("/mnt/a\\040b\\011c\\012d\\134e"),
            "/mnt/a b\tc\nd\\e"
        );
    }

    #[test]
    fn collects_live_linux_snapshot() {
        let snap = SysSnapshot::collect(Path::new("/"));
        assert!(snap.cpu_threads >= 1);
        assert!(snap.mem_total_mb > 0);
        assert!(snap.disk_total_bytes > 0);
        assert!(snap.format_compact_line().contains("hw:"));
    }
}
