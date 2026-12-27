use std::path::Path;
use std::process::Command;

fn git_output(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn emit_git_rerun_hints() {
    for rel in [".git/HEAD", ".git/index", ".git/packed-refs"] {
        if Path::new(rel).exists() {
            println!("cargo:rerun-if-changed={rel}");
        }
    }
    if let Ok(head) = std::fs::read_to_string(".git/HEAD")
        && let Some(ref_path) = head.trim().strip_prefix("ref: ")
    {
        let full = format!(".git/{ref_path}");
        if Path::new(&full).exists() {
            println!("cargo:rerun-if-changed={full}");
        }
    }
}

// 소스 아카이브를 다른 저장소 안에 풀어도 그 상위 저장소의 커밋은 사용하지 않는다.
fn is_crate_checkout() -> bool {
    if !Path::new(".git").exists() {
        return false;
    }
    let Some(top) = git_output(&["rev-parse", "--show-toplevel"]) else {
        return false;
    };
    matches!(
        (Path::new(".").canonicalize(), Path::new(&top).canonicalize()),
        (Ok(crate_root), Ok(repo_root)) if crate_root == repo_root
    )
}

fn build_commit() -> String {
    let Some(short) = git_output(&["rev-parse", "--short=7", "HEAD"]) else {
        return "unknown".to_string();
    };
    let dirty = git_output(&["status", "--porcelain"]).is_some();
    if dirty {
        format!("{short}-dirty")
    } else {
        short
    }
}

fn build_date() -> String {
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        let trimmed = epoch.trim();
        if !trimmed.is_empty()
            && let Some(out) = Command::new("date")
                .env("TZ", "Asia/Seoul")
                .args(["-d", &format!("@{trimmed}"), "+%Y-%m-%d"])
                .output()
                .ok()
                .filter(|o| o.status.success())
            && let Ok(s) = String::from_utf8(out.stdout)
        {
            let d = s.trim();
            if !d.is_empty() {
                return d.to_string();
            }
        }
    }
    Command::new("date")
        .env("TZ", "Asia/Seoul")
        .args(["+%Y-%m-%d"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let commit = if is_crate_checkout() {
        emit_git_rerun_hints();
        build_commit()
    } else {
        "unknown".to_owned()
    };
    println!("cargo:rustc-env=MYLORD_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=MYLORD_BUILD_DATE={}", build_date());
}
