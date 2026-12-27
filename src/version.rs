//! 빌드 시점 버전/커밋/날짜 단일 진실 원천(SSOT).

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_COMMIT: &str = env!("MYLORD_BUILD_COMMIT");
pub const BUILD_DATE: &str = env!("MYLORD_BUILD_DATE");

/// 예: "0.4.0 (a1b2c3d, 2026-12-15)" — 커밋/날짜가 모두 "unknown"이면 "0.4.0".
pub fn version_full() -> String {
    label(VERSION, BUILD_COMMIT, BUILD_DATE)
}

/// `version_full` 규칙. 실행 중 서버의 값을 표시할 때도 쓴다(빈 값은 "unknown" 취급).
pub fn label(ver: &str, commit: &str, date: &str) -> String {
    let known = |s: &&str| !s.is_empty() && *s != "unknown";
    let parts: Vec<&str> = [commit, date].into_iter().filter(known).collect();
    if parts.is_empty() {
        ver.to_string()
    } else {
        format!("{ver} ({})", parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_matches_cargo_pkg_version_and_semver() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3, "표준 3자리 SemVer 여야 함: {VERSION}");
        for p in parts {
            assert!(
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()),
                "잘못된 SemVer 구성 요소: {p} in {VERSION}"
            );
        }
        assert!(version_full().starts_with(VERSION));
    }

    #[test]
    fn readme_header_matches_version() {
        let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))
            .expect("README.md 읽기 실패");
        let expected = format!("MyLord MCP v{VERSION}");
        assert!(
            readme
                .lines()
                .any(|l| l.contains("문서 기준") && l.contains(&expected)),
            "README.md 문서 기준 줄에 '{expected}' 가 없습니다"
        );
        let re = regex::Regex::new(r"mylord-mcp-v\d+\.\d+\.\d+").unwrap();
        let expected_pkg = format!("mylord-mcp-v{VERSION}");
        let matches: Vec<&str> = re.find_iter(&readme).map(|m| m.as_str()).collect();
        assert!(
            !matches.is_empty(),
            "README.md에 '{expected_pkg}' 패키지 참조가 없습니다"
        );
        for m in matches {
            assert_eq!(
                m, expected_pkg,
                "README.md에 구버전 패키지 참조가 남아 있습니다: {m} (기대: {expected_pkg})"
            );
        }
    }
}
