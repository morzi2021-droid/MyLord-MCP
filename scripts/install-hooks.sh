#!/usr/bin/env bash
# MyLord MCP pre-commit 훅 설치기 (선택 설치).
# 코드/빌드/스크립트/패키징 변경이 staged 된 커밋에서만 버전 업데이트와 3중 일치를 검사한다.
# 문서(*.md 등)만 수정한 커밋은 그대로 통과한다.
set -euo pipefail

cd "$(dirname "$0")/.."
[ -d .git ] || { echo "오류: .git 디렉터리가 없습니다 (먼저 git 저장소에서 실행하세요)" >&2; exit 1; }

HOOK=".git/hooks/pre-commit"
if git config --get core.hooksPath >/dev/null; then
  echo "오류: core.hooksPath가 설정되어 있습니다. 기존 훅 구성을 유지합니다." >&2
  exit 1
fi
mkdir -p .git/hooks
TEMP_HOOK="$(mktemp -- .git/hooks/.mylord-pre-commit.XXXXXXXX)"
trap 'rm -f -- "$TEMP_HOOK"' EXIT
cat > "$TEMP_HOOK" <<'HOOK_EOF'
#!/usr/bin/env bash
set -euo pipefail

if [ "${MYLORD_SKIP_VERSION_CHECK:-0}" = "1" ]; then
  exit 0
fi

STAGED="$(git diff --cached --name-only)"
[ -n "$STAGED" ] || exit 0

NEEDS_BUMP=0
while IFS= read -r f; do
  case "$f" in
    src/*|Cargo.toml|Cargo.lock|build.rs|install.sh|packaging/*|scripts/*)
      NEEDS_BUMP=1
      break
      ;;
  esac
done <<< "$STAGED"

if [ "$NEEDS_BUMP" = "0" ]; then
  exit 0
fi

extract_cargo_ver() {
  awk '
    /^\[package\]$/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0; next }
    in_pkg && !found && /^version = "/ {
      sub(/^version = "/, ""); sub(/".*$/, ""); print; found = 1
    }
  '
}

extract_lock_ver() {
  awk '
    /^\[\[package\]\]$/ { is_self = 0; next }
    /^name = "mylord-mcp"$/ { is_self = 1; next }
    is_self && !found && /^version = "/ {
      sub(/^version = "/, ""); sub(/".*$/, ""); print; found = 1
    }
  '
}

# 스테이징된 인덱스 내용(:경로) 기준으로 검증한다 (워킹 트리 파일만 바뀐 상태를 통과시키지 않음).
CUR_VER="$(git show :Cargo.toml 2>/dev/null | extract_cargo_ver)"
[ -n "$CUR_VER" ] || { echo "오류: 스테이징된 Cargo.toml 버전을 읽지 못했습니다" >&2; exit 1; }

if git rev-parse --verify HEAD >/dev/null 2>&1; then
  HEAD_VER="$(git show HEAD:Cargo.toml 2>/dev/null | extract_cargo_ver)"
  if [ -n "$HEAD_VER" ] && [ "$CUR_VER" = "$HEAD_VER" ]; then
    echo "오류: 코드/스크립트 변경 시 버전을 올려야 합니다 (현재=$CUR_VER, HEAD=$HEAD_VER)." >&2
    echo "      예: scripts/bump-version.sh <X.Y.Z>  (예외: MYLORD_SKIP_VERSION_CHECK=1)" >&2
    exit 1
  fi
fi

LOCK_VER="$(git show :Cargo.lock 2>/dev/null | extract_lock_ver)"
if [ "$LOCK_VER" != "$CUR_VER" ]; then
  echo "오류: 스테이징된 Cargo.toml($CUR_VER) 과 Cargo.lock($LOCK_VER) 버전이 다릅니다. (cargo update -p mylord-mcp --offline 후 스테이징)" >&2
  exit 1
fi

if ! git show :README.md 2>/dev/null | awk -v ver="MyLord MCP v${CUR_VER}" 'index($0, "문서 기준") && index($0, ver) { found=1 } END { exit !found }'; then
  echo "오류: 스테이징된 README.md 문서 기준 줄에 MyLord MCP v${CUR_VER} 표기가 없습니다." >&2
  exit 1
fi
HOOK_EOF

chmod 755 "$TEMP_HOOK"
if ln -T -- "$TEMP_HOOK" "$HOOK" 2>/dev/null; then
  echo "pre-commit 훅을 설치했습니다: $HOOK"
elif [[ -f "$HOOK" && ! -L "$HOOK" && -x "$HOOK" ]] && cmp -s -- "$TEMP_HOOK" "$HOOK"; then
  echo "동일한 pre-commit 훅이 이미 설치되어 있습니다: $HOOK"
elif [[ -e "$HOOK" || -L "$HOOK" ]]; then
  echo "오류: 기존 훅을 변경하지 않았습니다: $HOOK. 필요한 검사를 직접 병합하세요." >&2
  exit 1
else
  echo "오류: pre-commit 훅을 설치할 수 없습니다: $HOOK" >&2
  exit 1
fi
