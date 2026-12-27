#!/usr/bin/env bash
# MyLord MCP 버전 올리기 도우미 (표준 3자리 SemVer: X.Y.Z)
#   scripts/bump-version.sh <X.Y.Z>
set -euo pipefail

die() { echo "오류: $*" >&2; exit 1; }

if [ $# -ne 1 ]; then
  die "사용법: scripts/bump-version.sh <X.Y.Z>"
fi

NEW_VER="$1"
[[ "$NEW_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "표준 3자리 SemVer(X.Y.Z) 형식이어야 합니다: $NEW_VER"

cd "$(dirname "$0")/.."
TODAY="$(TZ=Asia/Seoul date +%Y-%m-%d)"

# 1) Cargo.toml [package] version 교체
awk -v ver="$NEW_VER" '
  BEGIN { in_pkg = 0; done = 0 }
  /^\[package\]$/ { in_pkg = 1; print; next }
  /^\[/ { in_pkg = 0; print; next }
  in_pkg && !done && /^version = "/ {
    print "version = \"" ver "\""
    done = 1
    next
  }
  { print }
  END { if (!done) exit 2 }
' Cargo.toml > Cargo.toml.tmp || { rm -f Cargo.toml.tmp; die "Cargo.toml [package] version 을 찾지 못했습니다"; }
mv Cargo.toml.tmp Cargo.toml

# 2) Cargo.lock 갱신 (오프라인)
cargo update -p mylord-mcp --offline

# 3) README.md 문서 기준 줄 및 tar/cd 예시 갱신
sed -i -E \
  -e "s/(문서 기준:\*\* MyLord MCP v)[0-9]+\.[0-9]+\.[0-9]+( \/ )[0-9]{4}-[0-9]{2}-[0-9]{2}/\1${NEW_VER}\2${TODAY}/" \
  -e "s/mylord-mcp-v[0-9]+\.[0-9]+\.[0-9]+/mylord-mcp-v${NEW_VER}/g" \
  README.md

# 4) 갱신 결과 자가 검증 (무음 통과 방지)
LOCK_VER="$(awk '
  /^\[\[package\]\]$/ { is_self = 0; next }
  /^name = "mylord-mcp"$/ { is_self = 1; next }
  is_self && /^version = "/ {
    sub(/^version = "/, ""); sub(/".*$/, ""); print; exit
  }
' Cargo.lock)"
[ "$LOCK_VER" = "$NEW_VER" ] || die "Cargo.lock 갱신 확인 실패 (기대=${NEW_VER}, 실제=${LOCK_VER})"

awk -v ver="MyLord MCP v${NEW_VER} / ${TODAY}" \
  'index($0, "문서 기준") && index($0, ver) { found=1; exit } END { exit !found }' README.md \
  || die "README.md 문서 기준 줄 치환 실패 (기대: '${NEW_VER} / ${TODAY}')"

echo "버전을 ${NEW_VER} (${TODAY} KST) 으로 갱신했습니다 (Cargo.toml, Cargo.lock, README.md)."
