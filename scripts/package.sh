#!/usr/bin/env bash
# MyLord MCP 배포용 압축파일 생성 — 빌드·실행에 꼭 필요한 파일만 담는다.
#
#   scripts/package.sh [출력폴더] [--verify]
#
# 결과: <출력폴더>/mylord-mcp-vX.Y.Z.tar.gz   (기본 출력폴더: 이 폴더의 상위 폴더)
#   - 버전은 Cargo.toml 의 [package].version 을 단일 진실 원천으로 읽습니다.
#   - Cargo.toml / Cargo.lock / README.md 3중 버전 일치를 검증합니다.
#   - 포함: Cargo.toml, Cargo.lock, build.rs, README.md, CHANGELOG.md, LICENSE, install.sh, src/, scripts/, packaging/, tests/
#   - 제외: .git, target/, build/, *.bak, *.tmp, *.swp 등
#   --verify: 만든 압축파일을 임시 폴더에 풀어 release 빌드가 되고 버전 접두어가 맞는지 확인합니다.
set -euo pipefail

die() { echo "오류: $*" >&2; exit 1; }

cd "$(dirname "$0")/.."
ROOT="$(pwd)"

OUT_DIR=""
VERIFY=0
for a in "$@"; do
  case "$a" in
    --verify) VERIFY=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    -*) die "알 수 없는 옵션: $a" ;;
    *) OUT_DIR="$a" ;;
  esac
done
OUT_DIR="${OUT_DIR:-$(dirname "$ROOT")}"
[ -d "$OUT_DIR" ] || die "출력 폴더가 없습니다: $OUT_DIR"
OUT_DIR="$(cd -- "$OUT_DIR" && pwd -P)"

VER="$(awk '
  /^\[package\]$/ { in_pkg = 1; next }
  /^\[/ { in_pkg = 0; next }
  in_pkg && /^version = "/ {
    sub(/^version = "/, ""); sub(/".*$/, ""); print; exit
  }
' Cargo.toml)"
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Cargo.toml 버전이 표준 3자리 SemVer 가 아닙니다: '$VER'"

LOCK_VER="$(awk '
  /^\[\[package\]\]$/ { is_self = 0; next }
  /^name = "mylord-mcp"$/ { is_self = 1; next }
  is_self && /^version = "/ {
    sub(/^version = "/, ""); sub(/".*$/, ""); print; exit
  }
' Cargo.lock)"
[ "$LOCK_VER" = "$VER" ] || die "Cargo.toml($VER) 과 Cargo.lock($LOCK_VER) 버전이 맞지 않습니다"

awk -v ver="MyLord MCP v$VER" 'index($0, "문서 기준") && index($0, ver) { found=1; exit } END { exit !found }' README.md || die "README.md 문서 기준 줄에 v$VER 표기가 없습니다"

NAME="mylord-mcp-v$VER"
ARCHIVE="$OUT_DIR/$NAME.tar.gz"
[[ ! -e "$ARCHIVE" && ! -L "$ARCHIVE" ]] || die "이미 있습니다: $ARCHIVE (덮어쓰지 않습니다. 지우거나 다른 폴더를 지정하세요)"

FILES=(Cargo.toml Cargo.lock build.rs README.md CHANGELOG.md LICENSE install.sh src scripts packaging tests)
for f in "${FILES[@]}"; do [ -e "$f" ] || die "필수 파일이 없습니다: $f"; done

STAGE="$(mktemp -d)"
PUBLISH_DIR=""
cleanup() {
  rm -rf -- "$STAGE"
  if [[ -n "$PUBLISH_DIR" ]]; then rm -rf -- "$PUBLISH_DIR"; fi
}
trap cleanup EXIT
mkdir "$STAGE/$NAME"
for f in "${FILES[@]}"; do cp -a "$f" "$STAGE/$NAME/"; done
# 검증을 모두 마치기 전에는 최종 파일명으로 보이지 않게 한다.
PUBLISH_DIR="$(mktemp -d -- "$OUT_DIR/.mylord-package.XXXXXXXX")"
CANDIDATE="$PUBLISH_DIR/$NAME.tar.gz"
tar --owner=0 --group=0 --numeric-owner -C "$STAGE" -czf "$CANDIDATE" "$NAME"

# 구조 및 오염 검사 (파이프 조기 종료 SIGPIPE 방지 위해 목록을 1회만 수집)
LISTING="$(tar -tzf "$CANDIDATE")"
for required in CHANGELOG.md LICENSE tests/instance.rs; do
  grep -Fxq "$NAME/$required" <<< "$LISTING" || die "압축에 필수 파일이 없습니다: $required"
done
if grep -qv "^$NAME/" <<< "$LISTING"; then die "압축 구조 오류: $NAME/ 밖의 항목이 있습니다"; fi
if grep -qE "(^|/)(\.git|target|build)/|\.bak$|\.tmp$|\.swp$" <<< "$LISTING"; then die "압축에 불필요한 항목이 섞였습니다"; fi

if [ "$VERIFY" = 1 ]; then
  command -v cargo >/dev/null 2>&1 || die "--verify 에는 cargo 가 필요합니다"
  echo "==> 검증: 압축 해제 후 release 빌드"
  CHECK="$STAGE/verify"
  mkdir "$CHECK"
  tar -xzf "$CANDIDATE" -C "$CHECK"
  [ -d "$CHECK/$NAME" ] || die "압축을 풀어도 $NAME/ 폴더가 생기지 않습니다"
  (cd "$CHECK/$NAME" && CARGO_TARGET_DIR="$CHECK/target" cargo build --release --locked)
  GOT="$("$CHECK/target/release/mylord-mcp" version)"
  case "$GOT" in
    "mylord-mcp $VER"|"mylord-mcp $VER "*) ;;
    *) die "버전 불일치: 기대 접두어 'mylord-mcp $VER', 실제 '$GOT'" ;;
  esac
  echo "검증 통과: $GOT"
fi

# 같은 파일시스템의 하드 링크로 원자적 게시. 검증 중 같은 이름이 생겨도 덮어쓰지 않는다.
ln -T -- "$CANDIDATE" "$ARCHIVE" || die "게시 실패 (기존 파일은 덮어쓰지 않습니다): $ARCHIVE"
echo "만들었습니다: $ARCHIVE ($(du -h "$ARCHIVE" | cut -f1), 파일 $(grep -vc '/$' <<< "$LISTING")개)"
