#!/usr/bin/env bash
# MyLord MCP 설치: 빌드 → ~/.local/bin 설치 → systemd 사용자 유닛 등록 (자동 시작은 하지 않음)
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo 가 없습니다. 먼저 설치하세요:  sudo pacman -S --needed rust" >&2
  exit 1
fi

echo "==> 빌드 (release)"
# Cargo가 선택한 실제 실행 파일만 빈 디렉터리에 받는다. 설정/환경의 target-dir,
# build.target, 과거 target/release 파일 유무에 의존하지 않는다.
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT
cargo install --path . --locked --bin mylord-mcp --root "$STAGE" --no-track
VERSION="$("$STAGE/bin/mylord-mcp" version)"

echo "==> 설치"
install -Dm755 "$STAGE/bin/mylord-mcp" "$HOME/.local/bin/mylord-mcp"
install -Dm644 packaging/mylord-mcp.service "$HOME/.config/systemd/user/mylord-mcp.service"

if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  systemctl --user daemon-reload
else
  echo "참고: systemctl --user 를 사용할 수 없어 서비스 리로드를 건너뜁니다 (포그라운드 실행: mylord-mcp start --fg)"
fi
echo "    $VERSION"

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "참고: ~/.local/bin 이 PATH 에 없습니다. fish:  fish_add_path ~/.local/bin" ;;
esac
command -v cloudflared >/dev/null 2>&1 || echo "참고: cloudflared 가 없습니다(tunnel 모드용):  sudo pacman -S cloudflared"

# 이미 실행 중인 서비스는 이전 바이너리로 계속 동작하므로 업그레이드 시 재시작이 필요하다
if command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet mylord-mcp 2>/dev/null; then
  cat <<UPG

[!] mylord-mcp 서비스가 실행 중입니다. 새 버전을 적용하려면 재시작하세요 (이 연결은 잠시 끊깁니다):
      mylord-mcp restart
UPG
fi

cat <<MSG

설치 완료. 다음 순서로 진행하세요:
  1) mylord-mcp token                       # 인증 토큰 확인 (첫 실행 시 설정 파일 자동 생성)
  2) \$EDITOR "\$(mylord-mcp config-path)"   # mode / workspace / read_only 등 확인
  3) mylord-mcp start                       # 서비스 시작 → 실시간 로그 (Ctrl+C: 로그와 서버 함께 종료)
     (백그라운드 유지 실행: mylord-mcp start --no-follow)
     (자동 실행까지 켜려면: mylord-mcp start --enable)
  4) mylord-mcp logs --commands -f          # 단일 명령 감사 로그만 실시간 확인
  5) mylord-mcp stop                        # 종료 (--disable: 자동 실행 해제까지)
  6) mylord-mcp doctor                      # 설치·설정·실행 환경 점검 (문제가 있으면 종료 코드 1)
MSG
