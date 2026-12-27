#!/usr/bin/env bash
# 오프라인 설치/패키징 회귀 검사. 실제 HOME, 서비스 및 기존 훅은 사용하지 않는다.
set -euo pipefail
root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
if [[ -z "${RUSTUP_HOME:-}" ]] && command -v rustup >/dev/null; then
  RUSTUP_HOME="$(rustup show home)"; export RUSTUP_HOME
fi
export HOME="$tmp/home" CARGO_HOME="$tmp/cargo-home" CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$tmp/custom target" TMPDIR="$tmp/tmp" GIT_CONFIG_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE CARGO_BUILD_TARGET RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
mkdir -p "$HOME" "$TMPDIR" "$tmp/bin" "$tmp/out"
# 실제 systemctl 호출을 차단한다. 조회 외 작업이 있었으면 테스트도 실패한다.
cat > "$tmp/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  '--user show-environment'|'--user is-active --quiet mylord-mcp') exit 1 ;;
  *) touch "$HOME/unexpected-systemctl"; exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/systemctl"
export PATH="$tmp/bin:$PATH"
git init -q "$tmp/outer"
git -C "$tmp/outer" -c user.name=Test -c user.email=test@invalid -c core.hooksPath=/dev/null commit -qm "unrelated parent" --allow-empty
crate="$tmp/outer/source"
mkdir -p "$crate"/{src,scripts,tests,packaging,target/release}
cp -- "$root/install.sh" "$root/build.rs" "$crate"
cp -- "$root/scripts/"{package,install-hooks}.sh "$crate/scripts"
cd -- "$crate"
cat > Cargo.toml <<'EOF'
[package]
name = "mylord-mcp"
version = "0.0.1"
edition = "2024"
EOF
cat > src/main.rs <<'EOF'
fn main() { println!("mylord-mcp 0.0.1 {}", env!("MYLORD_BUILD_COMMIT")); }
EOF
cargo generate-lockfile --offline
touch tests/instance.rs packaging/mylord-mcp.service CHANGELOG.md
cp -- "$root/LICENSE" LICENSE
echo '문서 기준: MyLord MCP v0.0.1' > README.md
printf '#!/bin/sh\necho STALE\n' > target/release/mylord-mcp
chmod +x target/release/mylord-mcp

bash install.sh
[[ "$("$HOME/.local/bin/mylord-mcp" version)" == 'mylord-mcp 0.0.1 unknown' ]]
[[ ! -e "$HOME/unexpected-systemctl" ]]
echo 'PASS: custom Cargo target, no stale binary or unrelated parent commit'

# --verify 실패 시 게시되지 않고 다시 시도할 수 있어야 한다.
archive="$tmp/out/mylord-mcp-v0.0.1.tar.gz"
mkdir "$tmp/mock"
cat > "$tmp/mock/cargo" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ ! -e "$EXPECT_ABSENT" ]] || exit 96
touch "$MARKER"
if [[ "${RACE:-}" != yes ]]; then exit 13; fi
echo competing-publisher > "$EXPECT_ABSENT"
mkdir -p "$CARGO_TARGET_DIR/release"
printf '#!/bin/sh\necho mylord-mcp 0.0.1\n' > "$CARGO_TARGET_DIR/release/mylord-mcp"
chmod +x "$CARGO_TARGET_DIR/release/mylord-mcp"
EOF
chmod +x "$tmp/mock/cargo"
# 빌드가 실패해도 기존 설치본을 보존한다.
installed="$(sha256sum -- "$HOME/.local/bin/mylord-mcp")"
if PATH="$tmp/mock:$PATH" MARKER="$tmp/install-failed" EXPECT_ABSENT="$archive" bash install.sh; then exit 1; fi
[[ -f "$tmp/install-failed" && "$(sha256sum -- "$HOME/.local/bin/mylord-mcp")" == "$installed" ]]
echo 'PASS: failed build preserves installed binary'
export EXPECT_ABSENT="$archive" MARKER="$tmp/verify-reached"
if PATH="$tmp/mock:$PATH" bash scripts/package.sh "$tmp/out" --verify; then exit 1; fi
[[ -f "$MARKER" && -z "$(ls -A -- "$tmp/out")" ]]
mv -- tests/instance.rs "$tmp/instance.rs"
if bash scripts/package.sh "$tmp/out"; then exit 1; fi
[[ -z "$(ls -A -- "$tmp/out")" ]]
mv -- "$tmp/instance.rs" tests/instance.rs
mv -- LICENSE "$tmp/LICENSE"
if bash scripts/package.sh "$tmp/out"; then exit 1; fi
[[ -z "$(ls -A -- "$tmp/out")" ]]
mv -- "$tmp/LICENSE" LICENSE
bash scripts/package.sh "$tmp/out" --verify
tar -tzf "$archive" >/dev/null
[[ "$(tar -xOzf "$archive" mylord-mcp-v0.0.1/LICENSE)" == "$(cat LICENSE)" ]]
sum="$(sha256sum -- "$archive")"
if bash scripts/package.sh "$tmp/out"; then exit 1; fi
[[ "$(sha256sum -- "$archive")" == "$sum" ]]
# 모의 검증이 진행되는 사이 다른 게시자가 만들었던 파일도 그대로 보존한다.
mkdir "$tmp/race"
export EXPECT_ABSENT="$tmp/race/mylord-mcp-v0.0.1.tar.gz"
if PATH="$tmp/mock:$PATH" RACE=yes bash scripts/package.sh "$tmp/race" --verify; then exit 1; fi
[[ "$(cat "$EXPECT_ABSENT")" == competing-publisher ]]
[[ "$(ls -A -- "$tmp/race")" == "mylord-mcp-v0.0.1.tar.gz" ]]
echo 'PASS: package verification failure, retry, no early publication, no clobber'

git init -q .
git add Cargo.toml Cargo.lock build.rs src
git -c user.name=Test -c user.email=test@invalid -c core.hooksPath=/dev/null commit -qm fixture
head="$(git rev-parse --short=7 HEAD)"
# 다른 checkout 형태로 바뀌었으므로 새 빌드 캐시 사용.
CARGO_TARGET_DIR="$tmp/checkout target" bash install.sh
[[ "$("$HOME/.local/bin/mylord-mcp" version)" == "mylord-mcp 0.0.1 $head-dirty" ]]
echo 'PASS: real crate checkout retains its own commit'

hook=.git/hooks/pre-commit
echo original > "$hook"
chmod 640 "$hook"
if bash scripts/install-hooks.sh; then exit 1; fi
[[ "$(cat "$hook")" == original && "$(stat -c %a "$hook")" == 640 ]]
mv -- "$hook" "$tmp/custom-hook"
ln -s -- "$tmp/custom-hook" "$hook"
if bash scripts/install-hooks.sh; then exit 1; fi
[[ -L "$hook" && "$(cat "$tmp/custom-hook")" == original ]]
unlink "$hook"
bash scripts/install-hooks.sh
bash scripts/install-hooks.sh
[[ -x "$hook" && ! -L "$hook" ]]
echo 'PASS: existing regular/symlink hooks preserved, new installation idempotent'
