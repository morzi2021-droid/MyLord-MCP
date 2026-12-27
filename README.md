# 👑 MyLord MCP

**웹 AI와 Linux PC를 연결하는 가벼운 원격 MCP 서버입니다.**

[🌐 공식 홈페이지](https://morzi2021-droid.github.io/) · [📦 최신 릴리스](https://github.com/morzi2021-droid/MyLord-MCP/releases/latest) · [📋 변경 이력](./CHANGELOG.md)

파일과 터미널 명령을 지원하는 MCP(Model Context Protocol) 연결을 통해, 코드나 실행 결과를 매번 복사할 필요 없이 ChatGPT·Claude·Gemini 같은 원격 MCP 지원 클라이언트에서 작업할 수 있습니다.

> **문서 기준:** MyLord MCP v0.8.3 / 2026-12-27 (KST)<br>
> Linux용 · Rust 2024 edition · [변경 이력](./CHANGELOG.md)

## ✨ 무엇을 할 수 있나요?

- 🔍 **파일과 코드 탐색** — 프로젝트 파일 읽기, 검색, 코드 구조 탐색
- 🛠️ **개발 작업** — 파일 만들기·수정, 터미널 명령 실행, Git 확인과 커밋
- ⏱️ **백그라운드 Job** — 오래 걸리는 작업을 이어서 실행하고 로그 확인
- 🔐 **연결 권한** — 작업 폴더 제한, 읽기 전용 모드, OAuth 2.1 및 토큰 인증
- ⚡ **가벼운 실행 환경** — 별도의 Node.js/Python 런타임 없이 동작하는 Rust 실행 파일과 핵심 도구 12개

## 🚀 처음 사용하기

### 1. 📦 준비 및 설치

Linux에서 Rust `1.100` 이상, Git, Bash와 Rust 빌드에 필요한 시스템 개발 도구(예: Debian/Ubuntu의 `build-essential`, Arch Linux의 `base-devel`)가 필요합니다. Rust 버전은 `rustc --version`으로 확인할 수 있습니다. 설치가 필요하면 [Rust 공식 설치 안내](https://rust-lang.org/tools/install/)를 참고하세요.

GitHub 저장소의 **[Releases](https://github.com/morzi2021-droid/MyLord-MCP/releases)**에서 `mylord-mcp-v0.8.3.tar.gz` 소스 배포본을 내려받고 다음 명령을 실행합니다. 설치 중 소스를 컴파일하므로 시간이 걸릴 수 있으며, 처음 의존성을 내려받을 때 인터넷이 필요할 수 있습니다.

~~~bash
tar -xzf mylord-mcp-v0.8.3.tar.gz
cd mylord-mcp-v0.8.3
bash install.sh
mylord-mcp version
~~~

명령을 찾을 수 없다면 현재 셸에 아래 경로를 추가하세요.

~~~bash
export PATH="$HOME/.local/bin:$PATH"
~~~

fish 셸은 `fish_add_path ~/.local/bin`을 사용합니다.

### 2. 🔒 파일을 읽기만 허용하는 설정부터 시작하기

연결 전에 AI가 접근할 전용 폴더를 만들어 주세요.

~~~bash
mkdir -p "$HOME/mylord-workspace"
# 연습용 파일이 아직 없을 때만 만듭니다.
if [ ! -e "$HOME/mylord-workspace/hello.txt" ]; then
    printf 'Hello, MyLord MCP!\n' > "$HOME/mylord-workspace/hello.txt"
fi

mylord-mcp token
mylord-mcp config-path
~~~

`mylord-mcp token`은 최초 설정과 인증 토큰을 생성합니다. 표시된 토큰은 비밀번호처럼 보호하세요.

`mylord-mcp config-path`가 표시한 설정 파일(기본 `~/.config/mylord-mcp/config.toml`)을 텍스트 편집기로 열고 기존 항목의 값을 다음처럼 바꿉니다. 이미 있는 항목을 중복 추가하지 마세요.

~~~toml
mode = "local"
workspace = "~/mylord-workspace"
read_only = true
~~~

다른 설정은 그대로 두면 됩니다. 기본값은 홈 전체이므로 실제 프로젝트에 연결할 때도 필요한 폴더만 지정하는 것을 권장합니다.

### 3. ✅ PC 내부에서 먼저 실행 확인하기

~~~bash
mylord-mcp doctor
mylord-mcp start --fg
~~~

오류가 없다면 로컬 MCP 주소가 표시됩니다. 기본 주소는 `http://127.0.0.1:8780/mcp`입니다. 다른 터미널에서 다음 명령으로 확인하세요.

~~~bash
mylord-mcp status
mylord-mcp tools
~~~

이 단계에서는 터널 없이 PC 내부에서만 서버 실행을 확인합니다. `Ctrl+C`로 직접 실행한 서버를 종료할 수 있습니다.

### 4. 🌐 웹 AI에 연결하기

웹 AI에서 PC에 접근하려면 HTTPS 주소가 필요합니다. 로컬 테스트를 종료한 뒤 설정 파일에서 접속 방식을 선택합니다.

| 모드 | 용도 | 준비 |
|---|---|---|
| `local` | 같은 PC에서 테스트하거나 직접 리버스 프록시 구성 | 터널 불필요 |
| `tunnel` | 임시 HTTPS 주소로 웹 AI 연결 | [cloudflared 설치](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) |
| `tailscale` | 고정 HTTPS 주소로 웹 AI 연결 | [Tailscale Funnel 설정](https://tailscale.com/docs/features/tailscale-funnel) |

기본 모드는 `tunnel`이며 Quick Tunnel 주소는 재시작 때 바뀔 수 있습니다. Tailscale은 로그인과 사용 권한, MagicDNS·HTTPS 인증서·Funnel 허용이 필요합니다. Linux에서 필요하면 `sudo tailscale set --operator=$USER`로 운영 권한을 설정하세요. 두 터널 모드는 MCP 주소를 인터넷에 공개합니다. 터널 제공자의 정책과 네트워크 조건에 따라 연결이 제한될 수 있으며 사용이 끝나면 서버를 종료하세요.

1. 설정 파일에서 `mode`를 선택하고 `read_only = true`를 유지합니다.
2. `mylord-mcp doctor`로 점검한 뒤 `mylord-mcp start --fg`를 실행합니다.
3. 터미널에 표시된 HTTPS MCP 주소(`https://.../mcp`)를 원격 MCP 지원 AI의 커넥터 설정에 등록합니다. 지원 여부와 연결 방식은 클라이언트마다 다릅니다.
4. MyLord MCP OAuth 승인 화면이 열리면 `mylord-mcp token`으로 확인한 토큰을 입력하고 승인합니다. 토큰을 AI 대화창이나 공개 URL에 붙여 넣지 마세요.
5. 연결 후 AI에게 이렇게 요청해 보세요.

> hello.txt 파일의 내용만 읽어 줘. 파일을 수정하거나 명령을 실행하지 마.

읽기 연결이 성공했다면 필요한 경우에만 `read_only = false`로 변경하고 현재 방식으로 서버를 재시작하여 편집·실행 기능을 사용할 수 있습니다.

## 💻 주요 명령어

| 명령어 | 설명 |
|---|---|
| `mylord-mcp start --fg` | 현재 터미널에서 직접 실행 |
| `mylord-mcp start` | 등록된 사용자 서비스로 시작 후 로그 확인 |
| `mylord-mcp start --no-follow` | 사용자 서비스를 시작하고 터미널로 복귀 |
| `mylord-mcp stop` | 서버와 관리 중인 작업 종료 |
| `mylord-mcp restart` | 사용자 서비스 재시작 |
| `mylord-mcp status` | 실행 상태·버전·현재 주소 확인 |
| `mylord-mcp logs -c` | 도구 호출 감사 로그 확인 |
| `mylord-mcp doctor` | 설정·환경 점검 |
| `mylord-mcp tools` | 노출 도구 확인 |
| `mylord-mcp token --rotate` | 토큰 교체 및 기존 OAuth 연결 무효화 |

`logs -f` 또는 `logs -c -f`에서 `Ctrl+C`를 누르면 로그 보기만 종료합니다. `start`가 시작한 로그 보기 화면에서는 서버도 함께 종료됩니다. systemd 사용자 서비스가 없는 환경에서는 `--fg`로 실행하세요.

## 🧰 핵심 도구 12개

| 구분 | 도구 |
|---|---|
| 파일·코드 탐색 (4개) | `list_files`, `grep_search`, `view_file`, `code_read` |
| 상태·작업·Git 조회 (3개) | `get_workspace_info`, `job_read`, `git_read` |
| 파일 편집 (2개) | `write_to_file`, `edit_file` |
| 실행·작업 관리 (2개) | `run_command`, `job_control` |
| Git 커밋 (1개) | `git_commit` |

긴 명령의 첫 응답에 Job ID가 나오면 명령을 다시 실행하지 말고 `job_read`로 상태와 로그를 확인하세요. 대용량 로그는 `log_offset`으로 이어 읽을 수 있습니다. 검색 결과의 `next_cursor`도 다음 호출에 전달할 수 있습니다.

## 🛡️ 사용 전 보안 확인

- ⚠️ **인증 토큰과 OAuth 저장소·감사 로그는 외부에 공유하지 마세요.**
- 파일 도구는 설정한 작업 폴더 경계를 확인합니다. 그러나 일반 모드에서 명령 실행과 외부 브리지는 서버를 실행한 사용자의 권한으로 동작합니다. MyLord MCP는 OS 수준의 샌드박스가 아닙니다.
- 처음에는 읽기 전용으로 사용하고, 필요한 경우에만 쓰기·실행을 허용하세요. 신뢰할 수 없는 브리지와 저장소를 연결하지 마세요.
- HTTP 서버는 `127.0.0.1`에만 바인딩되지만 터널을 사용하면 외부에서 접속할 수 있습니다. 인증을 유지하고 작업이 끝나면 서버를 종료하세요.
- `get_workspace_info`를 비롯한 도구는 연결된 AI에 시스템 정보 및 작업 결과를 전달할 수 있습니다. 신뢰하는 서비스에만 연결하세요.

## 🔄 업그레이드 및 롤백

기존 서버와 진행 중인 작업을 먼저 종료하고 해당 인스턴스의 설정·OAuth 저장소 등 필요한 데이터를 보호된 위치에 백업하세요. 새 소스에서 `bash install.sh`를 실행한 후 서버를 시작하고 `mylord-mcp version`과 `doctor`로 확인합니다.

**v0.8.3 주의사항**

- OAuth 저장소: v1을 읽지만 첫 정상적인 저장부터 v2로 기록합니다. 이전 바이너리는 v2를 읽지 못합니다. 다운그레이드 시 서버를 중지하고 v2 파일을 보호된 백업 위치에 옮겨 보존하고, 구버전의 실제 저장 위치를 확인한 뒤 인증 토큰을 교체하여 클라이언트를 다시 등록하세요. 오래된 인증 데이터를 그대로 복원하면 안 됩니다.
- 별도 설정: `MYLORD_MCP_CONFIG` 또는 `XDG_CONFIG_HOME`으로 기본 설정과 다른 실제 경로를 사용하면 OAuth 및 로그도 별도 폴더로 분리됩니다. 이전 데이터는 자동 복사·삭제하지 않으므로 클라이언트를 다시 연결하세요.
- Tailscale: 새 버전은 자신이 실행한 Funnel 세션만 종료합니다. 구버전의 포트 매핑이 남으면 시작을 거부하므로 소유권을 먼저 확인하세요. 다른 서비스의 매핑은 변경하지 않습니다.

<details>
<summary>⚙️ 고급 설정 및 CLI 참고</summary>

설정 파일 기본 위치: `~/.config/mylord-mcp/config.toml` (0600). 환경 변수 `MYLORD_MCP_CONFIG`로 다른 경로를 사용할 때는 직접 실행 모드를 사용하세요. `XDG_CONFIG_HOME`과 `XDG_DATA_HOME`도 지원합니다.

| 설정 | 기본값 | 역할 |
|---|---|---|
| `mode` | `"tunnel"` | tunnel / tailscale / local |
| `port` | `8780` | 로컬 HTTP 포트 |
| `workspace` | 사용자 홈 | 파일 도구 작업 폴더 |
| `auth_token` | 자동 생성 | 마스터 토큰, 최소 24자 |
| `read_only` | `false` | 쓰기·실행 5개 및 브리지 차단 |
| `disabled_tools` | `[]` | 개별 도구 비활성화 |
| `bridges_enabled` | `true` | 외부 브리지 허용 |
| `tailscale_port` | `8443` | 443 / 8443 / 10000 |
| `public_url` | `""` | local 모드의 외부 리버스 프록시 주소 |
| `enforce_origin` | `true` | 허용되지 않은 Origin 요청 차단 |
| `allowed_origins` | `[]` | 추가 허용 Origin 목록 |
| `modern_protocol` | `true` | MCP 2026-07-28 및 Legacy 호환 |
| `max_output_bytes` | `40000` | Job 응답 텍스트 상한(최소 2000), 전체 JSON 상한은 아님 |
| `log_max_bytes` | `5242880` | 감사 로그 크기, 0이면 기록 끔 |
| `job_log_keep_days` | `7` | Job 로그 보관 기간, 0이면 자동 삭제 안 함 |
| `shell` | `"/bin/bash"` | 명령 실행용 셸 |
| `shell_login` | `false` | 로그인 셸 사용 여부 |
| `max_command_timeout` | `600` | 백그라운드 전환 전 대기 상한(초) |
| `max_sync_wait_secs` | `25` | 한 번의 동기 대기 상한(5~120초) |

무상태 Streamable HTTP `/mcp`와 Legacy SSE `/sse`를 지원합니다. OAuth 2.1 또는 Bearer 헤더 인증을 사용할 수 있습니다. `allowed_origins`와 `enforce_origin`은 브라우저 접근 정책 용도로 사용하고 인증을 대체하지 않습니다.

선택형 외부 stdio MCP 브리지 예시:

~~~toml
[[bridge]]
name = "playwright"
enabled = true
command = "npx"
args = ["@playwright/mcp@latest", "--headless"]
env = {}
prefix = "pw_"
only_tools = ["browser_navigate", "browser_snapshot"]
disabled_tools = []
call_timeout = 60
max_description_chars = 160
~~~

브리지 프로그램은 별도 설치가 필요할 수 있습니다. `mylord-mcp bridges on|off|status`로 관리합니다. 읽기 전용 모드에서는 브리지가 비활성화됩니다. 호출 제한 시간은 전송 대기와 응답 대기를 포함하며, 도구 목록은 페이지를 이어 읽습니다.

그 밖의 명령은 `mylord-mcp --help`로 확인할 수 있습니다. OAuth 등록 클라이언트는 `mylord-mcp oauth-clients list`로 확인하고 제거·정리할 수 있습니다.

**Git 주의사항:** 일반 모드의 `git_read`는 저장소에서 설정한 외부 Git 필터를 실행할 수 있습니다. 엄격한 읽기 전용 모드는 외부 필터가 있는 작업 트리 조회를 거부하고 부분 복제에서 누락 객체를 다운로드하지 않습니다. 해당 보호 옵션을 지원하지 않는 Git에서는 조회가 실패할 수 있습니다. `git_commit`은 이미 스테이징된 다른 변경도 포함할 수 있으므로 커밋 전에 확인하세요.

**파일 편집·Job:** 손실 디코딩이 필요한 파일은 편집하지 않으며 가능한 경우 인코딩·BOM을 보존합니다. 복잡한 코드 범위는 추정 표시(`est`)가 붙을 수 있습니다. Job 종료는 확인한 Linux 프로세스 그룹을 대상으로 하며 다른 그룹·세션으로 이탈한 데몬은 추적하지 않습니다.

**v0.8.0 이전 버전 사용자:** `compact_tools` 설정은 제거하고, `disabled_tools`의 옛 도구 이름을 현재 이름으로 갱신하세요. 예전 `list_dir/find_by_name` → `list_files`, `code_outline/read_symbol` → `code_read`, `replace_file_content/multi_replace` → `edit_file`, `job_list/job_status` → `job_read` (입력·종료는 `job_control`), `git_status/git_diff/git_log` → `git_read`. 자세한 변경 사항은 [CHANGELOG.md](./CHANGELOG.md)를 참고하세요.

</details>

<details>
<summary>🧑‍💻 설치된 파일, 제거 및 개발자 참고</summary>

기본 경로:

- 실행 파일: `~/.local/bin/mylord-mcp`
- 설정: `~/.config/mylord-mcp/config.toml`
- 사용자 서비스: `~/.config/systemd/user/mylord-mcp.service`
- 실행 데이터·OAuth·감사 로그·Job 로그: `~/.local/share/mylord-mcp/` (0700)
- 별도 설정의 데이터: 위 데이터 루트의 `instances/<설정 경로 식별자>/`

설정·데이터 위치는 XDG 환경에 따라 달라질 수 있습니다. 제거할 때에는 먼저 `mylord-mcp stop --disable`로 중지합니다. 사용자 서비스 등록을 사용했다면 서비스 유닛과 실행 파일을 확인 후 휴지통으로 옮기고 `systemctl --user daemon-reload`를 실행합니다. 다시 설치할 계획이면 설정·OAuth·로그 데이터는 보존하세요. Tailscale의 다른 매핑을 제거하지 마세요.

개발 및 검증:

~~~bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
bash tests/release.sh
bash scripts/package.sh --verify
~~~

버전 관리 및 패키징:

- `scripts/bump-version.sh <X.Y.Z>`: Cargo 및 README 버전 동기화.
- `scripts/install-hooks.sh`: 버전 일치 검사용 Git 훅 설치. 기존 훅은 덮어쓰지 않습니다.
- `scripts/package.sh [출력폴더] [--verify]`: 소스 압축본 생성. 검증 성공 후 최종 파일을 게시하고 기존 파일은 덮어쓰지 않습니다(하드 링크 지원 파일시스템 필요).
- SemVer 사용. 문서만 수정할 때는 버전을 올리지 않습니다.

</details>

버그 수정과 버전별 변경 사항: [CHANGELOG.md](./CHANGELOG.md).

## 📜 라이선스

[MIT License](./LICENSE)로 배포합니다. 저작권 및 라이선스 고지를 유지하면 사용, 수정, 재배포할 수 있습니다.
