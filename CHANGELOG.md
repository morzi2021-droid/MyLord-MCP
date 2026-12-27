# MyLord MCP 변경 이력 (작업 기록)

MyLord MCP의 버전별 기능 추가, 버그 수정, 보안·구조 개선 및 테스트 작업 기록입니다.  
설치·설정·사용법은 [README.md](./README.md)를 참고하세요.

> **날짜 기준:** 모든 변경 이력 날짜는 **KST(`Asia/Seoul`, UTC+9)** 기준입니다.  
> **버전 규칙:** 표준 3자리 SemVer(`X.Y.Z`) — 기능 추가·호환 변경은 MINOR, 버그 수정·코드/스크립트/빌드 변경은 PATCH를 올리며 문서(`*.md`)만 수정할 때는 버전을 올리지 않습니다.

---

## v0.8.3 (2026-12-27)

- **OAuth 및 MCP 요청 처리:** 아직 유효한 Refresh Token을 저장 한도 때문에 임의로 버리지 않고 만료된 항목을 먼저 정리합니다. 한도에 도달하면 새 인증을 일시 거부하며 기존 인증 코드는 저장 실패 시 재시도할 수 있습니다. 실제 재사용에 대한 기존 보호는 유지합니다. OAuth 저장소의 모든 변경은 전체 저장 작업을 직렬화하여 요청이 도중에 취소돼도 메모리와 디스크의 변경 순서가 어긋나지 않도록 합니다. v1 저장소는 읽을 수 있으나 첫 정상 저장부터 v2가 되므로 구버전 롤백이 꼭 필요하면 해당 서버를 종료하고 v2 저장소를 보호된 위치에 옮겨 보존한 뒤, 이전 토큰 상태는 복원하지 않고 마스터 인증 토큰을 교체하여 클라이언트를 새로 등록해야 합니다. v1의 알 수 없는 만료 시점은 보수적으로 처리하며 과거 퇴출 토큰을 복원하지 않습니다. 무상태 Streamable HTTP의 허위 세션 ID 발급을 없애고 DELETE는 405로 응답하며 별도 SSE를 유지합니다. 현대·Legacy·SSE의 JSON-RPC 요청 형식을 일관되게 검사합니다.
- **파일·검색·코드 읽기:** 앞뒤 공백이 있는 실제 경로와 검색 커서를 보존하고, 단일 파일 검색에도 include를 적용합니다. BOM과 인코딩을 보존하며 손실이 발생할 UTF-8/UTF-16 편집을 거부합니다. JS/TS 화살표 함수의 객체 반환 타입과 본문 구분을 개선합니다(복잡한 타입은 추정 범위 표시 가능).
- **Job 및 브리지:** 호출 실패 본문과 외부 브리지 stderr를 서비스 로그에 노출하지 않습니다. 브리지 호출 제한 시간에 stdin 잠금 대기·쓰기·응답을 모두 포함하며 도구 목록을 한도 내에서 페이지별로 읽습니다. 다음 커서가 누락되거나 `null`이면 목록이 끝나며, 빈 문자열 커서는 그대로 다음 페이지에 전달합니다. Job 결과의 요약·메타데이터를 포함한 텍스트 상한을 적용하고 브리지의 큰 결과 항목도 제한합니다. 셸·브리지 리더가 먼저 종료돼도 동일 프로세스 그룹의 자식을 추적하며, 소유권을 확인한 그룹에만 종료 신호를 보냅니다. 독립 그룹·세션으로 이탈한 데몬까지 추적하는 기능은 아닙니다.
- **서버 수명주기·설정·Git:** 동일한 런타임 데이터 경로에 대한 수명주기 잠금으로 중복 실행 및 상태 덮어쓰기를 방지합니다. Tailscale의 포그라운드 매핑은 자신이 소유한 세션만 종료하며, 포트에 기존 매핑이 있으면 안전하게 실패합니다. 오래된 상태 파일을 통한 정리 대상에 포그라운드 Funnel의 숫자 PGID를 남기지 않습니다. TOML의 인용·이스케이프 키도 기존 값만 수정하고 검증 후 저장합니다. Git은 경로의 공백을 보존하고, 개별 파일 스테이징에서 삭제된 디렉터리의 하위 항목을 일괄 선택하는 경우를 사전 차단합니다.
- **설치·배포·감사 기록:** 실제 새 빌드 결과만 설치하며 실패 시 기존 설치본을 보존합니다. 패키지 검증을 모두 마친 경우에만 최종 파일명으로 게시하고(하드 링크 지원 필요) 동시 게시물을 덮어쓰지 않습니다. 기존 Git 훅 및 훅 경로는 변경하지 않고 빌드의 Git 식별자는 관련 없는 상위 저장소에서 가져오지 않습니다. 감사 로그 실패는 민감값 없이 제한된 빈도로 경고합니다.
- **인스턴스 데이터 분리:** 별도 설정의 OAuth 클라이언트 저장소, 감사 로그 및 Job 로그를 설정별 경로로 분리합니다. 기본 설정은 기존 경로를 유지합니다. `MYLORD_MCP_CONFIG`·`XDG_CONFIG_HOME`으로 실제 설정 경로가 달라지면 OAuth 클라이언트를 다시 등록해야 하며, 기존 공유 데이터는 자동 복사·삭제하지 않습니다. `last_url`은 기본 서비스의 시작 명령에서만 기록합니다.
- **런타임 권한:** 별도 설정부터 실행해도 앱 데이터 루트, `instances`, 해당 인스턴스 폴더를 로그 정리 전에 0700으로 준비하고 링크인 구성요소는 거부합니다. 상위 XDG 폴더 권한은 변경하지 않습니다. `doctor`와 `logs -c`도 링크된 런타임 경로를 따라가지 않으며 조회 시 경로·권한을 변경하지 않습니다.
- **Git 읽기 전용 강화:** 엄격한 `read_only = true` 모드에서 외부 clean/process 필터가 설정된 저장소의 작업 트리 조회를 거부하고, 서브모듈 내부 작업 트리 검사를 생략합니다. 필터가 있어도 스테이징된 변경과 커밋 이력은 조회할 수 있습니다. 커밋 이력 조회의 서명 표시는 비활성화합니다. 엄격한 Git 조회는 부분 복제의 누락 객체를 자동 다운로드하지 않으며, 이를 막지 못하는 구버전 Git에서는 실패합니다. 일반 모드의 `git_read`는 필터 실행 가능성을 반영해 읽기 전용·로컬 전용 도구로 표시하지 않습니다.
- **Git 링크 처리:** 조회·선택 커밋은 마지막 심볼릭 링크 자체를 대상으로 하므로 대상이 없거나 저장소 외부에 있는 링크도 추적할 수 있습니다. 일반 파일 접근과 중간 디렉터리의 경계 검사는 유지합니다.
- **소스 배포:** `CHANGELOG.md`와 `tests/instance.rs`를 압축파일에 포함하고 필수 항목을 검증합니다. 공개용 저장소에는 MIT 라이선스(`LICENSE`)와 Cargo 라이선스 메타데이터를 추가하고, 소스 압축파일에 라이선스 원문을 포함합니다.

---

## v0.8.2 (2026-12-26)

- 심볼릭 링크를 해석한 뒤 `..`를 처리합니다. 새 파일에는 확인한 실제 상위 경로를 사용합니다. Git 조회와 선택 커밋은 저장소 내부 링크 자체를 대상으로 합니다.
- 기본 설정은 기존 `state.json`을 유지합니다. 별도 설정은 경로별 상태 파일을 사용하고, 상태 조회 시 실행 프로세스의 설정과 데이터 경로를 확인합니다.
- systemd 사용자 서비스가 없을 때 `start`와 `restart`로 직접 실행한 서버를 상태 파일 없이도 찾아 종료할 수 있습니다.
- 별도 설정으로 실행 중인 구버전 서버는 업데이트 전에 종료하고 새 버전으로 다시 시작하세요. 새 버전은 별도 설정에서 이전 공유 상태 파일을 사용하지 않습니다.

---

## v0.8.1 (2026-12-26)

전체 감사 보류 항목(`AUDIT_DEFERRED.md`) 중 체감도가 높은 Low 3건(`L-1`, `L-2`, `L-5`)을 해소하고 이종 교차검증(`v0.8.1-rev2` 양쪽 `pass`)을 마친 패치 릴리스입니다.

- **코드 탐색·목록 검색 안정화 (`L-1`, `L-2`)**
  - `src/tools/code.rs`: `Lang::JsTs` 렉서에 `Tok::Arrow`·압축 `Tok::Code`·`ends_normal`을 추가하고 `find_js_arrow_end`에서 최상위 `=>` 이후 토큰 및 `=>` 직후 줄바꿈 본문을 추적해 구조 분해 매개변수 과확장과 객체 반환 타입 조기 종료를 해소 (`function` 표현식 분리 및 미검출 시 안전 종료)
  - `src/tools/file.rs` · `src/tools/search.rs`: `tool_list_dir` flat 모드 정렬 후 1,000건 절단 및 `recursive`/`max_depth` 단일 정렬 BFS 통합; `tool_find_by_name`에 파일 경로 `not a directory`·루트 `read_dir` 오류 반환, 정렬 DFS 순회, 15초 타임아웃 시 현재 `entries` 및 스택 대기 매칭 파일 부분 결과 보존 적용
- **CLI 로그 인터럽트 종료 개선 (`L-5`)**
  - `src/lifecycle.rs`: `run_child_allowing_ctrl_c`를 도입해 `journalctl` 실행 전 `SIGINT` 핸들러를 등록하고 Ctrl+C 시 자식 프로세스를 정리한 뒤 `Ok(())`로 정상 종료
- **테스트 · 검증**
  - `src/tools/tests.rs` · `src/lifecycle.rs`: 화살표 함수·정렬 BFS·타임아웃 부분 결과·Ctrl+C 인터럽트 회귀 테스트 추가 (**267 passed / 0 failed**, Clippy `-D warnings` 0건, 오프라인 릴리스 빌드 및 패키징 `--verify` 통과)

---

## v0.8.0 (2026-12-26)

기존 18개 내장 도구와 선택형 `compact_tools` 호환 계층을 완전히 제거하고 **12개 네이티브 내장 도구(읽기 7개 · 쓰기/실행 5개)** 구조로 단일화한 마이너 릴리스입니다. 엄격한 인자/중첩 `null` 정규화, 구 설정·구 `disabled_tools` fail-closed 차단, 읽기 전용 Git 하드닝, `edit_file` 무변경 쓰기 생략 및 감사 로그 `handler` 기록을 포함합니다.

- **내장 도구 12개 네이티브 단일화 (Breaking Change)**
  - `src/tools/mod.rs` · `src/tools/{file,code,git,jobs,search}.rs` · `src/http/{mod,mcp}.rs` · `src/config.rs` · `src/main.rs` · `src/doctor.rs`: 읽기 7개(`get_workspace_info`, `list_files`, `grep_search`, `view_file`, `code_read`, `job_read`, `git_read`)와 쓰기·실행 5개(`write_to_file`, `edit_file`, `run_command`, `job_control`, `git_commit`)를 단일 네이티브 레지스트리로 통합. 구 18개 도구 정의, `compact_tools` 설정 키, `src/tools/compact.rs` 호환 계층을 완전 제거(구 도구명 직접 호출 시 `unknown tool` 반환)
  - `src/tools/mod.rs`: 12개 도구 스키마·엄격 검증·중첩 객체/배열 선택 `null` 재귀 제거(`contains_null`, `strip_optional_nulls`)·로그용 인자 요약(`summarize_args` — `git_read`/`job_control` `action` 출력, REPL `input` 원문 비노출)을 네이티브 구조로 정렬. Modern(`2026-07-28`)과 Legacy(`2025-11-25`) 프로토콜에 동일한 내장 도구와 권한 정책 적용
  - `src/config.rs` · `src/doctor.rs` · `README.md`: `Config::parse_toml` 공통 헬퍼로 `config.toml`에 `compact_tools`가 남아 있으면 파싱 단계(`load_or_create`·`doctor`)에서 삭제 안내와 함께 오류 반환. `disabled_tools`에 제거된 구 도구 이름이 남아 있으면 fail-open 권한 회귀를 막기 위해 `Config::validate()`와 `doctor`에서 대체 이름 안내와 함께 시작을 차단(fail-closed)
- **보안 · 안정성 · 관찰성 개선**
  - `src/tools/git.rs`: 읽기 전용 Git 조회(`git_read`의 `status`/`diff`/`log` 및 저장소 루트 검증)에 `--no-optional-locks`·`-c core.fsmonitor=false`를 적용하고, `diff`에 `--no-ext-diff --no-textconv`를 추가해 인덱스 변경 및 외부 변환기 실행 차단
  - `src/tools/jobs.rs`: `job_read`는 상태·로그 조회 전용(`input`/`eof` 무조건 거절, 대화형 대기 `idle_ms` 지원), REPL 입력(`stdin`)과 종료(`kill`)는 `job_control`로 분리. `read_only = true`는 쓰기·실행 도구 5개(`execute_tool` 이중 방어 포함)와 외부 브리지 차단
  - `src/tools/file.rs`: `edit_file` 단일 승격 — 1~64파일 사전 검증, 16 MiB 입출력 상한, 중복 경로/inode 거부, `verify_plans_fresh`, 무변경 파일 쓰기 생략(`(unchanged)`), 쓰기 실패 시 best-effort 롤백 유지
  - `src/audit.rs` · `src/tools/{file,code,git,jobs,search}.rs`: 통합 도구 호출 시 감사 로그(`commands.jsonl`)에 호출 도구명(`tool`)과 내부 처리기(`handler`)를 함께 기록
- **버전 · 문서 · 테스트 · 검증**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.8.0` (KST `2026-12-26`) 및 12개 도구 설명·마이그레이션 안내 갱신 (`scripts/bump-version.sh 0.8.0`)
  - `src/config.rs` · `src/tools/tests.rs` · `src/http/tests.rs`: 12개 네이티브 기준 테스트 전면 전환 및 `compact_tools` 안내, 구 `disabled_tools` fail-closed, 중첩 `null` 제거/거절, `summarize_args`, 3대 클라이언트 프로토콜·감사 로그 회귀 테스트 반영 (**264 passed / 0 failed**, Clippy `-D warnings` 0건, 오프라인 릴리스 빌드 및 패키징 검증 통과, 독립 이종 교차검증 `S3-rev2` 양쪽 `pass`)

---

## v0.7.1 (2026-12-26)

MCP `2026-07-28` 무상태 프로토콜과 Legacy(`2025-11-25` 이하) 듀얼 지원(`modern_protocol` Kill Switch 포함), 엄격한 `Origin` 검증 및 OAuth 2.1 RFC 9207 `iss` 지원, 클라이언트 관찰 로그, 브리지 도구 결정적 정렬, 상위 5개 도구 설명 안전 압축을 포함한 마이너 릴리스입니다.

- **Dual Protocol (`2026-07-28` + Legacy) · Kill Switch**
  - `src/http/mcp.rs` · `src/http/mod.rs` · `src/config.rs`: `POST /mcp`에서 `server/discover`, 무상태 `tools/list`·`tools/call` 구현 (`resultType: "complete"`, `ttlMs: 300000`, `cacheScope: "private"`, `_meta["io.modelcontextprotocol/serverInfo"]`+`icons`, 빈 `"resources"` 제거)
  - `src/http/mcp.rs`: `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name`(`=?base64?...?=` 표준 Base64 디코딩 포함) 및 `_meta` 검증, 공식 HTTP 상태 코드(`400`/`404`/`405`/`202`)·JSON-RPC 오류 코드(`-32020`/`-32022`/`-32602`/`-32601`/`-32600`) 매핑, 알림 `_meta.protocolVersion` 엄격 검증, `Mcp-Session-Id` 미발급·미반사, Modern 비-Bearer 인증 `401` 거부
  - `src/http/mcp.rs` · `src/http/mod.rs`: `Mcp-Method` 단독 존재를 Modern 판별에서 제외해 Claude Legacy 폴백 보호, `POST /`·`POST /sse` Legacy 고정(`handle_mcp_post_legacy`), `modern_protocol = false` 설정 시 Legacy 전용 모드로 즉시 복귀하는 Kill Switch 추가
  - `src/http/mcp.rs`: `build_server_info`·`execute_tools_call` 공통 헬퍼 분리로 Legacy/Modern 중복 제거
- **Origin 검증 · OAuth RFC 9207 `iss` · 관찰 로그 · 도구 정렬**
  - `src/config.rs` · `src/http/mod.rs`: `allowed_origins`(기본 `[]`), `enforce_origin`(기본 `true`) 추가, `normalize_origin` 기본 포트(`:443`/`:80`, IPv6 포함) 및 `extract_origin_from_url` 경로 정규화, 비신뢰 `Host`/`X-Forwarded-Proto` 폴백 제거(루프백·확정 `public_base`·`cfg.public_url`·`cfg.allowed_origins`만 허용해 DNS 리바인딩 차단), `get_all(header::ORIGIN)`으로 다중 `Origin` 헤더 `403` 차단, 허용/와일드카드/`403` 전 분기 `Vary: Origin` 일관 적용
  - OAuth 재연결 시 승인 폼이 403으로 차단되는 문제를 수정했습니다. 승인 페이지에 `Referrer-Policy: same-origin`을 설정하고 `POST /oauth/authorize`에서만 `Origin: null`을 허용합니다. 응답에는 `Access-Control-Allow-Origin: null`을 보내지 않습니다.
  - 설정 템플릿에 `allowed_origins`, `enforce_origin`, `modern_protocol`을 추가했습니다. 설정을 다시 읽는 테스트와 승인 후 302 리다이렉트 테스트를 추가했습니다.
  - `src/http/oauth.rs`: `/.well-known/oauth-authorization-server`에 `"authorization_response_iss_parameter_supported": true` 광고 및 `/oauth/authorize` POST 리다이렉트 `#fragment` 앞 `iss` 파라미터 삽입(RFC 9207)
  - `src/http/mod.rs` · `src/http/mcp.rs`: `AuthKind`/`check_auth_kind` 구분 및 클라이언트 관찰 로그(`auth`, `hdr_ver`, `meta_ver`, `origin`, `accept`, `ua`, `mcp_hdr`) 추가
  - `src/http/mod.rs`: `merge_exposed_tools` 추출 — 내장 도구 고정 순서 유지 + 브리지 도구 노출 이름 오름차순 정렬 및 중복/비활성 필터링
- **도구 설명 안전 압축**
  - `src/tools/mod.rs`: 도구 18개 이름·스키마·`annotations`(`readOnlyHint` 포함)는 100% 유지한 채 상위 5개(`view_file`, `replace_file_content`, `grep_search`, `run_command`, `job_status`) 중복 설명만 압축(`replace_file_content`의 `"use multi_replace"` 문구 및 `multi_replace` 원문 보존)
- **버전 · 문서 · 테스트 · 실기기 실측**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.7.1` (KST `2026-12-26`) 일괄 갱신 (`scripts/bump-version.sh 0.7.1`), `README.md`에 듀얼 프로토콜/RFC 9207 `iss` 및 신규 설정 키 3개 반영
  - `src/config.rs` · `src/http/tests.rs`: Origin/DNS 리바인딩/다중 `Origin`/`Vary`/도구 정렬, Modern 계약·Base64·오류 코드·배치·알림 회귀, `DELETE /mcp` `405`/`204`, Bearer 제한, Claude/Gemini Legacy 호환, `/`·`/sse` 고정, `modern_protocol = false` Kill Switch 단위·회귀 테스트 추가 (v0.7.0 233개 → 249개, +16)
  - 실기기 3대 클라이언트 실측: ChatGPT(`openai-mcp/1.0.0`)·Claude(`Claude-User`) `2026-07-28` Modern 전환(Legacy `initialize`·Claude 빈 `resources/list` 제거), Gemini(`Google`) `2025-11-25` Legacy 무회귀, 경고·오류 0건
  - 독립 읽기 전용 교차 검증: `v0.7.1-final-rev1` (`needs-fix` 3건) → `S3-fix1` → `v0.7.1-final-rev2` **`pass`**
- **검증**
  - `cargo test --offline -j 2`: **249개 통과** (0 실패, 0 무시)
  - `cargo clippy --offline -j 2 --all-targets -- -D warnings`: 통과 (경고 0건)
  - `scripts/package.sh <출력폴더> --verify`: `mylord-mcp-v0.7.1.tar.gz` (`300K`, 파일 36개, `CHANGELOG.md` 미포함) 압축 해제 후 오프라인 `release` 빌드(`88d177f` 기준 재검증) 및 `mylord-mcp 0.7.1 (2026-12-26)` 버전 접두어 검증 통과

---

## v0.7.0 (2026-12-25)

`oauth-clients remove / prune` CLI 하위 명령 추가, DCR 기본 인증 방식의 RFC 7591 정렬, 전체 22개 `.rs` 소스코드 읽기 전용 감사에 따른 HTTP·OAuth·도구·브리지·라이프사이클·감사 로그·터널 전방위 보안·안정성 하드닝을 포함한 마이너 릴리스입니다.

- **OAuth 2.1 CLI · RFC 7591 정렬**
  - `src/http/oauth.rs` · `src/http/mod.rs` · `src/main.rs` · `README.md`: `mylord-mcp oauth-clients`에 `remove <id...>` 및 `prune [--dry-run] [--idle-days N]` 하위 명령 추가, `list` 출력에 `state=active|inactive` 표시, 레거시 미회전 클라이언트 보호 및 원자적 삭제·읽기 전용 `--dry-run` 구현 (`345e029`)
  - `src/http/oauth.rs`: `handle_oauth_register`에서 `token_endpoint_auth_method` 생략/`null` 시 RFC 7591 기본값 `client_secret_basic` 적용, 비문자열 값 `400 invalid_client_metadata` 거절 (`9cca29f`)
- **UI · 안내 문구 정리**
  - `packaging/mylord-mcp.service` · `src/main.rs`: 서비스 설명 및 `--help` 상단에서 `(바이브 코딩용)` 문구 제거, 시작 로그의 인증 방식 안내를 `OAuth 2.1(PKCE) · Bearer 토큰 지원`으로 명확화 (`5965349`)
- **전체 소스 감사 보안·안정성 하드닝 (`4725727`)**
  - **HTTP / OAuth / SSE (`src/http/mod.rs`, `mcp.rs`, `oauth.rs`, `sse.rs`):** JSON-RPC 배치 64건 상한, SSE 끊김·타임아웃 즉시 종료, `Host` 헤더 검증, DCR `redirect_uris` 개수(16)·길이(2048) 상한, 모든 응답에 `frame-ancestors 'none'` 적용, Refresh Token 해시 상한 8→32 확대
  - **도구 (`src/tools/git.rs`, `file.rs`, `jobs.rs`, `code.rs`):** Git `GIT_CEILING_DIRECTORIES`·`GIT_LITERAL_PATHSPECS=1`·워크스페이스 경계 검증 및 디렉터리 커밋 차단, `replace_file_content` 출력 16 MiB 상한 및 TOCTOU 재검증, `tail_lines_large` 끝 개행 빈 슬라이스 보정, `jobs` 로그 보호·`full=true` 로그 생성·종료 프로세스 선회수, `code.rs` `'\''` 문자 리터럴 및 Python dedent 스코프 보정
  - **코어 · 운영 (`src/audit.rs`, `bridge.rs`, `lifecycle.rs`, `tunnel.rs`, `doctor.rs`):** 감사 로그 민감값 마스킹 보완 및 제어문자 이스케이프, 브리지 `stopping` 상태·`Drop` 생존 확인·`Weak` stdin EOF·서버발 요청 응답/동시성 상한·8 MiB 줄 상한·비텍스트/`structuredContent` 상한, `lifecycle` `activating` 중지·좀비 제외·`SIGKILL` 대기·stale 정리, `tunnel` URL 경계 검증·비-UTF-8 안전 읽기·`Drop` 미회수 PGID 정리, `doctor` 미존재 작업폴더 실패 보고
- **설정 · 터널 · 디렉터리 소규모 보완 (`48d7c31`)**
  - `src/config.rs`: `Paths::detect()`가 빈 `MYLORD_MCP_CONFIG=""`를 `Paths::from_environ_bytes()`와 동일하게 무시하도록 통일, `escape_toml_basic_string`에서 TOML 제어문자(`0x00..=0x1F`, `0x7F`) `\uXXXX` 이스케이프
  - `src/tailscale.rs`: `extract_approval_url` 분리 — 승인 URL 매칭을 `https://login.tailscale.com/f/\S+`로 제한하고 후행 문장부호 제거
  - `src/tools/file.rs`: `tool_list_dir` 3개 분기(`max_depth`, `recursive`, 일반)에서 루트 `dir_path` `read_dir` 실패 시 `(empty)` 대신 오류 반환
- **버전 · 문서 · 테스트**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.7.0` (KST `2026-12-25`) 일괄 갱신 (`scripts/bump-version.sh 0.7.0`)
  - `src/http/tests.rs` · `src/tools/tests.rs` · `src/config.rs` · `src/tailscale.rs` 등 단위·회귀 테스트 보강 (v0.6.9 215개 → 233개, +18)
- **검증**
  - `cargo test --offline --quiet -j 2`: **233개 통과** (0 실패, 0 무시)
  - `cargo clippy --offline --all-targets -j 2 -- -D warnings`: 통과 (경고 0건)
  - `scripts/package.sh <출력폴더> --verify`: `mylord-mcp-v0.7.0.tar.gz` (`288K`, 파일 36개, `CHANGELOG.md` 미포함) 압축 해제 후 `release` 빌드(`2m 20s`, 경고 0건) 및 `mylord-mcp 0.7.0 (2026-12-25)` 버전 접두어 검증 통과
  - 교차 검증: `S3-rev1`/`S1-rev1`/`V1-rev1`/`V2-rev1`~`V2-rev2`/`D1-rev1` 모두 `pass`

---

## v0.6.9 (2026-12-24)

MCP 프로토콜 `2025-11-25` 지원, 도구 실패 로그 1줄 요약, OAuth 2.1 보안 강화(Refresh Token 재사용 시 기발급 Access Token 즉시 무효화·DCR 활성 클라이언트 LRU 보호·`/oauth/authorize` 2단계 단일 락 속도 제한) 및 비노출 OAuth 거절 진단 로그를 포함한 기능·보안 릴리스입니다.

- **프로토콜 · 로그 개선**
  - `src/tools/mod.rs` · `src/http/mcp.rs`: `PROTOCOL_VERSION`을 `"2025-06-18"` → `"2025-11-25"`로 상향하고 `initialize` 버전 협상 목록에 `"2025-11-25"` 추가 (`bd523f6`)
  - `src/http/mcp.rs`: 도구 실패 로그(`❌`)에 에러 사유 1줄 요약(`MAX_ERROR_LOG_CHARS = 80`, `summarize_error_reason`, `format_tool_result_log`, 제어문자·공백 정규화 및 UTF-8 안전 절단) 추가 (`91477c2`)
- **보안 강화 (OAuth 2.1)**
  - `src/http/mod.rs` · `src/http/oauth.rs`: `OAuthClient.at_generation: u64`(`#[serde(default)]`) 및 `:g{N}` 토큰 세대 번호 검증(`issue_access_token` · `token_claims`) 도입으로 Refresh Token 재사용 탐지 시 기발급 Access Token 즉시 무효화 (`gen=0` 및 구버전 `oauth-clients.json` 하위 호환 유지, persist 실패 시에도 메모리 무효화 유지) (`91477c2`)
  - `src/http/oauth.rs`: `MAX_OAUTH_CLIENTS`(256) 도달 시 활성(`is_active()`)·레거시 클라이언트를 LRU 퇴출에서 보호하고, 전원 활성 시 `503 temporarily_unavailable` 반환 (`91477c2`)
  - `src/http/oauth.rs` · `src/http/mod.rs`: `/oauth/authorize` 인증 실패 제한을 `auth_fail_timestamps` 단일 락으로 통합해 TOCTOU를 제거하고, `client_id`별 `10`/분 + 글로벌 `30`/분 2단계 제한 및 `MAX_AUTH_FAIL_BUCKETS`(512) 포화 시 미차단 버킷 우선 축출·전원 차단 시 fail-closed `429` 적용 (`91477c2`)
- **진단 로그 · 입력 정제 강화 (OAuth)**
  - `src/http/oauth.rs`: `OAUTH_LOG_VALUE_MAX_CHARS = 64`, `sanitize_log_value`(단일 패스 제어문자·공백 정규화, `is_invisible_or_bidi_format_char`로 bidi·zero-width 포맷 문자 제거, UTF-8 안전 절단, 빈 값 `(empty)`), `format_oauth_fail_log` 추가 (`1be493e`)
  - `src/http/oauth.rs`: `/oauth/token` 400/401, `/oauth/register` 400/429, `/oauth/authorize` POST 유효성·대기 코드 상한·`Location` 실패·토큰 불일치(`client=` 추가), `validate_registered_authorize` 거절 진단 로그 보강 (비밀값 비노출, 모든 `MutexGuard` 해제 후 로깅, HTTP 응답 불변) (`1be493e`)
  - `src/http/oauth.rs`: `is_valid_rfc3986_scheme` 추가 및 `redirect_host` 엄격 검증(`\` 분할, userinfo `@` 거부, `host[:port]` / `[ipv6][:port]` 외 `""` → `(empty)`) (`1be493e`)
- **업그레이드 · 롤백 주의**
  - `OAuthClient`의 `#[serde(deny_unknown_fields)]` 제약으로 인해 `v0.6.9`에서 새 필드(`at_generation`)가 기록된 `~/.local/share/mylord-mcp/oauth-clients.json`으로 `v0.6.8` 이하 버전에 롤백하면 저장소 로드에 실패합니다(`v0.6.8`은 `v0.6.7` 이하와 비호환). 업그레이드·롤백 전 `oauth-clients.json`을 먼저 백업해 두세요(`README.md` 반영 완료).
- **버전 · 문서 · 테스트**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.9` (KST `2026-12-24`) 일괄 갱신 (`scripts/bump-version.sh 0.6.9`), OAuth 소개 및 구버전 롤백 호환성 주의 문구 갱신
  - `src/http/tests.rs`: 프로토콜 `2025-11-25` 협상/폴백, 도구 에러 요약, `at_generation` AT 즉시 무효화, DCR LRU 보호·2단계 인증 실패 제한, OAuth 거절 진단 로그·살균·`redirect_host` 단위·회귀 테스트 추가
- **검증**
  - `cargo test --offline --quiet`: **215개 통과** (0 실패, 0 무시, v0.6.8 197개 대비 +18)
  - `cargo clippy --offline --all-targets --quiet`: 통과 (exit code 0)
  - `scripts/package.sh <출력폴더> --verify`: `mylord-mcp-v0.6.9.tar.gz` (`272K`, 파일 36개, `CHANGELOG.md` 미포함) 압축 해제 후 `release` 빌드(`2m 14s`, 경고 0건) 및 `mylord-mcp 0.6.9 (2026-12-24)` 버전 접두어 검증 통과
  - Cross-Family Review: `91477c2`(`S4-rev1` → `S4-fix1` → `S4-rev2` `pass`), `1be493e`(`S1-rev1` → `S1-fix1` → `S1-rev2` → `S1-fix2` → `S1-rev3` `pass`)

---

## v0.6.8 (2026-12-23)

OAuth 2.1 인증 보안 보완(Refresh Token 회전·재사용 탐지, 퇴출 클라이언트 Access Token 거부, 중복 인증 차단)과 MCP 커넥터·승인 화면 아이콘 및 CSP 개선을 포함한 보안·기능 릴리스입니다.

- **보안 강화 (OAuth 2.1)**
  - `src/http/oauth.rs`: Refresh Token 1회용 회전 및 재사용 탐지 도입 — `OAuthClient`에 `refresh_token_hashes`(SHA-256 hex 해시만 저장, 클라이언트당 최대 8개 FIFO)·`refresh_rotation_enabled`(`#[serde(default)]` 레거시 호환) 추가, `oauth_clients` 락 안에서 회전·영속화·실패 롤백을 원자적으로 수행. 재사용 탐지 시 활성 RT 전량 폐기 후 저장 실패하면 메모리 폐기를 유지한 채 오류 로그와 `500 server_error` 반환, 저장 성공 시 `400 invalid_grant` 반환. 기존 미회전 레거시 클라이언트는 1회 수락 후 자동 전환
  - `src/http/mod.rs` · `src/http/mcp.rs` · `src/http/sse.rs`: `token_matches`·`check_auth`를 `async`로 전환해 OAuth Access Token 검증 시 `client_id`의 현재 등록 존재 여부 확인 (`oauth-clients clear`·LRU/만료 퇴출 후 기존 AT 즉시 `401` 거부, 정적 `auth_token` 상수시간 비교 유지)
  - `src/http/oauth.rs`: 토큰 엔드포인트에서 `Authorization: Basic` 헤더와 폼 본문 `client_secret`이 동시에 전달되면 `401 invalid_client`로 중복 인증 거부
- **아이콘 · 승인 UI · CSP 개선**
  - `src/http/assets/` · `src/http/mod.rs` · `src/http/mcp.rs` · `src/http/oauth.rs`: 내장 아이콘 에셋(`favicon.ico`, `icon-192.png`, `apple-touch-icon.png`) 추가 및 정적 라우트(`/favicon.ico`, `/favicon.png`, `/icon.png`, `/icon-192.png`, `/logo.png`, `/apple-touch-icon.png`, `/apple-touch-icon-precomposed.png`) 제공, `initialize` 응답 `serverInfo.icons`·`.well-known/*` `logo_uri` 노출, 루트(`/`) HTML 테마 적응형 카드 및 승인 페이지 아이콘 적용, 아이콘 관련 404 경로 로그 추가
  - `src/http/oauth.rs`: `authorize_page_headers` CSP에서 OAuth 리다이렉트 폼 제출을 차단하던 `form-action` 제거 및 `img-src 'self'` 추가
- **업그레이드 · 롤백 주의**
  - `OAuthClient`의 `#[serde(deny_unknown_fields)]` 제약으로 인해 `v0.6.8`에서 새 필드가 기록된 `~/.local/share/mylord-mcp/oauth-clients.json`으로 `v0.6.7` 이하 버전에 롤백하면 저장소 로드에 실패합니다. 업그레이드·롤백 전 `oauth-clients.json`을 먼저 백업해 두세요(`README.md` 반영 완료).
- **버전 · 문서 · 테스트**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.8` (KST `2026-12-23`) 일괄 갱신 (`scripts/bump-version.sh 0.6.8`), OAuth 회전 안내 및 롤백 전 `oauth-clients.json` 백업 주의 반영
  - `src/http/tests.rs`: Refresh Token 회전·재사용 전량 폐기·저장 실패 `500`·레거시 1회 마이그레이션·퇴출 클라이언트 AT 거부·Basic+body 중복 인증 거부·PKCE/code/정적 토큰 채널·라우터 무토큰 `401`·아이콘/CSP 단위 및 통합 테스트 추가
- **검증**
  - `cargo test --offline --quiet`: **197개 통과** (0 실패, 0 무시, v0.6.7 190개 대비 +7)
  - `cargo clippy --offline --all-targets --quiet`: 통과 (경고 0건)
  - `cargo build --release --offline`: 통과 (`1m 13s`, 경고 0건)
  - `scripts/package.sh <출력폴더> --verify`: `mylord-mcp-v0.6.8.tar.gz` (`264K`, 파일 36개, `CHANGELOG.md` 미포함) 압축 해제 후 `release` 빌드(`2m 18s`) 및 `mylord-mcp 0.6.8 (2026-12-23)` 버전 접두어 검증 통과
  - Cross-Family Review (`S3-rev1` → `S3-fix1` → `S3-rev2`): `a-AI` 최종 `pass` (`none`)

---

## v0.6.7 (2026-12-23)

기존 도구 18개 수를 유지하면서 선택 파라미터 확장 중심으로 다중 읽기·Git 검증·탐색·동기 대기 호출 횟수를 최소화한 기능 릴리스입니다.

- **기능 추가**
  - `src/tools/git.rs` · `src/tools/mod.rs`: `git_diff`에 `stat_only`(`--stat`) 및 `base_ref`(기준 커밋/브랜치 대비 비교) 추가, `git_status`에 `include_head`(`HEAD: <short_sha>` 또는 `(unborn)`) 추가
  - `src/tools/code.rs` · `src/tools/mod.rs`: `read_symbol`에 `names[]` 다중 심볼 배치 조회 추가 (최대 16개, `name`/`start_line`과 상호 배타, `name@start_line` 지원, 파일 1회 파싱, 일부 실패/모호 시 나머지 계속)
  - `src/tools/search.rs` · `src/tools/file.rs` · `src/tools/mod.rs`: `grep_search`에 `files_only` 모드 추가 (파일별 매칭 줄 수 `<rel_path> (<count> hit(s))` 집계, 최대 500파일·출력·15초 제한, `cursor` 조합 차단), `list_dir`에 `max_depth` 탐색 깊이 제한 추가
  - `src/tools/file.rs` · `src/tools/mod.rs`: `view_file`에 `files[]` 다중 파일 배치 읽기 추가 (최대 16개, 항목별 `start_line`/`end_line`/`tail`, `view_one_file` 헬퍼 공유, 부분 실패 섹션 `[error]` 표시 후 나머지 계속, 감사 메타 기록)
  - `src/config.rs` · `src/http/mod.rs` · `src/tools/jobs.rs` · `src/tools/mod.rs`: `config.toml`에 `max_sync_wait_secs`(기본 `25`, 허용 범위 `5..=120`) 추가 및 `ToolCtx`를 통해 `run_command`/`job_status`의 동기 대기 상한·cap 안내 문구에 반영
- **교차 리뷰 반영 · 안정성 보강**
  - `src/tools/git.rs`: 비문자열 `base_ref` 타입 오류 반환(`base_ref must be a string`) 및 `base_ref` 사용 시 `--` 구분자 1회 강제로 경로명 오해석·`staged` 조합 우회 차단
  - `src/tools/file.rs`: `list_dir`의 `max_depth` 탐색을 DFS(`Vec::pop`)에서 BFS(`VecDeque::pop_front`)로 전환해 깊은 단일 분기가 1,000건 상한을 채워도 얕은 형제 항목이 누락되지 않도록 개선
  - `src/tools/file.rs` · `src/tools/code.rs`: `view_file(files[])` 및 `read_symbol(names[])`에 `join_budgeted_sections`(water-filling 예산 배분 + 섹션 첫 줄 헤더 보존) 적용해 `max_output` 초과 시 중간 항목이 사라지는 문제 방지
- **버전 · 문서 · 테스트 · 저장소**
  - `.gitignore`: 임시 지휘 기록 디렉터리 `workflow/` 추가
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.7` (KST `2026-12-23`) 일괄 갱신 (`scripts/bump-version.sh 0.6.7`) 및 도구 표·설정 안내 반영
  - `src/config.rs` · `src/tools/tests.rs`: `git_diff`/`git_status`, `read_symbol(names[])`, `grep_search(files_only)`, `list_dir(max_depth)` BFS, `view_file(files[])` 예산 배분, `max_sync_wait_secs` 검증 등 단위·회귀 테스트 추가
- **검증**
  - `cargo test --offline --quiet`: **190개 통과** (0 실패, 0 무시, 0 제외, v0.6.6 174개 대비 +16)
  - `cargo clippy --offline --all-targets --quiet`: 통과 (경고 0건)
  - `cargo build --release --offline`: 통과 (경고 0건, `1m 13s`)
  - `./scripts/package.sh <임시폴더> --verify`: `mylord-mcp-v0.6.7.tar.gz` (`205K`/`208K`, 파일 33개, `CHANGELOG.md` 미포함) 압축 해제 후 `release` 빌드 및 `mylord-mcp 0.6.7 (2026-12-23)` 버전 접두어 검증 통과 (임시 폴더 정리 완료)
  - Cross-Family Review (`S6-rev2`): `a-AI` · `b-AI` 모두 `pass` (`none`)

---

## v0.6.6 (2026-12-23)

다중 파일 정확 치환 도구 `multi_replace` 추가, 편집 실패 복구 힌트·안전 상한 보강 및 `read_symbol` 유사 후보 안내를 도입한 기능 릴리스입니다.

- **기능 추가**
  - `src/tools/file.rs` · `src/tools/mod.rs`: 다중 파일 치환 도구 `multi_replace` 추가 — `files[]` 전체를 디스크 쓰기 전에 사전 검증(최대 64개, 원본/치환 후 총 16 MiB 상한, canonical 경로·inode 중복 차단, 비객체 원소 및 빈/공백 `file_path` 선검사)하고, 순차 `atomic_write` 실패 시 이전 파일을 역순 베스트 에포트 롤백해 실제 디스크 상태를 보고 (`AuditMeta` 2단계 실패 시 `[aborted]` 기록, no-op 파일은 쓰기/롤백 생략)
  - `src/tools/file.rs`: `encode_with_source_enc`·`PreparedFile`·`prepare_file_edits`·`read_file_for_edit`·`verify_plans_fresh` 공통 헬퍼 분리로 `replace_file_content`와 `multi_replace`의 인코딩·줄바꿈·권한 보존 계약 공유
- **개선 · 안정성 보강**
  - `src/tools/file.rs`: `read_file_for_edit`에서 열린 fd 기준 `metadata()`·`!md.is_file()` 재확인 및 `file.take(max + 1)` 읽기 상한으로 TOCTOU·대용량 읽기 초과 방지, `verify_plans_fresh`로 2단계 쓰기 직전 변경 예정 파일의 크기·`mtime`·`dev`·`ino` 변동 여부를 검사해 외부 편집 덮어쓰기 방지
  - `src/tools/file.rs`: `apply_one_edit` 루프 내부에 `enc_bom_len`·`encoded_len_for_enc` 기반 `max_out_bytes` 조기 차단 및 초기 `String::with_capacity` 상한 제한을 적용하고, 중복·범위 밖 매칭 줄 번호 변환 전 `.take(10)` 제한 및 `format_line_numbers(lines, total)` 전체 건수 기준 `... (+N more)` 표기로 대량 매칭 `O(N²)` 정체 방지
  - `src/tools/file.rs`: `replace_file_content`/`multi_replace` 실패 시 중복 매칭의 전체 파일 기준 1-based 줄 번호(최대 10개 + `... (+N more)`)와 0건 매칭 3단계 힌트(범위 밖/경계 걸침 일치, 들여쓰기·후행 공백 정규화 일치, 근접 줄 스니펫) 추가 — `whitespace_match_hint`·`nearest_line_hint` 공통 상한(`HINT_MAX_SCAN_BYTES` 2 MiB, `HINT_MAX_SCAN_LINES` 20,000줄, `HINT_MAX_LINE_BYTES` 512B) 적용, 짧은 1~4자 줄(`}`, `;`, `=`) `contains` 오탐 방지(`min_chars >= 5`, 길이 비율 `>= 0.5`, 임계값 `0.55`) 및 접두+접미 공통 길이 반영, 전체 공백 `target_content` 오탐 방지, minified/한글 줄 선절단 처리
  - `src/tools/file.rs`: `replace_file_content`의 빈/공백 `file_path` 선검사(`file_path is required`) 및 `atomic_write` 호출부 불필요 `.map_err` 정리
  - `src/tools/code.rs`: `read_symbol` 미발견 시 `name`·`qualified_name`·`"{kind} {name}"`·`"{kind} {qualified_name}"` 대소문자 무시 유사 후보 최대 8개(정확·접두·부분 일치 순, 줄 번호만 다른 정확 일치 우선, `isError=true` 유지) 반환
  - `src/tools/mod.rs`: `replace_edit_item_schema()` 헬퍼 분리, `multi_replace` 도구 설명 유도 문구 및 `replace_file_content → multi_replace` 사용 유도 설명 개선, `summarize_args`에 `files=... edits=...` 기록
  - `src/config.rs` · `Cargo.toml` · `README.md`: 기본 도구 18개(읽기 11 / 쓰기 7), `read_only` 쓰기/실행 6개 주석, `multi_replace` 안내 및 `read_symbol` 유사 후보 안내 반영
- **버전 · 문서 · 테스트**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.6` (KST `2026-12-23`) 일괄 갱신 (`scripts/bump-version.sh 0.6.6`)
  - `src/http/tests.rs` · `src/tools/tests.rs`: `tools_count == 18` 등 기존 단언 갱신, 미사용 `WriteBatchFailure` import 제거, `multi_replace`(인코딩·권한·중복/하드링크·파일 수 65개 초과·누적 `raw`·UTF-8/UTF-16LE `allow_multiple` 증폭·외부 변경 중단·no-op/롤백·`[aborted]` `AuditMeta`), 힌트 상한·오탐 방지·접두 차이(`let`↔`var`), `read_file_for_edit` 비정규 파일 fd, `read_symbol` 유사 후보 테스트 추가
- **검증**
  - `cargo test --offline --quiet`: **174개 통과** (0 실패, 0 무시, 0 제외, 경고 0건, v0.6.5 163개 대비 +11)
  - `cargo clippy --offline --all-targets --quiet`: 통과 (경고 0건)
  - `cargo build --release --offline`: 통과 (경고 0건)
  - `./scripts/package.sh <임시폴더> --verify`: `mylord-mcp-v0.6.6.tar.gz` (`196K`, 파일 33개, `CHANGELOG.md` 미포함) 압축 해제 후 `release` 빌드 및 `mylord-mcp 0.6.6 (2026-12-23)` 버전 접두어 검증 통과 (임시 폴더 정리 완료)

---

## v0.6.5 (2026-12-22)

`scripts/install-hooks.sh`(`.git/hooks/pre-commit`)와 `scripts/package.sh`의 `SIGPIPE(141)` 조기 종료 레이스 버그 수정 및 버전 갱신 패치입니다.

- **버그 수정 · 안정성 개선**
  - `scripts/install-hooks.sh`: `set -euo pipefail` 환경에서 `awk`가 첫 일치 직후 `exit`하며 파이프를 닫아 `git show`가 `SIGPIPE(141)`를 받던 레이스 버그 수정 — `extract_cargo_ver`, `extract_lock_ver`, `README.md` 버전 검사에서 조기 `exit`을 제거하고 `found` 플래그로 EOF까지 소비하도록 변경해 실제 `git show` 실패 감지는 유지하면서 오탐/중단 방지 (`.git/hooks/pre-commit` 재설치 완료)
  - `scripts/package.sh`: 압축 구조·오염 검사에서 `tar -tzf "$ARCHIVE" | grep -q...` 파이프가 오염 항목 발견 시 조기 종료하며 `tar`에 `SIGPIPE(141)`를 유발해 검사를 건너뛸 수 있는 문제 수정 — `LISTING="$(tar -tzf "$ARCHIVE")"`로 목록을 1회만 수집한 뒤 here-string(`<<< "$LISTING"`)으로 검사·파일 수 집계를 수행하도록 개선
- **버전 · 문서**
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.5` (KST `2026-12-22`) 일괄 갱신 (`scripts/bump-version.sh 0.6.5`)
- **검증**
  - `bash -n` 구문 검사 및 `scripts/install-hooks.sh` ↔ `.git/hooks/pre-commit` 일치 확인
  - `.git/hooks/pre-commit` 100회 반복 실행 실패 `0/100`, `README.md` 파이프라인 `PIPESTATUS` 비정상(`0 0` 외) `0/50`
  - `scripts/package.sh` 임시 폴더 패키징(`184K`, 파일 33개, `CHANGELOG.md` 미포함) 및 오염 목록(`stray/`, `.bak`, `target/`) 검출·정상 목록 통과 확인
  - `cargo test --offline --quiet`: **163개 통과** (0 실패, 0 무시)

---

## v0.6.4 (2026-12-22)

MCP 프로토콜 버전 상향(`2025-06-18`), 심볼 단위 코드 탐색 도구 2종 추가(기본 도구 15개 → 17개), 명령 출력 온라인 요약기·경계 추적 디코딩 도입, 인스턴스 격리 및 `doctor`/OAuth/SSE/도구 안정성 보강 릴리스입니다.

- **기능 추가**
  - `src/tools/code.rs` · `src/tools/mod.rs` · `README.md`: 심볼 단위 탐색 도구 2종 추가 — `code_outline`(Rust · Python · JS/TS 파일의 심볼 종류·이름·줄 범위 조회, 불확실 항목 `(est)` 표시), `read_symbol`(지정 심볼 코드만 줄 번호와 함께 조회, 동명 후보 다수 시 목록 반환)
  - `src/tools/jobs.rs` · `src/tools/mod.rs`: `run_command` / `job_status`에 `full` 파라미터 및 온라인 스트림 요약기(`StreamSummarizer` / `StreamReaderCtx` / `read_capped`) 도입 — 약 200줄 또는 16KB 초과 시 처음 20줄·오류(`error|warning|failed|panic` 앞뒤 2줄)·마지막 40줄만 반환하고 전체 로그는 파일로 저장(`full: true`로 원문 조회), 실행 중 `job_status` 폴링은 `snapshot_summarizer`로 최근 10줄과 오류/경고 건수 반환, 미사용 로그 정리(`cleanup_unused_job_log`) 추가
  - `README.md`: 런타임 마지막 접속 주소 기록 파일 `~/.local/share/mylord-mcp/last_url` (`0600`) 안내 추가
- **개선 · 버그 수정 · 안정성 강화**
  - `src/tools/mod.rs`: `PROTOCOL_VERSION`을 `"2024-11-05"` → `"2025-06-18"`로 상향, 내장 도구 17종 등록 및 `builtin_annotations` 순수 로컬 조회(`ann_readonly_local()`) 11종 매핑, 도구 설명 간결화 및 `summarize_args`에 `code_outline`(`file_path`)·`read_symbol`(`file_path`, `name`)·`full=true` 기록 추가
  - `src/tools/mod.rs`: `detect_x11_display` 추가 및 `apply_gui_env` 개선 — `DISPLAY=":0"` 고정 대신 `/tmp/.X11-unix`의 `X0` 또는 가장 낮은 번호의 X11 소켓을 감지해 설정
  - `src/tools/file.rs`: `tool_view_file` 출력 절단 시 `last < total`일 때만 `continue with start_line=...`을 표시하고 파일 끝에 도달하면 `(end of file reached)`로 안내. `tool_list_dir`는 1,000건 도달 시 `read_dir` 루프에서 조기 중단하고 `truncate_middle(out, ctx.max_output)` 적용
  - `src/tools/search.rs`: `tool_find_by_name` 결과에 `truncate_middle(out, ctx.max_output)` 적용, `tool_grep_search`에서 잘못된 `include` 글롭을 무시하던 동작을 `invalid include glob` 오류 반환으로 수정하고 하단 안내 문구에서 `st.full`(출력 상한)을 `st.capped`(건수 상한)보다 우선 표시하도록 순서 수정
  - `src/tools/path.rs`: `floor_boundary`·`ceil_boundary`를 `pub(super)`로 공개 및 테스트 전용 단일 줄 UTF-8 경계 축약 헬퍼 `truncate_line_utf8`(`#[cfg(test)]`) 추가
  - `src/tools/jobs.rs`: UTF-8 멀티바이트 중간 절단 보정(`utf8_skip_leading_cont`, 최대 3바이트) 및 경계 추적 디코딩(`DecodedSegment`, `decode_utf8_lossy_with_bounds`, `decode_cp949_with_bounds`, `decode_segment_with_bounds`) 도입 — `(raw_offset, utf8_offset)` 매핑으로 CP949/UTF-8 혼합·절단 시 깨짐 최소화 및 종료 코드·stderr 유지
  - `src/config.rs` · `src/tools/mod.rs` · `src/tools/jobs.rs` · `README.md`: 웹 AI 클라이언트/프록시 타임아웃 방지를 위해 `run_command`/`job_status`의 1회 MCP 동기 대기 상한(`wait_secs`)을 `25`초로 제한(`job_status` 기존 `60`초)하고 `max_command_timeout` 및 `BRIDGE_EXAMPLE` 주석 갱신
  - `src/lifecycle.rs`: `MYLORD_MCP_CONFIG` / `XDG_*` 분리 실행 시 기존 systemd 서비스를 건드리지 않도록 격리 개선(격리 테스트 전용은 `mylord-mcp run`), `proc_matches_instance` · `find_instance_server_pids` · `stop_direct_servers`로 해당 인스턴스 서버 프로세스만 탐색·종료, `is_cloudflared_for_port` · `cleanup_leftovers`로 포트 기준 `cloudflared` 잔여 프로세스 정리 정밀화
  - `src/main.rs` · `src/doctor.rs`: `print_status` 및 `doctor` 생존 여부 판정에 `state.json` `boot_id`와 `current_boot_id()` 대조를 추가해 재부팅 후 PID 재사용 오판 방지, `doctor`의 `disabled_tools` 검사에서 `prefix` 없는 브리지의 `only_tools` 도구를 유효 항목으로 인정해 오탐 경고 제거
  - `src/main.rs` · `src/doctor.rs` · `src/version.rs`: 공용 `version::label` 헬퍼 도입, `BUILD_DATE` 표기 및 `is_build_mismatch` 추가 — 비-git(`unknown`) 빌드끼리도 유효한 `build_date`가 다르면 불일치 경고 표시(날짜 누락/`"unknown"` 및 동일 커밋 git 빌드의 날짜 차이는 오탐 없음)
  - `src/http/oauth.rs`: `handle_oauth_token`에서 JSON 요청의 `null` 파라미터 제외 및 빈 문자열 `client_secret`을 미지정(`None`)으로 처리
  - `src/http/sse.rs`: `sse_stream`의 `DropGuard::drop`에서 `tokio::runtime::Handle::try_current()` 확인 후 `handle.spawn`을 호출하도록 변경해 런타임 외부 드롭 시 패닉 방지
  - `src/audit.rs`: 비밀값 마스킹 키 패턴에 `_APIKEY` 추가 및 값 토큰 경계 문자(`"`, `'`) 처리 보강
  - `Cargo.toml` · `Cargo.lock` · `README.md`: 버전 `0.6.4`(KST 2026-12-22) 일괄 갱신 및 도구 분류 안내 명확화(`readOnlyHint` 기준 읽기 11개·쓰기 6개, `job_status`는 `read_only = true`에서 조회 가능하나 `input`/`eof` 차단)
- **테스트**
  - 전체 단위 테스트 `cargo test --offline`: 129개 → **163개 통과** (0 실패, 0 무시, +34개)
  - 주요 신규/보강 테스트:
    - `code_outline` / `read_symbol` (Rust·Python·JS/TS, 중첩 제네릭·배열 타입, 권한·경로 가드·엣지 케이스)
    - 온라인 요약·단일 절단·인코딩 경계 (CP949 홀수 오프셋/장문 줄, 잘못된 UTF-8 `0xff`, 다중 `\r` 제거, `running` 최근 10줄, `wait_secs` 25초 상한, `full=true`, 미사용 로그 정리)
    - `is_build_mismatch_handles_git_and_nongit_dates`, `README.md` 패키지 버전 참조 일치 검증
    - `instance_matching_isolates_custom_config_and_data_dirs`, `cloudflared_matcher_scopes_to_port_when_isolated`, `oauth_public_client_accepts_empty_or_null_secret_and_rejects_nonempty`, `initialize_protocol_version_negotiation_falls_back_to_latest`, `detect_x11_display_requires_existing_socket`, `masks_apikey_suffix_and_preserves_closing_quote_in_url_token`, `p3_consistency_job_status_timeout_grep_include_and_view_eof_truncation`

---

## v0.5.4 (2026-12-22)

OAuth 연결 승인 웹페이지(`/oauth/authorize`) UI 전면 개편 및 시스템 다크/라이트 테마 자동 전환 패치입니다.

- **개선**
  - `src/http/oauth.rs`: `AUTHORIZE_HTML`·`render_authorize`를 JavaScript 없이 `<meta name="color-scheme" content="light dark">` 및 `@media(prefers-color-scheme:dark)`로 OS/브라우저 테마에 맞춰 라이트·다크 모드가 자동 전환되도록 개편
  - `src/http/oauth.rs`: 헤어라인 테두리, 인라인 SVG 방패 아이콘, `Pretendard` 우선 시스템 폰트 스택, `<dl>` 메타 정보(`클라이언트` / `돌아갈 호스트`), 명시적 `<label for="token">`, `autocomplete="current-password"`, `spellcheck="false"`, 아이콘 포함 `role="alert"` 오류 배너, 하단 `mylord-mcp token` 안내 칩, 반응형 레이아웃(`400px` 이하 세로 스택, `min-height: 100svh`), `@media(prefers-reduced-motion:reduce)` 적용 (기존 CSP·`html_escape`·`/oauth/authorize` 폼 계약 유지)
  - `src/http/oauth.rs`: `연결 승인` 버튼 호버·클릭 색상 적용 (라이트: 기본 `#14181f` → 호버 `#2563eb` → 클릭 `#1d4ed8` / 다크: 기본 `#eef0f4` → 호버 `#60a5fa` → 클릭 `#3b82f6`)
- **테스트**
  - 회귀 단위 테스트 1건 추가 (`authorize_page_supports_system_color_scheme_and_escapes_fields`) — `color-scheme`·다크 미디어 쿼리·버튼 호버/클릭 색상 변수 및 규칙·미치환 플레이스홀더/`<script` 미포함·HTML 이스케이프·`role="alert"` 검증 (전체 128개 → **129개 통과**)

---

## v0.5.3 (2026-12-22)

코드 리뷰 지적 사항 5건에 대한 버그 수정·레이스 차단, 회귀 테스트 보강 및 날짜 기준 KST 통일 패치입니다.

- **버그 수정 · 안정성 개선**
  - `src/tools/file.rs`: `write_to_file`(`tool_write_file`)에서 `content` 필수 문자열 검증 및 `overwrite` 엄격 불린 파싱(`null`→`true`, 비불린 거부)을 추가해 누락·오타 인자로 인한 0바이트 덮어쓰기 및 의도치 않은 덮어쓰기 차단
  - `src/util.rs` · `src/http/mod.rs` · `src/lifecycle.rs`: `current_boot_id()`(`/proc/sys/kernel/random/boot_id`)를 추가하고 `state.json`에 `boot_id`를 기록. 재부팅 후 잔존 `state.json`(`stale_state`) 정리 시 `boot_id`가 누락·빈 값·`null`이거나 현재 부팅 ID와 일치하지 않으면 기록된 PGID 시그널 전송을 차단 (`state.json` 삭제·`cloudflared` argv 정리·Tailscale Funnel 해제는 유지)
  - `src/http/oauth.rs`: `oauth_client_authenticated`에서 `last_used_at` 영속화 시 `st.oauth_clients` 뮤텍스 가드를 해제하지 않은 채 `spawn_blocking(...).await`를 완료하도록 수정해 동시 DCR 등록(`handle_oauth_register`)의 `oauth-clients.json` 덮어쓰기 유실 레이스 제거
  - `src/tools/jobs.rs`: `ManagedJob::stdin_closed`를 `Arc<AtomicBool>`로 전환하고 `StdinWriteGuard`(`Drop` 가드)로 락 밖 `stdin` 쓰기를 감싸, 요청 취소(Future drop) 시에도 파이프를 닫고 `stdin_closed = true`를 동기적으로 기록(영구 `"busy with another write"` 잠금 및 `stdin: open` 오보고 방지)
  - `src/tools/file.rs` · `src/tools/git.rs`: `replace_file_content`의 `edits`·충돌 최상위 키 및 `git_commit`의 `files`에 명시적 JSON `null` 전달 허용
- **빌드 · 스크립트**
  - `build.rs` · `scripts/bump-version.sh`: 빌드 날짜 및 버전 갱신 날짜를 UTC(`date -u`)에서 KST(`TZ=Asia/Seoul date`) 기준으로 전환
- **테스트**
  - 회귀 단위 테스트 5건 추가 (`write_file_validates_content_and_overwrite_types`, `recorded_pgids_filtered_by_boot_id`, `concurrent_token_refresh_and_register_preserve_all_clients`, `interactive_job_status_cancelled_stdin_write_closes_stdin`, `replace_file_content_and_git_commit_accept_null_optional_fields`) — 전체 123개 → **128개 통과**

---

## v0.5.2 (2026-12-21)

전체 코드 감사 기반 버그 수정, 보안·규격 강화 및 대규모 모듈 분리(`src/http/`, `src/tools/`) 릴리스입니다.

- **버그 수정**
  - `src/audit.rs`: 비ASCII `job_id`로 `mylord-mcp logs -c` 조회 시 바이트 슬라이싱 패닉 발생 수정(`truncate_chars(j, 8)` 적용)
  - `src/tunnel.rs`: `tx_shared` 미해제로 `cloudflared` 조기 종료 시 35초 타임아웃까지 대기하던 버그 수정, `PgidDropGuard` 및 실패/취소 시 PGID(`-pid`) 정리 추가
  - `src/bridge.rs`: 자동 재시작 1회 실패 시 도구 소유권(`owns`)이 영구 소실되던 문제 수정(사전 `clear_state` 제거), `status()`/`pgid()`에서 종료된 자식 회수로 stale PGID 방지, `PgidDropGuard` 추가
  - `src/main.rs` · `src/http/mod.rs` · `src/lifecycle.rs`: 기동 중 `SIGINT`/`SIGTERM` 수신 시 브리지/터널 고아 누수 방지, 종료 후 `state.json` 재생성 레이스 차단(`shutting_down` + `state_file_lock`), `/proc/<pid>/stat` 검증 기반 안전한 PGID 정리 및 비정상 종료(`stale_state`) 복구, 유휴 REPL 회수 주기 5분으로 단축
  - `src/tools/search.rs`: `grep_search` 커서 페이징 버그 수정(절대 경로 `/...` 거부, 타임아웃 시 실제 스캔 줄 번호 기록 및 진행 위치 우선 반환, `context > 0` + 출력 상한 시 미완성 컨텍스트 롤백 및 첫 히트/커서 보장)
  - `src/tools/jobs.rs`: `job_status`의 `stdin` 반환 레이스(`!job.stdin_closed`) 수정, `INTERACTIVE_SPAWN_LOCK`으로 동시 REPL 4개 상한 TOCTOU 차단, `prune_idle_interactive_jobs` 통합 병렬 회수, 종료된 Job의 `elapsed` `finished_at` 기준 고정
  - `src/tools/file.rs` · `src/tools/git.rs` · `src/util.rs`: 단일 초장문 줄 `max_output_bytes` 우회 및 `git()` 무제한 메모리 읽기 방지(`read_line_capped`, `read_head_tail_capped`), 신규 파일 `atomic_write` 권한 `0644`(umask 반영·world-writable 방지), CRLF 파일 단일 줄→멀티라인 치환 시 CRLF 보존, `checked_repo_file(".")` 빈 pathspec 오류 수정, `is_executable_file` `X_OK` 검사 및 공용 `is_pid_alive` 통합
  - `src/tailscale.rs` · `src/lifecycle.rs` · `src/config.rs` · `src/doctor.rs`: `enable_funnel` 타임아웃 25초 확대 및 `disable_funnel` 실패 경고, `start`/`restart` 자동 로그 추적 시 현재 기동 Invocation 커서(`--since` 폴백) + `--no-tail` 적용으로 이전 실행 로그 혼입 방지, `CommandsFollower` 로테이션 직전 잔여 줄 드레인, `MYLORD_MCP_CONFIG`+systemd 주의 경고 및 Wayland/X11 클립보드 안내 분기, `config.toml` `public_url`/문자 수 `auth_token`/`call_timeout` 검증 및 멀티라인 키 값 교체 수정, `doctor` `disabled_tools` 오타 경고 추가
- **보안 · 안정성 · 구조 개선**
  - `src/audit.rs`: `is_shell_var_ref()` 도입으로 단일 따옴표(`'$secret'`) 및 `"$1$salt$hash"` 리터럴 마스킹 우회 차단, `(Proxy-)Authorization: Bearer|Basic|Token`, `X-API-Key:`, `curl -u`/`--user` 마스킹 추가
  - `src/http/`: `/oauth/authorize` 보안 헤더(`Content-Security-Policy`의 `form-action`/`frame-ancestors`에 등록 `redirect_uri` origin 허용, `Referrer-Policy: no-referrer`)·승인 화면 요청 로그·실패 속도 제한(60초당 10회 → `429`), `redirect_uri` 역슬래시/`%`/잘못된 IPv6 거부, `Authorization` 스킴 대소문자 무시, JSON-RPC 2.0 빈 배치·비객체 `400 -32600`, `initialize` 시 항상 새 `Mcp-Session-Id` 발급, SSE 세션/태스크 상한·5초 `tx.send` 타임아웃·`shutdown_notify` 종료 연동
  - `src/http/oauth.rs`: OAuth DCR 클라이언트 `created_at`/`last_used_at` 추가(기존 v1 저장소 하위 호환), 180일 만료 정리 및 상한(256) 도달 시 LRU 자동 퇴출
  - `src/bridge.rs`: 외부 브리지 도구 응답에 `max_output_bytes` 상한(`cap_bridge_result`) 적용
  - `src/tools/mod.rs`: `opt_u64`/`opt_usize` 엄격 숫자 파라미터 검증(`view_file`, `replace_file_content`, `grep_search`, `run_command`, `job_status`, `git_log`에서 음수·잘못된 타입 명시적 에러 반환)
  - 거대 단일 파일 `src/http.rs` → `src/http/{mod,oauth,mcp,sse,tests}.rs`, `src/tools.rs` → `src/tools/{mod,path,file,search,jobs,git,tests}.rs` 분리
- **테스트**
  - 회귀 및 기능 단위 테스트 25건 추가 (전체 98개 → **123개 통과**), `cargo fmt --check` 및 `cargo clippy --all-targets -- -D warnings` 통과

---

## v0.5.1 (2026-12-21)

MCP 표준 도구 메타데이터 호환성 강화 및 로그 문서 정정 패치입니다.

- **추가**
  - 기본 내장 도구 15종에 MCP `annotations`(`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) 주입 — 순수 조회 9종 `readOnlyHint: true`·`openWorldHint: false`(중복 힌트 생략), REPL `input`/`eof`를 포함한 `job_status` 및 쓰기 5종 `readOnlyHint: false`
- **테스트**
  - `tools_registry_has_valid_mcp_annotations_for_all_builtin_tools` 단위 테스트 추가 (`ALL_TOOLS`·`WRITE_TOOLS` 정합성 및 `job_status` 예외 검증, 전체 98개 통과)
- **문서**
  - `README.md`에서 `summarize_args` 요약(`cursor`, `interactive=true`, `eof=true`, `input_bytes`)의 출력 위치를 `commands.jsonl`에서 systemd 서비스 로그(`mylord-mcp logs`) 기준으로 정정

---

## v0.5.0 (2026-12-21)

기존 도구 15개 구성 및 외부 의존성(`Cargo.toml`) 변경 없이 `src/tools.rs`를 확장했습니다.

- **신규**
  - `grep_search` `cursor` 옵션 추가: 무상태 정렬 DFS 커서 페이징(`next_cursor: <rel_path>:<line>`, 0건 타임아웃 시 `<rel_path>:0`), 경로 탈출 검증, 파일명 `:` 안전 파싱
  - `run_command` `interactive`, `idle_ms` 옵션 추가: 파이프 기반 대화형 REPL 세션 유지(`Stdio::piped()`, `PYTHONUNBUFFERED=1`), 출력 정적(`idle_ms`) 기반 조기 반환, 전환 시 `interactive: true` 및 `next_offset` 출력
  - `job_status` `input`, `eof`, `idle_ms` 옵션 추가: 락 외부 `stdin` 쓰기(5초 타임아웃)·EOF 전송, `tail_lines`/`log_offset` 생략 시 자동 증분 오프셋 출력, `interactive: true` 및 `stdin: open|closed` 상태 표시
  - `prune_idle_interactive_jobs` 추가 및 `run_housekeeping` 연동: 30분 이상 무활동 대화형 Job 자동 회수(`SIGTERM` → 1초 → `SIGKILL`)
- **변경**
  - 대화형 모드(`interactive: true` 또는 `input`/`eof` 지정)에서 `wait_secs` 기본값을 `5`초로 변경 (일반 모드는 기존과 동일하게 `run_command` 20초 / `job_status` 0초)
  - `job_list` 출력에 대화형 세션 구분용 `mode=repl` 컬럼 추가
  - `summarize_args` 서비스 로그(`mylord-mcp logs`) 요약에 `cursor`, `interactive=true`, `eof=true`, `input_bytes=<길이>` 반영 (`commands.jsonl` 포함 `input` 원문 미기록)
  - `try_reap_managed_job`, `tool_job_kill_impl`, `shutdown_all_jobs`에서 종료·강제 종료·서버 종료 시 `stdin` 파이프 즉시 해제
  - `read_capped`에서 로그 기록 직후 `last_output_at` 갱신 및 `output_notify` 알림(lost wakeup 방지)
- **보안 · 리소스 제약**
  - 동시 활성 대화형 Job 상한 **4개**, 유휴 TTL **30분**, 단일 `input` 최대 **256 KiB**
  - `read_only = true` 모드에서 `job_status`의 `input`/`eof` 전송 차단 (상태·로그 조회는 유지)
- **테스트**
  - 커서 페이징 중복·누락 0건 및 잘못된 커서 거부, `python3 -i -u` 왕복/EOF 종료/마스킹, `read_only` 차단, 동시 4개 상한 및 정리 단위 테스트 4건 추가 (전체 97개 통과)
