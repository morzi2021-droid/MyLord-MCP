//! 설정 파일(TOML) + 경로 관리.
//! - 설정: ~/.config/mylord-mcp/config.toml (0600)   (환경변수 MYLORD_MCP_CONFIG 로 변경 가능)
//! - 데이터: ~/.local/share/mylord-mcp/ (commands.jsonl, jobs/, state.json, oauth-clients.json)
//! - 보안 토큰은 첫 실행 때 자동 생성되며, 비어 있는 상태로는 서버가 시작되지 않는다.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use rand::TryRng;
use serde::{Deserialize, Serialize};

use crate::tools::WRITE_TOOLS;
use crate::util::{atomic_write_private, is_executable_file};

pub const DEFAULT_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const MIN_LOG_MAX_BYTES: u64 = 65_536;

fn default_max_sync_wait_secs() -> u64 {
    25
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub state_file: PathBuf,
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// 존재하는 가장 가까운 상위 경로까지 canonicalize 하고 나머지를 어휘적으로 정규화한다.
pub(crate) fn normalize_instance_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut cur = abs.clone();
    let mut tail = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&cur) {
            let mut out = real;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return normalize_lexical(&out);
        }
        let Some(name) = cur.file_name() else {
            return normalize_lexical(&abs);
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            return normalize_lexical(&abs);
        }
    }
}

/// 조회는 없는 경로를 만들거나 기존 권한을 변경하지 않는다.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuntimeDirAccess {
    Inspect,
    SecureExisting,
    Create,
}

impl Paths {
    fn config_file_from_env(val: Option<std::ffi::OsString>) -> PathBuf {
        val.filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                dirs::config_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("mylord-mcp")
                    .join("config.toml")
            })
    }

    pub fn detect() -> Self {
        let config_file = Self::config_file_from_env(std::env::var_os("MYLORD_MCP_CONFIG"));
        let data_dir = dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("mylord-mcp");
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self::for_instance(config_file, data_dir, &home)
    }

    fn for_instance(config_file: PathBuf, data_dir: PathBuf, home: &Path) -> Self {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let config = normalize_instance_path(&config_file);
        let default = Self::default_for_home(home);
        let state_file = if config == normalize_instance_path(&default.config_file) {
            data_dir.join("state.json")
        } else {
            let id = Sha256::digest(config.as_os_str().as_encoded_bytes());
            data_dir.join(format!("state-{}.json", URL_SAFE_NO_PAD.encode(id)))
        };
        Self {
            config_file,
            state_file,
            data_dir,
        }
    }

    /// 기본 인스턴스는 기존 데이터 위치를 유지하고, 별도 설정은 상태 파일과 같은 ID로
    /// 가변 데이터(OAuth, 감사 로그, Job 로그)를 분리한다.
    pub fn runtime_data_dir(&self) -> PathBuf {
        match self
            .state_file
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("state-"))
        {
            Some(id) => self.data_dir.join("instances").join(id),
            None => self.data_dir.clone(),
        }
    }

    /// XDG 상위 경로는 사용자 지정 위치로 존중하고, 앱 소유 경로만 FD 기준으로 확인한다.
    pub fn access_runtime_data_dir(&self, access: RuntimeDirAccess) -> Result<PathBuf> {
        self.open_runtime_data_dir(access)?;
        Ok(self.runtime_data_dir())
    }

    fn open_runtime_data_dir(&self, access: RuntimeDirAccess) -> Result<Option<std::fs::File>> {
        use std::io::ErrorKind;
        let runtime = self.runtime_data_dir();
        let base = self
            .data_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let create = access == RuntimeDirAccess::Create;
        if create {
            std::fs::create_dir_all(base)?;
        }
        let mut parent = match std::fs::File::open(base) {
            Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
            res => {
                res.with_context(|| format!("데이터 상위 경로 확인 실패: {}", base.display()))?
            }
        };
        let root = self
            .data_dir
            .file_name()
            .context("데이터 루트 이름이 없습니다")?;
        let tail = runtime.strip_prefix(&self.data_dir)?;
        for part in std::iter::once(root).chain(tail.iter()) {
            match crate::util::runtime_child_dir(
                &parent,
                part,
                create,
                access != RuntimeDirAccess::Inspect,
            ) {
                Ok(dir) => parent = dir,
                Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "런타임 디렉터리 확인 실패: {} ({part:?})",
                            runtime.display()
                        )
                    });
                }
            }
        }
        Ok(Some(parent))
    }

    /// The private instance directory itself is the stable lock inode: no PID file
    /// to unlink or replace, and a crashed process releases the lock in the kernel.
    pub(crate) fn lock_instance(&self) -> Result<std::fs::File> {
        let dir = self
            .open_runtime_data_dir(RuntimeDirAccess::Create)?
            .context("런타임 디렉터리가 없습니다")?;
        dir.try_lock().map_err(|err| {
            anyhow::anyhow!(
                "인스턴스 잠금 실패 (같은 설정/데이터 경로가 이미 사용 중일 수 있습니다): {err}"
            )
        })?;
        Ok(dir)
    }

    /// 링크를 따라가거나 없는 항목을 생성하지 않고 예상한 파일 종류만 허용한다.
    pub(crate) fn inspect_optional_entry(path: &Path, directory: bool) -> Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if (directory && m.is_dir()) || (!directory && m.is_file()) => Ok(()),
            Ok(_) => bail!(
                "런타임 데이터 경로 유형이 올바르지 않습니다: {}",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                Err(e).with_context(|| format!("런타임 데이터 확인 실패: {}", path.display()))
            }
        }
    }

    pub fn default_for_home(home: &Path) -> Self {
        let config_file = home.join(".config").join("mylord-mcp").join("config.toml");
        let data_dir = home.join(".local").join("share").join("mylord-mcp");
        Self {
            config_file,
            state_file: data_dir.join("state.json"),
            data_dir,
        }
    }

    pub fn matches_instance(&self, other: &Paths) -> bool {
        normalize_instance_path(&self.config_file) == normalize_instance_path(&other.config_file)
            && normalize_instance_path(&self.data_dir) == normalize_instance_path(&other.data_dir)
    }

    /// systemd 사용자 서비스가 사용하는 기본 설정/데이터 경로와 일치하는지 확인한다.
    pub fn is_default_instance(&self) -> bool {
        let Some(home) = dirs::home_dir() else {
            return true;
        };
        self.matches_instance(&Self::default_for_home(&home))
    }

    /// 프로세스 environ(NUL 구분)에서 MYLORD_MCP_CONFIG / XDG_* 를 읽어 인스턴스 경로를 복원한다.
    pub(crate) fn from_environ_bytes(
        raw: &[u8],
        fallback_home: &Path,
        proc_cwd: Option<&Path>,
    ) -> Self {
        let mut home_env: Option<PathBuf> = None;
        let mut cfg_env: Option<PathBuf> = None;
        let mut xdg_cfg: Option<PathBuf> = None;
        let mut xdg_data: Option<PathBuf> = None;
        for entry in raw.split(|&b| b == 0) {
            if let Some(v) = entry.strip_prefix(b"HOME=")
                && !v.is_empty()
            {
                let p = PathBuf::from(String::from_utf8_lossy(v).into_owned());
                if p.is_absolute() {
                    home_env = Some(p);
                }
            } else if let Some(v) = entry.strip_prefix(b"MYLORD_MCP_CONFIG=")
                && !v.is_empty()
            {
                cfg_env = Some(PathBuf::from(String::from_utf8_lossy(v).into_owned()));
            } else if let Some(v) = entry.strip_prefix(b"XDG_CONFIG_HOME=")
                && !v.is_empty()
            {
                let p = PathBuf::from(String::from_utf8_lossy(v).into_owned());
                if p.is_absolute() {
                    xdg_cfg = Some(p);
                }
            } else if let Some(v) = entry.strip_prefix(b"XDG_DATA_HOME=")
                && !v.is_empty()
            {
                let p = PathBuf::from(String::from_utf8_lossy(v).into_owned());
                if p.is_absolute() {
                    xdg_data = Some(p);
                }
            }
        }
        let home = home_env.as_deref().unwrap_or(fallback_home);
        let config_file = match cfg_env {
            Some(p) if p.is_relative() => proc_cwd.map(|c| c.join(&p)).unwrap_or(p),
            Some(p) => p,
            None => xdg_cfg
                .unwrap_or_else(|| home.join(".config"))
                .join("mylord-mcp")
                .join("config.toml"),
        };
        let data_dir = xdg_data
            .unwrap_or_else(|| home.join(".local").join("share"))
            .join("mylord-mcp");
        Self::for_instance(config_file, data_dir, home)
    }
}

/// 외부 MCP 서버(stdio) 브리지 설정 — config.toml 의 [[bridge]] 항목.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BridgeCfg {
    /// 식별용 이름 (영문 소문자/숫자/_/-)
    pub name: String,
    pub enabled: bool,
    /// 실행 파일 (PATH 검색 또는 절대 경로)
    pub command: String,
    pub args: Vec<String>,
    /// 자식 프로세스에 추가할 환경변수
    pub env: HashMap<String, String>,
    /// 노출 도구 이름 앞에 붙일 접두어 (예: "pw_" → pw_browser_click)
    pub prefix: String,
    /// 이 목록에 있는 도구만 노출 (접두어 제외한 원래 이름, 비어 있으면 전부).
    pub only_tools: Vec<String>,
    /// 노출하지 않을 도구 (접두어 제외한 원래 이름)
    pub disabled_tools: Vec<String>,
    /// 도구 호출 타임아웃(초)
    pub call_timeout: u64,
    /// 외부 도구 설명 길이 상한(글자). 0 이면 원문 그대로.
    pub max_description_chars: usize,
}

impl Default for BridgeCfg {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            command: String::new(),
            args: Vec::new(),
            env: HashMap::new(),
            prefix: String::new(),
            only_tools: Vec::new(),
            disabled_tools: Vec::new(),
            call_timeout: 60,
            max_description_chars: 160,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// "tunnel"(Cloudflare Quick Tunnel) | "tailscale"(Tailscale Funnel) | "local"(127.0.0.1 전용)
    pub mode: String,
    /// 로컬 바인딩 포트 (항상 127.0.0.1 에만 바인딩한다).
    pub port: u16,
    /// 상대 경로의 기준이 되는 작업 폴더.
    pub workspace: String,
    /// 인증 토큰 (Bearer / X-API-Key / ?token= / OAuth 승인 화면 입력값). 24자 이상 필수.
    pub auth_token: String,
    /// Tailscale Funnel 외부 포트 (443 | 8443 | 10000).
    pub tailscale_port: u16,
    /// mode=local 에서 리버스 프록시/고정 도메인을 직접 연결할 때의 공개 URL (예: https://pc.example.com).
    pub public_url: String,
    /// 허용할 브라우저 Origin 목록 (예: ["https://chatgpt.com", "https://claude.ai"]).
    /// 비어 있어도 Origin 헤더가 없는 비브라우저 클라이언트와 로컬 루프백/자기 public_base(public_url)는 허용된다.
    pub allowed_origins: Vec<String>,
    /// true(기본값)면 미등록 Origin (또는 Origin: null) 요청을 403 Forbidden 으로 차단한다.
    /// false 로 설정하면 경고 로그만 남기고 통과시킨다.
    pub enforce_origin: bool,
    /// true(기본값)면 MCP 2026-07-28 무상태 프로토콜(Dual Protocol)을 지원한다.
    /// false 로 끄면 v0.7.0 과 동일한 Legacy 전용 모드로 즉시 복귀한다(Kill Switch).
    pub modern_protocol: bool,
    /// true 면 쓰기/실행 계열 도구를 전부 끈다 (write_to_file, edit_file, run_command, job_control, git_commit).
    pub read_only: bool,
    /// 외부 MCP 브리지를 전체적으로 사용할지 여부(개별 [[bridge]].enabled 와 별개).
    pub bridges_enabled: bool,
    /// 개별로 끌 도구 이름 목록 (외부 브리지 도구의 노출 이름도 가능).
    pub disabled_tools: Vec<String>,
    /// run_command 가 사용할 셸. (LLM 은 POSIX 문법을 쓰므로 bash 를 기본값으로 한다)
    pub shell: String,
    /// true 면 `bash -lc` (로그인 셸 → /etc/profile 의 PATH 등을 읽음).
    pub shell_login: bool,
    /// run_command를 백그라운드 Job으로 전환하기 전 대기 상한(초). MCP 1회 호출은 타임아웃 방지를 위해 25초로 추가 제한된다.
    pub max_command_timeout: u64,
    /// run_command/job_read/job_control 동기 대기 상한(초). 5~120 범위, 기본 25.
    #[serde(default = "default_max_sync_wait_secs")]
    pub max_sync_wait_secs: u64,
    /// 도구 결과 하나의 최대 크기(바이트). 클수록 토큰을 많이 쓴다.
    pub max_output_bytes: usize,
    /// 단일 감사 로그(commands.jsonl) 최대 크기(바이트). 0이면 비활성, 0이 아니면 65536 이상.
    pub log_max_bytes: u64,
    /// 고아 Job 로그(jobs/*.log) 보관 일수. 0이면 자동 삭제 안 함.
    pub job_log_keep_days: u64,
    /// 외부 MCP 서버 브리지 ([[bridge]] 항목). read_only 모드에서는 사용하지 않는다.
    #[serde(rename = "bridge")]
    pub bridges: Vec<BridgeCfg>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: "tunnel".into(),
            port: 8780,
            workspace: dirs::home_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".into()),
            auth_token: String::new(),
            tailscale_port: 8443,
            public_url: String::new(),
            allowed_origins: Vec::new(),
            enforce_origin: true,
            modern_protocol: true,
            read_only: false,
            bridges_enabled: true,
            disabled_tools: Vec::new(),
            shell: "/bin/bash".into(),
            shell_login: false,
            max_command_timeout: 600,
            max_sync_wait_secs: 25,
            max_output_bytes: 40_000,
            log_max_bytes: DEFAULT_LOG_MAX_BYTES,
            job_log_keep_days: 7,
            bridges: Vec::new(),
        }
    }
}

pub fn expand_tilde(path: &str) -> PathBuf {
    let trimmed = path.trim();
    if trimmed == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    }
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    // OS 난수원(getrandom). 실패하면 약한 토큰이 만들어지지 않도록 중단한다.
    rand::rngs::SysRng
        .try_fill_bytes(&mut buf)
        .expect("OS 난수원을 사용할 수 없습니다");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

impl Config {
    /// TOML 문자열을 Config로 파싱한다. v0.8.0에서 제거된 compact_tools 키가 남아 있으면 삭제 안내를 덧붙인다.
    pub fn parse_toml(raw: &str) -> Result<Config> {
        toml::from_str::<Config>(raw).map_err(|err| {
            let removed_key = err.to_string().contains("compact_tools");
            let err = anyhow::Error::new(err);
            if removed_key {
                err.context("v0.8.0부터 내장 도구가 12개로 단일화되어 compact_tools 설정 키가 제거되었습니다. config.toml에서 compact_tools 줄을 삭제하세요.")
            } else {
                err
            }
        })
    }

    /// 설정 파일을 읽는다. 없으면 기본 설정 + 새 토큰으로 생성한다. (설정, 새로 생성했는지) 반환.
    pub fn load_or_create(paths: &Paths) -> Result<(Config, bool)> {
        if !paths.config_file.exists() {
            if let Some(dir) = paths.config_file.parent() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("설정 폴더 생성 실패: {}", dir.display()))?;
            }
            let cfg = Config {
                auth_token: random_hex(32),
                ..Config::default()
            };
            write_private(&paths.config_file, &render_template(&cfg))?;
            return Ok((cfg, true));
        }
        let raw = std::fs::read_to_string(&paths.config_file)
            .with_context(|| format!("설정 읽기 실패: {}", paths.config_file.display()))?;
        let cfg = Self::parse_toml(&raw)
            .with_context(|| format!("설정 파싱 실패: {}", paths.config_file.display()))?;
        Ok((cfg, false))
    }

    pub fn validate(&self) -> Result<()> {
        if !matches!(self.mode.as_str(), "tunnel" | "tailscale" | "local") {
            bail!(
                "mode 는 tunnel | tailscale | local 중 하나여야 합니다 (현재: {})",
                self.mode
            );
        }
        if self.max_output_bytes < 2_000 {
            bail!("max_output_bytes 는 2000 이상이어야 합니다");
        }
        if self.max_command_timeout < 1 {
            bail!("max_command_timeout 은 1 이상이어야 합니다");
        }
        if !(5..=120).contains(&self.max_sync_wait_secs) {
            bail!("max_sync_wait_secs 는 5..=120 범위여야 합니다");
        }
        if self.log_max_bytes != 0 && self.log_max_bytes < MIN_LOG_MAX_BYTES {
            bail!("log_max_bytes 는 0 또는 {MIN_LOG_MAX_BYTES} 이상이어야 합니다");
        }
        if self.port == 0 {
            bail!("port 가 0 입니다");
        }
        if self.auth_token.trim().chars().count() < 24 {
            bail!(
                "auth_token 이 비어 있거나 24자 미만입니다. `mylord-mcp token --rotate` 로 새로 발급하세요."
            );
        }
        let pub_url = self.public_url.trim();
        if !pub_url.is_empty() {
            if pub_url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                bail!("public_url 에 공백이나 제어문자가 포함될 수 없습니다");
            }
            if !(pub_url.starts_with("http://") || pub_url.starts_with("https://")) {
                bail!("public_url 은 http:// 또는 https:// 로 시작해야 합니다 (현재: {pub_url})");
            }
            if pub_url.trim_end_matches('/').ends_with("/mcp") {
                bail!("public_url 은 끝의 /mcp 를 제외한 기본 주소여야 합니다 (현재: {pub_url})");
            }
        }
        if !matches!(self.tailscale_port, 443 | 8443 | 10000) {
            bail!("tailscale_port 는 443 | 8443 | 10000 중 하나여야 합니다");
        }
        if !expand_tilde(&self.workspace).is_dir() {
            bail!("workspace 폴더가 없습니다: {}", self.workspace);
        }
        let shell_path = expand_tilde(&self.shell);
        if !is_executable_file(&shell_path) {
            bail!("shell 이 실행 가능한 일반 파일이 아닙니다: {}", self.shell);
        }
        let legacy = crate::tools::legacy_disabled_tools(&self.disabled_tools);
        if !legacy.is_empty() {
            let replacements: Vec<_> = legacy
                .iter()
                .map(|(old, new)| format!("{old} -> {new}"))
                .collect();
            bail!(
                "disabled_tools에 v0.8.0에서 제거된 구 도구 이름이 있습니다 (권한 의도 보호를 위해 시작을 중단합니다). 대체 이름으로 교체하세요: {}",
                replacements.join(", ")
            );
        }
        let mut seen = HashSet::new();
        for b in &self.bridges {
            let ok_name = !b.name.is_empty()
                && b.name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
            if !ok_name {
                bail!(
                    "[[bridge]] name 은 영문 소문자/숫자/_/- 여야 합니다 (현재: {:?})",
                    b.name
                );
            }
            if !seen.insert(b.name.clone()) {
                bail!("[[bridge]] name 이 중복되었습니다: {}", b.name);
            }
            if b.command.trim().is_empty() {
                bail!("[[bridge]] {} 의 command 가 비어 있습니다", b.name);
            }
            if b.call_timeout == 0 {
                bail!(
                    "[[bridge]] {} 의 call_timeout 은 1 이상이어야 합니다",
                    b.name
                );
            }
        }
        Ok(())
    }

    /// 노출하지 않을 도구 집합 = disabled_tools (+ read_only 면 쓰기/실행 계열 5개).
    pub fn disabled_set(&self) -> HashSet<String> {
        let mut set: HashSet<String> = self
            .disabled_tools
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if self.read_only {
            set.extend(WRITE_TOOLS.iter().map(|s| s.to_string()));
        }
        set
    }
}

fn escape_toml_basic_string(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if matches!(c, '\u{0000}'..='\u{001F}' | '\u{007F}') => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            other => out.push(other),
        }
    }
    out
}

fn render_template(cfg: &Config) -> String {
    format!(
        r#"# MyLord MCP 설정 (이 파일은 0600 권한으로 보관됩니다 — auth_token 이 들어 있으니 공유하지 마세요)

# 접속 모드: "tunnel"(Cloudflare Quick Tunnel, 재시작마다 URL 변경) | "tailscale"(Tailscale Funnel, 고정 URL) | "local"(127.0.0.1 전용)
mode = "{mode}"

# 로컬 포트 (항상 127.0.0.1 에만 바인딩)
port = {port}

# 상대 경로의 기준 폴더
workspace = "{workspace}"

# 인증 토큰 — Bearer / X-API-Key / ?token= / OAuth 승인 화면에 입력. 바꾸면 기존 OAuth 토큰도 모두 무효화됩니다.
auth_token = "{token}"

# Tailscale Funnel 외부 포트 (443 | 8443 | 10000)
tailscale_port = {ts_port}

# mode = "local" 에서 리버스 프록시/고정 도메인을 직접 연결할 때의 공개 URL (예: "https://pc.example.com")
public_url = ""

# 허용할 브라우저 Origin 목록 (예: ["https://chatgpt.com", "https://claude.ai"])
# 비어 있어도 Origin 헤더가 없는 비브라우저 클라이언트와 로컬 루프백/자기 public_base(public_url)는 허용됩니다.
allowed_origins = []

# true(기본값)면 미등록 Origin 요청을 403 Forbidden 으로 차단합니다. false 면 경고 로그만 남기고 통과(관찰 모드).
enforce_origin = {enforce_origin}

# true(기본값)면 MCP 2026-07-28 무상태 프로토콜(Dual Protocol)을 지원합니다.
# false 로 끄면 v0.7.0 과 동일한 Legacy 전용 모드로 즉시 복귀합니다(Kill Switch).
modern_protocol = {modern_protocol}

# true 면 쓰기/실행 계열 도구를 전부 끕니다 (write_to_file, edit_file, run_command, job_control, git_commit)
read_only = false

# 전체 외부 브리지 사용 여부. 개별 [[bridge]].enabled 설정은 별도로 유지됩니다.
bridges_enabled = {bridges_enabled}

# 개별로 끌 도구 이름 (외부 브리지 도구의 노출 이름도 가능). 예: ["run_command"]
disabled_tools = []

# 도구 결과 하나의 최대 크기(바이트). 클수록 토큰을 많이 쓴다.
max_output_bytes = {max_out}

# 단일 호출/명령 감사 로그(~/.local/share/mylord-mcp/commands.jsonl) 최대 크기(바이트).
# 초과 시 commands.jsonl.1 로 교체(최대 2파일). 0 이면 기록 안 함, 0 이 아니면 65536 이상.
log_max_bytes = {log_max_bytes}

# 고아 Job 로그(~/.local/share/mylord-mcp/jobs/*.log) 보관 일수. 0 이면 자동 삭제 안 함.
job_log_keep_days = {job_log_keep_days}

# run_command 가 쓸 셸 (LLM 은 POSIX 문법을 쓰므로 bash 권장)
shell = "{shell}"
# true 면 `bash -lc` 로 실행 (로그인 셸 환경/PATH 로드)
shell_login = false
# run_command를 백그라운드 Job으로 전환하기 전 대기 상한(초). MCP 1회 동기 대기는 25초로 추가 제한됨.
max_command_timeout = {max_timeout}

# run_command/job_read/job_control 동기 대기 상한(초). 5~120 범위.
max_sync_wait_secs = {max_sync_wait}
"#,
        mode = cfg.mode,
        port = cfg.port,
        workspace = escape_toml_basic_string(&cfg.workspace),
        token = cfg.auth_token,
        ts_port = cfg.tailscale_port,
        enforce_origin = cfg.enforce_origin,
        modern_protocol = cfg.modern_protocol,
        shell = escape_toml_basic_string(&cfg.shell),
        max_timeout = cfg.max_command_timeout,
        max_sync_wait = cfg.max_sync_wait_secs,
        bridges_enabled = cfg.bridges_enabled,
        max_out = cfg.max_output_bytes,
        log_max_bytes = cfg.log_max_bytes,
        job_log_keep_days = cfg.job_log_keep_days,
    ) + BRIDGE_EXAMPLE
}

/// 주석으로만 들어가는 [[bridge]] 일반 예시 (format! 을 거치지 않도록 분리).
const BRIDGE_EXAMPLE: &str = r#"
# ── 외부 MCP 서버 연결 (stdio) ─────────────────────────────────────────────
# Playwright 등 외부 MCP 서버의 연결 예시는 README.md의 '외부 MCP 브리지 연결 ([[bridge]], 선택 사항)' 절을 참고하세요.
# 외부 도구 정의가 길어질 수 있으므로 필요한 도구만 only_tools로 허용하는 것을 권장합니다.
#
# [[bridge]]
# name = "example"
# enabled = true
# command = "/path/to/mcp-server"
# args = []
# prefix = "ext_"
# only_tools = []
# disabled_tools = []
"#;

/// 0600 권한으로 원자적 파일 쓰기 (임시 파일 단계에서 0600 적용).
pub fn write_private(path: &Path, content: &str) -> Result<()> {
    atomic_write_private(path, content.as_bytes())
        .map_err(|e| anyhow::anyhow!("파일 쓰기 실패 ({}): {e}", path.display()))
}

/// Replace just the parsed TOML value span. Quoting/escapes, comments and newline
/// conventions elsewhere survive byte-for-byte. Insert absent settings before any table.
pub fn set_top_level_raw(path: &Path, key: &str, raw_value: &str) -> Result<()> {
    let mut text = std::fs::read_to_string(path)?;
    let spans: HashMap<String, toml::Spanned<toml::Value>> =
        toml::from_str(&text).context("기존 설정을 파싱할 수 없습니다")?;
    if let Some(old) = spans.get(key) {
        text.replace_range(old.span(), raw_value);
    } else {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        text.insert_str(0, &format!("{key} = {raw_value}{newline}"));
    }
    // Validate the candidate before the atomic replacement, including field types.
    Config::parse_toml(&text).context("수정된 설정을 파싱할 수 없습니다")?;
    write_private(path, &text)
}

/// 최상위 문자열 키를 교체/삽입한다.
pub fn set_top_level_string(path: &Path, key: &str, value: &str) -> Result<()> {
    let esc = escape_toml_basic_string(value);
    set_top_level_raw(path, key, &format!("\"{esc}\""))
}

/// 최상위 boolean 키를 교체/삽입한다.
pub fn set_top_level_bool(path: &Path, key: &str, value: bool) -> Result<()> {
    set_top_level_raw(path, key, if value { "true" } else { "false" })
}

/// 주석을 보존하면서 설정 파일의 auth_token 한 줄만 교체한다.
pub fn set_token_in_file(path: &Path, new_token: &str) -> Result<()> {
    set_top_level_string(path, "auth_token", new_token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn default_config_and_unknown_field_rejection() {
        let cfg: Config =
            toml::from_str("auth_token = \"01234567890123456789012345678901\"\n").unwrap();
        assert!(cfg.bridges_enabled);
        assert!(cfg.enforce_origin);
        assert!(cfg.modern_protocol);
        assert_eq!(cfg.log_max_bytes, DEFAULT_LOG_MAX_BYTES);
        assert_eq!(cfg.job_log_keep_days, 7);
        assert_eq!(cfg.max_sync_wait_secs, 25);

        for bad in [
            "raed_only = true\n",
            "compact_tools = true\n",
            "backup_keep_days = 14\n",
            "profile = \"coding\"\n",
            "enabled_tools = []\n",
        ] {
            assert!(
                toml::from_str::<Config>(bad).is_err(),
                "알 수 없는/제거된 키가 거부되어야 함: {bad}"
            );
        }
        let bad_bridge = "[[bridge]]\nname = \"x\"\ncommand = \"sh\"\nunknown_key = 1\n";
        assert!(toml::from_str::<Config>(bad_bridge).is_err());
    }

    #[test]
    fn load_or_create_explains_how_to_remove_compact_tools() {
        let dir = TempDir::new("mylord-cfg-removed-key");
        let paths = Paths::default_for_home(dir.path());
        std::fs::create_dir_all(paths.config_file.parent().unwrap()).unwrap();
        std::fs::write(&paths.config_file, "compact_tools = true\n").unwrap();

        let err = Config::load_or_create(&paths).unwrap_err();
        let chain = format!("{err:#}");
        assert!(
            chain.contains("config.toml에서 compact_tools 줄을 삭제하세요"),
            "{chain}"
        );
        let parsed_err = Config::parse_toml("compact_tools = false\n").unwrap_err();
        assert!(
            format!("{parsed_err:#}").contains("config.toml에서 compact_tools 줄을 삭제하세요")
        );
    }

    #[test]
    fn validate_rejects_legacy_disabled_tools_fail_closed() {
        let dir = TempDir::new("mylord-cfg-legacy-disabled");
        let cfg = Config {
            workspace: dir.to_string_lossy().into_owned(),
            auth_token: "01234567890123456789012345678901".into(),
            shell: "/bin/bash".into(),
            disabled_tools: vec![
                "replace_file_content".into(),
                "job_kill".into(),
                "job_status".into(),
            ],
            ..Config::default()
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("replace_file_content -> edit_file"), "{err}");
        assert!(err.contains("job_kill -> job_control"), "{err}");
        assert!(
            err.contains("job_status -> job_read / job_control"),
            "{err}"
        );
    }

    #[test]
    fn render_template_includes_origin_and_protocol_options_and_roundtrips() {
        let cfg = Config {
            auth_token: "01234567890123456789012345678901".into(),
            ..Config::default()
        };
        let rendered = render_template(&cfg);
        assert!(rendered.contains("allowed_origins = []"));
        assert!(rendered.contains("enforce_origin = true"));
        assert!(rendered.contains("modern_protocol = true"));
        let parsed: Config = toml::from_str(&rendered).expect("rendered template must parse");
        assert!(parsed.allowed_origins.is_empty());
        assert!(parsed.enforce_origin);
        assert!(parsed.modern_protocol);
        assert!(!rendered.contains("compact_tools"));
    }

    #[test]
    fn validate_checks_shell_exec_and_log_max_bytes() {
        let dir = TempDir::new("mylord-cfg-validate");
        let valid_cfg = Config {
            workspace: dir.to_string_lossy().into_owned(),
            auth_token: "01234567890123456789012345678901".into(),
            shell: "/bin/bash".into(),
            ..Config::default()
        };
        assert!(valid_cfg.validate().is_ok());

        let dir_shell = Config {
            shell: dir.to_string_lossy().into_owned(),
            ..valid_cfg.clone()
        };
        assert!(dir_shell.validate().is_err());

        let non_exec = dir.join("not-exec");
        std::fs::write(&non_exec, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        let non_exec_cfg = Config {
            shell: non_exec.to_string_lossy().into_owned(),
            ..valid_cfg.clone()
        };
        assert!(non_exec_cfg.validate().is_err());

        let zero_log = Config {
            log_max_bytes: 0,
            ..valid_cfg.clone()
        };
        assert!(zero_log.validate().is_ok());

        let tiny_log = Config {
            log_max_bytes: 1024,
            ..valid_cfg.clone()
        };
        assert!(tiny_log.validate().is_err());

        let zero_timeout = Config {
            max_command_timeout: 0,
            ..valid_cfg.clone()
        };
        assert!(zero_timeout.validate().is_err());

        let too_small_sync = Config {
            max_sync_wait_secs: 4,
            ..valid_cfg.clone()
        };
        assert!(too_small_sync.validate().is_err());
        let too_large_sync = Config {
            max_sync_wait_secs: 121,
            ..valid_cfg
        };
        assert!(too_large_sync.validate().is_err());
    }

    #[test]
    fn bridge_switch_updates_only_top_level_setting_and_preserves_tables() {
        let dir = TempDir::new("mylord-bridge-setting");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "# keep this comment\ndisabled_tools = [\n  \"git_commit\",\n]\nbridges_enabled = true\n\n[[bridge]]\nname = \"playwright\"\nenabled = true\n",
        )
        .unwrap();

        set_top_level_bool(&path, "bridges_enabled", false).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("# keep this comment"));
        assert!(raw.contains("bridges_enabled = false"));
        assert!(raw.contains("name = \"playwright\""));
        assert!(raw.contains("enabled = true"));
        let parsed: toml::Value = toml::from_str(&raw).unwrap();
        assert_eq!(parsed["bridges_enabled"].as_bool(), Some(false));
        assert_eq!(parsed["bridge"][0]["enabled"].as_bool(), Some(true));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn toml_spans_handle_quoted_escaped_keys_and_reject_invalid_edits_atomically() {
        let dir = TempDir::new("mylord-quoted-config");
        let path = dir.join("config.toml");
        for spelling in [
            "'bridges_enabled'",
            "\"bridges_enabled\"",
            "\"bridges_\\u0065nabled\"",
        ] {
            let original = format!("# leading\r\n{spelling} = true # keep me\r\n");
            std::fs::write(&path, &original).unwrap();
            set_top_level_bool(&path, "bridges_enabled", false).unwrap();
            let expected = original.replace("true", "false");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
            assert!(set_top_level_string(&path, "bridges_enabled", "bad type").is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        }
    }

    #[test]
    fn set_top_level_raw_ignores_brackets_in_multiline_strings_and_arrays() {
        let dir = TempDir::new("mylord-toml-multiline");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "workspace = \"\"\"\n[not_a_table]\n\"\"\"\ndisabled_tools = [\n\"[not_a_header]\"\n]\nbridges_enabled = true\n\n[[bridge]]\nname = \"b\"\nenabled = true\n",
        )
        .unwrap();
        set_top_level_bool(&path, "bridges_enabled", false).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("bridges_enabled = false"));
        assert!(!raw.contains("bridges_enabled = true"));
    }

    #[test]
    fn disabled_set_respects_read_only_and_disabled_tools() {
        let cfg = Config {
            read_only: true,
            disabled_tools: vec![" list_files ".into(), "  ".into()],
            ..Config::default()
        };
        let ds = cfg.disabled_set();
        assert_eq!(ds.len(), 6);
        assert!(ds.contains("list_files"));
        for w in WRITE_TOOLS {
            assert!(ds.contains(*w), "missing write tool {w}");
        }
        assert!(!ds.contains("view_file"));
    }

    #[test]
    fn validate_checks_public_url_char_token_len_and_bridge_timeout() {
        let dir = TempDir::new("mylord-cfg-extra-validate");
        let valid_cfg = Config {
            workspace: dir.to_string_lossy().into_owned(),
            auth_token: "012345678901234567890123".into(),
            ..Config::default()
        };
        assert!(valid_cfg.validate().is_ok());

        // 한글 8자 = 24바이트지만 문자 수는 8자이므로 거부되어야 한다.
        let multibyte_short_token = Config {
            auth_token: "가나다라마바사아".into(),
            ..valid_cfg.clone()
        };
        assert!(multibyte_short_token.validate().is_err());

        for bad_url in [
            "pc.example.com",
            "https://pc.example.com/mcp",
            "https://pc.example.com/mcp/",
            "https://pc.example.com bad",
        ] {
            let bad = Config {
                public_url: bad_url.into(),
                ..valid_cfg.clone()
            };
            assert!(bad.validate().is_err(), "expected error for {bad_url}");
        }
        let ok_url = Config {
            public_url: "https://pc.example.com/".into(),
            ..valid_cfg.clone()
        };
        assert!(ok_url.validate().is_ok());

        let zero_bridge_timeout = Config {
            bridges: vec![BridgeCfg {
                name: "b1".into(),
                command: "sh".into(),
                call_timeout: 0,
                ..BridgeCfg::default()
            }],
            ..valid_cfg
        };
        assert!(zero_bridge_timeout.validate().is_err());
    }

    #[test]
    fn set_top_level_raw_replaces_multiline_value_cleanly() {
        let dir = TempDir::new("mylord-toml-replace-multi");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "auth_token = \"\"\"\nline1\nline2\n\"\"\"\nbridges_enabled = true\n",
        )
        .unwrap();
        set_top_level_string(&path, "auth_token", "012345678901234567890123").unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: toml::Value = toml::from_str(&raw).unwrap();
        assert_eq!(
            parsed["auth_token"].as_str(),
            Some("012345678901234567890123")
        );
        assert_eq!(parsed["bridges_enabled"].as_bool(), Some(true));
        assert!(!raw.contains("line1") && !raw.contains("line2"));
    }

    #[test]
    fn only_app_owned_runtime_components_are_secured_and_links_are_rejected() {
        use RuntimeDirAccess::{Create, Inspect, SecureExisting};
        use std::os::unix::fs::symlink;
        let root = TempDir::new("mylord-private-runtime");
        let base = root.join("xdg-data");
        let outside = root.join("unrelated");
        for p in [&base, &outside] {
            std::fs::create_dir(p).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let paths = Paths::for_instance(root.join("other.toml"), base.join("mylord-mcp"), &root);
        let leaf = paths.runtime_data_dir();
        let instances = leaf.parent().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        for access in [Inspect, SecureExisting] {
            paths.access_runtime_data_dir(access).unwrap();
            assert!(!paths.data_dir.exists());
        }
        for p in [&*paths.data_dir, instances, &leaf] {
            symlink(&outside, p).unwrap();
            for access in [Inspect, SecureExisting, Create] {
                assert!(paths.access_runtime_data_dir(access).is_err(), "{p:?}");
            }
            assert_eq!(mode(&outside), 0o755);
            assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
            std::fs::remove_file(p).unwrap();
            std::fs::create_dir(p).unwrap();
        }
        for p in [&*paths.data_dir, instances, &leaf] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        paths.access_runtime_data_dir(Inspect).unwrap();
        assert_eq!(mode(&leaf), 0o755);
        assert_eq!(paths.access_runtime_data_dir(Create).unwrap(), leaf);
        assert_eq!(mode(&base), 0o755);
        for p in [&*paths.data_dir, instances, &leaf] {
            assert_eq!(mode(p), 0o700, "{p:?}");
        }
    }

    #[test]
    fn paths_instance_matching_and_environ_parsing() {
        let home = Path::new("/home/tester");
        let default = Paths::default_for_home(home);

        // XDG_DATA_HOME 이 기본값($HOME/.local/share)과 같으면 기본 인스턴스로 판단한다.
        let env_default = b"HOME=/home/tester\0XDG_DATA_HOME=/home/tester/.local/share\0";
        assert!(Paths::from_environ_bytes(env_default, home, None).matches_instance(&default));

        // MYLORD_MCP_CONFIG 오버라이드는 기본 인스턴스와 구분된다.
        let env_alt_cfg = b"HOME=/home/tester\0MYLORD_MCP_CONFIG=/tmp/alt/config.toml\0";
        let alt_cfg = Paths::from_environ_bytes(env_alt_cfg, home, None);
        assert!(!alt_cfg.matches_instance(&default));
        assert_eq!(alt_cfg.config_file, PathBuf::from("/tmp/alt/config.toml"));
        assert_eq!(alt_cfg.data_dir, home.join(".local/share/mylord-mcp"));
        assert_eq!(default.state_file, default.data_dir.join("state.json"));
        assert_ne!(alt_cfg.state_file, default.state_file);
        let alias = Paths::from_environ_bytes(
            b"HOME=/home/tester\0MYLORD_MCP_CONFIG=config.toml\0",
            home,
            Some(Path::new("/tmp/alt")),
        );
        assert_eq!(alias.state_file, alt_cfg.state_file);
        assert_eq!(default.runtime_data_dir(), default.data_dir);
        assert_ne!(alt_cfg.runtime_data_dir(), default.runtime_data_dir());
        assert_eq!(alias.runtime_data_dir(), alt_cfg.runtime_data_dir());
        assert!(
            alt_cfg
                .runtime_data_dir()
                .starts_with(alt_cfg.data_dir.join("instances"))
        );
        let other = Paths::from_environ_bytes(
            b"HOME=/home/tester\0MYLORD_MCP_CONFIG=/tmp/other/config.toml\0",
            home,
            None,
        );
        assert_ne!(alt_cfg.runtime_data_dir(), other.runtime_data_dir());

        // 상대 경로 MYLORD_MCP_CONFIG 는 프로세스 cwd 기준으로 해석된다.
        let env_rel = b"HOME=/home/tester\0MYLORD_MCP_CONFIG=sub/custom.toml\0";
        let rel = Paths::from_environ_bytes(env_rel, home, Some(Path::new("/tmp/work")));
        assert_eq!(rel.config_file, PathBuf::from("/tmp/work/sub/custom.toml"));
        assert!(!rel.matches_instance(&default));

        // XDG_CONFIG_HOME / XDG_DATA_HOME 오버라이드도 분리된다.
        let env_xdg = b"HOME=/home/tester\0XDG_CONFIG_HOME=/tmp/c\0XDG_DATA_HOME=/tmp/d\0";
        let xdg = Paths::from_environ_bytes(env_xdg, home, None);
        assert_eq!(
            xdg.config_file,
            PathBuf::from("/tmp/c/mylord-mcp/config.toml")
        );
        assert_eq!(xdg.data_dir, PathBuf::from("/tmp/d/mylord-mcp"));
        assert!(
            xdg.runtime_data_dir()
                .starts_with(xdg.data_dir.join("instances"))
        );
        assert!(!xdg.matches_instance(&default));
    }

    #[test]
    fn detect_ignores_empty_config_env_and_escapes_toml_controls() {
        let default_path = Paths::config_file_from_env(None);
        assert_eq!(
            Paths::config_file_from_env(Some(std::ffi::OsString::from(""))),
            default_path
        );
        assert_eq!(
            Paths::config_file_from_env(Some(std::ffi::OsString::from("/tmp/custom.toml"))),
            PathBuf::from("/tmp/custom.toml")
        );

        let raw_val = "a\u{0000}b\u{0008}c\u{001B}d\u{007F}e";
        let escaped = escape_toml_basic_string(raw_val);
        let doc = format!("v = \"{escaped}\"\n");
        let parsed: toml::Value = toml::from_str(&doc).expect("valid TOML with escaped controls");
        assert_eq!(parsed["v"].as_str(), Some(raw_val));
    }
}
