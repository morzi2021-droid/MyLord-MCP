//! MCP HTTP 서버 (Axum) — 127.0.0.1 에만 바인딩, 외부 노출은 터널/Tailscale 이 담당.
//! - `oauth`: OAuth 2.1 + PKCE(S256) + DCR + LRU/만료
//! - `mcp`: Streamable HTTP (`POST /mcp`) JSON-RPC 디스패처
//! - `sse`: 레거시 SSE (`GET /sse` + `POST /messages`)

mod mcp;
mod oauth;
mod sse;
#[cfg(test)]
mod tests;

pub use oauth::{
    clear_oauth_clients, list_oauth_clients, list_oauth_clients_detailed, prune_oauth_clients,
    remove_oauth_clients,
};

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Local;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc, watch};

use crate::audit::AuditLogger;
use crate::bridge::Bridge;
use crate::config::{Config, Paths, expand_tilde, random_hex};
use crate::tools::{self, SERVER_NAME, SERVER_VERSION, ToolCtx};

use self::mcp::{handle_mcp_delete, handle_mcp_get, handle_mcp_post, handle_mcp_post_legacy};
use self::oauth::{
    OAuthClient, OAuthCode, handle_authorize_get, handle_authorize_post, handle_oauth_register,
    handle_oauth_token, handle_well_known_auth, handle_well_known_resource, load_oauth_clients,
};
use self::sse::{MAX_SSE_MESSAGE_TASKS, handle_messages, handle_sse};

type HmacSha256 = Hmac<Sha256>;

pub(super) const ACCESS_TTL_SECS: u64 = 30 * 24 * 3600;
pub(super) const REFRESH_TTL_SECS: u64 = 180 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthKind {
    Bearer,
    BareAuth,
    XApiKey,
    QueryToken,
    None,
}

impl AuthKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::BareAuth => "bare_auth",
            Self::XApiKey => "x_api_key",
            Self::QueryToken => "query_token",
            Self::None => "none",
        }
    }
}

pub(super) fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    let (scheme, authority) = trimmed.split_once("://")?;
    let scheme_lower = if scheme.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    if authority.contains('/') || !is_valid_http_host(authority) {
        return None;
    }
    let auth_lower = authority.to_ascii_lowercase();
    let (host_part, port_opt) = if let Some(rest) = auth_lower.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let host = format!("[{addr}]");
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        (host, port)
    } else if let Some((h, p)) = auth_lower.split_once(':') {
        (h.to_string(), Some(p.parse::<u16>().ok()?))
    } else {
        (auth_lower, None)
    };
    let normalized_port = match (scheme_lower, port_opt) {
        ("https", Some(443)) | ("http", Some(80)) => None,
        (_, p) => p,
    };
    Some(match normalized_port {
        Some(p) => format!("{scheme_lower}://{host_part}:{p}"),
        None => format!("{scheme_lower}://{host_part}"),
    })
}

pub(super) fn extract_origin_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    normalize_origin(&format!("{scheme}://{authority}"))
}

fn is_loopback_origin(norm_origin: &str) -> bool {
    let Some((_, authority)) = norm_origin.split_once("://") else {
        return false;
    };
    for prefix in ["localhost", "127.0.0.1", "[::1]"] {
        if let Some(rest) = authority.strip_prefix(prefix) {
            if rest.is_empty() {
                return true;
            }
            if let Some(port) = rest.strip_prefix(':') {
                return !port.is_empty() && port.parse::<u16>().is_ok();
            }
        }
    }
    false
}

#[derive(Clone)]
struct RuntimeStateMeta {
    local_url: String,
    mcp_url: String,
    started_at: String,
    tunnel_pgid: Option<u32>,
}

pub struct ServerShared {
    pub(super) cfg: Config,
    pub(super) disabled: HashSet<String>,
    pub(super) ctx: ToolCtx,
    pub(super) bridges: Vec<Arc<Bridge>>,
    pub(super) audit: AuditLogger,
    hmac_secret: [u8; 32],
    pub(super) public_base: std::sync::RwLock<String>,
    state_file: PathBuf,
    shutting_down: AtomicBool,
    pub(super) shutdown_notify: Arc<tokio::sync::Notify>,
    state_file_lock: Mutex<()>,
    runtime_state_refresh: tokio::sync::Notify,
    runtime_meta: std::sync::RwLock<Option<RuntimeStateMeta>>,
    last_state_pgids: Mutex<Vec<u32>>,
    pub(super) sse_clients: Mutex<HashMap<String, mpsc::Sender<Value>>>,
    pub(super) sse_msg_sem: Arc<tokio::sync::Semaphore>,
    oauth_codes: Mutex<HashMap<String, OAuthCode>>,
    oauth_clients: Arc<Mutex<HashMap<String, OAuthClient>>>,
    pub(super) oauth_clients_file: PathBuf,
    pub(super) dcr_timestamps: Mutex<VecDeque<Instant>>,
    pub(super) auth_fail_timestamps: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl ServerShared {
    pub fn new(cfg: Config, paths: &Paths) -> Result<Self> {
        let runtime_data =
            paths.access_runtime_data_dir(crate::config::RuntimeDirAccess::Create)?;
        let oauth_clients_file = runtime_data.join("oauth-clients.json");
        let oauth_clients = load_oauth_clients(&oauth_clients_file)
            .context("OAuth 클라이언트 저장소를 읽지 못해 서버 시작을 중단했습니다")?;
        let disabled = cfg.disabled_set();
        let audit = AuditLogger::new(&runtime_data, cfg.log_max_bytes);
        let ctx = ToolCtx {
            workspace: expand_tilde(&cfg.workspace),
            data_dir: runtime_data,
            shell: expand_tilde(&cfg.shell).to_string_lossy().into_owned(),
            shell_login: cfg.shell_login,
            max_timeout: cfg.max_command_timeout,
            max_sync_wait_secs: cfg.max_sync_wait_secs,
            max_output: cfg.max_output_bytes,
            enabled: tools::enabled_tools(&disabled),
            job_query: (!disabled.contains("job_read")).then_some("job_read"),
            read_only: cfg.read_only,
        };
        // 브리지 선택이 꺼져 있거나 읽기 전용이면 외부 서버를 실행하지 않는다.
        let bridges: Vec<Arc<Bridge>> = if cfg.read_only || !cfg.bridges_enabled {
            Vec::new()
        } else {
            cfg.bridges
                .iter()
                .filter(|b| b.enabled)
                .cloned()
                .map(|c| Arc::new(Bridge::new(c)))
                .collect()
        };
        let mut h = Sha256::new();
        h.update(format!("mylord-mcp-oauth:{}", cfg.auth_token.trim()).as_bytes());
        let hmac_secret: [u8; 32] = h.finalize().into();
        Ok(Self {
            cfg,
            disabled,
            ctx,
            bridges,
            audit,
            hmac_secret,
            public_base: std::sync::RwLock::new(String::new()),
            state_file: paths.state_file.clone(),
            shutting_down: AtomicBool::new(false),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            state_file_lock: Mutex::new(()),
            runtime_state_refresh: tokio::sync::Notify::new(),
            runtime_meta: std::sync::RwLock::new(None),
            last_state_pgids: Mutex::new(Vec::new()),
            sse_clients: Mutex::new(HashMap::new()),
            sse_msg_sem: Arc::new(tokio::sync::Semaphore::new(MAX_SSE_MESSAGE_TASKS)),
            oauth_codes: Mutex::new(HashMap::new()),
            oauth_clients: Arc::new(Mutex::new(oauth_clients)),
            oauth_clients_file,
            dcr_timestamps: Mutex::new(VecDeque::new()),
            auth_fail_timestamps: Mutex::new(HashMap::new()),
        })
    }

    /// `/health`와 `tools/list`가 공유하는 실제 노출 도구 목록 계산(중복 제거·disabled 반영·브리지 정렬).
    pub async fn collect_exposed_tools(&self) -> Vec<Value> {
        let mut bridge_tools = Vec::new();
        for b in &self.bridges {
            bridge_tools.extend(b.exposed_tools().await);
        }
        merge_exposed_tools(
            tools::tools_registry(self.cfg.read_only),
            bridge_tools,
            &self.disabled,
        )
    }

    /// 터널/Funnel 이 확정한 공개 URL (OAuth 메타데이터의 기준 주소).
    pub fn set_public_base(&self, url: &str) {
        *self.public_base.write().unwrap() = url.trim().trim_end_matches('/').to_string();
    }

    /// 설정된 브리지를 모두 시작한다. 실패해도 서버는 계속 동작한다(해당 도구만 빠짐).
    pub async fn start_bridges(&self) {
        if (self.cfg.read_only || !self.cfg.bridges_enabled)
            && self.cfg.bridges.iter().any(|b| b.enabled)
        {
            self.log(if self.cfg.read_only {
                "ℹ️ read_only 모드라 [[bridge]] 외부 도구는 연결하지 않습니다"
            } else {
                "ℹ️ 시작 메뉴에서 브리지 사용을 끄도록 선택해 외부 도구를 연결하지 않습니다"
            });
        }
        for b in &self.bridges {
            match b.start().await {
                Ok(n) => {
                    let names = b.exposed_tool_names().await;
                    for name in &names {
                        if tools::is_known_tool(name) {
                            self.log(format!("⚠️ [bridge:{}] 내장 도구 이름과 충돌하여 제외됨: {name}. prefix를 변경하세요.", b.cfg.name));
                        }
                    }
                    self.log(format!(
                        "🔌 [bridge:{}] 연결됨 — 도구 {n}개: {}",
                        b.cfg.name,
                        if names.is_empty() { "(없음)".to_string() } else { names.join(", ") }
                    ));
                }
                Err(e) => self.log(format!("⚠️ [bridge:{}] 시작 실패 — {e} (이 브리지의 도구는 제외됩니다. 원인을 해결한 뒤 서비스를 재시작하세요)", b.cfg.name)),
            }
        }
    }

    pub async fn stop_bridges(&self) {
        for b in &self.bridges {
            b.stop().await;
        }
    }

    pub async fn bridge_states(&self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.bridges.len());
        for b in &self.bridges {
            let (up, count) = b.status().await;
            let tools = b.exposed_tool_names().await;
            let error = b.last_error().await;
            out.push(json!({
                "name": b.cfg.name,
                "up": up,
                "tools_count": count,
                "tools": tools,
                "error": error,
            }));
        }
        out
    }

    pub async fn bridge_pgids(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for b in &self.bridges {
            if let Some(pgid) = b.pgid().await {
                out.push(pgid);
            }
        }
        out
    }

    async fn collect_all_pgids(&self, tunnel_pgid: Option<u32>) -> Vec<u32> {
        let mut pgids = self.bridge_pgids().await;
        if let Some(t) = tunnel_pgid.filter(|&p| p > 1) {
            pgids.push(t);
        }
        pgids.extend(crate::tools::active_job_pgids().await);
        pgids.retain(|&p| p > 1);
        pgids.sort_unstable();
        pgids.dedup();
        pgids
    }

    pub async fn set_runtime_state(
        &self,
        local_url: String,
        mcp_url: String,
        started_at: String,
        tunnel_pgid: Option<u32>,
    ) {
        *self.runtime_meta.write().unwrap() = Some(RuntimeStateMeta {
            local_url,
            mcp_url,
            started_at,
            tunnel_pgid,
        });
        self.refresh_state_file().await;
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub async fn remove_state_file(&self) {
        self.begin_shutdown();
        let _g = self.state_file_lock.lock().await;
        let _ = std::fs::remove_file(&self.state_file);
    }

    /// 브리지 호출 경로에서 상태 저장/프로세스 회수로 응답 시간이 늘어나지 않도록 한다.
    /// notify_one은 작업 중 여러 요청을 단일 후속 갱신으로 합친다.
    pub fn request_runtime_state_refresh(&self) {
        if !self.is_shutting_down() {
            self.runtime_state_refresh.notify_one();
        }
    }

    pub async fn wait_runtime_state_refresh(&self) {
        self.runtime_state_refresh.notified().await;
    }

    pub async fn refresh_state_file(&self) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let Some(meta) = self.runtime_meta.read().unwrap().clone() else {
            return;
        };
        let bridges_state = self.bridge_states().await;
        let pgids = self.collect_all_pgids(meta.tunnel_pgid).await;
        *self.last_state_pgids.lock().await = pgids.clone();
        let state = json!({
            "pid": std::process::id(),
            "boot_id": crate::util::current_boot_id(),
            "version": crate::version::VERSION,
            "build_commit": crate::version::BUILD_COMMIT,
            "build_date": crate::version::BUILD_DATE,
            "mode": self.cfg.mode,
            "bridges_enabled": self.cfg.bridges_enabled,
            "bridges": bridges_state,
            "pgids": pgids,
            "port": self.cfg.port,
            "tailscale_port": self.cfg.tailscale_port,
            "local_url": meta.local_url,
            "mcp_url": meta.mcp_url,
            "started_at": meta.started_at,
        });
        let _g = self.state_file_lock.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let _ = crate::config::write_private(&self.state_file, &state.to_string());
    }

    pub async fn refresh_state_file_if_pgids_changed(&self) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let Some(meta) = self.runtime_meta.read().unwrap().clone() else {
            return;
        };
        let pgids = self.collect_all_pgids(meta.tunnel_pgid).await;
        let changed = *self.last_state_pgids.lock().await != pgids;
        if changed {
            self.refresh_state_file().await;
        }
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        eprintln!("[{}] {}", Local::now().format("%H:%M:%S"), msg.as_ref());
    }

    fn sign_hex(&self, data: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_secret).expect("hmac key");
        mac.update(data.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }

    pub(super) fn issue_token(&self, kind: &str, client_id: &str) -> String {
        self.issue_token_at(kind, client_id, now_unix())
    }

    fn issue_token_at(&self, kind: &str, client_id: &str, issued_at: u64) -> String {
        let payload = format!("{kind}:{client_id}:{issued_at}:{}", random_hex(8));
        let b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        format!("nmcp_{kind}_{b64}.{}", self.sign_hex(&b64))
    }

    pub(super) fn issue_access_token(&self, client_id: &str, generation: u64) -> String {
        if generation == 0 {
            return self.issue_token("at", client_id);
        }
        let payload = format!(
            "at:{client_id}:{}:{}:g{generation}",
            now_unix(),
            random_hex(8)
        );
        let b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
        format!("nmcp_at_{b64}.{}", self.sign_hex(&b64))
    }

    fn token_claims(&self, token: &str, kind: &str, ttl: u64) -> Option<(String, u64)> {
        let rest = token.strip_prefix(&format!("nmcp_{kind}_"))?;
        let (body, sig) = rest.rsplit_once('.')?;
        if !ct_eq(sig.as_bytes(), self.sign_hex(body).as_bytes()) {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(body).ok()?;
        let payload = String::from_utf8(raw).ok()?;
        let (base, generation) = if kind == "at" {
            if let Some((head, last)) = payload.rsplit_once(':') {
                if let Some(gen_str) = last.strip_prefix('g') {
                    let generation = gen_str.parse::<u64>().ok()?;
                    if generation == 0 {
                        return None;
                    }
                    (head, generation)
                } else {
                    (payload.as_str(), 0)
                }
            } else {
                return None;
            }
        } else {
            (payload.as_str(), 0)
        };
        // Payload is kind:client_id:issued:random[:gN]; parse from the right.
        let mut it = base.rsplitn(3, ':');
        let _random = it.next()?;
        let issued = it.next()?.parse::<u64>().ok()?;
        let head = it.next()?;
        let client_id = head.strip_prefix(&format!("{kind}:"))?;
        let now = now_unix();
        if issued > now.saturating_add(60) || now.saturating_sub(issued) > ttl {
            return None;
        }
        Some((client_id.to_string(), generation))
    }

    /// Validate a signed token and return the client identity embedded in it.
    pub(super) fn token_client_id(&self, token: &str, kind: &str, ttl: u64) -> Option<String> {
        self.token_claims(token, kind, ttl)
            .map(|(client_id, _)| client_id)
    }

    async fn token_matches(&self, cand: &str) -> bool {
        let c = cand.trim();
        if c.is_empty() {
            return false;
        }
        if ct_eq(c.as_bytes(), self.cfg.auth_token.trim().as_bytes()) {
            return true;
        }
        let Some((client_id, generation)) = self.token_claims(c, "at", ACCESS_TTL_SECS) else {
            return false;
        };
        let clients = self.oauth_clients.lock().await;
        clients
            .get(&client_id)
            .is_some_and(|c| c.at_generation == generation)
    }

    pub(super) async fn check_auth_kind(
        &self,
        headers: &HeaderMap,
        query: &HashMap<String, String>,
    ) -> AuthKind {
        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let t = auth.trim();
            let (kind, cand) = match t.split_once(char::is_whitespace) {
                Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => {
                    (AuthKind::Bearer, rest.trim())
                }
                _ => (AuthKind::BareAuth, t),
            };
            if self.token_matches(cand).await {
                return kind;
            }
        }
        if let Some(k) = headers.get("x-api-key").and_then(|v| v.to_str().ok())
            && self.token_matches(k).await
        {
            return AuthKind::XApiKey;
        }
        if let Some(q) = query.get("token").or_else(|| query.get("api_key"))
            && self.token_matches(q).await
        {
            return AuthKind::QueryToken;
        }
        AuthKind::None
    }

    pub(super) async fn check_auth(
        &self,
        headers: &HeaderMap,
        query: &HashMap<String, String>,
    ) -> bool {
        self.check_auth_kind(headers, query).await != AuthKind::None
    }

    pub(super) fn is_origin_allowed(&self, origin: &str) -> bool {
        let Some(norm) = normalize_origin(origin) else {
            return false;
        };
        if is_loopback_origin(&norm) {
            return true;
        }
        {
            let pb = self.public_base.read().unwrap();
            if !pb.is_empty() && extract_origin_from_url(&pb).as_deref() == Some(norm.as_str()) {
                return true;
            }
        }
        if !self.cfg.public_url.trim().is_empty()
            && extract_origin_from_url(&self.cfg.public_url).as_deref() == Some(norm.as_str())
        {
            return true;
        }
        self.cfg.allowed_origins.iter().any(|allowed| {
            normalize_origin(allowed.trim().trim_end_matches('/')).as_deref() == Some(norm.as_str())
        })
    }

    pub(super) fn base_url(&self, headers: &HeaderMap) -> String {
        {
            let pb = self.public_base.read().unwrap();
            if !pb.is_empty() {
                return pb.clone();
            }
        }
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|s| is_valid_http_host(s))
            .map(str::to_string)
            .unwrap_or_else(|| format!("127.0.0.1:{}", self.cfg.port));
        let fwd = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let https = fwd.eq_ignore_ascii_case("https")
            || host.ends_with(".ts.net")
            || host.contains(".ts.net:");
        format!("{}://{host}", if https { "https" } else { "http" })
    }

    fn www_auth_value(&self, headers: &HeaderMap) -> String {
        let base = self.base_url(headers);
        format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\"")
    }
}

// ── 유틸 ────────────────────────────────────────────────────────────

pub(super) fn is_valid_http_host(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 {
        return false;
    }
    if raw.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b'/' | b'\\' | b'@' | b'?' | b'#')
    }) {
        return false;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        let Some(port) = after.strip_prefix(':') else {
            return false;
        };
        return !port.is_empty() && port.parse::<u16>().is_ok();
    }
    let (host, port) = match raw.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (raw, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return false;
    }
    match port {
        Some(p) => !p.is_empty() && p.parse::<u16>().is_ok(),
        None => true,
    }
}

pub(super) fn human_size(n: usize) -> String {
    if n >= 1024 {
        format!("{:.1}KB", n as f64 / 1024.0)
    } else {
        format!("{n}B")
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 길이 정보까지 노출하지 않도록 해시 후 상수 시간 비교.
pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len()
                && hex_val(b[i + 1]).is_some()
                && hex_val(b[i + 2]).is_some() =>
            {
                out.push(hex_val(b[i + 1]).unwrap() * 16 + hex_val(b[i + 2]).unwrap());
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

pub(super) fn parse_urlencoded(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

pub(super) fn json_err(status: StatusCode, error: &str, desc: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": desc })),
    )
        .into_response()
}

pub(super) fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(super) fn unauthorized_json(st: &ServerShared, headers: &HeaderMap) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "jsonrpc": "2.0",
            "error": { "code": -32000, "message": "Unauthorized: Invalid or missing token" }
        })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&st.www_auth_value(headers)) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

pub(super) fn content_text_bytes(res: &Value) -> usize {
    res.get("content")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .map(str::len)
                .sum()
        })
        .unwrap_or(0)
}

pub(super) fn merge_exposed_tools(
    builtin: Vec<Value>,
    bridge_tools: Vec<Value>,
    disabled: &HashSet<String>,
) -> Vec<Value> {
    let mut tools: Vec<Value> = builtin
        .into_iter()
        .filter(|t| {
            let n = t["name"].as_str().unwrap_or("");
            !disabled.contains(n)
        })
        .collect();
    let mut seen: HashSet<String> = tools
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    let mut extras: Vec<Value> = bridge_tools
        .into_iter()
        .filter(|t| {
            let n = t["name"].as_str().unwrap_or("");
            !tools::is_known_tool(n) && !disabled.contains(n) && seen.insert(n.to_string())
        })
        .collect();
    extras.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    tools.extend(extras);
    tools
}

pub(super) fn append_vary_origin(headers: &mut HeaderMap) {
    let mut tokens: Vec<String> = Vec::new();
    let mut has_origin = false;
    for val in headers.get_all(header::VARY).iter() {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let t = part.trim();
                if t.is_empty() {
                    continue;
                }
                if t.eq_ignore_ascii_case("origin") {
                    has_origin = true;
                }
                if !tokens.iter().any(|e| e.eq_ignore_ascii_case(t)) {
                    tokens.push(t.to_string());
                }
            }
        }
    }
    if !has_origin {
        tokens.push("Origin".to_string());
    }
    if let Ok(hv) = HeaderValue::from_str(&tokens.join(", ")) {
        headers.insert(header::VARY, hv);
    }
}

// ── 라우터 ──────────────────────────────────────────────────────────

async fn cors_middleware(
    State(st): State<Arc<ServerShared>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mut allowed_origin_val: Option<HeaderValue> = None;
    let origins: Vec<&HeaderValue> = req.headers().get_all(header::ORIGIN).iter().collect();
    if origins.len() > 1 {
        if st.cfg.enforce_origin {
            st.log("🚫 [Origin] 다중 Origin 헤더 차단 (403)");
            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Forbidden: multiple Origin headers not allowed" }
                })),
            )
                .into_response();
            append_vary_origin(resp.headers_mut());
            return resp;
        } else {
            st.log("⚠️ [Origin] 다중 Origin 헤더 감지 (관찰 모드)");
        }
    } else if let Some(orig_hv) = origins.first() {
        let orig_str = orig_hv.to_str().unwrap_or("");
        let allowed = !orig_str.is_empty() && st.is_origin_allowed(orig_str);
        // 브라우저 프라이버시 설정·확장·샌드박스 팝업 등으로 OAuth 승인 폼 POST 가
        // Origin: null 로 전송되는 경우만 예외 허용한다 (토큰·등록 클라이언트·PKCE 검증이 보호).
        // /mcp 등 다른 경로와 명시적 미등록 Origin 은 계속 403 차단하며 ACAO 에 null 을 반사하지 않는다.
        let oauth_form_null_origin = req.method() == Method::POST
            && req.uri().path() == "/oauth/authorize"
            && orig_str.trim().eq_ignore_ascii_case("null");
        if allowed {
            if let Ok(hv) = HeaderValue::from_str(orig_str.trim()) {
                allowed_origin_val = Some(hv);
            }
        } else if oauth_form_null_origin {
            // 통과시키되 allowed_origin_val 은 None 유지 (ACAO: null 반사 금지)
        } else if st.cfg.enforce_origin {
            st.log(format!(
                "🚫 [Origin] 미등록 Origin 차단 (403): {}",
                oauth::sanitize_log_value(orig_str, 128)
            ));
            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": { "code": -32000, "message": "Forbidden: Origin not allowed" }
                })),
            )
                .into_response();
            append_vary_origin(resp.headers_mut());
            return resp;
        } else {
            st.log(format!(
                "⚠️ [Origin] 미등록 Origin 감지 (관찰 모드): {}",
                oauth::sanitize_log_value(orig_str, 128)
            ));
        }
    }

    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::OK.into_response()
    } else {
        next.run(req).await
    };
    let h = resp.headers_mut();
    if let Some(orig_val) = allowed_origin_val {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig_val);
    } else {
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    }
    append_vary_origin(h);
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS, HEAD"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, X-API-Key, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Accept",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate"),
    );
    resp
}

pub fn build_router(state: Arc<ServerShared>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/favicon.ico", get(handle_favicon_ico))
        .route("/favicon.png", get(handle_icon_png))
        .route("/icon.png", get(handle_icon_png))
        .route("/icon-192.png", get(handle_icon_png))
        .route("/logo.png", get(handle_icon_png))
        .route("/apple-touch-icon.png", get(handle_apple_touch_icon))
        .route(
            "/apple-touch-icon-precomposed.png",
            get(handle_apple_touch_icon),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_well_known_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*rest}",
            get(handle_well_known_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handle_well_known_auth),
        )
        .route(
            "/.well-known/oauth-authorization-server/{*rest}",
            get(handle_well_known_auth),
        )
        .route(
            "/.well-known/openid-configuration",
            get(handle_well_known_auth),
        )
        .route("/oauth/register", post(handle_oauth_register))
        .route(
            "/oauth/authorize",
            get(handle_authorize_get).post(handle_authorize_post),
        )
        .route("/oauth/token", post(handle_oauth_token))
        .route("/sse", get(handle_sse).post(handle_mcp_post_legacy))
        .route("/messages", post(handle_messages))
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .route("/", get(handle_root).post(handle_mcp_post_legacy))
        .fallback(any(handle_fallback))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            cors_middleware,
        ))
        .with_state(state)
}

pub async fn serve(
    listener: TcpListener,
    state: Arc<ServerShared>,
    mut stop: watch::Receiver<bool>,
) {
    let app = build_router(state);
    let shutdown = async move {
        let _ = stop.wait_for(|v| *v).await;
    };
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        eprintln!("서버 오류: {e}");
    }
}

// ── 엔드포인트 ──────────────────────────────────────────────────────

async fn handle_health(State(st): State<Arc<ServerShared>>) -> impl IntoResponse {
    let tools = st.collect_exposed_tools().await.len();
    Json(json!({
        "status": "healthy",
        "server": SERVER_NAME,
        "version": SERVER_VERSION,
        "build_commit": crate::version::BUILD_COMMIT,
        "build_date": crate::version::BUILD_DATE,
        "auth_required": true,
        "tools_count": tools
    }))
}

const FAVICON_ICO: &[u8] = include_bytes!("assets/favicon.ico");
const ICON_192_PNG: &[u8] = include_bytes!("assets/icon-192.png");
const APPLE_TOUCH_ICON_PNG: &[u8] = include_bytes!("assets/apple-touch-icon.png");

const ROOT_HTML_HEAD: &str = r#"<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" sizes="192x192" href="/icon.png">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<title>MyLord MCP</title>
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--surface:#fff;--border:#e5e7eb;--text:#111827;--muted:#6b7280}
@media(prefers-color-scheme:dark){:root{--bg:#0d1015;--surface:#151a22;--border:#262e3a;--text:#f3f4f6;--muted:#9ca3af}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,"Pretendard",sans-serif}
main{display:flex;align-items:center;gap:14px;padding:18px 22px;border-radius:14px;background:var(--surface);border:1px solid var(--border)}
img{width:44px;height:44px;border-radius:10px;display:block;flex-shrink:0}
h1{margin:0;font-size:16px;font-weight:700}
p{margin:3px 0 0;font-size:13px;color:var(--muted)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
</style>
</head>
<body><main><img src="/icon.png" alt="MyLord MCP" width="44" height="44"><div><h1>MyLord MCP</h1><p>v"#;

const ROOT_HTML_TAIL: &str = r#" — MCP endpoint: <code>/mcp</code></p></div></main></body></html>"#;

fn static_asset(content_type: &'static str, bytes: &'static [u8]) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "public, max-age=86400"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (
                header::HeaderName::from_static("cross-origin-resource-policy"),
                "cross-origin",
            ),
        ],
        bytes,
    )
        .into_response()
}

pub(super) async fn handle_favicon_ico() -> Response {
    static_asset("image/x-icon", FAVICON_ICO)
}

pub(super) async fn handle_icon_png() -> Response {
    static_asset("image/png", ICON_192_PNG)
}

pub(super) async fn handle_apple_touch_icon() -> Response {
    static_asset("image/png", APPLE_TOUCH_ICON_PNG)
}

pub(super) async fn handle_root(headers: HeaderMap) -> Response {
    let ver = crate::version::version_full();
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/html"))
        .unwrap_or(false);
    if wants_html {
        let html = format!("{ROOT_HTML_HEAD}{ver}{ROOT_HTML_TAIL}");
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response();
    }
    format!("{SERVER_NAME} v{ver} — MCP endpoint: /mcp\n").into_response()
}

async fn handle_fallback(State(st): State<Arc<ServerShared>>, uri: axum::http::Uri) -> Response {
    let path = uri.path();
    let lower = path.to_ascii_lowercase();
    if ["icon", "favicon", "logo", "apple-touch"]
        .iter()
        .any(|k| lower.contains(k))
    {
        st.log(format!("⚠️ [404 icon] {path}"));
    }
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response()
}
