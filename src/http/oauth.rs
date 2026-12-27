//! OAuth 2.1 + PKCE(S256) + Dynamic Client Registration (LRU/만료 포함) 및 메타데이터 엔드포인트.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    ACCESS_TTL_SECS, REFRESH_TTL_SECS, ServerShared, ct_eq, hex_encode, json_err, no_store,
    now_unix, parse_urlencoded, percent_decode, percent_encode,
};
use crate::config::random_hex;
use crate::util::atomic_write_private;

pub(super) const MAX_OAUTH_CLIENTS: usize = 256;
pub(super) const MAX_REDIRECT_URIS_PER_CLIENT: usize = 16;
pub(super) const MAX_REDIRECT_URI_LEN: usize = 2048;
pub(super) const MAX_REFRESH_TOKENS_PER_CLIENT: usize = 32;
pub(super) const OAUTH_CLIENT_IDLE_TTL_SECS: u64 = REFRESH_TTL_SECS;
pub(super) const DCR_RATE_LIMIT: usize = 10;
const DCR_RATE_WINDOW: Duration = Duration::from_secs(60);
pub(super) const AUTH_FAIL_RATE_LIMIT: usize = 10;
pub(super) const AUTH_FAIL_GLOBAL_RATE_LIMIT: usize = 30;
const AUTH_FAIL_RATE_WINDOW: Duration = Duration::from_secs(60);
pub(super) const MAX_AUTH_FAIL_BUCKETS: usize = MAX_OAUTH_CLIENTS * 2;
pub(super) const OAUTH_LOG_VALUE_MAX_CHARS: usize = 64;

fn is_invisible_or_bidi_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

pub(super) fn sanitize_log_value(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut pending_space = false;
    let mut has_content = false;
    let mut truncated = false;
    for c in raw.chars() {
        if is_invisible_or_bidi_format_char(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() {
            if has_content {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if out_chars >= max_chars {
                truncated = true;
                break;
            }
            out.push(' ');
            out_chars += 1;
            pending_space = false;
        }
        if out_chars >= max_chars {
            truncated = true;
            break;
        }
        out.push(c);
        out_chars += 1;
        has_content = true;
    }
    if !has_content {
        return "(empty)".to_string();
    }
    if truncated {
        out.push('…');
    }
    out
}

pub(super) fn format_oauth_fail_log(
    scope: &str,
    status: StatusCode,
    reason: &str,
    detail: Option<&str>,
) -> String {
    let code = status.as_u16();
    match detail {
        Some(d) if !d.is_empty() => format!("⚠️ [{scope}] 거절 ({code}, {reason}, {d})"),
        _ => format!("⚠️ [{scope}] 거절 ({code}, {reason})"),
    }
}

pub(super) fn prune_auth_fail_buckets(
    buckets: &mut HashMap<String, VecDeque<Instant>>,
    now: Instant,
) {
    for q in buckets.values_mut() {
        while q
            .front()
            .map(|t| now.saturating_duration_since(*t) >= AUTH_FAIL_RATE_WINDOW)
            .unwrap_or(false)
        {
            q.pop_front();
        }
    }
    buckets.retain(|_, q| !q.is_empty());
}

pub(super) fn evict_oldest_unblocked_auth_fail_bucket(
    buckets: &mut HashMap<String, VecDeque<Instant>>,
    per_client_limit: usize,
) -> bool {
    let oldest_unblocked = buckets
        .iter()
        .filter(|(_, q)| q.len() < per_client_limit)
        .min_by_key(|(_, q)| q.back().copied())
        .map(|(id, _)| id.clone());
    if let Some(id) = oldest_unblocked {
        buckets.remove(&id);
        true
    } else {
        false
    }
}

pub(super) struct OAuthCode {
    pub(super) client_id: String,
    pub(super) redirect_uri: String,
    pub(super) code_challenge: String,
    pub(super) expires_at: u64,
}

// v1 persisted only the token hash; v2 records the last valid second as well.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum RefreshGrant {
    Legacy(String),
    Timed { hash: String, valid_through: u64 },
}

impl RefreshGrant {
    fn hash(&self) -> &str {
        match self {
            Self::Legacy(hash) | Self::Timed { hash, .. } => hash,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OAuthClient {
    pub(super) redirect_uris: HashSet<String>,
    pub(super) secret_hash: Option<[u8; 32]>,
    pub(super) auth_method: String,
    #[serde(default)]
    pub(super) created_at: u64,
    #[serde(default)]
    pub(super) last_used_at: u64,
    #[serde(default)]
    pub(super) refresh_token_hashes: Vec<RefreshGrant>,
    #[serde(default)]
    pub(super) refresh_rotation_enabled: bool,
    #[serde(default)]
    pub(super) at_generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthClientStore {
    version: u32,
    clients: HashMap<String, OAuthClient>,
}

fn is_valid_client_id(client_id: &str) -> bool {
    client_id
        .strip_prefix("nmcp_")
        .map(|suffix| suffix.len() == 24 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn validate_oauth_clients(clients: &HashMap<String, OAuthClient>) -> Result<()> {
    for (client_id, client) in clients {
        if !is_valid_client_id(client_id) {
            bail!("OAuth 저장소에 잘못된 client_id가 있습니다");
        }
        if client.redirect_uris.is_empty()
            || client.redirect_uris.len() > MAX_REDIRECT_URIS_PER_CLIENT
            || !client
                .redirect_uris
                .iter()
                .all(|uri| is_allowed_redirect_uri(uri))
        {
            bail!("OAuth 저장소에 잘못된 redirect_uri가 있습니다: {client_id}");
        }
        match client.auth_method.as_str() {
            "none" if client.secret_hash.is_none() => {}
            "client_secret_post" | "client_secret_basic" if client.secret_hash.is_some() => {}
            _ => bail!("OAuth 저장소의 인증 방식/secret hash 조합이 잘못되었습니다: {client_id}"),
        }
        if client.refresh_token_hashes.len() > MAX_REFRESH_TOKENS_PER_CLIENT
            || !client
                .refresh_token_hashes
                .iter()
                .map(RefreshGrant::hash)
                .all(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            bail!("OAuth 저장소에 잘못된 refresh_token 해시가 있습니다: {client_id}");
        }
    }
    Ok(())
}

fn load_oauth_clients_inner(
    path: &Path,
    enforce_perms: bool,
) -> Result<HashMap<String, OAuthClient>> {
    if enforce_perms {
        let parent = path
            .parent()
            .context("OAuth 저장소 상위 디렉터리가 없습니다")?;
        crate::util::private_leaf_dir(parent, false)?;
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("OAuth 저장소 확인 실패: {}", path.display()));
        }
    };
    if !metadata.file_type().is_file() {
        bail!("OAuth 저장소가 일반 파일이 아닙니다: {}", path.display());
    }
    if enforce_perms {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("OAuth 저장소 권한 설정 실패: {}", path.display()))?;
    }
    let bytes =
        fs::read(path).with_context(|| format!("OAuth 저장소 읽기 실패: {}", path.display()))?;
    let mut store: OAuthClientStore = serde_json::from_slice(&bytes)
        .with_context(|| format!("OAuth 저장소 JSON이 손상되었습니다: {}", path.display()))?;
    if !matches!(store.version, 1 | 2) {
        bail!("지원하지 않는 OAuth 저장소 버전입니다: {}", store.version);
    }
    validate_oauth_clients(&store.clients)?;
    // v1 last_used_at is updated on *every* issue/rotation. Its timestamp
    // therefore bounds issuance of every retained hash; never retire one early.
    // A missing timestamp means the expiry is unknown. Reserve a full TTL from
    // this load rather than make a live grant look like replay. The next write
    // persists this conservative deadline; a read-only load does not touch it.
    let loaded_at = now_unix();
    for client in store.clients.values_mut() {
        let latest = if client.last_used_at == 0 {
            loaded_at
        } else {
            client.last_used_at
        };
        for grant in &mut client.refresh_token_hashes {
            if let RefreshGrant::Legacy(hash) = grant {
                *grant = RefreshGrant::Timed {
                    hash: std::mem::take(hash),
                    valid_through: latest.saturating_add(REFRESH_TTL_SECS),
                };
            }
        }
    }
    Ok(store.clients)
}

pub(super) fn load_oauth_clients(path: &Path) -> Result<HashMap<String, OAuthClient>> {
    load_oauth_clients_inner(path, true)
}

fn persist_oauth_clients(path: &Path, clients: &HashMap<String, OAuthClient>) -> Result<()> {
    validate_oauth_clients(clients)?;
    let parent = path
        .parent()
        .context("OAuth 저장소 상위 디렉터리가 없습니다")?;
    crate::util::private_leaf_dir(parent, false)?;
    let store = OAuthClientStore {
        version: 2,
        clients: clients.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&store).context("OAuth 저장소 JSON 직렬화 실패")?;
    atomic_write_private(path, &bytes)
        .map_err(|e| anyhow::anyhow!("OAuth 저장소 저장 실패: {e}"))?;
    Ok(())
}

type OAuthClientsGuard = tokio::sync::OwnedMutexGuard<HashMap<String, OAuthClient>>;

// Every server-side whole-store mutation owns the same mutex until both
// disk persistence and the corresponding in-memory commit/rollback finish.
// Acquire before spawning so canceled requests don't leave queued transactions;
// once spawned, dropping the request's JoinHandle does NOT abort the owner.
async fn run_oauth_transaction<F, Fut>(
    st: Arc<ServerShared>,
    interrupted: &'static str,
    transaction: F,
) -> Response
where
    F: FnOnce(Arc<ServerShared>, OAuthClientsGuard) -> Fut,
    Fut: std::future::Future<Output = Response> + Send + 'static,
{
    let clients = st.oauth_clients.clone().lock_owned().await;
    tokio::spawn(transaction(st, clients))
        .await
        .unwrap_or_else(|_| {
            json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                interrupted,
            )
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClientSummary {
    pub id: String,
    pub auth_method: String,
    pub redirect_uri_count: usize,
    pub active: bool,
    pub last_used_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneReason {
    Inactive,
    IdleExpired,
}

impl PruneReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::IdleExpired => "idle-expired",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedClient {
    pub id: String,
    pub reason: PruneReason,
}

/// CLI(`mylord-mcp oauth-clients list`) 및 `doctor`용 읽기 전용 조회.
pub fn list_oauth_clients(path: &Path) -> Result<Vec<(String, String, usize)>> {
    let clients = load_oauth_clients_inner(path, false)?;
    let mut rows: Vec<(String, String, usize)> = clients
        .into_iter()
        .map(|(id, c)| (id, c.auth_method, c.redirect_uris.len()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rows)
}

/// CLI(`mylord-mcp oauth-clients list`)용 상세 읽기 전용 조회.
pub fn list_oauth_clients_detailed(path: &Path) -> Result<Vec<OAuthClientSummary>> {
    let clients = load_oauth_clients_inner(path, false)?;
    let mut rows: Vec<OAuthClientSummary> = clients
        .into_iter()
        .map(|(id, c)| {
            let active = c.is_active();
            let redirect_uri_count = c.redirect_uris.len();
            let last_used_at = c.last_used_at;
            OAuthClientSummary {
                id,
                auth_method: c.auth_method,
                redirect_uri_count,
                active,
                last_used_at,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rows)
}

/// 지정한 OAuth 클라이언트 ID들을 원자적으로 삭제한다(하나라도 없거나 잘못되면 변경 없음).
pub fn remove_oauth_clients(path: &Path, ids: &[String]) -> Result<Vec<String>> {
    if ids.is_empty() {
        bail!("삭제할 OAuth 클라이언트 ID를 1개 이상 지정해야 합니다");
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let mut unique_ids = Vec::with_capacity(ids.len());
    for id in ids {
        if !is_valid_client_id(id) {
            bail!("잘못된 OAuth client_id 형식입니다: {id}");
        }
        if seen.insert(id.as_str()) {
            unique_ids.push(id.clone());
        }
    }
    let mut clients = load_oauth_clients_inner(path, false)?;
    let missing: Vec<&str> = unique_ids
        .iter()
        .map(String::as_str)
        .filter(|id| !clients.contains_key(*id))
        .collect();
    if !missing.is_empty() {
        bail!(
            "존재하지 않는 OAuth client_id가 포함되어 삭제를 중단했습니다: {}",
            missing.join(", ")
        );
    }
    for id in &unique_ids {
        clients.remove(id);
    }
    persist_oauth_clients(path, &clients)?;
    Ok(unique_ids)
}

pub(super) fn prune_oauth_clients_at(
    path: &Path,
    idle_ttl_secs: Option<u64>,
    dry_run: bool,
    now_ts: u64,
) -> Result<Vec<PrunedClient>> {
    if idle_ttl_secs == Some(0) {
        bail!("idle TTL(초)은 1 이상이어야 합니다");
    }
    let ttl = idle_ttl_secs.unwrap_or(OAUTH_CLIENT_IDLE_TTL_SECS);
    let mut clients = load_oauth_clients_inner(path, false)?;
    let mut pruned: Vec<PrunedClient> = clients
        .iter()
        .filter_map(|(id, client)| {
            if !client.is_active() {
                Some(PrunedClient {
                    id: id.clone(),
                    reason: PruneReason::Inactive,
                })
            } else if client.last_used_at > 0 && now_ts.saturating_sub(client.last_used_at) > ttl {
                Some(PrunedClient {
                    id: id.clone(),
                    reason: PruneReason::IdleExpired,
                })
            } else {
                None
            }
        })
        .collect();
    pruned.sort_by(|a, b| a.id.cmp(&b.id));
    if !dry_run && !pruned.is_empty() {
        for item in &pruned {
            clients.remove(&item.id);
        }
        persist_oauth_clients(path, &clients)?;
    }
    Ok(pruned)
}

/// 비활성 또는 유휴 만료된 OAuth 클라이언트를 정리한다.
pub fn prune_oauth_clients(
    path: &Path,
    idle_ttl_secs: Option<u64>,
    dry_run: bool,
) -> Result<Vec<PrunedClient>> {
    prune_oauth_clients_at(path, idle_ttl_secs, dry_run, now_unix())
}

/// CLI(`mylord-mcp oauth-clients clear`)용 OAuth 클라이언트 저장소 초기화.
pub fn clear_oauth_clients(path: &Path) -> Result<usize> {
    let existing = load_oauth_clients_inner(path, false)?.len();
    if path.exists() {
        persist_oauth_clients(path, &HashMap::new())?;
    }
    Ok(existing)
}

pub(super) fn hash_refresh_token(token: &str) -> String {
    hex_encode(&Sha256::digest(token.as_bytes()))
}

impl OAuthClient {
    pub(super) fn is_active(&self) -> bool {
        !self.refresh_token_hashes.is_empty() || !self.refresh_rotation_enabled
    }

    pub(super) fn authenticates(&self, secret: Option<&str>, via_basic: bool) -> bool {
        match self.auth_method.as_str() {
            "none" => !via_basic && secret.is_none(),
            "client_secret_post" | "client_secret_basic" => {
                let method_matches = (self.auth_method == "client_secret_basic") == via_basic;
                let Some(expected) = self.secret_hash else {
                    return false;
                };
                let Some(secret) = secret else { return false };
                method_matches && ct_eq(&expected, &Sha256::digest(secret.as_bytes()))
            }
            _ => false,
        }
    }

    fn prune_refresh_grants(&mut self, now: u64) {
        self.refresh_token_hashes.retain(
            |g| !matches!(g, RefreshGrant::Timed { valid_through, .. } if *valid_through < now),
        );
    }

    fn record_refresh_grant(&mut self, hash: String, issued_at: u64) {
        debug_assert!(self.refresh_token_hashes.len() < MAX_REFRESH_TOKENS_PER_CLIENT);
        self.refresh_rotation_enabled = true;
        self.refresh_token_hashes.push(RefreshGrant::Timed {
            hash,
            valid_through: issued_at.saturating_add(REFRESH_TTL_SECS),
        });
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().ok().filter(|&p| p > 0).is_some()
}

fn authorize_page_headers(mut resp: Response, _redirect_uri: &str) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'",
        ),
    );
    h.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

fn is_valid_https_host(host: &str) -> bool {
    !host.is_empty()
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

/// redirect_uri 는 https:// 또는 로컬 루프백(localhost/127.0.0.1/[::1])만 허용한다.
/// 앞뒤 공백·제어문자·역슬래시·빈 호스트·유효 범위 밖 포트를 거부한다.
pub(super) fn is_allowed_redirect_uri(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_REDIRECT_URI_LEN
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        if let Some(ipv6_rest) = authority.strip_prefix('[') {
            let Some((addr, after)) = ipv6_rest.split_once(']') else {
                return false;
            };
            if addr.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            return after.is_empty() || after.strip_prefix(':').map(is_valid_port).unwrap_or(false);
        }
        if let Some((host, port)) = authority.split_once(':') {
            return !host.contains(':') && is_valid_https_host(host) && is_valid_port(port);
        }
        return is_valid_https_host(authority);
    }
    for prefix in ["http://localhost", "http://127.0.0.1", "http://[::1]"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
                return true;
            }
            if let Some(port_rest) = rest.strip_prefix(':') {
                let port = port_rest.split(['/', '?', '#']).next().unwrap_or("");
                return is_valid_port(port);
            }
            return false;
        }
    }
    false
}

/// `#fragment`가 있으면 그 앞에 query 파라미터(`code`/`state`/`iss`)를 삽입한다.
pub(super) fn append_redirect_params(
    redirect_uri: &str,
    code: &str,
    state: Option<&str>,
    issuer: Option<&str>,
) -> String {
    let (base, frag) = match redirect_uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (redirect_uri, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut loc = format!("{base}{sep}code={}", percent_encode(code));
    if let Some(s) = state.filter(|s| !s.is_empty()) {
        loc.push_str(&format!("&state={}", percent_encode(s)));
    }
    if let Some(iss) = issuer.filter(|s| !s.is_empty()) {
        loc.push_str(&format!("&iss={}", percent_encode(iss)));
    }
    if let Some(f) = frag {
        loc.push('#');
        loc.push_str(f);
    }
    loc
}

fn is_valid_rfc3986_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

pub(super) fn redirect_host(uri: &str) -> String {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return String::new();
    };
    if !is_valid_rfc3986_scheme(scheme) {
        return String::new();
    }
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return String::new();
    }
    let valid = if let Some(ipv6_rest) = authority.strip_prefix('[') {
        ipv6_rest.split_once(']').is_some_and(|(addr, after)| {
            addr.parse::<std::net::Ipv6Addr>().is_ok()
                && (after.is_empty() || after.strip_prefix(':').is_some_and(is_valid_port))
        })
    } else if let Some((host, port)) = authority.split_once(':') {
        !host.contains(':') && is_valid_https_host(host) && is_valid_port(port)
    } else {
        is_valid_https_host(authority)
    };
    if valid {
        authority.to_string()
    } else {
        String::new()
    }
}

// ── 라우터 ──────────────────────────────────────────────────────────

pub(super) async fn handle_well_known_resource(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = st.base_url(&headers);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp"],
        "logo_uri": format!("{base}/icon.png")
    }))
}

pub(super) async fn handle_well_known_auth(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let base = st.base_url(&headers);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": ["mcp"],
        "logo_uri": format!("{base}/icon.png")
    }))
}

pub(super) async fn handle_oauth_register(
    State(st): State<Arc<ServerShared>>,
    body: String,
) -> Response {
    let reg: Value = if body.trim().is_empty() {
        json!({})
    } else {
        match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => {
                st.log(format_oauth_fail_log(
                    "OAuth DCR",
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata/json_parse",
                    None,
                ));
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_client_metadata",
                    "JSON 파싱 실패",
                );
            }
        }
    };
    let uris = reg
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if uris.len() > MAX_REDIRECT_URIS_PER_CLIENT {
        let detail = format!("count={}", uris.len());
        st.log(format_oauth_fail_log(
            "OAuth DCR",
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri/too_many",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            &format!("redirect_uris 는 최대 {MAX_REDIRECT_URIS_PER_CLIENT}개까지 허용됩니다"),
        );
    }
    if uris.is_empty()
        || !uris
            .iter()
            .all(|u| u.as_str().map(is_allowed_redirect_uri).unwrap_or(false))
    {
        let detail = format!("count={}", uris.len());
        st.log(format_oauth_fail_log(
            "OAuth DCR",
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri/disallowed_or_empty",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris 는 https:// 또는 http://localhost|127.0.0.1 만 허용됩니다",
        );
    }

    let auth_method = match reg.get("token_endpoint_auth_method") {
        None | Some(Value::Null) => "client_secret_basic".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        let detail = format!(
            "method={}",
            sanitize_log_value(&auth_method, OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth DCR",
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata/unsupported_auth_method",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "token_endpoint_auth_method must be none, client_secret_post, or client_secret_basic",
        );
    }

    // DCR 등록 속도 제한 (1분당 10회)
    {
        let now = Instant::now();
        let mut q = st.dcr_timestamps.lock().await;
        while q
            .front()
            .map(|t| now.saturating_duration_since(*t) >= DCR_RATE_WINDOW)
            .unwrap_or(false)
        {
            q.pop_front();
        }
        if q.len() >= DCR_RATE_LIMIT {
            drop(q);
            st.log(format_oauth_fail_log(
                "OAuth DCR",
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable/dcr_rate_limit",
                None,
            ));
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
                "DCR rate limit exceeded (max 10 per minute)",
            );
        }
        q.push_back(now);
    }

    run_oauth_transaction(st, "client registration interrupted", move |st, mut clients| async move {
        let cid = format!("nmcp_{}", random_hex(12));
        let client_secret = if auth_method == "none" {
            None
        } else {
            Some(random_hex(24))
        };
        let redirect_set = uris
            .iter()
            .filter_map(|u| u.as_str().map(str::to_string))
            .collect::<HashSet<_>>();
        let secret_hash = client_secret
            .as_deref()
            .map(|secret| Sha256::digest(secret.as_bytes()).into());
        let now_ts = now_unix();
        let prev_snapshot = clients.clone();
        // 만료된 미사용 클라이언트를 먼저 정리하고, 여전히 상한이면 가장 오래 미사용(LRU) 1개를 퇴출한다.
        clients.retain(|_, c| {
            c.last_used_at == 0 || now_ts.saturating_sub(c.last_used_at) <= OAUTH_CLIENT_IDLE_TTL_SECS
        });
        let mut evicted_id: Option<String> = None;
        if clients.len() >= MAX_OAUTH_CLIENTS {
            let oldest_inactive = clients
                .iter()
                .filter(|(_, c)| !c.is_active())
                .min_by_key(|(id, c)| (c.last_used_at, c.created_at, id.as_str()))
                .map(|(id, _)| id.clone());
            if let Some(oldest_id) = oldest_inactive {
                clients.remove(&oldest_id);
                evicted_id = Some(oldest_id);
            } else {
                *clients = prev_snapshot;
                drop(clients);
                st.log("⚠️ [OAuth DCR] 활성 클라이언트 상한 도달 — 신규 등록 거부 (503)");
                return json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "OAuth client capacity reached with active clients",
                );
            }
        }
        clients.insert(
            cid.clone(),
            OAuthClient {
                redirect_uris: redirect_set,
                secret_hash,
                auth_method: auth_method.clone(),
                created_at: now_ts,
                last_used_at: now_ts,
                refresh_token_hashes: Vec::new(),
                refresh_rotation_enabled: true,
                at_generation: 0,
            },
        );
        let persist_path = st.oauth_clients_file.clone();
        let snapshot = clients.clone();
        let persist_res =
            tokio::task::spawn_blocking(move || persist_oauth_clients(&persist_path, &snapshot))
                .await
                .map_err(|e| anyhow::anyhow!("OAuth 저장 작업 실패: {e}"))
                .and_then(|r| r);
        if let Err(error) = persist_res {
            *clients = prev_snapshot;
            drop(clients);
            st.log(format!("❌ [OAuth DCR] 클라이언트 저장 실패: {error:#}"));
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "client registration could not be persisted",
            );
        }
        drop(clients);
        if let Some(ev) = evicted_id {
            st.log(format!(
                "♻️ [OAuth DCR] 상한 도달로 LRU 클라이언트 정리: {ev}"
            ));
        }

        let mut info = json!({
            "client_id": cid,
            "client_id_issued_at": now_unix(),
            "client_name": reg.get("client_name").and_then(|v| v.as_str()).unwrap_or("MCP Client"),
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        });
        if let Some(secret) = client_secret {
            info["client_secret"] = json!(secret);
            info["client_secret_expires_at"] = json!(0);
        }
        st.log(format!("🔑 [OAuth DCR] 클라이언트 등록: {cid}"));
        (StatusCode::CREATED, Json(info)).into_response()
    }).await
}

pub(super) const AUTHORIZE_HTML: &str = r#"<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>MyLord MCP 연결 승인</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" sizes="192x192" href="/icon.png">
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png">
<style>
:root{
  color-scheme:light dark;
  --bg:#f4f5f7;
  --bg-glow:rgba(37,99,235,.045);
  --surface:#ffffff;
  --surface-muted:#f7f8fa;
  --border:#e4e7ec;
  --border-strong:#cfd4dc;
  --text:#111827;
  --text-muted:#556070;
  --text-subtle:#6b7482;
  --icon-bg:#f2f4f7;
  --icon-fg:#1f2937;
  --input-bg:#ffffff;
  --btn-bg:#14181f;
  --btn-hover:#2563eb;
  --btn-active:#1d4ed8;
  --btn-fg:#ffffff;
  --focus:#2563eb;
  --focus-ring:rgba(37,99,235,.16);
  --err-bg:#fef3f2;
  --err-border:#fecdca;
  --err-fg:#b42318;
  --shadow:0 1px 2px rgba(16,24,40,.04),0 14px 36px rgba(16,24,40,.07);
}
@media(prefers-color-scheme:dark){
  :root{
    --bg:#0d0f13;
    --bg-glow:rgba(96,165,250,.06);
    --surface:#15181e;
    --surface-muted:#101318;
    --border:#262b34;
    --border-strong:#353c49;
    --text:#f0f2f5;
    --text-muted:#a3acb9;
    --text-subtle:#7f8999;
    --icon-bg:#1c212a;
    --icon-fg:#e5e7eb;
    --input-bg:#0f1217;
    --btn-bg:#eef0f4;
    --btn-hover:#60a5fa;
    --btn-active:#3b82f6;
    --btn-fg:#0d0f13;
    --focus:#60a5fa;
    --focus-ring:rgba(96,165,250,.22);
    --err-bg:rgba(240,68,56,.11);
    --err-border:rgba(240,68,56,.34);
    --err-fg:#fda29b;
    --shadow:0 1px 2px rgba(0,0,0,.38),0 18px 44px rgba(0,0,0,.5);
  }
}
*,*::before,*::after{box-sizing:border-box}
body{
  margin:0;
  padding:24px 16px;
  display:flex;
  min-height:100vh;
  min-height:100svh;
  background-color:var(--bg);
  background-image:radial-gradient(640px circle at 50% -10%,var(--bg-glow),transparent 70%);
  background-repeat:no-repeat;
  color:var(--text);
  font-family:"Pretendard",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans KR",sans-serif;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
.shell{width:100%;max-width:420px;margin:auto}
.card{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:16px;
  padding:28px;
  box-shadow:var(--shadow);
}
.brand{
  display:flex;
  align-items:center;
  gap:10px;
  margin-bottom:20px;
}
.mark{
  width:34px;
  height:34px;
  border-radius:9px;
  display:inline-flex;
  align-items:center;
  justify-content:center;
  overflow:hidden;
  flex-shrink:0;
}
.mark img{width:100%;height:100%;display:block}
.brand-name{
  font-size:13.5px;
  font-weight:600;
  letter-spacing:-.01em;
  color:var(--text-muted);
}
h1{
  margin:0 0 8px;
  font-size:21px;
  font-weight:700;
  line-height:1.3;
  letter-spacing:-.025em;
  color:var(--text);
}
.desc{
  margin:0 0 20px;
  font-size:14px;
  line-height:1.6;
  color:var(--text-muted);
}
.desc strong{color:var(--text);font-weight:600}
.err{
  display:flex;
  align-items:flex-start;
  gap:8px;
  margin-bottom:18px;
  padding:10px 12px;
  border-radius:10px;
  background:var(--err-bg);
  border:1px solid var(--err-border);
  color:var(--err-fg);
  font-size:13px;
  line-height:1.45;
}
.err svg{flex-shrink:0;margin-top:1px}
.meta{
  margin:0 0 22px;
  border:1px solid var(--border);
  border-radius:12px;
  background:var(--surface-muted);
  overflow:hidden;
}
.meta-row{
  display:flex;
  align-items:baseline;
  justify-content:space-between;
  gap:16px;
  padding:11px 14px;
}
.meta-row+.meta-row{border-top:1px solid var(--border)}
.meta dt{
  font-size:12.5px;
  font-weight:500;
  color:var(--text-subtle);
  white-space:nowrap;
  flex-shrink:0;
}
.meta dd{
  margin:0;
  font-family:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,Monaco,Consolas,monospace;
  font-size:12.5px;
  line-height:1.45;
  color:var(--text);
  text-align:right;
  word-break:break-all;
}
label{
  display:block;
  margin-bottom:8px;
  font-size:13px;
  font-weight:600;
  color:var(--text);
}
input[type=password]{
  width:100%;
  height:44px;
  padding:0 13px;
  border-radius:10px;
  border:1px solid var(--border-strong);
  background:var(--input-bg);
  color:var(--text);
  font-family:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,Monaco,Consolas,monospace;
  font-size:14px;
  transition:border-color .15s ease,box-shadow .15s ease;
}
input[type=password]::placeholder{
  color:var(--text-subtle);
  font-family:"Pretendard",system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans KR",sans-serif;
  font-size:13.5px;
}
input[type=password]:focus{
  outline:none;
  border-color:var(--focus);
  box-shadow:0 0 0 3px var(--focus-ring);
}
button{
  margin-top:14px;
  width:100%;
  height:44px;
  border:0;
  border-radius:10px;
  background:var(--btn-bg);
  color:var(--btn-fg);
  font-family:inherit;
  font-size:14.5px;
  font-weight:600;
  letter-spacing:-.01em;
  cursor:pointer;
  transition:background-color .15s ease,transform .06s ease;
}
button:hover{background:var(--btn-hover)}
button:active{background:var(--btn-active);transform:translateY(.5px)}
button:focus-visible{
  outline:none;
  box-shadow:0 0 0 3px var(--focus-ring);
}
.hint{
  margin:14px 4px 0;
  text-align:center;
  font-size:12.5px;
  line-height:1.5;
  color:var(--text-subtle);
}
.hint code{
  padding:2px 6px;
  border-radius:5px;
  border:1px solid var(--border);
  background:var(--surface);
  color:var(--text-muted);
  font-family:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,Monaco,Consolas,monospace;
  font-size:12px;
}
@media(max-width:400px){
  .card{padding:22px 18px;border-radius:14px}
  .meta-row{flex-direction:column;gap:4px}
  .meta dd{text-align:left}
}
@media(prefers-reduced-motion:reduce){
  input[type=password],button{transition:none}
}
</style>
</head>
<body>
<main class="shell">
  <section class="card" aria-labelledby="auth-title">
    <div class="brand">
      <span class="mark" aria-hidden="true">
        <img src="/icon.png" alt="" width="34" height="34">
      </span>
      <span class="brand-name">MyLord MCP</span>
    </div>
    <h1 id="auth-title">연결 요청 승인</h1>
    <p class="desc">외부 AI 클라이언트가 <strong>이 PC의 파일과 셸</strong>에 접근하려고 합니다. 방금 직접 연결을 시작한 경우에만 승인해 주세요.</p>
    __ERR__
    <dl class="meta">
      <div class="meta-row">
        <dt>클라이언트</dt>
        <dd>__CLIENT__</dd>
      </div>
      <div class="meta-row">
        <dt>돌아갈 호스트</dt>
        <dd>__HOST__</dd>
      </div>
    </dl>
    <form method="POST" action="/oauth/authorize">
      __HIDDEN__
      <label for="token">인증 토큰</label>
      <input id="token" type="password" name="token" placeholder="토큰을 입력하세요" autocomplete="current-password" spellcheck="false" required autofocus>
      <button type="submit">연결 승인</button>
    </form>
  </section>
  <p class="hint">터미널에서 <code>mylord-mcp token</code> 명령으로 확인할 수 있습니다.</p>
</main>
</body>
</html>"#;

pub(super) fn render_authorize(params: &HashMap<String, String>, error_msg: &str) -> String {
    let mut hidden = String::new();
    for k in [
        "client_id",
        "redirect_uri",
        "response_type",
        "state",
        "code_challenge",
        "code_challenge_method",
        "scope",
        "resource",
    ] {
        let v = params.get(k).map(String::as_str).unwrap_or("");
        hidden.push_str(&format!(
            "<input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
            html_escape(k),
            html_escape(v)
        ));
    }
    let err = if error_msg.is_empty() {
        String::new()
    } else {
        format!(
            "<div class=\"err\" role=\"alert\"><svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.9\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><line x1=\"12\" y1=\"8\" x2=\"12\" y2=\"12\"/><line x1=\"12\" y1=\"16\" x2=\"12.01\" y2=\"16\"/></svg><span>{}</span></div>",
            html_escape(error_msg)
        )
    };
    let redirect = params.get("redirect_uri").map(String::as_str).unwrap_or("");
    AUTHORIZE_HTML
        .replace("__ERR__", &err)
        .replace(
            "__CLIENT__",
            &html_escape(
                params
                    .get("client_id")
                    .map(String::as_str)
                    .unwrap_or("(없음)"),
            ),
        )
        .replace("__HOST__", &html_escape(&redirect_host(redirect)))
        .replace("__HIDDEN__", &hidden)
}

/// authorize 요청 파라미터 검증 (GET/POST 공통). 문제가 있으면 에러 응답을 돌려준다.
pub(super) fn validate_authorize(p: &HashMap<String, String>) -> Option<Response> {
    let client_id = p.get("client_id").map(|s| s.trim()).unwrap_or("");
    if client_id.is_empty() {
        return Some(json_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id is required",
        ));
    }
    let redirect = p.get("redirect_uri").map(|s| s.trim()).unwrap_or("");
    if redirect.is_empty() || !is_allowed_redirect_uri(redirect) {
        return Some(json_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri 는 https:// 또는 http://localhost|127.0.0.1 이어야 합니다",
        ));
    }
    if p.get("response_type").map(String::as_str) != Some("code") {
        return Some(json_err(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "response_type=code 만 지원합니다",
        ));
    }
    let challenge_ok = p
        .get("code_challenge")
        .map(|s| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .unwrap_or(false);
    let method_ok = p
        .get("code_challenge_method")
        .map(|m| m == "S256")
        .unwrap_or(false);
    if !challenge_ok || !method_ok {
        return Some(json_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "PKCE(code_challenge + code_challenge_method=S256) 가 필요합니다",
        ));
    }
    None
}

async fn validate_registered_authorize(
    st: &ServerShared,
    p: &HashMap<String, String>,
) -> Option<Response> {
    let client_id = p.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = p.get("redirect_uri").map(String::as_str).unwrap_or("");
    let registered = {
        let clients = st.oauth_clients.lock().await;
        clients
            .get(client_id)
            .is_some_and(|client| client.redirect_uris.contains(redirect_uri))
    };
    if registered {
        return None;
    }
    st.log(format!(
        "⚠️ [OAuth Authorize] 미등록 client_id 또는 redirect_uri 불일치 (client={}, to={})",
        sanitize_log_value(client_id, OAUTH_LOG_VALUE_MAX_CHARS),
        sanitize_log_value(&redirect_host(redirect_uri), OAUTH_LOG_VALUE_MAX_CHARS)
    ));
    Some(json_err(
        StatusCode::BAD_REQUEST,
        "invalid_client",
        "client_id is not registered or redirect_uri does not match its registration",
    ))
}

pub(super) async fn handle_authorize_get(
    State(st): State<Arc<ServerShared>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Some(err) = validate_authorize(&q) {
        st.log("⚠️ [OAuth Authorize] 잘못된 요청(PKCE/redirect_uri)");
        return err;
    }
    if let Some(err) = validate_registered_authorize(&st, &q).await {
        return err;
    }
    let client_id = q.get("client_id").map(String::as_str).unwrap_or("");
    let redirect_uri = q.get("redirect_uri").map(String::as_str).unwrap_or("");
    st.log(format!(
        "🌐 [OAuth Authorize] 승인 화면 요청 (client={client_id}, to={})",
        redirect_host(redirect_uri)
    ));
    authorize_page_headers(Html(render_authorize(&q, "")).into_response(), redirect_uri)
}

pub(super) async fn handle_authorize_post(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form = parse_urlencoded(&body);
    if let Some(err) = validate_authorize(&form) {
        let detail = format!(
            "client={}",
            sanitize_log_value(
                form.get("client_id").map(String::as_str).unwrap_or(""),
                OAUTH_LOG_VALUE_MAX_CHARS
            )
        );
        st.log(format_oauth_fail_log(
            "OAuth Authorize",
            StatusCode::BAD_REQUEST,
            "invalid_request/validate_failed",
            Some(&detail),
        ));
        return err;
    }
    if let Some(err) = validate_registered_authorize(&st, &form).await {
        return err;
    }
    let redirect_uri_ref = form.get("redirect_uri").map(String::as_str).unwrap_or("");
    let client_id_ref = form.get("client_id").map(String::as_str).unwrap_or("");
    let submitted = form.get("token").map(|s| s.trim()).unwrap_or("");
    let rate_limited = || {
        let mut resp = authorize_page_headers(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Html(render_authorize(
                    &form,
                    "인증 시도가 너무 많습니다. 잠시 후 다시 시도하세요.",
                )),
            )
                .into_response(),
            redirect_uri_ref,
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        resp
    };
    let now = Instant::now();
    let mut buckets = st.auth_fail_timestamps.lock().await;
    prune_auth_fail_buckets(&mut buckets, now);
    let client_fails = buckets.get(client_id_ref).map_or(0, VecDeque::len);
    let total_fails: usize = buckets.values().map(VecDeque::len).sum();
    let rejection_reason = if client_fails >= AUTH_FAIL_RATE_LIMIT {
        Some("클라이언트 한도")
    } else if total_fails >= AUTH_FAIL_GLOBAL_RATE_LIMIT {
        Some("전역 한도")
    } else if !buckets.contains_key(client_id_ref)
        && buckets.len() >= MAX_AUTH_FAIL_BUCKETS
        && !buckets.values().any(|q| q.len() < AUTH_FAIL_RATE_LIMIT)
    {
        Some("버킷 포화")
    } else {
        None
    };
    if let Some(reason) = rejection_reason {
        drop(buckets);
        st.log(format!(
            "⚠️ [OAuth Authorize] 인증 실패 속도 제한 초과 (429, {reason}, client={client_id_ref})"
        ));
        return rate_limited();
    }
    if !ct_eq(submitted.as_bytes(), st.cfg.auth_token.trim().as_bytes()) {
        if !buckets.contains_key(client_id_ref)
            && buckets.len() >= MAX_AUTH_FAIL_BUCKETS
            && !evict_oldest_unblocked_auth_fail_bucket(&mut buckets, AUTH_FAIL_RATE_LIMIT)
        {
            drop(buckets);
            st.log(format!(
                "⚠️ [OAuth Authorize] 인증 실패 속도 제한 초과 (429, 버킷 포화, client={client_id_ref})"
            ));
            return rate_limited();
        }
        buckets
            .entry(client_id_ref.to_string())
            .or_default()
            .push_back(now);
        drop(buckets);
        st.log(format!(
            "⚠️ [OAuth Authorize] 잘못된 보안 토큰 입력 (client={})",
            sanitize_log_value(client_id_ref, OAUTH_LOG_VALUE_MAX_CHARS)
        ));
        return authorize_page_headers(
            (
                StatusCode::UNAUTHORIZED,
                Html(render_authorize(&form, "인증 토큰이 일치하지 않습니다.")),
            )
                .into_response(),
            redirect_uri_ref,
        );
    }
    buckets.remove(client_id_ref);
    drop(buckets);
    let redirect_uri = form.get("redirect_uri").cloned().unwrap_or_default();
    let client_id = form.get("client_id").cloned().unwrap_or_default();
    let code = random_hex(24);
    {
        let now = now_unix();
        let mut codes = st.oauth_codes.lock().await;
        codes.retain(|_, c| c.expires_at > now);
        if codes.len() >= 256 {
            drop(codes);
            let detail = format!(
                "client={}",
                sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
            );
            st.log(format_oauth_fail_log(
                "OAuth Authorize",
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable/code_limit",
                Some(&detail),
            ));
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
                "대기 중인 인증 코드가 너무 많습니다",
            );
        }
        codes.insert(
            code.clone(),
            OAuthCode {
                client_id: client_id.clone(),
                redirect_uri: redirect_uri.clone(),
                code_challenge: form.get("code_challenge").cloned().unwrap_or_default(),
                expires_at: now + 300,
            },
        );
    }
    let issuer = st.base_url(&headers);
    let loc = append_redirect_params(
        &redirect_uri,
        &code,
        form.get("state").map(String::as_str),
        Some(&issuer),
    );
    let loc_val = match HeaderValue::from_str(&loc) {
        Ok(v) => v,
        Err(_) => {
            let detail = format!(
                "client={}, to={}",
                sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS),
                sanitize_log_value(&redirect_host(&redirect_uri), OAUTH_LOG_VALUE_MAX_CHARS)
            );
            st.log(format_oauth_fail_log(
                "OAuth Authorize",
                StatusCode::BAD_REQUEST,
                "invalid_request/invalid_location_header",
                Some(&detail),
            ));
            return json_err(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "유효하지 않은 redirect_uri 입니다",
            );
        }
    };
    st.log(format!(
        "✅ [OAuth Authorize] 승인 완료 (client={client_id}, to={})",
        redirect_host(&redirect_uri)
    ));
    let mut resp = (StatusCode::FOUND, Body::empty()).into_response();
    resp.headers_mut().insert(header::LOCATION, loc_val);
    no_store(resp)
}

async fn oauth_client_authenticated(
    st: &ServerShared,
    client_id: &str,
    secret: Option<&str>,
    via_basic: bool,
) -> bool {
    let clients = st.oauth_clients.lock().await;
    clients
        .get(client_id)
        .map(|client| client.authenticates(secret, via_basic))
        .unwrap_or(false)
}

async fn exchange_authorization_code(
    st: Arc<ServerShared>,
    params: HashMap<String, String>,
    client_id: String,
    mut clients: OAuthClientsGuard,
) -> Response {
    let code = params.get("code").map(String::as_str).unwrap_or("");
    // Claim the original slot until the transaction resolves; concurrent
    // exchanges cannot double-spend it, and recovery cannot exceed the code cap.
    let mut codes = st.oauth_codes.lock().await;
    let code_info = codes.remove(code);
    let Some(info) = code_info else {
        let detail = format!(
            "client={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/invalid_code",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid or expired code",
        );
    };
    if now_unix() >= info.expires_at {
        let detail = format!(
            "client={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/expired_code",
            Some(&detail),
        ));
        return json_err(StatusCode::BAD_REQUEST, "invalid_grant", "Expired code");
    }
    if info.client_id != client_id {
        let detail = format!(
            "client={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/client_id_mismatch",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "client_id mismatch",
        );
    }
    let Some(redirect_uri) = params.get("redirect_uri") else {
        let detail = format!(
            "client={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/missing_redirect_uri",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri is required",
        );
    };
    if redirect_uri != &info.redirect_uri {
        let detail = format!(
            "client={}, to={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS),
            sanitize_log_value(&redirect_host(redirect_uri), OAUTH_LOG_VALUE_MAX_CHARS)
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/redirect_uri_mismatch",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }
    let verifier = params
        .get("code_verifier")
        .map(String::as_str)
        .unwrap_or("");
    let valid_verifier = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if !valid_verifier || !ct_eq(digest.as_bytes(), info.code_challenge.as_bytes()) {
        let detail = format!(
            "client={}, verifier_len={}",
            sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS),
            verifier.len()
        );
        st.log(format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/pkce_failed",
            Some(&detail),
        ));
        return json_err(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        );
    }
    let cid = client_id;
    let mut snapshot = clients.clone();
    let Some(client) = snapshot.get_mut(&cid) else {
        return json_err(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client authentication failed",
        );
    };
    let issued_at = now_unix();
    if issued_at >= info.expires_at {
        return json_err(StatusCode::BAD_REQUEST, "invalid_grant", "Expired code");
    }
    client.prune_refresh_grants(issued_at);
    if client.refresh_token_hashes.len() >= MAX_REFRESH_TOKENS_PER_CLIENT {
        // Refuse the new session, not an existing, unused refresh token.
        codes.insert(code.to_owned(), info);
        return json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "active refresh-token capacity reached",
        );
    }
    let new_at = st.issue_access_token(&cid, client.at_generation);
    let new_rt = st.issue_token_at("rt", &cid, issued_at);
    client.record_refresh_grant(hash_refresh_token(&new_rt), issued_at);
    client.last_used_at = issued_at;
    let path = st.oauth_clients_file.clone();
    match tokio::task::spawn_blocking(move || {
        persist_oauth_clients(&path, &snapshot)?;
        Ok::<_, anyhow::Error>(snapshot)
    })
    .await
    {
        Ok(Ok(committed)) => *clients = committed,
        Ok(Err(error)) => {
            // atomic_write_private only returns Err before rename. In this
            // case no token committed, so this exact, still-valid code can retry.
            if now_unix() < info.expires_at {
                codes.insert(code.to_owned(), info);
            }
            st.log(format!(
                "❌ [OAuth Token] refresh_token 저장 실패: {error:#}"
            ));
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token state could not be persisted",
            );
        }
        Err(error) => {
            // Unknown outcome (e.g. worker panic): never release the code for reuse.
            st.log(format!("❌ [OAuth Token] 저장 작업 중단: {error}"));
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "token exchange interrupted; authorize again",
            );
        }
    }
    drop(codes);
    drop(clients);
    st.log(format!("🎫 [OAuth Token] Access Token 발급 (client={cid})"));
    no_store(
        Json(json!({
            "access_token": new_at,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL_SECS,
            "refresh_token": new_rt,
            "scope": "mcp"
        }))
        .into_response(),
    )
}

pub(super) async fn handle_oauth_token(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let params: HashMap<String, String> = if ctype.contains("application/json") {
        let Ok(v) = serde_json::from_str::<Value>(&body) else {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::BAD_REQUEST,
                "invalid_request/json_parse",
                None,
            ));
            return json_err(StatusCode::BAD_REQUEST, "invalid_request", "JSON 파싱 실패");
        };
        v.as_object()
            .map(|m| {
                m.iter()
                    .filter(|(_, val)| !val.is_null())
                    .map(|(k, val)| {
                        (
                            k.clone(),
                            val.as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| val.to_string()),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        parse_urlencoded(&body)
    };

    let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");
    let mut client_id = params.get("client_id").cloned().unwrap_or_default();
    let mut client_secret = params
        .get("client_secret")
        .filter(|s| !s.is_empty())
        .cloned();
    let mut via_basic = false;
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let Some((scheme, encoded)) = auth.trim().split_once(char::is_whitespace) else {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/auth_header_format",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "unsupported client authentication method",
            );
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/unsupported_auth_scheme",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "unsupported client authentication method",
            );
        }
        if client_secret.is_some() {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/multiple_auth_methods",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "multiple client authentication methods",
            );
        }
        let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/basic_decode_failed",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "invalid HTTP Basic credentials",
            );
        };
        let Ok(credentials) = String::from_utf8(decoded) else {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/basic_utf8_failed",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "invalid HTTP Basic credentials",
            );
        };
        let Some((basic_id, basic_secret)) = credentials.split_once(':') else {
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/basic_format",
                None,
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "invalid HTTP Basic credentials",
            );
        };
        let basic_id = percent_decode(basic_id);
        let basic_secret = percent_decode(basic_secret);
        if !client_id.is_empty() && client_id != basic_id {
            let detail = format!(
                "client={}",
                sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
            );
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::UNAUTHORIZED,
                "invalid_client/client_id_mismatch",
                Some(&detail),
            ));
            return json_err(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client_id mismatch",
            );
        }
        client_id = basic_id;
        client_secret = Some(basic_secret);
        via_basic = true;
    }

    match grant_type {
        "authorization_code" => {
            if client_id.is_empty() {
                st.log(format_oauth_fail_log(
                    "OAuth Token",
                    StatusCode::UNAUTHORIZED,
                    "invalid_client/missing_client_id",
                    None,
                ));
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client authentication failed",
                );
            }
            if !oauth_client_authenticated(&st, &client_id, client_secret.as_deref(), via_basic)
                .await
            {
                let detail = format!(
                    "client={}, via_basic={}",
                    sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS),
                    via_basic
                );
                st.log(format_oauth_fail_log(
                    "OAuth Token",
                    StatusCode::UNAUTHORIZED,
                    "invalid_client/client_auth_failed",
                    Some(&detail),
                ));
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client authentication failed",
                );
            }
            run_oauth_transaction(
                st,
                "token exchange interrupted; authorize again",
                move |st, clients| exchange_authorization_code(st, params, client_id, clients),
            )
            .await
        }
        "refresh_token" => {
            if client_id.is_empty() {
                st.log(format_oauth_fail_log(
                    "OAuth Token",
                    StatusCode::UNAUTHORIZED,
                    "invalid_client/missing_client_id",
                    None,
                ));
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "client authentication failed",
                );
            }
            run_oauth_transaction(st, "refresh exchange interrupted; authorize again", move |st, mut clients| async move {
                let rtok = params
                    .get("refresh_token")
                    .map(String::as_str)
                    .unwrap_or("");
                let cid = client_id;
                let new_at;
                let new_rt;
                {
                    let Some(client) = clients.get(&cid) else {
                        drop(clients);
                        let detail = format!(
                            "client={}",
                            sanitize_log_value(&cid, OAUTH_LOG_VALUE_MAX_CHARS)
                        );
                        st.log(format_oauth_fail_log(
                            "OAuth Token",
                            StatusCode::UNAUTHORIZED,
                            "invalid_client/unknown_client",
                            Some(&detail),
                        ));
                        return json_err(
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "client authentication failed",
                        );
                    };
                    let authenticated = client.authenticates(client_secret.as_deref(), via_basic);
                    if !authenticated {
                        drop(clients);
                        let detail = format!(
                            "client={}, via_basic={}",
                            sanitize_log_value(&cid, OAUTH_LOG_VALUE_MAX_CHARS),
                            via_basic
                        );
                        st.log(format_oauth_fail_log(
                            "OAuth Token",
                            StatusCode::UNAUTHORIZED,
                            "invalid_client/client_auth_failed",
                            Some(&detail),
                        ));
                        return json_err(
                            StatusCode::UNAUTHORIZED,
                            "invalid_client",
                            "client authentication failed",
                        );
                    }
                    let Some(token_client_id) = st.token_client_id(rtok, "rt", REFRESH_TTL_SECS) else {
                        drop(clients);
                        let detail = format!(
                            "client={}",
                            sanitize_log_value(&cid, OAUTH_LOG_VALUE_MAX_CHARS)
                        );
                        st.log(format_oauth_fail_log(
                            "OAuth Token",
                            StatusCode::BAD_REQUEST,
                            "invalid_grant/invalid_refresh_token",
                            Some(&detail),
                        ));
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Invalid refresh_token",
                        );
                    };
                    if token_client_id != cid {
                        drop(clients);
                        let detail = format!(
                            "client={}",
                            sanitize_log_value(&cid, OAUTH_LOG_VALUE_MAX_CHARS)
                        );
                        st.log(format_oauth_fail_log(
                            "OAuth Token",
                            StatusCode::BAD_REQUEST,
                            "invalid_grant/refresh_token_client_mismatch",
                            Some(&detail),
                        ));
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "refresh_token client mismatch",
                        );
                    }

                    let prev_snapshot = clients.clone();
                    let rt_hash = hash_refresh_token(rtok);
                    let client = clients.get_mut(&cid).expect("client checked above");
                    let issued_at = now_unix();
                    new_rt = st.issue_token_at("rt", &cid, issued_at);
                    let new_rt_hash = hash_refresh_token(&new_rt);
                    let matched_pos = client
                        .refresh_token_hashes
                        .iter()
                        .position(|h| ct_eq(h.hash().as_bytes(), rt_hash.as_bytes()));
                    let is_legacy_first =
                        !client.refresh_rotation_enabled && client.refresh_token_hashes.is_empty();

                    if let Some(pos) = matched_pos {
                        client.refresh_token_hashes.remove(pos);
                        client.record_refresh_grant(new_rt_hash, issued_at);
                        client.last_used_at = issued_at;
                    } else if is_legacy_first {
                        client.record_refresh_grant(new_rt_hash, issued_at);
                        client.last_used_at = issued_at;
                    } else {
                        client.refresh_token_hashes.clear();
                        client.refresh_rotation_enabled = true;
                        client.at_generation = client.at_generation.saturating_add(1);
                        let persist_path = st.oauth_clients_file.clone();
                        let snapshot = clients.clone();
                        let persist_res = tokio::task::spawn_blocking(move || {
                            persist_oauth_clients(&persist_path, &snapshot)
                        })
                        .await
                        .map_err(|e| anyhow::anyhow!("OAuth 저장 작업 실패: {e}"))
                        .and_then(|r| r);
                        drop(clients);
                        if let Err(error) = persist_res {
                            st.log(format!(
                                "❌ [OAuth Refresh] refresh_token 재사용 탐지 — 메모리 토큰 폐기 완료, 저장 실패 (client={cid}): {error:#}"
                            ));
                            return json_err(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "server_error",
                                "token revocation could not be persisted",
                            );
                        }
                        st.log(format!(
                            "⚠️ [OAuth Refresh] refresh_token 재사용 탐지 — 활성 토큰 전부 폐기 (client={cid})"
                        ));
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "Refresh token reuse detected",
                        );
                    }

                    new_at = st.issue_access_token(&cid, client.at_generation);
                    let persist_path = st.oauth_clients_file.clone();
                    let snapshot = clients.clone();
                    let persist_res = tokio::task::spawn_blocking(move || {
                        persist_oauth_clients(&persist_path, &snapshot)
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("OAuth 저장 작업 실패: {e}"))
                    .and_then(|r| r);
                    if let Err(error) = persist_res {
                        *clients = prev_snapshot;
                        drop(clients);
                        st.log(format!(
                            "❌ [OAuth Refresh] refresh_token 회전 저장 실패: {error:#}"
                        ));
                        return json_err(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            "token state could not be persisted",
                        );
                    }
                }
                st.log(format!(
                    "🔄 [OAuth Refresh] Access Token 재발급 (client={cid})"
                ));
                no_store(
                    Json(json!({
                        "access_token": new_at,
                        "token_type": "Bearer",
                        "expires_in": ACCESS_TTL_SECS,
                        "refresh_token": new_rt,
                        "scope": "mcp"
                    }))
                    .into_response(),
                )
            }).await
        }
        _ => {
            let detail = format!(
                "grant_type={}, client={}",
                sanitize_log_value(grant_type, OAUTH_LOG_VALUE_MAX_CHARS),
                sanitize_log_value(&client_id, OAUTH_LOG_VALUE_MAX_CHARS)
            );
            st.log(format_oauth_fail_log(
                "OAuth Token",
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                Some(&detail),
            ));
            json_err(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "authorization_code / refresh_token 만 지원합니다",
            )
        }
    }
}

// ── JSON-RPC / MCP ──────────────────────────────────────────────────

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::config::{Config, Paths};
    use crate::util::TempDir;

    #[tokio::test]
    async fn cancelled_oauth_request_cannot_reorder_whole_store_commits() {
        let root = TempDir::new("mylord-oauth-cancel");
        let paths = Paths {
            config_file: root.join("config.toml"),
            data_dir: root.join("data"),
            state_file: root.join("data/state.json"),
        };
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        let cfg = Config {
            workspace: root.to_string_lossy().into_owned(),
            auth_token: "test-master-token-with-32-bytes".into(),
            ..Config::default()
        };
        let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
        let cid = "nmcp_0123456789abcdef01234567";
        let (writing, started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let pending = tokio::spawn(run_oauth_transaction(
            state.clone(),
            "test interrupted",
            move |st, mut clients| async move {
                // Mimic a transaction paused inside its blocking whole-store write.
                let snapshot = HashMap::from([(
                    cid.into(),
                    OAuthClient {
                        redirect_uris: HashSet::from(["https://first.example/cb".into()]),
                        secret_hash: None,
                        auth_method: "none".into(),
                        created_at: now_unix(),
                        last_used_at: now_unix(),
                        refresh_token_hashes: Vec::new(),
                        refresh_rotation_enabled: true,
                        at_generation: 0,
                    },
                )]);
                let path = st.oauth_clients_file.clone();
                let committed = tokio::task::spawn_blocking(move || {
                    writing.send(()).unwrap();
                    blocked.recv_timeout(Duration::from_secs(10)).unwrap();
                    persist_oauth_clients(&path, &snapshot).unwrap();
                    snapshot
                })
                .await
                .unwrap();
                *clients = committed;
                StatusCode::OK.into_response()
            },
        ));
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap()
            .unwrap();
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        // The HTTP future is gone, but the disk writer still owns the mutex.
        assert!(state.oauth_clients.try_lock().is_err());
        release.send(()).unwrap();

        // A real registration must see the old writer's committed client and
        // persist both; it must not be overwritten by an older snapshot.
        let resp = handle_oauth_register(
            State(state.clone()),
            json!({
                "redirect_uris":["https://second.example/cb"], "token_endpoint_auth_method":"none"
            })
            .to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value =
            serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), 8192).await.unwrap())
                .unwrap();
        let registered = body["client_id"].as_str().unwrap();
        let saved = load_oauth_clients(&state.oauth_clients_file).unwrap();
        let current = state.oauth_clients.lock().await;
        for expected in [cid, registered] {
            assert!(saved.contains_key(expected));
            assert!(current.contains_key(expected));
        }
    }
}
