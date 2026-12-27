//! Streamable HTTP MCP 엔드포인트 (`POST/GET/DELETE /mcp`) 및 JSON-RPC 디스패처.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};

use super::oauth::sanitize_log_value;
use super::{AuthKind, ServerShared, content_text_bytes, human_size, unauthorized_json};
use crate::audit::AuditMeta;
use crate::tools::{
    PROTOCOL_VERSION, SERVER_NAME, SERVER_VERSION, err_text, execute_tool, is_known_tool,
    summarize_args,
};

pub(super) const MAX_JSONRPC_BATCH_ITEMS: usize = 64;
pub(super) const MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";
const MODERN_CACHE_TTL_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolEra {
    Modern,
    Legacy,
}

struct RpcReply {
    status: StatusCode,
    body: Value,
}

fn rpc_error_reply(
    status: StatusCode,
    id: Value,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> RpcReply {
    let mut err = json!({ "code": code, "message": message.into() });
    if let Some(d) = data {
        err["data"] = d;
    }
    RpcReply {
        status,
        body: json!({ "jsonrpc": "2.0", "id": id, "error": err }),
    }
}

fn is_iso_date_version(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn is_modern_header_version(raw: &str) -> bool {
    let v = raw.trim();
    is_iso_date_version(v) && v >= "2026-01-01"
}

fn is_batch_forbidden_header_version(raw: &str) -> bool {
    let v = raw.trim();
    is_iso_date_version(v) && v >= "2025-06-18"
}

fn has_modern_meta_version(req_json: &Value) -> bool {
    req_json
        .get("params")
        .and_then(Value::as_object)
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(META_PROTOCOL_VERSION))
}

fn detect_protocol_era(
    allow_modern: bool,
    modern_enabled: bool,
    headers: &HeaderMap,
    req_json: &Value,
) -> ProtocolEra {
    if !allow_modern || !modern_enabled {
        return ProtocolEra::Legacy;
    }
    if has_modern_meta_version(req_json) {
        return ProtocolEra::Modern;
    }
    if headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_modern_header_version)
    {
        return ProtocolEra::Modern;
    }
    // Mcp-Method 단독 존재는 Modern 판별 근거로 쓰지 않는다 (Claude Legacy 폴백 호환).
    ProtocolEra::Legacy
}

pub(super) fn decode_mcp_name_header(raw: &str) -> Result<String, ()> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("=?base64?") {
        let Some(encoded) = rest.strip_suffix("?=") else {
            return Err(());
        };
        BASE64_STANDARD
            .decode(encoded)
            .map_err(|_| ())
            .and_then(|b| String::from_utf8(b).map_err(|_| ()))
    } else {
        Ok(trimmed.to_string())
    }
}

fn build_server_info(st: &ServerShared, base_url: Option<&str>) -> Value {
    let mut server_info = json!({ "name": SERVER_NAME, "version": SERVER_VERSION });
    let resolved_base = base_url
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let pb = st.public_base.read().unwrap();
            (!pb.is_empty()).then(|| pb.clone())
        });
    if let Some(base) = resolved_base {
        server_info["icons"] = json!([
            {
                "src": format!("{base}/icon.png"),
                "mimeType": "image/png",
                "sizes": ["192x192"]
            }
        ]);
    }
    server_info
}

async fn execute_tools_call(st: &ServerShared, params: &Value) -> Value {
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let t0 = std::time::Instant::now();
    let disabled_msg = || err_text(format!("tool not enabled on this server: {name}"));
    let (mut res, audit_meta) = if is_known_tool(name) {
        if st.disabled.contains(name) {
            (disabled_msg(), AuditMeta::default())
        } else {
            st.log(format!("⚡ [Tool] {name} {}", summarize_args(name, &args)));
            let out = execute_tool(name, &args, &st.ctx).await;
            if matches!(name, "run_command" | "job_read" | "job_control") {
                st.refresh_state_file_if_pgids_changed().await;
            }
            out
        }
    } else {
        // 외부 브리지 도구 (입력 내용은 민감할 수 있어 이름만 기록)
        let mut found = None;
        for b in &st.bridges {
            if let Some(orig) = b.owns(name).await {
                found = Some((b.clone(), orig));
                break;
            }
        }
        match found {
            Some((b, orig)) => {
                st.log(format!("⚡ [Tool:{}] {orig}", b.cfg.name));
                let bname = b.cfg.name.clone();
                let val = if st.disabled.contains(name) {
                    disabled_msg()
                } else {
                    let prev_pgid = b.pgid_snapshot();
                    let out = b.call(&orig, args, st.ctx.max_output).await;
                    if prev_pgid.is_none() || b.pgid_snapshot() != prev_pgid {
                        st.request_runtime_state_refresh();
                    }
                    out
                };
                (
                    val,
                    AuditMeta {
                        bridge: Some(bname),
                        ..AuditMeta::default()
                    },
                )
            }
            None => {
                st.log(format!("⚡ [Tool] {name} (알 수 없음)"));
                (
                    json!({ "isError": true, "content": [{ "type": "text", "text": format!("unknown tool: {name}") }] }),
                    AuditMeta::default(),
                )
            }
        }
    };
    // get_workspace_info 에는 공개 URL / 브리지 연결 상태를 덧붙인다 (연결 확인용)
    if name == "get_workspace_info" && res.get("isError").is_none() {
        let mut extra = String::new();
        {
            let pb = st.public_base.read().unwrap();
            if !pb.is_empty() {
                extra.push_str(&format!("\npublic: {pb}/mcp"));
            }
        }
        for b in &st.bridges {
            let (up, n) = b.status().await;
            extra.push_str(&format!(
                "\nbridge {}: {}, {n} tool(s)",
                b.cfg.name,
                if up { "connected" } else { "not running" }
            ));
        }
        if !extra.is_empty()
            && let Some(t) = res.pointer_mut("/content/0/text")
        {
            let base = t.as_str().unwrap_or("").to_string();
            *t = json!(format!("{base}{extra}"));
        }
    }
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let result_bytes = content_text_bytes(&res);
    let failed = res
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let status = if failed {
        "error"
    } else {
        audit_meta.status.unwrap_or("ok")
    };
    st.audit
        .record(name, status, elapsed_ms, result_bytes, audit_meta)
        .await;
    st.log(format_tool_result_log(
        name,
        elapsed_ms,
        result_bytes,
        failed,
    ));
    res
}

/// 결과 본문(오류, 파일 내용, 자식 stderr 등)은 서비스 로그에 복제하지 않는다.
pub(super) fn format_tool_result_log(
    name: &str,
    elapsed_ms: u64,
    result_bytes: usize,
    failed: bool,
) -> String {
    let size = human_size(result_bytes);
    let icon = if failed { "❌" } else { "✅" };
    format!("{icon} {name} {elapsed_ms}ms {size}")
}

/// All transports use the same MCP JSON-RPC envelope before dispatch. A valid
/// client response is not a request; never send a second response to it.
fn rpc_method(message: &Value) -> Result<Option<&str>, RpcReply> {
    let invalid = || {
        rpc_error_reply(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32600,
            "Invalid Request",
            None,
        )
    };
    let obj = message.as_object().ok_or_else(invalid)?;
    let id = obj.get("id");
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || id.is_some_and(|v| !(v.is_string() || v.is_i64() || v.is_u64()))
    {
        return Err(invalid());
    }
    if let Some(method) = obj.get("method") {
        if obj.contains_key("result")
            || obj.contains_key("error")
            || obj.get("params").is_some_and(|v| !v.is_object())
        {
            return Err(invalid());
        }
        return method
            .as_str()
            .filter(|s| !s.is_empty())
            .map(Some)
            .ok_or_else(invalid);
    }
    if id.is_some() && !obj.contains_key("params") {
        match (obj.get("result"), obj.get("error")) {
            (Some(_), None) => return Ok(None),
            (None, Some(err))
                if err.get("code").is_some_and(Value::is_i64)
                    && err.get("message").is_some_and(Value::is_string) =>
            {
                return Ok(None);
            }
            _ => {}
        }
    }
    Err(invalid())
}

pub(super) async fn dispatch_jsonrpc(st: &ServerShared, req: &Value) -> Option<Value> {
    dispatch_jsonrpc_with_base(st, req, None).await
}

pub(super) async fn dispatch_jsonrpc_with_base(
    st: &ServerShared,
    req: &Value,
    base_url: Option<&str>,
) -> Option<Value> {
    match rpc_method(req) {
        Err(e) => Some(e.body),
        Ok(None) => None,
        Ok(Some(method)) => dispatch_legacy_method(st, req, method, base_url).await,
    }
}

async fn dispatch_legacy_method(
    st: &ServerShared,
    req: &Value,
    method: &str,
    base_url: Option<&str>,
) -> Option<Value> {
    let req_id = req.get("id").cloned();
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let ok = |result: Value| {
        let id = req_id.clone()?;
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    };

    // id 가 없는 알림은 tools/call 포함 모든 메서드에서 부작용을 실행하지 않고 무응답 처리한다.
    req_id.as_ref()?;

    match method {
        "initialize" => {
            let req_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let negotiated = match req_ver {
                "2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05" => req_ver,
                _ => PROTOCOL_VERSION,
            };
            let server_info = build_server_info(st, base_url);
            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": { "tools": { "listChanged": false }, "resources": {} },
                "serverInfo": server_info
            });
            ok(result)
        }
        "ping" => ok(json!({})),
        "tools/list" => {
            let tools = st.collect_exposed_tools().await;
            ok(json!({ "tools": tools }))
        }
        "resources/list" => ok(json!({ "resources": [] })),
        "resources/templates/list" => ok(json!({ "resourceTemplates": [] })),
        "tools/call" => {
            let res = execute_tools_call(st, &params).await;
            ok(res)
        }
        _ => {
            // id 가 없는 알림(notifications/*)은 응답하지 않는다.
            let id = req_id?;
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }))
        }
    }
}

async fn dispatch_modern_request(
    st: &ServerShared,
    headers: &HeaderMap,
    req_json: &Value,
    method: &str,
    base_url: Option<&str>,
) -> Option<RpcReply> {
    let req_id = req_json.get("id").cloned();
    let params = req_json.get("params").cloned().unwrap_or_else(|| json!({}));
    let meta = params.get("_meta").and_then(Value::as_object);

    let hdr_ver = match headers.get("mcp-protocol-version") {
        None => None,
        Some(hv) => match hv.to_str() {
            Ok(s) => {
                let t = s.trim();
                (!t.is_empty()).then_some(t)
            }
            Err(_) => {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    req_id.unwrap_or(Value::Null),
                    -32020,
                    "Header mismatch: invalid MCP-Protocol-Version header",
                    None,
                ));
            }
        },
    };
    let hdr_method = match headers.get("mcp-method") {
        None => None,
        Some(hv) => match hv.to_str() {
            Ok(s) => {
                let t = s.trim();
                (!t.is_empty()).then_some(t)
            }
            Err(_) => {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    req_id.unwrap_or(Value::Null),
                    -32020,
                    "Header mismatch: invalid Mcp-Method header",
                    None,
                ));
            }
        },
    };

    // 알림 분기 (id 없음)
    let Some(id) = req_id else {
        match meta.and_then(|m| m.get(META_PROTOCOL_VERSION)) {
            Some(mv_val) => {
                let Some(mv) = mv_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Some(rpc_error_reply(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32602,
                        "Invalid params: _meta[\"io.modelcontextprotocol/protocolVersion\"] must be a non-empty string",
                        None,
                    ));
                };
                if hdr_ver != Some(mv) {
                    return Some(rpc_error_reply(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32020,
                        "Header mismatch: MCP-Protocol-Version must match _meta[\"io.modelcontextprotocol/protocolVersion\"]",
                        None,
                    ));
                }
                if mv != MODERN_PROTOCOL_VERSION {
                    return Some(rpc_error_reply(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32022,
                        "Unsupported protocol version",
                        Some(json!({ "supported": [MODERN_PROTOCOL_VERSION], "requested": mv })),
                    ));
                }
            }
            None => match hdr_ver {
                None => {
                    return Some(rpc_error_reply(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32020,
                        "Header mismatch: missing MCP-Protocol-Version",
                        None,
                    ));
                }
                Some(v) if v != MODERN_PROTOCOL_VERSION => {
                    return Some(rpc_error_reply(
                        StatusCode::BAD_REQUEST,
                        Value::Null,
                        -32022,
                        "Unsupported protocol version",
                        Some(json!({ "supported": [MODERN_PROTOCOL_VERSION], "requested": v })),
                    ));
                }
                Some(_) => {}
            },
        }
        if hdr_method != Some(method) {
            return Some(rpc_error_reply(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32020,
                "Header mismatch: Mcp-Method must match request method",
                None,
            ));
        }
        return None;
    };

    // 요청 분기 (id 존재)

    match meta.and_then(|m| m.get(META_PROTOCOL_VERSION)) {
        None => {
            if let Some(v) = hdr_ver
                && v != MODERN_PROTOCOL_VERSION
            {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32022,
                    "Unsupported protocol version",
                    Some(json!({ "supported": [MODERN_PROTOCOL_VERSION], "requested": v })),
                ));
            }
            return Some(rpc_error_reply(
                StatusCode::BAD_REQUEST,
                id,
                -32602,
                "Invalid params: missing required _meta[\"io.modelcontextprotocol/protocolVersion\"]",
                None,
            ));
        }
        Some(v) => {
            let Some(mv) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32602,
                    "Invalid params: _meta[\"io.modelcontextprotocol/protocolVersion\"] must be a non-empty string",
                    None,
                ));
            };
            if hdr_ver != Some(mv) {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32020,
                    "Header mismatch: MCP-Protocol-Version must match _meta[\"io.modelcontextprotocol/protocolVersion\"]",
                    None,
                ));
            }
            if mv != MODERN_PROTOCOL_VERSION {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32022,
                    "Unsupported protocol version",
                    Some(json!({ "supported": [MODERN_PROTOCOL_VERSION], "requested": mv })),
                ));
            }
        }
    }

    if hdr_method != Some(method) {
        return Some(rpc_error_reply(
            StatusCode::BAD_REQUEST,
            id,
            -32020,
            "Header mismatch: Mcp-Method must match request method",
            None,
        ));
    }

    if !meta
        .and_then(|m| m.get(META_CLIENT_CAPABILITIES))
        .is_some_and(Value::is_object)
    {
        return Some(rpc_error_reply(
            StatusCode::BAD_REQUEST,
            id,
            -32602,
            "Invalid params: missing or invalid _meta[\"io.modelcontextprotocol/clientCapabilities\"]",
            None,
        ));
    }

    let ok_reply = |result: Value| RpcReply {
        status: StatusCode::OK,
        body: json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    };

    match method {
        "server/discover" => {
            let server_info = build_server_info(st, base_url);
            Some(ok_reply(json!({
                "resultType": "complete",
                "supportedVersions": [MODERN_PROTOCOL_VERSION],
                "capabilities": { "tools": { "listChanged": false } },
                "ttlMs": MODERN_CACHE_TTL_MS,
                "cacheScope": "private",
                "_meta": {
                    META_SERVER_INFO: server_info
                }
            })))
        }
        "tools/list" => {
            let tools = st.collect_exposed_tools().await;
            Some(ok_reply(json!({
                "resultType": "complete",
                "tools": tools,
                "ttlMs": MODERN_CACHE_TTL_MS,
                "cacheScope": "private"
            })))
        }
        "tools/call" => {
            let Some(name) = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32602,
                    "Invalid params: missing or invalid params.name",
                    None,
                ));
            };
            let decoded_name = headers
                .get("mcp-name")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| decode_mcp_name_header(s).ok());
            if decoded_name.as_deref() != Some(name) {
                return Some(rpc_error_reply(
                    StatusCode::BAD_REQUEST,
                    id,
                    -32020,
                    "Header mismatch: Mcp-Name must match params.name",
                    None,
                ));
            }
            let mut res = execute_tools_call(st, &params).await;
            if let Some(o) = res.as_object_mut() {
                o.insert("resultType".to_string(), json!("complete"));
            }
            Some(ok_reply(res))
        }
        _ => Some(rpc_error_reply(
            StatusCode::NOT_FOUND,
            id,
            -32601,
            format!("Method not found: {method}"),
            None,
        )),
    }
}

fn has_auth_credential(headers: &HeaderMap, query: &HashMap<String, String>) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
        || query
            .get("token")
            .or_else(|| query.get("api_key"))
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
}

fn summarize_accept_header(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "-".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut parts = Vec::new();
    if lower.contains("application/json") {
        parts.push("json");
    }
    if lower.contains("text/event-stream") {
        parts.push("sse");
    }
    if lower.contains("*/*") {
        parts.push("*/*");
    }
    if !parts.is_empty() {
        parts.join("+")
    } else {
        sanitize_log_value(trimmed, 40)
    }
}

pub(super) fn format_mcp_observe_log(
    method: &str,
    auth_kind: AuthKind,
    headers: &HeaderMap,
    req_json: &Value,
) -> String {
    let hdr_ver = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_log_value(s, 40))
        .unwrap_or_else(|| "-".to_string());
    let meta_ver = req_json
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .or_else(|| req_json.pointer("/params/protocolVersion"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_log_value(s, 40))
        .unwrap_or_else(|| "-".to_string());
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_log_value(s, 80))
        .unwrap_or_else(|| "-".to_string());
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(summarize_accept_header)
        .unwrap_or_else(|| "-".to_string());
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_log_value(s, 32))
        .unwrap_or_else(|| "-".to_string());
    let mut mcp_hdrs = Vec::new();
    if headers.contains_key("mcp-method") {
        mcp_hdrs.push("method");
    }
    if headers.contains_key("mcp-name") {
        mcp_hdrs.push("name");
    }
    let mcp_hdr = if mcp_hdrs.is_empty() {
        "-".to_string()
    } else {
        mcp_hdrs.join("+")
    };
    format!(
        "📩 [MCP] {method} (auth={}, hdr_ver={hdr_ver}, meta_ver={meta_ver}, origin={origin}, accept={accept}, ua={ua}, mcp_hdr={mcp_hdr})",
        auth_kind.as_str()
    )
}

pub(super) async fn handle_mcp_post(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    handle_mcp_post_inner(st, headers, q, body, true).await
}

pub(super) async fn handle_mcp_post_legacy(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    handle_mcp_post_inner(st, headers, q, body, false).await
}

async fn handle_mcp_post_inner(
    st: Arc<ServerShared>,
    headers: HeaderMap,
    q: HashMap<String, String>,
    body: String,
    allow_modern: bool,
) -> Response {
    let auth_kind = st.check_auth_kind(&headers, &q).await;
    if auth_kind == AuthKind::None {
        if has_auth_credential(&headers, &q) {
            st.log("⚠️ [POST /mcp] 인증 실패 (잘못된 또는 만료된 토큰)");
        } else {
            st.log("🔍 [POST /mcp] 미인증 요청 → OAuth 2.1 인증 안내 (401)");
        }
        return unauthorized_json(&st, &headers);
    }
    let req_json: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Invalid JSON" } }),
            ),
        )
            .into_response(),
    };

    if let Some(arr) = req_json.as_array() {
        if allow_modern && st.cfg.modern_protocol {
            let batch_hdr_ver = headers
                .get("mcp-protocol-version")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let has_modern_hdr = batch_hdr_ver.is_some_and(is_modern_header_version);
            let has_modern_meta = arr.iter().any(has_modern_meta_version);
            if (has_modern_hdr || has_modern_meta) && auth_kind != AuthKind::Bearer {
                st.log(format!(
                    "⚠️ [POST /mcp] Modern 요청 비-Bearer 인증 거부 (auth={})",
                    auth_kind.as_str()
                ));
                return unauthorized_json(&st, &headers);
            }
            if batch_hdr_ver.is_some_and(is_batch_forbidden_header_version) || has_modern_meta {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32600,
                            "message": "Invalid Request: JSON-RPC batching is not supported in this protocol version"
                        }
                    })),
                )
                    .into_response();
            }
        }
        if arr.is_empty() || arr.len() > MAX_JSONRPC_BATCH_ITEMS {
            let msg = if arr.is_empty() {
                "Invalid Request".to_string()
            } else {
                format!("Invalid Request: batch size exceeds limit ({MAX_JSONRPC_BATCH_ITEMS})")
            };
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": msg }
                })),
            )
                .into_response();
        }
        let mut resps = Vec::new();
        for item in arr {
            let is_init = item.get("method").and_then(Value::as_str) == Some("initialize");
            let base = is_init.then(|| st.base_url(&headers));
            if let Some(r) = dispatch_jsonrpc_with_base(&st, item, base.as_deref()).await {
                resps.push(r);
            }
        }
        if resps.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return Json(Value::Array(resps)).into_response();
    }

    let era = detect_protocol_era(allow_modern, st.cfg.modern_protocol, &headers, &req_json);
    if era == ProtocolEra::Modern && auth_kind != AuthKind::Bearer {
        st.log(format!(
            "⚠️ [POST /mcp] Modern 요청 비-Bearer 인증 거부 (auth={})",
            auth_kind.as_str()
        ));
        return unauthorized_json(&st, &headers);
    }

    let method = match rpc_method(&req_json) {
        Ok(Some(method)) => method,
        Ok(None) => return StatusCode::ACCEPTED.into_response(),
        Err(e) => return (e.status, Json(e.body)).into_response(),
    };
    if matches!(method, "server/discover" | "initialize" | "tools/list") {
        st.log(format_mcp_observe_log(
            method, auth_kind, &headers, &req_json,
        ));
    } else if method == "tools/call" && auth_kind == AuthKind::QueryToken {
        st.log("⚠️ [MCP] tools/call query_token 인증 사용 감지");
    } else if !method.is_empty() && method != "tools/call" && !method.starts_with("notifications/")
    {
        st.log(format!("📩 [MCP] {method}"));
    }
    if era == ProtocolEra::Modern {
        let base = (method == "server/discover").then(|| st.base_url(&headers));
        return match dispatch_modern_request(&st, &headers, &req_json, method, base.as_deref())
            .await
        {
            Some(reply) => (reply.status, Json(reply.body)).into_response(),
            None => StatusCode::ACCEPTED.into_response(),
        };
    }
    let base = (method == "initialize").then(|| st.base_url(&headers));
    let Some(resp_val) = dispatch_legacy_method(&st, &req_json, method, base.as_deref()).await
    else {
        return StatusCode::ACCEPTED.into_response();
    };
    Json(resp_val).into_response()
}

fn is_modern_header_request(st: &ServerShared, headers: &HeaderMap) -> bool {
    st.cfg.modern_protocol
        && headers
            .get("mcp-protocol-version")
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_modern_header_version)
}

pub(super) async fn handle_mcp_get(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let auth_kind = st.check_auth_kind(&headers, &q).await;
    let is_modern = is_modern_header_request(&st, &headers);
    if auth_kind == AuthKind::None || (is_modern && auth_kind != AuthKind::Bearer) {
        return unauthorized_json(&st, &headers);
    }
    let mut resp = (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "jsonrpc": "2.0", "error": { "code": -32000, "message": "Method Not Allowed: use POST for MCP Streamable HTTP" } })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST, OPTIONS"));
    resp
}

pub(super) async fn handle_mcp_delete(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // Streamable HTTP is stateless for every supported protocol version.
    // The separate /sse + /messages transport still manages real SSE sessions.
    handle_mcp_get(State(st), headers, Query(q)).await
}
