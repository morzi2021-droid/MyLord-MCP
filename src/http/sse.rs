//! 레거시 HTTP+SSE 엔드포인트 (`GET /sse` + `POST /messages`).

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::Stream;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use super::mcp::dispatch_jsonrpc;
use super::{ServerShared, json_err, percent_encode, unauthorized_json};

const MAX_SSE_CLIENTS: usize = 32;
pub(super) const MAX_SSE_MESSAGE_TASKS: usize = 64;

pub(super) async fn handle_sse(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if !st.check_auth(&headers, &q).await {
        return unauthorized_json(&st, &headers);
    }
    let session_id = Uuid::new_v4().to_string();
    let (tx, rx) = mpsc::channel::<Value>(64);
    {
        let mut clients = st.sse_clients.lock().await;
        if clients.len() >= MAX_SSE_CLIENTS {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "동시 SSE 세션 상한에 도달했습니다",
            );
        }
        clients.insert(session_id.clone(), tx);
    }
    st.log(format!("🟢 [SSE Connect] {session_id}"));

    // 클라이언트가 ?token= 으로 인증했다면 그 값만 그대로 이어붙인다(마스터 토큰을 임의로 에코하지 않음).
    let mut endpoint = format!("/messages?session_id={session_id}");
    if let Some(qt) = q
        .get("token")
        .or_else(|| q.get("api_key"))
        .filter(|s| !s.is_empty())
    {
        endpoint.push_str(&format!("&token={}", percent_encode(qt)));
    }
    let stream = sse_stream(endpoint, rx, st.clone(), session_id);
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(20))
                .text("keepalive"),
        )
        .into_response()
}

fn sse_stream(
    first_endpoint: String,
    rx: mpsc::Receiver<Value>,
    st: Arc<ServerShared>,
    session_id: String,
) -> impl Stream<Item = Result<Event, Infallible>> {
    struct DropGuard {
        st: Arc<ServerShared>,
        sid: String,
    }
    impl Drop for DropGuard {
        fn drop(&mut self) {
            let st = self.st.clone();
            let sid = self.sid.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    st.sse_clients.lock().await.remove(&sid);
                    st.log(format!("⚫ [SSE Disconnect] {sid}"));
                });
            }
        }
    }
    let guard = DropGuard {
        st,
        sid: session_id,
    };
    futures_util::stream::unfold(
        (Some(first_endpoint), rx, guard),
        |(first, mut rx, guard)| async move {
            if let Some(ep) = first {
                let ev = Event::default().event("endpoint").data(ep);
                return Some((Ok(ev), (None, rx, guard)));
            }
            if guard.st.is_shutting_down() {
                return None;
            }
            let shutdown_notify = guard.st.shutdown_notify.clone();
            let shutdown_fut = shutdown_notify.notified();
            tokio::pin!(shutdown_fut);
            shutdown_fut.as_mut().enable();
            if guard.st.is_shutting_down() {
                return None;
            }
            let msg = tokio::select! {
                _ = shutdown_fut => return None,
                m = rx.recv() => m?,
            };
            let ev = Event::default()
                .event("message")
                .data(serde_json::to_string(&msg).unwrap_or_default());
            Some((Ok(ev), (None, rx, guard)))
        },
    )
}

pub(super) async fn handle_messages(
    State(st): State<Arc<ServerShared>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    if !st.check_auth(&headers, &q).await {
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
    let items: Vec<Value> = match req_json {
        Value::Array(a) if a.is_empty() || a.len() > super::mcp::MAX_JSONRPC_BATCH_ITEMS => {
            let msg = if a.is_empty() {
                "Invalid Request".to_string()
            } else {
                format!(
                    "Invalid Request: batch size exceeds limit ({})",
                    super::mcp::MAX_JSONRPC_BATCH_ITEMS
                )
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
        Value::Array(a) => a,
        Value::Object(_) => vec![req_json],
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Invalid Request" }
                })),
            )
                .into_response();
        }
    };
    let session_id = q.get("session_id").cloned().unwrap_or_default();
    if !st.sse_clients.lock().await.contains_key(&session_id) {
        return json_err(
            StatusCode::NOT_FOUND,
            "session_not_found",
            "SSE 세션이 없습니다. /sse 에 다시 연결하세요",
        );
    }
    let Ok(permit) = st.sse_msg_sem.clone().try_acquire_owned() else {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "처리 중인 SSE 요청이 너무 많습니다",
        );
    };
    // 도구 실행이 길어져도 POST 는 즉시 202 로 응답하고, 결과는 SSE 로 흘려보낸다.
    tokio::spawn(async move {
        let _permit = permit;
        for item in items {
            if let Some(resp) = dispatch_jsonrpc(&st, &item).await {
                let Some(tx) = st.sse_clients.lock().await.get(&session_id).cloned() else {
                    break;
                };
                match tokio::time::timeout(Duration::from_secs(5), tx.send(resp)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        st.log(format!("⚠️ [SSE Send] {session_id}: {e}"));
                        break;
                    }
                    Err(_) => {
                        st.log(format!("⚠️ [SSE Send] {session_id}: channel send timeout"));
                        break;
                    }
                }
            }
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "status": "accepted" }))).into_response()
}
