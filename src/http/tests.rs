//! HTTP / OAuth / JSON-RPC 단위 테스트.

use super::mcp::{
    dispatch_jsonrpc, dispatch_jsonrpc_with_base, format_tool_result_log, handle_mcp_delete,
    handle_mcp_post,
};
use super::oauth::{
    AUTH_FAIL_GLOBAL_RATE_LIMIT, AUTH_FAIL_RATE_LIMIT, DCR_RATE_LIMIT, MAX_OAUTH_CLIENTS,
    MAX_REFRESH_TOKENS_PER_CLIENT, OAUTH_CLIENT_IDLE_TTL_SECS, OAUTH_LOG_VALUE_MAX_CHARS,
    OAuthClient, OAuthClientSummary, OAuthCode, PruneReason, PrunedClient, RefreshGrant,
    append_redirect_params, clear_oauth_clients, evict_oldest_unblocked_auth_fail_bucket,
    format_oauth_fail_log, handle_authorize_get, handle_authorize_post, handle_oauth_register,
    handle_oauth_token, handle_well_known_auth, handle_well_known_resource, hash_refresh_token,
    is_allowed_redirect_uri, list_oauth_clients, list_oauth_clients_detailed,
    prune_auth_fail_buckets, prune_oauth_clients_at, redirect_host, remove_oauth_clients,
    render_authorize, sanitize_log_value, validate_authorize,
};
use super::{
    ACCESS_TTL_SECS, REFRESH_TTL_SECS, ServerShared, build_router, handle_apple_touch_icon,
    handle_favicon_ico, handle_health, handle_icon_png, handle_root, now_unix,
};
use crate::config::{Config, Paths};
use crate::util::TempDir;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn temp_paths() -> (TempDir, Paths) {
    let root = TempDir::new("mylord-oauth-test");
    let paths = Paths {
        config_file: root.join("config.toml"),
        data_dir: root.join("data"),
        state_file: root.join("data/state.json"),
    };
    std::fs::create_dir_all(&paths.data_dir).unwrap();
    (root, paths)
}

#[test]
fn validates_redirect_uri_scheme_and_host_shape() {
    assert!(is_allowed_redirect_uri("https://client.example/callback"));
    assert!(is_allowed_redirect_uri(
        "https://client.example:8443/callback"
    ));
    assert!(is_allowed_redirect_uri(
        "https://[2001:db8::1]:8443/callback"
    ));
    assert!(is_allowed_redirect_uri("http://localhost:4567/callback"));
    assert!(is_allowed_redirect_uri("http://127.0.0.1/callback"));
    assert!(is_allowed_redirect_uri("http://[::1]:9000/callback"));
    assert!(is_allowed_redirect_uri("http://[::1]/callback"));
    assert!(!is_allowed_redirect_uri(
        " https://client.example/callback "
    ));
    assert!(!is_allowed_redirect_uri("https://:443/callback"));
    assert!(!is_allowed_redirect_uri(
        "https://client.example:99999/callback"
    ));
    assert!(!is_allowed_redirect_uri(
        "https://client.example:0/callback"
    ));
    assert!(!is_allowed_redirect_uri("http://example.com/callback"));
    assert!(!is_allowed_redirect_uri("https:///callback"));
    assert!(!is_allowed_redirect_uri("https://?x=1"));
    assert!(!is_allowed_redirect_uri("https://#frag"));
    assert!(!is_allowed_redirect_uri("https://user@client.example/cb"));
    assert!(!is_allowed_redirect_uri("https://client example/cb"));
    assert!(!is_allowed_redirect_uri("http://localhost.evil/callback"));
    assert!(!is_allowed_redirect_uri("http://localhost:bad/callback"));
    assert!(!is_allowed_redirect_uri("http://[::1]:70000/callback"));
}

#[test]
fn redirect_params_insert_before_fragment() {
    assert_eq!(
        append_redirect_params("https://c.example/cb#done", "abc", Some("s1"), None),
        "https://c.example/cb?code=abc&state=s1#done"
    );
    assert_eq!(
        append_redirect_params(
            "https://c.example/cb?x=1#done",
            "abc",
            None,
            Some("https://srv.example")
        ),
        "https://c.example/cb?x=1&code=abc&iss=https%3A%2F%2Fsrv.example#done"
    );
}

#[test]
fn requires_registered_client_id_response_type_and_s256() {
    let mut p = HashMap::new();
    p.insert("client_id".into(), "registered-client".into());
    p.insert(
        "redirect_uri".into(),
        "https://client.example/callback".into(),
    );
    p.insert("response_type".into(), "code".into());
    p.insert("code_challenge".into(), "A".repeat(43));
    p.insert("code_challenge_method".into(), "S256".into());
    assert!(validate_authorize(&p).is_none());

    p.remove("client_id");
    assert!(validate_authorize(&p).is_some());
    p.insert("client_id".into(), "registered-client".into());
    p.insert("code_challenge".into(), "short".into());
    assert!(validate_authorize(&p).is_some());
}

#[test]
fn client_secret_post_requires_correct_secret_and_transport() {
    let secret = "sample-secret";
    let client = OAuthClient {
        redirect_uris: HashSet::from(["https://client.example/callback".to_string()]),
        secret_hash: Some(Sha256::digest(secret.as_bytes()).into()),
        auth_method: "client_secret_post".into(),
        created_at: 0,
        last_used_at: 0,
        refresh_token_hashes: Vec::new(),
        refresh_rotation_enabled: false,
        at_generation: 0,
    };
    assert!(client.authenticates(Some(secret), false));
    assert!(!client.authenticates(Some("wrong"), false));
    assert!(!client.authenticates(Some(secret), true));
    assert!(!client.authenticates(None, false));
}

#[test]
fn client_secret_basic_requires_basic_transport() {
    let secret = "sample-secret";
    let client = OAuthClient {
        redirect_uris: HashSet::new(),
        secret_hash: Some(Sha256::digest(secret.as_bytes()).into()),
        auth_method: "client_secret_basic".into(),
        created_at: 0,
        last_used_at: 0,
        refresh_token_hashes: Vec::new(),
        refresh_rotation_enabled: false,
        at_generation: 0,
    };
    assert!(client.authenticates(Some(secret), true));
    assert!(!client.authenticates(Some(secret), false));
    assert!(!client.authenticates(Some("wrong"), true));
}

#[test]
fn public_client_does_not_accept_secret_authentication() {
    let client = OAuthClient {
        redirect_uris: HashSet::new(),
        secret_hash: None,
        auth_method: "none".into(),
        created_at: 0,
        last_used_at: 0,
        refresh_token_hashes: Vec::new(),
        refresh_rotation_enabled: false,
        at_generation: 0,
    };
    assert!(client.authenticates(None, false));
    assert!(!client.authenticates(Some("unexpected"), false));
    assert!(!client.authenticates(None, true));
}

#[test]
fn refresh_token_is_bound_to_its_issuing_client() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = ServerShared::new(cfg, &paths).unwrap();
    let token = state.issue_token("rt", "client-one");
    assert_eq!(
        state
            .token_client_id(&token, "rt", REFRESH_TTL_SECS)
            .as_deref(),
        Some("client-one")
    );
    assert!(state.token_client_id(&token, "rt", 0).is_some());
    assert!(
        state
            .token_client_id(&token, "at", REFRESH_TTL_SECS)
            .is_none()
    );
}

#[tokio::test]
async fn initialize_prompts_notifications_and_health_contract() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());

    let init = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
    )
    .await
    .unwrap();
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        crate::version::VERSION
    );
    assert!(init["result"].get("instructions").is_none());
    assert!(init["result"]["capabilities"].get("prompts").is_none());

    let prompts = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}),
    )
    .await
    .unwrap();
    assert_eq!(prompts["error"]["code"], -32601);

    // id 없는 알림(알려진 메서드 및 tools/call 포함) → 부작용 없이 무응답
    assert!(
        dispatch_jsonrpc(&state, &json!({"jsonrpc": "2.0", "method": "ping"}))
            .await
            .is_none()
    );
    assert!(
        dispatch_jsonrpc(
            &state,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .await
        .is_none()
    );
    assert!(
        dispatch_jsonrpc(
            &state,
            &json!({
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {
                    "name": "write_to_file",
                    "arguments": { "file_path": "should-not-exist.txt", "content": "nope" }
                }
            })
        )
        .await
        .is_none()
    );
    assert!(!root.join("should-not-exist.txt").exists());

    let health_resp =
        axum::response::IntoResponse::into_response(handle_health(State(state.clone())).await);
    let h_bytes = axum::body::to_bytes(health_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let h: Value = serde_json::from_slice(&h_bytes).unwrap();
    assert_eq!(h["version"], crate::version::VERSION);
    assert!(h.get("build_commit").is_some() && h.get("build_date").is_some());
    assert_eq!(h["tools_count"], 12);

    let ro_cfg = Config {
        read_only: true,
        ..cfg
    };
    let ro_state = Arc::new(ServerShared::new(ro_cfg, &paths).unwrap());
    let ro_resp = axum::response::IntoResponse::into_response(handle_health(State(ro_state)).await);
    let ro_bytes = axum::body::to_bytes(ro_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ro_h: Value = serde_json::from_slice(&ro_bytes).unwrap();
    assert_eq!(ro_h["tools_count"], 7);

    // CORS 헤더에 Authorization 명시 (실제 127.0.0.1:0 리스너로 검증, 추가 크레이트 없음)
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(
        &mut stream,
        b"OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw_resp = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut raw_resp)
        .await
        .unwrap();
    srv.abort();
    let allow_line = raw_resp
        .lines()
        .find(|l| {
            l.to_ascii_lowercase()
                .starts_with(header::ACCESS_CONTROL_ALLOW_HEADERS.as_str())
        })
        .expect("CORS allow-headers missing");
    assert!(allow_line.contains("Authorization"), "{allow_line}");
}

#[tokio::test]
async fn registered_client_survives_restart_without_plaintext_secret() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    let request = json!({
        "client_name": "Persistence integration test",
        "redirect_uris": ["https://client.example/callback"],
        "token_endpoint_auth_method": "client_secret_post"
    })
    .to_string();
    let response = handle_oauth_register(State(state.clone()), request).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let registration: Value = serde_json::from_slice(&bytes).unwrap();
    let client_id = registration["client_id"].as_str().unwrap().to_string();
    let client_secret = registration["client_secret"].as_str().unwrap().to_string();
    assert!(!client_secret.is_empty());

    let store_path = paths.data_dir.join("oauth-clients.json");
    let stored = std::fs::read_to_string(&store_path).unwrap();
    assert!(
        !stored.contains(&client_secret),
        "plaintext secret must never be written"
    );
    assert_eq!(
        std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&paths.data_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    drop(state);
    let restarted = ServerShared::new(cfg, &paths).unwrap();
    let clients = restarted.oauth_clients.try_lock().unwrap();
    let client = clients
        .get(&client_id)
        .expect("registered client must be restored");
    assert!(client.authenticates(Some(&client_secret), false));
    assert!(!client.authenticates(Some("incorrect-secret"), false));
}

#[tokio::test]
async fn separate_instances_do_not_share_oauth_or_runtime_logs() {
    let (root, default) = temp_paths();
    let home = root.path();
    let env = |name: &str| {
        format!(
            "HOME={}\0XDG_DATA_HOME={}\0MYLORD_MCP_CONFIG={}\0",
            home.display(),
            home.display(),
            root.join(name).display(),
        )
    };
    let a = Paths::from_environ_bytes(env("a.toml").as_bytes(), home, None);
    let b = Paths::from_environ_bytes(env("b.toml").as_bytes(), home, None);
    let mut default = default;
    // 같은 데이터 루트를 공유하는 기본/별도 설정의 실제 경로 구성.
    default.data_dir = a.data_dir.clone();
    default.state_file = default.data_dir.join("state.json");
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let request = json!({
        "redirect_uris": ["https://client.example/callback"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();

    let d = Arc::new(ServerShared::new(cfg.clone(), &default).unwrap());
    let (status, dc) =
        resp_json(handle_oauth_register(State(d.clone()), request.clone()).await).await;
    assert_eq!(status, StatusCode::CREATED);

    let sa = Arc::new(ServerShared::new(cfg.clone(), &a).unwrap());
    let sb = Arc::new(ServerShared::new(cfg.clone(), &b).unwrap());
    assert!(sa.oauth_clients.lock().await.is_empty());
    assert!(sb.oauth_clients.lock().await.is_empty());
    let (ra, rb) = tokio::join!(
        handle_oauth_register(State(sa.clone()), request.clone()),
        handle_oauth_register(State(sb.clone()), request)
    );
    let (status_a, ca) = resp_json(ra).await;
    let (status_b, cb) = resp_json(rb).await;
    assert_eq!(status_a, StatusCode::CREATED);
    assert_eq!(status_b, StatusCode::CREATED);
    assert_ne!(sa.ctx.data_dir, sb.ctx.data_dir);
    assert_ne!(sa.audit.path(), sb.audit.path());
    assert_ne!(sa.oauth_clients_file, sb.oauth_clients_file);
    assert_eq!(sa.ctx.data_dir, a.runtime_data_dir());
    assert_eq!(sb.ctx.data_dir, b.runtime_data_dir());

    drop(sa);
    drop(sb);
    drop(d);
    let da = ServerShared::new(cfg.clone(), &a).unwrap();
    let db = ServerShared::new(cfg.clone(), &b).unwrap();
    let dd = ServerShared::new(cfg, &default).unwrap();
    for (server, id) in [(&da, ca), (&db, cb), (&dd, dc)] {
        let clients = server.oauth_clients.lock().await;
        assert_eq!(clients.len(), 1);
        assert!(clients.contains_key(id["client_id"].as_str().unwrap()));
    }
    drop(da);
    assert_eq!(
        clear_oauth_clients(&a.runtime_data_dir().join("oauth-clients.json")).unwrap(),
        1
    );
    assert_eq!(
        list_oauth_clients(&b.runtime_data_dir().join("oauth-clients.json"))
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        list_oauth_clients(&default.runtime_data_dir().join("oauth-clients.json"))
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn concurrent_registrations_are_all_persisted() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    let mut tasks = Vec::new();
    for index in 0..8 {
        let shared = state.clone();
        tasks.push(tokio::spawn(async move {
            let request = json!({
                "client_name": format!("parallel-{index}"),
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            })
            .to_string();
            handle_oauth_register(State(shared), request).await.status()
        }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), StatusCode::CREATED);
    }
    drop(state);
    let restarted = ServerShared::new(cfg, &paths).unwrap();
    assert_eq!(restarted.oauth_clients.lock().await.len(), 8);
}

#[test]
fn corrupted_oauth_store_fails_closed_at_startup() {
    let (root, paths) = temp_paths();
    std::fs::write(paths.data_dir.join("oauth-clients.json"), b"{broken-json").unwrap();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    assert!(ServerShared::new(cfg, &paths).is_err());
}

#[tokio::test]
async fn dcr_evicts_lru_and_expired_clients_and_enforces_rate_limit() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    let now = now_unix();
    let oldest_id = format!("nmcp_{:024x}", 0usize);
    let expired_id = format!("nmcp_{:024x}", 1usize);
    {
        let mut clients = state.oauth_clients.lock().await;
        for i in 0..MAX_OAUTH_CLIENTS {
            let last_used = if i == 0 {
                now.saturating_sub(10_000)
            } else if i == 1 {
                now.saturating_sub(OAUTH_CLIENT_IDLE_TTL_SECS + 10)
            } else {
                now.saturating_sub(100)
            };
            clients.insert(
                format!("nmcp_{i:024x}"),
                OAuthClient {
                    redirect_uris: HashSet::from(["https://example.com/cb".to_string()]),
                    secret_hash: None,
                    auth_method: "none".to_string(),
                    created_at: last_used,
                    last_used_at: last_used,
                    refresh_token_hashes: Vec::new(),
                    refresh_rotation_enabled: true,
                    at_generation: 0,
                },
            );
        }
    }
    let req = json!({
        "redirect_uris": ["https://example.com/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    // 만료된 항목(1번)이 먼저 정리되므로 신규 등록이 성공하고 0번은 유지된다.
    let resp = handle_oauth_register(State(state.clone()), req.clone()).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.len(), MAX_OAUTH_CLIENTS);
        assert!(!clients.contains_key(&expired_id));
        assert!(clients.contains_key(&oldest_id));
    }
    // 만료 항목이 없는 상태에서 다시 가득 차 있으면 LRU(0번)가 퇴출된다.
    let resp2 = handle_oauth_register(State(state.clone()), req.clone()).await;
    assert_eq!(resp2.status(), StatusCode::CREATED);
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.len(), MAX_OAUTH_CLIENTS);
        assert!(!clients.contains_key(&oldest_id));
    }

    let (root2, paths2) = temp_paths();
    let state2 = Arc::new(
        ServerShared::new(
            Config {
                workspace: root2.to_string_lossy().into_owned(),
                ..cfg
            },
            &paths2,
        )
        .unwrap(),
    );
    for _ in 0..DCR_RATE_LIMIT {
        assert_eq!(
            handle_oauth_register(State(state2.clone()), req.clone())
                .await
                .status(),
            StatusCode::CREATED
        );
    }
    assert_eq!(
        handle_oauth_register(State(state2), req).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[test]
fn list_oauth_clients_is_strictly_readonly() {
    let dir = TempDir::new("mylord-oauth-ro");
    let missing = dir.join("never-created/oauth-clients.json");
    assert!(list_oauth_clients(&missing).unwrap().is_empty());
    assert!(!dir.join("never-created").exists());

    let store = dir.join("oauth-clients.json");
    std::fs::write(&store, r#"{"version":1,"clients":{}}"#).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(list_oauth_clients(&store).unwrap().is_empty());
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[tokio::test]
async fn refresh_state_file_writes_runtime_pgids_and_bridge_state() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = ServerShared::new(cfg, &paths).unwrap();
    state
        .set_runtime_state(
            "http://127.0.0.1:8780/mcp".into(),
            "https://example.test/mcp".into(),
            "2026-12-21 18:00:00".into(),
            Some(4242),
        )
        .await;
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&paths.state_file).unwrap()).unwrap();
    assert_eq!(
        std::fs::metadata(&paths.state_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let pgids: Vec<u64> = saved["pgids"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    assert!(pgids.contains(&4242), "{saved}");
    assert_eq!(
        saved["boot_id"].as_str(),
        crate::util::current_boot_id().as_deref(),
        "{saved}"
    );
}

#[tokio::test]
async fn refresh_state_file_does_not_recreate_after_shutdown() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = ServerShared::new(cfg, &paths).unwrap();
    state
        .set_runtime_state(
            "http://127.0.0.1:8780/mcp".into(),
            "https://example.test/mcp".into(),
            "2026-12-21 18:00:00".into(),
            Some(4242),
        )
        .await;
    assert!(paths.state_file.exists());

    state.remove_state_file().await;
    assert!(!paths.state_file.exists());

    state.refresh_state_file().await;
    state.refresh_state_file_if_pgids_changed().await;
    assert!(
        !paths.state_file.exists(),
        "state.json must not be recreated after shutdown"
    );
}

#[tokio::test]
async fn mcp_bridge_call_timeout_includes_running_lock_and_excludes_statefile_refresh() {
    let (root, paths) = temp_paths();
    let marker = root.join("first");
    let fixture = root.join("bridge.sh");
    std::fs::write(
        &fixture,
        r#"#!/bin/sh
while IFS= read -r line; do
    id=$(printf '%s' "$line" | /bin/sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    case "$line" in
      *'"method":"initialize"'*) body='{}' ;;
      *'"method":"tools/list"'*) body='{"tools":[{"name":"sample"}]}' ;;
      *'"method":"tools/call"'*) body='{"content":[{"type":"text","text":"ok"}]}' ;;
      *) continue ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$body"
    if [ -f "$1" ] && [ "$body" = '{"content":[{"type":"text","text":"ok"}]}' ]; then
        /bin/rm "$1"
        exit 0
    fi
done
"#,
    )
    .unwrap();
    let token = "test-master-token-with-32-bytes";
    let state = Arc::new(
        ServerShared::new(
            Config {
                workspace: root.to_string_lossy().into_owned(),
                auth_token: token.into(),
                log_max_bytes: 0,
                bridges: vec![crate::config::BridgeCfg {
                    name: "fixture".into(),
                    command: "/bin/sh".into(),
                    prefix: "fx_".into(),
                    args: vec![fixture.display().to_string(), marker.display().to_string()],
                    call_timeout: 1,
                    ..Default::default()
                }],
                ..Default::default()
            },
            &paths,
        )
        .unwrap(),
    );
    state.start_bridges().await;
    state
        .set_runtime_state(
            "http://127.0.0.1:8780/mcp".into(),
            "".into(),
            "test".into(),
            None,
        )
        .await;

    let call = || async {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let (status,res) = resp_json(handle_mcp_post(
            State(state.clone()), headers, axum::extract::Query(HashMap::new()),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fx_sample","arguments":{}}}).to_string()
        ).await).await;
        assert_eq!(status, StatusCode::OK);
        res["result"].clone()
    };

    // 실제 MCP dispatcher가 running lock을 선점 검사할 때도 호출 예산을 넘기지 않는다.
    let held = state.bridges[0].lock_running_for_test().await;
    let response = tokio::time::timeout(Duration::from_millis(1600), call())
        .await
        .expect("HTTP handler exceeded configured 1s bridge timeout");
    assert_eq!(response["isError"], true);
    assert!(
        response["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("시간 초과"),
        "{response}"
    );
    drop(held);
    // 락 사용 중에도 PGID 상태 갱신 요청이 발행되지만 호출은 갱신을 기다리지 않는다.
    tokio::time::timeout(
        Duration::from_millis(100),
        state.wait_runtime_state_refresh(),
    )
    .await
    .unwrap();

    // 첫 호출 후 퇴장하는 테스트 브리지를 다시 시작하면 PGID가 변경된다.
    std::fs::write(&marker, "").unwrap();
    assert_eq!(call().await["content"][0]["text"], "ok");
    tokio::time::timeout(Duration::from_secs(2), async {
        while marker.exists() || state.bridges[0].pgid_snapshot().is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // 기존 state refresh가 가진 락을 흉내낸다. 재기동 응답은 기다리면 안 된다.
    let state_lock = state.state_file_lock.lock().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(1600), call())
            .await
            .expect("MCP request waited for state file refresh")["content"][0]["text"],
        "ok"
    );
    tokio::time::timeout(
        Duration::from_millis(100),
        state.wait_runtime_state_refresh(),
    )
    .await
    .unwrap();
    drop(state_lock);
    state.stop_bridges().await;
}

#[test]
fn redirect_uri_rejects_backslash_percent_and_invalid_ipv6() {
    assert!(!is_allowed_redirect_uri("https://evil.com\\@good.com/cb"));
    assert!(!is_allowed_redirect_uri("https://good%2ecom/cb"));
    assert!(!is_allowed_redirect_uri("https://[:]/cb"));
    assert!(!is_allowed_redirect_uri("https://foo..bar/cb"));
    assert!(is_allowed_redirect_uri("https://[2001:db8::1]/cb"));
    assert!(is_allowed_redirect_uri("https://client.example.com:443/cb"));
}

#[tokio::test]
async fn authorize_sets_security_headers_and_rate_limits_failures() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let reg = json!({
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let reg_resp = handle_oauth_register(State(state.clone()), reg).await;
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let cid = reg_json["client_id"].as_str().unwrap();

    let mut q = HashMap::new();
    q.insert("client_id".to_string(), cid.to_string());
    q.insert(
        "redirect_uri".to_string(),
        "https://client.example/cb".to_string(),
    );
    q.insert("response_type".to_string(), "code".to_string());
    q.insert("code_challenge".to_string(), "A".repeat(43));
    q.insert("code_challenge_method".to_string(), "S256".to_string());

    let get_resp = handle_authorize_get(State(state.clone()), axum::extract::Query(q)).await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert!(
        get_resp.headers().get("x-frame-options").is_none(),
        "x-frame-options should be omitted in favor of CSP frame-ancestors"
    );
    let csp = get_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!csp.contains("form-action"), "{csp}");
    assert!(csp.contains("img-src 'self'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(
        get_resp
            .headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );

    let challenge = "A".repeat(43);
    let bad_body = format!(
        "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&token=wrong"
    );
    for _ in 0..AUTH_FAIL_RATE_LIMIT {
        let r =
            handle_authorize_post(State(state.clone()), HeaderMap::new(), bad_body.clone()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = handle_authorize_post(State(state), HeaderMap::new(), bad_body).await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
}

#[tokio::test]
async fn mcp_post_validates_jsonrpc_shape_case_insensitive_bearer_and_session_id() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        axum::http::HeaderValue::from_str(&format!("BEARER {token}")).unwrap(),
    );
    headers.insert(
        axum::http::HeaderName::from_static("mcp-session-id"),
        axum::http::HeaderValue::from_static("client-old-session"),
    );

    let empty_batch = handle_mcp_post(
        State(state.clone()),
        headers.clone(),
        axum::extract::Query(HashMap::new()),
        "[]".into(),
    )
    .await;
    assert_eq!(empty_batch.status(), StatusCode::BAD_REQUEST);

    let scalar = handle_mcp_post(
        State(state.clone()),
        headers.clone(),
        axum::extract::Query(HashMap::new()),
        "123".into(),
    )
    .await;
    assert_eq!(scalar.status(), StatusCode::BAD_REQUEST);

    let init_resp = handle_mcp_post(
        State(state.clone()),
        headers.clone(),
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"}
        })
        .to_string(),
    )
    .await;
    assert_eq!(init_resp.status(), StatusCode::OK);
    assert!(init_resp.headers().get("mcp-session-id").is_none());

    let ping = handle_mcp_post(
        State(state.clone()),
        headers.clone(),
        axum::extract::Query(HashMap::new()),
        json!({"jsonrpc":"2.0","method":"ping","id":"no-echo"}).to_string(),
    )
    .await;
    assert_eq!(ping.status(), StatusCode::OK);
    assert!(ping.headers().get("mcp-session-id").is_none());

    let batch_init = handle_mcp_post(
        State(state),
        headers,
        axum::extract::Query(HashMap::new()),
        json!([
            123,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
        ])
        .to_string(),
    )
    .await;
    assert_eq!(batch_init.status(), StatusCode::OK);
    assert!(batch_init.headers().get("mcp-session-id").is_none());
    let bbytes = axum::body::to_bytes(batch_init.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let barr: Value = serde_json::from_slice(&bbytes).unwrap();
    assert_eq!(barr[0]["error"]["code"], -32600);
    assert_eq!(barr[1]["result"]["serverInfo"]["name"], "mylord-mcp");
}

#[tokio::test]
async fn concurrent_token_refresh_and_register_preserve_all_clients() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    let now = now_unix();
    let secret = "shared-test-secret";
    let secret_hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();

    // last_used_at = 0 인 기존 클라이언트 8개를 준비해 refresh_token 회전 시 영속화를 유발한다.
    let mut existing_ids = Vec::new();
    let mut refresh_tokens = Vec::new();
    {
        let mut clients = state.oauth_clients.lock().await;
        for i in 0..8usize {
            let cid = format!("nmcp_{i:024x}");
            let rtok = state.issue_token("rt", &cid);
            clients.insert(
                cid.clone(),
                OAuthClient {
                    redirect_uris: HashSet::from(["https://client.example/callback".to_string()]),
                    secret_hash: Some(secret_hash),
                    auth_method: "client_secret_post".to_string(),
                    created_at: now,
                    last_used_at: 0,
                    refresh_token_hashes: vec![RefreshGrant::Legacy(hash_refresh_token(&rtok))],
                    refresh_rotation_enabled: true,
                    at_generation: 0,
                },
            );
            refresh_tokens.push((cid.clone(), rtok));
            existing_ids.push(cid);
        }
    }

    let mut tasks = Vec::new();
    for (cid, rtok) in refresh_tokens {
        let shared = state.clone();
        tasks.push(tokio::spawn(async move {
            let body = format!(
                "grant_type=refresh_token&client_id={cid}&client_secret={secret}&refresh_token={rtok}"
            );
            let resp = handle_oauth_token(State(shared), HeaderMap::new(), body).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let tok: Value = serde_json::from_slice(&bytes).unwrap();
            let new_rt = tok["refresh_token"].as_str().unwrap();
            assert_ne!(new_rt, rtok);
            None
        }));
    }
    for i in 0..8usize {
        let shared = state.clone();
        tasks.push(tokio::spawn(async move {
            let request = json!({
                "client_name": format!("concurrent-reg-{i}"),
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            })
            .to_string();
            let resp = handle_oauth_register(State(shared), request).await;
            assert_eq!(resp.status(), StatusCode::CREATED);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let reg: Value = serde_json::from_slice(&bytes).unwrap();
            Some(reg["client_id"].as_str().unwrap().to_string())
        }));
    }

    let mut registered_ids = Vec::new();
    for task in tasks {
        if let Some(cid) = task.await.unwrap() {
            registered_ids.push(cid);
        }
    }
    assert_eq!(registered_ids.len(), 8);

    drop(state);
    let reloaded = ServerShared::new(cfg, &paths).unwrap();
    let clients = reloaded.oauth_clients.lock().await;
    assert_eq!(clients.len(), 16);
    for cid in &existing_ids {
        let c = clients.get(cid).expect("existing client must persist");
        assert!(c.last_used_at > 0, "last_used_at must be updated for {cid}");
    }
    for cid in &registered_ids {
        assert!(
            clients.contains_key(cid),
            "registered client missing: {cid}"
        );
    }
}

#[test]
fn authorize_page_supports_system_color_scheme_and_escapes_fields() {
    let mut params = HashMap::new();
    params.insert("client_id".to_string(), "nmcp_<script>".to_string());
    params.insert(
        "redirect_uri".to_string(),
        "https://client.example/callback".to_string(),
    );
    params.insert("response_type".to_string(), "code".to_string());

    let clean = render_authorize(&params, "");
    assert!(clean.contains(r#"<meta name="color-scheme" content="light dark">"#));
    assert!(clean.contains("color-scheme:light dark;"));
    assert!(clean.contains("@media(prefers-color-scheme:dark)"));
    assert!(clean.contains("--btn-hover:#2563eb;"));
    assert!(clean.contains("--btn-active:#1d4ed8;"));
    assert!(clean.contains("--btn-hover:#60a5fa;"));
    assert!(clean.contains("--btn-active:#3b82f6;"));
    assert!(clean.contains("button:hover{background:var(--btn-hover)}"));
    assert!(clean.contains("button:active{background:var(--btn-active);"));
    assert!(clean.contains(r#"action="/oauth/authorize""#));
    assert!(clean.contains(r#"name="token""#));
    assert!(clean.contains("nmcp_&lt;script&gt;"));
    assert!(clean.contains("client.example"));
    assert!(!clean.contains("<script"));
    assert!(!clean.contains(r#"role="alert""#));
    assert!(!clean.contains("__ERR__"));
    assert!(!clean.contains("__CLIENT__"));
    assert!(!clean.contains("__HOST__"));
    assert!(!clean.contains("__HIDDEN__"));

    let with_err = render_authorize(&params, "<b>토큰 불일치</b>");
    assert!(with_err.contains(r#"role="alert""#));
    assert!(with_err.contains("&lt;b&gt;토큰 불일치&lt;/b&gt;"));
    assert!(!with_err.contains("<b>토큰 불일치</b>"));
}

#[tokio::test]
async fn oauth_public_client_accepts_empty_or_null_secret_and_rejects_nonempty() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let (_root, paths) = temp_paths();
    let cfg = Config::default();
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let reg_req = json!({
        "client_name": "public-cli",
        "redirect_uris": ["http://localhost:8765/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let reg_resp = handle_oauth_register(State(state.clone()), reg_req).await;
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
    let cid = reg_json["client_id"].as_str().unwrap().to_string();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // 1) form-urlencoded with empty client_secret=
    {
        let code = "code_form_empty_secret".to_string();
        state.oauth_codes.lock().await.insert(
            code.clone(),
            super::oauth::OAuthCode {
                client_id: cid.clone(),
                redirect_uri: "http://localhost:8765/cb".to_string(),
                code_challenge: challenge.clone(),
                expires_at: now_unix() + 300,
            },
        );
        let body = format!(
            "grant_type=authorization_code&client_id={cid}&client_secret=&code={code}&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcb&code_verifier={verifier}"
        );
        let resp = handle_oauth_token(State(state.clone()), HeaderMap::new(), body).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 2) JSON with "client_secret": null
    {
        let code = "code_json_null_secret".to_string();
        state.oauth_codes.lock().await.insert(
            code.clone(),
            super::oauth::OAuthCode {
                client_id: cid.clone(),
                redirect_uri: "http://localhost:8765/cb".to_string(),
                code_challenge: challenge.clone(),
                expires_at: now_unix() + 300,
            },
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let body = json!({
            "grant_type": "authorization_code",
            "client_id": cid,
            "client_secret": Value::Null,
            "code": code,
            "redirect_uri": "http://localhost:8765/cb",
            "code_verifier": verifier
        })
        .to_string();
        let resp = handle_oauth_token(State(state.clone()), headers, body).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 3) non-empty client_secret must still be rejected with 401
    {
        let rtok = state.issue_token("rt", &cid);
        let body_form = format!(
            "grant_type=refresh_token&client_id={cid}&client_secret=bogus&refresh_token={rtok}"
        );
        let resp_form = handle_oauth_token(State(state.clone()), HeaderMap::new(), body_form).await;
        assert_eq!(resp_form.status(), StatusCode::UNAUTHORIZED);

        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        let body_json = json!({
            "grant_type": "refresh_token",
            "client_id": cid,
            "client_secret": "bogus",
            "refresh_token": rtok
        })
        .to_string();
        let resp_json = handle_oauth_token(State(state.clone()), headers, body_json).await;
        assert_eq!(resp_json.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn initialize_protocol_version_negotiation_falls_back_to_latest() {
    let (_root, paths) = temp_paths();
    let cfg = Config::default();
    let state = ServerShared::new(cfg, &paths).unwrap();

    // 미지원 미래 버전 요청 -> 서버 최신 지원 버전(2025-11-25)으로 폴백
    let r_future = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}}),
    )
    .await
    .unwrap();
    assert_eq!(r_future["result"]["protocolVersion"], "2025-11-25");

    // 2025-11-25 명시 요청 -> 아이콘 메타데이터를 포함한 최신 규격 유지
    let r_icons = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
    )
    .await
    .unwrap();
    assert_eq!(r_icons["result"]["protocolVersion"], "2025-11-25");

    // 2024-11-05 명시 요청 -> 요청 버전 유지
    let r_old = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
    )
    .await
    .unwrap();
    assert_eq!(r_old["result"]["protocolVersion"], "2024-11-05");

    // 2025-03-26 명시 요청 -> 요청 버전 유지
    let r_mid = dispatch_jsonrpc(
        &state,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
    )
    .await
    .unwrap();
    assert_eq!(r_mid["result"]["protocolVersion"], "2025-03-26");
}

#[tokio::test]
async fn icon_assets_root_negotiation_and_metadata_advertise_icons() {
    use axum::response::IntoResponse;

    let (_root, paths) = temp_paths();
    let state = Arc::new(ServerShared::new(Config::default(), &paths).unwrap());
    state.set_public_base("https://mcp.example.test");

    let ico = handle_favicon_ico().await;
    assert_eq!(ico.status(), StatusCode::OK);
    assert_eq!(
        ico.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/x-icon")
    );
    let ico_hdr = ico.headers().clone();
    let ico_bytes = axum::body::to_bytes(ico.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert!(ico_bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]));

    let png = handle_icon_png().await;
    assert_eq!(png.status(), StatusCode::OK);
    assert_eq!(
        png.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    let png_hdr = png.headers().clone();
    let png_bytes = axum::body::to_bytes(png.into_body(), 128 * 1024)
        .await
        .unwrap();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    for r in [&ico_hdr, &png_hdr] {
        assert_eq!(
            r.get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("cross-origin")
        );
        assert_eq!(
            r.get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }

    let touch = handle_apple_touch_icon().await;
    assert_eq!(touch.status(), StatusCode::OK);
    let touch_bytes = axum::body::to_bytes(touch.into_body(), 128 * 1024)
        .await
        .unwrap();
    assert!(touch_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let plain_root = handle_root(HeaderMap::new()).await;
    let plain_text = String::from_utf8(
        axum::body::to_bytes(plain_root.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(plain_text.contains("MCP endpoint: /mcp"));

    let mut html_headers = HeaderMap::new();
    html_headers.insert(
        header::ACCEPT,
        "text/html,application/xhtml+xml".parse().unwrap(),
    );
    let html_root = handle_root(html_headers).await;
    let html_text = String::from_utf8(
        axum::body::to_bytes(html_root.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html_text.contains(r#"rel="icon" href="/favicon.ico""#));
    assert!(html_text.contains(r#"href="/icon.png""#));
    assert!(html_text.contains(r#"rel="apple-touch-icon""#));

    let res_resp = handle_well_known_resource(State(state.clone()), HeaderMap::new())
        .await
        .into_response();
    let res_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(res_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(res_json["logo_uri"], "https://mcp.example.test/icon.png");

    let auth_resp = handle_well_known_auth(State(state.clone()), HeaderMap::new())
        .await
        .into_response();
    let auth_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(auth_resp.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(auth_json["logo_uri"], "https://mcp.example.test/icon.png");

    let auth_html = render_authorize(&HashMap::new(), "");
    assert!(auth_html.contains(r#"rel="icon" href="/favicon.ico""#));
    assert!(auth_html.contains(r#"<img src="/icon.png""#));

    let init = dispatch_jsonrpc_with_base(
        &state,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        Some("https://mcp.example.test"),
    )
    .await
    .unwrap();
    assert_eq!(
        init["result"]["serverInfo"]["icons"][0]["src"],
        "https://mcp.example.test/icon.png"
    );
}

async fn resp_json(resp: axum::response::Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn refresh_token_rotates_detects_reuse_and_migrates_legacy_once() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());

    // 1) 신규 클라이언트 등록 후 authorization_code 교환으로 rt1 발급
    let reg_req = json!({
        "client_name": "rot-client",
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (status, reg) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    assert_eq!(status, StatusCode::CREATED);
    let cid = reg["client_id"].as_str().unwrap().to_string();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let issue_code = |st: &Arc<ServerShared>, code: &str, cid: &str| {
        let st = st.clone();
        let code = code.to_string();
        let cid = cid.to_string();
        let challenge = challenge.clone();
        async move {
            st.oauth_codes.lock().await.insert(
                code,
                OAuthCode {
                    client_id: cid,
                    redirect_uri: "https://client.example/cb".into(),
                    code_challenge: challenge,
                    expires_at: now_unix() + 300,
                },
            );
        }
    };

    issue_code(&state, "code_rot_1", &cid).await;
    let body = format!(
        "grant_type=authorization_code&client_id={cid}&code=code_rot_1&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    let (st1, tok1) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), body).await).await;
    assert_eq!(st1, StatusCode::OK);
    let rt1 = tok1["refresh_token"].as_str().unwrap().to_string();

    // 저장소 파일에는 원문 rt가 아닌 SHA-256 해시만 기록되어야 한다.
    let store_raw = std::fs::read_to_string(paths.data_dir.join("oauth-clients.json")).unwrap();
    assert!(!store_raw.contains(&rt1));
    assert!(store_raw.contains(&hash_refresh_token(&rt1)));

    // 2) rt1 으로 refresh → 새 rt2 발급
    let (st2, tok2) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let rt2 = tok2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt2, rt1);

    // 3) 구 rt1 재사용 → invalid_grant + 활성 rt(rt2 포함) 전부 폐기
    let (st_reuse, err_reuse) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::BAD_REQUEST);
    assert_eq!(err_reuse["error"], "invalid_grant");

    let (st_rt2, err_rt2) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt2}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rt2, StatusCode::BAD_REQUEST);
    assert_eq!(err_rt2["error"], "invalid_grant");

    // 4) 상한에서는 신규 발급만 거부하고 기존 세션은 회전할 수 있다.
    let mut issued_rts = Vec::new();
    for i in 0..=MAX_REFRESH_TOKENS_PER_CLIENT {
        let code = format!("code_cap_{i}");
        issue_code(&state, &code, &cid).await;
        let b = format!(
            "grant_type=authorization_code&client_id={cid}&code={code}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
        );
        let (s, t) =
            resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), b).await).await;
        if i == MAX_REFRESH_TOKENS_PER_CLIENT {
            assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(t["error"], "temporarily_unavailable");
            assert!(!t.as_object().unwrap().contains_key("refresh_token"));
        } else {
            assert_eq!(s, StatusCode::OK);
            issued_rts.push(t["refresh_token"].as_str().unwrap().to_string());
        }
    }
    // An actually expired tracked slot can admit a new grant.
    {
        let mut clients = state.oauth_clients.lock().await;
        let grants = &mut clients.get_mut(&cid).unwrap().refresh_token_hashes;
        let issued = now_unix() - REFRESH_TTL_SECS - 1;
        let expired_token = state.issue_token_at("rt", &cid, issued);
        grants[1] = RefreshGrant::Timed {
            hash: hash_refresh_token(&expired_token),
            valid_through: issued + REFRESH_TTL_SECS,
        };
    }
    let b = format!(
        "grant_type=authorization_code&client_id={cid}&code=code_cap_{MAX_REFRESH_TOKENS_PER_CLIENT}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    assert_eq!(
        handle_oauth_token(State(state.clone()), HeaderMap::new(), b)
            .await
            .status(),
        StatusCode::OK
    );

    // Reload the actual store, not just the in-memory grant list.
    let reloaded = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    for token in [&issued_rts[0], issued_rts.last().unwrap()] {
        let (s, _) = resp_json(
            handle_oauth_token(
                State(reloaded.clone()),
                HeaderMap::new(),
                format!("grant_type=refresh_token&client_id={cid}&refresh_token={token}"),
            )
            .await,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(
        reloaded.oauth_clients.lock().await[&cid]
            .refresh_token_hashes
            .len(),
        MAX_REFRESH_TOKENS_PER_CLIENT
    );

    // 5) 레거시 저장소(회전 필드 없음) 클라이언트: 1회 수락 후 회전, 이후 구 토큰 재사용 거부
    let legacy_cid = "nmcp_abcdef0123456789abcdef01";
    let legacy_store = json!({
        "version": 1,
        "clients": {
            legacy_cid: {
                "redirect_uris": ["https://client.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": now_unix(),
                "last_used_at": now_unix()
            }
        }
    });
    std::fs::write(
        paths.data_dir.join("oauth-clients.json"),
        serde_json::to_vec(&legacy_store).unwrap(),
    )
    .unwrap();
    let legacy_state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let legacy_rt = legacy_state.issue_token("rt", legacy_cid);

    let (st_leg1, tok_leg1) = resp_json(
        handle_oauth_token(
            State(legacy_state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={legacy_cid}&refresh_token={legacy_rt}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_leg1, StatusCode::OK);
    let rotated_rt = tok_leg1["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rotated_rt, legacy_rt);

    // 레거시 구 rt 재사용 → invalid_grant 및 새 rotated_rt 폐기
    let (st_leg_reuse, err_leg_reuse) = resp_json(
        handle_oauth_token(
            State(legacy_state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={legacy_cid}&refresh_token={legacy_rt}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_leg_reuse, StatusCode::BAD_REQUEST);
    assert_eq!(err_leg_reuse["error"], "invalid_grant");

    let (st_rot_after, _) = resp_json(
        handle_oauth_token(
            State(legacy_state),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={legacy_cid}&refresh_token={rotated_rt}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rot_after, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn authorization_code_recovers_after_precommit_failure_and_only_commits_once() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let (st, _, _root) = test_server(false);
    let (status, reg) = resp_json(
        handle_oauth_register(
            State(st.clone()),
            json!({
                "redirect_uris": ["https://client.example/cb"], "token_endpoint_auth_method": "none"
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let cid = reg["client_id"].as_str().unwrap();
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    for code in ["retry-ok", "retry-expired"] {
        st.oauth_codes.lock().await.insert(
            code.into(),
            OAuthCode {
                client_id: cid.into(),
                redirect_uri: "https://client.example/cb".into(),
                code_challenge: challenge.clone(),
                expires_at: now_unix() + 300,
            },
        );
    }
    let redeem = |code: &str| {
        handle_oauth_token(
            State(st.clone()),
            HeaderMap::new(),
            format!(
                "grant_type=authorization_code&client_id={cid}&code={code}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
            ),
        )
    };
    // The store remains backed up inside this test's disposable directory;
    // replacing its file with an empty directory makes atomic rename fail.
    let path = &st.oauth_clients_file;
    let backup = path.with_extension("test-backup");
    std::fs::rename(path, &backup).unwrap();
    std::fs::create_dir(path).unwrap();
    for code in ["retry-ok", "retry-expired"] {
        let (status, e) = resp_json(redeem(code).await).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(e["error"], "server_error");
        assert!(!e.as_object().unwrap().contains_key("access_token"));
    }
    assert_eq!(st.oauth_codes.lock().await.len(), 2);
    assert!(
        st.oauth_clients.lock().await[cid]
            .refresh_token_hashes
            .is_empty()
    );
    std::fs::remove_dir(path).unwrap();
    std::fs::rename(&backup, path).unwrap();

    st.oauth_codes
        .lock()
        .await
        .get_mut("retry-expired")
        .unwrap()
        .expires_at = now_unix();
    assert_eq!(
        redeem("retry-expired").await.status(),
        StatusCode::BAD_REQUEST
    );
    let (first, second) = tokio::join!(redeem("retry-ok"), redeem("retry-ok"));
    let mut statuses = [first.status().as_u16(), second.status().as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 400]);
    assert!(st.oauth_codes.lock().await.is_empty());
    assert_eq!(
        super::oauth::load_oauth_clients(path).unwrap()[cid]
            .refresh_token_hashes
            .len(),
        1
    );
}

#[tokio::test]
async fn v1_refresh_hashes_get_conservative_expiry_without_eager_store_writes() {
    let (st, _, _root) = test_server(false);
    let cid = "nmcp_0123456789abcdef01234567";
    let path = &st.oauth_clients_file;
    let now = now_unix();
    let token = st.issue_token("rt", cid);
    let hash = hash_refresh_token(&token);
    for last in [0, now] {
        let original = json!({"version":1,"clients":{cid:{
            "auth_method":"none","redirect_uris":["https://client.example/cb"],"secret_hash":null,
            "last_used_at":last,"refresh_token_hashes":[hash], "refresh_rotation_enabled":true
        }}})
        .to_string();
        std::fs::write(path, &original).unwrap();
        let clients = super::oauth::load_oauth_clients(path).unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
        let RefreshGrant::Timed {
            hash: ref stored,
            valid_through,
        } = clients[cid].refresh_token_hashes[0]
        else {
            panic!("unmigrated v1 token")
        };
        assert_eq!(stored, &hash);
        assert!(valid_through >= now.saturating_add(REFRESH_TTL_SECS));
        *st.oauth_clients.lock().await = clients;
        let (s, res) = resp_json(
            handle_oauth_token(
                State(st.clone()),
                HeaderMap::new(),
                format!("grant_type=refresh_token&client_id={cid}&refresh_token={token}"),
            )
            .await,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(res["refresh_token"].is_string());
        let committed: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(committed["version"], 2);
        assert!(committed["clients"][cid]["refresh_token_hashes"][0]["valid_through"].is_u64());
    }
}

#[tokio::test]
async fn refresh_token_reuse_persist_failure_returns_500_and_keeps_memory_revoked() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let reg_req = json!({
        "client_name": "reuse-persist-fail",
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (status, reg) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    assert_eq!(status, StatusCode::CREATED);
    let cid = reg["client_id"].as_str().unwrap().to_string();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    state.oauth_codes.lock().await.insert(
        "code_pf_1".into(),
        OAuthCode {
            client_id: cid.clone(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge,
            expires_at: now_unix() + 300,
        },
    );
    let body = format!(
        "grant_type=authorization_code&client_id={cid}&code=code_pf_1&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    let (st1, tok1) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), body).await).await;
    assert_eq!(st1, StatusCode::OK);
    let at1 = tok1["access_token"].as_str().unwrap().to_string();
    let rt1 = tok1["refresh_token"].as_str().unwrap().to_string();

    // 정상 1회 회전으로 rt2 발급 (rt1은 구 토큰이 됨)
    let (st2, tok2) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let at2 = tok2["access_token"].as_str().unwrap().to_string();
    let rt2 = tok2["refresh_token"].as_str().unwrap().to_string();

    // 저장 경로의 데이터 디렉터리를 일반 파일로 치환해 persist_oauth_clients 실패를 유도
    std::fs::remove_dir_all(&paths.data_dir).unwrap();
    std::fs::write(&paths.data_dir, b"blocked").unwrap();

    // 구 rt1 재사용 → 저장 실패로 500 server_error 반환
    let (st_reuse, err_reuse) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err_reuse["error"], "server_error");

    // 저장 실패에도 메모리 폐기는 유지되어야 함 (롤백 금지)
    {
        let clients = state.oauth_clients.lock().await;
        let c = clients.get(&cid).unwrap();
        assert!(c.refresh_token_hashes.is_empty());
        assert!(c.refresh_rotation_enabled);
        assert_eq!(c.at_generation, 1);
    }
    assert_eq!(
        mcp_status_with_at(&state, &at1).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at2).await,
        StatusCode::UNAUTHORIZED
    );

    // 디렉터리 복구 후에도 기존 rt2는 이미 메모리에서 폐기되어 사용 불가(400 invalid_grant)
    std::fs::remove_file(&paths.data_dir).unwrap();
    std::fs::create_dir_all(&paths.data_dir).unwrap();
    let (st_rt2, err_rt2) = resp_json(
        handle_oauth_token(
            State(state),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt2}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rt2, StatusCode::BAD_REQUEST);
    assert_eq!(err_rt2["error"], "invalid_grant");
}

#[tokio::test]
async fn access_token_rejected_after_client_eviction_or_clear() {
    let (root, paths) = temp_paths();
    let static_token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: static_token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());

    let reg_req = json!({
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (st, reg) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    assert_eq!(st, StatusCode::CREATED);
    let cid = reg["client_id"].as_str().unwrap().to_string();
    let at = state.issue_token("at", &cid);

    let mut bearer_hdr = HeaderMap::new();
    bearer_hdr.insert(
        header::AUTHORIZATION,
        format!("Bearer {at}").parse().unwrap(),
    );
    let ping_body = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();

    // 등록된 클라이언트 at 는 통과
    let ok_resp = handle_mcp_post(
        State(state.clone()),
        bearer_hdr.clone(),
        axum::extract::Query(HashMap::new()),
        ping_body.clone(),
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 메모리에서 퇴출(LRU/만료와 동일) 후 기존 at 는 401
    state.oauth_clients.lock().await.remove(&cid);
    let evicted_resp = handle_mcp_post(
        State(state.clone()),
        bearer_hdr.clone(),
        axum::extract::Query(HashMap::new()),
        ping_body.clone(),
    )
    .await;
    assert_eq!(evicted_resp.status(), StatusCode::UNAUTHORIZED);

    // oauth-clients clear 후 재시작 시 기존 at 는 401, 정적 auth_token 은 계속 통과
    let reg_req2 = json!({
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (_, reg2) = resp_json(handle_oauth_register(State(state.clone()), reg_req2).await).await;
    let cid2 = reg2["client_id"].as_str().unwrap().to_string();
    let at2 = state.issue_token("at", &cid2);
    drop(state);

    let cleared = clear_oauth_clients(&paths.data_dir.join("oauth-clients.json")).unwrap();
    assert!(cleared >= 1);

    let restarted = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut bearer_hdr2 = HeaderMap::new();
    bearer_hdr2.insert(
        header::AUTHORIZATION,
        format!("Bearer {at2}").parse().unwrap(),
    );
    let after_clear = handle_mcp_post(
        State(restarted.clone()),
        bearer_hdr2,
        axum::extract::Query(HashMap::new()),
        ping_body.clone(),
    )
    .await;
    assert_eq!(after_clear.status(), StatusCode::UNAUTHORIZED);

    let mut static_hdr = HeaderMap::new();
    static_hdr.insert(
        header::AUTHORIZATION,
        format!("Bearer {static_token}").parse().unwrap(),
    );
    let static_ok = handle_mcp_post(
        State(restarted),
        static_hdr,
        axum::extract::Query(HashMap::new()),
        ping_body,
    )
    .await;
    assert_eq!(static_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn token_endpoint_rejects_multiple_client_auth_methods() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let reg_req = json!({
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "client_secret_basic"
    })
    .to_string();
    let (_, reg) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    let cid = reg["client_id"].as_str().unwrap();
    let secret = reg["client_secret"].as_str().unwrap();
    let rtok = state.issue_token("rt", cid);

    let mut headers = HeaderMap::new();
    let basic = STANDARD.encode(format!("{cid}:{secret}"));
    headers.insert(
        header::AUTHORIZATION,
        format!("Basic {basic}").parse().unwrap(),
    );

    // Form body 에 비어있지 않은 client_secret 동시 전송 → 401 invalid_client
    let body = format!("grant_type=refresh_token&client_secret={secret}&refresh_token={rtok}");
    let (status, err) =
        resp_json(handle_oauth_token(State(state.clone()), headers.clone(), body).await).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "invalid_client");
    assert_eq!(
        err["error_description"],
        "multiple client authentication methods"
    );

    // JSON body 에도 동일하게 거부
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    let json_body = json!({
        "grant_type": "refresh_token",
        "client_secret": secret,
        "refresh_token": rtok
    })
    .to_string();
    let (status_j, err_j) =
        resp_json(handle_oauth_token(State(state), headers, json_body).await).await;
    assert_eq!(status_j, StatusCode::UNAUTHORIZED);
    assert_eq!(err_j["error"], "invalid_client");
    assert_eq!(
        err_j["error_description"],
        "multiple client authentication methods"
    );
}

#[tokio::test]
async fn oauth_token_and_authorize_validation_edge_cases() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    // code_challenge_method=plain 거부
    let mut auth_q = HashMap::new();
    auth_q.insert("client_id".into(), "nmcp_000000000000000000000001".into());
    auth_q.insert("redirect_uri".into(), "https://client.example/cb".into());
    auth_q.insert("response_type".into(), "code".into());
    auth_q.insert("code_challenge".into(), "A".repeat(43));
    auth_q.insert("code_challenge_method".into(), "plain".into());
    let plain_err = validate_authorize(&auth_q).expect("plain must be rejected");
    assert_eq!(plain_err.status(), StatusCode::BAD_REQUEST);

    let reg_req = json!({
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (_, reg1) =
        resp_json(handle_oauth_register(State(state.clone()), reg_req.clone()).await).await;
    let cid1 = reg1["client_id"].as_str().unwrap().to_string();
    let (_, reg2) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    let cid2 = reg2["client_id"].as_str().unwrap().to_string();

    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // 1) code 재사용 거부
    state.oauth_codes.lock().await.insert(
        "code_once".into(),
        OAuthCode {
            client_id: cid1.clone(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge.clone(),
            expires_at: now_unix() + 300,
        },
    );
    let ok_body = format!(
        "grant_type=authorization_code&client_id={cid1}&code=code_once&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    let (s_ok, _) = resp_json(
        handle_oauth_token(State(state.clone()), HeaderMap::new(), ok_body.clone()).await,
    )
    .await;
    assert_eq!(s_ok, StatusCode::OK);
    let (s_dup, e_dup) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), ok_body).await).await;
    assert_eq!(s_dup, StatusCode::BAD_REQUEST);
    assert_eq!(e_dup["error"], "invalid_grant");

    // 2) 만료된 code 거부
    state.oauth_codes.lock().await.insert(
        "code_expired".into(),
        OAuthCode {
            client_id: cid1.clone(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge.clone(),
            expires_at: now_unix().saturating_sub(1),
        },
    );
    let exp_body = format!(
        "grant_type=authorization_code&client_id={cid1}&code=code_expired&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    let (s_exp, e_exp) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), exp_body).await).await;
    assert_eq!(s_exp, StatusCode::BAD_REQUEST);
    assert_eq!(e_exp["error"], "invalid_grant");

    // 3) redirect_uri 불일치 거부
    state.oauth_codes.lock().await.insert(
        "code_redir".into(),
        OAuthCode {
            client_id: cid1.clone(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge.clone(),
            expires_at: now_unix() + 300,
        },
    );
    let redir_body = format!(
        "grant_type=authorization_code&client_id={cid1}&code=code_redir&redirect_uri=https%3A%2F%2Fclient.example%2Fother&code_verifier={verifier}"
    );
    let (s_redir, e_redir) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), redir_body).await)
            .await;
    assert_eq!(s_redir, StatusCode::BAD_REQUEST);
    assert_eq!(e_redir["error"], "invalid_grant");

    // 4) client_id 불일치 거부
    state.oauth_codes.lock().await.insert(
        "code_cid".into(),
        OAuthCode {
            client_id: cid1.clone(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge.clone(),
            expires_at: now_unix() + 300,
        },
    );
    let cid_body = format!(
        "grant_type=authorization_code&client_id={cid2}&code=code_cid&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={verifier}"
    );
    let (s_cid, e_cid) =
        resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), cid_body).await).await;
    assert_eq!(s_cid, StatusCode::BAD_REQUEST);
    assert_eq!(e_cid["error"], "invalid_grant");

    // 5) verifier 길이(<43, >128) 및 문자셋 위반 거부
    for (idx, bad_verifier) in [
        "a".repeat(42),
        "a".repeat(129),
        format!("{}@bad", "a".repeat(40)),
    ]
    .into_iter()
    .enumerate()
    {
        let code = format!("code_ver_{idx}");
        let bad_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(bad_verifier.as_bytes()));
        state.oauth_codes.lock().await.insert(
            code.clone(),
            OAuthCode {
                client_id: cid1.clone(),
                redirect_uri: "https://client.example/cb".into(),
                code_challenge: bad_challenge,
                expires_at: now_unix() + 300,
            },
        );
        let b = format!(
            "grant_type=authorization_code&client_id={cid1}&code={code}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={}",
            super::percent_encode(&bad_verifier)
        );
        let (s_v, e_v) =
            resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), b).await).await;
        assert_eq!(s_v, StatusCode::BAD_REQUEST);
        assert_eq!(e_v["error"], "invalid_grant");
    }
}

#[tokio::test]
async fn static_auth_channels_and_router_unauthenticated_401() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    state.set_public_base("https://mcp.example.test");
    let ping_body = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();

    // 1) X-API-Key 수락 / 오답 401 + WWW-Authenticate
    let mut ok_api_hdr = HeaderMap::new();
    ok_api_hdr.insert("x-api-key", token.parse().unwrap());
    assert_eq!(
        handle_mcp_post(
            State(state.clone()),
            ok_api_hdr,
            axum::extract::Query(HashMap::new()),
            ping_body.clone(),
        )
        .await
        .status(),
        StatusCode::OK
    );

    let mut bad_api_hdr = HeaderMap::new();
    bad_api_hdr.insert("x-api-key", "wrong-key".parse().unwrap());
    let bad_api_resp = handle_mcp_post(
        State(state.clone()),
        bad_api_hdr,
        axum::extract::Query(HashMap::new()),
        ping_body.clone(),
    )
    .await;
    assert_eq!(bad_api_resp.status(), StatusCode::UNAUTHORIZED);
    let www = bad_api_resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        www.starts_with("Bearer resource_metadata=\"https://mcp.example.test/"),
        "{www}"
    );

    // 2) ?token= 및 ?api_key= 수락 / 오답 401 + WWW-Authenticate
    for key in ["token", "api_key"] {
        let mut q_ok = HashMap::new();
        q_ok.insert(key.to_string(), token.to_string());
        assert_eq!(
            handle_mcp_post(
                State(state.clone()),
                HeaderMap::new(),
                axum::extract::Query(q_ok),
                ping_body.clone(),
            )
            .await
            .status(),
            StatusCode::OK
        );

        let mut q_bad = HashMap::new();
        q_bad.insert(key.to_string(), "wrong".to_string());
        let resp = handle_mcp_post(
            State(state.clone()),
            HeaderMap::new(),
            axum::extract::Query(q_bad),
            ping_body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let w = resp
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(w.starts_with("Bearer resource_metadata="), "{w}");
    }

    // 3) build_router 경유 무토큰 요청 → /mcp, /sse, /messages, POST / 모두 401
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    for raw_req in [
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        "GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        "POST /messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    ] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, raw_req.as_bytes())
            .await
            .unwrap();
        let mut raw_resp = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut raw_resp)
            .await
            .unwrap();
        let first_line = raw_resp.lines().next().unwrap_or("");
        assert!(
            first_line.contains("401"),
            "expected 401 for {raw_req:?}, got {first_line:?}"
        );
        let has_www = raw_resp.lines().any(|l| {
            let lower = l.to_ascii_lowercase();
            lower.starts_with("www-authenticate:") && l.contains("Bearer resource_metadata=")
        });
        assert!(has_www, "missing WWW-Authenticate in {raw_resp}");
    }
    srv.abort();
}

#[test]
fn tool_failure_log_contains_only_metadata() {
    assert_eq!(
        format_tool_result_log("view_file", 1, 64, true),
        "❌ view_file 1ms 64B"
    );
    assert_eq!(
        format_tool_result_log("view_file", 1, 64, false),
        "✅ view_file 1ms 64B"
    );
}

const AT_GEN_TEST_VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

async fn register_public_test_client(state: &Arc<ServerShared>, name: &str) -> String {
    let reg_req = json!({
        "client_name": name,
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (status, reg) = resp_json(handle_oauth_register(State(state.clone()), reg_req).await).await;
    assert_eq!(status, StatusCode::CREATED);
    reg["client_id"].as_str().unwrap().to_string()
}

async fn issue_auth_code_test_tokens(
    state: &Arc<ServerShared>,
    cid: &str,
    code: &str,
) -> (StatusCode, Value) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(AT_GEN_TEST_VERIFIER.as_bytes()));
    state.oauth_codes.lock().await.insert(
        code.to_string(),
        OAuthCode {
            client_id: cid.to_string(),
            redirect_uri: "https://client.example/cb".into(),
            code_challenge: challenge,
            expires_at: now_unix() + 300,
        },
    );
    let body = format!(
        "grant_type=authorization_code&client_id={cid}&code={code}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier={AT_GEN_TEST_VERIFIER}"
    );
    resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), body).await).await
}

async fn mcp_status_with_at(state: &Arc<ServerShared>, at: &str) -> StatusCode {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {at}").parse().unwrap(),
    );
    handle_mcp_post(
        State(state.clone()),
        headers,
        axum::extract::Query(HashMap::new()),
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string(),
    )
    .await
    .status()
}

#[tokio::test]
async fn refresh_token_reuse_revokes_initial_and_rotated_access_tokens_including_reload() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg.clone(), &paths).unwrap());
    let cid = register_public_test_client(&state, "reuse-at-revoke").await;
    let (st, tok) = issue_auth_code_test_tokens(&state, &cid, "code_reuse_at").await;
    assert_eq!(st, StatusCode::OK);
    let at0 = tok["access_token"].as_str().unwrap().to_string();
    let rt0 = tok["refresh_token"].as_str().unwrap().to_string();

    let (st_rot, rot) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK);
    let at1 = rot["access_token"].as_str().unwrap().to_string();
    assert_eq!(mcp_status_with_at(&state, &at0).await, StatusCode::OK);
    assert_eq!(mcp_status_with_at(&state, &at1).await, StatusCode::OK);

    let (st_reuse, err_reuse) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::BAD_REQUEST);
    assert_eq!(err_reuse["error"], "invalid_grant");
    assert_eq!(
        mcp_status_with_at(&state, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at1).await,
        StatusCode::UNAUTHORIZED
    );
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.get(&cid).unwrap().at_generation, 1);
    }

    drop(state);
    let reloaded = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    assert_eq!(
        mcp_status_with_at(&reloaded, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&reloaded, &at1).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn refresh_token_reuse_then_reauthorization_issues_generation_one_access_token() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let cid = register_public_test_client(&state, "reuse-at-reauth").await;
    let (st, tok) = issue_auth_code_test_tokens(&state, &cid, "code_reauth_1").await;
    assert_eq!(st, StatusCode::OK);
    let at0 = tok["access_token"].as_str().unwrap().to_string();
    let rt0 = tok["refresh_token"].as_str().unwrap().to_string();

    let (st_rot, rot) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rot, StatusCode::OK);
    let at1 = rot["access_token"].as_str().unwrap().to_string();

    let (st_reuse, _) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::BAD_REQUEST);
    assert_eq!(
        mcp_status_with_at(&state, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at1).await,
        StatusCode::UNAUTHORIZED
    );

    let (st_reauth, reauth) = issue_auth_code_test_tokens(&state, &cid, "code_reauth_2").await;
    assert_eq!(st_reauth, StatusCode::OK);
    let at_new = reauth["access_token"].as_str().unwrap().to_string();
    let rt_new = reauth["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(mcp_status_with_at(&state, &at_new).await, StatusCode::OK);
    assert_eq!(
        mcp_status_with_at(&state, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at1).await,
        StatusCode::UNAUTHORIZED
    );

    let (st_rotate_new, rotated_new) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt_new}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rotate_new, StatusCode::OK);
    let at_rot_new = rotated_new["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        mcp_status_with_at(&state, &at_rot_new).await,
        StatusCode::OK
    );
    assert_eq!(
        mcp_status_with_at(&state, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at1).await,
        StatusCode::UNAUTHORIZED
    );
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.get(&cid).unwrap().at_generation, 1);
    }
}

#[tokio::test]
async fn legacy_oauth_client_without_at_generation_accepts_generation_zero_access_token() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let legacy_cid = "nmcp_abcdef0123456789abcdef01";
    let legacy_store = json!({
        "version": 1,
        "clients": {
            legacy_cid: {
                "redirect_uris": ["https://client.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": now_unix(),
                "last_used_at": now_unix()
            }
        }
    });
    std::fs::write(
        paths.data_dir.join("oauth-clients.json"),
        serde_json::to_vec(&legacy_store).unwrap(),
    )
    .unwrap();
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.get(legacy_cid).unwrap().at_generation, 0);
    }
    let legacy_at = state.issue_token("at", legacy_cid);
    assert_eq!(mcp_status_with_at(&state, &legacy_at).await, StatusCode::OK);
    let gen_one_at = state.issue_access_token(legacy_cid, 1);
    assert_eq!(
        mcp_status_with_at(&state, &gen_one_at).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn dcr_lru_protects_active_and_legacy_clients_and_evicts_only_inactive() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let now = now_unix();
    let active_rt_id = format!("nmcp_{:024x}", 0usize);
    let legacy_active_id = format!("nmcp_{:024x}", 1usize);
    let inactive_oldest_id = format!("nmcp_{:024x}", 2usize);
    let inactive_newer_id = format!("nmcp_{:024x}", 3usize);
    {
        let mut clients = state.oauth_clients.lock().await;
        for i in 0..MAX_OAUTH_CLIENTS {
            let last_used = match i {
                0 => now.saturating_sub(10_000),
                1 => now.saturating_sub(5_000),
                2 => now.saturating_sub(300),
                3 => now.saturating_sub(200),
                _ => now.saturating_sub(100),
            };
            let (refresh_token_hashes, refresh_rotation_enabled) = match i {
                0 => (vec![RefreshGrant::Legacy(format!("{:064x}", 1))], true),
                1 => (Vec::new(), false),
                _ => (Vec::new(), true),
            };
            clients.insert(
                format!("nmcp_{i:024x}"),
                OAuthClient {
                    redirect_uris: HashSet::from(["https://client.example/cb".to_string()]),
                    secret_hash: None,
                    auth_method: "none".to_string(),
                    created_at: last_used,
                    last_used_at: last_used,
                    refresh_token_hashes,
                    refresh_rotation_enabled,
                    at_generation: 0,
                },
            );
        }
    }
    let req = json!({
        "client_name": "dcr-active-protect",
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (status, body) = resp_json(handle_oauth_register(State(state.clone()), req).await).await;
    assert_eq!(status, StatusCode::CREATED);
    let new_cid = body["client_id"].as_str().unwrap();
    let clients = state.oauth_clients.lock().await;
    assert_eq!(clients.len(), MAX_OAUTH_CLIENTS);
    assert!(clients.contains_key(&active_rt_id));
    assert!(clients.contains_key(&legacy_active_id));
    assert!(!clients.contains_key(&inactive_oldest_id));
    assert!(clients.contains_key(&inactive_newer_id));
    assert!(clients.contains_key(new_cid));
}

#[tokio::test]
async fn dcr_rejects_with_503_when_all_slots_are_active_clients() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let now = now_unix();
    {
        let mut clients = state.oauth_clients.lock().await;
        for i in 0..MAX_OAUTH_CLIENTS {
            let last_used = now.saturating_sub(1000 + i as u64);
            clients.insert(
                format!("nmcp_{i:024x}"),
                OAuthClient {
                    redirect_uris: HashSet::from(["https://client.example/cb".to_string()]),
                    secret_hash: None,
                    auth_method: "none".to_string(),
                    created_at: last_used,
                    last_used_at: last_used,
                    refresh_token_hashes: vec![RefreshGrant::Legacy(format!("{i:064x}"))],
                    refresh_rotation_enabled: true,
                    at_generation: 0,
                },
            );
        }
    }
    let req = json!({
        "client_name": "dcr-capacity-503",
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (status, body) = resp_json(handle_oauth_register(State(state.clone()), req).await).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "temporarily_unavailable");
    let clients = state.oauth_clients.lock().await;
    assert_eq!(clients.len(), MAX_OAUTH_CLIENTS);
    for i in 0..MAX_OAUTH_CLIENTS {
        assert!(clients.contains_key(&format!("nmcp_{i:024x}")));
    }
    assert!(!paths.data_dir.join("oauth-clients.json").exists());
}

#[tokio::test]
async fn authorize_auth_fail_rate_limit_is_isolated_per_client() {
    let (root, paths) = temp_paths();
    let static_token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: static_token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let cid_a = register_public_test_client(&state, "rate-limit-a").await;
    let cid_b = register_public_test_client(&state, "rate-limit-b").await;
    let challenge = "A".repeat(43);
    let body_for = |cid: &str, token: &str| {
        format!(
            "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&token={token}"
        )
    };

    for _ in 0..AUTH_FAIL_RATE_LIMIT {
        let resp = handle_authorize_post(
            State(state.clone()),
            HeaderMap::new(),
            body_for(&cid_a, "wrong"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let limited_a = handle_authorize_post(
        State(state.clone()),
        HeaderMap::new(),
        body_for(&cid_a, static_token),
    )
    .await;
    assert_eq!(limited_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limited_a
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );

    let ok_b = handle_authorize_post(
        State(state.clone()),
        HeaderMap::new(),
        body_for(&cid_b, static_token),
    )
    .await;
    assert_eq!(ok_b.status(), StatusCode::FOUND);
    assert!(ok_b.headers().get(header::LOCATION).is_some());

    let still_limited_a = handle_authorize_post(
        State(state),
        HeaderMap::new(),
        body_for(&cid_a, static_token),
    )
    .await;
    assert_eq!(still_limited_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        still_limited_a
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
}

fn sign_test_token(state: &ServerShared, kind: &str, payload: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("nmcp_{kind}_{b64}.{}", state.sign_hex(&b64))
}

#[tokio::test]
async fn authorize_global_auth_fail_rate_limit_blocks_fourth_client() {
    let (root, paths) = temp_paths();
    let static_token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: static_token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut cids = Vec::new();
    for i in 0..4 {
        cids.push(register_public_test_client(&state, &format!("global-limit-{i}")).await);
    }
    let challenge = "A".repeat(43);
    let body_for = |cid: &str, token: &str| {
        format!(
            "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&token={token}"
        )
    };
    for cid in &cids[..3] {
        for _ in 0..AUTH_FAIL_RATE_LIMIT {
            let resp = handle_authorize_post(
                State(state.clone()),
                HeaderMap::new(),
                body_for(cid, "wrong"),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
    }
    assert_eq!(AUTH_FAIL_RATE_LIMIT * 3, AUTH_FAIL_GLOBAL_RATE_LIMIT);
    let blocked = handle_authorize_post(
        State(state),
        HeaderMap::new(),
        body_for(&cids[3], static_token),
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        blocked
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("60")
    );
}

#[test]
fn auth_fail_bucket_prune_and_evict_preserve_blocked_buckets() {
    let now = Instant::now();
    let mut buckets = HashMap::new();
    let blocked_key = "blocked-old".to_string();
    buckets.insert(
        blocked_key.clone(),
        (0..AUTH_FAIL_RATE_LIMIT)
            .map(|_| now - Duration::from_secs(100))
            .collect(),
    );
    buckets.insert(
        "unblocked-old".to_string(),
        VecDeque::from([now - Duration::from_secs(50)]),
    );
    buckets.insert(
        "unblocked-new".to_string(),
        VecDeque::from([now - Duration::from_secs(20)]),
    );
    assert!(evict_oldest_unblocked_auth_fail_bucket(
        &mut buckets,
        AUTH_FAIL_RATE_LIMIT
    ));
    assert!(buckets.contains_key(&blocked_key));
    assert!(!buckets.contains_key("unblocked-old"));
    assert!(buckets.contains_key("unblocked-new"));

    let mut all_blocked = HashMap::new();
    for (i, id) in ["blocked-a", "blocked-b"].iter().enumerate() {
        let ts = now - Duration::from_secs(30 + i as u64);
        all_blocked.insert(
            (*id).to_string(),
            (0..AUTH_FAIL_RATE_LIMIT).map(|_| ts).collect(),
        );
    }
    assert!(!evict_oldest_unblocked_auth_fail_bucket(
        &mut all_blocked,
        AUTH_FAIL_RATE_LIMIT
    ));
    assert_eq!(all_blocked.len(), 2);
    for q in all_blocked.values() {
        assert_eq!(q.len(), AUTH_FAIL_RATE_LIMIT);
    }

    let mut prune_map = HashMap::new();
    prune_map.insert(
        "expired".to_string(),
        VecDeque::from([
            now - Duration::from_secs(120),
            now - Duration::from_secs(60),
        ]),
    );
    prune_map.insert(
        "mixed".to_string(),
        VecDeque::from([now - Duration::from_secs(60), now - Duration::from_secs(30)]),
    );
    prune_map.insert(
        "fresh".to_string(),
        VecDeque::from([now - Duration::from_secs(59)]),
    );
    prune_auth_fail_buckets(&mut prune_map, now);
    assert!(!prune_map.contains_key("expired"));
    assert_eq!(prune_map["mixed"].len(), 1);
    assert_eq!(
        prune_map["mixed"].front(),
        Some(&(now - Duration::from_secs(30)))
    );
    assert_eq!(prune_map["fresh"].len(), 1);
}

#[tokio::test]
async fn authorize_concurrent_failures_do_not_exceed_per_client_limit() {
    let (root, paths) = temp_paths();
    let static_token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: static_token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let cid = register_public_test_client(&state, "concurrent-limit").await;
    let challenge = "A".repeat(43);
    let body = format!(
        "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&token=wrong"
    );
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let state = state.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            handle_authorize_post(State(state), HeaderMap::new(), body)
                .await
                .status()
        }));
    }
    let mut unauthorized = 0usize;
    let mut limited = 0usize;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("unexpected status: {other}"),
        }
    }
    assert_eq!(unauthorized, AUTH_FAIL_RATE_LIMIT);
    assert_eq!(limited, 20 - AUTH_FAIL_RATE_LIMIT);
}

#[test]
fn token_claims_rejects_invalid_generation_suffixes_and_rt_generation() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = ServerShared::new(cfg, &paths).unwrap();
    let cid = "nmcp_abcdef0123456789abcdef01";
    let now = now_unix();
    for payload in [
        format!("at:{cid}:{now}:abcdef01:g0"),
        format!("at:{cid}:{now}:abcdef01:gabc"),
    ] {
        let token = sign_test_token(&state, "at", &payload);
        assert!(
            state
                .token_client_id(&token, "at", ACCESS_TTL_SECS)
                .is_none()
        );
    }
    let rt_token = sign_test_token(&state, "rt", &format!("rt:{cid}:{now}:abcdef01:g1"));
    assert!(
        state
            .token_client_id(&rt_token, "rt", REFRESH_TTL_SECS)
            .is_none()
    );
    let valid_gen1 = state.issue_access_token(cid, 1);
    assert_eq!(
        state
            .token_client_id(&valid_gen1, "at", ACCESS_TTL_SECS)
            .as_deref(),
        Some(cid)
    );
}

#[tokio::test]
async fn refresh_token_reuse_twice_accumulates_generation_two() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let cid = register_public_test_client(&state, "reuse-gen-two").await;
    let (st, tok) = issue_auth_code_test_tokens(&state, &cid, "code_gen2_1").await;
    assert_eq!(st, StatusCode::OK);
    let at0 = tok["access_token"].as_str().unwrap().to_string();
    let rt0 = tok["refresh_token"].as_str().unwrap().to_string();

    let (st_rot0, rot0) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rot0, StatusCode::OK);
    let at0_rot = rot0["access_token"].as_str().unwrap().to_string();

    let (st_reuse1, _) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt0}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse1, StatusCode::BAD_REQUEST);
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.get(&cid).unwrap().at_generation, 1);
    }
    assert_eq!(
        mcp_status_with_at(&state, &at0).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        mcp_status_with_at(&state, &at0_rot).await,
        StatusCode::UNAUTHORIZED
    );

    let (st_reauth, reauth) = issue_auth_code_test_tokens(&state, &cid, "code_gen2_2").await;
    assert_eq!(st_reauth, StatusCode::OK);
    let at1 = reauth["access_token"].as_str().unwrap().to_string();
    let rt1 = reauth["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(mcp_status_with_at(&state, &at1).await, StatusCode::OK);

    let (st_rot1, rot1) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_rot1, StatusCode::OK);
    let at1_rot = rot1["access_token"].as_str().unwrap().to_string();
    assert_eq!(mcp_status_with_at(&state, &at1_rot).await, StatusCode::OK);

    let (st_reuse2, _) = resp_json(
        handle_oauth_token(
            State(state.clone()),
            HeaderMap::new(),
            format!("grant_type=refresh_token&client_id={cid}&refresh_token={rt1}"),
        )
        .await,
    )
    .await;
    assert_eq!(st_reuse2, StatusCode::BAD_REQUEST);
    {
        let clients = state.oauth_clients.lock().await;
        assert_eq!(clients.get(&cid).unwrap().at_generation, 2);
    }
    for old_at in [&at0, &at0_rot, &at1, &at1_rot] {
        assert_eq!(
            mcp_status_with_at(&state, old_at).await,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[test]
fn sanitize_log_value_normalizes_controls_and_truncates_safely() {
    assert_eq!(sanitize_log_value("", OAUTH_LOG_VALUE_MAX_CHARS), "(empty)");
    assert_eq!(
        sanitize_log_value(" \t\r\n\x00 ", OAUTH_LOG_VALUE_MAX_CHARS),
        "(empty)"
    );
    assert_eq!(
        sanitize_log_value("\x00\r\n  hello\t\r\nworld  \n", OAUTH_LOG_VALUE_MAX_CHARS),
        "hello world"
    );
    assert_eq!(sanitize_log_value("abc", 0), "(empty)");

    let exact = "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS);
    assert_eq!(sanitize_log_value(&exact, OAUTH_LOG_VALUE_MAX_CHARS), exact);

    let over = format!("{}나", "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS));
    let truncated = sanitize_log_value(&over, OAUTH_LOG_VALUE_MAX_CHARS);
    assert_eq!(
        truncated,
        format!("{}…", "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS))
    );
    assert_eq!(truncated.chars().count(), OAUTH_LOG_VALUE_MAX_CHARS + 1);

    let trailing = format!("{}     \r\n", "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS));
    assert_eq!(
        sanitize_log_value(&trailing, OAUTH_LOG_VALUE_MAX_CHARS),
        exact
    );

    let huge = format!(
        "{}  {}",
        "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS),
        "나".repeat(70_000)
    );
    assert!(huge.len() > 200 * 1024);
    let huge_sanitized = sanitize_log_value(&huge, OAUTH_LOG_VALUE_MAX_CHARS);
    assert_eq!(
        huge_sanitized,
        format!("{}…", "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS))
    );
    assert!(!huge_sanitized.chars().any(char::is_control));

    // bidi 제어문자 및 zero-width 포맷 문자 제거
    assert_eq!(
        sanitize_log_value(
            "\u{202E}\u{2066}\u{2069}\u{200B}\u{FEFF}",
            OAUTH_LOG_VALUE_MAX_CHARS
        ),
        "(empty)"
    );
    assert_eq!(
        sanitize_log_value(
            "nmcp_\u{202E}abc\u{200B}\u{200D}def\u{2066}ghi\u{2069}\u{061C}",
            OAUTH_LOG_VALUE_MAX_CHARS
        ),
        "nmcp_abcdefghi"
    );
    let trailing_bidi = format!("{}\u{202E}\u{200B}", "가".repeat(OAUTH_LOG_VALUE_MAX_CHARS));
    assert_eq!(
        sanitize_log_value(&trailing_bidi, OAUTH_LOG_VALUE_MAX_CHARS),
        exact
    );
}

#[test]
fn redirect_host_validates_scheme_and_strict_host_port() {
    assert_eq!(
        redirect_host("https://oauth-redirect.googleusercontent.com/r/abc?code=secret"),
        "oauth-redirect.googleusercontent.com"
    );
    assert_eq!(redirect_host("http://localhost:8080/cb"), "localhost:8080");
    assert_eq!(redirect_host("http://127.0.0.1/cb"), "127.0.0.1");
    assert_eq!(redirect_host("https://[::1]:8443/cb"), "[::1]:8443");
    assert_eq!(redirect_host("https://[::1]/cb"), "[::1]");
    assert_eq!(
        redirect_host("https://user:s3cr3t@p@ss@evil.example:8443/cb?x=1"),
        ""
    );
    assert_eq!(redirect_host("https://user:pa/ss@host"), "");
    assert_eq!(redirect_host("https://user:pa?ss@host"), "");
    assert_eq!(redirect_host("https://user:pa#ss@host"), "");
    assert_eq!(redirect_host("https://user:pa\\ss@host"), "");
    assert_eq!(redirect_host("https://user:secret@/cb"), "");
    assert_eq!(redirect_host("abc?x=://SECRET"), "");
    assert_eq!(redirect_host("123://example.com/cb"), "");
    assert_eq!(redirect_host("https://example.com:notaport/cb"), "");
    assert_eq!(redirect_host("https://example.com:0/cb"), "");
    assert_eq!(redirect_host("https://example.com:65536/cb"), "");
    assert_eq!(redirect_host("https://[invalid]/cb"), "");
    assert_eq!(redirect_host("https://[::1]extra/cb"), "");
    assert_eq!(redirect_host("raw-secret-without-scheme"), "");
    assert_eq!(
        sanitize_log_value(
            &redirect_host("raw-secret-without-scheme"),
            OAUTH_LOG_VALUE_MAX_CHARS
        ),
        "(empty)"
    );
}

#[test]
fn format_oauth_fail_log_formats_detail_variants() {
    assert_eq!(
        format_oauth_fail_log(
            "OAuth Token",
            StatusCode::BAD_REQUEST,
            "invalid_grant/pkce_failed",
            Some("client=nmcp_cli, verifier_len=64"),
        ),
        "⚠️ [OAuth Token] 거절 (400, invalid_grant/pkce_failed, client=nmcp_cli, verifier_len=64)"
    );
    assert_eq!(
        format_oauth_fail_log(
            "OAuth DCR",
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable/dcr_rate_limit",
            None,
        ),
        "⚠️ [OAuth DCR] 거절 (429, temporarily_unavailable/dcr_rate_limit)"
    );
    assert_eq!(
        format_oauth_fail_log(
            "OAuth Authorize",
            StatusCode::UNAUTHORIZED,
            "invalid_request/validate_failed",
            Some(""),
        ),
        "⚠️ [OAuth Authorize] 거절 (401, invalid_request/validate_failed)"
    );
}

async fn insert_oauth_code_for_test(
    state: &Arc<ServerShared>,
    code: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    expires_at: u64,
) {
    state.oauth_codes.lock().await.insert(
        code.to_string(),
        OAuthCode {
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            expires_at,
        },
    );
}

async fn assert_oauth_token_error(
    state: &Arc<ServerShared>,
    headers: HeaderMap,
    body: String,
    expected_status: StatusCode,
    expected_error: &str,
    expected_description: &str,
) {
    let (status, err) =
        resp_json(handle_oauth_token(State(state.clone()), headers, body).await).await;
    assert_eq!(status, expected_status, "{err}");
    assert_eq!(err["error"], expected_error, "{err}");
    assert_eq!(err["error_description"], expected_description, "{err}");
}

#[tokio::test]
async fn oauth_token_rejections_keep_status_and_error_payload() {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let cid = register_public_test_client(&state, "rejection-regression").await;
    let redirect = "https://client.example/cb";
    let encoded_redirect = "https%3A%2F%2Fclient.example%2Fcb";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let wrong_verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    // 잘못된 JSON
    let mut json_headers = HeaderMap::new();
    json_headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_oauth_token_error(
        &state,
        json_headers,
        "{".into(),
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "JSON 파싱 실패",
    )
    .await;

    // 잘못된 Authorization 헤더 형식들
    let mut no_space = HeaderMap::new();
    no_space.insert(header::AUTHORIZATION, "Basic".parse().unwrap());
    let mut wrong_scheme = HeaderMap::new();
    wrong_scheme.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
    let mut bad_base64 = HeaderMap::new();
    bad_base64.insert(header::AUTHORIZATION, "Basic !!!".parse().unwrap());
    let mut bad_utf8 = HeaderMap::new();
    bad_utf8.insert(
        header::AUTHORIZATION,
        format!("Basic {}", STANDARD.encode([0xffu8, 0xfe]))
            .parse()
            .unwrap(),
    );
    let mut no_colon = HeaderMap::new();
    no_colon.insert(
        header::AUTHORIZATION,
        format!("Basic {}", STANDARD.encode("nocolon"))
            .parse()
            .unwrap(),
    );
    for (headers, description) in [
        (no_space, "unsupported client authentication method"),
        (wrong_scheme, "unsupported client authentication method"),
        (bad_base64, "invalid HTTP Basic credentials"),
        (bad_utf8, "invalid HTTP Basic credentials"),
        (no_colon, "invalid HTTP Basic credentials"),
    ] {
        assert_oauth_token_error(
            &state,
            headers,
            format!("grant_type=refresh_token&client_id={cid}&refresh_token=dummy"),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            description,
        )
        .await;
    }

    // Basic 인증 + 본문 client_secret 중복
    let mut duplicate_basic = HeaderMap::new();
    duplicate_basic.insert(
        header::AUTHORIZATION,
        format!("Basic {}", STANDARD.encode(format!("{cid}:dummy")))
            .parse()
            .unwrap(),
    );
    assert_oauth_token_error(
        &state,
        duplicate_basic,
        format!(
            "grant_type=refresh_token&client_id={cid}&client_secret=body-secret&refresh_token=dummy"
        ),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "multiple client authentication methods",
    )
    .await;

    // 본문 client_id 와 Basic client_id 불일치
    let mut mismatch_basic = HeaderMap::new();
    mismatch_basic.insert(
        header::AUTHORIZATION,
        format!("Basic {}", STANDARD.encode("other-client:dummy"))
            .parse()
            .unwrap(),
    );
    assert_oauth_token_error(
        &state,
        mismatch_basic,
        format!("grant_type=refresh_token&client_id={cid}&refresh_token=dummy"),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client_id mismatch",
    )
    .await;

    // authorization_code: 빈 client_id / 미등록 client_id
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        "grant_type=authorization_code&code=whatever".into(),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        "grant_type=authorization_code&client_id=nmcp_missing_code_test&code=whatever".into(),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
    .await;

    // authorization_code: 존재하지 않는 코드
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=no_such_code&redirect_uri={encoded_redirect}&code_verifier={verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "Invalid or expired code",
    )
    .await;

    // authorization_code: 만료된 코드
    insert_oauth_code_for_test(
        &state,
        "expired_code",
        &cid,
        redirect,
        &challenge,
        now_unix().saturating_sub(1),
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=expired_code&redirect_uri={encoded_redirect}&code_verifier={verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "Expired code",
    )
    .await;

    // authorization_code: 코드 소유 client_id 불일치
    insert_oauth_code_for_test(
        &state,
        "client_mismatch_code",
        "nmcp_other_code_owner",
        redirect,
        &challenge,
        now_unix() + 300,
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=client_mismatch_code&redirect_uri={encoded_redirect}&code_verifier={verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "client_id mismatch",
    )
    .await;

    // authorization_code: redirect_uri 누락 / 불일치
    insert_oauth_code_for_test(
        &state,
        "missing_redirect_code",
        &cid,
        redirect,
        &challenge,
        now_unix() + 300,
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=missing_redirect_code&code_verifier={verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "redirect_uri is required",
    )
    .await;
    insert_oauth_code_for_test(
        &state,
        "redirect_mismatch_code",
        &cid,
        redirect,
        &challenge,
        now_unix() + 300,
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=redirect_mismatch_code&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&code_verifier={verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "redirect_uri mismatch",
    )
    .await;

    // authorization_code: PKCE 검증 실패
    insert_oauth_code_for_test(
        &state,
        "pkce_fail_code",
        &cid,
        redirect,
        &challenge,
        now_unix() + 300,
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!(
            "grant_type=authorization_code&client_id={cid}&code=pkce_fail_code&redirect_uri={encoded_redirect}&code_verifier={wrong_verifier}"
        ),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "PKCE verification failed",
    )
    .await;

    // refresh_token: 빈 client_id / 미등록 클라이언트 / 인증 실패
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        "grant_type=refresh_token&refresh_token=dummy".into(),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        "grant_type=refresh_token&client_id=nmcp_unknown_refresh_client&refresh_token=dummy".into(),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
    .await;
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!("grant_type=refresh_token&client_id={cid}&client_secret=bogus&refresh_token=dummy"),
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "client authentication failed",
    )
    .await;

    // refresh_token: 잘못된 RT / 다른 클라이언트 RT
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!("grant_type=refresh_token&client_id={cid}&refresh_token=invalid_rt"),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "Invalid refresh_token",
    )
    .await;
    let wrong_client_rt = state.issue_token("rt", "nmcp_other_refresh_owner");
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!("grant_type=refresh_token&client_id={cid}&refresh_token={wrong_client_rt}"),
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "refresh_token client mismatch",
    )
    .await;

    // 미지원 grant_type
    assert_oauth_token_error(
        &state,
        HeaderMap::new(),
        format!("grant_type=password&client_id={cid}"),
        StatusCode::BAD_REQUEST,
        "unsupported_grant_type",
        "authorization_code / refresh_token 만 지원합니다",
    )
    .await;
}

#[tokio::test]
async fn oauth_register_rejections_keep_status_and_error_payload() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    // 잘못된 JSON
    let (status, err) =
        resp_json(handle_oauth_register(State(state.clone()), "{".into()).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_client_metadata");
    assert_eq!(err["error_description"], "JSON 파싱 실패");

    // redirect_uris 비어 있음 / 비허용
    for body in [
        json!({"redirect_uris": []}).to_string(),
        json!({"redirect_uris": ["http://evil.example/cb"]}).to_string(),
    ] {
        let (status, err) =
            resp_json(handle_oauth_register(State(state.clone()), body).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"], "invalid_redirect_uri");
        assert_eq!(
            err["error_description"],
            "redirect_uris 는 https:// 또는 http://localhost|127.0.0.1 만 허용됩니다"
        );
    }

    // 미지원 token_endpoint_auth_method (문자열 및 비문자열)
    for bad_method in [
        json!("private_key_jwt"),
        json!(123),
        json!(true),
        json!([]),
        json!({}),
    ] {
        let (status, err) = resp_json(
            handle_oauth_register(
                State(state.clone()),
                json!({
                    "redirect_uris": ["https://client.example/cb"],
                    "token_endpoint_auth_method": bad_method
                })
                .to_string(),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bad_method={bad_method}");
        assert_eq!(
            err["error"], "invalid_client_metadata",
            "bad_method={bad_method}"
        );
        assert_eq!(
            err["error_description"],
            "token_endpoint_auth_method must be none, client_secret_post, or client_secret_basic",
            "bad_method={bad_method}"
        );
    }

    // DCR 속도 제한 429
    {
        let now = Instant::now();
        let mut q = state.dcr_timestamps.lock().await;
        for _ in 0..DCR_RATE_LIMIT {
            q.push_back(now);
        }
    }
    let (status, err) = resp_json(
        handle_oauth_register(
            State(state.clone()),
            json!({
                "redirect_uris": ["https://client.example/cb"],
                "token_endpoint_auth_method": "none"
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err["error"], "temporarily_unavailable");
    assert_eq!(
        err["error_description"],
        "DCR rate limit exceeded (max 10 per minute)"
    );
}

#[tokio::test]
async fn oauth_register_defaults_to_client_secret_basic() {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };

    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let redirect_uri = "https://client.example/cb";
    let encoded_redirect = "https%3A%2F%2Fclient.example%2Fcb";
    let verifier = "default-basic-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    for (case, reg_body) in [
        (
            "omitted",
            json!({
                "redirect_uris": [redirect_uri]
            })
            .to_string(),
        ),
        (
            "null",
            json!({
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": Value::Null
            })
            .to_string(),
        ),
    ] {
        let (status, reg) =
            resp_json(handle_oauth_register(State(state.clone()), reg_body).await).await;
        assert_eq!(status, StatusCode::CREATED, "case={case}: {reg}");
        assert_eq!(
            reg["token_endpoint_auth_method"], "client_secret_basic",
            "case={case}"
        );
        let cid = reg["client_id"].as_str().unwrap();
        let secret = reg["client_secret"].as_str().unwrap();
        assert!(!secret.is_empty(), "case={case}");

        // client_secret_post(form body client_secret) 는 거부(401)되어야 함
        let code_post = format!("code_post_{case}");
        insert_oauth_code_for_test(
            &state,
            &code_post,
            cid,
            redirect_uri,
            &challenge,
            now_unix() + 60,
        )
        .await;
        let post_body = format!(
            "grant_type=authorization_code&client_id={cid}&client_secret={secret}&code={code_post}&redirect_uri={encoded_redirect}&code_verifier={verifier}"
        );
        let (post_status, post_err) =
            resp_json(handle_oauth_token(State(state.clone()), HeaderMap::new(), post_body).await)
                .await;
        assert_eq!(
            post_status,
            StatusCode::UNAUTHORIZED,
            "case={case}: {post_err}"
        );
        assert_eq!(post_err["error"], "invalid_client", "case={case}");

        // HTTP Basic 인증으로는 토큰 교환 성공
        let code_basic = format!("code_basic_{case}");
        insert_oauth_code_for_test(
            &state,
            &code_basic,
            cid,
            redirect_uri,
            &challenge,
            now_unix() + 60,
        )
        .await;
        let mut headers = HeaderMap::new();
        let basic = STANDARD.encode(format!("{cid}:{secret}"));
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {basic}").parse().unwrap(),
        );
        let basic_body = format!(
            "grant_type=authorization_code&code={code_basic}&redirect_uri={encoded_redirect}&code_verifier={verifier}"
        );
        let (basic_status, tok) =
            resp_json(handle_oauth_token(State(state.clone()), headers, basic_body).await).await;
        assert_eq!(basic_status, StatusCode::OK, "case={case}: {tok}");
        assert!(tok["access_token"].as_str().is_some(), "case={case}");
        assert!(tok["refresh_token"].as_str().is_some(), "case={case}");
    }
}

#[test]
fn list_oauth_clients_detailed_is_readonly_and_sorted() {
    let dir = TempDir::new("mylord-oauth-detailed");
    let missing = dir.join("never-created/oauth-clients.json");
    assert!(list_oauth_clients_detailed(&missing).unwrap().is_empty());
    assert!(!dir.join("never-created").exists());

    let id_legacy = "nmcp_000000000000000000000003";
    let id_inactive = "nmcp_000000000000000000000001";
    let id_active = "nmcp_000000000000000000000002";
    let rt_hash = "a".repeat(64);
    let store = dir.join("oauth-clients.json");
    let raw = json!({
        "version": 1,
        "clients": {
            id_legacy: {
                "redirect_uris": ["https://legacy.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": 0,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": false,
                "at_generation": 0
            },
            id_active: {
                "redirect_uris": ["https://a.example/cb", "http://127.0.0.1:4567/cb"],
                "secret_hash": vec![7u8; 32],
                "auth_method": "client_secret_post",
                "created_at": 200,
                "last_used_at": 500,
                "refresh_token_hashes": [rt_hash],
                "refresh_rotation_enabled": true,
                "at_generation": 1
            },
            id_inactive: {
                "redirect_uris": ["https://inactive.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 300,
                "last_used_at": 400,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            }
        }
    });
    std::fs::write(&store, serde_json::to_vec(&raw).unwrap()).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();

    let rows = list_oauth_clients_detailed(&store).unwrap();
    assert_eq!(
        rows,
        vec![
            OAuthClientSummary {
                id: id_inactive.to_string(),
                auth_method: "none".to_string(),
                redirect_uri_count: 1,
                active: false,
                last_used_at: 400,
            },
            OAuthClientSummary {
                id: id_active.to_string(),
                auth_method: "client_secret_post".to_string(),
                redirect_uri_count: 2,
                active: true,
                last_used_at: 500,
            },
            OAuthClientSummary {
                id: id_legacy.to_string(),
                auth_method: "none".to_string(),
                redirect_uri_count: 1,
                active: true,
                last_used_at: 0,
            },
        ]
    );
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[test]
fn remove_oauth_clients_validates_dedups_and_is_atomic() {
    let dir = TempDir::new("mylord-oauth-remove");
    let id1 = "nmcp_000000000000000000000001";
    let id2 = "nmcp_000000000000000000000002";
    let id3 = "nmcp_000000000000000000000003";
    let id_missing = "nmcp_0000000000000000000000ff";

    // 빈 목록 오류
    let missing_store = dir.join("never-created/oauth-clients.json");
    assert!(remove_oauth_clients(&missing_store, &[]).is_err());
    assert!(!dir.join("never-created").exists());

    // 없는 저장소 + 없는 ID → 디렉터리/파일 생성 금지
    let err = remove_oauth_clients(&missing_store, &[id_missing.to_string()]).unwrap_err();
    assert!(err.to_string().contains(id_missing));
    assert!(!dir.join("never-created").exists());

    // 잘못된 ID 형식 오류 (저장소 손대지 않음)
    let store = dir.join("oauth-clients.json");
    let raw = json!({
        "version": 1,
        "clients": {
            id1: {
                "redirect_uris": ["https://one.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": 100,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            },
            id2: {
                "redirect_uris": ["https://two.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": 100,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            },
            id3: {
                "redirect_uris": ["https://three.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": 100,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            }
        }
    });
    let original_bytes = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&store, &original_bytes).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();

    assert!(remove_oauth_clients(&store, &["bad_id".to_string()]).is_err());
    assert!(remove_oauth_clients(&store, &[id1.to_string(), "nmcp_short".to_string()]).is_err());
    assert_eq!(std::fs::read(&store).unwrap(), original_bytes);
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // 일부 누락 시 원자적 실패(기존 파일·권한 그대로)
    let err = remove_oauth_clients(&store, &[id1.to_string(), id_missing.to_string()]).unwrap_err();
    assert!(err.to_string().contains(id_missing));
    assert_eq!(std::fs::read(&store).unwrap(), original_bytes);
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // 단일 삭제
    let removed = remove_oauth_clients(&store, &[id2.to_string()]).unwrap();
    assert_eq!(removed, vec![id2.to_string()]);
    assert_eq!(
        list_oauth_clients(&store)
            .unwrap()
            .into_iter()
            .map(|(id, _, _)| id)
            .collect::<Vec<_>>(),
        vec![id1.to_string(), id3.to_string()]
    );

    // 다중 삭제 + 중복 제거(최초 등장 순서 유지)
    let removed =
        remove_oauth_clients(&store, &[id3.to_string(), id1.to_string(), id3.to_string()]).unwrap();
    assert_eq!(removed, vec![id3.to_string(), id1.to_string()]);
    assert!(list_oauth_clients(&store).unwrap().is_empty());

    // 손상된 JSON fail-closed
    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, "{not-json").unwrap();
    assert!(remove_oauth_clients(&corrupt, &[id1.to_string()]).is_err());
    assert_eq!(std::fs::read_to_string(&corrupt).unwrap(), "{not-json");
}

#[test]
fn prune_oauth_clients_at_handles_reasons_readonly_and_edge_cases() {
    let dir = TempDir::new("mylord-oauth-prune");
    let missing = dir.join("never-created/oauth-clients.json");

    // ttl == Some(0) 오류
    assert!(prune_oauth_clients_at(&missing, Some(0), false, 1_000).is_err());
    assert!(prune_oauth_clients_at(&missing, Some(0), true, 1_000).is_err());
    assert!(!dir.join("never-created").exists());

    // 없는 저장소 dry_run=true / dry_run=false(0건) 모두 디렉터리 생성 금지
    assert!(
        prune_oauth_clients_at(&missing, Some(60), true, 1_000)
            .unwrap()
            .is_empty()
    );
    assert!(
        prune_oauth_clients_at(&missing, Some(60), false, 1_000)
            .unwrap()
            .is_empty()
    );
    assert!(!dir.join("never-created").exists());

    // 손상된 JSON fail-closed
    let corrupt = dir.join("corrupt.json");
    std::fs::write(&corrupt, "{bad").unwrap();
    assert!(prune_oauth_clients_at(&corrupt, Some(60), true, 1_000).is_err());
    assert!(prune_oauth_clients_at(&corrupt, Some(60), false, 1_000).is_err());

    let rt_hash = "b".repeat(64);
    let id_inactive = "nmcp_000000000000000000000004";
    let id_expired = "nmcp_000000000000000000000002";
    let id_boundary = "nmcp_000000000000000000000003";
    let id_legacy = "nmcp_000000000000000000000001";
    let now = 1_000_000u64;
    let ttl = 3_600u64;

    let store = dir.join("oauth-clients.json");
    let raw = json!({
        "version": 1,
        "clients": {
            id_inactive: {
                "redirect_uris": ["https://inactive.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": now,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            },
            id_expired: {
                "redirect_uris": ["https://expired.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": now - ttl - 1,
                "refresh_token_hashes": [rt_hash],
                "refresh_rotation_enabled": true,
                "at_generation": 1
            },
            id_boundary: {
                "redirect_uris": ["https://active.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": now - ttl,
                "refresh_token_hashes": [rt_hash],
                "refresh_rotation_enabled": true,
                "at_generation": 1
            },
            id_legacy: {
                "redirect_uris": ["https://legacy.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 100,
                "last_used_at": 0,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": false,
                "at_generation": 0
            }
        }
    });
    let original_bytes = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&store, &original_bytes).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();

    // dry_run=true: 대상만 오름차순 반환, 파일·권한 변경 없음
    let planned = prune_oauth_clients_at(&store, Some(ttl), true, now).unwrap();
    assert_eq!(
        planned,
        vec![
            PrunedClient {
                id: id_expired.to_string(),
                reason: PruneReason::IdleExpired,
            },
            PrunedClient {
                id: id_inactive.to_string(),
                reason: PruneReason::Inactive,
            },
        ]
    );
    assert_eq!(planned[0].reason.as_str(), "idle-expired");
    assert_eq!(planned[1].reason.as_str(), "inactive");
    assert_eq!(std::fs::read(&store).unwrap(), original_bytes);
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // 실제 prune 실행
    let pruned = prune_oauth_clients_at(&store, Some(ttl), false, now).unwrap();
    assert_eq!(pruned, planned);
    assert_eq!(
        list_oauth_clients(&store)
            .unwrap()
            .into_iter()
            .map(|(id, _, _)| id)
            .collect::<Vec<_>>(),
        vec![id_legacy.to_string(), id_boundary.to_string()]
    );

    // 0건 prune(dry_run=false): 권한 변경 없음
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o644)).unwrap();
    let noop = prune_oauth_clients_at(&store, Some(ttl), false, now).unwrap();
    assert!(noop.is_empty());
    assert_eq!(
        std::fs::metadata(&store).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // 기본 TTL 경계: 정확히 OAUTH_CLIENT_IDLE_TTL_SECS 경과는 유지, +1초는 만료
    let default_store = dir.join("default-ttl.json");
    let default_raw = json!({
        "version": 1,
        "clients": {
            id_boundary: {
                "redirect_uris": ["https://ok.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 1,
                "last_used_at": 10,
                "refresh_token_hashes": [rt_hash],
                "refresh_rotation_enabled": true,
                "at_generation": 0
            },
            id_legacy: {
                "redirect_uris": ["https://legacy.example/cb"],
                "secret_hash": null,
                "auth_method": "none",
                "created_at": 1,
                "last_used_at": 0,
                "refresh_token_hashes": [],
                "refresh_rotation_enabled": false,
                "at_generation": 0
            }
        }
    });
    std::fs::write(&default_store, serde_json::to_vec(&default_raw).unwrap()).unwrap();
    assert!(
        prune_oauth_clients_at(&default_store, None, true, 10 + OAUTH_CLIENT_IDLE_TTL_SECS)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        prune_oauth_clients_at(
            &default_store,
            None,
            true,
            10 + OAUTH_CLIENT_IDLE_TTL_SECS + 1
        )
        .unwrap(),
        vec![PrunedClient {
            id: id_boundary.to_string(),
            reason: PruneReason::IdleExpired,
        }]
    );
}

#[tokio::test]
async fn dcr_enforces_redirect_uri_count_and_length_limits() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    // 17개 redirect_uris -> 400 거부
    let too_many: Vec<String> = (0..17)
        .map(|i| format!("https://client.example/cb/{i}"))
        .collect();
    let (status, err) = resp_json(
        handle_oauth_register(
            State(state.clone()),
            json!({ "redirect_uris": too_many }).to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_redirect_uri");

    // 2048바이트 초과 단일 redirect_uri -> 400 거부
    let huge_uri = format!("https://client.example/{}", "a".repeat(2050));
    let (status2, err2) = resp_json(
        handle_oauth_register(
            State(state),
            json!({ "redirect_uris": [huge_uri] }).to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(status2, StatusCode::BAD_REQUEST);
    assert_eq!(err2["error"], "invalid_redirect_uri");
}

#[tokio::test]
async fn mcp_post_rejects_oversized_jsonrpc_batch() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        "Bearer test-master-token-with-32-bytes".parse().unwrap(),
    );
    let batch: Vec<Value> = (0..65)
        .map(|i| json!({ "jsonrpc": "2.0", "id": i, "method": "ping" }))
        .collect();
    let (status, body) = resp_json(
        handle_mcp_post(
            State(state),
            headers,
            axum::extract::Query(HashMap::new()),
            serde_json::to_string(&batch).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], -32600);
}

#[test]
fn is_valid_http_host_rejects_malformed_headers() {
    assert!(super::is_valid_http_host("127.0.0.1:8080"));
    assert!(super::is_valid_http_host("example.ts.net"));
    assert!(super::is_valid_http_host("[::1]:8080"));
    assert!(!super::is_valid_http_host(""));
    assert!(!super::is_valid_http_host("evil.com\" realm=\"x"));
    assert!(!super::is_valid_http_host("user@evil.com"));
    assert!(!super::is_valid_http_host("evil.com/path"));
    assert!(!super::is_valid_http_host("evil.com:notaport"));
}

async fn send_raw_http(state: Arc<ServerShared>, raw_req: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stream, raw_req.as_bytes())
        .await
        .unwrap();
    let mut raw_resp = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut raw_resp)
        .await
        .unwrap();
    srv.abort();
    raw_resp
}

#[tokio::test]
async fn origin_header_absent_passes_even_when_enforced() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        enforce_origin: true,
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = send_raw_http(state, &req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
}

#[tokio::test]
async fn enforced_origin_rejects_unlisted_and_null_with_403() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        enforce_origin: true,
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let opt_evil = "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n";
    let resp_opt = send_raw_http(state.clone(), opt_evil).await;
    assert!(resp_opt.starts_with("HTTP/1.1 403 Forbidden"), "{resp_opt}");

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let post_null = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: null\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp_post = send_raw_http(state, &post_null).await;
    assert!(
        resp_post.starts_with("HTTP/1.1 403 Forbidden"),
        "{resp_post}"
    );
}

#[tokio::test]
async fn oauth_authorize_post_allows_null_origin_but_rejects_unlisted_origin() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        enforce_origin: true,
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    state.set_public_base("https://demo.ts.net");

    let reg_body = json!({
        "client_name": "null-origin-test",
        "redirect_uris": ["https://client.example/cb"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (reg_status, reg_json) =
        resp_json(handle_oauth_register(State(state.clone()), reg_body).await).await;
    assert_eq!(reg_status, StatusCode::CREATED);
    let cid = reg_json["client_id"].as_str().unwrap();

    let challenge = "A".repeat(43);
    let form_body = format!(
        "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&response_type=code&state=st-null&code_challenge={challenge}&code_challenge_method=S256&token={token}"
    );
    let post_null = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: null\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
        form_body.len()
    );
    let resp_null = send_raw_http(state.clone(), &post_null).await;
    assert!(
        resp_null.starts_with("HTTP/1.1 302 Found"),
        "POST /oauth/authorize with Origin: null must complete 302 redirect: {resp_null}"
    );
    let lower_null = resp_null.to_ascii_lowercase();
    assert!(
        lower_null.contains("location: https://client.example/cb?code=")
            && lower_null.contains("&state=st-null&iss=https%3a%2f%2fdemo.ts.net"),
        "expected OAuth redirect location with code, state, and iss: {resp_null}"
    );
    assert!(
        !lower_null.contains("access-control-allow-origin: null"),
        "must never reflect null in ACAO: {resp_null}"
    );

    let post_evil = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
        form_body.len()
    );
    let resp_evil = send_raw_http(state, &post_evil).await;
    assert!(
        resp_evil.starts_with("HTTP/1.1 403 Forbidden"),
        "explicit unlisted Origin must still be rejected: {resp_evil}"
    );
}

#[tokio::test]
async fn allowed_origin_returns_reflected_acao_and_vary_origin() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        allowed_origins: vec!["https://chatgpt.com".into()],
        enforce_origin: true,
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    let req = "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://chatgpt.com\r\nConnection: close\r\n\r\n";
    let resp = send_raw_http(state, req).await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    let lower = resp.to_ascii_lowercase();
    assert!(
        lower.contains("access-control-allow-origin: https://chatgpt.com"),
        "{resp}"
    );
    assert!(lower.contains("vary: origin"), "{resp}");
    assert!(
        lower.contains("mcp-method") && lower.contains("mcp-name"),
        "{resp}"
    );
}

#[tokio::test]
async fn well_known_auth_advertises_iss_parameter_support() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: "test-master-token-with-32-bytes".into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    state.set_public_base("https://demo.ts.net");
    let resp = axum::response::IntoResponse::into_response(
        super::oauth::handle_well_known_auth(State(state), HeaderMap::new()).await,
    );
    let (status, body) = resp_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["issuer"], "https://demo.ts.net");
    assert_eq!(body["authorization_response_iss_parameter_supported"], true);
}

#[tokio::test]
async fn authorize_post_redirect_includes_iss_before_fragment() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    state.set_public_base("https://demo.ts.net");

    let reg_body = json!({
        "client_name": "iss-test",
        "redirect_uris": ["https://client.example/cb#frag"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();
    let (reg_status, reg_json) =
        resp_json(handle_oauth_register(State(state.clone()), reg_body).await).await;
    assert_eq!(reg_status, StatusCode::CREATED);
    let cid = reg_json["client_id"].as_str().unwrap();

    let challenge = "A".repeat(43);
    let body = format!(
        "client_id={cid}&redirect_uri=https%3A%2F%2Fclient.example%2Fcb%23frag&response_type=code&state=st1&code_challenge={challenge}&code_challenge_method=S256&token={token}"
    );
    let resp = handle_authorize_post(State(state), HeaderMap::new(), body).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    let loc = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(
        loc.contains("&state=st1&iss=https%3A%2F%2Fdemo.ts.net#frag"),
        "{loc}"
    );
}

#[tokio::test]
async fn check_auth_kind_distinguishes_all_auth_methods() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let empty_q = HashMap::new();

    let mut h_bearer = HeaderMap::new();
    h_bearer.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        state.check_auth_kind(&h_bearer, &empty_q).await,
        super::AuthKind::Bearer
    );

    let mut h_bare = HeaderMap::new();
    h_bare.insert(header::AUTHORIZATION, token.parse().unwrap());
    assert_eq!(
        state.check_auth_kind(&h_bare, &empty_q).await,
        super::AuthKind::BareAuth
    );

    let mut h_key = HeaderMap::new();
    h_key.insert("x-api-key", token.parse().unwrap());
    assert_eq!(
        state.check_auth_kind(&h_key, &empty_q).await,
        super::AuthKind::XApiKey
    );

    let mut q_tok = HashMap::new();
    q_tok.insert("token".into(), token.into());
    assert_eq!(
        state.check_auth_kind(&HeaderMap::new(), &q_tok).await,
        super::AuthKind::QueryToken
    );

    assert_eq!(
        state.check_auth_kind(&HeaderMap::new(), &empty_q).await,
        super::AuthKind::None
    );
}

#[test]
fn format_mcp_observe_log_summarizes_accept_and_truncates_user_agent() {
    let mut headers = HeaderMap::new();
    headers.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    headers.insert("mcp-method", "server/discover".parse().unwrap());
    headers.insert(header::ORIGIN, "https://chatgpt.com".parse().unwrap());
    headers.insert(
        header::ACCEPT,
        "application/json, text/event-stream;q=0.9".parse().unwrap(),
    );
    headers.insert(
        header::USER_AGENT,
        "ChatGPT-MCP-Client/1.2.3 (Linux; very-long-extra-info-tail)"
            .parse()
            .unwrap(),
    );
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28"
            }
        }
    });
    let line = super::mcp::format_mcp_observe_log(
        "server/discover",
        super::AuthKind::Bearer,
        &headers,
        &req,
    );
    assert!(line.contains("auth=bearer"), "{line}");
    assert!(line.contains("hdr_ver=2026-07-28"), "{line}");
    assert!(line.contains("meta_ver=2026-07-28"), "{line}");
    assert!(line.contains("origin=https://chatgpt.com"), "{line}");
    assert!(line.contains("accept=json+sse"), "{line}");
    assert!(
        line.contains("ua=ChatGPT-MCP-Client/1.2.3 (Linux;…"),
        "{line}"
    );
    assert!(line.contains("mcp_hdr=method"), "{line}");

    let empty_line = super::mcp::format_mcp_observe_log(
        "tools/list",
        super::AuthKind::XApiKey,
        &HeaderMap::new(),
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    assert!(
        empty_line.contains("accept=-, ua=-, mcp_hdr=-"),
        "{empty_line}"
    );
}

#[test]
fn normalize_origin_and_extract_origin_from_url_handle_default_ports_and_paths() {
    assert_eq!(
        super::normalize_origin("HTTPS://Example.COM:443").as_deref(),
        Some("https://example.com")
    );
    assert_eq!(
        super::normalize_origin("http://Example.com:80").as_deref(),
        Some("http://example.com")
    );
    assert_eq!(
        super::normalize_origin("https://example.com:8443").as_deref(),
        Some("https://example.com:8443")
    );
    assert_eq!(
        super::normalize_origin("https://[::1]:443").as_deref(),
        Some("https://[::1]")
    );
    assert_eq!(
        super::normalize_origin("http://[::1]:80").as_deref(),
        Some("http://[::1]")
    );
    assert_eq!(
        super::normalize_origin("http://[::1]:8080").as_deref(),
        Some("http://[::1]:8080")
    );
    assert_eq!(super::normalize_origin("null"), None);
    assert_eq!(super::normalize_origin("https://evil.com/path"), None);
    assert_eq!(super::normalize_origin("https://user@evil.com"), None);

    assert_eq!(
        super::extract_origin_from_url("https://demo.ts.net:443/subpath/mcp?a=1#h").as_deref(),
        Some("https://demo.ts.net")
    );
    assert_eq!(
        super::extract_origin_from_url("http://example.local:80/mcp").as_deref(),
        Some("http://example.local")
    );
    assert_eq!(
        super::extract_origin_from_url("https://demo.ts.net:8443/mcp").as_deref(),
        Some("https://demo.ts.net:8443")
    );
    assert_eq!(
        super::extract_origin_from_url("https://user@demo.ts.net/mcp"),
        None
    );
}

#[tokio::test]
async fn same_origin_trusts_only_configured_base_rejects_rebinding_and_multi_origin() {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        ..Config::default()
    };
    assert!(cfg.enforce_origin);
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());

    // public_base 및 public_url 미설정 시 Host == Origin (DNS 리바인딩)도 403 + Vary: Origin 으로 차단한다.
    let auth_body = "client_id=unknown&redirect_uri=https%3A%2F%2Fclient.example%2Fcb";
    for (host, origin) in [
        ("evil.example", "http://evil.example"),
        ("demo.ts.net", "https://demo.ts.net"),
    ] {
        let rebind_req = format!(
            "POST /oauth/authorize HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{auth_body}",
            auth_body.len()
        );
        let rebind_resp = send_raw_http(state.clone(), &rebind_req).await;
        assert!(
            rebind_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected DNS rebinding origin check rejection for {host}/{origin}, got: {rebind_resp}"
        );
        assert!(
            rebind_resp.to_ascii_lowercase().contains("vary: origin"),
            "{rebind_resp}"
        );
    }

    // 확정된 public_base (경로/기본 포트 포함) 설정 시 동일 출처는 허용되고 ACAO 반사 + Vary: Origin 을 반환한다.
    state.set_public_base("https://demo.ts.net:443/subpath/mcp");
    let same_origin_req = format!(
        "POST /oauth/authorize HTTP/1.1\r\nHost: demo.ts.net\r\nOrigin: https://demo.ts.net\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{auth_body}",
        auth_body.len()
    );
    let same_resp = send_raw_http(state.clone(), &same_origin_req).await;
    assert!(
        !same_resp.starts_with("HTTP/1.1 403"),
        "expected configured public_base origin to pass, got: {same_resp}"
    );
    let same_lower = same_resp.to_ascii_lowercase();
    assert!(
        same_lower.contains("access-control-allow-origin: https://demo.ts.net"),
        "{same_resp}"
    );
    assert!(same_lower.contains("vary: origin"), "{same_resp}");

    let same_opt = "OPTIONS /mcp HTTP/1.1\r\nHost: demo.ts.net\r\nOrigin: https://demo.ts.net\r\nConnection: close\r\n\r\n";
    let same_opt_resp = send_raw_http(state.clone(), same_opt).await;
    assert!(
        same_opt_resp.starts_with("HTTP/1.1 200 OK"),
        "{same_opt_resp}"
    );
    let same_opt_lower = same_opt_resp.to_ascii_lowercase();
    assert!(
        same_opt_lower.contains("access-control-allow-origin: https://demo.ts.net"),
        "{same_opt_resp}"
    );
    assert!(same_opt_lower.contains("vary: origin"), "{same_opt_resp}");

    // 다중 Origin 헤더 (허용+악성, 허용+허용 중복)는 모두 403 + Vary: Origin 으로 차단한다.
    for dup_headers in [
        "Origin: https://demo.ts.net\r\nOrigin: https://evil.example",
        "Origin: https://demo.ts.net\r\nOrigin: https://demo.ts.net",
    ] {
        let dup_req = format!(
            "OPTIONS /mcp HTTP/1.1\r\nHost: demo.ts.net\r\n{dup_headers}\r\nConnection: close\r\n\r\n"
        );
        let dup_resp = send_raw_http(state.clone(), &dup_req).await;
        assert!(
            dup_resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected multi-Origin rejection for {dup_headers:?}, got: {dup_resp}"
        );
        assert!(
            dup_resp.to_ascii_lowercase().contains("vary: origin"),
            "{dup_resp}"
        );
    }

    // 미등록 교차 출처는 403 + Vary: Origin
    let evil_req = "OPTIONS /mcp HTTP/1.1\r\nHost: demo.ts.net\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n";
    let evil_resp = send_raw_http(state.clone(), evil_req).await;
    assert!(
        evil_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "{evil_resp}"
    );
    assert!(
        evil_resp.to_ascii_lowercase().contains("vary: origin"),
        "{evil_resp}"
    );

    // Origin 없는 와일드카드(*) 분기에도 Vary: Origin 존재
    let no_origin_req = "OPTIONS /mcp HTTP/1.1\r\nHost: demo.ts.net\r\nConnection: close\r\n\r\n";
    let no_origin_resp = send_raw_http(state.clone(), no_origin_req).await;
    assert!(
        no_origin_resp.starts_with("HTTP/1.1 200 OK"),
        "{no_origin_resp}"
    );
    let no_origin_lower = no_origin_resp.to_ascii_lowercase();
    assert!(
        no_origin_lower.contains("access-control-allow-origin: *"),
        "{no_origin_resp}"
    );
    assert!(no_origin_lower.contains("vary: origin"), "{no_origin_resp}");

    // public_base 에 경로(/subpath/mcp)가 있고 Origin 에 기본 포트(:443)가 있어도 허용
    state.set_public_base("https://proxy.example/subpath/mcp");
    assert!(state.is_origin_allowed("https://proxy.example:443"));
    assert!(!state.is_origin_allowed("https://other.example"));

    // public_base 미설정 상태에서 cfg.public_url 도 신뢰 가능한 자기 출처로 인정한다.
    let (root2, paths2) = temp_paths();
    let cfg_pub = Config {
        workspace: root2.to_string_lossy().into_owned(),
        auth_token: token.into(),
        public_url: "https://cfg-origin.example:443/subpath".into(),
        ..Config::default()
    };
    let pub_state = ServerShared::new(cfg_pub, &paths2).unwrap();
    assert!(pub_state.is_origin_allowed("https://cfg-origin.example"));
    assert!(!pub_state.is_origin_allowed("https://evil.example"));

    // append_vary_origin 은 기존 Vary 값을 덮어쓰지 않고 Origin 을 중복 없이 추가한다
    let mut vary_headers = HeaderMap::new();
    vary_headers.insert(header::VARY, "Accept-Encoding".parse().unwrap());
    super::append_vary_origin(&mut vary_headers);
    super::append_vary_origin(&mut vary_headers);
    assert_eq!(
        vary_headers.get(header::VARY).and_then(|v| v.to_str().ok()),
        Some("Accept-Encoding, Origin")
    );
}

#[test]
fn merge_exposed_tools_keeps_builtin_order_and_sorts_bridge_tools() {
    let builtin = vec![
        json!({ "name": "view_file" }),
        json!({ "name": "write_to_file" }),
        json!({ "name": "list_files" }),
    ];
    let bridge = vec![
        json!({ "name": "z_tool" }),
        json!({ "name": "view_file", "from": "bridge_dup" }),
        json!({ "name": "a_tool" }),
        json!({ "name": "m_disabled" }),
    ];
    let disabled: std::collections::HashSet<String> = ["write_to_file", "m_disabled"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let merged = super::merge_exposed_tools(builtin, bridge, &disabled);
    let names: Vec<&str> = merged.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, vec!["view_file", "list_files", "a_tool", "z_tool"]);
    assert!(merged[0].get("from").is_none());
}

fn modern_headers(token: &str, method: &str, version: &str, mcp_name: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    h.insert("mcp-protocol-version", version.parse().unwrap());
    h.insert("mcp-method", method.parse().unwrap());
    if let Some(name) = mcp_name {
        h.insert("mcp-name", name.parse().unwrap());
    }
    h
}

fn modern_meta(version: &str) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

fn test_server(modern_protocol: bool) -> (Arc<ServerShared>, &'static str, TempDir) {
    let (root, paths) = temp_paths();
    let token = "test-master-token-with-32-bytes";
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: token.into(),
        modern_protocol,
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    (state, token, root)
}

#[tokio::test]
async fn jsonrpc_envelopes_agree_across_modern_legacy_batch_and_sse() {
    let (st, token, _root) = test_server(true);
    let legacy = modern_headers(token, "ping", "2025-03-26", None);
    let modern = modern_headers(token, "ping", "2026-07-28", None);
    let invalid = [
        json!({}),
        json!({"method":"ping","id":1}),
        json!({"jsonrpc":"1.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","method":"ping","id":null}),
        json!({"jsonrpc":"2.0","method":"ping","id":{}}),
        json!({"jsonrpc":"2.0","method":"ping","id":1.5}),
        json!({"jsonrpc":"2.0","method":true}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized","params":false}),
        json!({"jsonrpc":"2.0","method":"ping","id":1,"result":{}}),
    ];
    for headers in [&legacy, &modern] {
        for item in &invalid {
            let (status, res) = resp_json(
                handle_mcp_post(
                    State(st.clone()),
                    headers.clone(),
                    axum::extract::Query(HashMap::new()),
                    item.to_string(),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{item}");
            assert_eq!(res["error"]["code"], -32600, "{item}");
            assert_eq!(res.get("id"), Some(&Value::Null));
        }
    }
    let mut batch = invalid.to_vec();
    batch.push(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    batch.push(json!({"jsonrpc":"2.0","id":"ack","result":{}}));
    batch.push(json!({"jsonrpc":"2.0","id":"ok","method":"ping"}));
    let body = Value::Array(batch).to_string();
    let (s, res) = resp_json(
        handle_mcp_post(
            State(st.clone()),
            legacy.clone(),
            axum::extract::Query(HashMap::new()),
            body.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let responses = res.as_array().unwrap();
    assert_eq!(responses.len(), invalid.len() + 1);
    assert!(
        responses[..invalid.len()]
            .iter()
            .all(|r| r["error"]["code"] == -32600 && r.get("id") == Some(&Value::Null))
    );
    assert_eq!(responses.last().unwrap()["id"], "ok");

    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    st.sse_clients.lock().await.insert("fixture".into(), tx);
    let q = HashMap::from([("session_id".into(), "fixture".into())]);
    let ack = super::sse::handle_messages(State(st), legacy, axum::extract::Query(q), body).await;
    assert_eq!(ack.status(), StatusCode::ACCEPTED);
    for expected in responses {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .as_ref(),
            Some(expected)
        );
    }
}

#[tokio::test]
async fn modern_discover_tools_list_and_tools_call_contract() {
    let (state, token, root) = test_server(true);
    state.set_public_base("https://demo.ts.net");
    std::fs::write(root.join("hello.txt"), "hello\n").unwrap();

    // server/discover: 요청에 Mcp-Session-Id 를 보내도 응답에 echo 하지 않는다.
    let mut disc_h = modern_headers(token, "server/discover", "2026-07-28", None);
    disc_h.insert("mcp-session-id", "stale-session".parse().unwrap());
    let disc_resp = handle_mcp_post(
        State(state.clone()),
        disc_h,
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": { "_meta": modern_meta("2026-07-28") }
        })
        .to_string(),
    )
    .await;
    assert!(disc_resp.headers().get("mcp-session-id").is_none());
    let (status, disc) = resp_json(disc_resp).await;
    assert_eq!(status, StatusCode::OK);
    let r = &disc["result"];
    assert_eq!(r["resultType"], "complete");
    assert_eq!(r["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(
        r["capabilities"],
        json!({ "tools": { "listChanged": false } })
    );
    assert!(r["capabilities"].get("resources").is_none());
    assert_eq!(r["ttlMs"], 300_000);
    assert_eq!(r["cacheScope"], "private");
    let si = &r["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(si["name"], "mylord-mcp");
    assert_eq!(si["version"], crate::tools::SERVER_VERSION);
    assert_eq!(si["icons"][0]["src"], "https://demo.ts.net/icon.png");

    // discover 없이 직접 Modern tools/list
    let list_resp = handle_mcp_post(
        State(state.clone()),
        modern_headers(token, "tools/list", "2026-07-28", None),
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": { "_meta": modern_meta("2026-07-28") }
        })
        .to_string(),
    )
    .await;
    assert!(list_resp.headers().get("mcp-session-id").is_none());
    let (status, list_json) = resp_json(list_resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_json["result"]["resultType"], "complete");
    assert_eq!(list_json["result"]["ttlMs"], 300_000);
    assert_eq!(list_json["result"]["cacheScope"], "private");
    assert_eq!(list_json["result"]["tools"].as_array().unwrap().len(), 12);

    // 직접 Modern tools/call (평문 Mcp-Name)
    let call_resp = handle_mcp_post(
        State(state.clone()),
        modern_headers(token, "tools/call", "2026-07-28", Some("view_file")),
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "view_file",
                "arguments": { "file_path": "hello.txt" },
                "_meta": modern_meta("2026-07-28")
            }
        })
        .to_string(),
    )
    .await;
    assert!(call_resp.headers().get("mcp-session-id").is_none());
    let (status, call_json) = resp_json(call_resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(call_json["result"]["resultType"], "complete");
    assert!(call_json["result"].get("ttlMs").is_none());
    assert!(call_json["result"].get("cacheScope").is_none());
    assert!(
        call_json["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello")
    );

    // isError: true 도구 결과에도 resultType: "complete" 포함 + 비ASCII Base64 Mcp-Name 검증
    let err_call_resp = handle_mcp_post(
        State(state),
        modern_headers(
            token,
            "tools/call",
            "2026-07-28",
            Some("=?base64?7ZWc6riA64+E6rWs?="),
        ),
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "한글도구",
                "arguments": {},
                "_meta": modern_meta("2026-07-28")
            }
        })
        .to_string(),
    )
    .await;
    let (status, err_call_json) = resp_json(err_call_resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(err_call_json["result"]["isError"], true);
    assert_eq!(err_call_json["result"]["resultType"], "complete");
    assert!(err_call_json["result"].get("ttlMs").is_none());
}

#[test]
fn decode_mcp_name_header_supports_plain_and_base64_sentinel() {
    assert_eq!(
        super::mcp::decode_mcp_name_header("view_file"),
        Ok("view_file".to_string())
    );
    assert_eq!(
        super::mcp::decode_mcp_name_header("=?base64?dmlld19maWxl?="),
        Ok("view_file".to_string())
    );
    assert_eq!(
        super::mcp::decode_mcp_name_header("=?base64?7ZWc6riA64+E6rWs?="),
        Ok("한글도구".to_string())
    );
    assert!(super::mcp::decode_mcp_name_header("=?base64?dmlld19maWxl").is_err());
    assert!(super::mcp::decode_mcp_name_header("=?base64?not-valid!!?=").is_err());
    assert!(super::mcp::decode_mcp_name_header("=?base64?/w==?=").is_err());
}

#[tokio::test]
async fn modern_validation_errors_status_codes_and_notifications() {
    let (state, token, _root) = test_server(true);

    // MCP-Protocol-Version 누락 -> 400 / -32020
    let mut h_no_ver = HeaderMap::new();
    h_no_ver.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    h_no_ver.insert("mcp-method", "server/discover".parse().unwrap());
    let (st1, b1) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            h_no_ver,
            axum::extract::Query(HashMap::new()),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": { "_meta": modern_meta("2026-07-28") }
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st1, StatusCode::BAD_REQUEST);
    assert_eq!(b1["error"]["code"], -32020);

    // Mcp-Method 불일치 -> 400 / -32020
    let (st2, b2) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(token, "tools/list", "2026-07-28", None),
            axum::extract::Query(HashMap::new()),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "server/discover",
                "params": { "_meta": modern_meta("2026-07-28") }
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st2, StatusCode::BAD_REQUEST);
    assert_eq!(b2["error"]["code"], -32020);

    // Mcp-Name 누락 / 불일치 / 잘못된 Base64 -> 400 / -32020
    for bad_name in [None, Some("other_tool"), Some("=?base64?bad!!?=")] {
        let (st, b) = resp_json(
            handle_mcp_post(
                State(state.clone()),
                modern_headers(token, "tools/call", "2026-07-28", bad_name),
                axum::extract::Query(HashMap::new()),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "view_file",
                        "arguments": {},
                        "_meta": modern_meta("2026-07-28")
                    }
                })
                .to_string(),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(b["error"]["code"], -32020);
    }

    // Base64 인코딩된 정상 ASCII Mcp-Name 은 통과한다
    let (st_b64, b_b64) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(
                token,
                "tools/call",
                "2026-07-28",
                Some("=?base64?am9iX2xpc3Q=?="),
            ),
            axum::extract::Query(HashMap::new()),
            json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "job_list",
                    "arguments": {},
                    "_meta": modern_meta("2026-07-28")
                }
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st_b64, StatusCode::OK);
    assert_eq!(b_b64["result"]["resultType"], "complete");

    // 미지원 _meta.protocolVersion (헤더와 일치) -> 400 / -32022 + error.data
    let (st4, b4) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(token, "server/discover", "2027-01-01", None),
            axum::extract::Query(HashMap::new()),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "server/discover",
                "params": { "_meta": modern_meta("2027-01-01") }
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st4, StatusCode::BAD_REQUEST);
    assert_eq!(b4["error"]["code"], -32022);
    assert_eq!(b4["error"]["data"]["supported"], json!(["2026-07-28"]));
    assert_eq!(b4["error"]["data"]["requested"], "2027-01-01");

    // clientCapabilities 누락 -> 400 / -32602
    let (st5, b5) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(token, "server/discover", "2026-07-28", None),
            axum::extract::Query(HashMap::new()),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "server/discover",
                "params": { "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } }
            })
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st5, StatusCode::BAD_REQUEST);
    assert_eq!(b5["error"]["code"], -32602);

    // Modern 헤더만 있고 _meta 자체 누락 -> 400 / -32602
    let (st6, b6) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(token, "tools/list", "2026-07-28", None),
            axum::extract::Query(HashMap::new()),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" }).to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st6, StatusCode::BAD_REQUEST);
    assert_eq!(b6["error"]["code"], -32602);

    // 제거/미구현 메서드 (ping, initialize, resources/list) -> 404 / -32601
    for method in ["ping", "initialize", "resources/list"] {
        let (st, b) = resp_json(
            handle_mcp_post(
                State(state.clone()),
                modern_headers(token, method, "2026-07-28", None),
                axum::extract::Query(HashMap::new()),
                json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": method,
                    "params": { "_meta": modern_meta("2026-07-28") }
                })
                .to_string(),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "method={method}");
        assert_eq!(b["error"]["code"], -32601, "method={method}");
    }

    // Modern JSON 배열 Batch (2026-07-28, 2025-06-18, _meta 포함) -> 400 / -32600
    for ver in ["2026-07-28", "2025-06-18"] {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h.insert("mcp-protocol-version", ver.parse().unwrap());
        let (st, b) = resp_json(
            handle_mcp_post(
                State(state.clone()),
                h,
                axum::extract::Query(HashMap::new()),
                json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]).to_string(),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "ver={ver}");
        assert_eq!(b["error"]["code"], -32600, "ver={ver}");
    }
    let mut h_auth_only = HeaderMap::new();
    h_auth_only.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let (st_mb, b_mb) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            h_auth_only,
            axum::extract::Query(HashMap::new()),
            json!([{
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": { "_meta": modern_meta("2026-07-28") }
            }])
            .to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(st_mb, StatusCode::BAD_REQUEST);
    assert_eq!(b_mb["error"]["code"], -32600);

    // Modern 알림 (id 없음) -> 202 Accepted + 빈 본문 + Mcp-Session-Id 없음
    let notif_resp = handle_mcp_post(
        State(state.clone()),
        modern_headers(token, "notifications/cancelled", "2026-07-28", None),
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "_meta": modern_meta("2026-07-28") }
        })
        .to_string(),
    )
    .await;
    assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);
    assert!(notif_resp.headers().get("mcp-session-id").is_none());
    let notif_bytes = axum::body::to_bytes(notif_resp.into_body(), 1024)
        .await
        .unwrap();
    assert!(notif_bytes.is_empty());

    // 알림에서 MCP-Protocol-Version 헤더 누락 + _meta.protocolVersion 빈 문자열/비문자열/유효 문자열 회귀 차단
    for (meta_ver, expected_code) in [
        (json!(""), -32602),
        (json!(123), -32602),
        (json!("2026-07-28"), -32020),
    ] {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h.insert("mcp-method", "notifications/cancelled".parse().unwrap());
        let (st, b) = resp_json(
            handle_mcp_post(
                State(state.clone()),
                h,
                axum::extract::Query(HashMap::new()),
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": meta_ver,
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                })
                .to_string(),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "meta_ver={meta_ver}");
        assert_eq!(b["error"]["code"], expected_code, "meta_ver={meta_ver}");
    }
}

#[tokio::test]
async fn modern_auth_delete_legacy_compat_routing_and_kill_switch() {
    let (state, token, _root) = test_server(true);

    // Modern 비-Bearer 인증 거부 (QueryToken, BareAuth, XApiKey -> 401)
    let disc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": { "_meta": modern_meta("2026-07-28") }
    })
    .to_string();
    let mut h_bare = HeaderMap::new();
    h_bare.insert(header::AUTHORIZATION, token.parse().unwrap());
    h_bare.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    h_bare.insert("mcp-method", "server/discover".parse().unwrap());
    assert_eq!(
        handle_mcp_post(
            State(state.clone()),
            h_bare,
            axum::extract::Query(HashMap::new()),
            disc_body.clone(),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut h_key = HeaderMap::new();
    h_key.insert("x-api-key", token.parse().unwrap());
    h_key.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    h_key.insert("mcp-method", "server/discover".parse().unwrap());
    assert_eq!(
        handle_mcp_post(
            State(state.clone()),
            h_key,
            axum::extract::Query(HashMap::new()),
            disc_body.clone(),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut h_q = HeaderMap::new();
    h_q.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    h_q.insert("mcp-method", "server/discover".parse().unwrap());
    let mut q_tok = HashMap::new();
    q_tok.insert("token".to_string(), token.to_string());
    assert_eq!(
        handle_mcp_post(
            State(state.clone()),
            h_q,
            axum::extract::Query(q_tok),
            disc_body.clone(),
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // Modern DELETE /mcp -> 405 + Allow: POST, OPTIONS; Legacy도 동일
    let mut del_mod = HeaderMap::new();
    del_mod.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    del_mod.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    let del_mod_resp = handle_mcp_delete(
        State(state.clone()),
        del_mod,
        axum::extract::Query(HashMap::new()),
    )
    .await;
    assert_eq!(del_mod_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        del_mod_resp
            .headers()
            .get(header::ALLOW)
            .and_then(|v| v.to_str().ok()),
        Some("POST, OPTIONS")
    );
    let mut del_leg = HeaderMap::new();
    del_leg.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    del_leg.insert("mcp-protocol-version", "2025-11-25".parse().unwrap());
    assert_eq!(
        handle_mcp_delete(
            State(state.clone()),
            del_leg,
            axum::extract::Query(HashMap::new()),
        )
        .await
        .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );

    // Claude Legacy 패턴 1: MCP-Protocol-Version: 2025-11-25 + Mcp-Method: tools/list (_meta 없음)
    let (cl1_st, cl1_body) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            modern_headers(token, "tools/list", "2025-11-25", None),
            axum::extract::Query(HashMap::new()),
            json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list" }).to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(cl1_st, StatusCode::OK);
    assert!(cl1_body["result"].get("resultType").is_none());

    // Claude Legacy 패턴 2: 헤더 버전 없음 + Mcp-Method: initialize + params.protocolVersion: 2025-11-25
    let mut cl2_h = HeaderMap::new();
    cl2_h.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    cl2_h.insert("mcp-method", "initialize".parse().unwrap());
    let cl2_resp = handle_mcp_post(
        State(state.clone()),
        cl2_h,
        axum::extract::Query(HashMap::new()),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        })
        .to_string(),
    )
    .await;
    assert!(cl2_resp.headers().get("mcp-session-id").is_none());
    let (cl2_st, cl2_body) = resp_json(cl2_resp).await;
    assert_eq!(cl2_st, StatusCode::OK);
    assert!(
        cl2_body["result"]["capabilities"]
            .get("resources")
            .is_some()
    );

    // Gemini Legacy 패턴: MCP-Protocol-Version: 2025-11-25 단독 헤더
    let mut gem_h = HeaderMap::new();
    gem_h.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    gem_h.insert("mcp-protocol-version", "2025-11-25".parse().unwrap());
    let (gem_st, gem_body) = resp_json(
        handle_mcp_post(
            State(state.clone()),
            gem_h,
            axum::extract::Query(HashMap::new()),
            json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/list" }).to_string(),
        )
        .await,
    )
    .await;
    assert_eq!(gem_st, StatusCode::OK);
    assert!(gem_body["result"].get("resultType").is_none());

    // POST / 및 POST /sse 경로는 Modern 우회 불가 (Legacy 고정 -> 200 OK + -32601)
    for path in ["/", "/sse"] {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: server/discover\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{disc_body}",
            disc_body.len()
        );
        let resp = send_raw_http(state.clone(), &raw).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{path}: {resp}");
        assert!(resp.contains("-32601"), "{path}: {resp}");
    }

    // modern_protocol = false Kill Switch
    let (off_state, off_token, _off_root) = test_server(false);
    let (ks_st, ks_body) = resp_json(
        handle_mcp_post(
            State(off_state.clone()),
            modern_headers(off_token, "server/discover", "2026-07-28", None),
            axum::extract::Query(HashMap::new()),
            disc_body,
        )
        .await,
    )
    .await;
    assert_eq!(ks_st, StatusCode::OK);
    assert_eq!(ks_body["error"]["code"], -32601);

    let mut off_del = HeaderMap::new();
    off_del.insert(
        header::AUTHORIZATION,
        format!("Bearer {off_token}").parse().unwrap(),
    );
    off_del.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
    assert_eq!(
        handle_mcp_delete(
            State(off_state),
            off_del,
            axum::extract::Query(HashMap::new()),
        )
        .await
        .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

// 관찰된 클라이언트 헤더와 세션 흐름을 HTTP 처리기에 직접 전달한다. 실제 UI 승인은 별도 확인한다.
struct ReplayClient<'a> {
    state: &'a Arc<ServerShared>,
    ua: &'static str,
    modern: bool,
    id: u32,
}

impl<'a> ReplayClient<'a> {
    fn new(state: &'a Arc<ServerShared>, ua: &'static str, modern: bool) -> Self {
        Self {
            state,
            ua,
            modern,
            id: 0,
        }
    }

    async fn post(&mut self, method: &str, mut params: Value) -> Value {
        let token = &self.state.cfg.auth_token;
        let mut headers = if self.modern {
            params["_meta"] = modern_meta("2026-07-28");
            modern_headers(token, method, "2026-07-28", params["name"].as_str())
        } else {
            let mut h = HeaderMap::new();
            h.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            h.insert("mcp-protocol-version", "2025-11-25".parse().unwrap());
            h
        };
        headers.insert(header::USER_AGENT, self.ua.parse().unwrap());
        headers.insert(
            header::ACCEPT,
            "application/json, text/event-stream".parse().unwrap(),
        );
        self.id += 1;
        let request = json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params});
        let resp = handle_mcp_post(
            State(self.state.clone()),
            headers,
            axum::extract::Query(HashMap::new()),
            request.to_string(),
        )
        .await;
        assert!(resp.headers().get("mcp-session-id").is_none());
        let (status, body) = resp_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{} {method}", self.ua);
        assert_eq!(body["id"], self.id);
        assert!(body.get("error").is_none(), "{} {method} {body}", self.ua);
        let result = &body["result"];
        assert_eq!(
            result.get("resultType").and_then(Value::as_str),
            self.modern.then_some("complete")
        );
        result.clone()
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.post("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn start(&mut self) {
        if self.modern {
            let info = self.post("server/discover", json!({})).await;
            assert_eq!(info["supportedVersions"], json!(["2026-07-28"]));
        } else {
            let info = self
                .post(
                    "initialize",
                    json!({
                        "protocolVersion":"2025-11-25", "capabilities":{},
                        "clientInfo":{"name":self.ua,"version":"test"}
                    }),
                )
                .await;
            assert_eq!(info["protocolVersion"], "2025-11-25");
        }
    }
}

const NATIVE_REPLAY_CLIENTS: [(&str, bool); 3] = [
    ("openai-mcp/1.0.0", true),
    ("Claude-User", true),
    ("Google", false),
];

#[tokio::test]
async fn native_clients_list_and_call_tools() {
    for (ua, modern) in NATIVE_REPLAY_CLIENTS {
        let (root, paths) = temp_paths();
        std::fs::write(root.join("sample.rs"), "fn marker() -> u32 { 731 }\n").unwrap();
        let git = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(
            git.status.success(),
            "{}",
            String::from_utf8_lossy(&git.stderr)
        );
        let cfg = Config {
            workspace: root.to_string_lossy().into_owned(),
            auth_token: crate::config::random_hex(32),
            ..Config::default()
        };
        let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
        let mut client = ReplayClient::new(&state, ua, modern);
        client.start().await;

        let list = client.post("tools/list", json!({})).await;
        assert_eq!(
            list["tools"],
            json!(crate::tools::tools_registry(false)),
            "{ua}"
        );
        assert_eq!(list["tools"].as_array().unwrap().len(), 12);

        for name in crate::tools::ALL_TOOLS {
            let result = client.call(name, Value::Null).await;
            let text = result["content"][0]["text"].as_str().unwrap();
            let expected = match *name {
                "list_files" => "sample.rs",
                "job_read" => "",
                "get_workspace_info" => "enabled tools (12)",
                _ => "arguments must be an object",
            };
            assert_eq!(
                result["isError"] == true,
                expected == "arguments must be an object",
                "{ua} {name} {result}"
            );
            if *name == "job_read" {
                assert!(
                    text == "(no jobs)" || text.lines().any(|line| line.contains(" | pid=")),
                    "{ua} {result}"
                );
            } else {
                assert!(text.contains(expected), "{ua} {name} {result}");
            }
        }

        for (name, arguments, expected) in [
            ("list_files", json!({"pattern": "*.rs"}), "sample.rs"),
            (
                "code_read",
                json!({"file_path": "sample.rs", "name": "marker"}),
                "731",
            ),
            ("view_file", json!({"file_path": "sample.rs"}), "731"),
            (
                "grep_search",
                json!({"query": "marker", "search_dir": "sample.rs"}),
                "marker",
            ),
            ("git_read", json!({"action": "status"}), "sample.rs"),
            (
                "write_to_file",
                json!({"file_path": "scratch.txt", "content": "hello"}),
                "scratch.txt",
            ),
            (
                "run_command",
                json!({"command": "printf 'native replay'"}),
                "native replay",
            ),
        ] {
            let result = client.call(name, arguments).await;
            assert_ne!(result["isError"], true, "{ua} {name} {result}");
            assert!(
                result["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains(expected),
                "{ua} {name} {result}"
            );
        }

        for (name, arguments, expected) in [
            (
                "git_commit",
                json!({"message": "empty selection", "files": []}),
                "files array is empty",
            ),
            (
                "job_control",
                json!({"action": "kill", "job_id": "missing"}),
                "unknown job_id: missing",
            ),
        ] {
            let result = client.call(name, arguments).await;
            assert_eq!(result["isError"], true, "{ua} {name} {result}");
            assert_eq!(result["content"][0]["text"], expected, "{ua} {name}");
        }

        for name in [
            "list_dir",
            "find_by_name",
            "code_outline",
            "read_symbol",
            "replace_file_content",
            "multi_replace",
            "job_list",
            "job_status",
            "job_kill",
            "git_status",
            "git_diff",
            "git_log",
        ] {
            let result = client.call(name, json!({})).await;
            assert_eq!(result["isError"], true, "{ua} {name} {result}");
            assert_eq!(
                result["content"][0]["text"],
                format!("unknown tool: {name}"),
                "{ua}"
            );
        }
    }
}

#[tokio::test]
async fn native_protocols_enforce_disabled_tools_and_read_only() {
    for (ua, modern) in NATIVE_REPLAY_CLIENTS {
        for read_only in [false, true] {
            let (root, paths) = temp_paths();
            let file = root.join("test.rs");
            std::fs::write(&file, "fn before() {}\n").unwrap();
            let cfg = Config {
                workspace: root.to_string_lossy().into_owned(),
                auth_token: crate::config::random_hex(32),
                read_only,
                disabled_tools: if read_only {
                    Vec::new()
                } else {
                    vec!["git_read".into(), "job_control".into(), "git_commit".into()]
                },
                ..Config::default()
            };
            let disabled = cfg.disabled_set();
            let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
            let mut client = ReplayClient::new(&state, ua, modern);
            client.start().await;

            let list = client.post("tools/list", json!({})).await;
            let tools = list["tools"].as_array().unwrap();
            let names: Vec<_> = tools
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            assert_eq!(names.len(), if read_only { 7 } else { 9 }, "{ua}");
            assert_eq!(
                names,
                crate::tools::ALL_TOOLS
                    .iter()
                    .copied()
                    .filter(|name| !disabled.contains(*name))
                    .collect::<Vec<_>>(),
                "{ua}"
            );
            if read_only {
                assert!(
                    tools
                        .iter()
                        .all(|tool| tool["annotations"]["readOnlyHint"] == true),
                    "{ua}"
                );
            }

            let edit = json!({"files": [{"file_path": "test.rs", "edits": [{
                "target_content": "before", "replacement_content": "after",
                "start_line": null, "end_line": null, "allow_multiple": null
            }]}]});
            for (name, arguments) in [
                (
                    "write_to_file",
                    json!({"file_path": "test.rs", "content": "overwritten"}),
                ),
                ("edit_file", edit.clone()),
                (
                    "run_command",
                    json!({"command": "printf overwritten > test.rs"}),
                ),
                (
                    "job_control",
                    json!({"action": "stdin", "job_id": "missing", "eof": true}),
                ),
                (
                    "git_commit",
                    json!({"message": "disabled", "stage_all": true}),
                ),
                ("git_read", json!({"action": "diff"})),
            ] {
                if disabled.contains(name) {
                    let result = client.call(name, arguments).await;
                    assert_eq!(result["isError"], true, "{ua} {name} {result}");
                    assert_eq!(
                        result["content"][0]["text"],
                        format!("tool not enabled on this server: {name}"),
                        "{ua}"
                    );
                }
            }
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "fn before() {}\n");

            if !read_only {
                let result = client.call("edit_file", edit).await;
                assert_ne!(result["isError"], true, "{ua} {result}");
                assert_eq!(std::fs::read_to_string(&file).unwrap(), "fn after() {}\n");
            }
            let result = client.call("job_read", Value::Null).await;
            assert_ne!(result["isError"], true, "{ua} {result}");
            let result = client.call("get_workspace_info", Value::Null).await;
            assert!(
                result["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("enabled tools ({})", names.len())),
                "{ua} {result}"
            );
        }
    }
}

#[tokio::test]
async fn native_edits_validate_all_files_before_writing() {
    let (root, paths) = temp_paths();
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: crate::config::random_hex(32),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut client = ReplayClient::new(&state, "Google", false);
    client.start().await;
    let edit = |file| {
        json!({"file_path": file, "edits": [
            {"target_content": "one", "replacement_content": "two", "start_line": null}
        ]})
    };
    let file = root.join("a");
    std::fs::write(&file, "one").unwrap();

    for (second, error) in [("missing", "not found"), ("./a", "duplicate target file")] {
        let result = client
            .call("edit_file", json!({"files": [edit("a"), edit(second)]}))
            .await;
        assert_eq!(result["isError"], true, "{result}");
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(error),
            "{result}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one");
    }
    let result = client
        .call("edit_file", json!({"files": [edit("a")]}))
        .await;
    assert_ne!(result["isError"], true, "{result}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
}

#[test]
fn native_bridges_exclude_builtin_collisions_and_accept_available_names() {
    let disabled = HashSet::from(["git_read".to_owned()]);
    let registry = crate::tools::tools_registry(false);
    let bridges = crate::tools::ALL_TOOLS
        .iter()
        .copied()
        .chain(["job_status", "ext_git_read"])
        .map(|name| json!({"name": name, "bridge": true}))
        .collect();
    let tools = super::merge_exposed_tools(registry, bridges, &disabled);
    assert_eq!(tools.len(), 13);
    assert!(tools[..11].iter().all(|tool| tool.get("bridge").is_none()));
    assert!(tools.iter().all(|tool| tool["name"] != "git_read"));
    assert_eq!(
        tools[11..],
        [
            json!({"name": "ext_git_read", "bridge": true}),
            json!({"name": "job_status", "bridge": true}),
        ]
    );
}

#[tokio::test]
async fn native_audit_records_tool_and_resolved_handler_names() {
    let (root, paths) = temp_paths();
    std::fs::write(root.join("sample.rs"), "fn marker() {}\n").unwrap();
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(root.path())
        .output()
        .unwrap();
    assert!(
        git.status.success(),
        "{}",
        String::from_utf8_lossy(&git.stderr)
    );
    let cfg = Config {
        workspace: root.to_string_lossy().into_owned(),
        auth_token: crate::config::random_hex(32),
        ..Config::default()
    };
    let state = Arc::new(ServerShared::new(cfg, &paths).unwrap());
    let mut client = ReplayClient::new(&state, "Google", false);
    client.start().await;

    let cases = [
        ("list_files", json!({"path": "."}), "list_dir", "ok"),
        (
            "list_files",
            json!({"pattern": "*.rs"}),
            "find_by_name",
            "ok",
        ),
        ("git_read", json!({"action": "status"}), "git_status", "ok"),
        (
            "code_read",
            json!({"file_path": "sample.rs"}),
            "code_outline",
            "ok",
        ),
        (
            "code_read",
            json!({"file_path": "sample.rs", "name": "marker"}),
            "read_symbol",
            "ok",
        ),
        ("job_read", Value::Null, "job_list", "ok"),
        (
            "job_control",
            json!({"action": "kill", "job_id": "missing"}),
            "job_kill",
            "error",
        ),
    ];
    for (name, args, _, status) in &cases {
        let result = client.call(name, args.clone()).await;
        assert_eq!(
            result["isError"] == true,
            *status == "error",
            "{name} {result}"
        );
    }

    let raw = std::fs::read_to_string(paths.data_dir.join("commands.jsonl")).unwrap();
    let records: Vec<Value> = raw
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), cases.len());
    for (entry, (tool, _, handler, status)) in records.iter().zip(cases) {
        assert_eq!(entry["tool"], tool, "{entry}");
        assert_eq!(entry["handler"], handler, "{entry}");
        assert_eq!(entry["status"], status, "{entry}");
    }
}
