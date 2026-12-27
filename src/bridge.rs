//! 외부 MCP 서버 브리지(stdio) — 설정된 외부 MCP 서버의 도구를 이 서버를 통해 노출한다.
//! config.toml의 [[bridge]] 항목마다 자식 프로세스를 띄워 initialize → tools/list 한 뒤,
//! tools/call을 그대로 전달한다. 자식이 죽으면 다음 호출 때 다시 띄운다.

use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, RwLock, oneshot};

use crate::config::BridgeCfg;
use crate::process_group;
use crate::tools::{SERVER_NAME, SERVER_VERSION, truncate_middle};
use crate::util::find_executable;

const MAX_BRIDGE_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_INFLIGHT_BRIDGE_REPLIES: usize = 16;

const INIT_BUDGET: Duration = Duration::from_secs(20);
const MAX_LIST_PAGES: usize = 64;
const MAX_LIST_TOOLS: usize = 4096;
const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

struct Transport {
    writer: Mutex<ChildStdin>,
    pending: std::sync::Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    dead: AtomicBool,
}

impl Transport {
    fn invalidate(&self) {
        self.dead.store(true, Ordering::Release);
        self.pending.lock().unwrap().clear();
    }

    async fn send(&self, frame: &[u8]) -> Result<()> {
        let mut writer = self.writer.lock().await;
        if self.dead.load(Ordering::Acquire) {
            bail!("브리지 연결이 닫혔습니다")
        }
        // 단 한 바이트라도 전송됐을 수 있다. 취소/오류 시 다음 프레임을 이어 쓰지 않는다.
        struct Partial<'a>(Option<&'a Transport>);
        impl Drop for Partial<'_> {
            fn drop(&mut self) {
                if let Some(pipe) = self.0 {
                    pipe.invalidate();
                }
            }
        }
        let mut partial = Partial(Some(self));
        writer.write_all(frame).await?;
        writer.flush().await?;
        partial.0 = None;
        Ok(())
    }
}

struct PendingRequest<'a>(&'a Transport, u64);
impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().remove(&self.1);
    }
}

struct Running {
    child: Child,
    pipe: Arc<Transport>,
}

impl Running {
    fn alive(&self) -> bool {
        !self.pipe.dead.load(Ordering::Acquire)
            && matches!(process_group::leader_exited(&self.child), Ok(false))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.pipe.invalidate();
        let _ = process_group::signal(&self.child, libc::SIGKILL);
    }
}

#[derive(Default)]
struct Registry {
    names: HashMap<String, String>,
    tools: Vec<Value>,
}

pub struct Bridge {
    pub cfg: BridgeCfg,
    running: Mutex<Option<Running>>,
    /// 노출 이름(prefix 포함) → 원래 도구 이름
    registry: RwLock<Registry>,
    last_error: RwLock<Option<String>>,
    seq: AtomicU64,
    stopping: AtomicBool,
}

async fn teardown_running(mut r: Running) {
    r.pipe.invalidate();
    match process_group::terminate(&r.child, Duration::from_millis(500)).await {
        Ok(_) => {
            if !matches!(r.child.try_wait(), Ok(Some(_))) {
                eprintln!("[bridge] leader reap not confirmed");
            }
        }
        Err(e) => eprintln!("[bridge] process group cleanup not confirmed: {e}"),
    }
}

/// 단일 JSON-RPC 줄을 최대 `max_bytes`까지 읽는다. 초과 줄은 개행까지 폐기하고 `Ok(Some(None))`을 반환한다.
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Option<String>>> {
    let mut buf = Vec::new();
    let mut overflow = false;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() && !overflow {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if !overflow {
                if buf.len().saturating_add(pos) <= max_bytes {
                    buf.extend_from_slice(&avail[..pos]);
                } else {
                    overflow = true;
                    buf.clear();
                }
            }
            reader.consume(pos + 1);
            break;
        }
        let len = avail.len();
        if !overflow {
            if buf.len().saturating_add(len) <= max_bytes {
                buf.extend_from_slice(avail);
            } else {
                overflow = true;
                buf.clear();
            }
        }
        reader.consume(len);
    }
    if overflow {
        Ok(Some(None))
    } else {
        Ok(Some(Some(String::from_utf8_lossy(&buf).into_owned())))
    }
}

/// 문자열을 n 글자로 줄인다 (잘렸으면 … 추가).
fn clip_chars(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// 도구 정의 안의 긴 description 을 줄여 토큰 사용량을 낮춘다. (최상위 n 글자, 스키마 속성은 (n/2).min(n).max(1) 글자)
fn shrink_descriptions(v: &mut Value, n: usize, top: bool) {
    match v {
        Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                if k == "description" {
                    if let Value::String(s) = val {
                        let limit = if top { n.max(1) } else { (n / 2).min(n).max(1) };
                        *s = clip_chars(s, limit);
                    }
                } else {
                    shrink_descriptions(val, n, false);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| shrink_descriptions(x, n, false)),
        _ => {}
    }
}

/// 외부 브리지 도구 결과의 text/비텍스트 항목 및 structuredContent 크기를 `max_output` 바이트 이하로 제한한다.
fn cap_bridge_result(mut result: Value, max_output: usize) -> Value {
    let limit = max_output.max(256);
    let serialized_len = serde_json::to_string(&result).map(|s| s.len()).unwrap_or(0);
    if serialized_len <= limit {
        return result;
    }
    let note = format!("\n... [bridge output truncated at {limit} bytes]");
    let mut truncated = false;
    if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
        let mut remaining = limit.saturating_sub(note.len());
        let mut kept = Vec::with_capacity(content.len() + 1);
        for mut item in content.drain(..) {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                if remaining == 0 {
                    truncated = true;
                    continue;
                }
                if text.len() <= remaining {
                    remaining -= text.len();
                    kept.push(item);
                } else {
                    let clipped = truncate_middle(text.to_string(), remaining);
                    item["text"] = json!(clipped);
                    remaining = 0;
                    truncated = true;
                    kept.push(item);
                }
            } else {
                if remaining == 0 {
                    truncated = true;
                    continue;
                }
                let item_len = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(0);
                if item_len <= remaining {
                    remaining -= item_len;
                    kept.push(item);
                } else {
                    truncated = true;
                    kept.push(json!({
                        "type": "text",
                        "text": format!("[bridge non-text item omitted: {item_len} bytes exceeds remaining budget {remaining}]")
                    }));
                    remaining = 0;
                }
            }
        }
        if truncated {
            kept.push(json!({ "type": "text", "text": note }));
        }
        *content = kept;
    }
    if result.get("structuredContent").is_some() {
        let now_len = serde_json::to_string(&result).map(|s| s.len()).unwrap_or(0);
        if now_len > limit
            && let Some(obj) = result.as_object_mut()
        {
            obj.remove("structuredContent");
            let notice = json!({
                "type": "text",
                "text": format!("[bridge structuredContent omitted: exceeds limit {limit} bytes]")
            });
            match obj.get_mut("content").and_then(Value::as_array_mut) {
                Some(arr) => arr.push(notice),
                None => {
                    obj.insert("content".to_string(), json!([notice]));
                }
            }
        }
    }
    result
}

impl Bridge {
    pub fn new(cfg: BridgeCfg) -> Self {
        Self {
            cfg,
            running: Mutex::new(None),
            registry: RwLock::new(Registry::default()),
            last_error: RwLock::new(None),
            seq: AtomicU64::new(100),
            stopping: AtomicBool::new(false),
        }
    }

    fn next_id(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    async fn clear_state(&self) {
        *self.registry.write().await = Registry::default();
    }

    async fn rpc_on(
        pipe: &Transport,
        id: u64,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("잘못된 호출 제한 시간"))?;
        let (tx, rx) = oneshot::channel();
        pipe.pending.lock().unwrap().insert(id, tx);
        let _pending = PendingRequest(pipe, id);
        let mut payload = serde_json::to_vec(
            &json!({ "jsonrpc":"2.0", "id":id, "method":method, "params":params }),
        )?;
        payload.push(b'\n');
        tokio::time::timeout_at(deadline, async {
            pipe.send(&payload).await?;
            rx.await
                .map_err(|_| anyhow!("브리지 응답 연결이 닫혔습니다"))
        })
        .await
        .map_err(|_| anyhow!("시간 초과 ({method})"))?
    }

    async fn discover(&self, pipe: &Transport) -> Result<Registry> {
        let disabled: HashSet<&str> = self.cfg.disabled_tools.iter().map(String::as_str).collect();
        let only: HashSet<&str> = self.cfg.only_tools.iter().map(String::as_str).collect();
        let mut seen_cursors = HashSet::new();
        let mut request = json!({});
        let mut result = Registry::default();
        let (mut tools_seen, mut bytes_seen) = (0usize, 0usize);
        for _ in 0..MAX_LIST_PAGES {
            let resp =
                Self::rpc_on(pipe, self.next_id(), "tools/list", request, INIT_BUDGET).await?;
            if resp.get("error").is_some() {
                bail!("tools/list: 외부 서버 오류")
            }
            let page = resp
                .get("result")
                .ok_or_else(|| anyhow!("tools/list: 결과 누락"))?;
            bytes_seen += serde_json::to_vec(page)?.len();
            let tools = page
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("tools/list: 도구 배열 누락"))?;
            tools_seen += tools.len();
            if bytes_seen > MAX_LIST_BYTES || tools_seen > MAX_LIST_TOOLS {
                bail!("tools/list: 등록 한도 초과")
            }
            for t in tools {
                let orig = t
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("tools/list: 잘못된 도구 이름"))?;
                if disabled.contains(orig) || (!only.is_empty() && !only.contains(orig)) {
                    continue;
                }
                let exposed = format!("{}{}", self.cfg.prefix, orig);
                let mut t = t.clone();
                if self.cfg.max_description_chars > 0 {
                    shrink_descriptions(&mut t, self.cfg.max_description_chars, true);
                }
                t["name"] = json!(exposed);
                if result.names.insert(exposed, orig.to_owned()).is_some() {
                    bail!("tools/list: 중복 도구 이름")
                }
                result.tools.push(t);
            }
            // Missing/null ends discovery; every string, even "", is an opaque cursor.
            let Some(next) = page.get("nextCursor").filter(|v| !v.is_null()) else {
                return Ok(result);
            };
            let cursor = next
                .as_str()
                .filter(|s| s.len() <= 4096)
                .ok_or_else(|| anyhow!("tools/list: 잘못된 nextCursor"))?;
            if !seen_cursors.insert(cursor.to_owned()) {
                bail!("tools/list: 반복된 nextCursor")
            }
            request = json!({"cursor":cursor});
        }
        bail!("tools/list: 최대 페이지 초과")
    }

    async fn spawn_and_init(&self) -> Result<Running> {
        let exe = find_executable(&self.cfg.command)
            .ok_or_else(|| anyhow!("실행 파일을 찾을 수 없습니다: {}", self.cfg.command))?;
        let mut cmd = Command::new(&exe);
        cmd.args(&self.cfg.args)
            .envs(&self.cfg.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // 자식 stderr에는 토큰이나 사용자 데이터가 있을 수 있다. 버퍼링/로그 복제를 하지 않는다.
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("실행 실패 ({}): {e}", exe.display()))?;
        let writer = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("stdin 획득 실패"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("stdout 획득 실패"))?;
        let pipe = Arc::new(Transport {
            writer: Mutex::new(writer),
            pending: Default::default(),
            dead: AtomicBool::new(false),
        });
        let running = Running {
            child,
            pipe: pipe.clone(),
        };
        let reader_pipe = Arc::downgrade(&pipe);
        let reply_sem = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_BRIDGE_REPLIES));
        let bridge_name = self.cfg.name.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            while let Ok(Some(maybe_line)) =
                read_bounded_line(&mut reader, MAX_BRIDGE_LINE_BYTES).await
            {
                let Some(line) = maybe_line else {
                    eprintln!(
                        "[bridge:{bridge_name}] stdout line exceeded {MAX_BRIDGE_LINE_BYTES} bytes; dropped"
                    );
                    continue;
                };
                let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                if let Some(method) = msg.get("method").and_then(Value::as_str) {
                    // 서버발 JSON-RPC 요청(id + method)에는 즉시 응답해 데드락을 방지한다.
                    if let Some(req_id) = msg.get("id").filter(|v| !v.is_null()).cloned() {
                        let Ok(permit) = reply_sem.clone().try_acquire_owned() else {
                            eprintln!(
                                "[bridge:{bridge_name}] too many inflight server-initiated replies; dropped"
                            );
                            continue;
                        };
                        let reply = if method == "ping" {
                            json!({ "jsonrpc": "2.0", "id": req_id, "result": {} })
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {
                                    "code": -32601,
                                    "message": format!("Method not supported by bridge client: {method}")
                                }
                            })
                        };
                        let tx_weak = reader_pipe.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let Some(pipe) = tx_weak.upgrade() else {
                                return;
                            };
                            let mut payload = reply.to_string();
                            payload.push('\n');
                            let _ =
                                tokio::time::timeout(INIT_BUDGET, pipe.send(payload.as_bytes()))
                                    .await;
                        });
                    }
                    continue;
                }
                if let Some(id) = msg.get("id").and_then(|v| v.as_u64())
                    && let Some(pipe) = reader_pipe.upgrade()
                    && let Some(tx) = pipe.pending.lock().unwrap().remove(&id)
                {
                    let _ = tx.send(msg);
                }
            }
            if let Some(pipe) = reader_pipe.upgrade() {
                pipe.invalidate();
            }
        });

        let init = tokio::time::timeout(INIT_BUDGET, async {
            let resp = Self::rpc_on(&pipe, self.next_id(), "initialize",
                json!({"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":SERVER_NAME,"version":SERVER_VERSION}}),
                INIT_BUDGET).await?;
            if resp.get("error").is_some() { bail!("initialize: 외부 서버 오류") }
            pipe.send(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await?;
            self.discover(&pipe).await
        }).await.map_err(|_| anyhow!("브리지 초기화 시간 초과")).and_then(|r| r);
        match init {
            Ok(registry) => {
                *self.registry.write().await = registry;
                Ok(running)
            }
            Err(e) => {
                teardown_running(running).await;
                Err(e)
            }
        }
    }

    /// 시작하고 노출되는 도구 수를 돌려준다.
    pub async fn start(&self) -> Result<usize> {
        let mut g = self.running.lock().await;
        self.stopping.store(false, Ordering::SeqCst);
        if let Some(prev) = g.take() {
            teardown_running(prev).await;
        }
        self.clear_state().await;
        match self.spawn_and_init().await {
            Ok(r) => {
                *g = Some(r);
                *self.last_error.write().await = None;
                Ok(self.registry.read().await.tools.len())
            }
            Err(e) => {
                self.clear_state().await;
                *self.last_error.write().await = Some(e.to_string());
                Err(e)
            }
        }
    }

    pub async fn last_error(&self) -> Option<String> {
        self.last_error.read().await.clone()
    }

    /// 브리지에서 실제로 발견되어 노출되는 도구 이름을 반환한다.
    pub async fn exposed_tool_names(&self) -> Vec<String> {
        self.registry
            .read()
            .await
            .tools
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_string))
            .collect()
    }

    pub async fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let mut g = self.running.lock().await;
        if let Some(r) = g.take() {
            teardown_running(r).await;
        }
        self.clear_state().await;
    }

    /// (자식 프로세스 실행 중 여부, 노출 중인 도구 수)
    pub async fn status(&self) -> (bool, usize) {
        let up = self.pgid().await.is_some();
        (up, self.registry.read().await.tools.len())
    }

    /// 요청 경로에서는 락을 기다리거나 종료된 그룹을 회수하지 않고 식별자만 관찰한다.
    /// None이면 죽었거나 락이 사용 중이므로 백그라운드 상태 갱신을 예약한다.
    pub fn pgid_snapshot(&self) -> Option<u32> {
        let g = self.running.try_lock().ok()?;
        let r = g.as_ref()?;
        if r.alive() { r.child.id() } else { None }
    }

    #[cfg(test)]
    pub(crate) async fn lock_running_for_test(&self) -> impl Drop + '_ {
        self.running.lock().await
    }

    pub async fn pgid(&self) -> Option<u32> {
        let mut g = self.running.lock().await;
        match g.as_ref() {
            Some(r) if r.alive() => r.child.id(),
            _ => {
                if let Some(dead) = g.take() {
                    teardown_running(dead).await
                }
                None
            }
        }
    }

    pub async fn exposed_tools(&self) -> Vec<Value> {
        self.registry.read().await.tools.clone()
    }

    /// 노출 이름이 이 브리지 소유면 원래 도구 이름을 돌려준다.
    pub async fn owns(&self, exposed: &str) -> Option<String> {
        self.registry.read().await.names.get(exposed).cloned()
    }

    pub async fn call(&self, orig: &str, arguments: Value, max_output: usize) -> Value {
        // 지연 재기동과 running 락 대기도 호출 예산에 포함한다.
        let timeout = Duration::from_secs(self.cfg.call_timeout.max(1));
        let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
            return json!({ "isError": true, "content": [{ "type": "text", "text": "잘못된 호출 제한 시간" }] });
        };
        tokio::time::timeout_at(deadline, self.call_inner(orig, arguments, max_output, deadline)).await
            .unwrap_or_else(|_| json!({ "isError":true, "content":[{"type":"text","text":"브리지 호출 시간 초과"}] }))
    }

    async fn call_inner(
        &self,
        orig: &str,
        arguments: Value,
        max_output: usize,
        deadline: tokio::time::Instant,
    ) -> Value {
        let err =
            |m: String| json!({ "isError": true, "content": [{ "type": "text", "text": m }] });
        let pipe = {
            let mut g = self.running.lock().await;
            if self.stopping.load(Ordering::SeqCst) {
                return err(format!("브리지 '{}'가 중지되었습니다", self.cfg.name));
            }
            let alive = g.as_ref().is_some_and(Running::alive);
            if !alive {
                if let Some(prev) = g.take() {
                    teardown_running(prev).await;
                }
                match self.spawn_and_init().await {
                    Ok(r) => {
                        if self.stopping.load(Ordering::SeqCst) {
                            teardown_running(r).await;
                            self.clear_state().await;
                            return err(format!("브리지 '{}'가 중지되었습니다", self.cfg.name));
                        }
                        *self.last_error.write().await = None;
                        *g = Some(r);
                    }
                    Err(e) => {
                        *self.last_error.write().await = Some(e.to_string());
                        return err(format!("브리지 '{}' 재시작 실패: {e}", self.cfg.name));
                    }
                }
            }
            let r = g.as_ref().unwrap();
            r.pipe.clone()
        };
        let id = self.next_id();
        match Self::rpc_on(
            &pipe,
            id,
            "tools/call",
            json!({ "name": orig, "arguments": arguments }),
            deadline.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await
        {
            Ok(resp) => {
                if let Some(e) = resp.get("error") {
                    err(e.to_string())
                } else {
                    let result = resp.get("result").cloned().unwrap_or_else(
                        || json!({ "content": [{ "type": "text", "text": "{}" }] }),
                    );
                    cap_bridge_result(result, max_output)
                }
            }
            Err(e) => err(format!(
                "브리지 '{}' 호출 오류 ({orig}): {e}",
                self.cfg.name
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::TempDir;
    use std::path::Path;

    // exec the system shell, not the newly written fixture (ETXTBSY during concurrent forks).
    fn shell_fixture(dir: &Path, name: &str, body: &str) -> BridgeCfg {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        BridgeCfg {
            command: "/bin/sh".into(),
            args: vec![path.to_str().unwrap().into()],
            ..BridgeCfg::default()
        }
    }

    #[test]
    fn shrink_descriptions_bounds_property_length() {
        let mut v = json!({
            "description": "1234567890",
            "inputSchema": {
                "properties": {
                    "a": { "description": "1234567890" }
                }
            }
        });
        shrink_descriptions(&mut v, 6, true);
        assert!(v["description"].as_str().unwrap().chars().count() <= 6);
        assert!(
            v["inputSchema"]["properties"]["a"]["description"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 3
        );
    }

    #[tokio::test]
    async fn jsonrpc_error_fails_start_without_leaking_diagnostics() {
        let dir = TempDir::new("mylord-bridge-err");
        let fixture = shell_fixture(
            dir.path(),
            "err_mcp.sh",
            r#"#!/bin/sh
echo "error TOKEN=TEST_MARKER_STDERR" >&2
read -r line
id=$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
echo "{\"jsonrpc\":\"2.0\",\"id\":$id,\"error\":{\"code\":-32000,\"message\":\"TEST_MARKER_JSON\"}}"
"#,
        );
        let bridge = Bridge::new(BridgeCfg {
            name: "errtest".into(),
            ..fixture
        });
        let err = bridge.start().await.unwrap_err().to_string();
        assert!(err.contains("initialize"), "{err}");
        assert!(!err.contains("TEST_MARKER"), "{err}");
        assert_eq!(bridge.last_error().await.as_deref(), Some(err.as_str()));
        assert_eq!(bridge.status().await.1, 0);
    }

    #[tokio::test]
    async fn stop_clears_tools_and_kills_grandchild_process() {
        let dir = TempDir::new("mylord-bridge-stop");
        let pid_file = dir.join("grandchild.pid");
        let fixture = shell_fixture(
            dir.path(),
            "fake_mcp.sh",
            &format!(
                r#"#!/bin/sh
(trap '' TERM; exec sleep 12) &
echo $! > "{}"
while read -r line; do
  id=$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      echo "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{}}}}}}"
      ;;
    *'"method":"tools/list"'*)
      echo "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[{{\"name\":\"ping\",\"description\":\"hi\",\"inputSchema\":{{\"type\":\"object\"}}}}]}}}}"
      ;;
  esac
done
"#,
                pid_file.display()
            ),
        );
        let bridge = Bridge::new(BridgeCfg {
            name: "oktest".into(),
            ..fixture
        });
        assert_eq!(bridge.start().await.unwrap(), 1);
        let gpid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        bridge.stop().await;
        assert_eq!(bridge.status().await, (false, 0));
        // 손자 프로세스 종료 대기
        tokio::time::sleep(Duration::from_millis(200)).await;
        let alive = std::path::Path::new(&format!("/proc/{gpid}")).exists()
            && !std::fs::read_to_string(format!("/proc/{gpid}/status"))
                .map(|s| s.contains("State:\tZ"))
                .unwrap_or(true);
        assert!(!alive, "grandchild pid {gpid} should be terminated");
    }

    #[tokio::test]
    async fn call_preserves_ownership_after_transient_restart_failure_and_recovers() {
        let dir = TempDir::new("mylord-bridge-restart");
        let fail_once = dir.join("fail-once");
        let fixture = shell_fixture(
            dir.path(),
            "flaky_mcp.sh",
            &format!(
                r#"#!/bin/sh
if [ -f "{}" ]; then
  rm -f "{}"
  echo "transient restart error" >&2
  exit 1
fi
while read -r line; do
  id=$(echo "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      echo "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{}}}}}}"
      ;;
    *'"method":"tools/list"'*)
      echo "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"tools\":[{{\"name\":\"ping\",\"description\":\"hi\",\"inputSchema\":{{\"type\":\"object\"}}}}]}}}}"
      ;;
    *'"method":"tools/call"'*)
      echo "{{\"jsonrpc\":\"2.0\",\"id\":$id,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"pong\"}}]}}}}"
      ;;
  esac
done
"#,
                fail_once.display(),
                fail_once.display()
            ),
        );
        let bridge = Bridge::new(BridgeCfg {
            name: "flaky".into(),
            prefix: "fk_".into(),
            ..fixture
        });
        assert_eq!(bridge.start().await.unwrap(), 1);
        let pid = bridge.pgid().await.expect("running bridge pgid");

        // 자식을 강제 종료시키고 재기동 1회 실패를 유도한다.
        // SAFETY: 이 테스트가 띄운 자식 프로세스 그룹이다.
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
        let mut reaped = false;
        for _ in 0..20 {
            if bridge.pgid().await.is_none() {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(reaped, "dead bridge pgid should become None");

        std::fs::write(&fail_once, "1").unwrap();
        let failed = bridge.call("ping", json!({}), 40_000).await;
        assert_eq!(failed["isError"], json!(true), "{failed}");
        assert_eq!(
            bridge.owns("fk_ping").await.as_deref(),
            Some("ping"),
            "ownership must remain after transient restart failure"
        );

        let recovered = bridge.call("ping", json!({}), 40_000).await;
        assert!(recovered.get("isError").is_none(), "{recovered}");
        assert_eq!(recovered["content"][0]["text"], "pong");
        bridge.stop().await;
    }

    // Pages pair exact request params with a response body. Reject unexpected requests,
    // including a cursor changed in transit or an extra request after the terminal page.
    fn paginated_bridge(dir: &TempDir, pages: &[(Value, Value)]) -> Bridge {
        let mut cfg = shell_fixture(
            dir.path(),
            "pages.sh",
            r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) body='{}' ;;
    *'"method":"tools/list"'*)
      [ "$#" -ge 2 ] || exit 1
      case "$line" in
        *"\"params\":$1"*) body=$2; shift 2 ;;
        *) exit 1 ;;
      esac ;;
    *'"method":"tools/call"'*) body='{"content":[{"type":"text","text":"ok"}]}' ;;
    *) continue ;;
  esac
  printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$body"
done
"#,
        );
        for (params, result) in pages {
            cfg.args.extend([params.to_string(), result.to_string()]);
        }
        Bridge::new(BridgeCfg {
            name: "pages".into(),
            prefix: "p_".into(),
            ..cfg
        })
    }

    #[tokio::test]
    async fn pagination_follows_opaque_cursors_until_missing_or_null() {
        let dir = TempDir::new("mylord-bridge-pages");
        for (cursor, last) in [
            ("second", json!({"tools":[{"name":"two"}]})),
            ("", json!({"tools":[{"name":"two"}],"nextCursor":null})),
        ] {
            let bridge = paginated_bridge(
                &dir,
                &[
                    (
                        json!({}),
                        json!({"tools":[{"name":"one"}],"nextCursor":cursor}),
                    ),
                    (json!({"cursor":cursor}), last),
                ],
            );
            assert_eq!(bridge.start().await.unwrap(), 2);
            assert_eq!(bridge.owns("p_one").await.as_deref(), Some("one"));
            assert_eq!(bridge.owns("p_two").await.as_deref(), Some("two"));
            assert_eq!(
                bridge.call("two", json!({}), 2000).await["content"][0]["text"],
                "ok"
            );
            bridge.stop().await;
        }
    }

    #[tokio::test]
    async fn explicit_null_cursor_on_first_page_ends_discovery() {
        let dir = TempDir::new("mylord-bridge-null");
        let bridge = paginated_bridge(
            &dir,
            &[(
                json!({}),
                json!({"tools":[{"name":"one"}],"nextCursor":null}),
            )],
        );
        assert_eq!(bridge.start().await.unwrap(), 1);
        assert_eq!(bridge.owns("p_one").await.as_deref(), Some("one"));
        bridge.stop().await;
    }

    #[tokio::test]
    async fn invalid_or_repeated_cursors_publish_no_partial_registry() {
        let dir = TempDir::new("mylord-bridge-bad-cursor");
        for (cursor, next, error) in [
            ("second", json!(42), "잘못된 nextCursor"),
            ("second", json!("second"), "반복된 nextCursor"),
            ("", json!(""), "반복된 nextCursor"),
        ] {
            let bridge = paginated_bridge(
                &dir,
                &[
                    (
                        json!({}),
                        json!({"tools":[{"name":"one"}],"nextCursor":cursor}),
                    ),
                    (
                        json!({"cursor":cursor}),
                        json!({"tools":[], "nextCursor":next}),
                    ),
                ],
            );
            let err = bridge.start().await.unwrap_err().to_string();
            assert!(err.contains(error), "{err}");
            assert_eq!(bridge.owns("p_one").await, None);
            assert!(bridge.exposed_tools().await.is_empty());
            bridge.stop().await;
        }
    }

    #[tokio::test]
    async fn rpc_deadline_covers_writer_queue_and_partial_pipe_and_cleans_pending() {
        let mut child = Command::new("sleep")
            .arg("6")
            .stdin(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0)
            .spawn()
            .unwrap();
        let pipe = Arc::new(Transport {
            writer: Mutex::new(child.stdin.take().unwrap()),
            pending: Default::default(),
            dead: AtomicBool::new(false),
        });
        let running = Running {
            child,
            pipe: pipe.clone(),
        };
        let writer = pipe.writer.lock().await;
        assert!(
            Bridge::rpc_on(&pipe, 1, "queued", json!({}), Duration::from_millis(40))
                .await
                .is_err()
        );
        assert!(pipe.pending.lock().unwrap().is_empty());
        assert!(
            !pipe.dead.load(Ordering::Acquire),
            "queue timeout wrote no bytes"
        );
        drop(writer);
        assert!(
            Bridge::rpc_on(&pipe, 2, "no-reply", json!({}), Duration::from_millis(40))
                .await
                .is_err()
        );
        assert!(
            !pipe.dead.load(Ordering::Acquire),
            "complete frame is reusable"
        );
        assert!(pipe.pending.lock().unwrap().is_empty());
        // 직접 만든 테스트용 읽지 않는 파이프. 커널 용량보다 큰 프레임 전송을 중간에 중단한다.
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(
                Bridge::rpc_on(
                    &pipe,
                    3,
                    "partial",
                    json!("x".repeat(1024 * 1024)),
                    Duration::from_millis(300)
                )
                .await
                .is_err()
            );
        })
        .await
        .unwrap();
        assert!(pipe.dead.load(Ordering::Acquire));
        assert!(pipe.pending.lock().unwrap().is_empty());
        assert!(pipe.send(b"{}\n").await.is_err());
        teardown_running(running).await;
    }

    #[test]
    fn cap_bridge_result_truncates_large_text_items() {
        let small = json!({ "content": [{ "type": "text", "text": "hello" }] });
        assert_eq!(cap_bridge_result(small.clone(), 1000), small);

        let big = json!({
            "content": [
                { "type": "text", "text": "A".repeat(800) },
                { "type": "text", "text": "B".repeat(800) }
            ]
        });
        let capped = cap_bridge_result(big, 300);
        let total: usize = capped["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .map(str::len)
            .sum();
        assert!(total <= 300 + 64, "total={total}: {capped}");
        assert!(capped.to_string().contains("truncated at 300 bytes"));
    }

    #[test]
    fn cap_bridge_result_limits_non_text_and_structured_content() {
        let big = json!({
            "content": [
                { "type": "image", "mimeType": "image/png", "data": "X".repeat(2000) }
            ],
            "structuredContent": { "blob": "Y".repeat(2000) }
        });
        let capped = cap_bridge_result(big, 300);
        assert!(capped.get("structuredContent").is_none());
        let s = capped.to_string();
        assert!(s.contains("non-text item omitted"), "{s}");
        assert!(s.contains("exceeds remaining budget"), "{s}");
        assert!(s.contains("structuredContent omitted"), "{s}");

        let many_items: Vec<Value> = (0..50)
            .map(|_| json!({ "type": "image", "mimeType": "image/png", "data": "Z".repeat(200) }))
            .collect();
        let capped_many = cap_bridge_result(json!({ "content": many_items }), 300);
        let arr = capped_many["content"].as_array().unwrap();
        let omitted_count = arr
            .iter()
            .filter(|item| {
                item.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("non-text item omitted"))
            })
            .count();
        assert_eq!(
            omitted_count, 1,
            "should emit omission notice once: {capped_many}"
        );
        let serialized_len = capped_many.to_string().len();
        // 다수의 비텍스트 항목이라도 생략 안내는 최대 1회만 추가되어 O(1) 오버헤드로 제한된다.
        assert!(
            serialized_len <= 300 + 160,
            "capped_many exceeded limit: len={serialized_len}: {capped_many}"
        );
    }
}
