//! 실제 loopback MCP 입구에서 클라이언트 오류는 유지하되 서비스 로그에는 본문을 복제하지 않는다.
use std::io::{Read, Write};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn bridge_stderr_and_tool_result_do_not_reach_service_log() {
    let home = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&home).unwrap();
    let script = home.join("fixture.sh");
    std::fs::write(&script, r#"echo 'error TOKEN=TEST_MARKER_STDERR' >&2
while IFS= read -r line; do
    id=$(printf '%s' "$line" | /bin/sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    case "$line" in
      *'"method":"initialize"'*) body='{}' ;;
      *'"method":"tools/list"'*) body='{"tools":[{"name":"sample"}]}' ;;
      *'"method":"tools/call"'*) body='{"isError":true,"content":[{"type":"text","text":"TOKEN=TEST_MARKER_RESULT"}]}' ;;
      *) continue ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$body"
done
"#).unwrap();
    let cfg = home.join("config.toml");
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let token = uuid::Uuid::new_v4().to_string();
    std::fs::write(&cfg,format!("mode='local'\nport={port}\nworkspace='{}'\nauth_token='{token}'\n[[bridge]]\nname='fixture'\ncommand='/bin/sh'\nargs=['{}']\nprefix='fx_'\n",home.display(),script.display())).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mylord-mcp"))
        .arg("run")
        .env_clear()
        .env("PATH", &home)
        .env("HOME", &home)
        .env("MYLORD_MCP_CONFIG", &cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut logs = BufReader::new(child.stderr.take().unwrap());
    let mut text = String::new();
    tokio::time::timeout(Duration::from_secs(8), async {
        while !text.contains("로컬 MCP") {
            assert_ne!(logs.read_line(&mut text).await.unwrap(), 0, "{text}");
        }
    })
    .await
    .unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fx_sample","arguments":{}}}"#;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(stream,"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    // SAFETY: 아직 회수하지 않은 테스트 서버 하나에만 종료 요청한다.
    unsafe {
        libc::kill(child.id().unwrap() as _, libc::SIGTERM);
    }
    tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    logs.read_to_string(&mut text).await.unwrap();
    assert!(response.contains("TEST_MARKER_RESULT"), "{response}");
    assert!(text.contains("❌ fx_sample"), "{text}");
    assert!(!text.contains("TEST_MARKER"), "{text}");
    std::fs::remove_dir_all(home).unwrap();
}
