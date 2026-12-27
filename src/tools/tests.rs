//! 도구 및 경로 가드 단위 테스트.

#[cfg(test)]
mod workspace_path_tests {
    use super::super::path::checked_workspace_path;
    use crate::util::TempDir;
    use std::path::PathBuf;

    fn setup() -> (TempDir, PathBuf, PathBuf) {
        let root = TempDir::new("mylord-path-test");
        let workspace = root.join("workspace");
        let outside = root.join("outside");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (root, workspace, outside)
    }

    #[test]
    fn permits_paths_inside_workspace() {
        let (_root, workspace, _) = setup();
        std::fs::write(workspace.join("ok.txt"), "ok").unwrap();
        let resolved = checked_workspace_path(Some("ok.txt"), &workspace).unwrap();
        assert_eq!(resolved, workspace.join("ok.txt").canonicalize().unwrap());
    }

    #[test]
    fn rejects_parent_traversal_and_absolute_outside_paths() {
        let (_root, workspace, outside) = setup();
        assert!(checked_workspace_path(Some("../outside"), &workspace).is_err());
        assert!(checked_workspace_path(Some(outside.to_str().unwrap()), &workspace).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_directory_escape() {
        use std::os::unix::fs::symlink;
        let (_root, workspace, outside) = setup();
        symlink(&outside, workspace.join("shortcut")).unwrap();
        assert!(checked_workspace_path(Some("shortcut/new.txt"), &workspace).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_uses_the_target_directory() {
        use std::os::unix::fs::symlink;
        let (_root, workspace, _) = setup();
        std::fs::create_dir_all(workspace.join("real/sub")).unwrap();
        symlink("real/sub", workspace.join("shortcut")).unwrap();
        let expected = workspace.join("real/file");
        std::fs::write(&expected, "ok").unwrap();
        assert_eq!(
            checked_workspace_path(Some("shortcut/../file"), &workspace).unwrap(),
            expected.canonicalize().unwrap()
        );
        symlink(".", workspace.join("root")).unwrap();
        assert!(checked_workspace_path(Some("root/../file"), &workspace).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_new_file_keeps_resolved_parent_after_link_change() {
        use std::os::unix::fs::symlink;
        let (_root, workspace, outside) = setup();
        let real = workspace.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = workspace.join("shortcut");
        symlink(&real, &link).unwrap();
        let path = checked_workspace_path(Some("shortcut/new/file"), &workspace).unwrap();
        std::fs::remove_file(&link).unwrap();
        symlink(&outside, &link).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "ok").unwrap();
        assert!(!outside.join("new").exists());
        assert_eq!(std::fs::read(real.join("new/file")).unwrap(), b"ok");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_dangling_symlink() {
        use std::os::unix::fs::symlink;
        let (_root, workspace, outside) = setup();
        symlink(outside.join("missing.txt"), workspace.join("dangling")).unwrap();
        assert!(checked_workspace_path(Some("dangling"), &workspace).is_err());
    }
}

#[cfg(test)]
mod tool_behavior_tests {
    use super::super::file::{
        MAX_EDIT_FILES, MAX_EDIT_TOTAL_BYTES, PreparedFile, finish_edit_file, read_file_for_edit,
        tool_view_file, tool_write_file, verify_plans_fresh, write_prepared_files_with,
    };
    use super::super::git::{
        checked_repo_file, git_raw_stdout, read_head_tail_capped, sv, tool_git_commit,
    };
    use super::super::jobs::{
        LogSink, MAX_FINISHED_JOBS, MAX_INTERACTIVE_JOBS, MAX_SYNC_WAIT_SECS, ManagedJob,
        StreamKind, StreamSummarizer, append_tail, describe_exit, effective_sync_wait_secs,
        find_managed_job, job_log_dir, job_manager, prune_finished_jobs, prune_job_logs,
        read_job_log_tail_from_source, read_job_log_tail_lines, slice_job_log_chunk,
        summarize_output_bytes, summarize_running_tail_bytes, summarize_synthetic_huge_line,
        tool_run_command, tool_run_command_audited,
    };
    use super::super::path::{
        compile_glob_ci, glob_match_ci, should_skip_dir_name, truncate_line_utf8, truncate_middle,
    };
    use super::super::search::{
        GrepState, find_by_name_with_limit, grep_one_file, parse_grep_cursor, tool_grep_search,
    };
    use super::super::*;
    use crate::util::TempDir;
    use encoding_rs::EUC_KR;
    use regex::RegexBuilder;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use tokio::sync::Notify;

    fn temp_ws() -> TempDir {
        TempDir::new("mylord-tool-test")
    }

    fn ctx_for(ws: &Path, max_output: usize) -> ToolCtx {
        ToolCtx {
            workspace: ws.to_path_buf(),
            data_dir: ws.to_path_buf(),
            shell: "/bin/bash".into(),
            shell_login: false,
            max_timeout: 60,
            max_sync_wait_secs: MAX_SYNC_WAIT_SECS,
            max_output,
            job_query: Some("job_read"),
            enabled: ALL_TOOLS.iter().map(|s| s.to_string()).collect(),
            read_only: false,
        }
    }

    fn text_of(v: &Value) -> String {
        v["content"][0]["text"].as_str().unwrap_or("").to_string()
    }

    fn is_err(v: &Value) -> bool {
        v["isError"] == json!(true)
    }

    #[test]
    fn output_buffer_keeps_the_tail_when_over_capacity() {
        let mut buf = Vec::new();
        append_tail(&mut buf, b"12345", 4);
        assert_eq!(&buf, b"2345");
        append_tail(&mut buf, b"678", 4);
        assert_eq!(&buf, b"5678");
        append_tail(&mut buf, b"0123456789", 4);
        assert_eq!(&buf, b"6789");
    }

    #[test]
    fn job_read_and_job_control_have_separate_permissions() {
        assert!(ALL_TOOLS.contains(&"job_read"));
        assert!(ALL_TOOLS.contains(&"job_control"));
        assert!(!WRITE_TOOLS.contains(&"job_read"));
        assert!(WRITE_TOOLS.contains(&"job_control"));
    }

    #[test]
    fn skip_dirs_include_btrfs_snapshots_and_caches() {
        assert!(should_skip_dir_name(".snapshots"));
        assert!(should_skip_dir_name(".cargo"));
        assert!(should_skip_dir_name(".rustup"));
        assert!(should_skip_dir_name("Trash"));
        assert!(!should_skip_dir_name("src"));
    }

    #[test]
    fn workspace_info_includes_live_hardware_and_no_new_privs() {
        let ws = temp_ws();
        let info = workspace_info(&ctx_for(ws.path(), 40_000));
        assert!(info.contains("hw:"), "{info}");
        assert!(info.contains("ram "), "{info}");
        assert!(info.contains("no_new_privs:"), "{info}");
        assert!(!info.contains("standing instructions"), "{info}");
    }

    #[test]
    fn write_and_replace_create_no_bak_files() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let w = tool_write_file(&json!({"file_path": "a.txt", "content": "hello"}), &ctx);
        assert!(!is_err(&w), "{}", text_of(&w));
        let r = tool_edit_file_audited(
            &json!({"files": [{"file_path": "a.txt", "edits": [{"target_content": "hello", "replacement_content": "world"}]}]}),
            &ctx,
        ).0;
        assert!(!is_err(&r), "{}", text_of(&r));
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "world");
        let has_bak = std::fs::read_dir(ws.path())
            .unwrap()
            .any(|e| e.unwrap().file_name().to_string_lossy().ends_with(".bak"));
        assert!(!has_bak, ".bak 파일이 생성되면 안 됩니다");
    }

    #[tokio::test]
    async fn prune_finished_jobs_caps_memory_retention_and_deletes_logs() {
        let ws = temp_ws();
        let mut ids = Vec::new();
        for i in 0..(MAX_FINISHED_JOBS + 4) {
            let id = format!("test-prune-{}-{}", uuid::Uuid::new_v4(), i);
            let lp = ws.join(format!("{i}.log"));
            std::fs::write(&lp, "old").unwrap();
            let job = Arc::new(tokio::sync::Mutex::new(ManagedJob {
                pid: 0,
                cmd_preview: "echo test".into(),
                interactive: false,
                child: None,
                stdin: None,
                stdin_closed: Arc::new(AtomicBool::new(true)),
                output_notify: Arc::new(Notify::new()),
                last_output_at: Arc::new(Mutex::new(Instant::now())),
                last_activity: Instant::now(),
                log_path: lp,
                log_sink: Arc::new(Mutex::new(LogSink::new_memory(1024))),
                stdout: Arc::new(Mutex::new(Vec::new())),
                stderr: Arc::new(Mutex::new(Vec::new())),
                stdout_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
                stderr_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
                readers: Vec::new(),
                started: Instant::now() - Duration::from_secs(100 - i as u64),
                finished_at: Some(Instant::now() - Duration::from_secs(100 - i as u64)),
                exit_code: Some(0),
                detached_readers: false,
            }));
            job_manager().lock().await.insert(id.clone(), job);
            ids.push(id);
        }
        prune_finished_jobs().await;
        {
            let mgr = job_manager().lock().await;
            let remaining = ids.iter().filter(|id| mgr.contains_key(*id)).count();
            assert!(remaining <= MAX_FINISHED_JOBS, "remaining={remaining}");
        }
        let mut mgr = job_manager().lock().await;
        for id in ids {
            mgr.remove(&id);
        }
    }

    #[tokio::test]
    async fn long_command_becomes_job_and_status_supports_log_tail_and_offset() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let started = tool_run_command(
            &json!({
                "command": "printf 'stdout-before\\n'; printf 'stderr-before\\n' >&2; sleep 2; printf 'stdout-after\\n'; printf 'stderr-after\\n' >&2",
                "wait_secs": 1
            }),
            &ctx,
        )
        .await;
        assert!(!is_err(&started), "{}", text_of(&started));
        let started_text = text_of(&started);
        assert!(
            started_text.contains("moved to background job"),
            "{started_text}"
        );
        let job_id = started_text
            .lines()
            .find_map(|line| line.strip_prefix("job_id: "))
            .expect("job id in result")
            .to_string();
        let log_path = started_text
            .lines()
            .find_map(|line| line.strip_prefix("log: "))
            .expect("log path in result")
            .to_string();
        assert!(Path::new(&log_path).exists(), "{log_path}");

        // job_read lists the running/recent job with masked command preview
        let list_txt = text_of(&tool_job_read_audited(&json!({}), &ctx).await.0);
        assert!(list_txt.contains(&job_id), "{list_txt}");

        let status = tool_job_read_audited(&json!({"job_id": job_id, "wait_secs": 5}), &ctx)
            .await
            .0;
        assert!(!is_err(&status), "{}", text_of(&status));
        let status_text = text_of(&status);
        assert!(status_text.contains("finished"), "{status_text}");
        assert!(status_text.contains("stdout-after"), "{status_text}");
        assert!(status_text.contains("stderr-after"), "{status_text}");

        let tailed = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "tail_lines": 2}), &ctx)
                .await
                .0,
        );
        assert!(
            tailed.contains("stdout-after") || tailed.contains("stderr-after"),
            "{tailed}"
        );

        let chunked = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "log_offset": 0}), &ctx)
                .await
                .0,
        );
        assert!(
            chunked.contains("next_offset:") && chunked.contains("eof: true"),
            "{chunked}"
        );

        let log = std::fs::read_to_string(&log_path).unwrap();
        assert!(
            log.contains("[stdout]") && log.contains("[stderr]"),
            "스트림 헤더 포함: {log}"
        );
        assert!(
            log.contains("stdout-before") && log.contains("stdout-after"),
            "{log}"
        );
        assert!(
            log.contains("stderr-before") && log.contains("stderr-after"),
            "{log}"
        );

        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(log_path);
    }

    #[tokio::test]
    async fn job_read_reads_memory_sink_before_file_materialization() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let id = format!("mem-job-{}", uuid::Uuid::new_v4());
        let sink = Arc::new(Mutex::new(LogSink::new_memory(4096)));
        sink.lock()
            .unwrap()
            .write_chunk(StreamKind::Stdout, b"line1\nline2\nline3\n");
        let job = Arc::new(tokio::sync::Mutex::new(ManagedJob {
            pid: 99999,
            cmd_preview: "TOKEN=*** echo hi".into(),
            interactive: false,
            child: None,
            stdin: None,
            stdin_closed: Arc::new(AtomicBool::new(true)),
            output_notify: Arc::new(Notify::new()),
            last_output_at: Arc::new(Mutex::new(Instant::now())),
            last_activity: Instant::now(),
            log_path: ws.join("never-created.log"),
            log_sink: sink,
            stdout: Arc::new(Mutex::new(b"line1\nline2\nline3\n".to_vec())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            stdout_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
            stderr_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
            readers: Vec::new(),
            started: Instant::now(),
            finished_at: Some(Instant::now()),
            exit_code: Some(0),
            detached_readers: false,
        }));
        job_manager().lock().await.insert(id.clone(), job);

        let tailed = text_of(
            &tool_job_read_audited(&json!({"job_id": id, "tail_lines": 2}), &ctx)
                .await
                .0,
        );
        assert!(tailed.contains("log: (memory)"), "{tailed}");
        assert!(
            tailed.contains("line2\nline3") && !tailed.contains("line1"),
            "{tailed}"
        );

        let off = text_of(
            &tool_job_read_audited(&json!({"job_id": id, "log_offset": 0}), &ctx)
                .await
                .0,
        );
        assert!(off.contains("eof: true") && off.contains("line1"), "{off}");

        let listed = text_of(&tool_job_read_audited(&json!({}), &ctx).await.0);
        assert!(
            listed.contains("log=memory") && listed.contains("TOKEN=***"),
            "{listed}"
        );

        job_manager().lock().await.remove(&id);
    }

    #[tokio::test]
    async fn job_kill_cleans_term_resistant_worker_after_leader_already_exited() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 2_000);
        let (_,meta) = tool_run_command_audited(&json!({"command":"(trap '' TERM; exec sleep 12) & echo $! > worker.pid; exit 0","wait_secs":1}), &ctx).await;
        let id = meta.job_id.expect("live worker keeps job registered");
        let pid: u32 = std::fs::read_to_string(ws.join("worker.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let (res, _) = tool_job_control_audited(&json!({"action":"kill","job_id":id}), &ctx).await;
        assert!(!is_err(&res), "{}", text_of(&res));
        assert!(text_of(&res).contains("force-stopped"), "{}", text_of(&res));
        assert!(
            !crate::util::is_pid_alive(pid, None),
            "worker must not outlive a confirmed stop"
        );
        job_manager().lock().await.remove(&id);
    }

    #[tokio::test]
    async fn short_single_line_respects_combined_byte_budget_and_log_pages_are_lossless() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 2_000);
        for full in [false, true] {
            let (out, meta) = tool_run_command_audited(
                &json!({"command":"printf '%08000d' 0; printf 'stderr-check' >&2","full":full}),
                &ctx,
            )
            .await;
            let msg = text_of(&out);
            let id = meta.job_id.expect("clipped output needs a job_id");
            assert!(msg.len() <= 2_000 && msg.contains(&id), "{msg}");
            let mut offset = 0;
            let mut combined = String::new();
            loop {
                let page = text_of(
                    &tool_job_read_audited(&json!({"job_id":id,"log_offset":offset}), &ctx)
                        .await
                        .0,
                );
                assert!(page.len() <= 2_000, "{} bytes", page.len());
                let next: u64 = page
                    .lines()
                    .find_map(|l| l.strip_prefix("next_offset: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                combined.push_str(page.split_once("\nlog chunk:\n").unwrap().1);
                assert!(next > offset);
                offset = next;
                if page.contains("\neof: true\n") {
                    break;
                }
            }
            assert!(combined.contains(&"0".repeat(8_000)));
            assert!(combined.contains("stderr-check"));
            job_manager().lock().await.remove(&id);
        }
    }

    #[tokio::test]
    async fn job_kill_terminates_the_managed_process_group_and_concurrent_kill_is_safe() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let started = tool_run_command(&json!({"command": "sleep 30", "wait_secs": 1}), &ctx).await;
        assert!(!is_err(&started), "{}", text_of(&started));
        let started_text = text_of(&started);
        let job_id = started_text
            .lines()
            .find_map(|line| line.strip_prefix("job_id: "))
            .expect("job id in result")
            .to_string();

        let kill_args = json!({"action": "kill", "job_id": job_id});
        let (r1, r2) = tokio::join!(
            tool_job_control_audited(&kill_args, &ctx),
            tool_job_control_audited(&kill_args, &ctx)
        );
        assert!(!is_err(&r1.0) && !is_err(&r2.0));

        let status = tool_job_read_audited(&json!({"job_id": job_id}), &ctx)
            .await
            .0;
        assert!(!is_err(&status), "{}", text_of(&status));
        assert!(text_of(&status).contains("SIGTERM"), "{}", text_of(&status));

        let job_ref = find_managed_job(&job_id).await.unwrap();
        let log_path = job_ref.lock().await.log_path.clone();
        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(log_path);
    }

    // ── 버전/레지스트리 일관성 ─────────────────────────────

    #[test]
    fn server_version_matches_cargo_version() {
        assert_eq!(SERVER_VERSION, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn every_known_tool_has_a_registry_definition() {
        let names: Vec<String> = tools_registry(false)
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect();
        assert_eq!(ALL_TOOLS.len(), 12);
        assert_eq!(WRITE_TOOLS.len(), 5);
        for removed in [
            "term_open",
            "term_send",
            "term_read",
            "term_list",
            "term_close",
            "open_target",
            "git_push",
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
            assert!(!ALL_TOOLS.contains(&removed), "ALL_TOOLS: {removed}");
            assert!(
                !names.iter().any(|name| name == removed),
                "registry: {removed}"
            );
        }
        for t in ALL_TOOLS {
            assert!(names.iter().any(|n| n == t), "정의 누락: {t}");
        }
        for n in &names {
            assert!(ALL_TOOLS.contains(&n.as_str()), "ALL_TOOLS 누락: {n}");
        }
    }

    #[test]
    fn git_read_is_read_only_safe() {
        assert!(ALL_TOOLS.contains(&"git_read"));
        assert!(!WRITE_TOOLS.contains(&"git_read"));
    }

    #[tokio::test]
    async fn native_tools_accept_null_arguments_only_for_no_argument_calls() {
        let ws = temp_ws();
        std::fs::write(ws.join("sample.rs"), "fn marker() {}\n").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        for &name in ALL_TOOLS {
            let (result, meta) = execute_tool(name, &Value::Null, &ctx).await;
            match name {
                "list_files" => {
                    assert!(
                        !is_err(&result) && text_of(&result).contains("sample.rs"),
                        "{result}"
                    );
                    assert_eq!(meta.handler.as_deref(), Some("list_dir"));
                }
                "job_read" => {
                    assert!(!is_err(&result), "{result}");
                    assert_eq!(meta.handler.as_deref(), Some("job_list"));
                }
                "get_workspace_info" => {
                    assert!(
                        !is_err(&result) && text_of(&result).contains("enabled tools (12)"),
                        "{result}"
                    );
                }
                _ => {
                    assert!(is_err(&result), "{name} {result}");
                    assert_eq!(text_of(&result), "arguments must be an object", "{name}");
                }
            }
        }
    }

    #[tokio::test]
    async fn native_optional_null_fields_match_omission() {
        let ws = temp_ws();
        let file = ws.join("sample.rs");
        let original = "fn before() {}\n";
        std::fs::write(&file, original).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        for (name, with_null, omitted, handler) in [
            (
                "code_read",
                json!({"file_path": "sample.rs", "name": null}),
                json!({"file_path": "sample.rs"}),
                "code_outline",
            ),
            (
                "list_files",
                json!({"path": ".", "pattern": null}),
                json!({"path": "."}),
                "list_dir",
            ),
        ] {
            let (actual, meta) = execute_tool(name, &with_null, &ctx).await;
            let (expected, _) = execute_tool(name, &omitted, &ctx).await;
            assert!(!is_err(&actual), "{name} {actual}");
            assert_eq!(meta.handler.as_deref(), Some(handler), "{name}");
            assert_eq!(actual, expected, "{name}");
        }

        let mut args = json!({"files": [{"file_path": "sample.rs", "edits": [
            {"target_content": "before", "replacement_content": "after"}
        ]}]});
        let expected = execute_tool("edit_file", &args, &ctx).await.0;
        assert!(!is_err(&expected), "{expected}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "fn after() {}\n");

        std::fs::write(&file, original).unwrap();
        args["files"][0]["edits"][0]["start_line"] = Value::Null;
        args["files"][0]["edits"][0]["end_line"] = Value::Null;
        args["files"][0]["edits"][0]["allow_multiple"] = Value::Null;
        let normalized_edit = super::super::normalize_arguments("edit_file", &args).unwrap();
        let edit_obj = normalized_edit["files"][0]["edits"][0].as_object().unwrap();
        assert!(!edit_obj.contains_key("start_line"));
        assert!(!edit_obj.contains_key("end_line"));
        assert!(!edit_obj.contains_key("allow_multiple"));
        let actual = execute_tool("edit_file", &args, &ctx).await.0;
        assert_eq!(actual, expected);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "fn after() {}\n");

        let view_with_null = json!({"files": [
            {"file_path": "sample.rs", "start_line": null, "end_line": null, "tail": null}
        ]});
        let view_omitted = json!({"files": [{"file_path": "sample.rs"}]});
        let normalized_view =
            super::super::normalize_arguments("view_file", &view_with_null).unwrap();
        let view_obj = normalized_view["files"][0].as_object().unwrap();
        assert!(!view_obj.contains_key("start_line"));
        assert!(!view_obj.contains_key("end_line"));
        assert!(!view_obj.contains_key("tail"));
        assert_eq!(
            execute_tool("view_file", &view_with_null, &ctx).await.0,
            execute_tool("view_file", &view_omitted, &ctx).await.0
        );

        // 중첩 필수 키 null과 미등록 키 null은 제거되지 않고 거절되어야 한다.
        assert_eq!(
            super::super::normalize_arguments(
                "edit_file",
                &json!({"files": [{"file_path": "sample.rs", "edits": [
                    {"target_content": null, "replacement_content": "x"}
                ]}]}),
            )
            .unwrap_err(),
            "target_content is required"
        );
        assert_eq!(
            super::super::normalize_arguments(
                "edit_file",
                &json!({"files": [{"file_path": "sample.rs", "edits": [
                    {"target_content": "a", "replacement_content": "b", "bogus": null}
                ]}]}),
            )
            .unwrap_err(),
            "unexpected option for this action"
        );
        assert_eq!(
            super::super::normalize_arguments(
                "view_file",
                &json!({"files": [{"file_path": null}]}),
            )
            .unwrap_err(),
            "file_path is required"
        );
        assert_eq!(
            super::super::normalize_arguments(
                "view_file",
                &json!({"files": [{"file_path": "sample.rs", "bogus": null}]}),
            )
            .unwrap_err(),
            "unexpected option for this action"
        );
    }

    #[tokio::test]
    async fn native_actions_reject_misplaced_arguments() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let unexpected = "unexpected option for this action";
        let query_only = "job_read accepts query options only";
        let stdin_required = "expected kill or stdin with input and/or eof=true";
        for (name, args, error) in [
            ("list_files", json!({"dir_path": "."}), "use path"),
            (
                "list_files",
                json!({"search_dir": ".", "pattern": "*.rs"}),
                "use path",
            ),
            (
                "list_files",
                json!({"pattern": "*.rs", "max_depth": 2}),
                unexpected,
            ),
            (
                "job_read",
                json!({"job_id": "missing", "input": "x"}),
                query_only,
            ),
            (
                "job_read",
                json!({"job_id": "missing", "eof": true}),
                query_only,
            ),
            (
                "job_read",
                json!({"job_id": "missing", "input": null}),
                query_only,
            ),
            (
                "job_read",
                json!({"job_id": "missing", "eof": null}),
                query_only,
            ),
            ("job_read", json!({"wait_secs": 1}), unexpected),
            (
                "code_read",
                json!({"file_path": "sample.rs", "start_line": 1}),
                unexpected,
            ),
            (
                "git_read",
                json!({"action": "unknown"}),
                "invalid git_read action",
            ),
            (
                "git_read",
                json!({"action": "status", "file_path": "sample.rs"}),
                unexpected,
            ),
            (
                "git_read",
                json!({"action": "diff", "include_head": true}),
                unexpected,
            ),
            (
                "git_read",
                json!({"action": "log", "stat_only": true}),
                unexpected,
            ),
            (
                "job_control",
                json!({"action": "kill", "job_id": "missing", "wait_secs": 1}),
                unexpected,
            ),
            (
                "job_control",
                json!({"action": "stdin", "job_id": "missing"}),
                stdin_required,
            ),
            (
                "job_control",
                json!({"action": "stdin", "job_id": "missing", "input": null, "eof": false}),
                stdin_required,
            ),
        ] {
            let (result, meta) = execute_tool(name, &args, &ctx).await;
            assert!(is_err(&result), "{name} {args} {result}");
            assert_eq!(text_of(&result), error, "{name} {args}");
            assert!(meta.handler.is_none(), "{name} {args}");
        }
    }

    #[tokio::test]
    async fn execute_tool_rejects_all_write_tools_in_read_only_mode() {
        let ws = temp_ws();
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.read_only = true;
        let file = ws.join("sample.txt");
        std::fs::write(&file, "before").unwrap();

        for (name, args) in [
            (
                "write_to_file",
                json!({"file_path": "sample.txt", "content": "after"}),
            ),
            (
                "edit_file",
                json!({"files": [{"file_path": "sample.txt", "edits": [
                    {"target_content": "before", "replacement_content": "after"}
                ]}]}),
            ),
            (
                "run_command",
                json!({"command": "printf after > sample.txt"}),
            ),
            (
                "job_control",
                json!({"action": "kill", "job_id": "missing"}),
            ),
            (
                "git_commit",
                json!({"message": "blocked", "stage_all": true}),
            ),
        ] {
            let (result, meta) = execute_tool(name, &args, &ctx).await;
            assert!(is_err(&result), "{name} {result}");
            assert_eq!(
                text_of(&result),
                format!("read_only mode: tool not enabled: {name}")
            );
            assert!(meta.handler.is_none(), "{name}");
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "before");
    }

    #[test]
    fn summarizes_native_arguments_without_logging_search_or_stdin_secrets() {
        for (name, args, expected) in [
            ("get_workspace_info", json!({}), ""),
            (
                "list_files",
                json!({"path": "src", "max_depth": 2}),
                r#"path="src" max_depth=2"#,
            ),
            (
                "grep_search",
                json!({"query": "needle", "files_only": true}),
                r#"query="needle" files_only=true"#,
            ),
            (
                "view_file",
                json!({"files": [{"file_path": "a"}, {"file_path": "b"}]}),
                "files=2",
            ),
            (
                "code_read",
                json!({"file_path": "src/lib.rs", "name": "entry"}),
                r#"file_path="src/lib.rs" name="entry""#,
            ),
            (
                "code_read",
                json!({"file_path": "src/lib.rs", "names": ["entry", "helper"]}),
                r#"file_path="src/lib.rs" names=2"#,
            ),
            (
                "job_read",
                json!({"job_id": "a", "wait_secs": 5, "full": true}),
                r#"job_id="a" wait_secs=5 full=true"#,
            ),
            (
                "git_read",
                json!({"action": "diff", "repo_path": "repo", "file_path": "a", "stat_only": true}),
                r#"action="diff" repo_path="repo" file_path="a" stat_only=true"#,
            ),
            (
                "git_read",
                json!({"action": "status", "include_head": true}),
                r#"action="status" include_head=true"#,
            ),
            (
                "write_to_file",
                json!({"file_path": "a", "content": "private"}),
                r#"file_path="a""#,
            ),
            (
                "edit_file",
                json!({"files": [{"edits": [{}, {}]}, {"edits": [{}]}]}),
                "files=2 edits=3",
            ),
            (
                "run_command",
                json!({"command": "printf ok", "wait_secs": 1}),
                r#"command="printf ok" wait_secs=1"#,
            ),
            (
                "job_control",
                json!({"action": "stdin", "job_id": "a", "input": "비밀", "eof": true}),
                r#"action="stdin" job_id="a" input_bytes=6 eof=true"#,
            ),
            (
                "git_commit",
                json!({"message": "change", "repo_path": "repo"}),
                r#"message="change" repo_path="repo""#,
            ),
        ] {
            assert_eq!(summarize_args(name, &args), expected, "{name}");
        }
        let pattern = summarize_args(
            "list_files",
            &json!({"path": ".", "pattern": "TOKEN=secret-value"}),
        );
        assert!(
            pattern.contains(r#"path="." pattern="TOKEN=***""#),
            "{pattern}"
        );
    }

    #[test]
    fn legacy_tool_migration_maps_every_removed_name_and_deduplicates_in_config_order() {
        for (old, replacement) in [
            ("list_dir", "list_files"),
            ("find_by_name", "list_files"),
            ("code_outline", "code_read"),
            ("read_symbol", "code_read"),
            ("replace_file_content", "edit_file"),
            ("multi_replace", "edit_file"),
            ("job_list", "job_read"),
            ("job_status", "job_read / job_control"),
            ("job_kill", "job_control"),
            ("git_status", "git_read"),
            ("git_diff", "git_read"),
            ("git_log", "git_read"),
        ] {
            assert_eq!(legacy_tool_replacement(old), Some(replacement), "{old}");
        }
        assert_eq!(legacy_tool_replacement("list_files"), None);
        assert_eq!(legacy_tool_replacement("other"), None);
        let disabled = [
            " git_log ",
            "list_dir",
            "git_log",
            "view_file",
            "other",
            "find_by_name",
            "list_dir ",
            "job_status",
            " job_status ",
            "",
        ]
        .map(str::to_owned);
        assert_eq!(
            legacy_disabled_tools(&disabled),
            [
                ("git_log", "git_read"),
                ("list_dir", "list_files"),
                ("find_by_name", "list_files"),
                ("job_status", "job_read / job_control"),
            ]
        );
    }

    // ── Job 로그 위치·정리·종료 표시 ───────────────────────

    #[test]
    fn job_log_dir_follows_the_data_dir_of_the_context() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let dir = job_log_dir(&ctx).unwrap();
        assert_eq!(dir, ws.join("jobs"));
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn exit_description_names_signals() {
        assert_eq!(describe_exit(0), "exit code 0");
        assert_eq!(describe_exit(3), "exit code 3");
        assert_eq!(describe_exit(-15), "terminated by signal 15/SIGTERM");
        assert_eq!(describe_exit(-9), "terminated by signal 9/SIGKILL");
        assert_eq!(describe_exit(-40), "terminated by signal 40/SIG#40");
    }

    #[tokio::test]
    async fn run_command_reports_exit_code_and_signal_without_creating_log() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let code = text_of(&tool_run_command(&json!({"command": "exit 3"}), &ctx).await);
        assert!(code.contains("[exit 3]"), "{code}");
        let sig = text_of(&tool_run_command(&json!({"command": "kill -9 $$"}), &ctx).await);
        assert!(sig.contains("[terminated by signal 9/SIGKILL]"), "{sig}");
        assert!(
            !ws.join("jobs").exists(),
            "빨리 끝난 명령은 jobs/ 폴더 자체도 생성하지 않아야 함"
        );
    }

    #[test]
    fn summarize_args_keeps_int_wait_secs_and_masks_secrets() {
        let s = summarize_args(
            "run_command",
            &json!({"command": "TOKEN=supersecret cargo test", "wait_secs": 30}),
        );
        assert!(s.contains("wait_secs=30"), "{s}");
        assert!(s.contains("TOKEN=***") && !s.contains("supersecret"), "{s}");
    }

    #[test]
    fn truncate_middle_never_lengthens_short_max() {
        let s = "abcdefghijklmnopqrstuvwxyz".to_string();
        let t = truncate_middle(s.clone(), 10);
        assert!(t.len() <= 10, "{t}");
        assert!(t.len() < s.len());
    }

    #[test]
    fn prune_job_logs_removes_only_old_logs() {
        use std::time::SystemTime;
        let dir = temp_ws();
        let old_time = SystemTime::now() - Duration::from_secs(30 * 86_400);
        let age = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, "x").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(old_time)
                .unwrap();
        };
        age("old.log");
        age("old.txt");
        std::fs::write(dir.join("new.log"), "x").unwrap();
        assert_eq!(prune_job_logs(dir.path(), 0), 0, "0 이면 자동 삭제 안 함");
        assert!(dir.join("old.log").exists());
        assert_eq!(prune_job_logs(dir.path(), 14), 1);
        assert!(!dir.join("old.log").exists());
        assert!(dir.join("old.txt").exists() && dir.join("new.log").exists());
    }

    // ── view_file tail ────────────────────────────────────

    fn numbered(n: usize) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect()
    }

    #[test]
    fn tail_returns_last_lines_with_real_numbers() {
        let ws = temp_ws();
        std::fs::write(ws.join("a.log"), numbered(10)).unwrap();
        let out = text_of(&tool_view_file(
            &json!({"file_path": "a.log", "tail": 3}),
            &ctx_for(ws.path(), 40_000),
        ));
        assert!(out.contains("lines 8-10/10 (tail)"), "{out}");
        assert!(out.contains("8: line 8\n9: line 9\n10: line 10"), "{out}");
        assert!(!out.contains("7: line 7"), "{out}");
    }

    #[test]
    fn tail_larger_than_file_and_ignored_with_start_line() {
        let ws = temp_ws();
        std::fs::write(ws.join("a.log"), numbered(4)).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        let all = text_of(&tool_view_file(
            &json!({"file_path": "a.log", "tail": 100}),
            &ctx,
        ));
        assert!(all.contains("lines 1-4/4 (tail)"), "{all}");
        let ranged = text_of(&tool_view_file(
            &json!({"file_path": "a.log", "tail": 1, "start_line": 2, "end_line": 3}),
            &ctx,
        ));
        assert!(
            ranged.contains("lines 2-3/4") && !ranged.contains("(tail)"),
            "{ranged}"
        );
    }

    #[test]
    fn tail_handles_missing_trailing_newline_and_empty_file() {
        let ws = temp_ws();
        std::fs::write(ws.join("n.log"), "a\nb\nc").unwrap();
        std::fs::write(ws.join("e.log"), "").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        let out = text_of(&tool_view_file(
            &json!({"file_path": "n.log", "tail": 2}),
            &ctx,
        ));
        assert!(
            out.contains("lines 2-3/3") && out.ends_with("3: c\n"),
            "{out}"
        );
        let empty = text_of(&tool_view_file(
            &json!({"file_path": "e.log", "tail": 5}),
            &ctx,
        ));
        assert!(empty.contains("(empty file)"), "{empty}");
    }

    #[test]
    fn tail_keeps_newest_lines_when_output_limit_is_hit() {
        let ws = temp_ws();
        let body: String = (1..=50).map(|i| format!("aaaaaaaaaa {i}\n")).collect();
        std::fs::write(ws.join("big.log"), body).unwrap();
        let out = text_of(&tool_view_file(
            &json!({"file_path": "big.log", "tail": 50}),
            &ctx_for(ws.path(), 200),
        ));
        assert!(out.contains("50: aaaaaaaaaa 50"), "{out}");
        assert!(out.contains("older line(s) omitted"), "{out}");
        assert!(!out.contains("\n1: aaaaaaaaaa 1\n"), "{out}");
    }

    #[test]
    fn tail_streams_large_files_over_2mb() {
        let ws = temp_ws();
        let n = 300_000;
        std::fs::write(ws.join("huge.log"), numbered(n)).unwrap();
        assert!(std::fs::metadata(ws.join("huge.log")).unwrap().len() > 2 * 1024 * 1024);
        let out = text_of(&tool_view_file(
            &json!({"file_path": "huge.log", "tail": 5}),
            &ctx_for(ws.path(), 40_000),
        ));
        assert!(out.contains("lines 299996-300000/300000 (tail)"), "{out}");
        assert!(out.ends_with("300000: line 300000\n"), "{out}");
    }

    #[test]
    fn tail_caps_scan_window_at_16mb_for_newline_free_file() {
        let ws = temp_ws();
        let size = 18 * 1024 * 1024;
        std::fs::write(ws.join("nonl.log"), vec![b'x'; size]).unwrap();
        let out = text_of(&tool_view_file(
            &json!({"file_path": "nonl.log", "tail": 5}),
            &ctx_for(ws.path(), 1024),
        ));
        assert!(out.contains("capped at 16 MiB"), "{out}");
        assert!(out.len() <= 1024 + 512, "output too large: {}", out.len());
    }

    #[test]
    fn tail_widens_window_for_long_lines() {
        let ws = temp_ws();
        let long = "x".repeat(1000);
        let body: String = (1..=3000).map(|i| format!("{i} {long}\n")).collect();
        std::fs::write(ws.join("wide.log"), body).unwrap();
        let out = text_of(&tool_view_file(
            &json!({"file_path": "wide.log", "tail": 1000}),
            &ctx_for(ws.path(), 10_000_000),
        ));
        assert!(out.contains("lines 2001-3000/3000 (tail)"), "{out}");
        assert_eq!(out.lines().count(), 1001, "헤더 1줄 + 본문 1000줄");
    }

    // ── 파일·검색·심볼 도구의 실제 호출 경로 회귀 검사 ────────────────

    #[tokio::test]
    async fn stage2_exact_file_paths_and_grep_cursors() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("report.txt"), "old\n").unwrap();
        for name in ["report.txt ", " report.txt"] {
            let (written, _) = execute_tool(
                "write_to_file",
                &json!({"file_path":name,
                "overwrite":false,"content":"old\nmatch one\nmatch two\n"}),
                &ctx,
            )
            .await;
            assert!(!is_err(&written), "{written}");
            let (edit, _) = execute_tool(
                "edit_file",
                &json!({"files":[{"file_path":name,
                "edits":[{"target_content":"old","replacement_content":"new"}]}]}),
                &ctx,
            )
            .await;
            assert!(!is_err(&edit), "{edit}");
            let (view, _) =
                execute_tool("view_file", &json!({"files":[{"file_path":name}]}), &ctx).await;
            assert!(
                !is_err(&view) && text_of(&view).contains("1: new"),
                "{view}"
            );
            let (res, _) = execute_tool(
                "grep_search",
                &json!({"search_dir":name,"query":"match",
                "cursor":format!("{name}:2")}),
                &ctx,
            )
            .await;
            let output = text_of(&res);
            assert!(
                !is_err(&res) && output.contains("match two") && !output.contains("match one"),
                "{res}"
            );
        }
        assert_eq!(std::fs::read(ws.join("report.txt")).unwrap(), b"old\n");
    }

    #[tokio::test]
    async fn stage2_utf16_edits_preserve_unrelated_bytes() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let file = ws.join("wide.txt");
        for be in [false, true] {
            let encode = |units: &[u16]| {
                units
                    .iter()
                    .flat_map(|u| if be { u.to_be_bytes() } else { u.to_le_bytes() })
                    .collect::<Vec<_>>()
            };
            // 두 번째 U+FEFF는 BOM이 아니라 보존해야 하는 본문이다.
            let prefix = encode(&[0xfeff, 0xfeff, 0x61, 0x0a]);
            for suffix in [encode(&[0xd800]), vec![0x55], encode(&[0xdc00])] {
                let mut bytes = prefix.clone();
                bytes.extend(suffix);
                std::fs::write(&file, &bytes).unwrap();
                let (view, _) =
                    execute_tool("view_file", &json!({"file_path":"wide.txt"}), &ctx).await;
                assert!(
                    !is_err(&view) && text_of(&view).contains('\u{fffd}'),
                    "{view}"
                );
                for replacement in ["a", "b"] {
                    let (edit, _) = execute_tool(
                        "edit_file",
                        &json!({"files":[{"file_path":"wide.txt","edits":[
                        {"target_content":"a","replacement_content":replacement}]}]}),
                        &ctx,
                    )
                    .await;
                    assert!(is_err(&edit), "{edit}");
                    assert_eq!(std::fs::read(&file).unwrap(), bytes);
                }
            }
            let units = [0xfeff, 0xfeff, 0x61, 0x0a, 0xd83d, 0xde80, 0xfffd];
            std::fs::write(&file, encode(&units)).unwrap();
            let (edit, _) = execute_tool(
                "edit_file",
                &json!({"files":[{"file_path":"wide.txt","edits":[
                {"target_content":"a","replacement_content":"b"}]}]}),
                &ctx,
            )
            .await;
            assert!(!is_err(&edit), "{edit}");
            let mut expected = units;
            expected[2] = 0x62;
            assert_eq!(std::fs::read(&file).unwrap(), encode(&expected));
        }
    }

    #[tokio::test]
    async fn stage2_typescript_object_return_type_precedes_body() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let source = "function options(): { port: number } {
  return {port: 1};
}
function separate() {}
class S {
  opts(): { port: {n:number} }
  {
    return {port: {n:2}};
  }
}
function overload(): {
  flag: boolean
};
function next() {}
function promised(): Promise<{port:number}> {
  return Promise.resolve({port:3});
}
function declaration(): { x: number }
function another() {}
";
        std::fs::write(ws.join("options.ts"), source).unwrap();
        for (symbol, range, body, excluded) in [
            ("options", "1-3", "return {port: 1}", "separate"),
            ("S.opts", "6-9", "return {port: {n:2}}", "overload"),
            ("overload", "11-13", "flag: boolean", "next"),
            ("promised", "15-17", "Promise.resolve", "declaration"),
            ("declaration", "18-18 (est)", "x: number", "another"),
        ] {
            let (res, _) = execute_tool(
                "code_read",
                &json!({"file_path":"options.ts","name":symbol}),
                &ctx,
            )
            .await;
            let text = text_of(&res);
            assert!(
                !is_err(&res)
                    && text.contains(&format!("lines {range}\n"))
                    && text.contains(body)
                    && !text.contains(excluded),
                "{res}"
            );
        }
    }

    #[tokio::test]
    async fn stage2_single_file_grep_honors_include_in_both_modes() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::create_dir(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/Mixed.TS"), "needle\nneedle\n").unwrap();
        for files_only in [true, false] {
            for (pattern, included) in [("*.rs", false), ("*.rs,*.ts", true), ("src/*.ts", false)] {
                for search_dir in ["src", "src/Mixed.TS"] {
                    let (res, _) = execute_tool(
                        "grep_search",
                        &json!({"search_dir":search_dir,
                        "include":pattern, "query":"needle", "files_only":files_only}),
                        &ctx,
                    )
                    .await;
                    assert!(
                        !is_err(&res) && text_of(&res).contains("Mixed.TS") == included,
                        "{res}"
                    );
                }
            }
        }
    }

    #[test]
    fn grep_include_filters_by_file_name() {
        let ws = temp_ws();
        std::fs::write(ws.join("a.rs"), "needle\n").unwrap();
        std::fs::write(ws.join("b.txt"), "needle\n").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        let all = text_of(&tool_grep_search(&json!({"query": "needle"}), &ctx));
        assert!(all.contains("a.rs") && all.contains("b.txt"), "{all}");
        assert!(all.starts_with("2 hit(s) in 2 file(s)"), "{all}");
        let only_rs = text_of(&tool_grep_search(
            &json!({"query": "needle", "include": "*.rs"}),
            &ctx,
        ));
        assert!(
            only_rs.contains("a.rs") && !only_rs.contains("b.txt"),
            "{only_rs}"
        );
        let multi = text_of(&tool_grep_search(
            &json!({"query": "needle", "include": "*.rs, *.txt"}),
            &ctx,
        ));
        assert!(multi.contains("a.rs") && multi.contains("b.txt"), "{multi}");
        assert!(glob_match_ci("*.rs", "main.rs"));
    }

    #[test]
    fn grep_context_lines_and_separator() {
        let ws = temp_ws();
        let body = "a\nb\nNEEDLE\nd\ne\nf\ng\nNEEDLE\ni\n";
        std::fs::write(ws.join("c.rs"), body).unwrap();
        let out = text_of(&tool_grep_search(
            &json!({"query": "NEEDLE", "context": 1}),
            &ctx_for(ws.path(), 40_000),
        ));
        assert!(out.contains("c.rs-2- b"), "{out}");
        assert!(out.contains("c.rs:3: NEEDLE"), "{out}");
        assert!(out.contains("c.rs-4- d"), "{out}");
        assert!(out.contains("\n--\n"), "떨어진 묶음 사이 구분선: {out}");
        assert!(
            out.contains("c.rs-7- g")
                && out.contains("c.rs:8: NEEDLE")
                && out.contains("c.rs-9- i"),
            "{out}"
        );
        assert!(!out.contains("c.rs-5- e"), "{out}");
    }

    #[test]
    fn grep_context_merges_adjacent_groups() {
        let ws = temp_ws();
        std::fs::write(ws.join("m.rs"), "NEEDLE\nx\nNEEDLE\n").unwrap();
        let out = text_of(&tool_grep_search(
            &json!({"query": "NEEDLE", "context": 1}),
            &ctx_for(ws.path(), 40_000),
        ));
        assert!(!out.contains("\n--\n"), "겹치는 묶음은 합쳐야 함: {out}");
        assert_eq!(out.matches("m.rs:").count(), 2, "{out}");
    }

    #[test]
    fn grep_covers_extensionless_names_but_not_dotenv_or_binaries() {
        let ws = temp_ws();
        std::fs::write(ws.join("Makefile"), "needle: all\n").unwrap();
        std::fs::write(ws.join("Dockerfile"), "RUN needle\n").unwrap();
        std::fs::write(ws.join(".env"), "needle=secret\n").unwrap();
        std::fs::write(ws.join("prod.env"), "needle=secret2\n").unwrap();
        std::fs::write(ws.join("blob"), b"needle\0\0\x01\x02").unwrap();
        std::fs::write(ws.join("data.bin"), b"needle\0\0\x01\x02").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        let out = text_of(&tool_grep_search(&json!({"query": "needle"}), &ctx));
        assert!(
            out.contains("Makefile") && out.contains("Dockerfile"),
            "{out}"
        );
        assert!(
            !out.contains(".env")
                && !out.contains("prod.env")
                && !out.contains("blob")
                && !out.contains("data.bin"),
            "{out}"
        );
        // include 를 줘도 바이너리는 건너뛴다
        let inc = text_of(&tool_grep_search(
            &json!({"query": "needle", "include": "*"}),
            &ctx,
        ));
        assert!(!inc.contains("blob") && !inc.contains("data.bin"), "{inc}");
        assert!(inc.contains(".env"), "명시적 include 는 허용: {inc}");
    }

    #[test]
    fn grep_reports_cap_beyond_150_hits() {
        let ws = temp_ws();
        let body: String = (0..200).map(|i| format!("needle {i}\n")).collect();
        std::fs::write(ws.join("many.txt"), body).unwrap();
        let out = text_of(&tool_grep_search(
            &json!({"query": "needle"}),
            &ctx_for(ws.path(), 1_000_000),
        ));
        assert!(out.starts_with("150 hit(s) in 1 file(s)"), "{out}");
        assert!(out.contains("capped at 150 hits"), "{out}");
    }

    #[test]
    fn grep_exactly_150_hits_is_not_reported_as_capped() {
        let ws = temp_ws();
        let body: String = (0..150).map(|i| format!("needle {i}\n")).collect();
        std::fs::write(ws.join("exact.txt"), body).unwrap();
        let out = text_of(&tool_grep_search(
            &json!({"query": "needle"}),
            &ctx_for(ws.path(), 1_000_000),
        ));
        assert!(!out.contains("capped"), "{out}");
    }

    #[test]
    fn grep_respects_output_limit_and_header_matches_shown_hits() {
        let ws = temp_ws();
        let body: String = (0..100).map(|i| format!("needle {i}\n")).collect();
        std::fs::write(ws.join("o.txt"), body).unwrap();
        let ctx = ctx_for(ws.path(), 300);
        let out = text_of(&tool_grep_search(&json!({"query": "needle"}), &ctx));
        assert!(out.contains("output limit reached"), "{out}");
        assert!(out.len() < 600, "{}", out.len());
        let actual_lines = out.lines().filter(|l| l.starts_with("o.txt:")).count();
        assert!(
            out.starts_with(&format!("{actual_lines} hit(s) in 1 file(s)")),
            "header mismatch: actual={actual_lines}, out={out}"
        );
        let none = text_of(&tool_grep_search(&json!({"query": "zzz-not-here"}), &ctx));
        assert_eq!(none, "no matches");
    }

    #[test]
    fn grep_rejects_empty_query_and_bad_regex() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        assert!(is_err(&tool_grep_search(&json!({"query": ""}), &ctx)));
        assert!(is_err(&tool_grep_search(
            &json!({"query": "(", "is_regex": true}),
            &ctx
        )));
    }

    // ── 단일 파일 편집 및 입력 검증 ─────────────────────────

    #[test]
    fn replace_requires_unique_match_unless_allowed() {
        let ws = temp_ws();
        std::fs::write(ws.join("r.txt"), "foo\nfoo\n").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        let args = json!({"files": [{"file_path": "r.txt", "edits": [
            {"target_content": "foo", "replacement_content": "bar"}
        ]}]});
        let rejected = tool_edit_file_audited(&args, &ctx).0;
        assert!(is_err(&rejected) && text_of(&rejected).contains("matches 2 times"));
        assert_eq!(
            std::fs::read_to_string(ws.join("r.txt")).unwrap(),
            "foo\nfoo\n"
        );
        let multi = json!({"files": [{"file_path": "r.txt", "edits": [
            {"target_content": "foo", "replacement_content": "bar", "allow_multiple": true}
        ]}]});
        assert!(!is_err(&tool_edit_file_audited(&multi, &ctx).0));
        assert_eq!(
            std::fs::read_to_string(ws.join("r.txt")).unwrap(),
            "bar\nbar\n"
        );
    }

    #[tokio::test]
    async fn edit_file_edits_are_atomic_and_reject_conflicts() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("m.txt"), "alpha\nbeta\ngamma\n").unwrap();

        // edits + target_content 동시 거부
        let conflict = execute_tool(
            "edit_file",
            &json!({"files": [{"file_path": "m.txt", "edits": [
                {"target_content": "beta", "replacement_content": "B"}
            ]}], "target_content": "alpha", "replacement_content": "A"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&conflict), "{conflict}");
        assert_eq!(text_of(&conflict), "unexpected option for this action");
        // 빈 edits 거부
        assert!(is_err(
            &tool_edit_file_audited(
                &json!({"files": [{"file_path": "m.txt", "edits": []}]}),
                &ctx
            )
            .0
        ));
        // 두 번째 edit 실패 시 원본 보존
        assert!(is_err(
            &tool_edit_file_audited(
                &json!({"files": [{"file_path": "m.txt", "edits": [
                    {"target_content": "alpha", "replacement_content": "A"},
                    {"target_content": "missing", "replacement_content": "X"}
                ]}]}),
                &ctx
            )
            .0
        ));
        assert_eq!(
            std::fs::read_to_string(ws.join("m.txt")).unwrap(),
            "alpha\nbeta\ngamma\n"
        );
        // 모두 성공 시 1회 원자적 반영
        let ok = tool_edit_file_audited(
            &json!({"files": [{"file_path": "m.txt", "edits": [
                {"target_content": "alpha", "replacement_content": "A"},
                {"target_content": "gamma", "replacement_content": "C"}
            ]}]}),
            &ctx,
        )
        .0;
        assert!(!is_err(&ok), "{}", text_of(&ok));
        assert_eq!(
            std::fs::read_to_string(ws.join("m.txt")).unwrap(),
            "A\nbeta\nC\n"
        );
    }

    #[test]
    fn replace_preserves_mixed_line_endings_and_guards_cp949_and_start_line() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        // 혼합 줄바꿈 + 단독 CR 보존
        std::fs::write(ws.join("mix.txt"), "a\nb\r\nc\rd\n").unwrap();
        let res = tool_edit_file_audited(
            &json!({"files": [{"file_path": "mix.txt", "edits": [{"target_content": "b", "replacement_content": "B"}]}]}),
            &ctx,
        ).0;
        assert!(!is_err(&res), "{}", text_of(&res));
        assert_eq!(
            std::fs::read(ws.join("mix.txt")).unwrap(),
            b"a\nB\r\nc\rd\n"
        );

        // start_line > total 오류
        assert!(is_err(&tool_edit_file_audited(
            &json!({"files": [{"file_path": "mix.txt", "edits": [{"target_content": "a", "replacement_content": "A", "start_line": 99}]}]}),
            &ctx
        ).0));

        // CP949 비매핑 문자(이모지) 치환 시 오류 중단 + 원본 보존
        let (encoded, _, _) = EUC_KR.encode("안녕 세상");
        std::fs::write(ws.join("cp949.txt"), encoded.as_ref()).unwrap();
        let bad = tool_edit_file_audited(
            &json!({"files": [{"file_path": "cp949.txt", "edits": [{"target_content": "세상", "replacement_content": "😀"}]}]}),
            &ctx,
        ).0;
        assert!(is_err(&bad), "{}", text_of(&bad));
        assert_eq!(
            std::fs::read(ws.join("cp949.txt")).unwrap(),
            encoded.as_ref()
        );
    }

    #[test]
    fn file_tools_refuse_paths_outside_workspace() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        assert!(is_err(&tool_view_file(
            &json!({"file_path": "/etc/hostname"}),
            &ctx
        )));
        assert!(is_err(&tool_view_file(
            &json!({"file_path": "../x", "tail": 3}),
            &ctx
        )));
        assert!(is_err(&tool_grep_search(
            &json!({"query": "a", "search_dir": "/etc"}),
            &ctx
        )));
    }

    // ── Git 도구 ───────────────────────────────────────────

    fn git_cmd(dir: &Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@localhost"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?} 실패");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_symlink_commit_and_log_use_link_not_target() {
        use std::os::unix::fs::symlink;
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::create_dir(ws.join("dir")).unwrap();
        std::fs::write(ws.join("dir/file"), "original").unwrap();
        symlink("dir/file", ws.join("link")).unwrap();
        symlink("dir", ws.join("folder")).unwrap();
        let result = tool_git_commit(
            &json!({"message":"links only","init":true,"files":["link","folder"]}),
            &ctx,
        )
        .await;
        assert!(!is_err(&result), "{}", text_of(&result));
        let (ok, files, err) = git_raw_stdout(&sv(&["ls-files"]), ws.path()).await.unwrap();
        assert!(ok, "{err}");
        assert_eq!(files, b"folder\nlink\n");
        let log = tool_git_read_audited(&json!({"action":"log","file_path":"link"}), &ctx)
            .await
            .0;
        assert!(text_of(&log).contains("links only"), "{}", text_of(&log));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_files_rejects_deleted_subtree_but_allows_exact_deletions_and_gitlink() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let repo = ws.path();
        git_cmd(repo, &["init", "-q"]);
        std::fs::create_dir(repo.join("gone")).unwrap();
        for name in ["gone/a", "gone/b", "other"] {
            std::fs::write(repo.join(name), name).unwrap();
        }
        git_cmd(repo, &["add", "-A"]);
        git_cmd(repo, &["commit", "-qm", "fixture"]);
        let (_, head, _) = git_raw_stdout(&sv(&["rev-parse", "HEAD"]), repo)
            .await
            .unwrap();
        let id = std::str::from_utf8(&head).unwrap().trim();
        git_cmd(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{id},submodule"),
            ],
        );
        git_cmd(repo, &["commit", "-qm", "fixture gitlink"]);
        std::fs::remove_dir_all(repo.join("gone")).unwrap();
        std::fs::write(repo.join("other"), "pending").unwrap();
        git_cmd(repo, &["add", "other"]);
        let blocked = tool_git_commit(&json!({"files":["gone"]}), &ctx).await;
        assert!(is_err(&blocked) && text_of(&blocked).contains("individual files"));
        // Replacing an indexed directory with a file is still a recursive deletion.
        std::fs::write(repo.join("gone"), "replacement").unwrap();
        assert!(is_err(
            &tool_git_commit(&json!({"files":["gone"]}), &ctx).await
        ));
        std::fs::remove_file(repo.join("gone")).unwrap();
        let (_, staged, _) = git_raw_stdout(&sv(&["diff", "--cached", "--name-only", "-z"]), repo)
            .await
            .unwrap();
        assert_eq!(staged, b"other\0");
        let result = tool_git_commit(&json!({"files":["gone/a", "submodule"]}), &ctx).await;
        assert!(!is_err(&result), "{}", text_of(&result));
        let (_, tree, _) =
            git_raw_stdout(&sv(&["ls-tree", "-r", "-z", "--name-only", "HEAD"]), repo)
                .await
                .unwrap();
        assert_eq!(tree, b"gone/b\0other\0");
    }

    #[tokio::test]
    async fn git_exact_whitespace_repo_and_paths_are_not_trimmed_or_treated_as_all() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let repo = ws.join(" repo ");
        std::fs::create_dir(&repo).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(&repo, &["init", "-q"]);
        for name in [" spaced ", "spaced", " "] {
            std::fs::write(repo.join(name), name).unwrap();
        }
        let result = tool_git_commit(
            &json!({"repo_path":" repo ", "files":[" spaced ", " "]}),
            &ctx,
        )
        .await;
        assert!(!is_err(&result), "{}", text_of(&result));
        let (_, tree, _) =
            git_raw_stdout(&sv(&["ls-tree", "-r", "-z", "--name-only", "HEAD"]), &repo)
                .await
                .unwrap();
        assert_eq!(tree, b" \0 spaced \0");
        std::fs::write(repo.join(" "), "only_this_file").unwrap();
        std::fs::write(repo.join(" spaced "), "incorrect_file").unwrap();
        let diff = tool_git_read_audited(
            &json!({"action":"diff","repo_path":" repo ", "file_path":" "}),
            &ctx,
        )
        .await
        .0;
        assert!(
            !is_err(&diff)
                && text_of(&diff).contains("only_this_file")
                && !text_of(&diff).contains("incorrect_file")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn git_dangling_final_link_is_tracked_but_intermediate_escape_is_rejected() {
        use std::os::unix::fs::symlink;
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let repo = ws.join("repo");
        std::fs::create_dir(&repo).unwrap();
        std::fs::write(ws.join("outside.txt"), "target contents").unwrap();
        symlink("missing.txt", repo.join("link")).unwrap();
        symlink("..", repo.join("outside-dir")).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        assert!(checked_repo_file("outside-dir/outside.txt", &repo, ws.path()).is_err());
        assert!(super::super::path::checked_workspace_path(Some("repo/link"), ws.path()).is_err());

        let result = tool_git_commit(
            &json!({"repo_path":"repo", "message":"dangling link", "init":true, "files":["link"]}),
            &ctx,
        )
        .await;
        assert!(!is_err(&result), "{}", text_of(&result));
        let log = tool_git_read_audited(
            &json!({"action":"log","repo_path":"repo","file_path":"link"}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&log), "{}", text_of(&log));
        assert!(text_of(&log).contains("dangling link"));

        std::fs::remove_file(repo.join("link")).unwrap();
        symlink("../outside.txt", repo.join("link")).unwrap();
        let diff = tool_git_read_audited(
            &json!({"action":"diff","repo_path":"repo","file_path":"link"}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&diff), "{}", text_of(&diff));
        assert!(text_of(&diff).contains("../outside.txt"));
        assert!(!text_of(&diff).contains("target contents"));
        let result = tool_git_commit(
            &json!({"repo_path":"repo", "message":"updated link", "files":["link"]}),
            &ctx,
        )
        .await;
        assert!(!is_err(&result), "{}", text_of(&result));
        let (ok, files, _) = git_raw_stdout(&sv(&["ls-files"]), &repo).await.unwrap();
        assert!(ok);
        assert_eq!(files, b"link\n");
    }

    #[tokio::test]
    async fn git_log_and_diff_resolve_file_path_relative_to_repo_path() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let sub = ws.join("subrepo");
        std::fs::create_dir_all(&sub).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(&sub, &["init", "-q"]);
        let empty = text_of(
            &tool_git_read_audited(&json!({"action": "log", "repo_path": "subrepo"}), &ctx)
                .await
                .0,
        );
        assert_eq!(empty, "(no commits yet)");

        std::fs::write(sub.join("a.txt"), "1\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "first commit"]);
        std::fs::write(sub.join("b.txt"), "2\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "second commit"]);

        std::fs::write(sub.join("a.txt"), "1-changed\n").unwrap();
        let diff = text_of(
            &tool_git_read_audited(
                &json!({"action": "diff", "repo_path": "subrepo", "file_path": "a.txt"}),
                &ctx,
            )
            .await
            .0,
        );
        assert!(diff.contains("+1-changed"), "{diff}");

        let only_a = text_of(
            &tool_git_read_audited(
                &json!({"action": "log", "repo_path": "subrepo", "file_path": "a.txt"}),
                &ctx,
            )
            .await
            .0,
        );
        assert!(
            only_a.contains("first commit") && !only_a.contains("second commit"),
            "{only_a}"
        );
        let outside = tool_git_read_audited(
            &json!({"action": "log", "repo_path": "subrepo", "file_path": "../other.txt"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&outside));
    }

    #[tokio::test]
    async fn git_diff_stat_only_base_ref_and_validation() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let sub = ws.join("subrepo");
        std::fs::create_dir_all(&sub).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(&sub, &["init", "-q"]);
        std::fs::write(sub.join("a.txt"), "one\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c1"]);
        std::fs::write(sub.join("a.txt"), "two\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c2"]);
        std::fs::write(sub.join("a.txt"), "three\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c3"]);
        std::fs::write(sub.join("a.txt"), "four\n").unwrap();

        let stat = text_of(
            &tool_git_read_audited(
                &json!({"action": "diff", "repo_path": "subrepo", "stat_only": true}),
                &ctx,
            )
            .await
            .0,
        );
        assert!(stat.contains("a.txt") && stat.contains('|'), "{stat}");
        assert!(
            !stat.contains("@@"),
            "stat_only must not include hunks: {stat}"
        );

        let base = text_of(
            &tool_git_read_audited(
                &json!({"action": "diff", "repo_path": "subrepo", "base_ref": " HEAD~2 "}),
                &ctx,
            )
            .await
            .0,
        );
        assert!(base.contains("-one") && base.contains("+four"), "{base}");

        let dash = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "base_ref": "-p"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&dash), "{}", text_of(&dash));
        let space = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "base_ref": "HEAD ~1"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&space), "{}", text_of(&space));
        let newline = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "base_ref": "HEAD\n~1"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&newline), "{}", text_of(&newline));

        let both = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "staged": true, "base_ref": "HEAD~1"}),
            &ctx,
        ).await.0;
        assert!(is_err(&both));
        assert_eq!(text_of(&both), "staged and base_ref cannot be combined");
    }

    #[tokio::test]
    async fn git_diff_base_ref_type_and_separator_validation() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let sub = ws.join("subrepo");
        std::fs::create_dir_all(sub.join("src")).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(&sub, &["init", "-q"]);
        std::fs::write(sub.join("src/a.txt"), "one\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c1"]);
        std::fs::write(sub.join("src/a.txt"), "two\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c2"]);
        std::fs::write(sub.join("src/a.txt"), "three\n").unwrap();

        let path_like = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "base_ref": "src"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&path_like), "{}", text_of(&path_like));
        let msg = text_of(&path_like);
        assert!(
            msg.contains("bad revision") || msg.contains("ambiguous argument"),
            "{msg}"
        );

        let with_path = tool_git_read_audited(
            &json!({
                "action": "diff", "repo_path": "subrepo",
                "base_ref": "HEAD~1",
                "file_path": "src/a.txt"
            }),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&with_path), "{}", text_of(&with_path));
        let wtxt = text_of(&with_path);
        assert!(wtxt.contains("-one") && wtxt.contains("+three"), "{wtxt}");

        let non_string = tool_git_read_audited(
            &json!({"action": "diff", "repo_path": "subrepo", "base_ref": 1234567}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&non_string));
        assert_eq!(text_of(&non_string), "base_ref must be a string");

        let staged_bypass = tool_git_read_audited(
            &json!({
                "action": "diff", "repo_path": "subrepo",
                "staged": true,
                "base_ref": 1234567
            }),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&staged_bypass));
        assert_eq!(text_of(&staged_bypass), "base_ref must be a string");
    }

    #[tokio::test]
    async fn git_status_include_head_sha_and_unborn() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let sub = ws.join("subrepo");
        std::fs::create_dir_all(&sub).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(&sub, &["init", "-q"]);

        let unborn = text_of(
            &tool_git_read_audited(
                &json!({"action": "status", "repo_path": "subrepo", "include_head": true}),
                &ctx,
            )
            .await
            .0,
        );
        assert_eq!(unborn.lines().next(), Some("HEAD: (unborn)"), "{unborn}");

        std::fs::write(sub.join("a.txt"), "one\n").unwrap();
        git_cmd(&sub, &["add", "-A"]);
        git_cmd(&sub, &["commit", "-q", "-m", "c1"]);
        let expected = String::from_utf8(
            std::process::Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(&sub)
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        let with_head = text_of(
            &tool_git_read_audited(
                &json!({"action": "status", "repo_path": "subrepo", "include_head": true}),
                &ctx,
            )
            .await
            .0,
        );
        assert_eq!(
            with_head.lines().next(),
            Some(format!("HEAD: {expected}").as_str()),
            "{with_head}"
        );
        assert!(with_head.contains("\n## "), "{with_head}");
    }

    #[tokio::test]
    async fn git_commit_safe_staging_and_sensitive_file_blocking() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("a.txt"), "1").unwrap();
        std::fs::write(ws.join("b.txt"), "2").unwrap();

        // files로 선택 커밋
        let first = text_of(
            &tool_git_commit(
                &json!({"message": "only a", "init": true, "files": ["a.txt"]}),
                &ctx,
            )
            .await,
        );
        assert!(!first.starts_with("git error"), "{first}");

        // stage_all=false, files 없음 → 미스테이징 안내
        let unstaged = text_of(&tool_git_commit(&json!({"message": "none"}), &ctx).await);
        assert!(unstaged.contains("nothing staged"), "{unstaged}");

        // stage_all=true + .env 존재 → 차단
        std::fs::write(ws.join(".env"), "SECRET=123\n").unwrap();
        let blocked = tool_git_commit(&json!({"message": "all", "stage_all": true}), &ctx).await;
        assert!(is_err(&blocked), "{}", text_of(&blocked));
        assert!(text_of(&blocked).contains(".env"), "{}", text_of(&blocked));

        // .env 제거 후 stage_all=true → 정상 커밋
        std::fs::remove_file(ws.join(".env")).unwrap();
        let ok_all = text_of(
            &tool_git_commit(&json!({"message": "commit b", "stage_all": true}), &ctx).await,
        );
        assert!(!ok_all.starts_with("git error"), "{ok_all}");

        // 변경 없을 때 로캘 무관 안내
        let again = tool_git_commit(&json!({"message": "again", "stage_all": true}), &ctx).await;
        assert!(!is_err(&again), "{}", text_of(&again));
        assert!(
            text_of(&again).contains("nothing to commit"),
            "{}",
            text_of(&again)
        );
    }

    #[tokio::test]
    async fn job_read_list_reaps_finished_background_job() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let started = tool_run_command(
            &json!({"command": "sleep 1.2; echo done", "wait_secs": 1}),
            &ctx,
        )
        .await;
        let job_id = text_of(&started)
            .lines()
            .find_map(|l| l.strip_prefix("job_id: "))
            .expect("job id")
            .to_string();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let listed = text_of(&tool_job_read_audited(&json!({}), &ctx).await.0);
        let row = listed
            .lines()
            .find(|l| l.contains(&job_id))
            .expect("job row");
        assert!(row.contains("finished"), "{row}");

        let job_ref = find_managed_job(&job_id).await.unwrap();
        let log_path = job_ref.lock().await.log_path.clone();
        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(log_path);
    }

    #[test]
    fn job_read_log_offset_preserves_multibyte_utf8_across_chunks() {
        let src = "가나다라마바사\n".as_bytes();
        // 3바이트 한글 경계 중간(5바이트)에서 잘라 호출해도 두 청크를 이으면 원문이 유지된다.
        let (c1, next1, total, eof1) = slice_job_log_chunk(src, 0, 5);
        assert!(!eof1);
        assert_eq!(c1, "가");
        assert_eq!(next1, 3);
        let (c2, next2, total2, eof2) = slice_job_log_chunk(src, next1, 100);
        assert!(eof2 && total == total2 && next2 == total);
        assert_eq!(format!("{c1}{c2}"), "가나다라마바사\n");
    }

    #[tokio::test]
    async fn job_read_tail_lines_streams_large_log_without_full_read() {
        let ws = temp_ws();
        let lp = ws.join("big-job.log");
        let body: String = (1..=4000)
            .map(|i| format!("line-{i:04} 한글로그\n"))
            .collect();
        std::fs::write(&lp, &body).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&lp).unwrap();
        let sink = Arc::new(Mutex::new(LogSink::File {
            file: std::io::BufWriter::with_capacity(64 * 1024, file),
            last_stream: Some(StreamKind::Stdout),
            bytes_since_flush: 0,
            last_flush: Instant::now(),
        }));
        let tail = read_job_log_tail_from_source(&sink, &lp, 3, 40_000)
            .await
            .unwrap();
        assert!(tail.contains("line-3998"), "{tail}");
        assert!(tail.contains("line-4000 한글로그"), "{tail}");
        assert!(!tail.contains("line-3997"), "{tail}");
    }

    #[test]
    fn view_file_small_branch_counts_line_number_prefix_in_max_output() {
        let ws = temp_ws();
        let content: String = (1..=30).map(|i| format!("{i}abc\n")).collect();
        std::fs::write(ws.join("p.txt"), content).unwrap();
        let out = text_of(&tool_view_file(
            &json!({"file_path": "p.txt"}),
            &ctx_for(ws.path(), 40),
        ));
        let content_lines: String = out
            .lines()
            .skip(1)
            .take_while(|l| !l.starts_with("... truncated"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert!(
            content_lines.len() <= 40,
            "content too long ({}): {content_lines:?}",
            content_lines.len()
        );
        assert!(out.contains("truncated"), "{out}");
    }

    #[tokio::test]
    async fn edit_file_refuses_lossy_bytes_and_fields_outside_edit_items() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        // 유효하지 않은 UTF-8/CP949 바이트 → utf-8-lossy 거부 및 원본 보존
        let raw = vec![0x80u8, 0xFF, b'a', b'b', b'c', b'\n'];
        std::fs::write(ws.join("bad.txt"), &raw).unwrap();
        let bad = tool_edit_file_audited(
            &json!({"files": [{"file_path": "bad.txt", "edits": [{"target_content": "abc", "replacement_content": "XYZ"}]}]}),
            &ctx,
        ).0;
        assert!(is_err(&bad), "{}", text_of(&bad));
        assert_eq!(std::fs::read(ws.join("bad.txt")).unwrap(), raw);

        // edits + 상위 replacement_content/start_line/end_line/allow_multiple 충돌 거부
        std::fs::write(ws.join("ok.txt"), "hello\n").unwrap();
        for extra_key in [
            "target_content",
            "replacement_content",
            "start_line",
            "end_line",
            "allow_multiple",
        ] {
            let mut obj = serde_json::Map::new();
            obj.insert("file_path".into(), json!("ok.txt"));
            obj.insert(
                "edits".into(),
                json!([{"target_content": "hello", "replacement_content": "hi"}]),
            );
            obj.insert(
                extra_key.into(),
                if extra_key == "allow_multiple" {
                    json!(true)
                } else if extra_key.ends_with("_line") {
                    json!(1)
                } else {
                    json!("x")
                },
            );
            let res = execute_tool("edit_file", &json!({"files": [obj]}), &ctx)
                .await
                .0;
            assert!(is_err(&res), "key={extra_key}: {res}");
            assert_eq!(text_of(&res), "unexpected option for this action");
        }
        assert_eq!(
            std::fs::read_to_string(ws.join("ok.txt")).unwrap(),
            "hello\n"
        );
    }

    #[tokio::test]
    async fn git_commit_stage_all_blocks_non_ascii_and_dotenv_local_without_clobbering_index() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        git_cmd(ws.path(), &["init", "-q"]);
        std::fs::create_dir_all(ws.join("문서")).unwrap();
        std::fs::write(ws.join("keep.txt"), "keep").unwrap();
        git_cmd(ws.path(), &["add", "keep.txt"]);
        std::fs::write(ws.join("문서/비밀.env"), "SECRET=1\n").unwrap();
        std::fs::write(ws.join(".env.local"), "KEY=2\n").unwrap();
        std::fs::write(ws.join(".env.example"), "KEY=\n").unwrap();

        // unborn HEAD 에서도 비ASCII .env 및 .env.local 차단 + 기존 스테이징 keep.txt 유지
        let blocked = tool_git_commit(&json!({"message": "all", "stage_all": true}), &ctx).await;
        assert!(is_err(&blocked), "{}", text_of(&blocked));
        let btxt = text_of(&blocked);
        assert!(
            btxt.contains("비밀.env") && btxt.contains(".env.local"),
            "{btxt}"
        );
        assert!(!btxt.contains(".env.example"), "{btxt}");

        let (_, raw_idx, _) =
            git_raw_stdout(&sv(&["diff", "--cached", "--name-only", "-z"]), ws.path())
                .await
                .unwrap();
        let staged = String::from_utf8_lossy(&raw_idx);
        assert!(
            staged.contains("keep.txt"),
            "기존 스테이징이 유지되어야 함: {staged:?}"
        );
        assert!(!staged.contains(".env.local"), "{staged:?}");

        // 민감 파일 제거 후 .env.example 은 정상 커밋 가능
        std::fs::remove_file(ws.join("문서/비밀.env")).unwrap();
        std::fs::remove_file(ws.join(".env.local")).unwrap();
        let ok = tool_git_commit(&json!({"message": "safe", "stage_all": true}), &ctx).await;
        assert!(!is_err(&ok), "{}", text_of(&ok));
    }

    fn interactive_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[test]
    fn grep_search_cursor_paging_exact_dfs_no_duplicates() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 1_000_000);
        std::fs::create_dir_all(ws.join("a")).unwrap();
        std::fs::create_dir_all(ws.join("b")).unwrap();
        let z_body: String = (1..=80).map(|i| format!("needle z-{i}\n")).collect();
        let a_body: String = (1..=80).map(|i| format!("needle a-{i}\n")).collect();
        let b_body: String = (1..=80).map(|i| format!("needle b-{i}\n")).collect();
        std::fs::write(ws.join("z.txt"), z_body).unwrap();
        std::fs::write(ws.join("a/1.txt"), a_body).unwrap();
        std::fs::write(ws.join("b/2.txt"), b_body).unwrap();

        let mut seen = std::collections::HashSet::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            assert!(pages <= 5, "unexpected extra pages: {pages}");
            let mut args = json!({"query": "needle"});
            if let Some(ref c) = cursor {
                args["cursor"] = json!(c);
            }
            let res = tool_grep_search(&args, &ctx);
            assert!(!is_err(&res), "{}", text_of(&res));
            let txt = text_of(&res);
            for line in txt.lines() {
                if line.contains(": needle ") {
                    let key = line.split_once(": needle ").unwrap().0.to_string();
                    assert!(seen.insert(key.clone()), "duplicate hit {key} in:\n{txt}");
                }
            }
            cursor = txt
                .lines()
                .find_map(|l| l.strip_prefix("next_cursor: ").map(str::to_string));
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(pages, 2, "240 hits should span exactly 2 pages");
        assert_eq!(seen.len(), 240);
        for i in 1..=80 {
            assert!(seen.contains(&format!("z.txt:{i}")));
            assert!(seen.contains(&format!("a/1.txt:{i}")));
            assert!(seen.contains(&format!("b/2.txt:{i}")));
        }

        // 잘못된 커서 형식/경로 탈출 거부
        assert!(is_err(&tool_grep_search(
            &json!({"query": "needle", "cursor": "no-colon"}),
            &ctx
        )));
        assert!(is_err(&tool_grep_search(
            &json!({"query": "needle", "cursor": "../etc/passwd:1"}),
            &ctx
        )));
    }

    #[tokio::test]
    async fn interactive_repl_python_roundtrip_and_eof() {
        let _guard = interactive_test_lock().lock().await;
        if crate::util::find_executable("python3").is_none() {
            return;
        }
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);

        let started = tool_run_command(
            &json!({
                "command": "python3 -i -u",
                "interactive": true,
                "wait_secs": 5,
                "idle_ms": 200
            }),
            &ctx,
        )
        .await;
        assert!(!is_err(&started), "{}", text_of(&started));
        let stxt = text_of(&started);
        assert!(stxt.contains("interactive: true"), "{stxt}");
        let job_id = stxt
            .lines()
            .find_map(|l| l.strip_prefix("job_id: "))
            .expect("job_id")
            .to_string();
        let log_path = stxt
            .lines()
            .find_map(|l| l.strip_prefix("log: "))
            .map(str::to_string);

        let step1 = tool_job_control_audited(
            &json!({"action": "stdin", "job_id": job_id, "input": "x = 40\n", "idle_ms": 200}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&step1), "{}", text_of(&step1));
        assert!(
            text_of(&step1).contains("stdin: open"),
            "{}",
            text_of(&step1)
        );

        let step2 = tool_job_control_audited(
            &json!({"action": "stdin", "job_id": job_id, "input": "print(x + 2)\n", "idle_ms": 200}),
            &ctx,
        ).await.0;
        assert!(!is_err(&step2), "{}", text_of(&step2));
        assert!(text_of(&step2).contains("42"), "{}", text_of(&step2));

        let listed = text_of(&tool_job_read_audited(&json!({}), &ctx).await.0);
        assert!(
            listed.contains(&job_id) && listed.contains("mode=repl"),
            "{listed}"
        );

        let done = tool_job_control_audited(
            &json!({"action": "stdin", "job_id": job_id, "eof": true, "wait_secs": 5}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&done), "{}", text_of(&done));
        let dtxt = text_of(&done);
        assert!(
            dtxt.contains("finished (exit code 0)"),
            "expected clean exit after EOF: {dtxt}"
        );

        let sum = summarize_args(
            "job_control",
            &json!({"job_id": job_id, "input": "SECRET_REPL=abcd", "eof": true}),
        );
        assert!(
            sum.contains("input_bytes=16")
                && sum.contains("eof=true")
                && !sum.contains("SECRET_REPL"),
            "{sum}"
        );

        job_manager().lock().await.remove(&job_id);
        if let Some(lp) = log_path {
            let _ = std::fs::remove_file(lp);
        }
    }

    #[tokio::test]
    async fn interactive_job_control_blocks_input_in_read_only_mode() {
        let _guard = interactive_test_lock().lock().await;
        let ws = temp_ws();
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.read_only = true;

        let res_in = execute_tool(
            "job_control",
            &json!({"action": "stdin", "job_id": "any", "input": "hi\n"}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&res_in), "{}", text_of(&res_in));
        assert!(
            text_of(&res_in).contains("read_only"),
            "{}",
            text_of(&res_in)
        );

        let res_eof = execute_tool(
            "job_control",
            &json!({"action": "stdin", "job_id": "any", "eof": true}),
            &ctx,
        )
        .await
        .0;
        assert!(is_err(&res_eof), "{}", text_of(&res_eof));
        assert!(
            text_of(&res_eof).contains("read_only"),
            "{}",
            text_of(&res_eof)
        );
    }

    #[tokio::test]
    async fn interactive_jobs_cap_enforced_and_cleaned() {
        let _guard = interactive_test_lock().lock().await;
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let mut ids = Vec::new();
        let mut logs = Vec::new();

        for _ in 0..MAX_INTERACTIVE_JOBS {
            let started = tool_run_command(
                &json!({"command": "cat", "interactive": true, "wait_secs": 1}),
                &ctx,
            )
            .await;
            assert!(!is_err(&started), "{}", text_of(&started));
            let txt = text_of(&started);
            ids.push(
                txt.lines()
                    .find_map(|l| l.strip_prefix("job_id: "))
                    .expect("job_id")
                    .to_string(),
            );
            if let Some(lp) = txt.lines().find_map(|l| l.strip_prefix("log: ")) {
                logs.push(lp.to_string());
            }
        }

        let fifth = tool_run_command(
            &json!({"command": "cat", "interactive": true, "wait_secs": 1}),
            &ctx,
        )
        .await;
        assert!(
            is_err(&fifth),
            "5th interactive job should fail: {}",
            text_of(&fifth)
        );
        assert!(
            text_of(&fifth).contains("too many active interactive jobs"),
            "{}",
            text_of(&fifth)
        );

        for id in &ids {
            let k = tool_job_control_audited(&json!({"action": "kill", "job_id": id}), &ctx)
                .await
                .0;
            assert!(!is_err(&k), "{}", text_of(&k));
            job_manager().lock().await.remove(id);
        }
        for lp in logs {
            let _ = std::fs::remove_file(lp);
        }
    }

    #[test]
    fn git_read_annotations_match_server_mode_without_changing_schema() {
        let git = |mode| {
            tools_registry(mode)
                .into_iter()
                .find(|tool| tool["name"] == "git_read")
                .unwrap()
        };
        let normal = git(false);
        let strict = git(true);
        assert_eq!(
            normal["annotations"],
            json!({"readOnlyHint":false,"openWorldHint":true,"destructiveHint":true,"idempotentHint":false})
        );
        assert_eq!(
            strict["annotations"],
            json!({"readOnlyHint":true,"openWorldHint":false})
        );
        assert_eq!(normal["inputSchema"], strict["inputSchema"]);
    }

    #[test]
    fn tools_registry_has_valid_mcp_annotations_for_all_builtin_tools() {
        let tools = tools_registry(true);
        assert_eq!(tools.len(), ALL_TOOLS.len());

        let mut readonly_names: Vec<&str> = Vec::new();

        for t in &tools {
            let name = t["name"].as_str().expect("tool name");
            let ann = t
                .get("annotations")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("missing annotations on tool: {name}"));

            let ro = ann
                .get("readOnlyHint")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| panic!("missing readOnlyHint on tool: {name}"));
            let ow = ann
                .get("openWorldHint")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| panic!("missing openWorldHint on tool: {name}"));

            if WRITE_TOOLS.contains(&name) {
                assert!(
                    !ro,
                    "WRITE_TOOLS entry must have readOnlyHint=false: {name}"
                );
            } else {
                assert!(ro, "read-only tool must have readOnlyHint=true: {name}");
            }

            if ro {
                readonly_names.push(name);
                assert!(
                    !ow,
                    "readonly local tool should set openWorldHint=false: {name}"
                );
                assert!(
                    !ann.contains_key("destructiveHint") && !ann.contains_key("idempotentHint"),
                    "readonly tool should omit redundant hints: {name}"
                );
            } else {
                let destructive = ann
                    .get("destructiveHint")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| panic!("mutating tool missing destructiveHint: {name}"));
                let idempotent = ann
                    .get("idempotentHint")
                    .and_then(Value::as_bool)
                    .unwrap_or_else(|| panic!("mutating tool missing idempotentHint: {name}"));
                match name {
                    "git_commit" => {
                        assert_eq!((destructive, idempotent, ow), (false, false, false))
                    }
                    "write_to_file" => {
                        assert_eq!((destructive, idempotent, ow), (true, true, false))
                    }
                    "edit_file" => {
                        assert_eq!((destructive, idempotent, ow), (true, false, false))
                    }
                    "run_command" | "job_control" => {
                        assert_eq!((destructive, idempotent, ow), (true, false, true))
                    }
                    other => panic!("unexpected mutating tool: {other}"),
                }
            }
        }

        assert_eq!(
            readonly_names,
            [
                "get_workspace_info",
                "list_files",
                "grep_search",
                "view_file",
                "code_read",
                "job_read",
                "git_read",
            ]
        );
        assert_eq!(
            WRITE_TOOLS,
            [
                "write_to_file",
                "edit_file",
                "run_command",
                "job_control",
                "git_commit"
            ]
        );
    }

    fn which_git() -> Option<PathBuf> {
        crate::util::find_executable("git")
    }

    #[test]
    fn grep_cursor_rejects_absolute_paths() {
        assert!(parse_grep_cursor("/etc/passwd:1").is_err());
        assert!(parse_grep_cursor(".//a.txt:1").is_err());
        assert_eq!(
            parse_grep_cursor("./dir/file:name.rs:12").unwrap(),
            ("dir/file:name.rs".to_string(), 12)
        );
    }

    #[test]
    fn grep_context_tight_max_output_still_emits_hit_and_next_cursor() {
        let ws = temp_ws();
        let pad = "p".repeat(180);
        let body = format!("{pad}\n{pad}\n{pad}\nneedle-one\n{pad}\n{pad}\n{pad}\nneedle-two\n");
        std::fs::write(ws.join("ctx.txt"), body).unwrap();
        let ctx = ctx_for(ws.path(), 150);

        let first = text_of(&tool_grep_search(
            &json!({"query": "needle", "context": 3}),
            &ctx,
        ));
        assert!(!first.starts_with("0 hit(s)"), "{first}");
        assert!(first.contains("ctx.txt:4: needle-one"), "{first}");
        let cursor = first
            .lines()
            .find_map(|l| l.strip_prefix("next_cursor: "))
            .expect("next_cursor must be emitted");
        assert_eq!(cursor, "ctx.txt:4");

        let second = text_of(&tool_grep_search(
            &json!({"query": "needle", "context": 3, "cursor": cursor}),
            &ctx,
        ));
        assert!(second.contains("ctx.txt:8: needle-two"), "{second}");
        assert!(!second.contains("ctx.txt:4: needle-one"), "{second}");
    }

    #[test]
    fn grep_one_file_timeout_records_scanned_line_cursor() {
        let ws = temp_ws();
        let fp = ws.join("slow.txt");
        std::fs::write(&fp, "line1\nline2\nline3\n").unwrap();
        let re = RegexBuilder::new("needle").build().unwrap();
        let past_deadline = Instant::now() - Duration::from_secs(1);
        let mut st = GrepState::default();
        grep_one_file(
            &fp,
            ws.path(),
            &re,
            0,
            40_000,
            past_deadline,
            Some(1),
            &mut st,
        );
        assert!(st.timed_out);
        assert_eq!(st.last_scanned_pos, Some(("slow.txt".to_string(), 1)));
    }

    #[tokio::test]
    async fn finished_job_elapsed_stays_frozen() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let id = format!("frozen-elapsed-{}", uuid::Uuid::new_v4());
        let started = Instant::now() - Duration::from_secs(10);
        let finished = started + Duration::from_secs(2);
        let job = Arc::new(tokio::sync::Mutex::new(ManagedJob {
            pid: 12345,
            cmd_preview: "echo done".into(),
            interactive: false,
            child: None,
            stdin: None,
            stdin_closed: Arc::new(AtomicBool::new(true)),
            output_notify: Arc::new(Notify::new()),
            last_output_at: Arc::new(Mutex::new(finished)),
            last_activity: finished,
            log_path: ws.join("unused.log"),
            log_sink: Arc::new(Mutex::new(LogSink::new_memory(1024))),
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            stdout_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
            stderr_summary: Arc::new(Mutex::new(StreamSummarizer::new())),
            readers: Vec::new(),
            started,
            finished_at: Some(finished),
            exit_code: Some(0),
            detached_readers: false,
        }));
        job_manager().lock().await.insert(id.clone(), job);

        let status = text_of(&tool_job_read_audited(&json!({"job_id": id}), &ctx).await.0);
        assert!(status.contains("elapsed: 2.0s"), "{status}");
        let listed = text_of(&tool_job_read_audited(&json!({}), &ctx).await.0);
        let row = listed
            .lines()
            .find(|l| l.contains(&id))
            .expect("job row in list");
        assert!(row.contains("| 2.0s |"), "{row}");

        job_manager().lock().await.remove(&id);
    }

    #[tokio::test]
    async fn interactive_jobs_concurrent_spawn_respects_cap() {
        let _guard = interactive_test_lock().lock().await;
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let args = json!({"command": "cat", "interactive": true, "wait_secs": 1});

        let results = tokio::join!(
            tool_run_command(&args, &ctx),
            tool_run_command(&args, &ctx),
            tool_run_command(&args, &ctx),
            tool_run_command(&args, &ctx),
            tool_run_command(&args, &ctx),
            tool_run_command(&args, &ctx),
        );
        let all = [
            results.0, results.1, results.2, results.3, results.4, results.5,
        ];
        let mut ids = Vec::new();
        let mut logs = Vec::new();
        for res in &all {
            if !is_err(res) {
                let txt = text_of(res);
                ids.push(
                    txt.lines()
                        .find_map(|l| l.strip_prefix("job_id: "))
                        .expect("job_id")
                        .to_string(),
                );
                if let Some(lp) = txt.lines().find_map(|l| l.strip_prefix("log: ")) {
                    logs.push(lp.to_string());
                }
            }
        }
        assert_eq!(
            ids.len(),
            MAX_INTERACTIVE_JOBS,
            "expected exactly {MAX_INTERACTIVE_JOBS} active interactive jobs, got {}",
            ids.len()
        );
        for id in &ids {
            let _ = tool_job_control_audited(&json!({"action": "kill", "job_id": id}), &ctx)
                .await
                .0;
            job_manager().lock().await.remove(id);
        }
        for lp in logs {
            let _ = std::fs::remove_file(lp);
        }
    }

    #[test]
    fn view_file_and_tail_cap_single_huge_line_to_max_output() {
        let ws = temp_ws();
        let huge = "a".repeat(20_000);
        std::fs::write(ws.join("one.txt"), &huge).unwrap();
        let ctx = ctx_for(ws.path(), 500);

        let vf = text_of(&tool_view_file(&json!({"file_path": "one.txt"}), &ctx));
        assert!(vf.len() <= 500 + 256, "view_file too large: {}", vf.len());
        assert!(vf.contains("truncated"), "{vf}");

        let tail = read_job_log_tail_lines(huge.as_bytes(), 5, 500);
        assert!(tail.len() <= 500 + 64, "job tail too large: {}", tail.len());
        assert!(tail.contains("omitted"), "{tail}");
    }

    #[tokio::test]
    async fn read_head_tail_capped_bounds_memory_and_preserves_ends() {
        let small = b"hello world".to_vec();
        let got_small = read_head_tail_capped(std::io::Cursor::new(small.clone()), 64).await;
        assert_eq!(got_small, small);

        let mut big = Vec::new();
        big.extend_from_slice(b"HEAD-START-");
        big.extend(std::iter::repeat_n(b'M', 4096));
        big.extend_from_slice(b"-TAIL-END");
        let got_big = read_head_tail_capped(std::io::Cursor::new(big), 200).await;
        let text = String::from_utf8_lossy(&got_big);
        assert!(text.starts_with("HEAD-START-"), "{text}");
        assert!(text.ends_with("-TAIL-END"), "{text}");
        assert!(text.contains("bytes omitted"), "{text}");
        assert!(got_big.len() <= 280, "len={}", got_big.len());
    }

    #[test]
    fn replace_single_line_with_multiline_preserves_crlf() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("crlf.txt"), "a\r\nold\r\nc\r\n").unwrap();
        let res = tool_edit_file_audited(
            &json!({"files": [{"file_path": "crlf.txt", "edits": [{"target_content": "old", "replacement_content": "x\ny"}]}]}),
            &ctx,
        ).0;
        assert!(!is_err(&res), "{}", text_of(&res));
        assert_eq!(
            std::fs::read(ws.join("crlf.txt")).unwrap(),
            b"a\r\nx\r\ny\r\nc\r\n"
        );
    }

    #[tokio::test]
    async fn checked_repo_file_maps_repo_root_dot_to_dot() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let sub = ws.join("subrepo");
        std::fs::create_dir_all(&sub).unwrap();
        assert_eq!(checked_repo_file(".", &sub, ws.path()).unwrap(), ".");
        git_cmd(&sub, &["init", "-q"]);
        std::fs::write(sub.join("a.txt"), "1\n").unwrap();
        git_cmd(&sub, &["add", "a.txt"]);
        git_cmd(&sub, &["commit", "-q", "-m", "root commit"]);

        let ctx = ctx_for(ws.path(), 40_000);
        let log = tool_git_read_audited(
            &json!({"action": "log", "repo_path": "subrepo", "file_path": "."}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&log), "{}", text_of(&log));
        assert!(text_of(&log).contains("root commit"), "{}", text_of(&log));
    }

    #[tokio::test]
    async fn numeric_params_reject_wrong_types_and_negatives() {
        let ws = temp_ws();
        std::fs::write(ws.join("n.txt"), "foo\nfoo\n").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        // edit_file: start_line 오기입이 조용히 무시되어 전체 치환되지 않아야 함
        assert!(is_err(&tool_edit_file_audited(
            &json!({"files": [{"file_path": "n.txt", "edits": [{"target_content": "foo", "replacement_content": "bar", "start_line": -1}]}]}),
            &ctx
        ).0));
        assert!(is_err(&tool_edit_file_audited(
            &json!({"files": [{"file_path": "n.txt", "edits": [{"target_content": "foo", "replacement_content": "bar", "end_line": "2"}]}]}),
            &ctx
        ).0));
        assert_eq!(
            std::fs::read_to_string(ws.join("n.txt")).unwrap(),
            "foo\nfoo\n"
        );

        assert!(is_err(&tool_view_file(
            &json!({"file_path": "n.txt", "start_line": -5}),
            &ctx
        )));
        assert!(is_err(&tool_view_file(
            &json!({"file_path": "n.txt", "tail": "10"}),
            &ctx
        )));
        assert!(is_err(&tool_grep_search(
            &json!({"query": "foo", "context": -1}),
            &ctx
        )));
        assert!(is_err(
            &tool_run_command(&json!({"command": "true", "wait_secs": "5"}), &ctx).await
        ));
        assert!(is_err(
            &tool_job_read_audited(&json!({"job_id": "x", "tail_lines": -1}), &ctx)
                .await
                .0
        ));
        assert!(is_err(
            &tool_git_read_audited(&json!({"action": "log", "max_count": "5"}), &ctx)
                .await
                .0
        ));
    }

    #[test]
    fn write_file_validates_content_and_overwrite_types() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let target = ws.join("keep.txt");
        std::fs::write(&target, "preserve-me").unwrap();

        let missing = tool_write_file(&json!({"file_path": "keep.txt"}), &ctx);
        assert!(is_err(&missing));
        assert!(text_of(&missing).contains("content must be a string"));

        let null_content =
            tool_write_file(&json!({"file_path": "keep.txt", "content": null}), &ctx);
        assert!(is_err(&null_content));
        assert!(text_of(&null_content).contains("content must be a string"));

        let obj_content =
            tool_write_file(&json!({"file_path": "keep.txt", "content": {"a": 1}}), &ctx);
        assert!(is_err(&obj_content));
        assert!(text_of(&obj_content).contains("content must be a string"));

        let str_overwrite = tool_write_file(
            &json!({"file_path": "keep.txt", "content": "wiped", "overwrite": "false"}),
            &ctx,
        );
        assert!(is_err(&str_overwrite));
        assert!(text_of(&str_overwrite).contains("overwrite must be a boolean"));

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "preserve-me");

        let null_overwrite = tool_write_file(
            &json!({"file_path": "keep.txt", "content": "updated", "overwrite": null}),
            &ctx,
        );
        assert!(!is_err(&null_overwrite), "{}", text_of(&null_overwrite));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "updated");
    }

    #[tokio::test]
    async fn interactive_job_control_cancelled_stdin_write_closes_stdin() {
        let _guard = interactive_test_lock().lock().await;
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let started = text_of(
            &tool_run_command(
                &json!({"command": "sleep 30", "interactive": true, "wait_secs": 1}),
                &ctx,
            )
            .await,
        );
        let id = started
            .lines()
            .find_map(|l| l.strip_prefix("job_id: "))
            .expect("job_id")
            .to_string();
        let log_path = started
            .lines()
            .find_map(|l| l.strip_prefix("log: "))
            .map(PathBuf::from);

        let big_input = "x".repeat(256 * 1024);
        let cancelled = tokio::time::timeout(
            Duration::from_millis(100),
            tool_job_control_audited(
                &json!({"action": "stdin", "job_id": id, "input": big_input, "wait_secs": 1}),
                &ctx,
            ),
        )
        .await;
        assert!(cancelled.is_err(), "expected stdin write to be cancelled");

        let st = text_of(&tool_job_read_audited(&json!({"job_id": id}), &ctx).await.0);
        assert!(st.contains("stdin: closed"), "{st}");

        let follow = tool_job_control_audited(
            &json!({"action": "stdin", "job_id": id, "input": "after\n", "wait_secs": 0}),
            &ctx,
        )
        .await
        .0;
        let follow_txt = text_of(&follow);
        assert!(is_err(&follow), "{follow_txt}");
        assert!(
            !follow_txt.contains("busy with another write"),
            "{follow_txt}"
        );
        assert!(
            follow_txt.contains("stdin is already closed"),
            "{follow_txt}"
        );

        let _ = tool_job_control_audited(&json!({"action": "kill", "job_id": id}), &ctx)
            .await
            .0;
        job_manager().lock().await.remove(&id);
        if let Some(lp) = log_path {
            let _ = std::fs::remove_file(lp);
        }
    }

    #[tokio::test]
    async fn edit_file_and_git_commit_accept_null_optional_fields() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let file = ws.join("nulls.txt");
        std::fs::write(&file, "alpha\nbeta\n").unwrap();

        let single = execute_tool(
            "edit_file",
            &json!({"files": [{"file_path": "nulls.txt", "edits": [
                {"target_content": "alpha", "replacement_content": "ALPHA", "start_line": null}
            ]}]}),
            &ctx,
        )
        .await
        .0;
        assert!(!is_err(&single), "{}", text_of(&single));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "ALPHA\nbeta\n");

        let batch = execute_tool(
            "edit_file",
            &json!({"files": [{"file_path": "nulls.txt", "edits": [
                {"target_content": "beta", "replacement_content": "BETA", "end_line": null, "allow_multiple": null}
            ]}]}),
            &ctx,
        ).await.0;
        assert!(!is_err(&batch), "{}", text_of(&batch));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "ALPHA\nBETA\n");

        if which_git().is_none() {
            return;
        }
        let repo = ws.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git_cmd(&repo, &["init", "-q"]);
        std::fs::write(repo.join("hello.txt"), "hi\n").unwrap();

        let commit = tool_git_commit(
            &json!({
                "repo_path": "repo",
                "message": "commit with null files",
                "files": null,
                "stage_all": true
            }),
            &ctx,
        )
        .await;
        assert!(!is_err(&commit), "{}", text_of(&commit));
        let log = text_of(
            &tool_git_read_audited(&json!({"action": "log", "repo_path": "repo"}), &ctx)
                .await
                .0,
        );
        assert!(log.contains("commit with null files"), "{log}");
    }

    // ── v0.6.0: 출력 요약 / UTF-8 줄 절단 ──────────────────

    #[test]
    fn summarize_output_keeps_short_and_summarizes_long_with_error_context() {
        let short: String = (1..=120).map(|i| format!("ok line {i}\n")).collect();
        assert!(summarize_output_bytes(short.as_bytes(), None, 40_000).is_none());

        let mut lines = Vec::new();
        for i in 1..=300 {
            if i == 150 {
                lines.push(format!("line {i}: error: boom happened"));
            } else if i == 200 {
                lines.push(format!("line {i}: WARNING: watch out"));
            } else {
                lines.push(format!("line {i}: normal output"));
            }
        }
        let body = format!("{}\n", lines.join("\n"));
        let sum = summarize_output_bytes(body.as_bytes(), Some("/tmp/fake.log"), 40_000)
            .expect("should summarize 300 lines");
        assert!(sum.contains("[summarized: 300 lines"), "{sum}");
        assert!(sum.contains("full log: /tmp/fake.log"), "{sum}");
        assert!(sum.contains("line 1: normal output"), "{sum}");
        assert!(sum.contains("line 20: normal output"), "{sum}");
        assert!(!sum.contains("line 21: normal output"), "{sum}");
        // error ±2
        assert!(sum.contains("line 148: normal output"), "{sum}");
        assert!(sum.contains("line 150: error: boom happened"), "{sum}");
        assert!(sum.contains("line 152: normal output"), "{sum}");
        assert!(!sum.contains("line 147: normal output"), "{sum}");
        // warning ±2
        assert!(sum.contains("line 198: normal output"), "{sum}");
        assert!(sum.contains("line 200: WARNING: watch out"), "{sum}");
        assert!(sum.contains("line 202: normal output"), "{sum}");
        // tail 40
        assert!(sum.contains("line 261: normal output"), "{sum}");
        assert!(sum.contains("line 300: normal output"), "{sum}");
        assert!(!sum.contains("line 260: normal output"), "{sum}");
    }

    #[test]
    fn truncate_line_utf8_preserves_multibyte_boundaries() {
        let long_kr = "가나다라마바사아자차카타파하".repeat(80);
        let (clipped, did_clip) = truncate_line_utf8(&long_kr, 200);
        assert!(did_clip);
        assert!(clipped.len() <= 200, "len={}", clipped.len());
        assert!(clipped.contains("[+"), "{clipped}");
        assert!(std::str::from_utf8(clipped.as_bytes()).is_ok());

        // 16KB 초과 단일 줄도 요약 시 UTF-8 경계를 유지한다.
        let huge_line = "한글테스트문자열!".repeat(2000);
        let sum = summarize_output_bytes(huge_line.as_bytes(), Some("/tmp/one.log"), 40_000)
            .expect("single >16KB line should summarize");
        assert!(sum.contains("long lines clipped"), "{sum}");
        assert!(sum.contains("full log: /tmp/one.log"), "{sum}");
        assert!(sum.len() < 1200, "summary too big: {}", sum.len());
    }

    #[test]
    fn single_huge_line_is_clipped_once_with_exact_omitted_bytes() {
        let line = "가".repeat(28_000); // 84,000B
        let sum = summarize_output_bytes(line.as_bytes(), None, 40_000).unwrap();
        assert_eq!(sum.matches("[+").count(), 1, "{sum}");
        let n: usize = sum
            .split("[+")
            .nth(1)
            .unwrap()
            .split('B')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let kept = sum.matches('가').count() * 3;
        assert_eq!(n + kept, line.len(), "{sum}");
    }

    fn first_body_line(output: &str) -> &str {
        output
            .lines()
            .nth(1)
            .expect("summarized output should contain header and body line")
    }

    fn split_clipped_line(line: &str) -> (&str, usize, &str) {
        assert_eq!(
            line.matches("[+").count(),
            1,
            "expected single clip marker: {line}"
        );
        let (head, rest) = line
            .split_once("... [+")
            .unwrap_or_else(|| panic!("missing clip prefix: {line}"));
        let (num_str, tail) = rest
            .split_once("B] ...")
            .unwrap_or_else(|| panic!("missing clip suffix: {line}"));
        let omitted: usize = num_str
            .parse()
            .unwrap_or_else(|e| panic!("invalid omitted bytes '{num_str}': {e}"));
        (head, omitted, tail)
    }

    #[test]
    fn cp949_long_single_line_preserves_tail_and_exact_omitted() {
        // CE5: 30,000B CP949 "가" * 15,000
        let src = "가".repeat(15_000);
        let (cp_cow, _, had_err) = EUC_KR.encode(&src);
        assert!(!had_err);
        assert_eq!(cp_cow.len(), 30_000);
        let sum = summarize_output_bytes(&cp_cow, None, 40_000).unwrap();
        let body = first_body_line(&sum);
        let (head, omitted, tail) = split_clipped_line(body);
        assert!(!tail.is_empty(), "CP949 tail lost: {body}");
        assert!(tail.ends_with('가'), "tail should end with '가': {tail}");
        let head_raw = head.matches('가').count() * 2;
        let tail_raw = tail.matches('가').count() * 2;
        assert_eq!(head_raw, 216, "{body}");
        assert_eq!(tail_raw, 108, "{body}");
        assert_eq!(omitted, 29_676, "{body}");
        assert_eq!(head_raw + tail_raw + omitted, cp_cow.len(), "{body}");

        // CE5b: 30,000B CP949 "가" * 15,000 + "TAIL_END"
        let mut with_tail = cp_cow.into_owned();
        with_tail.extend_from_slice(b"TAIL_END");
        let sum2 = summarize_output_bytes(&with_tail, None, 40_000).unwrap();
        let body2 = first_body_line(&sum2);
        let (head2, omitted2, tail2) = split_clipped_line(body2);
        assert!(tail2.ends_with("TAIL_END"), "{tail2}");
        assert!(
            tail2.matches('가').count() >= 50,
            "Korean chars before TAIL_END lost: {tail2}"
        );
        let head2_raw = EUC_KR.encode(head2).0.len();
        let tail2_raw = EUC_KR.encode(tail2).0.len();
        assert_eq!(head2_raw + tail2_raw + omitted2, with_tail.len(), "{body2}");
    }

    #[test]
    fn cp949_odd_offset_head_is_preserved_without_corruption() {
        // H6: b"A" + CP949("가" * 15,000) -> head[4095] = 0xB0 불완전 리드 바이트
        let src = "가".repeat(15_000);
        let (cp_cow, _, had_err) = EUC_KR.encode(&src);
        assert!(!had_err);
        let mut raw = Vec::with_capacity(1 + cp_cow.len());
        raw.push(b'A');
        raw.extend_from_slice(&cp_cow);
        assert_eq!(raw.len(), 30_001);

        let sum = summarize_output_bytes(&raw, None, 40_000).unwrap();
        let body = first_body_line(&sum);
        let (head, omitted, tail) = split_clipped_line(body);
        assert!(head.starts_with("A가가가"), "odd CP949 head broken: {head}");
        assert_eq!(head.matches('\u{FFFD}').count(), 0, "{head}");
        assert_eq!(head.matches('가').count(), 108, "{head}");
        let head_raw = EUC_KR.encode(head).0.len();
        let tail_raw = EUC_KR.encode(tail).0.len();
        assert_eq!(head_raw, 217, "{body}");
        assert_eq!(head_raw + tail_raw + omitted, raw.len(), "{body}");
    }

    #[test]
    fn invalid_utf8_0xff_long_line_exact_omitted_bytes() {
        // CE6: 20,000B 0xFF -> omitted = 20,000 - (108 + 54) = 19,838
        let raw = vec![0xFFu8; 20_000];
        let sum = summarize_output_bytes(&raw, None, 40_000).unwrap();
        let body = first_body_line(&sum);
        let (head, omitted, tail) = split_clipped_line(body);
        assert_eq!(head.matches('\u{FFFD}').count(), 108, "{body}");
        assert_eq!(tail.matches('\u{FFFD}').count(), 54, "{body}");
        assert_eq!(omitted, 19_838, "{body}");
    }

    #[test]
    fn short_non_utf8_400b_lines_exact_omitted_in_summary_and_running_tail() {
        // H1a & H9: 400B 0xFF -> omitted = 400 - 162 = 238 (714/0 아님)
        let mut ff50 = Vec::new();
        for _ in 0..50 {
            ff50.extend_from_slice(&[0xFFu8; 400]);
            ff50.push(b'\n');
        }
        let sum_ff = summarize_output_bytes(&ff50, None, 40_000).unwrap();
        assert!(sum_ff.contains("long lines clipped"), "{sum_ff}");
        let (_, omitted_ff_sum, tail_ff_sum) = split_clipped_line(first_body_line(&sum_ff));
        assert_eq!(omitted_ff_sum, 238, "{sum_ff}");
        assert_eq!(tail_ff_sum.matches('\u{FFFD}').count(), 54);

        let mut ff13 = Vec::new();
        for _ in 0..13 {
            ff13.extend_from_slice(&[0xFFu8; 400]);
            ff13.push(b'\n');
        }
        let run_ff = summarize_running_tail_bytes(&ff13, 40_000).unwrap();
        assert!(run_ff.contains("long lines clipped"), "{run_ff}");
        let (_, omitted_ff_run, _) = split_clipped_line(first_body_line(&run_ff));
        assert_eq!(omitted_ff_run, 238, "{run_ff}");

        // H1b: 400B CP949 "가" * 200 -> omitted = 400 - 324 = 76 (114/0 아님)
        let src = "가".repeat(200);
        let (cp400, _, had_err) = EUC_KR.encode(&src);
        assert!(!had_err);
        assert_eq!(cp400.len(), 400);
        let mut cp50 = Vec::new();
        for _ in 0..50 {
            cp50.extend_from_slice(&cp400);
            cp50.push(b'\n');
        }
        let sum_cp = summarize_output_bytes(&cp50, None, 40_000).unwrap();
        assert!(sum_cp.contains("long lines clipped"), "{sum_cp}");
        let (_, omitted_cp_sum, tail_cp_sum) = split_clipped_line(first_body_line(&sum_cp));
        assert_eq!(omitted_cp_sum, 76, "{sum_cp}");
        assert_eq!(tail_cp_sum.matches('가').count(), 54);

        let mut cp13 = Vec::new();
        for _ in 0..13 {
            cp13.extend_from_slice(&cp400);
            cp13.push(b'\n');
        }
        let run_cp = summarize_running_tail_bytes(&cp13, 40_000).unwrap();
        assert!(run_cp.contains("long lines clipped"), "{run_cp}");
        let (_, omitted_cp_run, _) = split_clipped_line(first_body_line(&run_cp));
        assert_eq!(omitted_cp_run, 76, "{run_cp}");
    }

    #[test]
    fn utf8_korean_with_single_0xff_preserves_korean_and_exact_raw_sum() {
        // H2: 31,801B 정상 UTF-8 한글 + 중간 0xFF 1B (head 표시 영역 내부)
        let mut raw = Vec::with_capacity(31_801);
        raw.extend_from_slice("가".repeat(50).as_bytes()); // 150B
        raw.push(0xFF); // 1B -> U+FFFD (3B UTF-8)
        raw.extend_from_slice("가".repeat(10_550).as_bytes()); // 31,650B
        assert_eq!(raw.len(), 31_801);

        let sum = summarize_output_bytes(&raw, None, 40_000).unwrap();
        let body = first_body_line(&sum);
        let (head, omitted, tail) = split_clipped_line(body);
        assert_eq!(head.matches('\u{FFFD}').count(), 1, "{head}");
        assert_eq!(head.matches('가').count(), 107, "{head}");
        assert_eq!(tail.matches('가').count(), 54, "{tail}");
        let head_raw = 107 * 3 + 1; // 322B
        let tail_raw = 54 * 3; // 162B
        assert_eq!(omitted, 31_801 - (head_raw + tail_raw), "{body}");
        assert_eq!(head_raw + tail_raw + omitted, raw.len(), "{body}");
    }

    #[test]
    fn utf8_long_line_tail_cut_mid_multibyte_char_all_pads() {
        // H3: pad = 0, 1, 2 ASCII + UTF-8 "가나다" * 3,000
        for pad in 0..=2 {
            let mut line = "A".repeat(pad);
            line.push_str(&"가나다".repeat(3_000));
            let sum = summarize_output_bytes(line.as_bytes(), None, 40_000).unwrap();
            let body = first_body_line(&sum);
            assert!(!body.contains('\u{FFFD}'), "pad={pad}: {body}");
            let (head, omitted, tail) = split_clipped_line(body);
            assert!(tail.ends_with("가나다"), "pad={pad}: {tail}");
            assert_eq!(
                head.len() + tail.len() + omitted,
                line.len(),
                "pad={pad}: {body}"
            );
        }
    }

    #[test]
    fn long_lines_strip_multiple_trailing_cr_and_keep_exact_omitted() {
        // H5: 30,000B ASCII + \r\r\n -> \r 없음 & [+29513B]
        let mut h5 = vec![b'A'; 30_000];
        h5.extend_from_slice(b"\r\r\n");
        let sum5 = summarize_output_bytes(&h5, None, 40_000).unwrap();
        let body5 = first_body_line(&sum5);
        assert!(!body5.contains('\r'), "{body5:?}");
        let (head5, omitted5, tail5) = split_clipped_line(body5);
        assert_eq!(head5.len(), 325);
        assert_eq!(tail5.len(), 162);
        assert_eq!(omitted5, 29_513, "{body5}");

        // H7: 8,192B ASCII + \r\n (16KB 요약 트리거를 위해 3줄 반복) -> \r 없음 & [+7705B]
        let mut h7 = Vec::new();
        for _ in 0..3 {
            h7.extend_from_slice(&[b'X'; 8_192]);
            h7.extend_from_slice(b"\r\n");
        }
        let sum7 = summarize_output_bytes(&h7, None, 40_000).unwrap();
        let body7 = first_body_line(&sum7);
        assert!(!body7.contains('\r'), "{body7:?}");
        let (head7, omitted7, tail7) = split_clipped_line(body7);
        assert_eq!(head7.len(), 325);
        assert_eq!(tail7.len(), 162);
        assert_eq!(omitted7, 7_705, "{body7}");

        // CP949 30,000B + \r\n (H6b: trailing \r 제거 후 총 30,000B이나 홀수 경계 tail 위상 한계)
        let src = "가".repeat(15_000);
        let (cp_cow, _, had_err) = EUC_KR.encode(&src);
        assert!(!had_err);
        let cp_raw_len = cp_cow.len();
        let mut cp_crlf = cp_cow.into_owned();
        cp_crlf.extend_from_slice(b"\r\n");
        let sum_cp = summarize_output_bytes(&cp_crlf, None, 40_000).unwrap();
        let body_cp = first_body_line(&sum_cp);
        assert!(!body_cp.contains('\r'), "{body_cp:?}");
        let (head_cp, omitted_cp, tail_cp) = split_clipped_line(body_cp);
        assert!(!tail_cp.is_empty(), "{body_cp}");
        assert!(head_cp.starts_with("가가가"), "{head_cp}");
        let head_cp_raw = EUC_KR.encode(head_cp).0.len();
        let tail_cp_raw: usize = tail_cp
            .chars()
            .map(|c| {
                if c == '\u{FFFD}' {
                    1
                } else {
                    let mut buf = [0u8; 4];
                    EUC_KR.encode(c.encode_utf8(&mut buf)).0.len()
                }
            })
            .sum();
        assert_eq!(
            head_cp_raw + tail_cp_raw + omitted_cp,
            cp_raw_len,
            "{body_cp}"
        );

        // 4,096B + \r\r\n 경계 (tail이 \r만 있어 비워진 뒤 !truncated 전환 확인, 5줄 반복)
        let mut b4096 = Vec::new();
        for _ in 0..5 {
            b4096.extend_from_slice(&[b'Z'; 4_096]);
            b4096.extend_from_slice(b"\r\r\n");
        }
        let sum_4096 = summarize_output_bytes(&b4096, None, 40_000).unwrap();
        let body_4096 = first_body_line(&sum_4096);
        assert!(!body_4096.contains('\r'), "{body_4096:?}");
        let (head_4096, omitted_4096, tail_4096) = split_clipped_line(body_4096);
        assert_eq!(head_4096.len(), 325);
        assert_eq!(tail_4096.len(), 162);
        assert_eq!(omitted_4096, 4_096 - 487, "{body_4096}");
    }

    #[test]
    fn regressions_ce8_ce9_ce10_error_in_huge_line_running_and_10mib() {
        // CE8: 220줄 중 100번째(idx 99) 80KB 줄 offset 400에 ERROR_HIT -> middle 보존
        let mut lines = String::new();
        for i in 0..220 {
            if i == 99 {
                lines.push_str("LINE99_TAG ");
                lines.push_str(&"x".repeat(389)); // offset 400
                lines.push_str("ERROR_HIT");
                lines.push_str(&"y".repeat(80_000));
                lines.push('\n');
            } else {
                lines.push_str(&format!("normal line {i}\n"));
            }
        }
        let sum8 = summarize_output_bytes(lines.as_bytes(), None, 40_000).unwrap();
        assert!(
            sum8.contains("LINE99_TAG "),
            "80KB line with ERROR_HIT at offset 400 should be preserved in middle: {sum8}"
        );

        // CE9: running 중 84,000B 한글 단일 줄 -> [+83514B], 1회 절단
        let line84k = "가".repeat(28_000);
        let run9 = summarize_running_tail_bytes(line84k.as_bytes(), 40_000).unwrap();
        assert!(run9.contains("[running: last 1/1 lines"), "{run9}");
        assert!(run9.contains("long lines clipped"), "{run9}");
        let body9 = first_body_line(&run9);
        let (_, omitted9, _) = split_clipped_line(body9);
        assert_eq!(omitted9, 83_514, "{body9}");
        assert_eq!(body9.len(), 503, "{body9}");

        // CE10: 10MiB (10,485,760B) ASCII 단일 줄 -> [+10485273B], 1회 절단
        let raw10m = vec![b'a'; 10 * 1024 * 1024];
        let sum10 = summarize_output_bytes(&raw10m, None, 40_000).unwrap();
        let body10 = first_body_line(&sum10);
        let (_, omitted10, _) = split_clipped_line(body10);
        assert_eq!(omitted10, 10_485_273, "{body10}");
        assert_eq!(body10.len(), 507, "{body10}");
    }

    #[test]
    fn preclipped_over_512b_line_is_not_reclipped_by_renderers() {
        // 20자리 u64::MAX(64비트 usize::MAX) 마커 -> 최종 줄 길이 519B(> 512B)
        let (sum, run) =
            summarize_synthetic_huge_line(&[b'A'; 4_096], &[b'Z'; 4_096], usize::MAX, 40_000);
        let expected_omitted = usize::MAX - 487;
        for (label, out) in [("summary", &sum), ("running", &run)] {
            let body = first_body_line(out);
            let (head, omitted, tail) = split_clipped_line(body);
            assert_eq!(head.len(), 325, "{label}: {body}");
            assert_eq!(tail.len(), 162, "{label}: {body}");
            assert_eq!(omitted, expected_omitted, "{label}: {body}");
            if usize::BITS >= 64 {
                assert!(
                    body.len() > 512,
                    "{label}: expected >512B preclipped line, got {}",
                    body.len()
                );
            }
        }
    }

    #[tokio::test]
    async fn run_command_summarizes_long_output_keeps_full_log_stderr_exit_and_full_flag() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);

        // 짧은 출력은 그대로 반환되고 jobs/ 파일을 만들지 않는다.
        let short_res = text_of(&tool_run_command(&json!({"command": "seq 1 5"}), &ctx).await);
        assert!(!short_res.contains("[summarized:"), "{short_res}");
        assert!(short_res.contains("1\n2\n3\n4\n5"), "{short_res}");
        assert!(
            !ws.join("jobs").exists(),
            "short output should not create jobs/"
        );

        let cmd = "for i in $(seq 1 320); do if [ $i -eq 150 ]; then echo \"row-$i panic: bad\"; else echo \"row-$i ok\"; fi; done; echo 'err-line-preserved' >&2; exit 7";
        let res = tool_run_command(&json!({"command": cmd}), &ctx).await;
        assert!(!is_err(&res), "{}", text_of(&res));
        let txt = text_of(&res);
        assert!(txt.contains("[summarized: 320 lines"), "{txt}");
        assert!(
            txt.contains("row-1 ok") && txt.contains("row-20 ok"),
            "{txt}"
        );
        assert!(
            txt.contains("row-148 ok")
                && txt.contains("row-150 panic: bad")
                && txt.contains("row-152 ok"),
            "{txt}"
        );
        assert!(
            txt.contains("row-281 ok") && txt.contains("row-320 ok"),
            "{txt}"
        );
        assert!(
            txt.contains("[stderr]") && txt.contains("err-line-preserved"),
            "{txt}"
        );
        assert!(txt.contains("[exit 7]"), "{txt}");

        let log_path = txt
            .lines()
            .find_map(|l| l.split("full log: ").nth(1))
            .map(|s| s.trim_end_matches(']').to_string())
            .expect("full log path");
        let full_log = std::fs::read_to_string(&log_path).expect("saved full log");
        assert!(full_log.contains("row-100 ok") && full_log.contains("row-320 ok"));
        assert!(full_log.contains("err-line-preserved"));
        let _ = std::fs::remove_file(&log_path);

        // full=true 는 요약 없이 원문을 반환한다 (기존 max_output 상한 유지).
        let full_res =
            text_of(&tool_run_command(&json!({"command": cmd, "full": true}), &ctx).await);
        assert!(!full_res.contains("[summarized:"), "{full_res}");
        assert!(full_res.contains("row-100 ok"), "{full_res}");
        assert!(full_res.contains("[exit 7]"), "{full_res}");
        assert!(full_res.contains("err-line-preserved"), "{full_res}");
    }

    #[tokio::test]
    async fn job_read_summarizes_long_output_unless_full_true() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let cmd = "for i in $(seq 1 260); do if [ $i -eq 130 ]; then echo \"j-$i failed: x\"; else echo \"j-$i ok\"; fi; done; sleep 1.2";
        let started =
            text_of(&tool_run_command(&json!({"command": cmd, "wait_secs": 1}), &ctx).await);
        let job_id = started
            .lines()
            .find_map(|l| l.strip_prefix("job_id: "))
            .expect("job id")
            .to_string();
        let log_path = started
            .lines()
            .find_map(|l| l.strip_prefix("log: "))
            .expect("log path")
            .to_string();

        let st = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "wait_secs": 3}), &ctx)
                .await
                .0,
        );
        assert!(st.contains("[summarized: 260 lines"), "{st}");
        assert!(st.contains("j-130 failed: x"), "{st}");
        assert!(!st.contains("j-100 ok"), "{st}");

        let st_full = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "full": true}), &ctx)
                .await
                .0,
        );
        assert!(!st_full.contains("[summarized:"), "{st_full}");
        assert!(st_full.contains("j-100 ok"), "{st_full}");

        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(log_path);
    }

    // ── 코드 구조 및 심볼 조회 ──────────────────────────────

    #[test]
    fn code_read_rust() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = r#"pub struct Config {
    pub port: u16,
}

impl Config {
    pub fn new(port: u16) -> Self {
        let s = "brace } inside string";
        let _ = s;
        Self { port }
    }

    pub async fn run(&self) {}
}

pub enum Mode {
    Local,
    Tunnel,
}

pub trait Runner {
    fn start(&self);
}

fn helper() -> usize {
    42
}
"#;
        std::fs::write(ws.join("sample.rs"), src).unwrap();

        let (out_val, out_meta) = tool_code_read_audited(&json!({"file_path": "sample.rs"}), &ctx);
        assert!(!is_err(&out_val), "{}", text_of(&out_val));
        assert_eq!(out_meta.path.as_deref(), Some("sample.rs"));
        let out = text_of(&out_val);
        assert!(out.contains("struct Config: 1-3"), "{out}");
        assert!(out.contains("impl Config: 5-13"), "{out}");
        assert!(out.contains("fn new: 6-10"), "{out}");
        assert!(out.contains("fn run: 12-12"), "{out}");
        assert!(out.contains("enum Mode: 15-18"), "{out}");
        assert!(out.contains("trait Runner: 20-22"), "{out}");
        assert!(out.contains("fn helper: 24-26"), "{out}");

        let (sym_val, sym_meta) =
            tool_code_read_audited(&json!({"file_path": "sample.rs", "name": "new"}), &ctx);
        assert!(!is_err(&sym_val), "{}", text_of(&sym_val));
        assert_eq!(sym_meta.path.as_deref(), Some("sample.rs"));
        assert_eq!(sym_meta.query.as_deref(), Some("new"));
        let sym = text_of(&sym_val);
        assert!(sym.contains("fn Config::new lines 6-10"), "{sym}");
        assert!(
            sym.contains("6:     pub fn new(port: u16) -> Self {"),
            "{sym}"
        );
        assert!(sym.contains("10:     }"), "{sym}");
        assert!(!sym.contains("fn run"), "{sym}");

        // 불완전한 중괄호는 (est) 로 표시한다.
        std::fs::write(ws.join("broken.rs"), "pub fn broken() {\n    let x = 1;\n").unwrap();
        let broken = text_of(&tool_code_read_audited(&json!({"file_path": "broken.rs"}), &ctx).0);
        assert!(broken.contains("(est)"), "{broken}");
    }

    #[test]
    fn code_read_python() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = r#"class Worker:
    def __init__(self, name):
        self.name = name

    def run(self):
        return self.name

def run():
    return "top"
"#;
        std::fs::write(ws.join("worker.py"), src).unwrap();

        let out = text_of(&tool_code_read_audited(&json!({"file_path": "worker.py"}), &ctx).0);
        assert!(out.contains("class Worker: 1-6"), "{out}");
        assert!(out.contains("method __init__: 2-3"), "{out}");
        assert!(out.contains("method run: 5-6"), "{out}");
        assert!(out.contains("fn run: 8-9"), "{out}");

        // 중복 이름 run 은 후보 목록만 반환한다.
        let amb = text_of(
            &tool_code_read_audited(&json!({"file_path": "worker.py", "name": "run"}), &ctx).0,
        );
        assert!(amb.contains("multiple symbols named 'run'"), "{amb}");
        assert!(amb.contains("Worker.run"), "{amb}");
        assert!(amb.contains("- fn run: 8-9"), "{amb}");
        assert!(!amb.contains("return \"top\""), "{amb}");

        // 정규화 이름으로 단일 심볼 조회 가능.
        let picked = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "worker.py", "name": "Worker.run"}),
                &ctx,
            )
            .0,
        );
        assert!(picked.contains("5:     def run(self):"), "{picked}");
        assert!(picked.contains("6:         return self.name"), "{picked}");
    }

    #[test]
    fn code_read_jsts() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = r#"export interface Item {
  id: string;
}

export class Store {
  constructor() {
    this.items = [];
  }

  add(item: Item) {
    return item;
  }
}

export const formatItem = (item: Item) => {
  return `${item.id}`;
};

export function resetAll() {
  return 0;
}
"#;
        std::fs::write(ws.join("store.ts"), src).unwrap();

        let out = text_of(&tool_code_read_audited(&json!({"file_path": "store.ts"}), &ctx).0);
        assert!(out.contains("interface Item: 1-3"), "{out}");
        assert!(out.contains("class Store: 5-13"), "{out}");
        assert!(out.contains("method constructor: 6-8"), "{out}");
        assert!(out.contains("method add: 10-12"), "{out}");
        assert!(out.contains("fn formatItem: 15-17"), "{out}");
        assert!(out.contains("fn resetAll: 19-21"), "{out}");

        let sym = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "store.ts", "name": "formatItem"}),
                &ctx,
            )
            .0,
        );
        assert!(sym.contains("15: export const formatItem"), "{sym}");
        assert!(sym.contains("17: };"), "{sym}");
    }

    #[test]
    fn code_tools_enforce_path_guard_readonly_and_args() {
        let ws = temp_ws();
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.read_only = true;
        std::fs::write(ws.join("a.txt"), "plain text").unwrap();

        assert!(ALL_TOOLS.contains(&"code_read"));
        assert!(!WRITE_TOOLS.contains(&"code_read"));

        let esc_out = tool_code_read_audited(&json!({"file_path": "/etc/passwd"}), &ctx).0;
        assert!(is_err(&esc_out), "{}", text_of(&esc_out));
        let esc_sym =
            tool_code_read_audited(&json!({"file_path": "../outside.rs", "name": "x"}), &ctx).0;
        assert!(is_err(&esc_sym), "{}", text_of(&esc_sym));

        let unsup = tool_code_read_audited(&json!({"file_path": "a.txt"}), &ctx).0;
        assert!(is_err(&unsup) && text_of(&unsup).contains("unsupported language"));

        assert_eq!(
            summarize_args("code_read", &json!({"file_path": "src/main.rs"})),
            "file_path=\"src/main.rs\""
        );
        assert_eq!(
            summarize_args(
                "code_read",
                &json!({"file_path": "src/main.rs", "name": "main"})
            ),
            "file_path=\"src/main.rs\" name=\"main\""
        );
        assert!(
            summarize_args("run_command", &json!({"command": "echo hi", "full": true}))
                .contains("full=true")
        );
    }

    // ── v0.6.1: wait_secs 25초 상한 / running 10줄 경량 폴링 ─────────

    #[tokio::test]
    async fn sync_wait_secs_capped_at_25_for_run_command_and_job_read() {
        assert_eq!(MAX_SYNC_WAIT_SECS, 25);
        assert_eq!(effective_sync_wait_secs(60, 600, 25, 1), (25, true));
        assert_eq!(effective_sync_wait_secs(20, 600, 25, 1), (20, false));
        assert_eq!(effective_sync_wait_secs(60, 10, 25, 1), (10, false));
        assert_eq!(effective_sync_wait_secs(0, 600, 25, 1), (1, false));
        assert_eq!(effective_sync_wait_secs(90, 600, 60, 1), (60, true));
        assert_eq!(effective_sync_wait_secs(200, 600, 500, 1), (120, true));

        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let (val, meta) =
            tool_run_command_audited(&json!({"command": "echo fast", "wait_secs": 60}), &ctx).await;
        assert!(!is_err(&val), "{}", text_of(&val));
        assert_eq!(meta.wait_secs, Some(25));

        let (st_val, st_meta) =
            tool_job_read_audited(&json!({"job_id": "missing", "wait_secs": 60}), &ctx).await;
        assert!(is_err(&st_val));
        assert_eq!(st_meta.wait_secs, Some(25));
    }

    #[tokio::test]
    async fn custom_max_sync_wait_secs_caps_run_command_and_job_read() {
        let ws = temp_ws();
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.max_sync_wait_secs = 60;

        let (val, meta) =
            tool_run_command_audited(&json!({"command": "echo fast", "wait_secs": 90}), &ctx).await;
        assert!(!is_err(&val), "{}", text_of(&val));
        assert_eq!(meta.wait_secs, Some(60));

        let (st_val, st_meta) =
            tool_job_read_audited(&json!({"job_id": "missing", "wait_secs": 90}), &ctx).await;
        assert!(is_err(&st_val));
        assert_eq!(st_meta.wait_secs, Some(60));

        ctx.max_sync_wait_secs = 5;
        let (capped_val, capped_meta) =
            tool_run_command_audited(&json!({"command": "echo fast", "wait_secs": 20}), &ctx).await;
        assert!(!is_err(&capped_val), "{}", text_of(&capped_val));
        assert_eq!(capped_meta.wait_secs, Some(5));
        let (st_capped, st_capped_meta) =
            tool_job_read_audited(&json!({"job_id": "missing", "wait_secs": 20}), &ctx).await;
        assert!(is_err(&st_capped));
        assert_eq!(st_capped_meta.wait_secs, Some(5));
    }

    #[tokio::test]
    async fn job_read_running_returns_last_10_lines_and_error_count() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);

        let started = text_of(
            &tool_run_command(
                &json!({
                    "command": "for i in $(seq 1 35); do if [ $i -eq 3 ]; then echo 'step 3 error: early'; elif [ $i -eq 12 ]; then echo 'step 12 warning: note'; else echo \"step $i compiling\"; fi; done; sleep 10",
                    "wait_secs": 1
                }),
                &ctx,
            )
            .await,
        );
        let job_id = started
            .lines()
            .find_map(|l| l.strip_prefix("job_id: "))
            .expect("job_id")
            .to_string();
        let log_path = started
            .lines()
            .find_map(|l| l.strip_prefix("log: "))
            .expect("log")
            .to_string();

        let st = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "wait_secs": 0}), &ctx)
                .await
                .0,
        );
        assert!(st.contains("status: running"), "{st}");
        assert!(
            st.contains(
                "[running: last 10/35 lines, 25 earlier lines omitted, 2 error/warn line(s) seen]"
            ),
            "{st}"
        );
        assert!(
            st.contains("step 26 compiling") && st.contains("step 35 compiling"),
            "{st}"
        );
        assert!(!st.contains("step 25 compiling"), "{st}");
        assert!(!st.contains("step 1 compiling"), "{st}");

        let st_cap = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "wait_secs": 0}), &ctx)
                .await
                .0,
        );
        assert!(!st_cap.contains("wait_secs capped"), "{st_cap}");

        let st_full = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "full": true}), &ctx)
                .await
                .0,
        );
        assert!(
            st_full.contains("step 1 compiling") && st_full.contains("step 35 compiling"),
            "{st_full}"
        );
        assert!(!st_full.contains("[running: last"), "{st_full}");

        let _ = tool_job_control_audited(&json!({"action": "kill", "job_id": job_id}), &ctx)
            .await
            .0;
        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(log_path);
    }

    #[tokio::test]
    async fn sync_summarized_run_command_retains_job_and_cleans_unused_logs() {
        let ws = temp_ws();
        let data = TempDir::new("mylord-data-isolated");
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.data_dir = data.path().to_path_buf();
        let jobs_dir = ctx.data_dir.join("jobs");

        // 1) 긴 출력 동기 완료 -> 요약 + job_id 반환, view_file은 workspace 밖이라 거부,
        //    job_read(full/tail_lines/log_offset)로는 안전하게 원문 조회 가능
        let long_cmd = "for i in $(seq 1 260); do echo \"item-$i payload\"; done";
        let res = text_of(&tool_run_command(&json!({"command": long_cmd}), &ctx).await);
        assert!(res.contains("[summarized: 260 lines"), "{res}");
        let log_path = res
            .lines()
            .find_map(|l| l.split("full log: ").nth(1))
            .map(|s| s.trim_end_matches(']').to_string())
            .expect("full log path");
        let job_id = res
            .lines()
            .find_map(|l| l.strip_prefix("[job_id: "))
            .and_then(|s| s.split(';').next())
            .expect("retained job_id")
            .to_string();

        // workspace != data_dir 이므로 view_file은 거부된다.
        let vf = tool_view_file(&json!({"path": log_path}), &ctx);
        assert!(is_err(&vf), "{}", text_of(&vf));

        // job_read로 full / tail_lines / log_offset 모두 조회 가능.
        let st_full = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "full": true}), &ctx)
                .await
                .0,
        );
        assert!(st_full.contains("item-130 payload"), "{st_full}");
        let st_tail = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "tail_lines": 5}), &ctx)
                .await
                .0,
        );
        assert!(st_tail.contains("item-260 payload"), "{st_tail}");
        let st_off = text_of(
            &tool_job_read_audited(&json!({"job_id": job_id, "log_offset": 0}), &ctx)
                .await
                .0,
        );
        assert!(st_off.contains("item-1 payload"), "{st_off}");

        // 정리 후 테스트 디렉터리 비우기
        job_manager().lock().await.remove(&job_id);
        let _ = std::fs::remove_file(&log_path);

        // 2) full=true 동기 실행 후 고아 .log 파일이 남지 않아야 한다.
        let full_res =
            text_of(&tool_run_command(&json!({"command": long_cmd, "full": true}), &ctx).await);
        assert!(full_res.contains("item-130 payload"), "{full_res}");
        assert!(!full_res.contains("[job_id:"), "{full_res}");
        let remaining_after_full: Vec<_> = std::fs::read_dir(&jobs_dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining_after_full.is_empty(),
            "orphan log after full=true: {remaining_after_full:?}"
        );

        // 3) stdout 120줄 + stderr 100줄(합산만 >200) -> 요약 미발생 및 고아 .log 정리
        let split_cmd = "for i in $(seq 1 120); do echo \"out-$i\"; done; for i in $(seq 1 100); do echo \"err-$i\" >&2; done";
        let split_res = text_of(&tool_run_command(&json!({"command": split_cmd}), &ctx).await);
        assert!(!split_res.contains("[summarized:"), "{split_res}");
        assert!(split_res.contains("out-120") && split_res.contains("err-100"));
        assert!(!split_res.contains("[job_id:"), "{split_res}");
        let remaining_after_split: Vec<_> = std::fs::read_dir(&jobs_dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining_after_split.is_empty(),
            "orphan log after split streams: {remaining_after_split:?}"
        );
    }

    #[test]
    fn code_read_rust_array_types_and_nested_generics() {
        let ws = temp_ws();
        let src = r#"pub fn make_key() -> [u8; 32] {
    let buf = [0u8; 32];
    buf
}

impl Display for [u8; 32] {
    fn fmt(&self) -> usize {
        32
    }
}

impl<T: Into<String>> Wrapper<T> {
    pub fn unwrap_inner(
        self,
    ) -> T {
        self.0
    }
}

impl<'a, I: Iterator<Item = Vec<u8>>> Reader<'a, I>
where
    I: Send,
{
    pub fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.iter.next()
    }
}
"#;
        std::fs::write(ws.path().join("arr.rs"), src).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        let outline = text_of(&tool_code_read_audited(&json!({"file_path": "arr.rs"}), &ctx).0);
        assert!(outline.contains("fn make_key: 1-4"), "{outline}");
        assert!(
            outline.contains("impl Display for [u8; 32]: 6-10"),
            "{outline}"
        );
        assert!(outline.contains("  fn fmt: 7-9"), "{outline}");
        assert!(outline.contains("impl Wrapper: 12-18"), "{outline}");
        assert!(outline.contains("  fn unwrap_inner: 13-17"), "{outline}");
        assert!(outline.contains("impl Reader: 20-27"), "{outline}");
        assert!(outline.contains("  fn next_chunk: 24-26"), "{outline}");

        let key_sym = text_of(
            &tool_code_read_audited(&json!({"file_path": "arr.rs", "name": "make_key"}), &ctx).0,
        );
        assert!(key_sym.contains("let buf = [0u8; 32];"), "{key_sym}");

        let wrap_method = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "arr.rs", "name": "Wrapper::unwrap_inner"}),
                &ctx,
            )
            .0,
        );
        assert!(wrap_method.contains("self.0"), "{wrap_method}");

        let reader_method = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "arr.rs", "name": "Reader::next_chunk"}),
                &ctx,
            )
            .0,
        );
        assert!(
            reader_method.contains("self.iter.next()"),
            "{reader_method}"
        );
    }

    #[test]
    fn list_files_list_and_search_respect_max_output() {
        let ws = temp_ws();
        for i in 0..40 {
            let fname = format!("very_long_filename_padding_segment_{i:02}_abcdef.txt");
            std::fs::write(ws.path().join(fname), "x").unwrap();
        }
        let ctx = ctx_for(ws.path(), 400);

        let listed = text_of(&tool_list_files_audited(&json!({"path": "."}), &ctx).0);
        assert!(
            listed.len() <= 520,
            "list_dir len={}: {listed}",
            listed.len()
        );
        assert!(listed.contains("bytes omitted"), "{listed}");

        let found = text_of(&tool_list_files_audited(&json!({"pattern": "*.txt"}), &ctx).0);
        assert!(
            found.len() <= 520,
            "find_by_name len={}: {found}",
            found.len()
        );
        assert!(found.contains("bytes omitted"), "{found}");
    }

    #[tokio::test]
    async fn stdout_literal_stderr_marker_is_not_misclassified() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let cmd = "for i in $(seq 1 250); do if [ $i -eq 125 ]; then printf '[stderr]\\n'; else echo \"row-$i ok\"; fi; done";
        let res = text_of(&tool_run_command(&json!({"command": cmd}), &ctx).await);
        assert!(res.contains("[summarized: 250 lines"), "{res}");
        assert!(
            !res.contains("\n[stderr]\n"),
            "literal [stderr] in stdout must not split into stderr section: {res}"
        );
        if let Some(job_id) = res
            .lines()
            .find_map(|l| l.strip_prefix("[job_id: "))
            .and_then(|s| s.split(';').next())
        {
            job_manager().lock().await.remove(job_id);
        }
        if let Some(lp) = res
            .lines()
            .find_map(|l| l.split("full log: ").nth(1))
            .map(|s| s.trim_end_matches(']'))
        {
            let _ = std::fs::remove_file(lp);
        }
    }

    #[test]
    fn detect_x11_display_requires_existing_socket() {
        let dir = TempDir::new("mylord-x11-test");
        assert_eq!(detect_x11_display(dir.path()), None);
        std::fs::write(dir.path().join("X2"), "").unwrap();
        std::fs::write(dir.path().join("X10"), "").unwrap();
        std::fs::write(dir.path().join("Xbad"), "").unwrap();
        assert_eq!(detect_x11_display(dir.path()).as_deref(), Some(":2"));
        std::fs::write(dir.path().join("X0"), "").unwrap();
        assert_eq!(detect_x11_display(dir.path()).as_deref(), Some(":0"));
    }

    #[test]
    fn code_read_p2_edges() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);

        // 1) JS/TS 키워드 뒤 정규식 내부 중괄호가 스코프를 깨지 않아야 함
        let js_src = r#"function matchBraces(s) {
    return /a{b}/;
}

function afterRegex() {
    const x = 10 / 2;
    return x;
}
"#;
        std::fs::write(ws.path().join("re.js"), js_src).unwrap();
        let js_out = text_of(&tool_code_read_audited(&json!({"file_path": "re.js"}), &ctx).0);
        assert!(js_out.contains("fn matchBraces: 1-3"), "{js_out}");
        assert!(js_out.contains("fn afterRegex: 5-8"), "{js_out}");

        // 2) 동명 impl Config 블록을 @line / start_line으로 해소
        let rs_src = r#"struct Config;

impl Config {
    fn first(&self) {}
}

impl Config {
    fn second(&self) {}
}
"#;
        std::fs::write(ws.path().join("dup.rs"), rs_src).unwrap();
        let ambig = text_of(
            &tool_code_read_audited(&json!({"file_path": "dup.rs", "name": "impl Config"}), &ctx).0,
        );
        assert!(ambig.contains("- impl Config: 3-5"), "{ambig}");
        assert!(ambig.contains("- impl Config: 7-9"), "{ambig}");
        assert!(ambig.contains("name@start_line"), "{ambig}");
        assert!(ambig.contains("start_line"), "{ambig}");

        let by_at = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "dup.rs", "name": "impl Config@7"}),
                &ctx,
            )
            .0,
        );
        assert!(by_at.contains("fn second"), "{by_at}");
        assert!(!by_at.contains("fn first"), "{by_at}");

        let by_param = text_of(
            &tool_code_read_audited(
                &json!({"file_path": "dup.rs", "name": "impl Config", "start_line": 3}),
                &ctx,
            )
            .0,
        );
        assert!(by_param.contains("fn first"), "{by_param}");
        assert!(!by_param.contains("fn second"), "{by_param}");

        // 3) Python 3.12+ PEP 695 제네릭 함수 인식
        let py_src = r#"def identity[T](x: T) -> T:
    return x

async def fetch[T: str](key: T) -> T:
    return key
"#;
        std::fs::write(ws.path().join("gen.py"), py_src).unwrap();
        let py_out = text_of(&tool_code_read_audited(&json!({"file_path": "gen.py"}), &ctx).0);
        assert!(py_out.contains("fn identity: 1-2"), "{py_out}");
        assert!(py_out.contains("fn fetch: 4-5"), "{py_out}");
    }

    #[tokio::test]
    async fn p3_consistency_job_read_timeout_grep_include_and_view_eof_truncation() {
        let ws = temp_ws();
        let mut ctx = ctx_for(ws.path(), 120);
        ctx.max_timeout = 5;

        // 1) job_read wait_secs는 ctx.max_timeout도 함께 반영한다.
        let (st_val, st_meta) =
            tool_job_read_audited(&json!({"job_id": "missing", "wait_secs": 20}), &ctx).await;
        assert!(is_err(&st_val));
        assert_eq!(st_meta.wait_secs, Some(5));

        // 2) grep_search include가 구분자/공백만 있으면 필터 없이 정상 검색한다.
        std::fs::write(ws.path().join("hit.txt"), "needle_here\n").unwrap();
        let gr = text_of(&tool_grep_search(
            &json!({"query": "needle_here", "include": ", , "}),
            &ctx,
        ));
        assert!(gr.contains("hit.txt:1: needle_here"), "{gr}");

        // 3) view_file 마지막 줄 절단 시 존재하지 않는 start_line=(total+1) 안내를 출력하지 않는다.
        let huge_last = format!("{}\n", "Z".repeat(300));
        std::fs::write(ws.path().join("one.txt"), huge_last).unwrap();
        let vf = text_of(&tool_view_file(&json!({"file_path": "one.txt"}), &ctx));
        assert!(vf.contains("end of file reached"), "{vf}");
        assert!(!vf.contains("start_line=2"), "{vf}");
    }

    // ── 다중 파일 편집, 롤백 및 심볼 검색 진단 ───────────────

    #[test]
    fn edit_file_applies_mixed_encodings_crlf_and_preserves_mode() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("u.txt"), "hello\nworld\n").unwrap();
        let (cp_bytes, _, _) = EUC_KR.encode("한글 테스트\n");
        std::fs::write(ws.join("cp.txt"), cp_bytes.as_ref()).unwrap();
        std::fs::set_permissions(ws.join("cp.txt"), std::fs::Permissions::from_mode(0o640))
            .unwrap();
        std::fs::write(ws.join("w.txt"), "a\r\nb\r\n").unwrap();

        let args = json!({
            "files": [
                {"file_path": "u.txt", "edits": [{"target_content": "hello", "replacement_content": "hi"}]},
                {"file_path": "cp.txt", "edits": [{"target_content": "테스트", "replacement_content": "변경"}]},
                {"file_path": "w.txt", "edits": [{"target_content": "b", "replacement_content": "B"}]}
            ]
        });
        let (val, meta) = tool_edit_file_audited(&args, &ctx);
        assert!(!is_err(&val), "{}", text_of(&val));
        let out = text_of(&val);
        assert!(
            out.contains("applied 3 edit(s) (3 replacement(s)) across 3 file(s):"),
            "{out}"
        );
        assert!(
            out.contains("- u.txt: 1 edit(s), 1 replacement(s)"),
            "{out}"
        );
        assert!(!out.contains("(unchanged)"), "{out}");
        assert_eq!(
            std::fs::read_to_string(ws.join("u.txt")).unwrap(),
            "hi\nworld\n"
        );
        let (expected_cp, _, _) = EUC_KR.encode("한글 변경\n");
        assert_eq!(
            std::fs::read(ws.join("cp.txt")).unwrap(),
            expected_cp.as_ref()
        );
        assert_eq!(std::fs::read(ws.join("w.txt")).unwrap(), b"a\r\nB\r\n");
        let mode = std::fs::metadata(ws.join("cp.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
        assert_eq!(meta.path.as_deref(), Some("3 file(s)"));
        assert_eq!(meta.old_bytes, Some(12 + cp_bytes.len() + 6));
        assert_eq!(meta.new_bytes, Some(9 + expected_cp.len() + 6));
        assert_eq!(meta.edits_count, Some(3));
    }

    #[test]
    fn edit_file_stage1_failures_leave_every_file_unchanged() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("a.txt"), "alpha\n").unwrap();
        std::fs::write(ws.join("b.txt"), "beta\n").unwrap();
        std::fs::write(ws.join("c.txt"), "gamma\n").unwrap();
        let args = json!({
            "files": [
                {"file_path": "a.txt", "edits": [{"target_content": "alpha", "replacement_content": "A"}]},
                {"file_path": "b.txt", "edits": [{"target_content": "beta", "replacement_content": "B"}]},
                {"file_path": "c.txt", "edits": [{"target_content": "missing", "replacement_content": "X"}]}
            ]
        });
        let (val, meta) = tool_edit_file_audited(&args, &ctx);
        assert!(is_err(&val), "{}", text_of(&val));
        assert!(text_of(&val).contains("file #3"), "{}", text_of(&val));
        assert_eq!(
            std::fs::read_to_string(ws.join("a.txt")).unwrap(),
            "alpha\n"
        );
        assert_eq!(std::fs::read_to_string(ws.join("b.txt")).unwrap(), "beta\n");
        assert_eq!(
            std::fs::read_to_string(ws.join("c.txt")).unwrap(),
            "gamma\n"
        );
        assert!(meta.path.is_none() && meta.old_bytes.is_none() && meta.new_bytes.is_none());
        assert!(meta.edits_count.is_none());

        let (cp, _, _) = EUC_KR.encode("한글\n");
        std::fs::write(ws.join("cp.txt"), cp.as_ref()).unwrap();
        let args_bad = json!({
            "files": [
                {"file_path": "a.txt", "edits": [{"target_content": "alpha", "replacement_content": "A"}]},
                {"file_path": "b.txt", "edits": [{"target_content": "beta", "replacement_content": "B"}]},
                {"file_path": "cp.txt", "edits": [{"target_content": "한글", "replacement_content": "😀"}]}
            ]
        });
        let (bad, bad_meta) = tool_edit_file_audited(&args_bad, &ctx);
        assert!(is_err(&bad), "{}", text_of(&bad));
        assert!(text_of(&bad).contains("CP949/EUC-KR"), "{}", text_of(&bad));
        assert_eq!(
            std::fs::read_to_string(ws.join("a.txt")).unwrap(),
            "alpha\n"
        );
        assert_eq!(std::fs::read_to_string(ws.join("b.txt")).unwrap(), "beta\n");
        assert_eq!(std::fs::read(ws.join("cp.txt")).unwrap(), cp.as_ref());
        assert!(bad_meta.path.is_none());
    }

    #[test]
    fn edit_file_rejects_duplicate_paths_symlinks_and_hardlinks() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("a.rs"), "one\n").unwrap();
        let edit = json!([{"target_content": "one", "replacement_content": "two"}]);

        let dot = json!({"files": [
            {"file_path": "a.rs", "edits": edit},
            {"file_path": "./a.rs", "edits": edit}
        ]});
        let r1 = tool_edit_file_audited(&dot, &ctx).0;
        assert!(
            is_err(&r1) && text_of(&r1).contains("duplicate target file"),
            "{}",
            text_of(&r1)
        );
        assert_eq!(std::fs::read_to_string(ws.join("a.rs")).unwrap(), "one\n");

        std::os::unix::fs::symlink(ws.join("a.rs"), ws.join("alias.rs")).unwrap();
        let sym = json!({"files": [
            {"file_path": "a.rs", "edits": edit},
            {"file_path": "alias.rs", "edits": edit}
        ]});
        let r2 = tool_edit_file_audited(&sym, &ctx).0;
        assert!(
            is_err(&r2) && text_of(&r2).contains("duplicate target file"),
            "{}",
            text_of(&r2)
        );
        assert_eq!(std::fs::read_to_string(ws.join("a.rs")).unwrap(), "one\n");

        std::fs::hard_link(ws.join("a.rs"), ws.join("hard.rs")).unwrap();
        let hard = json!({"files": [
            {"file_path": "a.rs", "edits": edit},
            {"file_path": "hard.rs", "edits": edit}
        ]});
        let r3 = tool_edit_file_audited(&hard, &ctx).0;
        assert!(
            is_err(&r3) && text_of(&r3).contains("duplicate target file"),
            "{}",
            text_of(&r3)
        );
        assert_eq!(std::fs::read_to_string(ws.join("a.rs")).unwrap(), "one\n");
    }

    #[test]
    fn edit_file_validates_input_and_output_byte_budget() {
        assert_eq!(MAX_EDIT_FILES, 64);
        assert_eq!(MAX_EDIT_TOTAL_BYTES, 16 * 1024 * 1024);
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("a.rs"), "alpha\n").unwrap();
        assert!(is_err(&tool_edit_file_audited(&json!({}), &ctx).0));
        assert!(is_err(
            &tool_edit_file_audited(&json!({"files": null}), &ctx).0
        ));
        assert!(is_err(
            &tool_edit_file_audited(&json!({"files": "a.rs"}), &ctx).0
        ));
        assert!(is_err(
            &tool_edit_file_audited(&json!({"files": []}), &ctx).0
        ));
        let non_obj = tool_edit_file_audited(&json!({"files": ["a.rs"]}), &ctx).0;
        assert!(is_err(&non_obj) && text_of(&non_obj).contains("file #1 must be an object"));
        let bad_edit = tool_edit_file_audited(
            &json!({"files": [{"file_path": "a.rs", "edits": [123]}]}),
            &ctx,
        )
        .0;
        assert!(
            is_err(&bad_edit) && text_of(&bad_edit).contains("file #1 edit #1 must be an object")
        );
        let empty_edits = tool_edit_file_audited(
            &json!({"files": [{"file_path": "a.rs", "edits": []}]}),
            &ctx,
        )
        .0;
        assert!(
            is_err(&empty_edits)
                && text_of(&empty_edits).contains("edits must be a non-empty array")
        );
        for bad_path in [Value::Null, json!(""), json!("   ")] {
            let r = tool_edit_file_audited(
                &json!({"files": [{"file_path": bad_path, "edits": [{"target_content": "a", "replacement_content": "b"}]}]}),
                &ctx,
            ).0;
            assert!(
                is_err(&r) && text_of(&r).contains("file_path is required"),
                "{}",
                text_of(&r)
            );
        }
        let escape = tool_edit_file_audited(
            &json!({"files": [{"file_path": "../outside.txt", "edits": [{"target_content": "a", "replacement_content": "b"}]}]}),
            &ctx,
        ).0;
        assert!(is_err(&escape), "{}", text_of(&escape));

        // 파일 수 상한 초과 거부 (65개).
        let too_many: Vec<Value> = (0..=MAX_EDIT_FILES)
            .map(|i| {
                json!({
                    "file_path": format!("f{i}.txt"),
                    "edits": [{"target_content": "a", "replacement_content": "b"}]
                })
            })
            .collect();
        let over_files = tool_edit_file_audited(&json!({"files": too_many}), &ctx).0;
        assert!(
            is_err(&over_files) && text_of(&over_files).contains("too many files"),
            "{}",
            text_of(&over_files)
        );

        // start_line: null 은 허용된다.
        let null_line = tool_edit_file_audited(
            &json!({"files": [{"file_path": "a.rs", "edits": [{"target_content": "alpha", "replacement_content": "A", "start_line": null}]}]}),
            &ctx,
        ).0;
        assert!(!is_err(&null_line), "{}", text_of(&null_line));
        assert_eq!(std::fs::read_to_string(ws.join("a.rs")).unwrap(), "A\n");

        // 여러 파일 누적 raw 상한 초과 시 디스크 무변경.
        let mut nine_mb = vec![b'a'; 9 * 1024 * 1024];
        nine_mb.extend_from_slice(b"\nUNIQUE_END\n");
        std::fs::write(ws.join("big1.txt"), &nine_mb).unwrap();
        std::fs::write(ws.join("big2.txt"), &nine_mb).unwrap();
        let over_raw = tool_edit_file_audited(
            &json!({"files": [
                {"file_path": "big1.txt", "edits": [{"target_content": "UNIQUE_END", "replacement_content": "DONE"}]},
                {"file_path": "big2.txt", "edits": [{"target_content": "UNIQUE_END", "replacement_content": "DONE"}]}
            ]}),
            &ctx,
        ).0;
        assert!(
            is_err(&over_raw) && text_of(&over_raw).contains("total raw bytes exceed limit"),
            "{}",
            text_of(&over_raw)
        );
        assert_eq!(std::fs::read(ws.join("big1.txt")).unwrap(), nine_mb);
        assert_eq!(std::fs::read(ws.join("big2.txt")).unwrap(), nine_mb);
        let _ = std::fs::remove_file(ws.join("big1.txt"));
        let _ = std::fs::remove_file(ws.join("big2.txt"));

        // allow_multiple 치환 증폭으로 out_bytes 총량 상한 초과 시 조기 중단 + 디스크 무변경.
        let amp_src = "x\n".repeat(2000);
        std::fs::write(ws.join("amp.txt"), &amp_src).unwrap();
        let chunk = "y".repeat(10_000);
        let amp = tool_edit_file_audited(
            &json!({"files": [{"file_path": "amp.txt", "edits": [{
                "target_content": "x",
                "replacement_content": chunk,
                "allow_multiple": true
            }]}]}),
            &ctx,
        )
        .0;
        assert!(
            is_err(&amp) && text_of(&amp).contains("exceeds limit"),
            "{}",
            text_of(&amp)
        );
        assert_eq!(
            std::fs::read_to_string(ws.join("amp.txt")).unwrap(),
            amp_src
        );

        // 단일 치환 거대 문자열 초과도 방어.
        std::fs::write(ws.join("amp_single.txt"), "x").unwrap();
        let huge = "y".repeat(MAX_EDIT_TOTAL_BYTES + 64);
        let amp_single = tool_edit_file_audited(
            &json!({"files": [{"file_path": "amp_single.txt", "edits": [{"target_content": "x", "replacement_content": huge}]}]}),
            &ctx,
        ).0;
        assert!(is_err(&amp_single), "{}", text_of(&amp_single));
        assert_eq!(
            std::fs::read_to_string(ws.join("amp_single.txt")).unwrap(),
            "x"
        );

        // UTF-16LE 환경에서도 16 MiB 바이트 기준 증폭 조기 차단.
        let mut utf16_raw = vec![0xFFu8, 0xFE];
        for u in "x\n".repeat(1000).encode_utf16() {
            utf16_raw.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(ws.join("amp_u16.txt"), &utf16_raw).unwrap();
        let amp_u16 = tool_edit_file_audited(
            &json!({"files": [{"file_path": "amp_u16.txt", "edits": [{
                "target_content": "x",
                "replacement_content": "z".repeat(9_000),
                "allow_multiple": true
            }]}]}),
            &ctx,
        )
        .0;
        assert!(
            is_err(&amp_u16) && text_of(&amp_u16).contains("exceeds limit"),
            "{}",
            text_of(&amp_u16)
        );
        assert_eq!(std::fs::read(ws.join("amp_u16.txt")).unwrap(), utf16_raw);
    }

    fn make_plan(
        ws: &Path,
        name: &str,
        raw: &[u8],
        out: &[u8],
        edits: usize,
        replaced: usize,
    ) -> PreparedFile {
        PreparedFile {
            display_path: name.to_string(),
            path: ws.join(name),
            raw: raw.to_vec(),
            out_bytes: out.to_vec(),
            edits_count: edits,
            total_replaced: replaced,
            orig_len: raw.len() as u64,
            orig_mtime: None,
            orig_dev: 0,
            orig_ino: 0,
        }
    }

    #[test]
    fn edit_file_aborts_if_file_changed_before_stage2_write() {
        use std::os::unix::fs::MetadataExt;

        let ws = temp_ws();
        let path = ws.join("race.txt");
        std::fs::write(&path, "old\n").unwrap();
        let md = std::fs::metadata(&path).unwrap();
        let plan = PreparedFile {
            display_path: "race.txt".into(),
            path: path.clone(),
            raw: b"old\n".to_vec(),
            out_bytes: b"new\n".to_vec(),
            edits_count: 1,
            total_replaced: 1,
            orig_len: md.len(),
            orig_mtime: md.modified().ok(),
            orig_dev: md.dev(),
            orig_ino: md.ino(),
        };
        assert!(verify_plans_fresh(&[plan]).is_ok());

        let md2 = std::fs::metadata(&path).unwrap();
        let stale_plan = PreparedFile {
            display_path: "race.txt".into(),
            path: path.clone(),
            raw: b"old\n".to_vec(),
            out_bytes: b"new\n".to_vec(),
            edits_count: 1,
            total_replaced: 1,
            orig_len: md2.len(),
            orig_mtime: md2.modified().ok(),
            orig_dev: md2.dev(),
            orig_ino: md2.ino(),
        };
        std::fs::write(&path, "external edit!\n").unwrap();
        let err = verify_plans_fresh(&[stale_plan]).unwrap_err();
        assert!(
            err.contains("file changed on disk during validation"),
            "{err}"
        );
        assert!(err.contains("no files written"), "{err}");
    }

    #[test]
    fn write_prepared_files_skips_noop_and_reports_rollback_failures() {
        let ws = temp_ws();
        let a = ws.join("a.txt");
        let b = ws.join("b.txt");
        let c = ws.join("c.txt");
        let plans = vec![
            make_plan(ws.path(), "a.txt", b"one", b"ONE", 1, 1),
            make_plan(ws.path(), "b.txt", b"same", b"same", 1, 1),
            make_plan(ws.path(), "c.txt", b"three", b"THREE", 1, 1),
        ];
        let mut calls: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let res = write_prepared_files_with(&plans, |path, bytes| {
            calls.push((path.to_path_buf(), bytes.to_vec()));
            if path == c {
                Err("disk full".into())
            } else {
                Ok(())
            }
        });
        let fail = res.unwrap_err();
        assert_eq!(fail.failed_path, "c.txt");
        assert_eq!(fail.err, "disk full");
        assert_eq!(fail.rolled_back, 1);
        assert!(fail.rollback_failures.is_empty());
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0], (a.clone(), b"ONE".to_vec()));
        assert_eq!(calls[1].0, c);
        assert_eq!(calls[2], (a.clone(), b"one".to_vec()));
        assert!(
            calls.iter().all(|(p, _)| p != &b),
            "no-op 파일은 기록/롤백 대상이 아니어야 함"
        );

        // 롤백 일부 실패 + [aborted] AuditMeta + 잔여 파일 명시.
        let plans2 = vec![
            make_plan(ws.path(), "a.txt", b"one", b"ONE", 1, 1),
            make_plan(ws.path(), "b.txt", b"two", b"TWO", 1, 1),
            make_plan(ws.path(), "c.txt", b"three", b"THREE", 1, 1),
        ];
        let res2 = write_prepared_files_with(&plans2, |path, bytes| {
            if path == c {
                return Err("disk full".into());
            }
            if path == a && bytes == b"one" {
                return Err("rollback denied".into());
            }
            Ok(())
        });
        let fail2 = res2.unwrap_err();
        assert_eq!(fail2.rolled_back, 1);
        assert_eq!(
            fail2.rollback_failures,
            vec![("a.txt".into(), "rollback denied".into())]
        );
        let mut meta = AuditMeta::default();
        let val = finish_edit_file(&plans2, Err(fail2), &mut meta);
        let msg = text_of(&val);
        assert!(is_err(&val));
        assert!(
            msg.contains("edit_file aborted: c.txt (disk full; target unchanged via atomic write)"),
            "{msg}"
        );
        assert!(
            msg.contains("rolled back 1 previously written file(s)"),
            "{msg}"
        );
        assert!(
            msg.contains("rollback failed for 1 file(s): a.txt: rollback denied"),
            "{msg}"
        );
        assert_eq!(meta.path.as_deref(), Some("3 file(s) [aborted]"));
        assert!(meta.old_bytes.is_none() && meta.new_bytes.is_none());
        assert_eq!(meta.edits_count, Some(3));

        // 성공 응답의 (unchanged) 표시.
        let mut ok_meta = AuditMeta::default();
        let ok_val = finish_edit_file(&plans, Ok(vec![0, 2]), &mut ok_meta);
        let ok_text_val = text_of(&ok_val);
        assert!(!is_err(&ok_val));
        assert!(
            ok_text_val.contains("- b.txt: 1 edit(s), 1 replacement(s) (unchanged)"),
            "{ok_text_val}"
        );
        assert_eq!(ok_meta.path.as_deref(), Some("3 file(s)"));
    }

    #[test]
    fn edit_file_summary_and_registry_schema() {
        let args = json!({"files": [
            {"file_path": "a.rs", "edits": [
                {"target_content": "a", "replacement_content": "b"},
                {"target_content": "c", "replacement_content": "d"}
            ]},
            {"file_path": "b.rs", "edits": [{"target_content": "e", "replacement_content": "f"}]}
        ]});
        assert_eq!(summarize_args("edit_file", &args), "files=2 edits=3");
        let reg = tools_registry(false);
        let edit = reg.iter().find(|t| t["name"] == "edit_file").unwrap();
        assert!(
            edit["description"]
                .as_str()
                .unwrap()
                .contains("Validate all before writing")
        );
        assert_eq!(edit["inputSchema"]["required"], json!(["files"]));
        let item = &edit["inputSchema"]["properties"]["files"]["items"];
        assert_eq!(item["required"], json!(["file_path", "edits"]));
        assert_eq!(
            item["properties"]["edits"]["items"]["required"],
            json!(["target_content", "replacement_content"])
        );
    }

    #[test]
    fn replace_duplicate_and_missing_hints_with_line_numbers() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("single.txt"), "a\n").unwrap();
        let single = tool_edit_file_audited(
            &json!({"files": [{"file_path": "single.txt", "edits": [{"target_content": "zzz", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let single_txt = text_of(&single);
        assert!(is_err(&single));
        assert_eq!(single_txt, "file #1 (single.txt): target_content not found");

        std::fs::write(ws.join("dup.txt"), "l1\nfoo\nl3\nfoo\nl5\n").unwrap();
        let dup = tool_edit_file_audited(
            &json!({"files": [{"file_path": "dup.txt", "edits": [{"target_content": "foo", "replacement_content": "bar", "start_line": 2, "end_line": 4}]}]}),
            &ctx,
        ).0;
        let dup_txt = text_of(&dup);
        assert!(is_err(&dup));
        assert!(
            dup_txt.contains("target_content matches 2 times in lines 2-4"),
            "{dup_txt}"
        );
        assert!(dup_txt.contains("(at lines 2, 4)"), "{dup_txt}");

        std::fs::write(ws.join("many.txt"), "dup\n".repeat(12)).unwrap();
        let many = tool_edit_file_audited(
            &json!({"files": [{"file_path": "many.txt", "edits": [{"target_content": "dup", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let many_txt = text_of(&many);
        assert!(is_err(&many));
        assert!(
            many_txt.contains("(at lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, ... (+2 more))"),
            "{many_txt}"
        );
    }

    #[test]
    fn replace_not_found_hints_cover_range_whitespace_nearest_and_minified() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let ten_lines = String::from("l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nTEN\n");
        std::fs::write(ws.join("range.txt"), &ten_lines).unwrap();
        let outside = tool_edit_file_audited(
            &json!({"files": [{"file_path": "range.txt", "edits": [{"target_content": "TEN", "replacement_content": "T", "start_line": 2, "end_line": 3}]}]}),
            &ctx,
        ).0;
        let out_txt = text_of(&outside);
        assert!(is_err(&outside));
        assert!(
            out_txt.contains("target_content not found in lines 2-3"),
            "{out_txt}"
        );
        assert!(
            out_txt.contains(
                "hint: exact match found in full file (outside or crossing lines 2-3) at line(s) 10"
            ),
            "{out_txt}"
        );

        std::fs::write(ws.join("cross.txt"), "aa\nbb\ncc\n").unwrap();
        let crossing = tool_edit_file_audited(
            &json!({"files": [{"file_path": "cross.txt", "edits": [{"target_content": "bb\ncc", "replacement_content": "X", "start_line": 1, "end_line": 2}]}]}),
            &ctx,
        ).0;
        let cross_txt = text_of(&crossing);
        assert!(is_err(&crossing));
        assert!(
            cross_txt.contains("outside or crossing lines 1-2) at line(s) 2"),
            "{cross_txt}"
        );

        std::fs::write(ws.join("ws.txt"), "fn main() {\n    let x=1;\n}\n").unwrap();
        let ws_res = tool_edit_file_audited(
            &json!({"files": [{"file_path": "ws.txt", "edits": [{"target_content": "fn main() {\n  let x=1;\n}", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let ws_txt = text_of(&ws_res);
        assert!(is_err(&ws_res));
        assert!(
            ws_txt.contains("whitespace/indentation differs"),
            "{ws_txt}"
        );
        assert!(ws_txt.contains("2:     let x=1;"), "{ws_txt}");

        std::fs::write(ws.join("blank.txt"), "a\n  \nb\n").unwrap();
        let blank = tool_edit_file_audited(
            &json!({"files": [{"file_path": "blank.txt", "edits": [{"target_content": "\t\t", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let blank_txt = text_of(&blank);
        assert!(is_err(&blank));
        assert_eq!(
            blank_txt, "file #1 (blank.txt): target_content not found",
            "{blank_txt}"
        );
        assert!(!blank_txt.contains("hint:"), "{blank_txt}");

        std::fs::write(
            ws.join("near.txt"),
            "fn compute_values() {\n    let total = 1;\n}\n",
        )
        .unwrap();
        let near = tool_edit_file_audited(
            &json!({"files": [{"file_path": "near.txt", "edits": [{"target_content": "fn compute_value() {", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let near_txt = text_of(&near);
        assert!(is_err(&near));
        assert!(
            near_txt.contains("closest line differs near line 1"),
            "{near_txt}"
        );
        assert!(near_txt.contains("1: fn compute_values() {"), "{near_txt}");

        // 단독 "}" 같은 1~4자 줄이 contains 로 오탐되지 않아야 함.
        std::fs::write(ws.join("brace.rs"), "fn other() {\n    let a = 1;\n}\n").unwrap();
        let brace = tool_edit_file_audited(
            &json!({"files": [{"file_path": "brace.rs", "edits": [{"target_content": "fn main() { return 1; }", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let brace_txt = text_of(&brace);
        assert!(is_err(&brace));
        assert_eq!(
            brace_txt, "file #1 (brace.rs): target_content not found",
            "{brace_txt}"
        );
        assert!(!brace_txt.contains("hint:"), "{brace_txt}");

        // 줄 맨 앞 1단어(let <-> var)만 달라도 접미사 일치로 근접 줄을 찾아야 함.
        std::fs::write(ws.join("prefix_diff.rs"), "    let total = 1;\n").unwrap();
        let pfx = tool_edit_file_audited(
            &json!({"files": [{"file_path": "prefix_diff.rs", "edits": [{"target_content": "    var total = 1;", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let pfx_txt = text_of(&pfx);
        assert!(is_err(&pfx));
        assert!(
            pfx_txt.contains("closest line differs near line 1"),
            "{pfx_txt}"
        );
        assert!(pfx_txt.contains("1:     let total = 1;"), "{pfx_txt}");

        let long_line = format!("{}끝\n", "가".repeat(600));
        std::fs::write(ws.join("minified.txt"), &long_line).unwrap();
        let min_target = format!("{}끌", "가".repeat(599));
        let min = tool_edit_file_audited(
            &json!({"files": [{"file_path": "minified.txt", "edits": [{"target_content": min_target, "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let min_txt = text_of(&min);
        assert!(is_err(&min));
        assert!(
            min_txt.contains("closest line differs"),
            "{}",
            &min_txt[..min_txt.len().min(200)]
        );
        assert!(min_txt.len() < 1000, "len={}", min_txt.len());

        // whitespace_match_hint: HINT_MAX_SCAN_LINES(20,000) / HINT_MAX_SCAN_BYTES(2 MiB) 이후는 생략.
        let mut many_lines = "pad\n".repeat(20_005);
        many_lines.push_str("    let beyond_lines = 1;\n    let keep_lines = 2;\n");
        std::fs::write(ws.join("many_ws.txt"), &many_lines).unwrap();
        let over_lines = tool_edit_file_audited(
            &json!({"files": [{"file_path": "many_ws.txt", "edits": [{"target_content": "  let beyond_lines = 1;\n  let keep_lines = 2;", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let over_lines_txt = text_of(&over_lines);
        assert!(is_err(&over_lines));
        assert_eq!(
            over_lines_txt, "file #1 (many_ws.txt): target_content not found",
            "{over_lines_txt}"
        );

        let mut big_ws = format!("{}\n", "p".repeat(2 * 1024 * 1024 + 128));
        big_ws.push_str("    let beyond_bytes = 2;\n    let keep_bytes = 3;\n");
        std::fs::write(ws.join("big_ws.txt"), &big_ws).unwrap();
        let over_bytes = tool_edit_file_audited(
            &json!({"files": [{"file_path": "big_ws.txt", "edits": [{"target_content": "  let beyond_bytes = 2;\n  let keep_bytes = 3;", "replacement_content": "X"}]}]}),
            &ctx,
        ).0;
        let over_bytes_txt = text_of(&over_bytes);
        assert!(is_err(&over_bytes));
        assert_eq!(
            over_bytes_txt, "file #1 (big_ws.txt): target_content not found",
            "{over_bytes_txt}"
        );
    }

    #[test]
    fn read_file_for_edit_rejects_non_regular_file_fd() {
        let ws = temp_ws();
        let sub = ws.join("subdir");
        std::fs::create_dir(&sub).unwrap();
        let err = match read_file_for_edit(&sub, None) {
            Ok(_) => panic!("디렉터리는 거부되어야 함"),
            Err(e) => e,
        };
        assert!(err.starts_with("not a file:"), "{err}");
    }

    #[test]
    fn code_read_not_found_lists_similar_candidates() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = "struct Config {\n    x: u8,\n}\n\nimpl Config {\n    fn tool_replace_content_impl() {}\n}\n\nfn helper_one() {}\nfn helper_two() {}\nfn alpha_beta() {}\nfn alpha_beta_extra() {}\n";
        std::fs::write(ws.join("sym.rs"), src).unwrap();

        let (impl_res, _) = tool_code_read_audited(
            &json!({"file_path": "sym.rs", "name": "impl Config@99"}),
            &ctx,
        );
        let impl_txt = text_of(&impl_res);
        assert!(is_err(&impl_res), "{impl_txt}");
        assert!(
            impl_txt.starts_with("symbol not found: 'impl Config@99' in "),
            "{impl_txt}"
        );
        assert!(impl_txt.contains("similar symbols:"), "{impl_txt}");
        let first = impl_txt.lines().nth(2).unwrap_or("");
        assert!(first.starts_with("- impl Config: 5-7"), "{impl_txt}");

        let prefix = tool_code_read_audited(
            &json!({"file_path": "sym.rs", "name": "fn tool_replace"}),
            &ctx,
        )
        .0;
        assert!(is_err(&prefix));
        assert!(
            text_of(&prefix).contains("- fn Config::tool_replace_content_impl:"),
            "{}",
            text_of(&prefix)
        );

        let exact = tool_code_read_audited(
            &json!({"file_path": "sym.rs", "name": "fn alpha_beta@99"}),
            &ctx,
        )
        .0;
        let exact_txt = text_of(&exact);
        let exact_first = exact_txt.lines().nth(2).unwrap_or("");
        assert!(exact_first.starts_with("- fn alpha_beta:"), "{exact_txt}");
        assert!(exact_txt.contains("- fn alpha_beta_extra:"), "{exact_txt}");

        let mut many = String::new();
        for i in 0..12 {
            many.push_str(&format!("fn zz_target_{i:02}() {{}}\n"));
        }
        std::fs::write(ws.join("many.rs"), many).unwrap();
        let many_res =
            tool_code_read_audited(&json!({"file_path": "many.rs", "name": "zz_target"}), &ctx).0;
        let many_txt = text_of(&many_res);
        assert!(is_err(&many_res));
        let listed = many_txt.lines().filter(|l| l.starts_with("- ")).count();
        assert_eq!(listed, 8, "{many_txt}");

        let none =
            tool_code_read_audited(&json!({"file_path": "sym.rs", "name": "zzz_nope"}), &ctx).0;
        let none_txt = text_of(&none);
        assert!(is_err(&none));
        assert!(!none_txt.contains("similar symbols"), "{none_txt}");
        assert!(
            none_txt.starts_with("symbol not found: 'zzz_nope' in "),
            "{none_txt}"
        );
        assert_eq!(none_txt.lines().count(), 1, "{none_txt}");
    }

    #[test]
    fn code_read_names_reads_multiple_symbols_with_at_line() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = "fn alpha() {\n    let a = 1;\n}\n\nfn beta() {\n    let b = 2;\n}\n\nfn dup() {\n    let d = 1;\n}\n\nfn dup() {\n    let d = 2;\n}\n";
        std::fs::write(ws.join("multi.rs"), src).unwrap();

        let res = tool_code_read_audited(
            &json!({"file_path": "multi.rs", "names": ["alpha", "fn beta", "dup@13"]}),
            &ctx,
        )
        .0;
        let txt = text_of(&res);
        assert!(!is_err(&res), "{txt}");
        assert!(txt.contains("let a = 1;"), "{txt}");
        assert!(txt.contains("let b = 2;"), "{txt}");
        assert!(txt.contains("let d = 2;"), "{txt}");
        assert!(!txt.contains("let d = 1;"), "{txt}");
        let sections: Vec<&str> = txt.trim_end().split("\n\n").collect();
        assert_eq!(sections.len(), 3, "{txt}");

        assert!(
            summarize_args(
                "code_read",
                &json!({"file_path": "multi.rs", "names": ["alpha", "beta"]})
            )
            .contains("names=2")
        );
    }

    #[test]
    fn code_read_names_partial_and_all_missing() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = "fn alpha() {\n    let a = 1;\n}\n\nfn alpha_beta() {}\n";
        std::fs::write(ws.join("partial.rs"), src).unwrap();

        let partial = tool_code_read_audited(
            &json!({"file_path": "partial.rs", "names": ["alpha_bet", "alpha"]}),
            &ctx,
        )
        .0;
        let partial_txt = text_of(&partial);
        assert!(!is_err(&partial), "{partial_txt}");
        assert!(
            partial_txt.contains("symbol not found: 'alpha_bet'"),
            "{partial_txt}"
        );
        assert!(partial_txt.contains("similar symbols:"), "{partial_txt}");
        assert!(partial_txt.contains("- fn alpha_beta:"), "{partial_txt}");
        assert!(partial_txt.contains("let a = 1;"), "{partial_txt}");

        let all_missing = tool_code_read_audited(
            &json!({"file_path": "partial.rs", "names": ["zzz_nope", "yyy_nope"]}),
            &ctx,
        )
        .0;
        let all_txt = text_of(&all_missing);
        assert!(is_err(&all_missing), "{all_txt}");
        assert!(
            all_txt.contains("symbol not found: 'zzz_nope'"),
            "{all_txt}"
        );
        assert!(
            all_txt.contains("symbol not found: 'yyy_nope'"),
            "{all_txt}"
        );
        assert!(all_txt.contains("\n\n"), "{all_txt}");
    }

    #[test]
    fn code_read_names_validation_errors() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        std::fs::write(ws.join("v.rs"), "fn alpha() {}\n").unwrap();

        let both = tool_code_read_audited(
            &json!({"file_path": "v.rs", "name": "alpha", "names": ["alpha"]}),
            &ctx,
        )
        .0;
        assert!(is_err(&both));
        assert_eq!(text_of(&both), "name and names cannot be combined");

        let outline = tool_code_read_audited(&json!({"file_path": "v.rs"}), &ctx).0;
        assert!(!is_err(&outline), "{outline}");
        assert!(text_of(&outline).contains("alpha"), "{outline}");

        let with_line = tool_code_read_audited(
            &json!({"file_path": "v.rs", "names": ["alpha"], "start_line": 1}),
            &ctx,
        )
        .0;
        assert!(is_err(&with_line));
        assert_eq!(
            text_of(&with_line),
            "start_line cannot be combined with names; use 'name@start_line'"
        );

        let empty = tool_code_read_audited(&json!({"file_path": "v.rs", "names": []}), &ctx).0;
        assert!(is_err(&empty), "{}", text_of(&empty));

        let seventeen: Vec<String> = (0..17).map(|i| format!("s{i}")).collect();
        let too_many =
            tool_code_read_audited(&json!({"file_path": "v.rs", "names": seventeen}), &ctx).0;
        assert!(is_err(&too_many), "{}", text_of(&too_many));

        let blank = tool_code_read_audited(
            &json!({"file_path": "v.rs", "names": ["alpha", "   "]}),
            &ctx,
        )
        .0;
        assert!(is_err(&blank), "{}", text_of(&blank));

        let non_string =
            tool_code_read_audited(&json!({"file_path": "v.rs", "names": ["alpha", 3]}), &ctx).0;
        assert!(is_err(&non_string), "{}", text_of(&non_string));
    }

    #[test]
    fn grep_files_only_counts_all_files_and_ignores_context() {
        let ws = temp_ws();
        let big: String = (0..160).map(|i| format!("needle {i}\n")).collect();
        std::fs::write(ws.join("a_big.txt"), big).unwrap();
        std::fs::write(ws.join("m_mid.txt"), "needle\n").unwrap();
        std::fs::write(ws.join("z_last.txt"), "needle\nneedle\n").unwrap();
        let ctx = ctx_for(ws.path(), 1_000_000);

        let out = text_of(&tool_grep_search(
            &json!({"query": "needle", "files_only": true, "context": 2}),
            &ctx,
        ));
        assert!(out.starts_with("163 hit(s) in 3 file(s)\n"), "{out}");
        assert!(out.contains("a_big.txt (160 hit(s))"), "{out}");
        assert!(out.contains("m_mid.txt (1 hit(s))"), "{out}");
        assert!(out.contains("z_last.txt (2 hit(s))"), "{out}");
        assert!(
            !out.contains("needle 0"),
            "context/body lines must be omitted: {out}"
        );
        assert!(!out.contains("\n--\n"), "{out}");

        let reject = tool_grep_search(
            &json!({"query": "needle", "files_only": true, "cursor": "a_big.txt:1"}),
            &ctx,
        );
        assert!(is_err(&reject), "{}", text_of(&reject));
        assert_eq!(
            text_of(&reject),
            "cursor cannot be combined with files_only"
        );
        assert!(
            summarize_args(
                "grep_search",
                &json!({"query": "needle", "files_only": true})
            )
            .contains("files_only=true")
        );
    }

    #[test]
    fn grep_files_only_caps_at_500_files() {
        let ws = temp_ws();
        for i in 0..501 {
            std::fs::write(ws.join(format!("f{i:03}.txt")), "needle\n").unwrap();
        }
        let ctx = ctx_for(ws.path(), 1_000_000);
        let out = text_of(&tool_grep_search(
            &json!({"query": "needle", "files_only": true}),
            &ctx,
        ));
        assert!(out.starts_with("500 hit(s) in 500 file(s)\n"), "{out}");
        assert!(
            out.contains("capped at 500 files (narrow with search_dir/include/query)"),
            "{out}"
        );
        let listed = out.lines().filter(|l| l.contains(" (1 hit(s))")).count();
        assert_eq!(listed, 500, "{out}");
    }

    #[test]
    fn list_files_max_depth_limits_traversal() {
        let ws = temp_ws();
        std::fs::write(ws.join("top.txt"), "t").unwrap();
        std::fs::create_dir_all(ws.path().join("one/two/three")).unwrap();
        std::fs::write(ws.join("one/a.txt"), "a").unwrap();
        std::fs::write(ws.join("one/two/b.txt"), "b").unwrap();
        std::fs::write(ws.join("one/two/three/c.txt"), "c").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        let d1 = text_of(
            &tool_list_files_audited(
                &json!({"path": ".", "max_depth": 1, "recursive": true}),
                &ctx,
            )
            .0,
        );
        assert!(d1.contains("top.txt") && d1.contains("one/"), "{d1}");
        assert!(!d1.contains("one/a.txt"), "{d1}");

        let d2 = text_of(&tool_list_files_audited(&json!({"path": ".", "max_depth": 2}), &ctx).0);
        assert!(d2.contains("one/a.txt") && d2.contains("one/two/"), "{d2}");
        assert!(!d2.contains("one/two/b.txt"), "{d2}");

        let d0 = tool_list_files_audited(&json!({"path": ".", "max_depth": 0}), &ctx).0;
        assert!(is_err(&d0));
        assert_eq!(text_of(&d0), "max_depth must be >= 1");

        assert!(
            summarize_args("list_files", &json!({"path": ".", "max_depth": 2}))
                .contains("max_depth=2")
        );
    }

    #[test]
    fn list_files_max_depth_bfs_keeps_shallow_siblings_when_deep_branch_caps() {
        let ws = temp_ws();
        for branch in ["a", "b"] {
            let deep = ws.path().join(branch).join("deep");
            std::fs::create_dir_all(&deep).unwrap();
            std::fs::write(ws.path().join(branch).join("shallow.txt"), "s").unwrap();
            for i in 0..1000 {
                std::fs::write(deep.join(format!("f{i:04}.txt")), "x").unwrap();
            }
        }
        let ctx = ctx_for(ws.path(), 200_000);
        let out = text_of(&tool_list_files_audited(&json!({"path": ".", "max_depth": 3}), &ctx).0);
        assert!(out.contains("a/shallow.txt"), "{out}");
        assert!(out.contains("b/shallow.txt"), "{out}");
        assert!(out.contains("a/deep/") && out.contains("b/deep/"), "{out}");
        assert!(out.contains("truncated at 1000 entries"), "{out}");
    }

    #[test]
    fn view_file_files_batch_small_budget_keeps_all_headers() {
        let ws = temp_ws();
        for name in ["f1.txt", "f2.txt", "f3.txt"] {
            std::fs::write(ws.join(name), numbered(200)).unwrap();
        }
        let ctx = ctx_for(ws.path(), 800);
        let res = tool_view_file(
            &json!({"files": [
                {"file_path": "f1.txt"},
                {"file_path": "f2.txt"},
                {"file_path": "f3.txt"}
            ]}),
            &ctx,
        );
        let txt = text_of(&res);
        assert!(!is_err(&res), "{txt}");
        assert!(txt.len() <= 800, "len={}: {txt}", txt.len());
        assert!(txt.contains("f1.txt lines 1-"), "{txt}");
        assert!(txt.contains("f2.txt lines 1-"), "{txt}");
        assert!(txt.contains("f3.txt lines 1-"), "{txt}");
    }

    #[test]
    fn code_read_names_small_budget_keeps_all_headers() {
        let ws = temp_ws();
        let mut src = String::new();
        for (idx, name) in ["alpha", "beta", "gamma"].iter().enumerate() {
            src.push_str(&format!("fn {name}() {{\n"));
            for i in 0..40 {
                src.push_str(&format!("    let v_{idx}_{i} = {i};\n"));
            }
            src.push_str("}\n\n");
        }
        std::fs::write(ws.join("m.rs"), src).unwrap();
        let ctx = ctx_for(ws.path(), 800);
        let res = tool_code_read_audited(
            &json!({"file_path": "m.rs", "names": ["alpha", "beta", "gamma"]}),
            &ctx,
        )
        .0;
        let txt = text_of(&res);
        assert!(!is_err(&res), "{txt}");
        assert!(txt.len() <= 800, "len={}: {txt}", txt.len());
        assert!(txt.contains("fn alpha lines "), "{txt}");
        assert!(txt.contains("fn beta lines "), "{txt}");
        assert!(txt.contains("fn gamma lines "), "{txt}");
    }

    #[test]
    fn view_file_files_batch_reads_slices_and_tail() {
        let ws = temp_ws();
        std::fs::write(ws.join("f1.txt"), numbered(5)).unwrap();
        std::fs::write(ws.join("f2.txt"), numbered(5)).unwrap();
        std::fs::write(ws.join("logs.log"), numbered(10)).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        let (res, meta) = tool_view_file_audited(
            &json!({"files": [
                {"file_path": "f1.txt", "start_line": 2, "end_line": 3},
                {"file_path": "f2.txt", "tail": 2},
                {"file_path": "logs.log"}
            ]}),
            &ctx,
        );
        let txt = text_of(&res);
        assert!(!is_err(&res), "{txt}");
        let sections: Vec<&str> = txt.trim_end().split("\n\n").collect();
        assert_eq!(sections.len(), 3, "{txt}");
        assert!(
            sections[0].contains("lines 2-3/5")
                && sections[0].contains("2: line 2")
                && sections[0].contains("3: line 3")
                && !sections[0].contains("1: line 1"),
            "{}",
            sections[0]
        );
        assert!(
            sections[1].contains("lines 4-5/5 (tail)")
                && sections[1].contains("4: line 4")
                && sections[1].contains("5: line 5"),
            "{}",
            sections[1]
        );
        assert!(sections[2].contains("lines 1-10/10"), "{}", sections[2]);

        let meta_path = meta.path.unwrap_or_default();
        assert!(
            meta_path.contains("f1.txt")
                && meta_path.contains("f2.txt")
                && meta_path.contains("logs.log"),
            "audit meta path: {meta_path}"
        );
        assert!(
            summarize_args(
                "view_file",
                &json!({"files": [{"file_path": "f1.txt"}, {"file_path": "f2.txt"}]})
            )
            .contains("files=2")
        );
    }

    #[test]
    fn view_file_files_batch_partial_and_total_failure() {
        let ws = temp_ws();
        std::fs::write(ws.join("ok.txt"), numbered(3)).unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        let partial = tool_view_file(
            &json!({"files": [{"file_path": "ok.txt"}, {"file_path": "missing.txt"}]}),
            &ctx,
        );
        let ptxt = text_of(&partial);
        assert!(!is_err(&partial), "{ptxt}");
        assert!(
            ptxt.contains("lines 1-3/3") && ptxt.contains("1: line 1"),
            "{ptxt}"
        );
        assert!(
            ptxt.contains("\n\n# missing.txt [error]\nnot found:"),
            "{ptxt}"
        );

        let all_fail = tool_view_file(
            &json!({"files": [
                {"file_path": "missing1.txt"},
                {"file_path": "missing2.txt"}
            ]}),
            &ctx,
        );
        let ftxt = text_of(&all_fail);
        assert!(is_err(&all_fail), "{ftxt}");
        assert!(
            ftxt.contains("# missing1.txt [error]") && ftxt.contains("\n\n# missing2.txt [error]"),
            "{ftxt}"
        );
    }

    #[test]
    fn view_file_files_validation_errors() {
        let ws = temp_ws();
        std::fs::write(ws.join("a.txt"), "x\n").unwrap();
        let ctx = ctx_for(ws.path(), 40_000);

        let both = tool_view_file(
            &json!({"file_path": "a.txt", "files": [{"file_path": "a.txt"}]}),
            &ctx,
        );
        assert!(is_err(&both));
        assert_eq!(text_of(&both), "file_path and files cannot be combined");

        let neither = tool_view_file(&json!({}), &ctx);
        assert!(is_err(&neither));
        assert_eq!(text_of(&neither), "file_path or files is required");

        let with_top = tool_view_file(
            &json!({"files": [{"file_path": "a.txt"}], "start_line": 1}),
            &ctx,
        );
        assert!(is_err(&with_top));
        assert_eq!(
            text_of(&with_top),
            "start_line/end_line/tail cannot be combined with files; set them per entry"
        );

        let empty = tool_view_file(&json!({"files": []}), &ctx);
        assert!(is_err(&empty), "{}", text_of(&empty));

        let seventeen: Vec<Value> = (0..17).map(|_| json!({"file_path": "a.txt"})).collect();
        let too_many = tool_view_file(&json!({"files": seventeen}), &ctx);
        assert!(is_err(&too_many), "{}", text_of(&too_many));

        let non_object = tool_view_file(&json!({"files": ["a.txt"]}), &ctx);
        assert!(is_err(&non_object), "{}", text_of(&non_object));

        let blank_path = tool_view_file(&json!({"files": [{"file_path": "   "}]}), &ctx);
        assert!(is_err(&blank_path), "{}", text_of(&blank_path));

        let missing_path = tool_view_file(&json!({"files": [{"tail": 2}]}), &ctx);
        assert!(is_err(&missing_path), "{}", text_of(&missing_path));
    }

    #[tokio::test]
    async fn git_tools_do_not_escape_into_parent_git_repo_and_block_dir_files_commit() {
        if which_git().is_none() {
            return;
        }
        // 상위 디렉터리에 .git 이 있고 하위 workspace 에는 .git 이 없을 때 상위 저장소 노출 차단
        let outer = TempDir::new("mylord-git-ceiling-outer");
        git_cmd(outer.path(), &["init", "-q"]);
        std::fs::write(outer.join("outer-secret.txt"), "secret\n").unwrap();
        let ws = outer.join("workspace");
        std::fs::create_dir_all(&ws).unwrap();
        let ctx = ctx_for(&ws, 16 * 1024);

        let st = tool_git_read_audited(&json!({"action": "status"}), &ctx)
            .await
            .0;
        assert!(
            is_err(&st),
            "expected error when only parent has .git: {}",
            text_of(&st)
        );

        let df = tool_git_read_audited(&json!({"action": "diff"}), &ctx)
            .await
            .0;
        assert!(is_err(&df), "{}", text_of(&df));

        let cm = tool_git_commit(&json!({"message": "x", "stage_all": true}), &ctx).await;
        assert!(is_err(&cm), "{}", text_of(&cm));

        // 워크스페이스 내부 저장소에서 files:["."] 및 files:["sub"] 는 민감 파일 우회 방지를 위해 거부
        git_cmd(&ws, &["init", "-q"]);
        std::fs::write(ws.join(".env"), "API_KEY=secret\n").unwrap();
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::write(ws.join("sub/.env"), "API_KEY=secret\n").unwrap();

        let dot_cm = tool_git_commit(&json!({"message": "dot", "files": ["."]}), &ctx).await;
        assert!(is_err(&dot_cm), "{}", text_of(&dot_cm));
        assert!(
            text_of(&dot_cm).contains("not directories"),
            "{}",
            text_of(&dot_cm)
        );

        let dir_cm = tool_git_commit(&json!({"message": "dir", "files": ["sub"]}), &ctx).await;
        assert!(is_err(&dir_cm), "{}", text_of(&dir_cm));
        assert!(
            text_of(&dir_cm).contains("not directories"),
            "{}",
            text_of(&dir_cm)
        );
    }

    #[test]
    fn edit_file_enforces_output_size_cap() {
        let ws = TempDir::new("mylord-replace-cap");
        let target = ws.join("grow.txt");
        // 1 KiB -> allow_multiple 연쇄 치환으로 16 MiB 초과 시도 시 거부
        std::fs::write(&target, "A".repeat(1024)).unwrap();
        let ctx = ctx_for(ws.path(), 16 * 1024);
        let big = "B".repeat(20 * 1024);
        let res = tool_edit_file_audited(
            &json!({"files": [{"file_path": "grow.txt", "edits": [{"target_content": "A", "replacement_content": big, "allow_multiple": true}]}]}),
            &ctx,
        ).0;
        assert!(is_err(&res), "expected size cap error: {}", text_of(&res));
        assert_eq!(std::fs::read(&target).unwrap().len(), 1024);
    }

    #[cfg(unix)]
    #[test]
    fn list_files_returns_error_when_root_dir_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        // root 계정은 0o000 권한이어도 read_dir에 성공하므로 비-root 환경에서만 검증한다.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let ws = temp_ws();
        let locked = ws.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let ctx = ctx_for(ws.path(), 40_000);
        let r_flat = tool_list_files_audited(&json!({"path": "locked"}), &ctx).0;
        let r_rec = tool_list_files_audited(&json!({"path": "locked", "recursive": true}), &ctx).0;
        let r_md = tool_list_files_audited(&json!({"path": "locked", "max_depth": 2}), &ctx).0;
        let r_pat = tool_list_files_audited(&json!({"path": "locked", "pattern": "*.txt"}), &ctx).0;

        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));

        for (label, res) in [
            ("flat", r_flat),
            ("recursive", r_rec),
            ("max_depth", r_md),
            ("pattern", r_pat),
        ] {
            assert!(
                is_err(&res),
                "expected read_dir error in {label} mode, got: {}",
                text_of(&res)
            );
            assert!(
                text_of(&res).contains("cannot read directory"),
                "unexpected error text in {label} mode: {}",
                text_of(&res)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn edit_file_skips_write_when_unchanged() {
        use std::os::unix::fs::MetadataExt;

        let ws = temp_ws();
        let target = ws.join("same.txt");
        std::fs::write(&target, "alpha\nbeta\n").unwrap();
        let before = std::fs::metadata(&target).unwrap();

        let ctx = ctx_for(ws.path(), 40_000);
        let res = tool_edit_file_audited(
            &json!({"files": [{"file_path": "same.txt", "edits": [{"target_content": "alpha", "replacement_content": "alpha"}]}]}),
            &ctx,
        ).0;
        assert!(!is_err(&res), "unexpected error: {}", text_of(&res));
        assert!(text_of(&res).contains("(unchanged)"), "{}", text_of(&res));
        let after = std::fs::metadata(&target).unwrap();
        assert_eq!(
            before.ino(),
            after.ino(),
            "atomic_write must not run on no-op edit"
        );
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    }

    #[tokio::test]
    async fn git_readonly_blocks_external_helpers_and_index_mutation() {
        let ws = temp_ws();
        let repo = ws.join("repo");
        std::fs::create_dir(&repo).unwrap();
        let run = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
        std::fs::write(repo.join(".gitattributes"), "*.txt diff=custom\n").unwrap();
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "init"]);

        let marker_ext = ws.join("ext_ran");
        let marker_tc = ws.join("textconv_ran");
        let marker_fsm = ws.join("fsmonitor_ran");
        let ext_cmd = format!("sh -c 'touch \"{}\"'", marker_ext.display());
        let tc_cmd = format!("sh -c 'touch \"{}\"; cat \"$1\"' _", marker_tc.display());
        let fsm_cmd = format!("sh -c 'touch \"{}\"'", marker_fsm.display());
        run(&["config", "diff.external", &ext_cmd]);
        run(&["config", "diff.custom.textconv", &tc_cmd]);
        run(&["config", "core.fsmonitor", &fsm_cmd]);

        // 1) 내용은 그대로 두고 mtime만 바꿔 stat 캐시 불일치를 만든 뒤 git_status가 인덱스를 갱신하지 않는지 확인한다.
        let index_path = repo.join(".git/index");
        let index_before_bytes = std::fs::read(&index_path).unwrap();
        let index_before_mtime = std::fs::metadata(&index_path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();

        let ctx = ctx_for(ws.path(), 40_000);
        let clean_status =
            tool_git_read_audited(&json!({"action": "status", "repo_path": "repo"}), &ctx)
                .await
                .0;
        assert!(!is_err(&clean_status), "{}", text_of(&clean_status));
        assert!(
            !text_of(&clean_status).contains("a.txt"),
            "{}",
            text_of(&clean_status)
        );
        assert_eq!(
            std::fs::read(&index_path).unwrap(),
            index_before_bytes,
            "git_status must not modify .git/index on stat-only change"
        );
        assert_eq!(
            std::fs::metadata(&index_path).unwrap().modified().unwrap(),
            index_before_mtime,
            "git_status must not touch .git/index mtime"
        );

        // 2) 실제 내용 변경 후 git_diff / git_status에서 외부 diff·textconv·fsmonitor가 실행되지 않는지 확인한다.
        std::fs::write(repo.join("a.txt"), "two\n").unwrap();
        let diff_res = tool_git_read_audited(&json!({"action": "diff", "repo_path": "repo"}), &ctx)
            .await
            .0;
        assert!(!is_err(&diff_res), "{}", text_of(&diff_res));
        assert!(
            text_of(&diff_res).contains("-one"),
            "{}",
            text_of(&diff_res)
        );
        assert!(
            text_of(&diff_res).contains("+two"),
            "{}",
            text_of(&diff_res)
        );

        let status_res =
            tool_git_read_audited(&json!({"action": "status", "repo_path": "repo"}), &ctx)
                .await
                .0;
        assert!(!is_err(&status_res), "{}", text_of(&status_res));
        assert!(
            text_of(&status_res).contains("a.txt"),
            "{}",
            text_of(&status_res)
        );

        assert!(!marker_ext.exists(), "diff.external must not execute");
        assert!(!marker_tc.exists(), "diff textconv must not execute");
        assert!(!marker_fsm.exists(), "core.fsmonitor must not execute");
    }

    #[tokio::test]
    async fn strict_staged_diff_never_fetches_a_missing_promised_blob() {
        let Some(git) = which_git() else {
            return;
        };
        let ws = temp_ws();
        let origin = ws.join("origin");
        std::fs::create_dir(&origin).unwrap();
        git_cmd(&origin, &["init", "-q"]);
        git_cmd(&origin, &["config", "uploadpack.allowFilter", "true"]);
        std::fs::write(origin.join("a.txt"), "fixture blob\\n").unwrap();
        git_cmd(&origin, &["add", "a.txt"]);
        git_cmd(&origin, &["commit", "-qm", "fixture"]);
        // 로컬 fixture만 사용한다. checkout하지 않아 대상 blob은 아직 없다.
        git_cmd(
            &ws,
            &[
                "clone",
                "-q",
                "--no-local",
                "--no-checkout",
                "--filter=blob:none",
                "origin",
                "partial",
            ],
        );
        let repo = ws.join("partial");
        git_cmd(&repo, &["read-tree", "HEAD"]);
        git_cmd(&repo, &["update-index", "--force-remove", "a.txt"]);
        let missing = || {
            !std::process::Command::new(&git)
                .current_dir(&repo)
                .args(["--no-lazy-fetch", "cat-file", "-e", "HEAD:a.txt"])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(missing(), "fixture unexpectedly has the blob");
        let mut ctx = ctx_for(&ws, 40_000);
        let args = json!({"action":"diff", "repo_path":"partial", "staged":true});
        ctx.read_only = true;
        let strict = tool_git_read_audited(&args, &ctx).await.0;
        assert!(is_err(&strict), "{}", text_of(&strict));
        assert!(
            missing(),
            "strict read must leave the local object store unchanged"
        );
        ctx.read_only = false;
        let normal = tool_git_read_audited(&args, &ctx).await.0;
        assert!(
            !is_err(&normal) && text_of(&normal).contains("-fixture blob"),
            "{}",
            text_of(&normal)
        );
    }

    #[tokio::test]
    async fn strict_read_only_git_rejects_external_clean_and_process_filters() {
        if which_git().is_none() {
            return;
        }
        let ws = temp_ws();
        let repo = ws.join("repo");
        std::fs::create_dir(&repo).unwrap();
        git_cmd(&repo, &["init", "-q"]);
        std::fs::write(repo.join(".gitattributes"), "*.txt filter=example\n").unwrap();
        std::fs::write(repo.join("a.txt"), "one\n").unwrap();
        git_cmd(&repo, &["add", "-A"]);
        git_cmd(&repo, &["commit", "-qm", "initial"]);
        std::fs::write(repo.join("a.txt"), "indexed version\n").unwrap();
        std::fs::write(repo.join("b.txt"), "only staged\n").unwrap();
        git_cmd(&repo, &["add", "a.txt", "b.txt"]);
        std::fs::write(repo.join("a.txt"), "worktree only\n").unwrap();
        git_cmd(&repo, &["config", "diff.submodule", "diff"]);
        let marker = ws.join("filter_ran");
        let command = format!(r#"sh -c 'touch "{}"; cat'"#, marker.display());
        let mut ctx = ctx_for(ws.path(), 40_000);
        ctx.read_only = true;

        for option in ["filter.example.clean", "filter.example.process"] {
            git_cmd(&repo, &["config", option, &command]);
            for action in ["status", "diff"] {
                let result =
                    tool_git_read_audited(&json!({"action":action,"repo_path":"repo"}), &ctx)
                        .await
                        .0;
                assert!(is_err(&result), "{action}: {}", text_of(&result));
                assert!(
                    text_of(&result).contains("external clean/process filters"),
                    "{}",
                    text_of(&result)
                );
                assert!(!marker.exists(), "external filter must not execute");
            }
            let cached = tool_git_read_audited(
                &json!({"action":"diff", "repo_path":"repo", "staged":true}),
                &ctx,
            )
            .await
            .0;
            assert!(!is_err(&cached), "{}", text_of(&cached));
            assert!(text_of(&cached).contains("+indexed version"));
            assert!(text_of(&cached).contains("+only staged"));
            assert!(!text_of(&cached).contains("worktree only"));
            assert!(
                !marker.exists(),
                "index-only diff must not run a worktree filter"
            );
            // Commit-only log remains available even when worktree reads are blocked.
            let log = tool_git_read_audited(&json!({"action":"log","repo_path":"repo"}), &ctx)
                .await
                .0;
            assert!(!is_err(&log), "{}", text_of(&log));
            git_cmd(&repo, &["config", "--unset", option]);
        }

        // 일반 모드는 기존 필터 동작을 유지한다.
        git_cmd(&repo, &["config", "filter.example.clean", &command]);
        ctx.read_only = false;
        let result = tool_git_read_audited(&json!({"action":"diff","repo_path":"repo"}), &ctx)
            .await
            .0;
        assert!(!is_err(&result), "{}", text_of(&result));
        assert!(
            marker.exists(),
            "test must prove the filter would run without the strict guard"
        );
    }

    #[test]
    fn code_read_jsts_arrow_end_line_handles_destructured_params_and_object_return_types() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 40_000);
        let src = r#"const pickA = ({a}) => a

export const makeObj = ({a}: { a: number }): { b: number; c: string } => {
  return { b: a, c: "ok" };
};

const wrapObj = ({a}): { a: number } => ({
  a,
});

const curried = (a: number) => (b: number): { sum: number } => {
  return { sum: a + b };
};

const withDefault = (opts = { x: 1 }) => opts.x

const fnExpr = function(x: number) {
  return x + 1;
};

const nextLineBlock = (x: number) => // body starts on next line
  {
    return x * 2;
  };

const nextLineExpr = (x: number) =>
  x + 1;

const nextLineParen = (x: number) =>
  ({
    x,
  })

function afterAll() {
  return 0;
}
"#;
        std::fs::write(ws.join("arrows.ts"), src).unwrap();

        let out = text_of(&tool_code_read_audited(&json!({"file_path": "arrows.ts"}), &ctx).0);
        assert!(out.contains("fn pickA: 1-1 (est)"), "{out}");
        assert!(out.contains("fn makeObj: 3-5"), "{out}");
        assert!(!out.contains("fn makeObj: 3-3"), "{out}");
        assert!(out.contains("fn wrapObj: 7-9"), "{out}");
        assert!(out.contains("fn curried: 11-13"), "{out}");
        assert!(out.contains("fn withDefault: 15-15 (est)"), "{out}");
        assert!(out.contains("fn fnExpr: 17-19"), "{out}");
        assert!(out.contains("fn nextLineBlock: 21-24"), "{out}");
        assert!(out.contains("fn nextLineExpr: 26-27"), "{out}");
        assert!(out.contains("fn nextLineParen: 29-32 (est)"), "{out}");
        assert!(out.contains("fn afterAll: 34-36"), "{out}");

        let make_sym = text_of(
            &tool_code_read_audited(&json!({"file_path": "arrows.ts", "name": "makeObj"}), &ctx).0,
        );
        assert!(
            make_sym.contains("return { b: a, c: \"ok\" };"),
            "{make_sym}"
        );
    }

    #[test]
    fn list_files_sorts_deterministically_before_cap_and_rejects_file_for_pattern() {
        let ws = temp_ws();
        let ctx = ctx_for(ws.path(), 200_000);

        // 1) flat/recursive 1,000건 상한: 정렬 후 상위 1,000건이 결정적으로 반환되어야 함
        let flat_dir = ws.join("many_flat");
        std::fs::create_dir(&flat_dir).unwrap();
        for i in (0..1050).rev() {
            std::fs::write(flat_dir.join(format!("f{i:04}.txt")), "x").unwrap();
        }
        std::fs::create_dir(flat_dir.join("z_dir")).unwrap();

        let flat_out = text_of(&tool_list_files_audited(&json!({"path": "many_flat"}), &ctx).0);
        assert!(flat_out.contains("z_dir/"), "{flat_out}");
        assert!(flat_out.contains("f0000.txt (1)"), "{flat_out}");
        assert!(flat_out.contains("f0998.txt (1)"), "{flat_out}");
        assert!(!flat_out.contains("f0999.txt"), "{flat_out}");
        assert!(!flat_out.contains("f1049.txt"), "{flat_out}");
        assert!(flat_out.contains("truncated at 1000 entries"), "{flat_out}");

        let rec_out = text_of(
            &tool_list_files_audited(&json!({"path": "many_flat", "recursive": true}), &ctx).0,
        );
        assert!(rec_out.contains("f0000.txt (1)"), "{rec_out}");
        assert!(rec_out.contains("f0999.txt (1)"), "{rec_out}");
        assert!(!rec_out.contains("f1000.txt"), "{rec_out}");
        assert!(rec_out.contains("truncated at 1000 entries"), "{rec_out}");

        // 2) pattern 검색: 파일 경로 전달 시 not a directory 오류, 100건 상한은 정렬 기준 상위 100건
        let single_file = ws.join("single.txt");
        std::fs::write(&single_file, "hi").unwrap();
        let file_err =
            tool_list_files_audited(&json!({"path": "single.txt", "pattern": "*.txt"}), &ctx).0;
        assert!(is_err(&file_err), "{}", text_of(&file_err));
        assert!(
            text_of(&file_err).contains("not a directory"),
            "{}",
            text_of(&file_err)
        );

        let pat_dir = ws.join("many_pat");
        std::fs::create_dir_all(pat_dir.join("a")).unwrap();
        std::fs::create_dir_all(pat_dir.join("z")).unwrap();
        std::fs::write(pat_dir.join("a/first.rs"), "").unwrap();
        for i in (0..120).rev() {
            std::fs::write(pat_dir.join(format!("m{i:03}.rs")), "").unwrap();
        }
        std::fs::write(pat_dir.join("z/last.rs"), "").unwrap();

        let pat_out = text_of(
            &tool_list_files_audited(&json!({"path": "many_pat", "pattern": "*.rs"}), &ctx).0,
        );
        assert!(pat_out.contains("100 match(es)"), "{pat_out}");
        assert!(pat_out.contains("a/first.rs"), "{pat_out}");
        assert!(pat_out.contains("m000.rs"), "{pat_out}");
        assert!(pat_out.contains("m098.rs"), "{pat_out}");
        assert!(!pat_out.contains("m099.rs"), "{pat_out}");
        assert!(!pat_out.contains("z/last.rs"), "{pat_out}");
        assert!(pat_out.contains("... capped at 100"), "{pat_out}");

        // 3) 정확히 100건일 때는 capped 문구가 붙지 않아야 함
        let exact_dir = ws.join("exact_100");
        std::fs::create_dir(&exact_dir).unwrap();
        for i in 0..100 {
            std::fs::write(exact_dir.join(format!("k{i:03}.rs")), "").unwrap();
        }
        let exact_out = text_of(
            &tool_list_files_audited(&json!({"path": "exact_100", "pattern": "*.rs"}), &ctx).0,
        );
        assert!(exact_out.contains("100 match(es)"), "{exact_out}");
        assert!(!exact_out.contains("capped at 100"), "{exact_out}");

        // 4) recursive: true에서도 앞쪽 거대 하위 폴더가 루트 형제 파일·폴더를 밀어내지 않아야 함 (정렬 BFS)
        let rec_bfs = ws.join("rec_bfs");
        std::fs::create_dir_all(rec_bfs.join("a/deep")).unwrap();
        std::fs::create_dir_all(rec_bfs.join("z_sibling")).unwrap();
        std::fs::write(rec_bfs.join("z_root.txt"), "root").unwrap();
        for i in 0..1005 {
            std::fs::write(rec_bfs.join("a/deep").join(format!("d{i:04}.txt")), "x").unwrap();
        }
        let rec_bfs_out = text_of(
            &tool_list_files_audited(&json!({"path": "rec_bfs", "recursive": true}), &ctx).0,
        );
        assert!(rec_bfs_out.contains("a/"), "{rec_bfs_out}");
        assert!(rec_bfs_out.contains("z_root.txt"), "{rec_bfs_out}");
        assert!(rec_bfs_out.contains("z_sibling/"), "{rec_bfs_out}");
        assert!(
            rec_bfs_out.contains("truncated at 1000 entries"),
            "{rec_bfs_out}"
        );

        // 5) find_by_name 타임아웃 시 스택 대기 파일 및 현재 디렉터리 수집 매칭을 유실하지 않고 부분 결과 반환
        let timeout_dir = ws.join("timeout_find");
        std::fs::create_dir_all(timeout_dir.join("a_sub")).unwrap();
        std::fs::write(timeout_dir.join("z_root.rs"), "").unwrap();
        std::fs::write(timeout_dir.join("a_sub/f1.rs"), "").unwrap();
        std::fs::write(timeout_dir.join("a_sub/f2.rs"), "").unwrap();
        std::fs::write(timeout_dir.join("a_sub/f3.rs"), "").unwrap();
        let glob_re = compile_glob_ci("*.rs").unwrap();
        // 1회(루트 dir) + 2회(루트 entry 2개) + 1회(a_sub dir) + 1회(a_sub 첫 entry) 통과 후 만료
        let mut checks = 0usize;
        let partial = text_of(&find_by_name_with_limit(
            &timeout_dir,
            &glob_re,
            40_000,
            || {
                checks += 1;
                checks > 5
            },
        ));
        assert!(
            partial.contains("z_root.rs"),
            "스택 대기 파일 보존 필요: {partial}"
        );
        assert!(
            partial.contains("a_sub/"),
            "현재 디렉터리 수집 매칭 보존 필요: {partial}"
        );
        assert!(partial.contains("showing partial results"), "{partial}");
    }
}
