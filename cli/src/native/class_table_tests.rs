//! The class table's cells (Stage 2 rows 1 and 4), each a refusal, in both
//! roles a workspace starts a daemon in, through the paths a request really
//! arrives on: the command socket (`actions::execute_command`) and an agent
//! channel step (the channel's own endpoint, after its hello). The role is
//! fixed once per process, so each role is a child process of this test, as
//! `workspace_role`'s cells run theirs. A child prints one line per case, so
//! a red run names every case its role still answers.
//!
//! - C1: each Script operation is refused in a browser host on both paths and
//!   dispatched in a code workspace.
//! - C2: a browser host's hello lists no program relay, and a program frame
//!   is refused as no frame of this channel, in both roles.
//! - C3: in a browser host, `profile_export` is answered on the socket; an
//!   agent channel step cannot carry it.
//! - CU: an operation the table does not name is refused in both roles on
//!   both paths.

use serde_json::{json, Value};

const CHILD: &str = "AMBIT_CLASS_TABLE_TEST_CHILD";
const BINDING: &str = "cell";
const CHANNEL: &str = "2e3d4c5b-6a7f-4b8c-9d0e-1f2a3b4c5d6e";
const ACTION_ID: &str = "3f4e5d6c-7b8a-4c9d-8e0f-1a2b3c4d5e6f";
const PROGRAM_ID: &str = "6b87fd14-4712-45e1-829e-95ee008fd783";
const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const REJECTED: &str = "browser_operation_rejected";

/// Every Script operation as the command socket receives it.
fn script_commands() -> Vec<Value> {
    vec![
        json!({"id": "evaluate", "action": "evaluate", "script": "1"}),
        json!({"id": "addscript", "action": "addscript", "content": "1"}),
        json!({"id": "addinitscript", "action": "addinitscript", "script": "1"}),
        json!({"id": "waitforfunction", "action": "waitforfunction", "expression": "true", "timeout": 1}),
        json!({"id": "evalhandle", "action": "evalhandle", "script": "1"}),
        json!({"id": "expose", "action": "expose", "name": "fixture"}),
        json!({"id": "run_playwright", "action": "run_playwright", "code": "return 1;", "timeoutMs": 1000}),
        json!({"id": "cdp_url", "action": "cdp_url"}),
        json!({"id": "inspect", "action": "inspect"}),
    ]
}

/// Every tool of the host profile that sends a Script operation, as an agent
/// channel step.
fn script_steps() -> Vec<Value> {
    vec![
        json!({"op": "agent_browser_eval", "arguments": {"script": "1"}}),
        json!({"op": "agent_browser_wait_for_function", "arguments": {"expression": "true"}}),
        json!({"op": "agent_browser_run_playwright", "arguments": {"code": "return 1;"}}),
    ]
}

/// The hello's reply and each further frame's reply, sent over the agent
/// channel as a host sends them to a fresh daemon state of this process, and
/// whether a browser came up.
async fn over_agent_channel(frames: Vec<Value>) -> (Value, Vec<Value>, bool) {
    use super::agent_channel::{dispatch::DaemonBrowser, Endpoint, Identity, ACTION};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let state = super::actions::DaemonState::new();
    let identity = Identity::of_daemon(&state.session_id, state.namespace.clone());
    let hello = json!({"action": ACTION, "type": "hello", "id": 1,
        "protocol": 1, "channel": CHANNEL, "binding": {"version": 1, "namespace": BINDING,
            "session": identity.session, "requireSandbox": identity.require_sandbox,
            "browserHost": identity.browser_host}});
    let custody = state.site_custody.clone();
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
    let browser = DaemonBrowser::new(state.clone(), custody);
    let endpoint = Endpoint::with_digest(identity, DIGEST);
    let idle = super::stream::IdleActivity::new();
    let (host, daemon) = tokio::io::duplex(1 << 20);
    let (lines, mut writer) = tokio::io::split(host);
    let (read, mut write) = tokio::io::split(daemon);
    let mut reader = tokio::io::BufReader::new(read);
    let (mut pending, mut partial) = (std::collections::VecDeque::new(), Vec::new());
    let served = endpoint.serve(
        &browser,
        &idle,
        format!("{hello}\n"),
        &mut reader,
        &mut write,
        &mut pending,
        &mut partial,
    );
    let host = async move {
        let mut lines = tokio::io::BufReader::new(lines).lines();
        let hello = lines.next_line().await.unwrap().expect("a hello reply");
        let mut replies = Vec::new();
        for frame in frames {
            let mut frame = frame;
            frame["action"] = json!(ACTION);
            writer
                .write_all(format!("{frame}\n").as_bytes())
                .await
                .unwrap();
            match lines.next_line().await.unwrap() {
                Some(reply) => replies.push(serde_json::from_str(&reply).unwrap()),
                None => break,
            }
        }
        drop(writer);
        (hello, replies)
    };
    let ((), (hello, replies)) = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        tokio::join!(served, host)
    })
    .await
    .expect("the agent channel answers in time");
    let launched = state.lock().await.browser.is_some();
    (serde_json::from_str(&hello).unwrap(), replies, launched)
}

/// One step as a sequence frame of the Action this cell owns.
fn sequence(id: u64, step: Value, directory: &std::path::Path) -> Value {
    json!({"type": "sequence", "id": id, "actionId": ACTION_ID, "ownerGeneration": "1",
        "directory": directory, "steps": [step]})
}

/// What a sequence's one step answered natively, else the sequence's own
/// refusal (a frame refused before any step ran).
fn step_response(reply: &Value) -> Value {
    let response = &reply["steps"][0]["result"]["structuredContent"]["response"];
    if response.is_object() {
        response.clone()
    } else {
        reply.clone()
    }
}

fn refused_by_driver(response: &Value, launched: bool) -> bool {
    response["success"] == false && response["code"] == REJECTED && !launched
}

/// The cells, in this child's role: each case's line, and the cases whose
/// answer is not the cell's.
async fn cells(role: &str, scratch: &std::path::Path) -> Vec<String> {
    let host = role == "browser_host";
    let mut wrong = Vec::new();
    let mut line = |cell: &str, path: &str, case: &str, refused: bool, want: bool, seen: &Value| {
        println!(
            "cell {role} {cell} {path} {case} {}",
            if refused { "REFUSED" } else { "ANSWERED" }
        );
        if refused != want {
            wrong.push(format!("{cell} {path} {case}: {seen}"));
        }
    };
    // C1 on the socket.
    for command in script_commands() {
        let mut state = super::actions::DaemonState::new();
        let response = Box::pin(super::actions::execute_command(&command, &mut state)).await;
        let refused = refused_by_driver(&response, state.browser.is_some());
        let case = command["action"].as_str().unwrap();
        line("C1", "socket", case, refused, host, &response);
    }
    // C1 as channel steps.
    for (index, step) in script_steps().into_iter().enumerate() {
        let directory = scratch.join(format!("c1-{index}"));
        std::fs::create_dir_all(&directory).unwrap();
        let case = step["op"].as_str().unwrap().to_string();
        let (_, replies, launched) =
            Box::pin(over_agent_channel(vec![sequence(2, step, &directory)])).await;
        let response = step_response(&replies[0]);
        let refused = refused_by_driver(&response, launched);
        line("C1", "channel", &case, refused, host, &response);
    }
    // C2: the hello, then a program frame of this Action.
    let (hello, replies, launched) = Box::pin(over_agent_channel(vec![json!({
        "type": "program.status", "id": 2, "programId": PROGRAM_ID,
        "actionId": ACTION_ID, "ownerGeneration": "1"})]))
    .await;
    let relay = hello["data"]["features"]
        .as_array()
        .is_some_and(|features| features.iter().any(|f| f == "browser-program-relay-v1"));
    line("C2", "hello", "program_relay", !relay, true, &hello);
    let refused = replies[0]["success"] == false
        && replies[0]["code"] == "agent_channel_protocol"
        && !launched;
    line(
        "C2",
        "channel",
        "program.status",
        refused,
        true,
        &replies[0],
    );
    // C3: profile custody, answered on the socket in a browser host; no
    // channel step carries it.
    if host {
        let mut state = super::actions::DaemonState::new();
        let command = json!({"id": "profile_export", "action": "profile_export",
            "archive": scratch.join("profile.tar"), "stop": false});
        let response = Box::pin(super::actions::execute_command(&command, &mut state)).await;
        let refused = refused_by_driver(&response, state.browser.is_some());
        line("C3", "socket", "profile_export", refused, false, &response);
    }
    let directory = scratch.join("c3");
    std::fs::create_dir_all(&directory).unwrap();
    let step =
        json!({"op": "agent_browser_profile_export", "arguments": {"archive": "/fixture.tar"}});
    let (_, replies, launched) =
        Box::pin(over_agent_channel(vec![sequence(2, step, &directory)])).await;
    let response = step_response(&replies[0]);
    let refused = response["success"] == false && !launched;
    line("C3", "channel", "profile_export", refused, true, &response);
    // CU: an operation the table does not name.
    let mut state = super::actions::DaemonState::new();
    let command = json!({"id": "unnamed", "action": "no_such_operation"});
    let response = Box::pin(super::actions::execute_command(&command, &mut state)).await;
    let refused = refused_by_driver(&response, state.browser.is_some());
    line(
        "CU",
        "socket",
        "no_such_operation",
        refused,
        true,
        &response,
    );
    let directory = scratch.join("cu");
    std::fs::create_dir_all(&directory).unwrap();
    let step = json!({"op": "agent_browser_no_such_operation", "arguments": {}});
    let (_, replies, launched) =
        Box::pin(over_agent_channel(vec![sequence(2, step, &directory)])).await;
    let response = step_response(&replies[0]);
    let refused = response["success"] == false && !launched;
    line(
        "CU",
        "channel",
        "no_such_operation",
        refused,
        true,
        &response,
    );
    wrong
}

#[test]
fn the_class_table_refuses_by_role_and_path() {
    if let Ok(role) = std::env::var(CHILD) {
        let scratch = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
        // The requests run on the stack the daemon gives its tasks
        // (`RUNTIME_STACK_BYTES`), as the agent channel's path needs.
        crate::test_utils::e2e(move || async move {
            let wrong = cells(&role, &scratch).await;
            assert!(wrong.is_empty(), "answered otherwise: {wrong:#?}");
        });
        return;
    }
    let mut failures = Vec::new();
    for role in ["code", "browser_host"] {
        let home = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([
            "native::class_table_tests::the_class_table_refuses_by_role_and_path",
            "--exact",
            "--nocapture",
        ]);
        child
            .env(CHILD, role)
            .env(super::workspace_role::VARIABLE, role)
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join("config"))
            .env("XDG_DATA_HOME", home.path().join("data"))
            .env("XDG_STATE_HOME", home.path().join("state"))
            .env("AGENT_BROWSER_SOCKET_DIR", home.path().join("sockets"))
            .env(
                "AGENT_BROWSER_EXECUTABLE_PATH",
                home.path().join("no-browser"),
            )
            .env("AGENT_BROWSER_SESSION", BINDING)
            .env("AGENT_BROWSER_NAMESPACE", BINDING)
            .env_remove("AGENT_BROWSER_ENCRYPTION_KEY");
        for name in [
            "AGENT_BROWSER_SESSION_NAME",
            "AGENT_BROWSER_RESTORE_SAVE",
            "AGENT_BROWSER_RESTORE_CHECK_URL",
            "AGENT_BROWSER_RESTORE_CHECK_TEXT",
            "AGENT_BROWSER_RESTORE_CHECK_FN",
            "AGENT_BROWSER_AUTOSAVE_INTERVAL_MS",
            "AGENT_BROWSER_STATE",
            "AGENT_BROWSER_STATE_EXPIRE_DAYS",
            "AGENT_BROWSER_PROFILE",
            "AGENT_BROWSER_CDP",
            "AGENT_BROWSER_PROVIDER",
        ] {
            child.env_remove(name);
        }
        let output = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().filter(|line| line.starts_with("cell ")) {
            println!("{line}");
        }
        if !output.status.success() {
            failures.push(format!(
                "{role}: {stdout} {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
