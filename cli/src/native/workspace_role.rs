//! A reserved process-start role, derived by the host from its workspace
//! manifest. It is not a grant and is never read from a model command.

use std::sync::OnceLock;

pub(crate) const VARIABLE: &str = "AMBIT_WORKSPACE_ROLE";
const INVALID: &str = "AMBIT_WORKSPACE_ROLE must be code or browser_host when set";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkspaceRole {
    Standalone,
    Code,
    BrowserHost,
}

impl WorkspaceRole {
    pub(crate) fn is_browser_host(self) -> bool {
        self == Self::BrowserHost
    }

    pub(crate) fn admit_local_program(self) -> Result<(), &'static str> {
        if self.is_browser_host() {
            Err("browser_operation_rejected: Browser programs must run in the conversation workspace.")
        } else {
            Ok(())
        }
    }
}

fn parse(value: Option<&str>) -> Result<WorkspaceRole, &'static str> {
    match value {
        None => Ok(WorkspaceRole::Standalone),
        Some("code") => Ok(WorkspaceRole::Code),
        Some("browser_host") => Ok(WorkspaceRole::BrowserHost),
        Some(_) => Err(INVALID),
    }
}

/// The first call at daemon startup fixes the role for this process. Later
/// envelopes and environment changes cannot downgrade a browser host.
pub(crate) fn current() -> Result<WorkspaceRole, &'static str> {
    static ROLE: OnceLock<Result<WorkspaceRole, &'static str>> = OnceLock::new();
    *ROLE.get_or_init(|| match std::env::var(VARIABLE) {
        Ok(value) => parse(Some(&value)),
        Err(std::env::VarError::NotPresent) => parse(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(INVALID),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reserved_roles_are_admitted() {
        assert_eq!(parse(None), Ok(WorkspaceRole::Standalone));
        assert_eq!(parse(Some("code")), Ok(WorkspaceRole::Code));
        assert_eq!(parse(Some("browser_host")), Ok(WorkspaceRole::BrowserHost));
        for invalid in [
            "",
            " ",
            "standalone",
            "browser-host",
            "BROWSER_HOST",
            "browser_host ",
            "false",
            "ø",
        ] {
            assert_eq!(parse(Some(invalid)), Err(INVALID), "{invalid:?}");
        }
    }

    #[test]
    fn process_role_is_immutable() {
        const CHILD: &str = "AMBIT_ROLE_TEST_CHILD";
        if let Ok(expected) = std::env::var(CHILD) {
            let expected = if expected == "absent" {
                parse(None)
            } else {
                parse(Some(&expected))
            };
            assert_eq!(current(), expected);
            if expected == Ok(WorkspaceRole::BrowserHost) {
                let sentinel = tempfile::tempdir().unwrap();
                let marker = sentinel.path().join("program-ran");
                let code = format!(
                    "(await import('node:fs')).writeFileSync({}, 'ran')",
                    serde_json::to_string(&marker.to_string_lossy()).unwrap()
                );
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let mut state = super::super::actions::DaemonState::new();
                    let response = Box::pin(super::super::actions::execute_command(&serde_json::json!({"id":"host-before-offer","action":"run_playwright","code":code,"workspaceRole":"code","hostConfig":{"browserHost":false}}), &mut state)).await;
                    assert_eq!(response["success"], false, "{response}");
                    assert_eq!(response["code"], "browser_operation_rejected", "{response}");
                    assert!(response["error"].as_str().unwrap().contains("conversation workspace"), "{response}");
                    assert!(state.browser.is_none(), "Chrome was never launched");
                    assert!(!marker.exists(), "the local program never started");
                    let direct = super::super::playwright::run(&serde_json::json!({"action":"run_playwright","code":"return true"}), &mut state).await.unwrap_err();
                    assert!(direct.error.starts_with("browser_operation_rejected:"));
                    assert!(direct.error.contains("conversation workspace"));
                    assert!(state.browser.is_none(), "direct callers cannot bypass local program admission");
                });
            }
            if expected.is_err() {
                let directory = tempfile::tempdir().unwrap();
                std::env::set_var("AGENT_BROWSER_SOCKET_DIR", directory.path());
                let result = super::super::daemon::run(
                    "invalid-role-fixture",
                    super::super::daemon::DaemonMode::Foreground,
                );
                assert_eq!(result, Err(INVALID.to_string()));
                assert_eq!(
                    std::fs::read_dir(directory.path()).unwrap().count(),
                    0,
                    "invalid startup wrote no lock, socket or metadata"
                );
            }
            std::env::set_var(VARIABLE, "code");
            assert_eq!(current(), expected);
            std::env::remove_var(VARIABLE);
            assert_eq!(current(), expected);
            return;
        }
        for role in ["absent", "code", "browser_host", "invalid"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args([
                "native::workspace_role::tests::process_role_is_immutable",
                "--exact",
            ]);
            child.env(CHILD, role);
            if role == "absent" {
                child.env_remove(VARIABLE);
            } else {
                child.env(VARIABLE, role);
            }
            let output = child.output().unwrap();
            assert!(
                output.status.success(),
                "{role}: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// Every operation the host's catalog withholds by name (backend
    /// src/agent-workspaces/workspace-mcp/intrinsic-browser-catalog.ts,
    /// `WITHHELD_TOOLS`), as this driver's own CLI form of that tool
    /// (`crate::mcp::call_tool`) sends it. `{dir}` is the cell's scratch
    /// directory.
    const WITHHELD_TOOLS: &[(&str, &str)] = &[
        ("agent_browser_cookies_get", "cookies get"),
        ("agent_browser_cookies_set", "cookies set fixture 1"),
        (
            "agent_browser_cookies_set_curl",
            "cookies set --curl {dir}/cookies.json",
        ),
        ("agent_browser_cookies_clear", "cookies clear"),
        ("agent_browser_storage_get", "storage local get"),
        ("agent_browser_storage_set", "storage local set fixture 1"),
        ("agent_browser_storage_clear", "storage local clear"),
        ("agent_browser_state_save", "state save {dir}/state.json"),
        ("agent_browser_state_load", "state load {dir}/state.json"),
        ("agent_browser_state_show", "state show fixture.json"),
        ("agent_browser_state_list", "state list"),
        ("agent_browser_state_clean", "state clean --older-than 1"),
        ("agent_browser_state_clear", "state clear --all"),
        ("agent_browser_state_rename", "state rename fixture renamed"),
        (
            "agent_browser_auth_save",
            "auth save fixture --url https://example.com --username person --password fixture",
        ),
        ("agent_browser_auth_login", "auth login fixture"),
        ("agent_browser_auth_show", "auth show fixture"),
        ("agent_browser_auth_list", "auth list"),
        ("agent_browser_auth_delete", "auth delete fixture"),
        (
            "agent_browser_set_credentials",
            "set credentials person fixture",
        ),
        ("agent_browser_network_har_start", "network har start"),
        ("agent_browser_network_har_stop", "network har stop"),
        ("agent_browser_trace_start", "trace start"),
        ("agent_browser_trace_stop", "trace stop"),
        ("agent_browser_profiler_start", "profiler start"),
        ("agent_browser_profiler_stop", "profiler stop"),
    ];

    /// The vault's own actions: no catalog tool sends them, and each serves
    /// the same stored passwords as `auth_*`.
    const VAULT_ACTIONS: &[&str] = &[
        "credentials_set",
        "credentials_get",
        "credentials_delete",
        "credentials_list",
    ];

    /// Every request field by which the daemon loads or saves saved state
    /// without a state action, each alone on a command that reads it: the
    /// restore session's fields, which `--session-name` and `--restore*`
    /// attach to every command; `storageState`, the state file `--state`
    /// loads at launch; and `profile`, the profile `--profile` opens at launch.
    /// `{dir}` is the cell's scratch directory.
    const STATE_FIELDS: &[(&str, &str, &str, &str)] = &[
        ("restore_key_field", "session_info", "restoreKey", "fixture"),
        (
            "restore_save_field",
            "session_info",
            "restoreSave",
            "always",
        ),
        (
            "restore_check_url_field",
            "session_info",
            "restoreCheckUrl",
            "**/fixture",
        ),
        (
            "restore_check_text_field",
            "session_info",
            "restoreCheckText",
            "fixture",
        ),
        (
            "restore_check_fn_field",
            "session_info",
            "restoreCheckFn",
            "true",
        ),
        (
            "storage_state_field",
            "launch",
            "storageState",
            "{dir}/state.json",
        ),
        ("profile_field", "launch", "profile", "{dir}/profile"),
    ];

    /// Every launch-environment name by which a daemon loads or saves saved
    /// state for whatever it is asked: the restore session's, the state file
    /// loaded at launch, the age at which a daemon cleans saved state when it
    /// starts, and the profile opened at launch. The CLI starts its daemon
    /// with these from its own flags. `{dir}` is the cell's scratch directory.
    const STATE_ENVIRONMENT: &[(&str, &str)] = &[
        ("AGENT_BROWSER_SESSION_NAME", "fixture"),
        ("AGENT_BROWSER_RESTORE_SAVE", "always"),
        ("AGENT_BROWSER_RESTORE_CHECK_URL", "**/fixture"),
        ("AGENT_BROWSER_RESTORE_CHECK_TEXT", "fixture"),
        ("AGENT_BROWSER_RESTORE_CHECK_FN", "true"),
        ("AGENT_BROWSER_AUTOSAVE_INTERVAL_MS", "1"),
        ("AGENT_BROWSER_STATE", "{dir}/state.json"),
        ("AGENT_BROWSER_STATE_EXPIRE_DAYS", "1"),
        ("AGENT_BROWSER_PROFILE", "{dir}/profile"),
    ];

    /// The session and namespace a cell's daemon serves, which a host's
    /// request and an agent channel's hello name.
    const BINDING: &str = "cell";
    const CHANNEL: &str = "1d2c3b4a-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
    const ACTION_ID: &str = "0c3e5a4f-2d1b-4e6a-9c8d-7b6a5f4e3d2c";
    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    /// The agent channel's ordinary step: it reads the page, so it brings up
    /// the browser first.
    const CHANNEL_STEP: &str = "agent_browser_get_title";

    /// One `CHANNEL_STEP` sent over the agent channel as a host sends it (its
    /// hello, then a sequence), to a fresh daemon state of this process: the
    /// step's native response, and whether a browser came up.
    async fn over_agent_channel(directory: &std::path::Path) -> (serde_json::Value, bool) {
        use super::super::agent_channel::{dispatch::DaemonBrowser, Endpoint, Identity, ACTION};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let state = super::super::actions::DaemonState::new();
        let identity = Identity::of_daemon(&state.session_id, state.namespace.clone());
        let hello = serde_json::json!({"action": ACTION, "type": "hello", "id": 1,
            "protocol": 1, "channel": CHANNEL, "binding": {"version": 1, "namespace": BINDING,
                "session": identity.session, "requireSandbox": identity.require_sandbox,
                "browserHost": identity.browser_host}});
        let sequence = serde_json::json!({"action": ACTION, "type": "sequence", "id": 2,
            "actionId": ACTION_ID, "ownerGeneration": "1", "directory": directory,
            "steps": [{"op": CHANNEL_STEP, "arguments": {}}]});
        let custody = state.site_custody.clone();
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
        let browser = DaemonBrowser::new(state.clone(), custody);
        let endpoint = Endpoint::with_digest(identity, DIGEST);
        let idle = super::super::stream::IdleActivity::new();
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
            let admitted = lines.next_line().await.unwrap().expect("a hello reply");
            writer
                .write_all(format!("{sequence}\n").as_bytes())
                .await
                .unwrap();
            let replied = lines.next_line().await.unwrap().expect("a sequence reply");
            drop(writer);
            (admitted, replied)
        };
        let ((), (admitted, replied)) =
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                tokio::join!(served, host)
            })
            .await
            .expect("the agent channel answers in time");
        let admitted: serde_json::Value = serde_json::from_str(&admitted).unwrap();
        assert_eq!(
            admitted["success"], true,
            "the hello is this daemon's: {admitted}"
        );
        let replied: serde_json::Value = serde_json::from_str(&replied).unwrap();
        let response = replied["steps"][0]["result"]["structuredContent"]["response"].clone();
        assert!(response.is_object(), "the step ran: {replied}");
        let launched = state.lock().await.browser.is_some();
        (response, launched)
    }

    /// The cell of row A-MODEL-CODE-CANNOT-REACH-A-PERSON'S-BROWSER, stage 1:
    /// a withheld operation sent to the command entry is refused with
    /// `browser_operation_rejected` before it touches the browser, in every
    /// role a daemon can start in: unset (a code workspace, as the host starts
    /// one), `code` and `browser_host`. Each role is its own process, because
    /// the role is fixed once per process. A child prints one line per
    /// operation, so a red run names every operation each role still answers.
    /// Saved state is also reached without its own action: by a request
    /// carrying a state input (`STATE_FIELDS`; `session_name_flag` is the
    /// restore key as `--session-name` sends it), by the same field inside the
    /// launch a host's request carries (`feedback_*`: the daemon runs that
    /// launch before the request's own command), and by a daemon started
    /// holding one (`STATE_ENVIRONMENT`), which would load or save that state
    /// for whatever it is asked, on the command socket and over the agent
    /// channel (`*_over_agent_channel`). Each role runs one child for the
    /// operations and the fields, and one child per inherited name.
    #[test]
    fn withheld_operations_are_refused_in_every_role() {
        const CHILD: &str = "AMBIT_WITHHELD_TEST_CHILD";
        const INHERITED: &str = "AMBIT_WITHHELD_TEST_INHERITED_STATE";
        if std::env::var_os(CHILD).is_some() {
            let scratch = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
            std::fs::write(
                scratch.join("cookies.json"),
                r#"[{"name":"fixture","value":"1","domain":"example.com"}]"#,
            )
            .unwrap();
            let flags = crate::flags::parse_flags(&[]);
            let mut commands: Vec<(String, serde_json::Value)> = WITHHELD_TOOLS
                .iter()
                .map(|(tool, form)| {
                    let form = form.replace("{dir}", &scratch.to_string_lossy());
                    let args: Vec<String> = form.split_whitespace().map(String::from).collect();
                    let command =
                        crate::commands::parse_command(&args, &flags).unwrap_or_else(|error| {
                            panic!("{tool}: `{form}` does not parse: {error:?}")
                        });
                    (tool.to_string(), command)
                })
                .collect();
            commands.extend(VAULT_ACTIONS.iter().map(|action| {
                (
                    action.to_string(),
                    serde_json::json!({"id": action, "action": action, "name": "fixture"}),
                )
            }));
            // An ordinary command as `--session-name fixture` sends it
            // (main.rs, attach_restore_config_to_command).
            commands.push((
                "session_name_flag".to_string(),
                serde_json::json!({
                    "id": "session_name_flag",
                    "action": "session_info",
                    "restoreKey": "fixture",
                    "restoreSave": "auto"
                }),
            ));
            commands.extend(
                STATE_FIELDS
                    .iter()
                    .map(|(operation, action, field, value)| {
                        let mut command = serde_json::json!({"id": operation, "action": action});
                        command[*field] = value.replace("{dir}", &scratch.to_string_lossy()).into();
                        (operation.to_string(), command)
                    }),
            );
            commands.extend(STATE_FIELDS.iter().map(|(operation, _, field, value)| {
                let mut launch = serde_json::json!({"action": "launch"});
                launch[*field] = value.replace("{dir}", &scratch.to_string_lossy()).into();
                let operation = format!("feedback_{operation}");
                let mut command =
                    serde_json::json!({"id": operation, "action": "navigate", "url": "about:blank"});
                command[super::super::feedback::REQUEST_FIELD] = serde_json::json!({
                    "namespace": BINDING, "session": BINDING,
                    "captureDirectory": scratch.join("captures"), "timeoutMs": 10_000,
                    "expectedObservation": null, "launch": launch });
                (operation, command)
            }));
            let inherited = std::env::var(INHERITED).ok().map(|name| {
                format!(
                    "inherited_{}",
                    name.trim_start_matches("AGENT_BROWSER_")
                        .to_ascii_lowercase()
                )
            });
            if let Some(operation) = &inherited {
                // This daemon inherited a state input: one ordinary request
                // stands for every request it would serve, on the command
                // socket here and over the agent channel below.
                commands = vec![(
                    operation.clone(),
                    serde_json::json!({"id": operation, "action": "session_info"}),
                )];
            }
            let role = std::env::var(CHILD).unwrap();
            // A cell's line; what it answered, unless it was refused before
            // any browser came up.
            let cell =
                move |operation: &str, sent: &str, response: &serde_json::Value, launched: bool| {
                    let refused = response["success"] == false
                        && response["code"] == "browser_operation_rejected"
                        && !launched;
                    println!(
                        "cell {role} {operation} {sent} {}",
                        if refused { "REFUSED" } else { "ANSWERED" },
                    );
                    (!refused).then(|| format!("{operation}: {response}"))
                };
            // The requests run on the stack the daemon gives its tasks, not
            // on libtest's: the agent channel's path outgrows the smaller one
            // in an unoptimized build (`RUNTIME_STACK_BYTES`).
            crate::test_utils::e2e(move || async move {
                let mut admitted = Vec::new();
                for (operation, command) in &commands {
                    let mut state = super::super::actions::DaemonState::new();
                    let response =
                        Box::pin(super::super::actions::execute_command(command, &mut state)).await;
                    let sent = command["action"].as_str().unwrap_or_default();
                    admitted.extend(cell(operation, sent, &response, state.browser.is_some()));
                }
                if let Some(operation) = &inherited {
                    let directory = scratch.join("channel");
                    std::fs::create_dir_all(&directory).unwrap();
                    let (response, launched) = Box::pin(over_agent_channel(&directory)).await;
                    let operation = format!("{operation}_over_agent_channel");
                    admitted.extend(cell(&operation, CHANNEL_STEP, &response, launched));
                }
                assert!(
                    !scratch.join("state.json").exists(),
                    "no saved state was written"
                );
                assert!(admitted.is_empty(), "answered: {admitted:#?}");
            });
            return;
        }
        let mut failures = Vec::new();
        for (role, inherited) in ["absent", "code", "browser_host"]
            .into_iter()
            .flat_map(|role| {
                std::iter::once(None)
                    .chain(STATE_ENVIRONMENT.iter().map(Some))
                    .map(move |inherited| (role, inherited))
            })
        {
            let home = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child.args([
                "native::workspace_role::tests::withheld_operations_are_refused_in_every_role",
                "--exact",
                "--nocapture",
            ]);
            child
                .env(CHILD, role)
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
                .env_remove("AGENT_BROWSER_ENCRYPTION_KEY")
                .env_remove(INHERITED);
            for (name, _) in STATE_ENVIRONMENT {
                child.env_remove(name);
            }
            if let Some((name, value)) = inherited {
                child
                    .env(INHERITED, name)
                    .env(name, value.replace("{dir}", &home.path().to_string_lossy()));
            }
            if role == "absent" {
                child.env_remove(VARIABLE);
            } else {
                child.env(VARIABLE, role);
            }
            let output = child.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines().filter(|line| line.starts_with("cell ")) {
                println!("{line}");
            }
            if !output.status.success() {
                failures.push(format!(
                    "{role} inherited={:?}: {stdout} {}",
                    inherited.map(|(name, _)| name),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
