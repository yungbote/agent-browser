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

    /// The cell of row A-MODEL-CODE-CANNOT-REACH-A-PERSON'S-BROWSER, stage 1:
    /// a withheld operation sent to the command entry is refused with
    /// `browser_operation_rejected` before it touches the browser, in every
    /// role a daemon can start in: unset (a code workspace, as the host starts
    /// one), `code` and `browser_host`. Each role is its own process, because
    /// the role is fixed once per process. A child prints one line per
    /// operation, so a red run names every operation each role still answers.
    /// Saved state is also reached without its own action: by a request
    /// carrying a state input (`STATE_FIELDS`; `session_name_flag` is the
    /// restore key as `--session-name` sends it), and by a daemon started
    /// holding one (`STATE_ENVIRONMENT`), which would load or save that state
    /// for whatever it is asked. Each role runs one child for the operations
    /// and the fields, and one child per inherited name.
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
            if let Ok(name) = std::env::var(INHERITED) {
                // This daemon inherited a state input: one ordinary request
                // stands for every request it would serve.
                let operation = format!(
                    "inherited_{}",
                    name.trim_start_matches("AGENT_BROWSER_")
                        .to_ascii_lowercase()
                );
                commands = vec![(
                    operation.clone(),
                    serde_json::json!({"id": operation, "action": "session_info"}),
                )];
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let admitted: Vec<String> = runtime.block_on(async {
                let mut admitted = Vec::new();
                for (operation, command) in &commands {
                    let mut state = super::super::actions::DaemonState::new();
                    let response =
                        Box::pin(super::super::actions::execute_command(command, &mut state)).await;
                    let refused = response["success"] == false
                        && response["code"] == "browser_operation_rejected"
                        && state.browser.is_none();
                    println!(
                        "cell {} {operation} {} {}",
                        std::env::var(CHILD).unwrap(),
                        command["action"].as_str().unwrap_or_default(),
                        if refused { "REFUSED" } else { "ANSWERED" },
                    );
                    if !refused {
                        admitted.push(format!("{operation}: {response}"));
                    }
                }
                admitted
            });
            assert!(
                !scratch.join("state.json").exists(),
                "no saved state was written"
            );
            assert!(admitted.is_empty(), "answered: {admitted:#?}");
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
                .env_remove("AGENT_BROWSER_ENCRYPTION_KEY")
                .env_remove("AGENT_BROWSER_SESSION")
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
