//! Operations the host withholds from every caller but its own. Each reads or
//! sets a person's sign-ins (cookies, site storage, saved browser state),
//! keeps or types a password, or records a capture that holds request headers
//! and cookies. The host's catalog withholds the same operations by tool name
//! (backend `intrinsic-browser-catalog.ts`, `WITHHELD_TOOLS`); this driver
//! refuses them in every role and whoever started the daemon, because any
//! process of the workspace can reach the daemon. The refusal is drawn where
//! every operation is admitted (`actions::prepare_operation`), whichever path
//! brought it: a request on the command socket, the launch a host's request
//! carries, or a step on the agent channel.
//!
//! Saved state is also reached without a state action, by a state input: a
//! request field or a launch-environment name that makes the daemon load or
//! save a restore session, a state file or a profile. The CLI's
//! `--session-name`, `--restore*`, `--state` and `--profile` arrive as these.
//! An operation carrying one is refused as the state actions are, and a
//! daemon started holding one refuses every operation, because it would load
//! or save that state for whatever it is asked. A request that runs no
//! operation (the session theme) is answered, as is one another gate refuses
//! first.
//!
//! No request is the host's at this generation: the host calls none of these
//! operations and sets none of these inputs. Admitting the host's own caller
//! belongs where it first calls one, the browser host that keeps a person's
//! profile. Only the test build has that caller (`as_host`).

use serde_json::Value;

#[cfg(test)]
tokio::task_local! {
    /// The host's own caller, held by the tests of the withheld operations.
    static HOST_CALLER: ();
}

/// Runs `operation` as the host's own caller: nothing it sends from this task
/// is refused here. A task it spawns is not that caller.
#[cfg(test)]
pub(crate) async fn as_host<F: std::future::Future>(operation: F) -> F::Output {
    HOST_CALLER.scope((), operation).await
}

/// What a withheld operation would hand its caller, as the catalog names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Withheld {
    SiteState,
    Credentials,
    Capture,
}

/// The class of `action`, a command's `action` exactly as dispatch matches it.
fn withheld(action: &str) -> Option<Withheld> {
    match action {
        "cookies_get" | "cookies_set" | "cookies_clear" | "storage_get" | "storage_set"
        | "storage_clear" | "state_save" | "state_load" | "state_show" | "state_list"
        | "state_clean" | "state_clear" | "state_rename" => Some(Withheld::SiteState),
        "auth_save" | "auth_login" | "auth_show" | "auth_list" | "auth_delete" | "credentials"
        | "credentials_set" | "credentials_get" | "credentials_delete" | "credentials_list" => {
            Some(Withheld::Credentials)
        }
        "har_start" | "har_stop" | "trace_start" | "trace_stop" | "profiler_start"
        | "profiler_stop" => Some(Withheld::Capture),
        _ => None,
    }
}

/// The request fields that are state inputs, exactly as the daemon reads them:
/// the restore session's (`--session-name` and `--restore*` attach them to
/// every command), the state file loaded at launch (`--state`) and the
/// profile opened at launch (`--profile`), which may name a Chrome profile
/// that is copied with its sign-ins.
const STATE_FIELDS: [&str; 7] = [
    "restoreKey",
    "restoreSave",
    "restoreCheckUrl",
    "restoreCheckText",
    "restoreCheckFn",
    "storageState",
    "profile",
];

/// The launch-environment names that are state inputs: the same restore
/// session, state file and profile as the CLI starts its daemon with them,
/// and the age at which a starting daemon would clean saved state.
const STATE_ENVIRONMENT: [&str; 9] = [
    "AGENT_BROWSER_SESSION_NAME",
    "AGENT_BROWSER_RESTORE_SAVE",
    "AGENT_BROWSER_RESTORE_CHECK_URL",
    "AGENT_BROWSER_RESTORE_CHECK_TEXT",
    "AGENT_BROWSER_RESTORE_CHECK_FN",
    "AGENT_BROWSER_AUTOSAVE_INTERVAL_MS",
    "AGENT_BROWSER_STATE",
    "AGENT_BROWSER_STATE_EXPIRE_DAYS",
    "AGENT_BROWSER_PROFILE",
];

/// The class of a request: its action's, else saved state when it carries a
/// state input (a field set to null carries nothing) or the daemon inherited
/// one.
fn class_of(cmd: &Value, inherited: bool) -> Option<Withheld> {
    cmd["action"].as_str().and_then(withheld).or_else(|| {
        let carries = STATE_FIELDS.iter().any(|field| !cmd[field].is_null());
        (carries || inherited).then_some(Withheld::SiteState)
    })
}

/// Whether this daemon was started holding a state input. Nothing sets these
/// names once the daemon serves, so its environment now is the one it
/// started with.
fn holds_state_input() -> bool {
    STATE_ENVIRONMENT
        .iter()
        .any(|name| std::env::var_os(name).is_some())
}

/// The refusal an operation is answered with at its admission, or `None` when
/// it reaches nothing this driver withholds or, in the test build only, its
/// caller is the host's (`as_host`).
pub(crate) fn request_refusal(cmd: &Value) -> Option<&'static str> {
    #[cfg(test)]
    if HOST_CALLER.try_with(|_| ()).is_ok() {
        return None;
    }
    class_of(cmd, holds_state_input()).map(|class| match class {
        Withheld::SiteState => "browser_operation_rejected: This browser keeps the person's sign-ins and site data. It does not read or set cookies, site storage or saved browser state on request.",
        Withheld::Credentials => "browser_operation_rejected: This browser does not keep or type passwords. A person signs in to a site themselves.",
        Withheld::Capture => "browser_operation_rejected: This browser does not record HAR, trace or profiler captures, because each one holds request headers and cookies.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_refusal_carries_the_drivers_refusal_code() {
        for cmd in [
            json!({"action": "cookies_get"}),
            json!({"action": "credentials"}),
            json!({"action": "profiler_stop"}),
            json!({"action": "navigate", "storageState": "/state.json"}),
        ] {
            let refusal = request_refusal(&cmd).unwrap();
            assert_eq!(
                super::super::browser::error_code(refusal),
                Some("browser_operation_rejected"),
                "{cmd}"
            );
        }
    }

    #[tokio::test]
    async fn only_the_hosts_own_task_is_its_caller() {
        let cmd = json!({"action": "cookies_get"});
        let spawned = as_host(async {
            assert_eq!(request_refusal(&cmd), None);
            let cmd = cmd.clone();
            tokio::spawn(async move { request_refusal(&cmd) })
                .await
                .unwrap()
        })
        .await;
        assert!(
            spawned.is_some(),
            "a task the host spawns is not its caller"
        );
        assert!(request_refusal(&cmd).is_some());
    }

    #[test]
    fn operations_the_host_offers_are_not_withheld() {
        for action in [
            "navigate",
            "snapshot",
            "screenshot",
            "requests",
            "vitals",
            "window_new",
            "profile_import",
            "profile_export",
            "run_playwright",
            "",
            "Cookies_get",
            "cookies_get ",
        ] {
            assert_eq!(
                class_of(&json!({"action": action}), false),
                None,
                "{action:?}"
            );
        }
    }

    #[test]
    fn a_state_input_is_saved_state_on_any_request() {
        for field in STATE_FIELDS {
            for value in [json!("fixture"), json!(""), json!(false), json!({})] {
                let mut cmd = json!({"action": "session_info"});
                cmd[field] = value;
                assert_eq!(class_of(&cmd, false), Some(Withheld::SiteState), "{cmd}");
            }
            let cleared = json!({"action": "session_info", field: null});
            assert_eq!(class_of(&cleared, false), None, "{cleared}");
        }
        for cmd in [
            json!({"action": "session_info"}),
            json!({"action": "navigate", "url": "https://example.com"}),
            json!({}),
        ] {
            assert_eq!(class_of(&cmd, true), Some(Withheld::SiteState), "{cmd}");
        }
        assert_eq!(
            class_of(&json!({"action": "credentials"}), true),
            Some(Withheld::Credentials),
            "a withheld operation keeps its own words"
        );
    }
}
