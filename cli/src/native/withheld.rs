//! The class table: every operation this daemon admits, named once with its
//! class, and the one verdict each class has in each workspace role on each
//! path a request arrives on. Every operation is admitted where the table is
//! read (`actions::prepare_operation`), whichever path brought it: a request
//! on the command socket, the launch a host's request carries, or a step on
//! the agent channel. An operation the table does not name is refused.
//!
//! - `Browse`: what a person does with a browser (look, click, type, navigate,
//!   keep tabs and windows): answered in every role on every path.
//! - `Script`: the caller's own code in the browser, or its DevTools endpoint
//!   handed out: refused in a browser host, which keeps a person's sign-ins;
//!   answered in a code workspace.
//! - `Custody`: the person's whole profile, moved by its host: in a browser
//!   host answered on the command socket only, which there only the host's own
//!   processes reach; never as an agent channel step. Elsewhere the profile
//!   host answers it, refusing it for want of a profile.
//! - `SiteState`, `Credentials`, `Capture`: a person's sign-ins read or set
//!   (cookies, site storage, saved browser state), a password kept or typed,
//!   or a capture holding request headers and cookies: refused in every role
//!   on every path. The host calls none of them (its save is
//!   `profile_export`).
//!
//! The daemon refuses these whoever started it, because any process of the
//! workspace can reach it. The CLI's own `state list|show|clear|clean|rename`
//! never reach the daemon: they are file operations on the saved-state
//! directory in the CLI's process, which give its caller nothing its own file
//! access does not, so this table does not decide them.
//!
//! The path is where a request arrived, never a value it carries. No model
//! command runs in a browser host, so there the command socket is reached only
//! by processes the host starts, and a Run's operations arrive only as agent
//! channel steps.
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

use serde_json::Value;

use super::workspace_role::WorkspaceRole;

/// The path a request arrives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Path {
    /// The daemon's command socket.
    Socket,
    /// A step of an agent channel's sequence.
    Channel,
}

/// What an operation reaches, as the table names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Browse,
    Script,
    Custody,
    SiteState,
    Credentials,
    Capture,
}

/// The class of `action`, a command's `action` exactly as dispatch matches it,
/// or `None` for an operation the table does not name.
pub(crate) fn class(action: &str) -> Option<Class> {
    use crate::connection::INTERNAL_DAEMON_SHUTDOWN_ACTION as SHUTDOWN;
    use crate::native::browser_control::ACTION as CONTROL;
    Some(match action {
        "a11y"
        | "addstyle"
        | "back"
        | "boundingbox"
        | "bringtofront"
        | "check"
        | "clear"
        | "click"
        | "clipboard"
        | "close"
        | "confirm"
        | "console"
        | "content"
        | "count"
        | "dblclick"
        | "deny"
        | "device"
        | "device_list"
        | "dialog"
        | "diff_screenshot"
        | "diff_snapshot"
        | "diff_url"
        | "dispatch"
        | "download"
        | "drag"
        | "emulatemedia"
        | "errors"
        | "fill"
        | "find"
        | "focus"
        | "forward"
        | "frame"
        | "geolocation"
        | "getattribute"
        | "getbyalttext"
        | "getbylabel"
        | "getbyplaceholder"
        | "getbyrole"
        | "getbytestid"
        | "getbytext"
        | "getbytitle"
        | "gettext"
        | "headers"
        | "highlight"
        | "hover"
        | "innerhtml"
        | "innertext"
        | "input_keyboard"
        | "input_mouse"
        | "input_touch"
        | "inputvalue"
        | "inserttext"
        | "ischecked"
        | "isenabled"
        | "isvisible"
        | "keyboard"
        | "keydown"
        | "keyup"
        | "launch"
        | "locale"
        | "mainframe"
        | "mouse"
        | "mousedown"
        | "mousemove"
        | "mouseup"
        | "multiselect"
        | "navigate"
        | "nth"
        | "offline"
        | "pause"
        | "pdf"
        | "permissions"
        | "press"
        | "pushstate"
        | "react_inspect"
        | "react_renders_start"
        | "react_renders_stop"
        | "react_suspense"
        | "react_tree"
        | "read"
        | "recording_restart"
        | "recording_start"
        | "recording_stop"
        | "reload"
        | "removeinitscript"
        | "request_detail"
        | "requests"
        | "responsebody"
        | "route"
        | "screencast_start"
        | "screencast_stop"
        | "screenshot"
        | "scroll"
        | "scrollintoview"
        | "select"
        | "selectall"
        | "session_info"
        | "setcontent"
        | "set_media"
        | "setvalue"
        | "snapshot"
        | "stream_disable"
        | "stream_enable"
        | "stream_status"
        | "styles"
        | "swipe"
        | "tab_close"
        | "tab_list"
        | "tab_new"
        | "tab_switch"
        | "tap"
        | "timezone"
        | "title"
        | "type"
        | "uncheck"
        | "unroute"
        | "upload"
        | "url"
        | "user_agent"
        | "useragent"
        | "video_start"
        | "video_stop"
        | "viewport"
        | "vitals"
        | "wait"
        | "waitfordownload"
        | "waitforloadstate"
        | "waitforurl"
        | "webmcp_cancel"
        | "webmcp_invoke"
        | "webmcp_list"
        | "webmcp_result"
        | "wheel"
        | "window_new"
        | CONTROL
        | SHUTDOWN => Class::Browse,
        "evaluate" | "addscript" | "addinitscript" | "waitforfunction" | "evalhandle"
        | "expose" | "run_playwright" | "cdp_url" | "inspect" => Class::Script,
        "profile_import" | "profile_export" | "profile_forget" => Class::Custody,
        "cookies_get" | "cookies_set" | "cookies_clear" | "storage_get" | "storage_set"
        | "storage_clear" | "state_save" | "state_load" | "state_show" | "state_list"
        | "state_clean" | "state_clear" | "state_rename" => Class::SiteState,
        "auth_save" | "auth_login" | "auth_show" | "auth_list" | "auth_delete" | "credentials"
        | "credentials_set" | "credentials_get" | "credentials_delete" | "credentials_list" => {
            Class::Credentials
        }
        "har_start" | "har_stop" | "trace_start" | "trace_stop" | "profiler_start"
        | "profiler_stop" => Class::Capture,
        _ => return None,
    })
}

const UNNAMED: &str = "browser_operation_rejected: This browser has no such operation.";
const SCRIPT: &str = "browser_operation_rejected: This browser keeps a person's sign-ins, so it runs no script or program of a caller's and hands out no DevTools endpoint. Run code in the conversation workspace.";
const CUSTODY: &str = "browser_operation_rejected: Only this browser's host moves the profile it keeps; an agent channel step cannot.";
const SITE_STATE: &str = "browser_operation_rejected: This browser keeps the person's sign-ins and site data. It does not read or set cookies, site storage or saved browser state on request.";
const CREDENTIALS: &str = "browser_operation_rejected: This browser does not keep or type passwords. A person signs in to a site themselves.";
const CAPTURE: &str = "browser_operation_rejected: This browser does not record HAR, trace or profiler captures, because each one holds request headers and cookies.";

/// The verdict on `class` in `role` on `path`: the refusal, or `None` to
/// answer it.
fn verdict(class: Class, role: WorkspaceRole, path: Path) -> Option<&'static str> {
    use WorkspaceRole::{BrowserHost, Code, Standalone};
    match (class, role, path) {
        (Class::Browse, _, _) => None,
        (Class::Script, Standalone | Code, _) => None,
        (Class::Script, BrowserHost, _) => Some(SCRIPT),
        (Class::Custody, BrowserHost, Path::Socket) => None,
        (Class::Custody, BrowserHost, Path::Channel) => Some(CUSTODY),
        (Class::Custody, Standalone | Code, _) => None,
        (Class::SiteState, _, _) => Some(SITE_STATE),
        (Class::Credentials, _, _) => Some(CREDENTIALS),
        (Class::Capture, _, _) => Some(CAPTURE),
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

/// The class of a request: saved state when it carries a state input (a
/// field set to null carries nothing) or the daemon inherited one, unless its
/// operation is withheld everywhere already, which keeps its own words; else
/// its operation's.
fn class_of(cmd: &Value, inherited: bool) -> Option<Class> {
    let named = cmd["action"].as_str().and_then(class);
    let carries = inherited || STATE_FIELDS.iter().any(|field| !cmd[field].is_null());
    match named {
        Some(Class::SiteState | Class::Credentials | Class::Capture) => named,
        _ if carries => Some(Class::SiteState),
        _ => named,
    }
}

/// Whether this daemon was started holding a state input. Nothing sets these
/// names once the daemon serves, so its environment now is the one it
/// started with.
fn holds_state_input() -> bool {
    STATE_ENVIRONMENT
        .iter()
        .any(|name| std::env::var_os(name).is_some())
}

/// The refusal a request is answered with at its admission in `role` when it
/// arrived on `path`, or `None` when the table admits it.
pub(crate) fn refusal(cmd: &Value, role: WorkspaceRole, path: Path) -> Option<&'static str> {
    match class_of(cmd, holds_state_input()) {
        Some(class) => verdict(class, role, path),
        None => Some(UNNAMED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROLES: [WorkspaceRole; 3] = [
        WorkspaceRole::Standalone,
        WorkspaceRole::Code,
        WorkspaceRole::BrowserHost,
    ];
    const PATHS: [Path; 2] = [Path::Socket, Path::Channel];

    #[test]
    fn every_refusal_carries_the_drivers_refusal_code() {
        for cmd in [
            json!({"action": "cookies_get"}),
            json!({"action": "credentials"}),
            json!({"action": "profiler_stop"}),
            json!({"action": "navigate", "storageState": "/state.json"}),
            json!({"action": "evaluate", "script": "1"}),
            json!({"action": "profile_export"}),
            json!({"action": "no_such_operation"}),
        ] {
            for path in PATHS {
                let refusal = refusal(&cmd, WorkspaceRole::BrowserHost, path).unwrap();
                assert_eq!(
                    super::super::browser::error_code(refusal),
                    Some("browser_operation_rejected"),
                    "{cmd}"
                );
            }
        }
    }

    /// The table read whole: each class's verdict in every role on every
    /// path, as the module's header states it.
    #[test]
    fn each_class_has_one_verdict_per_role_and_path() {
        for role in ROLES {
            for path in PATHS {
                let host = role == WorkspaceRole::BrowserHost;
                let answered = |class| verdict(class, role, path).is_none();
                assert!(answered(Class::Browse), "{role:?} {path:?}");
                assert_eq!(answered(Class::Script), !host, "{role:?} {path:?}");
                assert_eq!(
                    answered(Class::Custody),
                    !host || path == Path::Socket,
                    "{role:?} {path:?}"
                );
                for class in [Class::SiteState, Class::Credentials, Class::Capture] {
                    assert!(!answered(class), "{class:?} {role:?} {path:?}");
                }
            }
        }
    }

    /// An operation the table does not name is refused in every role on
    /// every path, near names included.
    #[test]
    fn an_unnamed_operation_is_refused() {
        for action in [
            "",
            "no_such_operation",
            "Navigate",
            "navigate ",
            "Cookies_get",
        ] {
            assert_eq!(class(action), None, "{action:?}");
            for role in ROLES {
                for path in PATHS {
                    let cmd = json!({ "action": action });
                    assert_eq!(refusal(&cmd, role, path), Some(UNNAMED), "{action:?}");
                }
            }
        }
        assert_eq!(
            refusal(&json!({}), WorkspaceRole::Code, Path::Socket),
            Some(UNNAMED)
        );
    }

    #[test]
    fn a_state_input_is_saved_state_on_any_request() {
        for field in STATE_FIELDS {
            for value in [json!("fixture"), json!(""), json!(false), json!({})] {
                for action in ["session_info", "evaluate", "profile_export"] {
                    let mut cmd = json!({ "action": action });
                    cmd[field] = value.clone();
                    assert_eq!(class_of(&cmd, false), Some(Class::SiteState), "{cmd}");
                }
            }
            let cleared = json!({"action": "session_info", field: null});
            assert_eq!(class_of(&cleared, false), Some(Class::Browse), "{cleared}");
        }
        for cmd in [
            json!({"action": "session_info"}),
            json!({"action": "navigate", "url": "https://example.com"}),
            json!({}),
        ] {
            assert_eq!(class_of(&cmd, true), Some(Class::SiteState), "{cmd}");
        }
        assert_eq!(
            class_of(&json!({"action": "credentials"}), true),
            Some(Class::Credentials),
            "a withheld operation keeps its own words"
        );
    }
}
