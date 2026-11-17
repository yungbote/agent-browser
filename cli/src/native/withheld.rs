//! Operations the host withholds from every caller but its own. Each reads or
//! sets a person's sign-ins (cookies, site storage, saved browser state),
//! keeps or types a password, or records a capture that holds request headers
//! and cookies. The host's catalog withholds the same operations by tool name
//! (backend `intrinsic-browser-catalog.ts`, `WITHHELD_TOOLS`); this driver
//! refuses them at its command entry, in every role and whoever started the
//! daemon, because any process of the workspace can reach that entry.
//!
//! No request is the host's at this generation: the host calls none of these
//! operations. Admitting the host's own caller belongs where it first calls
//! one, the browser host that keeps a person's profile.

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

/// The refusal a request for `action` is answered with, or `None` for an
/// operation this driver does not withhold.
pub(crate) fn refusal(action: &str) -> Option<&'static str> {
    withheld(action).map(|class| match class {
        Withheld::SiteState => "browser_operation_rejected: This browser keeps the person's sign-ins and site data. It does not read or set cookies, site storage or saved browser state on request.",
        Withheld::Credentials => "browser_operation_rejected: This browser does not keep or type passwords. A person signs in to a site themselves.",
        Withheld::Capture => "browser_operation_rejected: This browser does not record HAR, trace or profiler captures, because each one holds request headers and cookies.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_carries_the_drivers_refusal_code() {
        for action in ["cookies_get", "credentials", "profiler_stop"] {
            let refusal = refusal(action).unwrap();
            assert_eq!(
                super::super::browser::error_code(refusal),
                Some("browser_operation_rejected"),
                "{action}"
            );
        }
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
            assert_eq!(refusal(action), None, "{action:?}");
        }
    }
}
