//! The namespace a daemon serves (D127, the warm browser pool).
//!
//! A daemon started in a namespace (its client's `AGENT_BROWSER_NAMESPACE`,
//! a thread) serves that one only. A daemon started without one is a warm
//! browser no thread owns yet: it serves none until the first agent channel
//! `hello` that an Action owns binds it to that hello's namespace, and it
//! serves only that one from then on. Every check of a request's namespace
//! on the daemon (the hello, host feedback) asks this one authority.
//! Where the daemon keeps its socket and state does not move when it binds.

use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug, Default)]
pub(crate) struct DaemonNamespace(Arc<OnceLock<String>>);

impl DaemonNamespace {
    /// The namespace of the environment this daemon inherited, if it names
    /// one.
    pub(crate) fn of_daemon() -> Self {
        match std::env::var("AGENT_BROWSER_NAMESPACE") {
            Ok(namespace) if !namespace.is_empty() => Self::started_in(namespace),
            _ => Self::default(),
        }
    }

    /// A daemon's that was started in `namespace`.
    pub(crate) fn started_in(namespace: impl Into<String>) -> Self {
        Self(Arc::new(OnceLock::from(namespace.into())))
    }

    /// The namespace this daemon serves, once it has one.
    pub(crate) fn get(&self) -> Option<&str> {
        self.0.get().map(String::as_str)
    }

    /// Whether a request naming `namespace` is this daemon's: one naming
    /// none comes from the client that started a daemon serving none yet.
    pub(crate) fn serves(&self, namespace: Option<&str>) -> bool {
        self.get() == namespace
    }

    /// Whether this daemon serves `namespace` for an Action that owns the
    /// request: a daemon that serves none yet is bound to it first, when it
    /// is a name a namespace may have. The first binding wins a race.
    pub(crate) fn bind(&self, namespace: &str) -> bool {
        if self.get().is_none() && crate::validation::is_valid_session_name(namespace) {
            let _ = self.0.set(namespace.to_owned());
        }
        self.serves(Some(namespace))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_namespace_binds_once_and_only_to_a_valid_name() {
        let warm = DaemonNamespace::default();
        assert!(!warm.serves(Some("thread")) && warm.serves(None));
        assert!(!warm.bind(""));
        assert!(!warm.bind("../thread"));
        assert_eq!(warm.get(), None);
        let shared = warm.clone();
        assert!(warm.bind("thread"));
        assert!(!shared.bind("other"), "a clone is the same authority");
        assert!(shared.serves(Some("thread")) && shared.bind("thread"));
        assert!(
            !shared.serves(None),
            "a bound daemon no longer serves its starter"
        );
        assert_eq!(warm.get(), Some("thread"));
    }

    #[test]
    fn a_daemon_started_in_a_namespace_keeps_it_and_an_empty_one_is_none() {
        let env = crate::test_utils::EnvGuard::new(&["AGENT_BROWSER_NAMESPACE"]);
        env.set("AGENT_BROWSER_NAMESPACE", "thread");
        let started = DaemonNamespace::of_daemon();
        assert!(!started.bind("other"));
        assert!(started.serves(Some("thread")) && !started.serves(None));
        env.set("AGENT_BROWSER_NAMESPACE", "");
        assert_eq!(DaemonNamespace::of_daemon().get(), None);
        env.remove("AGENT_BROWSER_NAMESPACE");
        assert_eq!(DaemonNamespace::of_daemon().get(), None);
    }
}
