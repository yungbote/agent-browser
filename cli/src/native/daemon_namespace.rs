//! The namespace a daemon serves (D127, the warm browser pool).
//!
//! A daemon started in a namespace (its client's `AGENT_BROWSER_NAMESPACE`,
//! a thread) serves that one only. A daemon started without one is a warm
//! browser no thread owns yet: it serves none until the first agent channel
//! `hello` that an Action owns binds it to that hello's namespace, and it
//! serves only that one from then on. Every check of a request's namespace
//! on the daemon (the hello, host feedback) asks this one authority.
//! Where the daemon keeps its socket and state does not move when it binds:
//! it becomes reachable where the namespace's clients look for its session
//! too, as a view of its own session files, so a runner of the thread finds
//! this browser rather than launching another.

use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::connection::{DaemonSession, SessionFiles};

#[derive(Clone, Debug, Default)]
pub(crate) struct DaemonNamespace(Arc<Served>);

#[derive(Debug, Default)]
struct Served {
    namespace: OnceLock<String>,
    /// The session files of the daemon this is, where it was started.
    home: OnceLock<SessionFiles>,
    /// Where the clients of the namespace it was bound to reach it.
    view: Mutex<Option<DaemonSession>>,
}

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
        Self(Arc::new(Served {
            namespace: OnceLock::from(namespace.into()),
            ..Served::default()
        }))
    }

    /// The namespace this daemon serves, once it has one.
    pub(crate) fn get(&self) -> Option<&str> {
        self.0.namespace.get().map(String::as_str)
    }

    /// The daemon this is keeps its session's files in `home`: bound to a
    /// namespace, it is reachable there too.
    pub(crate) fn lives_in(&self, home: SessionFiles) {
        let _ = self.0.home.set(home);
    }

    /// Withdraws where the namespace's clients reach this daemon, before the
    /// session it links to ends.
    pub(crate) fn withdraw(&self) {
        self.view().take();
    }

    fn view(&self) -> std::sync::MutexGuard<'_, Option<DaemonSession>> {
        self.0.view.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a request naming `namespace` is this daemon's: one naming
    /// none comes from the client that started a daemon serving none yet.
    pub(crate) fn serves(&self, namespace: Option<&str>) -> bool {
        self.get() == namespace
    }

    /// Whether this daemon serves `namespace` for an Action that owns the
    /// request: a daemon that serves none yet is bound to it first, when it
    /// is a name a namespace may have. The first binding wins a race. A
    /// daemon with a home claims the namespace's view of it before it serves
    /// the namespace, so one another daemon already answers for is not its.
    pub(crate) fn bind(&self, namespace: &str) -> bool {
        if self.get().is_none() && crate::validation::is_valid_session_name(namespace) {
            let mut view = self.view();
            if self.get().is_none() {
                let reachable = match self.0.home.get().map(|home| home.view_for(namespace)) {
                    Some(Ok(claimed)) => {
                        *view = Some(claimed);
                        true
                    }
                    Some(Err(error)) => {
                        eprintln!("[daemon] Not bound to namespace {namespace}: {error}");
                        false
                    }
                    None => true,
                };
                if reachable {
                    let _ = self.0.namespace.set(namespace.to_owned());
                }
            }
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

    /// A daemon with a home is bound only where it can be reached: the first
    /// owned binding makes it its namespace's, a repeated one changes
    /// nothing, another namespace gets nothing, a namespace another daemon
    /// answers for leaves it unbound, and one started in a namespace never
    /// claims another place.
    #[cfg(unix)]
    #[test]
    fn a_binding_makes_the_daemon_reachable_in_its_namespace_or_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let env = crate::test_utils::EnvGuard::new(&[
            "AGENT_BROWSER_SOCKET_DIR",
            "AGENT_BROWSER_NAMESPACE",
            "XDG_RUNTIME_DIR",
        ]);
        env.set(
            "AGENT_BROWSER_SOCKET_DIR",
            directory.path().to_str().unwrap(),
        );
        env.remove("AGENT_BROWSER_NAMESPACE");
        let reached = |namespace: &str| {
            directory
                .path()
                .join(format!("namespaces/{namespace}/run/browser.pid"))
                .exists()
        };
        let home = DaemonSession::acquire("browser", false).unwrap();

        let pooled = DaemonNamespace::default();
        pooled.lives_in(home.files().clone());
        assert!(!reached("thread"), "unbound, no namespace's");
        assert!(pooled.bind("thread") && reached("thread"));
        assert!(pooled.bind("thread"), "a repeated binding changes nothing");
        assert!(!pooled.bind("other") && !reached("other"));
        pooled.withdraw();
        assert!(!reached("thread") && pooled.serves(Some("thread")));

        env.set("AGENT_BROWSER_NAMESPACE", "taken");
        let _other = DaemonSession::acquire("browser", false).unwrap();
        env.remove("AGENT_BROWSER_NAMESPACE");
        let refused = DaemonNamespace::default();
        refused.lives_in(home.files().clone());
        assert!(!refused.bind("taken"), "another daemon answers there");
        assert_eq!(refused.get(), None, "it stays unbound");
        assert_eq!(
            std::fs::read_to_string(directory.path().join("namespaces/taken/run/browser.pid"))
                .unwrap(),
            std::process::id().to_string(),
            "the other daemon's files are untouched"
        );

        let launched = DaemonNamespace::started_in("thread");
        launched.lives_in(home.files().clone());
        assert!(launched.bind("thread") && !reached("thread"));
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
