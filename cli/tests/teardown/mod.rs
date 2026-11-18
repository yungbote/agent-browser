//! How a test ends what it started: no daemon outlives the test, a failed
//! test's included.
//!
//! A test stops its daemons by the pids they published, not by closing
//! their sessions through a client: a client that finds no daemon answering
//! starts one, and a session's own daemon stops answering before it is
//! gone, so a close sent to a daemon on its way out starts another that
//! nothing ends.
#![cfg(unix)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Stops every daemon that owns a session under `sockets`, the socket
/// directory a test gave its daemons (`AGENT_BROWSER_SOCKET_DIR`), and
/// waits for each to end: the sessions of no namespace in it and those of
/// each namespace in its `namespaces/<namespace>/run`.
pub fn stop_daemons(sockets: &Path) {
    let namespaces = entries(&sockets.join("namespaces"))
        .into_iter()
        .map(|namespace| namespace.join("run"));
    let locks = std::iter::once(sockets.to_path_buf())
        .chain(namespaces)
        .flat_map(|run| entries(&run))
        .filter(|path| path.extension() == Some(OsStr::new("lock")));
    for lock in locks {
        stop_daemon(&lock);
    }
}

/// Stops the daemon that holds the session lock `lock` by the pid it
/// published beside it, and waits for it to end: SIGTERM, which closes its
/// browser as a session's close does, then SIGKILL if it still owns the
/// session ten seconds later. A daemon takes its session's lock before it
/// publishes its pid or binds its socket and holds it until it gives the
/// session up; the operating system releases it however the daemon ends.
/// So a daemon not yet listening is stopped too, and a pid is signalled
/// only while its daemon holds the lock.
fn stop_daemon(lock: &Path) {
    let Ok(file) = fs::File::open(lock) else {
        return;
    };
    let owned = || matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock));
    let published = || {
        fs::read_to_string(lock.with_extension("pid"))
            .ok()
            .and_then(|pid| pid.trim().parse::<i32>().ok())
    };
    // The owner publishes its pid just after it takes the lock.
    let mut pid = None;
    within(5, || {
        pid = published();
        pid.is_some() || !owned()
    });
    let Some(pid) = pid.filter(|_| owned()) else {
        return;
    };
    let signal = |number| unsafe { libc::kill(pid, number) } == 0;
    signal(libc::SIGTERM);
    if !within(10, || !owned()) {
        signal(libc::SIGKILL);
        within(5, || !owned());
    }
    // Its process ends just after it gives the session up.
    within(5, || !signal(0));
}

/// The paths in `directory`, none when it does not exist.
fn entries(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    entries.flatten().map(|entry| entry.path()).collect()
}

/// Polls `done` until it holds or `seconds` have passed; whether it held.
fn within(seconds: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}
