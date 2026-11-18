//! On Unix, when a test's teardown returns no process holds a session lock
//! under the test's socket directory, or the teardown has said on stderr
//! which still did.
//!
//! A daemon holds its session's lock from before it publishes its pid or
//! binds its socket until it has given the session up (its browser closed,
//! its files removed), and the operating system releases the lock however
//! the daemon ends. The teardown signals a process only when the platform
//! names it as the holder of such a lock, read just before each signal: on
//! Linux the kernel's lock table (`/proc/locks`) names it. Where nothing
//! does (macOS keeps no such table), the holder is the pid published beside
//! the lock, taken only when two reads `SETTLE` apart agree while the lock
//! stays held: the next owner removes the pid file an earlier daemon left
//! just after it takes the lock, so a stale pid is signalled only if that
//! owner stalls longer than `SETTLE` in between.
//!
//! The teardown sees a daemon only by its lock. One that takes its lock
//! after the teardown returned, which only a client a failed test left
//! running can start, ends `IDLE_BACKSTOP_MS` after its last command: every
//! daemon a test starts runs under that idle timeout unless its cell
//! chooses its own.
//!
//! A test stops its daemons by signal, not by closing their sessions
//! through a client: a client that finds no daemon answering starts one,
//! and a session's own daemon stops answering before it is gone, so a close
//! sent to a daemon on its way out starts another that nothing ends.

/// The idle timeout, in milliseconds, of every daemon a test starts unless
/// its cell chooses its own: longer than any pause between two commands in
/// a cell (the longest a cell waits is a channel read, at most 60 s:
/// agent_channel.rs `connect_at`), so no daemon idles out mid-cell.
pub const IDLE_BACKSTOP_MS: &str = "120000";

#[cfg(unix)]
pub use unix::stop_daemons;

#[cfg(unix)]
mod unix {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::fs::{self, File, TryLockError};
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant};

    /// How long the teardown may take before it gives up and says so.
    const BOUND: Duration = Duration::from_secs(20);
    /// How long a holder has after SIGTERM, which closes its browser as a
    /// session's close does, before SIGKILL.
    const TERM_GRACE: Duration = Duration::from_secs(10);
    /// How far apart two reads of a published pid must agree.
    const SETTLE: Duration = Duration::from_millis(100);
    const POLL: Duration = Duration::from_millis(20);

    /// Stops every daemon that holds a session lock under `sockets`, the
    /// socket directory a test gave its daemons (`AGENT_BROWSER_SOCKET_DIR`):
    /// the sessions of no namespace in it and those of each namespace in its
    /// `namespaces/<namespace>/run`. Each holder gets SIGTERM, then SIGKILL
    /// while it still holds a lock `TERM_GRACE` later; one that takes a lock
    /// meanwhile, a restart included, is stopped the same way. Returns once
    /// every lock is free, or at `BOUND`, naming on stderr what still held
    /// one.
    pub fn stop_daemons(sockets: &Path) {
        let deadline = Instant::now() + BOUND;
        let mut terminated: HashMap<i32, Instant> = HashMap::new();
        loop {
            let held: Vec<(PathBuf, Holder)> = session_locks(sockets)
                .into_iter()
                .filter_map(|lock| holder(&lock).map(|holder| (lock, holder)))
                .collect();
            if held.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                eprintln!(
                    "teardown: session locks still held after {} s, a daemon may outlive this test: {held:?}",
                    BOUND.as_secs()
                );
                return;
            }
            for (_, holder) in &held {
                let &Holder::Pid(pid) = holder else {
                    continue;
                };
                match terminated.get(&pid) {
                    None => {
                        signal(pid, libc::SIGTERM);
                        terminated.insert(pid, Instant::now());
                    }
                    Some(at) if at.elapsed() >= TERM_GRACE => signal(pid, libc::SIGKILL),
                    Some(_) => {}
                }
            }
            thread::sleep(POLL);
        }
    }

    /// Who holds a session lock.
    #[derive(Debug)]
    enum Holder {
        /// The process the platform names.
        Pid(i32),
        /// A process not named yet: on the published path, one that has not
        /// published its pid, or not the same pid twice.
        Unnamed,
    }

    /// The holder of the session lock `lock`, none when it is free.
    fn holder(lock: &Path) -> Option<Holder> {
        let file = File::open(lock).ok()?;
        if !held(&file) {
            return None;
        }
        let pid = kernel_holder(&file).or_else(|| published_holder(lock, &file));
        // Never this test's own process, nor what kill(2) reads as a group.
        let own = std::process::id() as i32;
        Some(match pid.filter(|&pid| pid > 0 && pid != own) {
            Some(pid) => Holder::Pid(pid),
            None => Holder::Unnamed,
        })
    }

    /// Whether another open file holds `file`'s lock: only then does taking
    /// it fail (a lock taken here is released when `file` closes).
    fn held(file: &File) -> bool {
        matches!(file.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// The holder the kernel's lock table names for `file`'s lock, the flock
    /// a daemon takes (`File::try_lock`): a line
    /// `<n>: FLOCK ADVISORY WRITE <pid> <major>:<minor>:<inode> 0 EOF`, where
    /// a waiter's line reads `<n>: -> FLOCK ...` and holds nothing.
    #[cfg(target_os = "linux")]
    fn kernel_holder(file: &File) -> Option<i32> {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().ok()?;
        let lock = (
            libc::major(metadata.dev()),
            libc::minor(metadata.dev()),
            metadata.ino(),
        );
        fs::read_to_string("/proc/locks")
            .ok()?
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace().skip(1);
                if fields.next()? != "FLOCK" {
                    return None;
                }
                let pid = fields.nth(2)?.parse::<i32>().ok()?;
                let mut id = fields.next()?.split(':');
                let id = (
                    u32::from_str_radix(id.next()?, 16).ok()?,
                    u32::from_str_radix(id.next()?, 16).ok()?,
                    id.next()?.parse::<u64>().ok()?,
                );
                (id == lock).then_some(pid)
            })
    }

    #[cfg(not(target_os = "linux"))]
    fn kernel_holder(_: &File) -> Option<i32> {
        None
    }

    /// The pid the holder of `file`'s lock published beside it, when two
    /// reads `SETTLE` apart agree while the lock stays held.
    fn published_holder(lock: &Path, file: &File) -> Option<i32> {
        let published = || {
            fs::read_to_string(lock.with_extension("pid"))
                .ok()?
                .trim()
                .parse::<i32>()
                .ok()
        };
        let pid = published()?;
        thread::sleep(SETTLE);
        (held(file) && published() == Some(pid)).then_some(pid)
    }

    fn signal(pid: i32, number: libc::c_int) {
        unsafe { libc::kill(pid, number) };
    }

    /// The session locks under `sockets`: those of no namespace in it and
    /// those of each namespace in its `namespaces/<namespace>/run`.
    fn session_locks(sockets: &Path) -> Vec<PathBuf> {
        let namespaces = entries(&sockets.join("namespaces"))
            .into_iter()
            .map(|namespace| namespace.join("run"));
        std::iter::once(sockets.to_path_buf())
            .chain(namespaces)
            .flat_map(|run| entries(&run))
            .filter(|path| path.extension() == Some(OsStr::new("lock")))
            .collect()
    }

    /// The paths in `directory`, none when it does not exist.
    fn entries(directory: &Path) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(directory) else {
            return Vec::new();
        };
        entries.flatten().map(|entry| entry.path()).collect()
    }
}
