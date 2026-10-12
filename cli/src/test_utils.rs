use std::sync::{Mutex, MutexGuard, PoisonError};

/// Global mutex shared across all test modules to prevent parallel tests from
/// interfering with each other when mutating environment variables.
pub static ENV_MUTEX: Mutex<()> = Mutex::new(());

/// RAII guard that locks [`ENV_MUTEX`] and restores environment variables on drop.
pub struct EnvGuard<'a> {
    _lock: MutexGuard<'a, ()>,
    vars: Vec<(String, Option<String>)>,
}

impl<'a> EnvGuard<'a> {
    pub fn new(var_names: &[&str]) -> Self {
        // A panicking test already restored its variables in Drop; later
        // tests keep their own isolation instead of failing on the poison.
        let lock = ENV_MUTEX.lock().unwrap_or_else(PoisonError::into_inner);
        let vars = var_names
            .iter()
            .map(|&name| (name.to_string(), std::env::var(name).ok()))
            .collect();
        Self { _lock: lock, vars }
    }

    pub fn set(&self, name: &str, value: &str) {
        debug_assert!(
            self.vars.iter().any(|(n, _)| n == name),
            "EnvGuard::set called with unregistered var: {name}"
        );
        std::env::set_var(name, value);
    }

    pub fn remove(&self, name: &str) {
        debug_assert!(
            self.vars.iter().any(|(n, _)| n == name),
            "EnvGuard::remove called with unregistered var: {name}"
        );
        std::env::remove_var(name);
    }
}

impl Drop for EnvGuard<'_> {
    fn drop(&mut self) {
        for (name, value) in &self.vars {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// The stack an e2e test's runtime runs on: the 8 MiB a Linux main thread
/// gets. A debug build's poll frames along the daemon's command path are far
/// larger than a release build's: a channel step that launches the browser
/// (serve, sequence, step, run_host_command, auto_launch, launch) takes about
/// 2.5 MiB, past the 2 MiB libtest and tokio give a thread.
const E2E_STACK_BYTES: usize = 8 << 20;

/// Runs an async e2e test on a current-thread runtime, as `#[tokio::test]`
/// does, on a thread of its own with [`E2E_STACK_BYTES`] of stack. The test's
/// panic is the caller's.
pub fn e2e<F: std::future::Future<Output = ()>>(test: impl FnOnce() -> F + Send + 'static) {
    let mut thread = std::thread::Builder::new().stack_size(E2E_STACK_BYTES);
    if let Some(name) = std::thread::current().name() {
        thread = thread.name(name.to_owned());
    }
    let ran = thread
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("an e2e test runtime")
                .block_on(test())
        })
        .expect("an e2e test thread")
        .join();
    if let Err(panic) = ran {
        std::panic::resume_unwind(panic);
    }
}
