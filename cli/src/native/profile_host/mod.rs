//! Profile custody on a browser host (D15; contract `browser-profile-custody.md`):
//! the host's one managed Chrome profile, installed from a unit the backend
//! unsealed, packed into a unit at every graceful stop, and exported to the
//! caller's file. The backend seals; the driver holds no key. Plaintext lives
//! only in this host's private directory (`<state>/profile-host`, mode 0700)
//! and in the file the caller names: an import removes its archive, an export
//! writes only the caller's new file.

pub(crate) mod index;
pub(crate) mod sqlite;
pub(crate) mod unit;
pub(crate) mod vault;

use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Why a profile command was refused. Its sentence names a rule, never a
/// value from the profile.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    NotABrowserHost,
    BrowserRunning,
    Busy,
    ArchiveUnavailable,
    TooLarge,
    Invalid(&'static str),
    DigestMismatch,
    ChromeNewer { unit: u32, host: u32 },
    ChromeUnavailable,
    ForgetUnsupported,
    StopForced,
    Failed(String),
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::NotABrowserHost => "profile_not_a_browser_host",
            Self::BrowserRunning => "profile_browser_running",
            Self::Busy => "profile_busy",
            Self::ArchiveUnavailable => "profile_archive_unavailable",
            Self::TooLarge => "profile_unit_too_large",
            Self::Invalid(_) => "profile_unit_invalid",
            Self::DigestMismatch => "profile_digest_mismatch",
            Self::ChromeNewer { .. } => "profile_chrome_newer",
            Self::ChromeUnavailable => "profile_chrome_unavailable",
            Self::ForgetUnsupported => "profile_forget_unsupported",
            Self::StopForced => "profile_stop_forced",
            Self::Failed(_) => "profile_failed",
        }
    }

    /// `<code>: <sentence>`, as every coded driver error is written.
    pub(crate) fn message(&self) -> String {
        let sentence = match self {
            Self::NotABrowserHost => {
                "Profile custody runs only on a browser host (AMBIT_WORKSPACE_ROLE=browser_host).".into()
            }
            Self::BrowserRunning => {
                "A browser is running on this host's profile; nothing was replaced or exported."
                    .into()
            }
            Self::Busy => "A person is signing in; the browser was left as it is.".into(),
            Self::ArchiveUnavailable => {
                "The archive must be an existing regular file to import, or a new file to export.".into()
            }
            Self::TooLarge => format!("The profile unit is past {} MiB.", unit::MAX_BYTES >> 20),
            Self::Invalid(rule) => format!("The profile unit is not valid: {rule}."),
            Self::DigestMismatch => {
                "The profile unit's bytes differ from its manifest's digest: it was cut short or altered.".into()
            }
            Self::ChromeNewer { unit, host } => format!(
                "The profile was last used by Chrome {unit}, newer than this host's Chrome {host}."
            ),
            Self::ChromeUnavailable => "This host's Chrome version could not be read.".into(),
            Self::ForgetUnsupported => {
                "This driver removes no single site from a profile, so nothing was changed; retire the whole profile instead.".into()
            }
            Self::StopForced => {
                "The browser did not quit on its own; its profile may be torn and was not exported."
                    .into()
            }
            Self::Failed(reason) => format!("The profile could not be kept: {reason}."),
        };
        format!("{}: {sentence}", self.code())
    }
}

impl From<unit::UnpackError> for Refusal {
    fn from(error: unit::UnpackError) -> Self {
        match error {
            unit::UnpackError::TooLarge => Self::TooLarge,
            unit::UnpackError::Invalid(rule) => Self::Invalid(rule),
            unit::UnpackError::DigestMismatch => Self::DigestMismatch,
            unit::UnpackError::ChromeNewer { unit, host } => Self::ChromeNewer { unit, host },
            unit::UnpackError::Failed(reason) => Self::Failed(reason),
        }
    }
}

fn failed(error: io::Error) -> Refusal {
    Refusal::Failed(format!("{:?}", error.kind()))
}

/// This host's profile directory and the files beside it.
pub(crate) struct ProfileHost {
    root: PathBuf,
}

impl ProfileHost {
    /// The browser host's profile custody; refused anywhere model-run code
    /// may execute.
    pub(crate) fn of_this_host() -> Result<Self, Refusal> {
        crate::native::workspace_role::current()
            .is_ok_and(|role| role.is_browser_host())
            .then(|| Self::at(crate::native::state::get_state_dir().join("profile-host")))
            .ok_or(Refusal::NotABrowserHost)
    }

    pub(crate) fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The managed Chrome user-data directory.
    pub(crate) fn profile(&self) -> PathBuf {
        self.root.join("profile")
    }

    fn unit(&self) -> PathBuf {
        self.root.join("unit.tar")
    }

    /// Marks that the last graceful stop's profile was past the bound, so no
    /// current unit exists.
    fn too_large(&self) -> PathBuf {
        self.root.join("unit.too-large")
    }

    pub(crate) fn installed(&self) -> bool {
        std::fs::symlink_metadata(self.profile()).is_ok_and(|metadata| metadata.is_dir())
    }

    /// The private directory, created 0700 and refused if it is a link.
    fn private_root(&self) -> io::Result<()> {
        if let Some(parent) = self.root.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::symlink_metadata(&self.root) {
            Ok(metadata) if !metadata.is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a directory",
                ))
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => private_directory(&self.root)?,
            Err(error) => return Err(error),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// Whether a Chrome process on this machine holds the managed profile
    /// (Chrome's own `SingletonLock`, `<host>-<pid>`), whichever daemon
    /// started it. A lock naming another machine or a gone process holds
    /// nothing here.
    pub(crate) fn held_by_chrome(&self) -> bool {
        let Ok(target) = std::fs::read_link(self.profile().join("SingletonLock")) else {
            return false;
        };
        let Some((host, pid)) = target.to_str().and_then(|target| target.rsplit_once('-')) else {
            return true;
        };
        let Ok(pid) = pid.parse::<i32>() else {
            return true;
        };
        host == hostname() && process_runs(pid)
    }

    /// Installs `archive` (the unit, already opened) or, with none, an empty
    /// profile, in place of the current one, once every rule held. The next
    /// launch uses it; the previous graceful stop's unit is discarded.
    pub(crate) fn install(
        &self,
        archive: Option<File>,
        host_major: impl FnOnce() -> Result<u32, Refusal>,
    ) -> Result<(), Refusal> {
        self.private_root().map_err(failed)?;
        if self.held_by_chrome() {
            return Err(Refusal::BrowserRunning);
        }
        let incoming = self
            .root
            .join(format!("incoming-{}", uuid::Uuid::new_v4().simple()));
        private_directory(&incoming).map_err(failed)?;
        let materialized = match archive {
            Some(mut archive) => host_major().and_then(|host| {
                unit::unpack(&mut archive, &incoming, host)
                    .map(drop)
                    .map_err(Refusal::from)
            }),
            // An empty profile: Chrome writes its own defaults, its
            // password manager on, at the first launch. This profile is
            // the vault.
            None => Ok(()),
        };
        if let Err(refusal) = materialized {
            let _ = std::fs::remove_dir_all(&incoming);
            return Err(refusal);
        }
        for stale in [self.unit(), self.too_large()] {
            if let Err(error) = std::fs::remove_file(stale) {
                if error.kind() != io::ErrorKind::NotFound {
                    let _ = std::fs::remove_dir_all(&incoming);
                    return Err(failed(error));
                }
            }
        }
        let retired = self
            .root
            .join(format!("retired-{}", uuid::Uuid::new_v4().simple()));
        let replaced = self.installed();
        if replaced {
            if let Err(error) = std::fs::rename(self.profile(), &retired) {
                let _ = std::fs::remove_dir_all(&incoming);
                return Err(failed(error));
            }
        }
        if let Err(error) = std::fs::rename(&incoming, self.profile()) {
            if replaced {
                let _ = std::fs::rename(&retired, self.profile());
            }
            let _ = std::fs::remove_dir_all(&incoming);
            return Err(failed(error));
        }
        let _ = std::fs::remove_dir_all(retired);
        Ok(())
    }

    /// Packs the stopped managed profile as the unit `export` answers. A
    /// profile past the bound leaves no current unit; any other failure keeps
    /// the previous one.
    pub(crate) fn pack(&self) -> Result<(), String> {
        if !self.installed() {
            return Ok(());
        }
        if self.held_by_chrome() {
            return Err("a browser still holds the profile".into());
        }
        let partial = self
            .root
            .join(format!("unit-{}.partial", uuid::Uuid::new_v4().simple()));
        let packed = unit::private_file(&partial)
            .map_err(unit::PackError::from)
            .and_then(|mut out| unit::pack(&self.profile(), &mut out));
        let outcome = match packed {
            Ok(_) => std::fs::rename(&partial, self.unit())
                .and_then(|()| remove_if_present(&self.too_large()))
                .map_err(|error| format!("{:?}", error.kind())),
            Err(unit::PackError::TooLarge) => remove_if_present(&self.unit())
                .and_then(|()| unit::private_file(&self.too_large()).map(drop))
                .map_err(|error| format!("{:?}", error.kind()))
                .and(Err("the profile is past the unit's bound".into())),
            Err(unit::PackError::Failed(reason)) => Err(reason),
        };
        let _ = std::fs::remove_file(&partial);
        outcome
    }

    /// Copies the last graceful stop's unit into `to`, a new private file,
    /// and answers its size, digest, manifest and index; none when no
    /// graceful stop happened since the install.
    pub(crate) fn export(&self, to: &Path) -> Result<Option<Value>, Refusal> {
        if self.too_large().exists() {
            return Err(Refusal::TooLarge);
        }
        let mut unit = match unit::open_unfollowed(&self.unit()) {
            Ok(unit) => unit,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failed(error)),
        };
        let target = unit::private_file(to).map_err(|_| Refusal::ArchiveUnavailable)?;
        let answer = self.answer(&mut unit, target);
        if answer.is_err() {
            let _ = std::fs::remove_file(to);
        }
        answer.map(Some)
    }

    fn answer(&self, unit: &mut File, target: File) -> Result<Value, Refusal> {
        let mut writer = Sha256Writer::new(io::BufWriter::new(target));
        let bytes = io::copy(unit, &mut writer).map_err(failed)?;
        let (mut target, sha256) = writer.finish();
        target.flush().map_err(failed)?;
        target.get_ref().sync_all().map_err(failed)?;
        let (manifest, _) = unit::read_manifest(unit)?;
        let entries = index::entries(unit, &self.root).map_err(Refusal::Failed)?;
        Ok(json!({
            "bytes": bytes,
            "sha256": sha256,
            "manifest": manifest,
            "entries": entries,
        }))
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Takes the caller's archive for an import: opened without following a
/// link, required to be a regular file, and removed at once, so its
/// plaintext outlives no outcome of the import.
pub(crate) fn take_archive(path: &Path) -> Result<File, Refusal> {
    let archive = unit::open_unfollowed(path).map_err(|_| Refusal::ArchiveUnavailable)?;
    let regular = archive.metadata().is_ok_and(|metadata| metadata.is_file());
    let _ = std::fs::remove_file(path);
    regular
        .then_some(archive)
        .ok_or(Refusal::ArchiveUnavailable)
}

/// The major of the Chrome at `executable`, from `--version`.
pub(crate) fn chrome_major(executable: &Path) -> Result<u32, Refusal> {
    let output = std::process::Command::new(executable)
        .arg("--version")
        .output()
        .map_err(|_| Refusal::ChromeUnavailable)?;
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .rev()
        .find_map(unit::chrome_major)
        .ok_or(Refusal::ChromeUnavailable)
}

struct Sha256Writer<W> {
    inner: W,
    digest: sha2::Sha256,
}

impl<W: Write> Sha256Writer<W> {
    fn new(inner: W) -> Self {
        use sha2::Digest;
        Self {
            inner,
            digest: sha2::Sha256::new(),
        }
    }
    fn finish(self) -> (W, String) {
        use sha2::Digest;
        (self.inner, hex::encode(self.digest.finalize()))
    }
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        use sha2::Digest;
        let written = self.inner.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(unix)]
fn hostname() -> String {
    let mut name = [0u8; 256];
    // SAFETY: the buffer is valid for its length; gethostname NUL-terminates
    // within it on success.
    let named = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len()) } == 0;
    let end = name.iter().position(|&byte| byte == 0).unwrap_or(0);
    if named {
        String::from_utf8_lossy(&name[..end]).into_owned()
    } else {
        String::new()
    }
}

#[cfg(not(unix))]
fn hostname() -> String {
    String::new()
}

#[cfg(unix)]
fn process_runs(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    pid > 0
        && (unsafe { libc::kill(pid, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

#[cfg(not(unix))]
fn process_runs(_: i32) -> bool {
    true
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;

#[cfg(test)]
mod vault_tests;
