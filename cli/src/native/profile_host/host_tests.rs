use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

const COOKIES: &[u8] = include_bytes!("../test_fixtures/profile-cookies.sqlite");
/// Bytes standing for Chrome's password store; never a real credential.
const LOGINS: &[u8] = b"nosecret fixture password store";

fn write(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A host whose browser stopped gracefully on a profile Chrome had used.
fn stopped_host(scratch: &Path, name: &str) -> ProfileHost {
    let host = ProfileHost::at(scratch.join(name).join("profile-host"));
    host.private_root().unwrap();
    let profile = host.profile();
    write(&profile, "Last Version", b"154.0.8037.57");
    write(&profile, "Local State", b"{}");
    write(&profile, "Default/Cookies", COOKIES);
    write(&profile, "Default/Login Data", LOGINS);
    write(
        &profile,
        "Default/IndexedDB/https_idb.test_0.indexeddb.leveldb/CURRENT",
        b"M\n",
    );
    write(&profile, "Default/Sessions/Session_1", b"tabs");
    host.pack().unwrap();
    host
}

fn files(root: &Path) -> Vec<(PathBuf, u32)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path.clone());
            }
            found.push((path, metadata.permissions().mode() & 0o777));
        }
    }
    found.sort();
    found
}

fn snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    files(root)
        .into_iter()
        .map(|(path, _)| {
            let bytes = path.is_file().then(|| std::fs::read(&path).unwrap());
            (path, bytes)
        })
        .collect()
}

#[test]
fn a_unit_moves_from_one_host_to_another_and_exports_unchanged() {
    let scratch = tempfile::tempdir().unwrap();
    let first = stopped_host(scratch.path(), "first");
    let moved = scratch.path().join("moved.tar");
    let answer = first
        .export(&moved)
        .unwrap()
        .expect("a graceful stop's unit");
    assert_eq!(answer["bytes"], std::fs::metadata(&moved).unwrap().len());
    assert_eq!(
        answer["sha256"],
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            std::fs::read(&moved).unwrap()
        ))
    );
    assert_eq!(answer["manifest"]["chromeVersion"], "154.0.8037.57");
    assert_eq!(
        answer["entries"],
        json!([
            {"origin":"http://b.test","lastAccessedAt":"2022-06-18T04:26:40.000Z","expiresAt":"2031-12-20T09:46:40.000Z"},
            {"origin":"https://a.test","lastAccessedAt":"2025-08-18T14:21:40.000Z","expiresAt":"2028-10-19T00:00:00.000Z"},
            {"origin":"https://idb.test","lastAccessedAt":null,"expiresAt":null},
        ])
    );

    let second = ProfileHost::at(scratch.path().join("second").join("profile-host"));
    second
        .install(Some(take_archive(&moved).unwrap()), || Ok(154))
        .unwrap();
    assert!(!moved.exists(), "the import consumed the archive");
    assert_eq!(
        std::fs::read(second.profile().join("Default/Cookies")).unwrap(),
        COOKIES
    );
    assert_eq!(
        std::fs::read(second.profile().join("Default/Login Data")).unwrap(),
        LOGINS,
        "the passwords Chrome saved move with the unit"
    );
    assert!(!second.profile().join("Default/Sessions").exists());
    assert_eq!(
        second.export(&scratch.path().join("none.tar")),
        Ok(None),
        "no graceful stop since the install"
    );
    second.pack().unwrap();
    let again = second
        .export(&scratch.path().join("again.tar"))
        .unwrap()
        .unwrap();
    assert_eq!(
        again["sha256"], answer["sha256"],
        "an unchanged profile is the same unit"
    );
}

#[test]
fn a_refused_install_leaves_the_installed_profile_and_its_unit_unchanged() {
    let scratch = tempfile::tempdir().unwrap();
    let host = stopped_host(scratch.path(), "host");
    let good = scratch.path().join("good.tar");
    stopped_host(scratch.path(), "source")
        .export(&good)
        .unwrap()
        .unwrap();
    let bytes = std::fs::read(&good).unwrap();
    let before = snapshot(&host.root);
    let archive = |name: &str, bytes: &[u8]| {
        let path = scratch.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        take_archive(&path).unwrap()
    };

    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(
        host.install(Some(archive("damaged", &damaged)), || Ok(154)),
        Err(Refusal::DigestMismatch)
    );
    assert_eq!(
        host.install(Some(archive("newer", &bytes)), || Ok(153)),
        Err(Refusal::ChromeNewer {
            unit: 154,
            host: 153
        })
    );
    assert_eq!(
        host.install(Some(archive("unknown", &bytes)), || Err(
            Refusal::ChromeUnavailable
        )),
        Err(Refusal::ChromeUnavailable)
    );
    symlink(
        format!("{}-{}", hostname(), std::process::id()),
        host.profile().join("SingletonLock"),
    )
    .unwrap();
    let mut held = snapshot(&host.root);
    assert_eq!(host.install(None, || Ok(154)), Err(Refusal::BrowserRunning));
    assert_eq!(snapshot(&host.root), held);
    std::fs::remove_file(host.profile().join("SingletonLock")).unwrap();
    held.retain(|(path, _)| !path.ends_with("SingletonLock"));
    assert_eq!(held, before, "no refusal left anything behind");
}

#[test]
fn a_lock_of_a_gone_process_or_another_machine_holds_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let host = stopped_host(scratch.path(), "host");
    let lock = host.profile().join("SingletonLock");
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let gone = child.id();
    child.wait().unwrap();
    for (target, held) in [
        (format!("{}-{gone}", hostname()), false),
        (format!("elsewhere-{}", std::process::id()), false),
        (format!("{}-{}", hostname(), std::process::id()), true),
        ("no-pid".to_string(), true),
    ] {
        let _ = std::fs::remove_file(&lock);
        symlink(&target, &lock).unwrap();
        assert_eq!(host.held_by_chrome(), held, "{target}");
    }
}

#[test]
fn an_export_writes_only_a_new_private_file() {
    let scratch = tempfile::tempdir().unwrap();
    let host = ProfileHost::at(scratch.path().join("profile-host"));
    let target = scratch.path().join("out.tar");
    assert_eq!(host.export(&target), Ok(None), "nothing installed");
    assert!(!target.exists());

    let host = stopped_host(scratch.path(), "host");
    std::fs::write(&target, b"theirs").unwrap();
    assert_eq!(host.export(&target), Err(Refusal::ArchiveUnavailable));
    assert_eq!(std::fs::read(&target).unwrap(), b"theirs");
    let elsewhere = scratch.path().join("elsewhere");
    std::fs::write(&elsewhere, b"untouched").unwrap();
    let link = scratch.path().join("link.tar");
    symlink(&elsewhere, &link).unwrap();
    assert_eq!(host.export(&link), Err(Refusal::ArchiveUnavailable));
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");

    let fresh = scratch.path().join("fresh.tar");
    host.export(&fresh).unwrap().unwrap();
    assert_eq!(
        std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn a_profile_past_the_bound_offers_no_stale_unit() {
    let scratch = tempfile::tempdir().unwrap();
    let host = stopped_host(scratch.path(), "host");
    File::create(host.profile().join("Default/Big"))
        .unwrap()
        .set_len(unit::MAX_BYTES)
        .unwrap();
    assert!(host.pack().is_err());
    assert_eq!(
        host.export(&scratch.path().join("big.tar")),
        Err(Refusal::TooLarge)
    );
    std::fs::remove_file(host.profile().join("Default/Big")).unwrap();
    host.pack().unwrap();
    assert!(host
        .export(&scratch.path().join("small.tar"))
        .unwrap()
        .is_some());
}

#[test]
fn an_archive_is_taken_only_as_a_regular_file_and_never_outlives_the_import() {
    let scratch = tempfile::tempdir().unwrap();
    let archive = scratch.path().join("archive.tar");
    std::fs::write(&archive, b"not a unit").unwrap();
    let taken = take_archive(&archive).unwrap();
    assert!(!archive.exists());
    let host = ProfileHost::at(scratch.path().join("profile-host"));
    assert_eq!(
        host.install(Some(taken), || Ok(154)),
        Err(Refusal::Invalid("the archive is cut short"))
    );
    assert!(!host.installed());

    let target = scratch.path().join("target");
    std::fs::write(&target, b"kept").unwrap();
    let link = scratch.path().join("link.tar");
    symlink(&target, &link).unwrap();
    assert_eq!(take_archive(&link).err(), Some(Refusal::ArchiveUnavailable));
    assert_eq!(std::fs::read(&target).unwrap(), b"kept");
    assert_eq!(
        take_archive(scratch.path()).err(),
        Some(Refusal::ArchiveUnavailable)
    );
}

/// The custody invariant: plaintext exists only in the host's private
/// directory (directories 0700, files 0600) and in the file the caller named
/// for an export; the archive an import was given is gone.
#[test]
fn nothing_unsealed_is_written_outside_the_private_directory_or_the_callers_file() {
    let scratch = tempfile::tempdir().unwrap();
    let source = stopped_host(scratch.path(), "source");
    let handed = scratch.path().join("handed.tar");
    source.export(&handed).unwrap().unwrap();
    std::fs::remove_dir_all(scratch.path().join("source")).unwrap();

    let host = ProfileHost::at(scratch.path().join("host").join("profile-host"));
    host.install(Some(take_archive(&handed).unwrap()), || Ok(154))
        .unwrap();
    host.pack().unwrap();
    let exported = scratch.path().join("exported.tar");
    host.export(&exported).unwrap().unwrap();

    for (path, mode) in files(scratch.path()) {
        if path == exported {
            assert_eq!(mode, 0o600);
        } else if path.starts_with(&host.root) {
            assert_eq!(mode, if path.is_dir() { 0o700 } else { 0o600 }, "{path:?}");
        } else {
            assert_eq!(
                path,
                scratch.path().join("host"),
                "only the private directory's parent"
            );
        }
    }
    let mut names: Vec<String> = std::fs::read_dir(&host.root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["profile", "unit.tar"],
        "no copy, partial or index file is left"
    );
}

/// A fresh profile on a browser host is the vault (PLAN O4): its install
/// writes no preference, so Chrome's password manager stays on and offers
/// to save what a person signs in with.
#[test]
fn a_fresh_host_profile_keeps_chromes_password_manager() {
    let scratch = tempfile::tempdir().unwrap();
    let host = ProfileHost::at(scratch.path().join("profile-host"));
    host.install(None, || {
        unreachable!("a fresh profile reads no Chrome version")
    })
    .unwrap();
    assert!(host.installed());
    assert_eq!(
        std::fs::read_dir(host.profile()).unwrap().count(),
        0,
        "an empty profile: Chrome writes its own defaults at the first launch"
    );
}
