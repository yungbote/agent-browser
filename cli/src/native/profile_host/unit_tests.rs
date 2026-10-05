use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

const VERSION: &str = "154.0.8037.57";
const HOST: u32 = 154;

fn write(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A stopped profile as Chrome leaves it: state to keep, caches and the
/// session to leave out, singleton links, and paths ustar holds only with a
/// prefix or not at all.
fn profile(root: &Path) -> (String, String) {
    write(root, "Last Version", VERSION.as_bytes());
    write(root, "Local State", b"{\"profile\":{}}");
    write(root, "Default/Cookies", &[7; 3000]);
    write(
        root,
        "Default/Local Storage/leveldb/000003.log",
        b"_https://a.test\0\x01k",
    );
    write(
        root,
        "Default/IndexedDB/https_a.test_0.indexeddb.leveldb/CURRENT",
        b"MANIFEST-000001\n",
    );
    write(root, "Default/Cache/Cache_Data/data_0", b"cache");
    write(root, "Default/Code Cache/js/index", b"code");
    write(root, "Default/Sessions/Session_1", b"tabs");
    write(root, "Default/Session Storage/000003.log", b"session");
    write(
        root,
        "Default/Service Worker/CacheStorage/a/index",
        b"offline",
    );
    write(
        root,
        "Default/Service Worker/Database/CURRENT",
        b"MANIFEST-000001\n",
    );
    write(root, "BrowserMetrics/BrowserMetrics-1.pma", b"metrics");
    write(root, "BrowserMetrics-spare.pma", b"metrics");
    write(root, "Crashpad/settings.dat", b"crash");
    std::fs::create_dir_all(root.join("Default/Empty")).unwrap();
    symlink("host-1234", root.join("SingletonLock")).unwrap();
    symlink("/etc/passwd", root.join("Default/Link")).unwrap();
    let prefixed = format!("Default/{}/{}", "p".repeat(90), "n".repeat(60));
    let long = format!("Default/{}/{}", "q".repeat(200), "r".repeat(120));
    write(root, &prefixed, b"prefixed");
    write(root, &long, b"long");
    (prefixed, long)
}

fn packed(profile: &Path, at: &Path) -> (File, Manifest) {
    let mut out = private_file(at).unwrap();
    let manifest = pack(profile, &mut out).unwrap();
    (File::open(at).unwrap(), manifest)
}

fn tree(root: &Path) -> Vec<(String, Option<Vec<u8>>, u32)> {
    fn visit(root: &Path, at: &Path, into: &mut Vec<(String, Option<Vec<u8>>, u32)>) {
        for entry in std::fs::read_dir(at).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            let mode = metadata.permissions().mode() & 0o777;
            if metadata.is_dir() {
                into.push((relative, None, mode));
                visit(root, &path, into);
            } else {
                into.push((relative, Some(std::fs::read(&path).unwrap()), mode));
            }
        }
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries);
    entries.sort();
    entries
}

#[test]
fn a_packed_profile_restores_whole_without_what_chrome_regenerates_or_a_session() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let (prefixed, long) = profile(&source);
    let (mut archive, manifest) = packed(&source, &scratch.path().join("unit.tar"));
    let restored = scratch.path().join("restored");
    std::fs::create_dir(&restored).unwrap();
    assert_eq!(unpack(&mut archive, &restored, HOST), Ok(manifest.clone()));

    let names: Vec<String> = tree(&restored)
        .into_iter()
        .map(|(name, _, _)| name)
        .collect();
    for kept in [
        "Last Version",
        "Local State",
        "Default/Cookies",
        "Default/Local Storage/leveldb/000003.log",
        "Default/IndexedDB/https_a.test_0.indexeddb.leveldb/CURRENT",
        "Default/Service Worker/Database/CURRENT",
        "Default/Empty",
        prefixed.as_str(),
        long.as_str(),
    ] {
        assert!(
            names.iter().any(|name| name == kept),
            "{kept} kept: {names:?}"
        );
    }
    for left_out in [
        "Default/Cache",
        "Default/Code Cache",
        "Default/Sessions",
        "Default/Session Storage",
        "Default/Service Worker/CacheStorage",
        "BrowserMetrics",
        "BrowserMetrics-spare.pma",
        "Crashpad",
        "SingletonLock",
        "Default/Link",
    ] {
        assert!(
            !names.iter().any(|name| name == left_out),
            "{left_out} left out"
        );
    }
    for (name, bytes, mode) in tree(&restored) {
        match bytes {
            Some(bytes) => {
                assert_eq!(bytes, std::fs::read(source.join(&name)).unwrap(), "{name}");
                assert_eq!(mode, 0o600, "{name}");
            }
            None => assert_eq!(mode, 0o700, "{name}"),
        }
    }
    assert_eq!(manifest.format, FORMAT);
    assert_eq!(manifest.chrome_version, VERSION);
    assert_eq!(manifest.files, 8);
    assert_eq!(read_manifest(&mut archive).unwrap().0, manifest);
}

#[test]
fn the_same_stopped_profile_packs_to_the_same_bytes() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    profile(&source);
    packed(&source, &scratch.path().join("one.tar"));
    std::fs::write(source.join("Default/Cookies"), [7; 3000]).unwrap();
    packed(&source, &scratch.path().join("two.tar"));
    assert_eq!(
        std::fs::read(scratch.path().join("one.tar")).unwrap(),
        std::fs::read(scratch.path().join("two.tar")).unwrap()
    );
}

#[test]
fn a_profile_without_its_chrome_version_or_past_the_bound_is_not_packed() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    write(&source, "Local State", b"{}");
    let mut out = private_file(&scratch.path().join("a.tar")).unwrap();
    assert!(matches!(pack(&source, &mut out), Err(PackError::Failed(_))));

    write(&source, "Last Version", VERSION.as_bytes());
    File::create(source.join("Default.big"))
        .unwrap()
        .set_len(MAX_BYTES)
        .unwrap();
    let mut out = private_file(&scratch.path().join("b.tar")).unwrap();
    assert_eq!(pack(&source, &mut out), Err(PackError::TooLarge));
}

/// Damaged bytes after the manifest are found before anything is written.
#[test]
fn damaged_or_cut_short_bytes_are_a_digest_mismatch_and_restore_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    profile(&source);
    let at = scratch.path().join("unit.tar");
    packed(&source, &at);
    let good = std::fs::read(&at).unwrap();
    let (_, start) = read_manifest(&mut File::open(&at).unwrap()).unwrap();
    let flipped = {
        let mut bytes = good.clone();
        bytes[start as usize + 700] ^= 1;
        bytes
    };
    let cut = good[..good.len() - 2 * BLOCK].to_vec();
    for (name, bytes) in [("flipped", flipped), ("cut", cut)] {
        let at = scratch.path().join(name);
        std::fs::write(&at, bytes).unwrap();
        let into = scratch.path().join(format!("{name}-into"));
        std::fs::create_dir(&into).unwrap();
        assert_eq!(
            unpack(&mut File::open(&at).unwrap(), &into, HOST),
            Err(UnpackError::DigestMismatch),
            "{name}"
        );
        assert_eq!(std::fs::read_dir(&into).unwrap().count(), 0, "{name}");
    }
}

/// An archive with a true digest, built entry by entry: the structure rules
/// are what refuse it.
struct Crafted {
    payload: Vec<u8>,
    files: u64,
    bytes: u64,
}

impl Crafted {
    fn new() -> Self {
        Self {
            payload: Vec::new(),
            files: 0,
            bytes: 0,
        }
    }
    fn raw(mut self, block: [u8; BLOCK]) -> Self {
        self.payload.extend(block);
        self
    }
    fn directory(mut self, path: &str) -> Self {
        self.payload.extend(header(path, None));
        self
    }
    fn file(mut self, path: &str, data: &[u8]) -> Self {
        self.payload.extend(header(path, Some(data.len() as u64)));
        self.payload.extend(data);
        self.payload.resize(
            self.payload.len() + (padded(data.len() as u64) as usize - data.len()),
            0,
        );
        self.files += 1;
        self.bytes += data.len() as u64;
        self
    }
    fn end(mut self) -> Self {
        self.payload.extend([0; 2 * BLOCK]);
        self
    }
    fn archive(&self, manifest: impl FnOnce(&mut Manifest)) -> Vec<u8> {
        let mut record = Manifest {
            format: FORMAT.into(),
            chrome_version: VERSION.into(),
            driver_version: "0.37.1".into(),
            files: self.files,
            bytes: self.bytes,
            sha256: hex::encode(Sha256::digest(&self.payload)),
        };
        manifest(&mut record);
        let mut json = serde_json::to_vec(&record).unwrap();
        json.resize(BLOCK, b' ');
        let mut archive = header(MANIFEST, Some(BLOCK as u64));
        archive.extend(json);
        archive.extend(&self.payload);
        archive
    }
}

fn restore_crafted(archive: Vec<u8>) -> Result<Manifest, UnpackError> {
    let scratch = tempfile::tempdir().unwrap();
    std::fs::write(scratch.path().join("unit.tar"), archive).unwrap();
    let into = scratch.path().join("into");
    std::fs::create_dir(&into).unwrap();
    let mut file = File::open(scratch.path().join("unit.tar")).unwrap();
    unpack(&mut file, &into, HOST)
}

fn with_kind(path: &str, kind: u8) -> [u8; BLOCK] {
    ustar("", path, kind, 0)
}

#[test]
fn every_structure_rule_refuses_the_whole_unit_with_its_reason() {
    let base = || Crafted::new().directory("profile/");
    let invalid = |reason| Err(UnpackError::Invalid(reason));
    let cases: Vec<(&str, Vec<u8>, Result<Manifest, UnpackError>)> = vec![
        (
            "a symbolic link",
            base()
                .raw(with_kind("profile/link", b'2'))
                .end()
                .archive(|_| {}),
            invalid("an entry is neither a file nor a directory"),
        ),
        (
            "a hard link",
            base()
                .raw(with_kind("profile/link", b'1'))
                .end()
                .archive(|_| {}),
            invalid("an entry is neither a file nor a directory"),
        ),
        (
            "a device",
            base()
                .raw(with_kind("profile/dev", b'3'))
                .end()
                .archive(|_| {}),
            invalid("an entry is neither a file nor a directory"),
        ),
        (
            "a fifo",
            base()
                .raw(with_kind("profile/fifo", b'6'))
                .end()
                .archive(|_| {}),
            invalid("an entry is neither a file nor a directory"),
        ),
        (
            "a global header",
            base()
                .raw(with_kind("profile/g", b'g'))
                .end()
                .archive(|_| {}),
            invalid("an entry is neither a file nor a directory"),
        ),
        (
            "a parent part",
            base().file("profile/../escape", b"x").end().archive(|_| {}),
            invalid("an entry's path is not a plain path"),
        ),
        (
            "an absolute path",
            base().file("/etc/escape", b"x").end().archive(|_| {}),
            invalid("an entry is outside profile/"),
        ),
        (
            "outside profile/",
            base().file("elsewhere/x", b"x").end().archive(|_| {}),
            invalid("an entry is outside profile/"),
        ),
        (
            "an empty part",
            base().file("profile//x", b"x").end().archive(|_| {}),
            invalid("an entry's path is not a plain path"),
        ),
        (
            "unsorted",
            base()
                .file("profile/b", b"x")
                .file("profile/a", b"x")
                .end()
                .archive(|_| {}),
            invalid("the entries are not sorted and unique"),
        ),
        (
            "duplicate",
            base()
                .file("profile/a", b"x")
                .file("profile/a", b"y")
                .end()
                .archive(|_| {}),
            invalid("the entries are not sorted and unique"),
        ),
        (
            "a file and a directory of one name",
            base()
                .file("profile/a", b"x")
                .directory("profile/a/")
                .end()
                .archive(|_| {}),
            invalid("a path appears twice"),
        ),
        (
            "before its directory",
            base().file("profile/a/x", b"x").end().archive(|_| {}),
            invalid("an entry comes before its directory"),
        ),
        (
            "no root",
            Crafted::new().file("profile/a", b"x").end().archive(|_| {}),
            invalid("the first entry after the manifest is not profile/"),
        ),
        (
            "bytes after the end",
            {
                let mut crafted = base().end();
                crafted.payload.extend([0; BLOCK]);
                crafted.archive(|_| {})
            },
            invalid("bytes follow the end-of-archive marker"),
        ),
        (
            "no end marker",
            base().archive(|_| {}),
            invalid("the archive is cut short"),
        ),
        (
            "counts",
            base()
                .file("profile/a", b"x")
                .end()
                .archive(|m| m.bytes = 2),
            invalid("the entries differ from the manifest's counts"),
        ),
        (
            "another format",
            base()
                .end()
                .archive(|m| m.format = "ambit.browser-profile.v2".into()),
            invalid("the manifest is not the format's manifest"),
        ),
        (
            "a newer Chrome",
            base()
                .end()
                .archive(|m| m.chrome_version = "155.0.1.2".into()),
            Err(UnpackError::ChromeNewer {
                unit: 155,
                host: 154,
            }),
        ),
        (
            "a wrong checksum",
            {
                let mut block = ustar("", "profile/a/", b'5', 0);
                block[148] = b'7';
                base().raw(block).end().archive(|_| {})
            },
            invalid("a header checksum is wrong"),
        ),
    ];
    for (name, archive, expected) in cases {
        assert_eq!(restore_crafted(archive), expected, "{name}");
    }
}

#[test]
fn an_older_chrome_and_a_long_path_record_are_restored() {
    let (outer, inner) = (format!("profile/{}/", "y".repeat(200)), "z".repeat(200));
    let crafted = Crafted::new()
        .directory("profile/")
        .directory(&outer)
        .file(&format!("{outer}{inner}"), b"v")
        .end();
    let restored = restore_crafted(crafted.archive(|m| m.chrome_version = "120.0.1.2".into()));
    assert_eq!(restored.map(|m| m.files), Ok(1));
}

#[test]
fn a_unit_past_the_bound_is_refused_before_it_is_read() {
    let scratch = tempfile::tempdir().unwrap();
    let at = scratch.path().join("unit.tar");
    File::create(&at).unwrap().set_len(MAX_BYTES + 1).unwrap();
    assert_eq!(
        unpack(&mut File::open(&at).unwrap(), scratch.path(), HOST),
        Err(UnpackError::TooLarge)
    );
}

#[test]
fn a_chrome_version_is_four_dotted_numbers() {
    assert_eq!(chrome_major("154.0.8037.57"), Some(154));
    for bad in [
        "",
        "154",
        "154.0.8037",
        "154.0.8037.57.1",
        "v154.0.1.2",
        "154.0.1.x",
        "154..1.2",
    ] {
        assert_eq!(chrome_major(bad), None, "{bad}");
    }
}

#[test]
fn a_pax_record_counts_its_own_length() {
    for value in ["a", &"b".repeat(95), &"c".repeat(990)] {
        let record = pax_record("path", value);
        let text = std::str::from_utf8(&record).unwrap();
        assert_eq!(pax_path(text.as_bytes()), Ok(value.to_string()));
    }
}
