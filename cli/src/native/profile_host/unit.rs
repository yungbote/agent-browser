//! The custody unit: one Chrome profile as a POSIX tar (`ambit.browser-profile.v1`,
//! contract `browser-profile-custody.md`). The driver is its only writer, so
//! its reader accepts exactly what the writer makes: ustar headers (a pax
//! `path` record only for a path ustar cannot hold), directories and regular
//! files, every path under `profile/`, sorted and unique, behind a manifest
//! whose digest covers every byte that follows it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub(crate) const FORMAT: &str = "ambit.browser-profile.v1";
/// The most a unit may be: the backend seals it in memory.
pub(crate) const MAX_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MANIFEST: &str = "ambit-profile.json";
const ROOT: &str = "profile/";
const BLOCK: usize = 512;
/// The writer pads its manifest to one block, so the manifest can be written
/// after the payload it digests without moving it.
const MANIFEST_BYTES: usize = BLOCK;
/// What a reader accepts for a manifest or a pax record.
const MAX_RECORD: u64 = 8 * 1024;

/// What Chrome regenerates or what belongs to one machine or one browsing
/// session, relative to the profile (closed list, versioned with the format;
/// anything Chrome adds later is kept). An excluded directory leaves its
/// whole subtree out.
const EXCLUDED: &[&str] = &[
    "Crashpad",
    "Default/Cache",
    "Default/Code Cache",
    "Default/DawnGraphiteCache",
    "Default/DawnWebGPUCache",
    "Default/GPUCache",
    "Default/Service Worker/CacheStorage",
    "Default/Session Storage",
    "Default/Sessions",
    "DevToolsActivePort",
    "GrShaderCache",
    "GraphiteDawnCache",
    "Safe Browsing",
    "ShaderCache",
    "component_crx_cache",
    "extensions_crx_cache",
    "optimization_guide_model_store",
];

fn excluded(relative: &str) -> bool {
    let top = !relative.contains('/');
    EXCLUDED.contains(&relative)
        || (top && (relative.starts_with("Singleton") || relative.starts_with("BrowserMetrics")))
        || relative
            .rsplit('/')
            .next()
            .is_some_and(|name| name.ends_with(".pma"))
}

/// The unit's first entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Manifest {
    pub format: String,
    /// The Chrome that last ran the profile (its `Last Version` file).
    pub chrome_version: String,
    pub driver_version: String,
    /// Regular files, and the sum of their sizes.
    pub files: u64,
    pub bytes: u64,
    /// Every archive byte after this entry, through the end-of-archive marker.
    pub sha256: String,
}

impl Manifest {
    /// The major of `chromeVersion`, when it is a dotted version.
    pub(crate) fn chrome_major(&self) -> Option<u32> {
        chrome_major(&self.chrome_version)
    }
}

/// The major of a dotted Chrome version such as `154.0.8037.57`.
pub(crate) fn chrome_major(version: &str) -> Option<u32> {
    let mut parts = version.split('.');
    let major = parts.next()?;
    let well_formed = version.len() <= 32
        && parts.clone().count() == 3
        && std::iter::once(major).chain(parts).all(|part| {
            !part.is_empty() && part.len() <= 8 && part.bytes().all(|b| b.is_ascii_digit())
        });
    well_formed.then(|| major.parse().ok()).flatten()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PackError {
    TooLarge,
    Failed(String),
}

impl From<io::Error> for PackError {
    fn from(error: io::Error) -> Self {
        Self::Failed(format!(
            "the profile could not be packed ({:?})",
            error.kind()
        ))
    }
}

/// Why a unit was not restored. `Invalid` names the broken rule, never a
/// value from the unit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UnpackError {
    TooLarge,
    Invalid(&'static str),
    DigestMismatch,
    ChromeNewer { unit: u32, host: u32 },
    Failed(String),
}

impl From<io::Error> for UnpackError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Invalid("the archive is cut short")
        } else {
            Self::Failed(format!(
                "the profile could not be written ({:?})",
                error.kind()
            ))
        }
    }
}

struct Entry {
    path: String,
    source: PathBuf,
    /// A regular file's size; `None` for a directory.
    size: Option<u64>,
}

/// Packs the stopped profile at `profile` into `out` (a new, empty file).
/// Entries that are neither directories nor regular files (Chrome's
/// singleton links and socket) are left out with the excluded paths.
pub(crate) fn pack(profile: &Path, out: &mut File) -> Result<Manifest, PackError> {
    let mut chrome_version = String::new();
    let chrome_version = open_unfollowed(&profile.join("Last Version"))
        .and_then(|mut file| file.read_to_string(&mut chrome_version))
        .ok()
        .map(|_| chrome_version.trim().to_owned())
        .filter(|version| chrome_major(version).is_some())
        .ok_or_else(|| PackError::Failed("the profile names no Chrome version".into()))?;
    let mut entries = vec![Entry {
        path: ROOT.into(),
        source: profile.to_owned(),
        size: None,
    }];
    walk(profile, "", &mut entries)?;
    entries.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    let archive_bytes = entries.iter().fold((4 * BLOCK) as u64, |total, entry| {
        total + header(&entry.path, entry.size).len() as u64 + entry.size.map_or(0, padded)
    });
    if archive_bytes > MAX_BYTES {
        return Err(PackError::TooLarge);
    }

    let mut writer = BufWriter::new(&mut *out);
    writer.write_all(&header(MANIFEST, Some(MANIFEST_BYTES as u64)))?;
    writer.write_all(&[b' '; MANIFEST_BYTES])?;
    let mut payload = Digesting::new(writer);
    let (mut files, mut bytes) = (0, 0);
    for entry in &entries {
        payload.write_all(&header(&entry.path, entry.size))?;
        let Some(size) = entry.size else {
            continue;
        };
        let mut source = open_unfollowed(&entry.source)?;
        let copied = io::copy(&mut (&mut source).take(size), &mut payload)?;
        if copied != size || source.read(&mut [0])? != 0 {
            return Err(PackError::Failed(
                "a profile file changed while it was packed".into(),
            ));
        }
        payload.write_all(&vec![0; (padded(size) - size) as usize])?;
        files += 1;
        bytes += size;
    }
    payload.write_all(&[0; 2 * BLOCK])?;
    let (mut writer, sha256) = payload.finish();
    writer.flush()?;
    drop(writer);

    let manifest = Manifest {
        format: FORMAT.into(),
        chrome_version,
        driver_version: env!("CARGO_PKG_VERSION").into(),
        files,
        bytes,
        sha256,
    };
    let mut record = serde_json::to_vec(&manifest).unwrap_or_default();
    if record.is_empty() || record.len() > MANIFEST_BYTES {
        return Err(PackError::Failed(
            "the manifest does not fit its block".into(),
        ));
    }
    record.resize(MANIFEST_BYTES, b' ');
    out.seek(SeekFrom::Start(BLOCK as u64))?;
    out.write_all(&record)?;
    out.sync_all()?;
    Ok(manifest)
}

fn walk(directory: &Path, relative: &str, entries: &mut Vec<Entry>) -> Result<(), PackError> {
    for child in std::fs::read_dir(directory)? {
        let child = child?;
        let name = child
            .file_name()
            .into_string()
            .map_err(|_| PackError::Failed("a profile file name is not UTF-8".into()))?;
        let path = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        if excluded(&path) {
            continue;
        }
        let kind = child.file_type()?;
        if kind.is_dir() {
            entries.push(Entry {
                path: format!("{ROOT}{path}/"),
                source: child.path(),
                size: None,
            });
            walk(&child.path(), &path, entries)?;
        } else if kind.is_file() {
            entries.push(Entry {
                path: format!("{ROOT}{path}"),
                source: child.path(),
                size: Some(child.metadata()?.len()),
            });
        }
    }
    Ok(())
}

fn padded(size: u64) -> u64 {
    size.div_ceil(BLOCK as u64) * BLOCK as u64
}

/// One entry's header blocks: a ustar header, behind a pax `path` record
/// when ustar's name and prefix cannot hold the path.
fn header(path: &str, size: Option<u64>) -> Vec<u8> {
    let kind = if size.is_some() { b'0' } else { b'5' };
    let size = size.unwrap_or(0);
    if let Some((prefix, name)) = split(path) {
        return ustar(prefix, name, kind, size).to_vec();
    }
    let mut record = pax_record("path", path);
    let mut blocks = ustar("", "PaxHeader", b'x', record.len() as u64).to_vec();
    record.resize(padded(record.len() as u64) as usize, 0);
    blocks.extend(record);
    // Readers that know pax take the record; the name only labels the entry.
    let mut start = path.len() - 100;
    while !path.is_char_boundary(start) {
        start += 1;
    }
    blocks.extend(ustar("", &path[start..], kind, size));
    blocks
}

/// `<length> <key>=<value>\n`, the length counting its own digits.
fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = key.len() + value.len() + 3;
    let mut length = body + body.to_string().len();
    if length.to_string().len() != body.to_string().len() {
        length = body + length.to_string().len();
    }
    format!("{length} {key}={value}\n").into_bytes()
}

/// ustar's split of a path into a prefix of at most 155 bytes and a name of
/// at most 100, at a slash.
fn split(path: &str) -> Option<(&str, &str)> {
    if path.len() <= 100 {
        return Some(("", path));
    }
    path.match_indices('/')
        .map(|(index, _)| (&path[..index], &path[index + 1..]))
        .find(|(prefix, name)| prefix.len() <= 155 && !name.is_empty() && name.len() <= 100)
}

fn ustar(prefix: &str, name: &str, kind: u8, size: u64) -> [u8; BLOCK] {
    let mut block = [0u8; BLOCK];
    block[..name.len()].copy_from_slice(name.as_bytes());
    let mode = if kind == b'5' { "0000700" } else { "0000600" };
    block[100..107].copy_from_slice(mode.as_bytes());
    block[108..115].copy_from_slice(b"0000000");
    block[116..123].copy_from_slice(b"0000000");
    block[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
    block[136..147].copy_from_slice(b"00000000000");
    block[156] = kind;
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    block[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|&byte| u32::from(byte)).sum();
    block[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    block
}

struct Digesting<W> {
    inner: W,
    digest: Sha256,
}

impl<W: Write> Digesting<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            digest: Sha256::new(),
        }
    }
    fn finish(self) -> (W, String) {
        (self.inner, hex::encode(self.digest.finalize()))
    }
}

impl<W: Write> Write for Digesting<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads the manifest at the start of `archive` and answers it with the
/// offset of the payload it digests.
pub(crate) fn read_manifest(archive: &mut File) -> Result<(Manifest, u64), UnpackError> {
    archive.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::new(&mut *archive);
    let header =
        Header::read(&mut reader)?.ok_or(UnpackError::Invalid("the archive has no manifest"))?;
    if header.path != MANIFEST || header.kind != Kind::File || header.size > MAX_RECORD {
        return Err(UnpackError::Invalid("the first entry is not the manifest"));
    }
    let record = read_padded(&mut reader, header.size)?;
    let manifest: Manifest = serde_json::from_slice(record.trim_ascii_end())
        .map_err(|_| UnpackError::Invalid("the manifest is not the format's manifest"))?;
    let digest_ok = manifest.sha256.len() == 64
        && manifest
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if manifest.format != FORMAT || !digest_ok || manifest.chrome_major().is_none() {
        return Err(UnpackError::Invalid(
            "the manifest is not the format's manifest",
        ));
    }
    Ok((manifest, BLOCK as u64 + padded(header.size)))
}

/// Restores the unit in `archive` into `into`, an empty private directory:
/// first its digest over everything after the manifest (so damaged bytes
/// write nothing), then every structure rule while it is written.
pub(crate) fn unpack(
    archive: &mut File,
    into: &Path,
    host_major: u32,
) -> Result<Manifest, UnpackError> {
    if archive.metadata()?.len() > MAX_BYTES {
        return Err(UnpackError::TooLarge);
    }
    let (manifest, start) = read_manifest(archive)?;
    let unit = manifest.chrome_major().unwrap_or(u32::MAX);
    if unit > host_major {
        return Err(UnpackError::ChromeNewer {
            unit,
            host: host_major,
        });
    }
    archive.seek(SeekFrom::Start(start))?;
    let mut digest = Sha256::new();
    io::copy(
        &mut BufReader::new(&mut *archive),
        &mut DigestSink(&mut digest),
    )?;
    if hex::encode(digest.finalize()) != manifest.sha256 {
        return Err(UnpackError::DigestMismatch);
    }
    archive.seek(SeekFrom::Start(start))?;
    let mut reader = BufReader::new(&mut *archive);
    let (files, bytes) = restore(&mut reader, into)?;
    if (files, bytes) != (manifest.files, manifest.bytes) {
        return Err(UnpackError::Invalid(
            "the entries differ from the manifest's counts",
        ));
    }
    Ok(manifest)
}

/// Visits every entry of a unit this driver packed, in order: its path, and
/// for a regular file a reader of its bytes.
pub(crate) fn for_each(
    archive: &mut File,
    mut visit: impl FnMut(&str, Option<&mut dyn Read>) -> io::Result<()>,
) -> Result<(), UnpackError> {
    let (_, start) = read_manifest(archive)?;
    archive.seek(SeekFrom::Start(start))?;
    let mut reader = BufReader::new(&mut *archive);
    while let Some(header) = Header::read(&mut reader)? {
        if header.kind == Kind::Directory {
            visit(&header.path, None)?;
            continue;
        }
        let mut content = (&mut reader).take(header.size);
        visit(&header.path, Some(&mut content))?;
        io::copy(&mut content, &mut io::sink())?;
        io::copy(
            &mut (&mut reader).take(padded(header.size) - header.size),
            &mut io::sink(),
        )?;
    }
    Ok(())
}

struct DigestSink<'a>(&'a mut Sha256);

impl Write for DigestSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn restore(reader: &mut impl Read, into: &Path) -> Result<(u64, u64), UnpackError> {
    let mut previous: Option<String> = None;
    let mut seen: HashSet<String> = HashSet::new();
    let (mut files, mut bytes) = (0, 0);
    while let Some(header) = Header::read(reader)? {
        let Header { path, kind, size } = header;
        if previous.is_none() && (path != ROOT || kind != Kind::Directory) {
            return Err(UnpackError::Invalid(
                "the first entry after the manifest is not profile/",
            ));
        }
        let relative = relative(&path, kind)?;
        if previous
            .as_ref()
            .is_some_and(|previous| previous.as_bytes() >= path.as_bytes())
        {
            return Err(UnpackError::Invalid(
                "the entries are not sorted and unique",
            ));
        }
        let name = relative.trim_end_matches('/');
        let parent = name.rsplit_once('/').map_or("", |(parent, _)| parent);
        if !relative.is_empty() && !seen.contains(parent) {
            return Err(UnpackError::Invalid("an entry comes before its directory"));
        }
        if !seen.insert(name.to_owned()) {
            return Err(UnpackError::Invalid("a path appears twice"));
        }
        let target = into.join(name);
        match kind {
            Kind::Directory => {
                if size != 0 {
                    return Err(UnpackError::Invalid("a directory has a size"));
                }
                if !relative.is_empty() {
                    private_directory(&target)?;
                }
            }
            Kind::File => {
                let mut file = private_file(&target)?;
                let copied = io::copy(&mut reader.take(size), &mut file)?;
                if copied != size {
                    return Err(UnpackError::Invalid("the archive ends inside an entry"));
                }
                io::copy(&mut reader.take(padded(size) - size), &mut io::sink())?;
                files += 1;
                bytes += size;
            }
        }
        previous = Some(path);
    }
    if previous.is_none() {
        return Err(UnpackError::Invalid(
            "the first entry after the manifest is not profile/",
        ));
    }
    if reader.read(&mut [0])? != 0 {
        return Err(UnpackError::Invalid(
            "bytes follow the end-of-archive marker",
        ));
    }
    Ok((files, bytes))
}

/// The path inside `profile/` (with a directory's trailing slash), once
/// every part is a plain name.
fn relative(path: &str, kind: Kind) -> Result<&str, UnpackError> {
    let relative = path
        .strip_prefix(ROOT)
        .ok_or(UnpackError::Invalid("an entry is outside profile/"))?;
    let name = match kind {
        Kind::Directory => relative
            .strip_suffix('/')
            .or(relative.is_empty().then_some("")),
        Kind::File => (!relative.ends_with('/')).then_some(relative),
    }
    .ok_or(UnpackError::Invalid("an entry's kind and path disagree"))?;
    let plain = name.is_empty()
        || name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains('\0'));
    if !plain || (kind == Kind::File && name.is_empty()) {
        return Err(UnpackError::Invalid("an entry's path is not a plain path"));
    }
    Ok(relative)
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

/// Opens an existing regular file for reading without following a link.
pub(crate) fn open_unfollowed(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// A new file only this user can read; an existing path or a link is refused.
pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    File,
    Directory,
}

struct Header {
    path: String,
    kind: Kind,
    size: u64,
}

impl Header {
    /// The next entry, its pax `path` record applied; `None` at the
    /// end-of-archive marker (two zero blocks).
    fn read(reader: &mut impl Read) -> Result<Option<Self>, UnpackError> {
        let mut block = [0u8; BLOCK];
        reader.read_exact(&mut block)?;
        if block.iter().all(|&byte| byte == 0) {
            reader.read_exact(&mut block)?;
            return if block.iter().all(|&byte| byte == 0) {
                Ok(None)
            } else {
                Err(UnpackError::Invalid("the end-of-archive marker is broken"))
            };
        }
        let (kind, size) = Self::fields(&block)?;
        if kind != b'x' {
            return Self::entry(&block, kind, size, None).map(Some);
        }
        if size > MAX_RECORD {
            return Err(UnpackError::Invalid("an extended header is too long"));
        }
        let path = pax_path(&read_padded(reader, size)?)?;
        reader.read_exact(&mut block)?;
        let (kind, size) = Self::fields(&block)?;
        Self::entry(&block, kind, size, Some(path)).map(Some)
    }

    fn fields(block: &[u8; BLOCK]) -> Result<(u8, u64), UnpackError> {
        let stored = octal(&block[148..156]);
        let mut copy = *block;
        copy[148..156].fill(b' ');
        let sum: u64 = copy.iter().map(|&byte| u64::from(byte)).sum();
        if stored != Some(sum) {
            return Err(UnpackError::Invalid("a header checksum is wrong"));
        }
        if &block[257..263] != b"ustar\0" || &block[263..265] != b"00" {
            return Err(UnpackError::Invalid("a header is not a ustar header"));
        }
        let size =
            octal(&block[124..136]).ok_or(UnpackError::Invalid("a header's size is not octal"))?;
        Ok((block[156], size))
    }

    fn entry(
        block: &[u8; BLOCK],
        kind: u8,
        size: u64,
        pax: Option<String>,
    ) -> Result<Self, UnpackError> {
        let kind = match kind {
            b'0' | 0 => Kind::File,
            b'5' => Kind::Directory,
            _ => {
                return Err(UnpackError::Invalid(
                    "an entry is neither a file nor a directory",
                ))
            }
        };
        let path = match pax {
            Some(path) => path,
            None => {
                let name = text(&block[..100])?;
                let prefix = text(&block[345..500])?;
                if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                }
            }
        };
        Ok(Self { path, kind, size })
    }
}

fn read_padded(reader: &mut impl Read, size: u64) -> Result<Vec<u8>, UnpackError> {
    let mut data = vec![0; padded(size) as usize];
    reader.read_exact(&mut data)?;
    data.truncate(size as usize);
    Ok(data)
}

/// A pax extended header that holds exactly one `path` record.
fn pax_path(data: &[u8]) -> Result<String, UnpackError> {
    const INVALID: UnpackError = UnpackError::Invalid("an extended header is not one path record");
    let text = std::str::from_utf8(data).map_err(|_| INVALID)?;
    let (length, rest) = text.split_once(' ').ok_or(INVALID)?;
    let path = rest
        .strip_prefix("path=")
        .and_then(|rest| rest.strip_suffix('\n'))
        .filter(|path| !path.is_empty() && !path.contains('\n'))
        .ok_or(INVALID)?;
    (length.parse::<usize>().ok() == Some(text.len()))
        .then(|| path.to_owned())
        .ok_or(INVALID)
}

/// A NUL-terminated header field as UTF-8.
fn text(field: &[u8]) -> Result<&str, UnpackError> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    std::str::from_utf8(&field[..end])
        .map_err(|_| UnpackError::Invalid("a header's path is not UTF-8"))
}

/// An octal header number: digits, then NUL or space padding.
fn octal(field: &[u8]) -> Option<u64> {
    let end = field
        .iter()
        .position(|&byte| byte == 0 || byte == b' ')
        .unwrap_or(field.len());
    let (digits, padding) = field.split_at(end);
    if digits.is_empty() || !padding.iter().all(|&byte| byte == 0 || byte == b' ') {
        return None;
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| u64::from_str_radix(digits, 8).ok())
}

#[cfg(test)]
#[path = "unit_tests.rs"]
mod tests;
