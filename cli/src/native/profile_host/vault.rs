//! A managed Linux basic-store profile and the model-output registry have one
//! credential set. Values are read before Chrome starts, never logged or stored
//! anywhere except the existing in-memory redaction owner.

use aes_gcm::aes::cipher::{Block, BlockDecrypt, KeyInit};
use aes_gcm::aes::Aes128;
use std::path::Path;

use super::sqlite::{self, Column};
use crate::native::site_sessions::redaction::Redaction;

pub(super) const UNREADABLE: &str = "The managed browser vault cannot be read safely.";

// Chromium publishes this fixed Linux basic-store v10 obfuscation key and IV:
// components/os_crypt/sync/os_crypt_linux.cc, kV10Key and kIv. It is not an
// account key or a secret. v11/OS-keyring and newer formats are not this owner.
const V10_KEY: [u8; 16] = [
    0xfd, 0x62, 0x1f, 0xe5, 0xa2, 0xb4, 0x02, 0x53, 0x9d, 0xfa, 0x14, 0x7c, 0xa9, 0x27, 0x27, 0x78,
];

pub(super) fn decode(value: &[u8]) -> Result<String, &'static str> {
    if value.is_empty() {
        return Ok(String::new());
    }
    let ciphertext = value.strip_prefix(b"v10").ok_or(UNREADABLE)?;
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(UNREADABLE);
    }
    let cipher = Aes128::new_from_slice(&V10_KEY).map_err(|_| UNREADABLE)?;
    let mut previous = [b' '; 16];
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for bytes in ciphertext.chunks_exact(16) {
        let mut block = Block::<Aes128>::default();
        block.copy_from_slice(bytes);
        cipher.decrypt_block(&mut block);
        plaintext.extend(block.iter().zip(previous).map(|(byte, prior)| byte ^ prior));
        previous.copy_from_slice(bytes);
    }
    let padding = usize::from(*plaintext.last().ok_or(UNREADABLE)?);
    if padding == 0
        || padding > 16
        || !plaintext[plaintext.len() - padding..]
            .iter()
            .all(|byte| usize::from(*byte) == padding)
    {
        plaintext.fill(0);
        return Err(UNREADABLE);
    }
    plaintext.truncate(plaintext.len() - padding);
    String::from_utf8(plaintext).map_err(|_| UNREADABLE)
}

pub(super) fn register<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
    registry: &Redaction,
) -> Result<(), &'static str> {
    // Admission is all-or-nothing: an unsupported saved value is never skipped.
    let passwords: Vec<_> = values.into_iter().map(decode).collect::<Result<_, _>>()?;
    for password in passwords {
        registry.register_credential(&password);
    }
    Ok(())
}

/// Called only for an owned managed profile before its Chrome process starts.
pub(crate) fn register_profile(profile: &Path, registry: &Redaction) -> Result<(), &'static str> {
    if !std::fs::symlink_metadata(profile)
        .map_err(|_| UNREADABLE)?
        .is_dir()
    {
        return Err(UNREADABLE);
    }
    let mut values = Vec::new();
    for entry in std::fs::read_dir(profile).map_err(|_| UNREADABLE)? {
        let entry = entry.map_err(|_| UNREADABLE)?;
        let kind = entry.file_type().map_err(|_| UNREADABLE)?;
        if kind.is_symlink() {
            // Chrome's process singleton uses these root links, not profiles.
            if matches!(
                entry.file_name().to_str(),
                Some("SingletonLock" | "SingletonSocket" | "SingletonCookie")
            ) {
                continue;
            }
            return Err(UNREADABLE);
        }
        if !kind.is_dir() {
            continue;
        }
        // Chromium's password_manager_constants names both stores; profile
        // directories are immediate children of the owned user-data root.
        for basename in ["Login Data", "Login Data For Account"] {
            read_store(&entry.path().join(basename), &mut values)?;
        }
    }
    register(values.iter().map(Vec::as_slice), registry)
}

fn regular_file(path: &Path) -> Result<bool, &'static str> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(metadata) if metadata.is_file() => Ok(true),
        _ => Err(UNREADABLE),
    }
}

fn read_store(path: &Path, values: &mut Vec<Vec<u8>>) -> Result<(), &'static str> {
    let present = regular_file(path)?;
    let mut has_sidecar = false;
    let basename = path.file_name().ok_or(UNREADABLE)?.to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        has_sidecar |= regular_file(&path.with_file_name(format!("{basename}{suffix}")))?;
    }
    if !present {
        return if has_sidecar { Err(UNREADABLE) } else { Ok(()) };
    }
    let rows = sqlite::rows(path, "SELECT password_value FROM logins").map_err(|_| UNREADABLE)?;
    for row in rows {
        let mut columns = row.into_iter();
        match (columns.next(), columns.next()) {
            (Some(Column::Blob(value)), None) => values.push(value),
            _ => return Err(UNREADABLE),
        }
    }
    Ok(())
}
