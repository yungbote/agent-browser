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
        registry.register(&password);
    }
    Ok(())
}

/// Called only for an owned managed profile before its Chrome process starts.
pub(crate) fn register_profile(profile: &Path, registry: &Redaction) -> Result<(), &'static str> {
    let path = profile.join("Default/Login Data");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        _ => return Err(UNREADABLE),
    }
    let rows = sqlite::rows(&path, "SELECT password_value FROM logins").map_err(|_| UNREADABLE)?;
    let values: Vec<_> = rows
        .iter()
        .map(|row| match row.as_slice() {
            [Column::Blob(value)] => Ok(value.as_slice()),
            _ => Err(UNREADABLE),
        })
        .collect::<Result<_, _>>()?;
    register(values, registry)
}
