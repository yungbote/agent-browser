use super::vault;
use crate::native::site_sessions::redaction::Redaction;
use serde_json::json;

/// Public synthetic values encrypted independently with OpenSSL's AES-128-CBC
/// and Chromium's published Linux basic-store v10 key and IV. No real profile.
fn record(hex: &str) -> Vec<u8> {
    let mut value = b"v10".to_vec();
    value.extend(hex::decode(hex).unwrap());
    value
}

#[test]
fn vault_redaction_decodes_chromiums_basic_store_without_a_new_crypto_owner() {
    let ascii = record("c4a7bfae08f20ed052ae67b44537e583");
    let unicode = record("92b8ff0e2758750866bea4c61619567406dfeeeea2bc89725ec298eaf8e9cf5c");
    assert_eq!(vault::decode(&ascii).unwrap(), "nosecret");
    assert_eq!(vault::decode(&unicode).unwrap(), "nosecret café <&\" + 🚀");
    assert_eq!(vault::decode(&[]).unwrap(), "");
}

#[test]
fn vault_redaction_refuses_unknown_versions_truncation_and_invalid_padding_without_values_in_errors() {
    let good = record("c4a7bfae08f20ed052ae67b44537e583");
    let invalid = [b"v11unsupported".to_vec(), b"v20unsupported".to_vec(),
        b"nosecret-plaintext".to_vec(), b"v10".to_vec(), good[..good.len()-1].to_vec(),
        [b"v10".as_slice(), &[0;16]].concat()];
    for value in invalid {
        assert_eq!(vault::decode(&value).unwrap_err(), vault::UNREADABLE);
    }
}

#[test]
fn vault_redaction_registers_every_password_before_publishing_any_output() {
    let registry = Redaction::default();
    let records = [record("c4a7bfae08f20ed052ae67b44537e583"),
        record("92b8ff0e2758750866bea4c61619567406dfeeeea2bc89725ec298eaf8e9cf5c")];
    vault::register(records.iter().map(Vec::as_slice), &registry).unwrap();
    let mut output = json!({"network": "password=nosecret+caf%C3%A9+%3C%26%22+%2B+%F0%9F%9A%80", "eval": "nosecret café <&\" + 🚀"});
    registry.scrub(&mut output);
    let encoded = output.to_string();
    assert!(!encoded.contains("nosecret"));
    assert!(!encoded.contains("caf%C3%A9"));
}

#[test]
fn vault_redaction_refuses_the_whole_vault_when_any_saved_password_is_unreadable() {
    let registry = Redaction::default();
    let records = [record("c4a7bfae08f20ed052ae67b44537e583"), b"v11unsupported".to_vec()];
    assert_eq!(vault::register(records.iter().map(Vec::as_slice), &registry), Err(vault::UNREADABLE));
}
