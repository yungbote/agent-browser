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
    assert_eq!(
        vault::decode(&unicode).unwrap(),
        "nosecret café <&\" + \u{1f680}"
    );
    assert_eq!(vault::decode(&[]).unwrap(), "");
}

#[test]
fn vault_redaction_refuses_unknown_versions_truncation_and_invalid_padding_without_values_in_errors(
) {
    let good = record("c4a7bfae08f20ed052ae67b44537e583");
    let invalid = [
        b"v11unsupported".to_vec(),
        b"v20unsupported".to_vec(),
        b"nosecret-plaintext".to_vec(),
        b"v10".to_vec(),
        good[..good.len() - 1].to_vec(),
        [b"v10".as_slice(), &[0; 16]].concat(),
        record("6d73278a186a1c37ba54197f5e46b869"),
    ];
    for value in invalid {
        assert_eq!(vault::decode(&value).unwrap_err(), vault::UNREADABLE);
    }
}

#[test]
fn vault_redaction_registers_every_password_before_publishing_any_output() {
    let registry = Redaction::default();
    let records = [
        record("c4a7bfae08f20ed052ae67b44537e583"),
        record("92b8ff0e2758750866bea4c61619567406dfeeeea2bc89725ec298eaf8e9cf5c"),
    ];
    vault::register(records.iter().map(Vec::as_slice), &registry).unwrap();
    let mut output = json!({"network": "password=nosecret+caf%C3%A9+%3C%26%22+%2B+%F0%9F%9A%80", "eval": "nosecret café <&\" + \u{1f680}"});
    registry.scrub(&mut output);
    let encoded = output.to_string();
    assert!(!encoded.contains("nosecret"));
    assert!(!encoded.contains("caf%C3%A9"));
}

#[test]
fn vault_redaction_refuses_the_whole_vault_when_any_saved_password_is_unreadable() {
    let registry = Redaction::default();
    let records = [
        record("c4a7bfae08f20ed052ae67b44537e583"),
        b"v11unsupported".to_vec(),
    ];
    assert_eq!(
        vault::register(records.iter().map(Vec::as_slice), &registry),
        Err(vault::UNREADABLE)
    );
    let mut unadmitted = json!("nosecret");
    registry.scrub(&mut unadmitted);
    assert_eq!(unadmitted, "nosecret", "a partial vault was not admitted");
}

#[test]
fn vault_redaction_reads_committed_wal_blobs_without_changing_the_database() {
    let profile = tempfile::tempdir().unwrap();
    let store = profile.path().join("Default/Login Data");
    std::fs::create_dir(store.parent().unwrap()).unwrap();
    let database = include_bytes!("../test_fixtures/profile-logins.sqlite");
    std::fs::write(&store, database).unwrap();
    std::fs::write(
        store.with_file_name("Login Data-wal"),
        include_bytes!("../test_fixtures/profile-logins.sqlite-wal"),
    )
    .unwrap();
    let registry = Redaction::default();
    vault::register_profile(profile.path(), &registry).unwrap();
    let mut values = json!(["nosecret", "nosecret café <&\" + \u{1f680}"]);
    registry.scrub(&mut values);
    assert_eq!(
        values,
        json!(["[redacted credential]", "[redacted credential]"])
    );
    assert_eq!(std::fs::read(&store).unwrap(), database);
}

#[test]
fn vault_redaction_refuses_a_bad_database_or_symlink_and_accepts_an_empty_new_profile() {
    let profile = tempfile::tempdir().unwrap();
    let registry = Redaction::default();
    vault::register_profile(profile.path(), &registry).unwrap();
    let store = profile.path().join("Default/Login Data");
    std::fs::create_dir(store.parent().unwrap()).unwrap();
    std::fs::write(&store, b"nosecret invalid database").unwrap();
    assert_eq!(
        vault::register_profile(profile.path(), &registry),
        Err(vault::UNREADABLE)
    );
    std::fs::remove_file(&store).unwrap();
    std::fs::create_dir(&store).unwrap();
    assert_eq!(
        vault::register_profile(profile.path(), &registry),
        Err(vault::UNREADABLE)
    );
    std::fs::remove_dir(&store).unwrap();
    #[cfg(unix)]
    {
        let elsewhere = profile.path().join("elsewhere");
        std::fs::write(
            &elsewhere,
            include_bytes!("../test_fixtures/profile-logins.sqlite"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&elsewhere, &store).unwrap();
        assert_eq!(
            vault::register_profile(profile.path(), &registry),
            Err(vault::UNREADABLE)
        );
    }
}

/// Replaces the public one-block canary in the independent SQLite fixture.
/// The replacement ciphertexts below were produced by OpenSSL, not the decoder.
fn write_store(path: &std::path::Path, encrypted: &[u8]) {
    let mut database = include_bytes!("../test_fixtures/profile-logins.sqlite").to_vec();
    let original = record("c4a7bfae08f20ed052ae67b44537e583");
    assert_eq!(encrypted.len(), original.len());
    let at = database
        .windows(original.len())
        .position(|bytes| bytes == original)
        .unwrap();
    database[at..at + original.len()].copy_from_slice(encrypted);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, database).unwrap();
}

#[test]
fn short_known_credential_in_a_saved_vault_masks_eval_and_network() {
    let root = tempfile::tempdir().unwrap();
    let encrypted = record("eefd005aa60d1909b322aed229438a05");
    assert_eq!(
        vault::decode(&encrypted).unwrap(),
        "q",
        "public OpenSSL vector"
    );
    write_store(&root.path().join("Default/Login Data"), &encrypted);
    let registry = Redaction::default();
    vault::register_profile(root.path(), &registry).unwrap();
    let mut eval = json!({"success":true,"data":{"result":"prefix q suffix"}});
    let mut network = json!({"success":true,"data":{"requests":[{"url":"https://example.test/?password=q&next=1"}]}});
    registry.scrub_response("eval", &mut eval);
    registry.scrub_response("network_requests", &mut network);
    let proof = json!({
        "eval":eval["data"]["result"] == "prefix [redacted credential] suffix",
        "network":network["data"]["requests"][0]["url"] == "https://example.test/?password=[redacted credential]&next=1"
    });
    assert_eq!(proof, json!({"eval":true,"network":true}));
}

#[test]
fn vault_redaction_admits_profile_and_account_stores_in_every_owned_profile() {
    let root = tempfile::tempdir().unwrap();
    for (path, ciphertext, plaintext) in [
        (
            "Default/Login Data",
            "c4a7bfae08f20ed052ae67b44537e583",
            "nosecret",
        ),
        (
            "Default/Login Data For Account",
            "3e20baf9ba1ce721ce03a1383dc8082c",
            "nosecret-acc",
        ),
        (
            "Profile 1/Login Data",
            "f6e214542bb2b0881cfbf2c26d49ddf1",
            "nosecret-prof",
        ),
        (
            "Personal vault/Login Data For Account",
            "8fff212803b0c2173389025e08a8563a",
            "nosecret-other",
        ),
    ] {
        let encrypted = record(ciphertext);
        assert_eq!(vault::decode(&encrypted).unwrap(), plaintext);
        write_store(&root.path().join(path), &encrypted);
    }
    let registry = Redaction::default();
    vault::register_profile(root.path(), &registry).unwrap();
    let mut output = json!([
        "nosecret",
        "nosecret-acc",
        "nosecret-prof",
        "nosecret-other"
    ]);
    registry.scrub(&mut output);
    assert_eq!(output, json!(vec!["[redacted credential]"; 4]));
}

#[test]
fn vault_redaction_combines_committed_account_wal_with_other_profiles() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("Profile 7/Login Data For Account");
    write_store(&store, &record("c4a7bfae08f20ed052ae67b44537e583"));
    std::fs::write(
        store.with_file_name("Login Data For Account-wal"),
        include_bytes!("../test_fixtures/profile-logins.sqlite-wal"),
    )
    .unwrap();
    let registry = Redaction::default();
    vault::register_profile(root.path(), &registry).unwrap();
    let mut output = json!(["nosecret", "nosecret café <&\" + \u{1f680}"]);
    registry.scrub(&mut output);
    assert_eq!(
        output,
        json!(["[redacted credential]", "[redacted credential]"])
    );
}

#[test]
fn vault_redaction_refuses_all_profiles_atomically_when_one_store_is_bad() {
    for invalid_record in [true, false] {
        let root = tempfile::tempdir().unwrap();
        write_store(
            &root.path().join("Default/Login Data"),
            &record("c4a7bfae08f20ed052ae67b44537e583"),
        );
        let bad = root.path().join("Profile 9/Login Data For Account");
        let mut encrypted = record("3e20baf9ba1ce721ce03a1383dc8082c");
        encrypted[2] = b'1';
        write_store(&bad, &encrypted);
        if !invalid_record {
            std::fs::write(&bad, b"nosecret corrupt account database").unwrap();
        }
        let registry = Redaction::default();
        registry.register("nosecret-existing");
        assert_eq!(
            vault::register_profile(root.path(), &registry),
            Err(vault::UNREADABLE)
        );
        let mut unchanged = json!(["nosecret", "nosecret-acc", "nosecret-existing"]);
        registry.scrub(&mut unchanged);
        assert_eq!(
            unchanged,
            json!(["nosecret", "nosecret-acc", "[redacted credential]"])
        );
    }
}

#[cfg(unix)]
#[test]
fn vault_redaction_refuses_profile_store_and_sidecar_path_indirection() {
    use std::os::unix::fs::symlink;
    let elsewhere = tempfile::tempdir().unwrap();
    write_store(
        &elsewhere.path().join("Login Data"),
        &record("c4a7bfae08f20ed052ae67b44537e583"),
    );
    let parent = tempfile::tempdir().unwrap();
    symlink(elsewhere.path(), parent.path().join("linked-root")).unwrap();
    assert_eq!(
        vault::register_profile(&parent.path().join("linked-root"), &Redaction::default()),
        Err(vault::UNREADABLE)
    );
    let root = tempfile::tempdir().unwrap();
    symlink(elsewhere.path(), root.path().join("Profile 2")).unwrap();
    assert_eq!(
        vault::register_profile(root.path(), &Redaction::default()),
        Err(vault::UNREADABLE)
    );
    for basename in ["Login Data", "Login Data For Account"] {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let root = tempfile::tempdir().unwrap();
            let store = root.path().join("Default").join(basename);
            write_store(&store, &record("c4a7bfae08f20ed052ae67b44537e583"));
            let linked = store.with_file_name(format!("{basename}{suffix}"));
            if suffix.is_empty() {
                std::fs::remove_file(&linked).unwrap();
            }
            symlink(elsewhere.path().join("Login Data"), &linked).unwrap();
            assert_eq!(
                vault::register_profile(root.path(), &Redaction::default()),
                Err(vault::UNREADABLE),
                "unsafe {basename}{suffix}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn vault_redaction_preserves_chromes_runtime_singleton_links_and_unrelated_files() {
    let root = tempfile::tempdir().unwrap();
    for name in ["SingletonLock", "SingletonSocket", "SingletonCookie"] {
        std::os::unix::fs::symlink("absent-runtime-target", root.path().join(name)).unwrap();
    }
    std::fs::write(root.path().join("Local State"), b"{}").unwrap();
    std::fs::write(root.path().join("Last Version"), b"155.0.8059.84").unwrap();
    std::fs::create_dir(root.path().join("ShaderCache")).unwrap();
    write_store(
        &root.path().join("Default/Login Data"),
        &record("c4a7bfae08f20ed052ae67b44537e583"),
    );
    vault::register_profile(root.path(), &Redaction::default()).unwrap();
}
