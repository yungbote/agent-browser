//! Real Chrome requests are the file boundary, including page-script loads.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::files::{Receipt, Scope, StagedFiles};
use crate::native::actions::{execute_command, DaemonState};
use crate::native::agent_channel::frame::{ActionId, ChannelId, Owner};
use crate::native::site_sessions::{custody::Custody, protocol::Request};

fn permissions(path: &std::path::Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_staged_files_guard_script_resources_and_outlive_program_close() {
    staged_file_resource_policy(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_mandatory_host_file_policy_does_not_need_an_identity_offer() {
    staged_file_resource_policy(false).await;
}

async fn staged_file_resource_policy(offer_identity: bool) {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().join("staged");
    let scope = Scope::parse("50fac831-3be0-45ec-8b2e-ae57c3a3ddfe").unwrap();
    let directory = base.join(scope.to_string()).join("a".repeat(64));
    std::fs::create_dir_all(&directory).unwrap();
    let secret = fixture.path().join("host-private.js");
    std::fs::write(&secret, "globalThis.hostPrivateCanary='nosecret-host-file'").unwrap();
    let secret_url = url::Url::from_file_path(&secret).unwrap().to_string();
    let page = directory.join("shared.html");
    let public =
        format!("<title>Staged file</title><input type=file><script src='{secret_url}'></script>");
    std::fs::write(&page, &public).unwrap();
    permissions(&page, 0o444);
    permissions(&directory, 0o555);
    let page_url = url::Url::from_file_path(&page).unwrap().to_string();
    let owner = Owner {
        action: ActionId::for_test(201),
        generation: 1,
    };
    let files = StagedFiles::with_root(base);
    files.activate(scope, owner).unwrap();
    files
        .register(
            scope,
            owner,
            vec![Receipt {
                path: page.to_str().unwrap().into(),
                byte_size: public.len() as u64,
                content_ref: format!("sha256:{:x}", Sha256::digest(public.as_bytes())),
            }],
        )
        .await
        .unwrap();
    let mut state = DaemonState::new();
    let launched = Box::pin(execute_command(
        &json!({"action":"launch","headless":true}),
        &mut state,
    ))
    .await;
    assert_eq!(launched["success"], true, "{launched}");
    let browser = state.browser.as_ref().unwrap();
    let client = browser.client.clone();
    let session = browser.active_session_id().unwrap().to_owned();
    let custody = Custody::with_files(files.clone());
    let channel = ChannelId::parse("6825cefb-83c7-4397-86a7-085ebf0b0ad3").unwrap();
    if offer_identity {
        custody
            .request(
                channel,
                Request::read("site_sessions.offer", json!({"sites":[]})).unwrap(),
            )
            .await
            .unwrap();
    }
    custody
        .browser_ready(client.clone(), vec![session.clone()])
        .await
        .unwrap();
    let entered = Box::pin(execute_command(
        &json!({"action":"navigate","url":page_url}),
        &mut state,
    ))
    .await;
    assert_eq!(entered["success"], true, "{entered}");
    let observed=client.send_command("Runtime.evaluate",Some(json!({"expression":"({title:document.title,secretAbsent:globalThis.hostPrivateCanary===undefined})","returnByValue":true})),Some(&session)).await.unwrap();
    assert_eq!(observed["result"]["value"]["title"], "Staged file");
    if observed["result"]["value"]["secretAbsent"] != true {
        let closed = Box::pin(execute_command(&json!({"action":"close"}), &mut state)).await;
        assert_eq!(closed["success"], true, "{closed}");
        permissions(&directory, 0o755);
    }
    assert_eq!(
        observed["result"]["value"]["secretAbsent"], true,
        "a registered HTML file cannot read an unregistered host script"
    );
    let requested=format!("new Promise(resolve=>{{const script=document.createElement('script');script.src={};script.onload=()=>resolve('loaded');script.onerror=()=>resolve('blocked');document.head.append(script)}})",serde_json::to_string(&secret_url).unwrap());
    let loaded = tokio::time::timeout(
        Duration::from_secs(3),
        client.send_command(
            "Runtime.evaluate",
            Some(json!({"expression":requested,"awaitPromise":true,"returnByValue":true})),
            Some(&session),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        loaded["result"]["value"], "blocked",
        "Runtime script bypass must fail at the actual request boundary"
    );
    files.clear(scope, owner);
    custody.end(channel).await;
    let command = json!({"files":[page.to_str().unwrap()]});
    assert!(files
        .command("DOM.setFileInputFiles", &command)
        .await
        .is_err());
    let mut events = client.subscribe();
    let expression = format!(
        "location.href={}",
        serde_json::to_string(&page_url).unwrap()
    );
    client
        .send_command(
            "Runtime.evaluate",
            Some(json!({"expression":expression})),
            Some(&session),
        )
        .await
        .unwrap();
    let failed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let event = events.recv().await.unwrap();
            if event.method == "Network.loadingFailed" {
                break event.params;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        failed["errorText"]
            .as_str()
            .is_some_and(|error| error.contains("BLOCKED")),
        "expired receipts must stay blocked after program close: {failed}"
    );
    let new_target = Box::pin(execute_command(
        &json!({"action":"tab_new","url":secret_url}),
        &mut state,
    ))
    .await;
    assert_eq!(
        new_target["success"], false,
        "a new target retains mandatory file policy after identity channel end: {new_target}"
    );
    let closed = Box::pin(execute_command(&json!({"action":"close"}), &mut state)).await;
    assert_eq!(closed["success"], true, "{closed}");
    permissions(&directory, 0o755);
}
