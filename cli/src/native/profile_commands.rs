//! The daemon's profile commands on a browser host (`profile import`,
//! `profile export`, `profile forget`; contract `browser-profile-custody.md`)
//! and the two places the browser's own lifecycle meets the managed profile:
//! its launch uses it, and every graceful stop packs it. Commands run under
//! command custody, so none interleaves with an agent command or a pack.

use super::{close_current_browser, session_log, DaemonState};
use crate::native::cdp::chrome::{RetainedChromeProfile, Stop};
use crate::native::profile_host::{self, ProfileHost, Refusal};
use crate::native::stream::ClosedReason;
use serde_json::{json, Value};
use std::path::PathBuf;

pub(super) const ACTIONS: [&str; 3] = ["profile_import", "profile_export", "profile_forget"];

/// Runs one profile command; a refusal is its coded message.
pub(super) async fn run(cmd: &Value, state: &mut DaemonState) -> Result<Value, String> {
    let answer = match cmd["action"].as_str() {
        Some("profile_import") => import(cmd, state).await,
        Some("profile_export") => export(cmd, state).await,
        _ => ProfileHost::of_this_host().and(Err(Refusal::ForgetUnsupported)),
    };
    answer.map_err(|refusal| refusal.message())
}

async fn import(cmd: &Value, state: &mut DaemonState) -> Result<Value, Refusal> {
    let host = ProfileHost::of_this_host()?;
    // Taken (and removed) first, so the archive outlives no outcome.
    let archive = match cmd["archive"].as_str() {
        Some(path) => Some(profile_host::take_archive(&PathBuf::from(path))?),
        None if cmd["fresh"] == true => None,
        None => return Err(Refusal::ArchiveUnavailable),
    };
    if cmd["forgetSites"]
        .as_array()
        .is_some_and(|sites| !sites.is_empty())
    {
        return Err(Refusal::ForgetUnsupported);
    }
    if state.browser.is_some() || state.sign_in.is_some() {
        return Err(Refusal::BrowserRunning);
    }
    let executable = std::env::var_os("AGENT_BROWSER_EXECUTABLE_PATH")
        .map(PathBuf::from)
        .or_else(crate::native::cdp::chrome::find_chrome);
    tokio::task::spawn_blocking(move || {
        host.install(archive, || {
            profile_host::chrome_major(&executable.ok_or(Refusal::ChromeUnavailable)?)
        })
    })
    .await
    .map_err(|_| Refusal::Failed("the install was interrupted".into()))??;
    // What the daemon kept of the previous profile (its site custody and a
    // person's restart) describes a profile that is gone.
    state.retained_profile = None;
    state.restart_from = None;
    Ok(json!({ "installed": true }))
}

async fn export(cmd: &Value, state: &mut DaemonState) -> Result<Value, Refusal> {
    let host = ProfileHost::of_this_host()?;
    let target = PathBuf::from(cmd["archive"].as_str().ok_or(Refusal::ArchiveUnavailable)?);
    if cmd["stop"] == true {
        if state.sign_in.is_some() {
            return Err(Refusal::Busy);
        }
        if close_current_browser(state, ClosedReason::Closed).await == Some(Stop::Forced) {
            return Err(Refusal::StopForced);
        }
        // A Chrome this daemon does not run (another daemon's) still holds
        // the profile: the stop left it running, so no checkpoint of it exists.
        if host.held_by_chrome() {
            return Err(Refusal::BrowserRunning);
        }
    }
    let answer = tokio::task::spawn_blocking(move || host.export(&target))
        .await
        .map_err(|_| Refusal::Failed("the export was interrupted".into()))??;
    Ok(answer.unwrap_or_else(|| json!({ "none": true })))
}

/// The managed profile for a browser host's launch, once one is installed,
/// and whether that launch restores its last session: an installed unit
/// carries no session, so the first launch restores only what Chrome keeps
/// beside it, the session cookies, and no tab returns.
pub(super) fn managed_profile(
    values: crate::native::site_sessions::redaction::Redaction,
) -> Option<(RetainedChromeProfile, bool)> {
    let host = ProfileHost::of_this_host().ok()?;
    if !host.installed() {
        return None;
    }
    let profile = host.profile();
    let restore = !profile.join("Default").join("Sessions").exists();
    Some((RetainedChromeProfile::kept(profile, values), restore))
}

/// After a graceful stop of the view's browser: packs the managed profile
/// while no Chrome runs on it, before any relaunch. A failure keeps the
/// previous unit (or, past the bound, none) and is written to the session log.
pub(super) async fn after_graceful_stop(session_id: &str) {
    let Ok(host) = ProfileHost::of_this_host() else {
        return;
    };
    let packed = tokio::task::spawn_blocking(move || host.pack())
        .await
        .unwrap_or_else(|_| Err("the pack was interrupted".into()));
    if let Err(reason) = packed {
        session_log(
            session_id,
            &format!("the browser profile was not packed: {reason}"),
        );
    }
}
