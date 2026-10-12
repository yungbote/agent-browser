//! Reconcile native window visibility with the browser's CDP page owner.

use super::tabs::{observe_page, TITLE_EXPRESSION};
use super::BrowserManager;
use crate::native::cdp::client::CdpClient;
use crate::native::display::{window_pixels, DisplayInfo, Surface};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;

pub(crate) const ACTIVE_PAGE_AMBIGUOUS: &str = "browser_active_page_ambiguous";

/// The page the window shows, from the pages' own observations. `leaving`
/// is the active page when it is between documents (`documents`): it was not
/// asked, since it answers nothing until its navigation commits.
fn visible_page(
    observations: &[(usize, Result<Value, String>)],
    total: usize,
    leaving: Option<usize>,
) -> Option<usize> {
    let mut visible = Vec::new();
    let mut focused = Vec::new();
    let answered = observations.iter().all(|(_, page)| page.is_ok());
    let complete = answered && observations.len() == total;
    let complete_but_leaving = answered && leaving.is_some() && observations.len() + 1 == total;
    for (index, page) in observations {
        if let Ok(page) = page {
            if page["visible"] == true {
                visible.push(*index);
                if page["focused"] == true {
                    focused.push(*index);
                }
            }
        }
    }
    // Native focus identifies one page even when an unrelated background
    // renderer is suspended. Visibility alone needs a complete observation.
    match focused.as_slice() {
        [one] => Some(*one),
        [] if complete && visible.len() == 1 => Some(visible[0]),
        // A navigation keeps its tab where it was: the active page between
        // documents stays while every other page answered that it is hidden.
        [] if complete_but_leaving && visible.is_empty() => leaving,
        _ => None,
    }
}

/// What the visibility observation reads of a page: whether it is visible and
/// focused, its title, and the geometry a window layout waits for.
fn visibility_expression() -> String {
    format!("({{visible:document.visibilityState==='visible',focused:document.hasFocus(),title:{TITLE_EXPRESSION},innerWidth,innerHeight,dpr:devicePixelRatio,screenWidth:screen.width,screenHeight:screen.height}})")
}

/// A visibility observation, admitted only when it tells whether its page is
/// visible and focused.
fn visibility(page: Value) -> Result<Value, String> {
    if page["visible"].is_boolean() && page["focused"].is_boolean() {
        Ok(page)
    } else {
        Err("Page visibility is unavailable".into())
    }
}

async fn page_geometry(client: &CdpClient, session: &str) -> Result<Value, String> {
    observe_page(client, session, &visibility_expression())
        .await
        .and_then(visibility)
}

/// The content size in device pixels, and the page's pixel ratio, of a page
/// that reports itself visible on a `width` × `height` CSS pixel screen: the
/// size its paint must have once it is laid out. Page zoom changes CSS
/// dimensions and the page's pixel ratio, independently of the native UI's
/// raster scale.
fn laid_out_size(geometry: &Value, width: u32, height: u32) -> Option<(f64, f64, f64)> {
    if geometry["visible"] != true
        || geometry["screenWidth"].as_u64() != Some(u64::from(width))
        || geometry["screenHeight"].as_u64() != Some(u64::from(height))
    {
        return None;
    }
    let positive = |key: &str| {
        geometry[key]
            .as_f64()
            .filter(|value| value.is_finite() && *value > 0.0)
    };
    let page_dpr = positive("dpr")?;
    Some((
        positive("innerWidth")? * page_dpr,
        positive("innerHeight")? * page_dpr,
        page_dpr,
    ))
}

impl BrowserManager {
    pub(crate) async fn window_info(&self) -> Result<DisplayInfo, String> {
        self.display_client()
            .ok_or("The browser has no owned window display")?
            .info()
            .await
            .map_err(|error| error.to_string())
    }

    /// A native tab click does not run `tab_switch`. Observe the existing
    /// targets without activating any of them, then commit only an unambiguous
    /// visible/focused page. Browser window IDs and X11 XIDs are never equated.
    pub(crate) async fn synchronize_visible_page(&mut self) -> Result<bool, &'static str> {
        if self.display_client().is_none() {
            return Ok(false);
        }
        let selected = self.observed_visible_page().await?;
        if self.pin_tab && self.bound_target_id.as_deref() != Some(&self.pages[selected].target_id)
        {
            return Err(ACTIVE_PAGE_AMBIGUOUS);
        }
        let changed = self.active_page_index != selected;
        if changed {
            self.enable_domains(&self.pages[selected].session_id)
                .await
                .map_err(|_| ACTIVE_PAGE_AMBIGUOUS)?;
        }
        self.active_page_index = selected;
        self.bind_active_target();
        Ok(changed)
    }

    /// An explicit native switch may observe its intermediate tabs without
    /// rebinding a pinned session to them. The same observation serves normal
    /// custody reconciliation; only its caller decides whether to bind.
    pub(super) async fn observed_visible_page(&mut self) -> Result<usize, &'static str> {
        let info = self
            .window_info()
            .await
            .map_err(|_| ACTIVE_PAGE_AMBIGUOUS)?;
        if info.active_window().is_none() {
            return Err(ACTIVE_PAGE_AMBIGUOUS);
        }
        self.shown_page().await.ok_or(ACTIVE_PAGE_AMBIGUOUS)
    }

    /// The page the window shows, from the pages' own observations. The page
    /// commands act on is waited for like every page read: the bound leaves
    /// it unobserved only when it is between documents (it is not asked) or
    /// once another page answered that it has the window's focus (a person
    /// chose that tab).
    async fn shown_page(&mut self) -> Option<usize> {
        let active = self.active_page_index;
        let leaving = self.active_page_between_documents().then_some(active);
        let observations: Vec<_> = self
            .observe_pages(&visibility_expression(), None, |observed| {
                leaving.is_some()
                    || observed.iter().any(|(index, page)| {
                        *index == active || page.as_ref().is_ok_and(|page| page["focused"] == true)
                    })
            })
            .await
            .into_iter()
            .map(|(index, page)| (index, page.and_then(visibility)))
            .collect();
        // The observation reads each page's title too, so the roster of an
        // ambiguous-page refusal lists the current ones.
        self.record_titles(&observations);
        visible_page(&observations, self.pages.len(), leaving)
    }

    /// Lays the window out at `width` × `height` CSS pixels, exactly, and
    /// proves the page follows it before returning: the agent's own layouts
    /// (launch, sign-in, `set viewport`). A viewer's layouts run outside
    /// command custody (`stream::layout`) and are proven at the agent's next
    /// command instead.
    pub(crate) async fn resize_window(
        &mut self,
        width: u32,
        height: u32,
        window_id: u32,
        page_blocked: bool,
        events: tokio::sync::broadcast::Receiver<crate::native::cdp::types::CdpEvent>,
    ) -> Result<(Surface, bool), String> {
        let (display_width, display_height) = window_pixels(width, height)?;
        let display = self
            .display_client()
            .ok_or("The browser has no owned window display")?;
        {
            let layout = display.layout().await;
            self.client.rotate_all_page_generations();
            display
                .resize(
                    &layout,
                    display_width,
                    display_height,
                    Some(window_id),
                    false,
                )
                .await
                .map_err(|error| error.to_string())?;
        }
        let page_blocked = self.prove_window_layout(page_blocked, events).await?;
        Ok((display.surface(), page_blocked))
    }

    /// Proves the pages follow the window's newest layout: page metrics at
    /// the window's size, then one compositor readback per visible page.
    /// Returns whether a JavaScript dialog kept the proof from the page.
    /// The proof is recorded on the display for that layout epoch, so it
    /// runs once, and agent pointer input is sent only under a proven
    /// layout (`DisplayClient::layout_proven`).
    pub(crate) async fn prove_window_layout(
        &mut self,
        page_blocked: bool,
        mut events: tokio::sync::broadcast::Receiver<crate::native::cdp::types::CdpEvent>,
    ) -> Result<bool, String> {
        let display = self
            .display_client()
            .ok_or("The browser has no owned window display")?;
        // No layout lands while its proof runs, which it would never pass:
        // a person's drag waits for this one proof, as for one agent input.
        let _atomic = display.atomic_input().await;
        let epoch = display.layout_epoch();
        let (window_width, window_height) = display.window();
        let (width, height) = (
            window_width / crate::native::display::DEVICE_SCALE_FACTOR,
            window_height / crate::native::display::DEVICE_SCALE_FACTOR,
        );
        if page_blocked {
            // Chromium's native modal is the visible surface. Its renderer
            // cannot answer metrics or screenshots until the user resolves
            // it. The daemon keeps page feedback unavailable and retains any
            // emulation; the proof runs again once the dialog is gone.
            display.record_proof(epoch, true);
            return Ok(true);
        }

        // XConfigureWindow acknowledges native geometry before Chromium has
        // necessarily reflowed. Require its visible page metrics to agree
        // before publishing the applied surface or a host observation.
        let paint = async {
            // Each page clears any earlier page emulation, which must not
            // keep this layout at an unrelated fixed width, then reports its
            // geometry until it is visible at the new size. The first page to
            // report that is the one the window paints. A page whose renderer
            // does not answer (busy loading, suspended, discarded) is not
            // painted: it neither holds the layout nor fails it. A newly
            // opened modal can block this command too, so it shares the same
            // bounded observation phase.
            let client = &self.client;
            let mut reports: FuturesUnordered<_> = self
                .pages
                .iter()
                .map(|page| async move {
                    let session = page.session_id.as_str();
                    let _ = client
                        .send_command_no_params(
                            "Emulation.clearDeviceMetricsOverride",
                            Some(session),
                        )
                        .await;
                    loop {
                        if let Ok(geometry) = page_geometry(client, session).await {
                            if let Some(size) = laid_out_size(&geometry, width, height) {
                                return (session, size);
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(16)).await;
                    }
                })
                .collect();
            let (session, (expected_width, expected_height, page_dpr)) = reports
                .next()
                .await
                .ok_or("The browser window has no page to lay out")?;
            // Native XSync acknowledges the top-level window. This existing
            // CDP compositor readback additionally commits its visible page
            // before the first full-window capture. It is performed once per
            // layout, never per video frame.
            let painted = client
                .send_command(
                    "Page.captureScreenshot",
                    Some(json!({
                        "format": "jpeg", "quality": 1, "fromSurface": true,
                        "captureBeyondViewport": false,
                    })),
                    Some(session),
                )
                .await?;
            let data = painted["data"]
                .as_str()
                .filter(|data| data.len() <= 32 * 1024 * 1024)
                .ok_or("The browser page paint could not be observed")?;
            let bytes = STANDARD
                .decode(data)
                .map_err(|_| "The browser page paint was invalid")?;
            let dimensions = image::ImageReader::new(std::io::Cursor::new(bytes))
                .with_guessed_format()
                .map_err(|_| "The browser page paint format was invalid")?
                .into_dimensions()
                .map_err(|_| "The browser page paint dimensions were invalid")?;
            if (f64::from(dimensions.0) - expected_width).abs() > page_dpr
                || (f64::from(dimensions.1) - expected_height).abs() > page_dpr
            {
                return Err("The browser compositor has not applied its new viewport".into());
            }
            Ok::<(), String>(())
        };
        let modal = async {
            loop {
                match events.recv().await {
                    Ok(event) if event.method == "Page.javascriptDialogOpening" => {
                        return Ok::<(), String>(())
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return Err("Browser observation ended during window layout".into())
                    }
                    _ => {}
                }
            }
        };
        // The receiver was armed before draining the daemon's existing event
        // owner. A dialog that opens during resize is therefore observed too.
        let page_blocked = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = paint => result.map(|_| false),
                result = modal => result.map(|_| true),
            }
        })
        .await
        .map_err(|_| "The browser has not acknowledged the new page layout")??;
        display.record_proof(epoch, page_blocked);
        Ok(page_blocked)
    }

    /// Whether the newest layout still needs its page proof: it was never
    /// proven, or a dialog that blocked its proof has since been resolved.
    pub(crate) fn layout_unproven(&self, page_blocked: bool) -> bool {
        let Some(display) = self.display_client() else {
            return false;
        };
        match display.proof() {
            Some((epoch, false)) => epoch != display.layout_epoch(),
            Some((epoch, true)) => epoch != display.layout_epoch() || !page_blocked,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tabs::OBSERVATION_BOUND;
    use super::*;

    fn page(visible: bool, focused: bool) -> Result<Value, String> {
        Ok(json!({"visible": visible, "focused": focused}))
    }

    #[test]
    fn active_page_requires_observed_visibility_or_native_focus() {
        assert_eq!(
            visible_page(&[(0, page(false, false)), (1, page(true, false))], 2, None),
            Some(1)
        );
        assert_eq!(
            visible_page(
                &[(0, Err("suspended".into())), (1, page(true, true))],
                2,
                None
            ),
            Some(1)
        );
        assert_eq!(visible_page(&[(1, page(true, true))], 2, None), Some(1));
        assert_eq!(visible_page(&[(1, page(true, false))], 2, None), None);
        assert_eq!(
            visible_page(&[(0, page(true, true)), (1, page(true, true))], 2, None),
            None
        );
        assert_eq!(
            visible_page(&[(0, page(true, false)), (1, page(true, false))], 2, None),
            None
        );
        assert_eq!(visible_page(&[], 0, None), None);
    }

    /// Observes three tabs through a fake browser: `session-1`, the page
    /// commands act on, answers `active` after `delay`, or never when
    /// `active` is `None`; `session-2`, a background renderer, never answers;
    /// `session-3` answers `other` at once. Returns the page the window
    /// shows and how long deciding it took.
    async fn observe_three(
        active: Option<Value>,
        delay: Duration,
        other: Value,
    ) -> (Option<usize>, Duration) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut sink, mut source) = tokio_tungstenite::accept_async(stream)
                .await
                .unwrap()
                .split();
            let (reply_to, mut replies) = tokio::sync::mpsc::unbounded_channel::<Value>();
            tokio::spawn(async move {
                while let Some(reply) = replies.recv().await {
                    if sink.send(Message::Text(reply.to_string())).await.is_err() {
                        break;
                    }
                }
            });
            while let Some(Ok(Message::Text(text))) = source.next().await {
                let command: Value = serde_json::from_str(&text).unwrap();
                let (answer, after) = match command["method"].as_str().unwrap() {
                    "Page.getFrameTree" => (
                        Some(json!({"frameTree": {"frame": {"id": "F"}}})),
                        Duration::ZERO,
                    ),
                    "Page.createIsolatedWorld" => {
                        (Some(json!({"executionContextId": 7})), Duration::ZERO)
                    }
                    _ => match command["sessionId"].as_str().unwrap() {
                        "session-1" => (active.clone(), delay),
                        "session-3" => (Some(other.clone()), Duration::ZERO),
                        _ => (None, Duration::ZERO),
                    },
                };
                let Some(answer) = answer else { continue };
                let answer = if command["method"] == "Runtime.evaluate" {
                    json!({"result": {"type": "object", "value": answer}})
                } else {
                    answer
                };
                let reply_to = reply_to.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    let _ = reply_to.send(json!({"id": command["id"], "result": answer}));
                });
            }
        });
        let tab = |id: u32| super::super::PageInfo {
            tab_id: id,
            label: None,
            target_id: format!("TARGET{id}"),
            session_id: format!("session-{id}"),
            url: format!("https://site-{id}.example/"),
            title: format!("Tab {id}"),
            target_type: "page".into(),
        };
        let mut manager = super::super::tests::test_manager(vec![tab(1), tab(2), tab(3)]).await;
        manager.client = std::sync::Arc::new(
            CdpClient::connect(&format!("ws://{address}"))
                .await
                .unwrap(),
        );
        let started = std::time::Instant::now();
        let shown = manager.shown_page().await;
        (shown, started.elapsed())
    }

    fn shows(visible: bool, focused: bool) -> Value {
        json!({"visible": visible, "focused": focused, "title": ""})
    }

    /// Production 2026-10-12: a page whose renderer took seconds to answer
    /// was refused as `browser_active_page_ambiguous` because it answered
    /// after the observation's bound. The page commands act on is waited for
    /// like every page read; the bound leaves only a background renderer
    /// that cannot answer unobserved.
    #[tokio::test]
    async fn the_page_commands_act_on_is_waited_for_past_the_bound() {
        let late = OBSERVATION_BOUND + Duration::from_millis(700);
        let (shown, took) = observe_three(Some(shows(true, true)), late, shows(false, false)).await;
        assert_eq!(shown, Some(0), "after {took:?}");
        // Decided by the active page's answer, not the silent page's limit.
        assert!(
            took >= late && took < late + Duration::from_secs(1),
            "{took:?}"
        );
    }

    /// A person who chose another tab (it answered with the window's focus)
    /// decides at the bound: the page commands acted on is not waited for.
    #[tokio::test]
    async fn a_focused_page_decides_without_waiting_for_a_silent_active_page() {
        let (shown, took) = observe_three(None, Duration::ZERO, shows(true, true)).await;
        assert_eq!(shown, Some(2));
        assert!(
            took < OBSERVATION_BOUND + Duration::from_secs(1),
            "{took:?}"
        );
    }

    /// The active page between documents is not asked. It stays active while
    /// every other page answered that it is hidden; a page with native focus
    /// is still the person's choice; anything less is ambiguous.
    #[test]
    fn an_active_page_between_documents_keeps_its_tab() {
        assert_eq!(visible_page(&[], 1, Some(0)), Some(0));
        assert_eq!(
            visible_page(&[(1, page(false, false))], 2, Some(0)),
            Some(0)
        );
        assert_eq!(visible_page(&[(1, page(true, true))], 2, Some(0)), Some(1));
        assert_eq!(visible_page(&[(1, page(true, false))], 2, Some(0)), None);
        assert_eq!(
            visible_page(&[(1, Err("suspended".into()))], 2, Some(0)),
            None
        );
        assert_eq!(visible_page(&[], 2, Some(0)), None);
    }
}
