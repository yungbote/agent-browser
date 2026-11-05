//! Sign-in mode through a real Chrome, its private display and the display
//! helper: the same launch without any automation channel while a person
//! signs in, native input and frames without it, the relaunch with
//! automation when the browser is handed back, and the quit that keeps the
//! person's sign-in across it.
//!
//! These tests need a Chromium executable, Xvfb and the `browser-display`
//! helper, so they are `#[ignore]`d. Run them serially against the qualified
//! workspace runtime:
//!   AGENT_BROWSER_EXECUTABLE_PATH=… AGENT_BROWSER_DISPLAY_HELPER=… \
//!   cargo test sign_in_e2e -- --ignored --test-threads=1

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::actions::{execute_command, DaemonState};
use super::e2e_tests::window_point;
use crate::test_utils::EnvGuard;

const TYPED: &str = "person@example.test";

async fn command(command: &Value, state: &mut DaemonState) -> Value {
    Box::pin(execute_command(command, state)).await
}

/// One maintenance tick: the expiry path every command also runs.
async fn maintain(state: &mut DaemonState) {
    state
        .expire_browser_control()
        .await
        .expect("maintenance succeeds");
}

fn assert_success(response: &Value) -> &Value {
    assert_eq!(response["success"], true, "expected success: {response:#}");
    &response["data"]
}

fn assert_refused(response: &Value, code: &str) -> String {
    assert_eq!(response["success"], false, "expected {code}: {response:#}");
    assert_eq!(response["code"], code, "{response:#}");
    response["error"].as_str().unwrap_or_default().to_string()
}

pub(super) fn control(op: &str, controller: &str) -> Value {
    json!({ "action": "ambit_browser_control", "op": op, "controllerId": controller })
}

fn lease_expiry() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 25_000
}

pub(super) async fn acquire(state: &mut DaemonState) -> String {
    let controller = uuid::Uuid::new_v4().to_string();
    let mut request = control("acquire", &controller);
    request["expiresAt"] = json!(lease_expiry());
    assert_eq!(
        assert_success(&command(&request, state).await)["status"],
        "controlled"
    );
    controller
}

async fn renew(state: &mut DaemonState, controller: &str) -> Value {
    let mut request = control("renew", controller);
    request["expiresAt"] = json!(lease_expiry());
    command(&request, state).await
}

pub(super) async fn sign_in(
    state: &mut DaemonState,
    controller: &str,
    sequence: u64,
    idle_timeout_ms: u64,
) -> (Value, Duration) {
    let mut request = control("input", controller);
    request["sequence"] = json!(sequence);
    request["events"] = json!([{ "type": "sign_in", "idleTimeoutMs": idle_timeout_ms }]);
    let started = Instant::now();
    let response = command(&request, state).await;
    (response, started.elapsed())
}

/// The browser process behind the owned window, as its display reports it.
pub(super) struct ChromeMain {
    pub(super) pid: u32,
    args: Vec<String>,
}

impl ChromeMain {
    pub(super) async fn observe(state: &DaemonState) -> Self {
        let display = state.window_display().expect("an owned browser window");
        let info = display.info().await.expect("the display helper answers");
        let pid = info
            .active_window()
            .and_then(|window| window.pid)
            .expect("the browser window names its process");
        // Chrome retitles its browser process: the command line reads as one
        // space-joined string. This fixture's paths contain no spaces.
        let cmdline =
            std::fs::read(format!("/proc/{pid}/cmdline")).expect("the browser process is alive");
        let args = String::from_utf8_lossy(&cmdline)
            .split(['\0', ' '])
            .filter(|arg| !arg.is_empty())
            .map(str::to_string)
            .collect();
        Self { pid, args }
    }

    /// Every switch that opens DevTools or can mark the browser automated.
    fn devtools_switches(&self) -> Vec<&str> {
        self.args
            .iter()
            .map(String::as_str)
            .filter(|arg| {
                arg.starts_with("--remote-debugging")
                    || arg.starts_with("--enable-automation")
                    || arg.starts_with("--headless")
            })
            .collect()
    }

    /// A browser without automation has one DevTools switch: the private
    /// port its owner quits it through, never the automation port 0.
    fn assert_without_automation(&self) {
        let [switch] = self.devtools_switches()[..] else {
            panic!("one private DevTools port: {:?}", self.args);
        };
        let port = switch
            .strip_prefix("--remote-debugging-port=")
            .and_then(|port| port.parse::<u16>().ok());
        assert!(port.is_some_and(|port| port != 0), "{switch}");
    }

    pub(super) fn has(&self, arg: &str) -> bool {
        self.args.iter().any(|candidate| candidate == arg)
    }

    fn user_data_dir(&self) -> &str {
        self.args
            .iter()
            .find_map(|arg| arg.strip_prefix("--user-data-dir="))
            .expect("a managed profile")
    }

    /// Every switch but DevTools and session restoration, in order. A first
    /// launch's startup URL is not a switch.
    fn managed_switches(&self) -> Vec<&str> {
        let devtools = self.devtools_switches();
        self.args[1..]
            .iter()
            .map(String::as_str)
            .filter(|arg| {
                arg.starts_with("--") && !devtools.contains(arg) && *arg != "--restore-last-session"
            })
            .collect()
    }
}

fn process_alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'))
}

/// A local site: a sign-in form that reports what the page can observe,
/// a second tab, and a persistent cookie. It records every request path.
struct Site {
    url: String,
    reports: Arc<Mutex<Vec<HashMap<String, String>>>>,
    paths: Arc<Mutex<Vec<String>>>,
    /// While set, every `/busy` page that loads keeps its renderer busy.
    busy: Arc<std::sync::atomic::AtomicBool>,
    _server: tokio::task::JoinHandle<()>,
}

const FORM: &str = r#"<!doctype html><title>Sign-in fixture</title>
<style>html,body{margin:0;height:100%}#email{position:fixed;inset:0;width:100%;height:100%;box-sizing:border-box;border:0;padding:24px;font:32px sans-serif}</style>
<form id=form><input id=email autocomplete=off aria-label="Email"></form>
<script>
const report=(kind,extra)=>fetch('/report?'+new URLSearchParams({kind,webdriver:String(navigator.webdriver),...extra}));
report('load',{cookie:document.cookie});
for(const type of ['pointermove','pointerdown','keydown','paste'])document.addEventListener(type,e=>report('event',{type}),true);
form.addEventListener('submit',event=>{event.preventDefault();report('submit',{value:email.value}).then(()=>report('signed_in',{}))});
</script>"#;

/// A page a person leaves mid-task: without automation, the first key a
/// person presses arms its `beforeunload` guard (sticky activation), signs
/// in, and opens a modal dialog that stays open.
const GUARDED: &str = r#"<!doctype html><title>Guarded fixture</title>
<style>html,body{margin:0;height:100%}#field{position:fixed;inset:0;width:100%;height:100%;box-sizing:border-box;border:0;padding:24px;font:32px sans-serif}</style>
<input id=field autocomplete=off aria-label="Field">
<script>
const report=(kind,extra)=>fetch('/report?'+new URLSearchParams({kind,webdriver:String(navigator.webdriver),...extra}));
report('load',{cookie:document.cookie});
document.addEventListener('pointermove',e=>report('event',{type:'pointermove'}),true);
if(!navigator.webdriver){
addEventListener('beforeunload',e=>{e.preventDefault();e.returnValue=''});
field.addEventListener('keydown',()=>report('guarded',{}).then(()=>{alert('Unsaved changes');report('dismissed',{})}),{once:true});
}
</script>"#;

impl Site {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let reports = Arc::new(Mutex::new(Vec::new()));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (recorded, visited, held) = (reports.clone(), paths.clone(), busy.clone());
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (recorded, visited, held) = (recorded.clone(), visited.clone(), held.clone());
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 16 * 1024];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                    let target = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                    visited.lock().unwrap().push(path.to_string());
                    let (status, headers, body) = match path {
                        "/login" => (
                            "200 OK",
                            "Content-Type: text/html\r\nSet-Cookie: ambit_sign_in=1; Path=/; Max-Age=86400; SameSite=Lax\r\nSet-Cookie: ambit_session=1; Path=/; SameSite=Lax\r\n",
                            "<!doctype html><title>Signed in</title><p>Cookie set</p>",
                        ),
                        "/second" => (
                            "200 OK",
                            "Content-Type: text/html\r\n",
                            "<!doctype html><title>Second tab</title><p>Second tab</p>",
                        ),
                        // A heavy page: while the site holds it busy, its
                        // renderer is blocked from the moment it loads, as
                        // when a restored session reloads it.
                        "/busy" => (
                            "200 OK",
                            "Content-Type: text/html\r\n",
                            "<!doctype html><title>Busy tab</title><script>const x=new XMLHttpRequest();x.open('GET','/hold',false);x.send()</script><p>Busy tab</p>",
                        ),
                        "/hold" => {
                            while held.load(std::sync::atomic::Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            ("200 OK", "Content-Type: text/plain\r\n", "released")
                        }
                        "/report" => {
                            let mut report: HashMap<String, String> =
                                url::form_urlencoded::parse(query.as_bytes())
                                    .into_owned()
                                    .collect();
                            // A person signs in on the form or the guarded page.
                            let signs_in = report
                                .get("kind")
                                .is_some_and(|kind| kind == "submit" || kind == "guarded");
                            // Deliberate nosecret fixture cookie; only its presence is
                            // reported, never a credential or cookie value.
                            let signed_in = request.lines().any(|line| {
                                line.to_ascii_lowercase().starts_with("cookie:")
                                    && line.contains("ambit_recent_sign_in=1")
                            });
                            report.insert("recentSignIn".into(), signed_in.to_string());
                            let signed_in_session = request.lines().any(|line| {
                                line.to_ascii_lowercase().starts_with("cookie:")
                                    && line.contains("ambit_recent_session=1")
                            });
                            report.insert("recentSession".into(), signed_in_session.to_string());
                            recorded.lock().unwrap().push(report);
                            ("204 No Content", if signs_in {
                                "Set-Cookie: ambit_recent_sign_in=1; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax\r\nSet-Cookie: ambit_recent_session=1; Path=/; HttpOnly; SameSite=Lax\r\n"
                            } else { "" }, "")
                        }
                        "/" => ("200 OK", "Content-Type: text/html\r\n", FORM),
                        "/guarded" => ("200 OK", "Content-Type: text/html\r\n", GUARDED),
                        _ => ("404 Not Found", "", ""),
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\n{headers}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            url,
            reports,
            paths,
            busy,
            _server: server,
        }
    }

    fn page(&self, path: &str) -> String {
        format!("{}{path}", self.url)
    }

    fn reports(&self, kind: &str) -> Vec<HashMap<String, String>> {
        self.reports
            .lock()
            .unwrap()
            .iter()
            .filter(|report| report.get("kind").map(String::as_str) == Some(kind))
            .cloned()
            .collect()
    }

    /// The page's report of `kind` after `after` earlier ones, once it comes.
    async fn report(&self, kind: &str, after: usize) -> Option<HashMap<String, String>> {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(report) = self.reports(kind).into_iter().nth(after) {
                    return report;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .ok()
    }

    async fn wait_for_report(&self, kind: &str, after: usize) -> HashMap<String, String> {
        self.report(kind, after)
            .await
            .unwrap_or_else(|| panic!("the page never reported {kind} #{after}"))
    }

    /// Whether the page without automation reports native pointer movement
    /// within `within`.
    async fn sees_native_pointer(&self, within: Duration) -> bool {
        let seen = || {
            self.reports("event")
                .iter()
                .any(|event| event["type"] == "pointermove" && event["webdriver"] == "false")
        };
        tokio::time::timeout(within, async {
            while !seen() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .is_ok()
    }

    fn hold_busy_pages(&self, busy: bool) {
        self.busy.store(busy, std::sync::atomic::Ordering::SeqCst);
    }

    fn visited(&self, path: &str) -> bool {
        self.paths.lock().unwrap().iter().any(|seen| seen == path)
    }
}

/// One live-view client: what it was told, in order. Frames keep only the
/// surface generation they carry.
struct Viewer {
    seen: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Viewer {
    async fn connect(port: u64) -> Self {
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}"))
            .await
            .expect("the stream accepts a viewer");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let task = tokio::spawn(async move {
            while let Some(Ok(message)) = socket.next().await {
                let Ok(text) = message.to_text() else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<Value>(text) else {
                    continue;
                };
                let kept = match value["type"].as_str() {
                    Some("frame") => {
                        json!({ "type": "frame", "generation": value["surface"]["generation"] })
                    }
                    Some("status" | "error") => value,
                    _ => continue,
                };
                record.lock().unwrap().push(kept);
            }
        });
        Self { seen, task }
    }

    fn mark(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// Waits for a frame of `generation` published after `mark`.
    async fn frame_of(&self, generation: &str, mark: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if self.seen.lock().unwrap()[mark..]
                    .iter()
                    .any(|seen| seen["type"] == "frame" && seen["generation"] == generation)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no frame of surface {generation} reached the viewer"));
    }

    /// Nothing since `mark` told the viewer its view failed or stopped.
    fn never_failed_since(&self, mark: usize) {
        for seen in &self.seen.lock().unwrap()[mark..] {
            assert_ne!(seen["type"], "error", "the view failed: {seen}");
            if seen["type"] == "status" {
                assert_eq!(seen["connected"], true, "the view disconnected: {seen}");
                assert_eq!(seen["screencasting"], true, "the view stopped: {seen}");
            }
        }
    }
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A launched owned window on the form page, streaming to one viewer.
async fn open_form(state: &mut DaemonState, site: &Site) -> Viewer {
    let stream = command(&json!({ "action": "stream_enable", "port": 0 }), state).await;
    let port = assert_success(&stream)["port"].as_u64().unwrap();
    for path in ["/login", "/second"] {
        assert_success(
            &command(
                &json!({ "action": "navigate", "url": site.page(path) }),
                state,
            )
            .await,
        );
    }
    assert_success(
        &command(
            &json!({ "action": "tab_new", "url": site.page("/") }),
            state,
        )
        .await,
    );
    site.wait_for_report("load", 0).await;
    Viewer::connect(port).await
}

/// Saves what the owned window shows now, for a failure's evidence.
async fn dump_window(state: &DaemonState, name: &str) -> std::path::PathBuf {
    use base64::Engine;
    let display = state.window_display().expect("an owned browser window");
    let request = super::display::CaptureRequest {
        cursor: true,
        budget_bytes: 4 * 1024 * 1024,
        force: true,
        patches: false,
        ..Default::default()
    };
    let (capture, _) = display
        .capture(request)
        .await
        .expect("the window can be captured")
        .frame
        .expect("a forced capture returns a frame");
    let path = std::env::temp_dir().join(format!(
        "sign-in-e2e-{name}-{}.{}",
        std::process::id(),
        capture.encoding
    ));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(capture.data.expect("a whole frame"))
        .unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

/// A person points at `(x, y)` through the controller's input line on the
/// window `surface` until the page sees the pointer: a person moves again
/// when nothing reacts, and a Chrome that has just started can miss native
/// input for its first moments. Answers the moves it took; `sequence` is the
/// next one.
async fn point_until_seen(
    state: &mut DaemonState,
    site: &Site,
    (controller, surface): (&str, &str),
    sequence: &mut u64,
    (x, y): (f64, f64),
) -> u32 {
    let pointing = tokio::time::timeout(Duration::from_secs(10), async {
        for attempt in 0u32.. {
            let mut pointed = control("input", controller);
            pointed["sequence"] = json!(*sequence);
            pointed["expectedSurfaceGeneration"] = json!(surface);
            pointed["events"] = json!([{ "type": "input_mouse", "eventType": "mouseMoved",
                "x": x + f64::from(attempt % 2) * 8.0, "y": y, "button": "none", "buttons": 0 }]);
            assert_eq!(
                assert_success(&command(&pointed, state).await)["status"],
                "applied"
            );
            *sequence += 1;
            if site.sees_native_pointer(Duration::from_millis(250)).await {
                return attempt + 1;
            }
        }
        unreachable!()
    })
    .await;
    let Ok(attempts) = pointing else {
        let window = dump_window(state, "pointing").await;
        panic!(
            "the page never saw the person's pointer; the window: {}; page reports: {:?}",
            window.display(),
            site.reports.lock().unwrap()
        );
    };
    attempts
}

async fn evaluate(state: &mut DaemonState, script: &str) -> Value {
    let response = command(&json!({ "action": "evaluate", "script": script }), state).await;
    assert_success(&response)["result"].clone()
}

/// The person's click on the form and their typing, sent through the
/// controller's input line to the window's native devices.
fn person_types(point: (f64, f64)) -> Value {
    let (x, y) = point;
    json!([
        { "type": "input_mouse", "eventType": "mouseMoved", "x": x, "y": y, "button": "none", "buttons": 0 },
        { "type": "input_mouse", "eventType": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1 },
        { "type": "input_mouse", "eventType": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1 },
        { "type": "input_keyboard", "eventType": "insertText", "text": TYPED },
        { "type": "input_keyboard", "eventType": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 },
        { "type": "input_keyboard", "eventType": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 }
    ])
}

/// A trusted receipt from a page loaded after the automated calibration page.
/// A click also confirms that the username has focus before typing begins.
fn credential_page_receipt(
    target: &str,
    kind: &str,
    automated: &(String, u64),
) -> Option<(String, u64)> {
    if !matches!(kind, "pointer" | "pointerdown") {
        return None;
    }
    let query = target.strip_prefix(&format!("/{kind}?"))?;
    let fields: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let page = fields.get("page")?;
    let load = fields.get("load")?.parse::<u64>().ok()?;
    if page.is_empty()
        || page == &automated.0
        || load <= automated.1
        || fields.get("webdriver").map(String::as_str) != Some("false")
        || fields.get("trusted").map(String::as_str) != Some("true")
        || (kind == "pointerdown"
            && fields.get("usernameFocused").map(String::as_str) != Some("true"))
    {
        return None;
    }
    Some((page.clone(), load))
}

#[test]
fn credential_receipts_require_a_fresh_trusted_human_page() {
    let automated = ("automated".into(), 1);
    let receipt = |page, load, webdriver, trusted| {
        format!("/pointer?page={page}&load={load}&webdriver={webdriver}&trusted={trusted}")
    };
    assert_eq!(
        credential_page_receipt(
            &receipt("human", "2", "false", "true"),
            "pointer",
            &automated
        ),
        Some(("human".into(), 2))
    );
    for target in [
        receipt("automated", "2", "false", "true"),
        receipt("human", "1", "false", "true"),
        receipt("human", "0", "false", "true"),
        receipt("human", "-1", "false", "true"),
        receipt("human", "invalid", "false", "true"),
        receipt("human", "2", "true", "true"),
        receipt("human", "2", "false", "false"),
        receipt("", "2", "false", "true"),
        "/pointer".into(),
        "/pointer?page=human&load=2&trusted=true".into(),
        "/pointer?page=human&load=2&webdriver=false".into(),
    ] {
        assert_eq!(
            credential_page_receipt(&target, "pointer", &automated),
            None,
            "{target}"
        );
    }
    assert_eq!(
        credential_page_receipt(
            &receipt("human", "2", "false", "true"),
            "pointerdown",
            &automated
        ),
        None
    );
}

#[test]
fn credential_click_receipt_requires_observed_username_focus() {
    let automated = ("automated".into(), 1);
    let target = "/pointerdown?page=human&load=2&webdriver=false&trusted=true";
    for suffix in ["", "&usernameFocused=false"] {
        assert_eq!(
            credential_page_receipt(&format!("{target}{suffix}"), "pointerdown", &automated),
            None
        );
    }
    assert_eq!(
        credential_page_receipt(
            &format!("{target}&usernameFocused=true"),
            "pointerdown",
            &automated
        ),
        Some(("human".into(), 2))
    );
}

/// A synthetic sign-in form and its success page. The fixture holds no real
/// credential; its body is never logged. The form reports a trusted pointer
/// and the press that focuses its username; on `?verify` it also reports
/// what its fields hold whenever they change or it is submitted. Every
/// request's target arrives on the receiver, a submission as `submitted`.
async fn credential_site() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let (sent, seen) = tokio::sync::mpsc::unbounded_channel::<String>();
    let loads = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let sent = sent.clone();
            let loads = loads.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                let size = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..size]);
                let first = request.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let submitted = first.starts_with("POST /signed-in ");
                let signed_in = request.lines().any(|line| {
                    line.to_ascii_lowercase().starts_with("cookie:")
                        && line.contains("ambit_profile_login=nosecret-retained-auth")
                });
                let body = if submitted {
                    "<!doctype html><title>Fixture signed in</title><body style='background:#f0fff0'><h1>Signed in</h1><script>requestAnimationFrame(()=>requestAnimationFrame(()=>fetch('/settled')))</script>".to_string()
                } else if target == "/account" {
                    if signed_in {
                        "<!doctype html><title>Fixture account</title><body><h1>Signed in</h1><p>Account: fixture</p></body>".to_string()
                    } else {
                        "<!doctype html><title>Fixture account</title><body><h1>Sign in required</h1></body>".to_string()
                    }
                } else if target == "/" || target == "/?verify" {
                    let metadata = json!({"page":uuid::Uuid::new_v4().to_string(),"load":loads.fetch_add(1,std::sync::atomic::Ordering::SeqCst)+1});
                    let form = "<!doctype html><title>Fixture sign in</title><style>body{font:20px sans-serif}input{display:block;width:400px;height:40px;margin:12px}button{margin:12px}</style><form method=post action=/signed-in><label>Username<input name=username autocomplete=username autofocus></label><label>Password<input name=password type=password autocomplete=current-password></label><button>Sign in</button></form>";
                    let script = "const report=(kind,event,extra={})=>fetch('/'+kind+'?'+new URLSearchParams({...credentialFixture,webdriver:String(navigator.webdriver),trusted:String(event.isTrusted),...extra}));addEventListener('pointermove',event=>report('pointer',event),{once:true});addEventListener('pointerdown',event=>requestAnimationFrame(()=>report('pointerdown',event,{usernameFocused:String(document.activeElement===document.querySelector('[name=username]'))})),{once:true})";
                    let verify = if target == "/?verify" {
                        "const fields=document.forms[0];const values=why=>fetch('/values?'+new URLSearchParams({why,username:fields.username.value,password:fields.password.value,autofilled:String(fields.password.matches(':autofill'))}));for(const name of ['username','password'])for(const type of ['input','change'])fields[name].addEventListener(type,()=>values(type));fields.addEventListener('submit',event=>{event.preventDefault();values('submit')})"
                    } else {
                        ""
                    };
                    format!("{form}<script>window.credentialFixture={metadata};window.vaultFixtureCanaries=['nosecret-acc','nosecret-prof'];{script};{verify}</script>")
                } else {
                    String::new()
                };
                let _ = sent.send(if submitted {
                    "submitted".into()
                } else {
                    target.into()
                });
                let cookie = if submitted {
                    "Set-Cookie: ambit_profile_login=nosecret-retained-auth; Path=/; HttpOnly; SameSite=Lax\r\n"
                } else {
                    ""
                };
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{cookie}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (url, seen, server)
}

/// The page the automation browser shows the form on, which a fresh page of
/// the sign-in browser must not be mistaken for.
async fn automated_form_page(state: &mut DaemonState) -> (String, u64) {
    let page = evaluate(state, "window.credentialFixture").await;
    assert!(page["page"].is_string(), "{page}");
    assert!(page["load"].is_u64(), "{page}");
    (
        page["page"].as_str().unwrap().to_string(),
        page["load"].as_u64().unwrap(),
    )
}

/// A person's first press on a fresh page of the sign-in browser: the
/// pointer moves at `(x, y)`, the form's username, until a page loaded after
/// the automated page reports it as trusted, then presses there until that
/// page reports the press with its username focused. Answers the next input
/// sequence after `sequence`.
async fn person_presses_the_username(
    state: &mut DaemonState,
    controller: &str,
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    automated: &(String, u64),
    (x, y): (f64, f64),
    mut sequence: u64,
) -> u64 {
    // Accept only a fresh human page's trusted pointer, never a delayed
    // report from the automated page used for coordinate calibration.
    let human_page = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let mut input = control("input", controller);
            input["sequence"] = json!(sequence);
            input["expectedSurfaceGeneration"] = json!(state.window_display().unwrap().surface().generation);
            input["events"] = json!([{"type":"input_mouse","eventType":"mouseMoved","x":x + f64::from((sequence % 2) as u32)*4.0,"y":y,"button":"none","buttons":0}]);
            assert_eq!(assert_success(&command(&input,state).await)["status"], "applied");
            sequence += 1;
            if let Ok(Some(path)) = tokio::time::timeout(Duration::from_millis(250),seen.recv()).await {
                if let Some(page) = credential_page_receipt(&path, "pointer", automated) {
                    break page;
                }
            }
        }
    }).await;
    if human_page.is_err() {
        eprintln!(
            "credential_failure_window={}",
            dump_window(state, "credential-fresh-page-failed")
                .await
                .display()
        );
    }
    let human_page = human_page.expect("fresh human sign-in page accepted a real pointer");
    let mut input = control("input", controller);
    input["sequence"] = json!(sequence);
    input["expectedSurfaceGeneration"] =
        json!(state.window_display().unwrap().surface().generation);
    input["events"] = json!([
        {"type":"input_mouse","eventType":"mousePressed","x":x,"y":y,"button":"left","buttons":1,"clickCount":1},
        {"type":"input_mouse","eventType":"mouseReleased","x":x,"y":y,"button":"left","buttons":0,"clickCount":1},
    ]);
    assert_eq!(
        assert_success(&command(&input, state).await)["status"],
        "applied"
    );
    sequence += 1;
    let clicked = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(path) = seen.recv().await {
            if credential_page_receipt(&path, "pointerdown", automated).as_ref()
                == Some(&human_page)
            {
                return;
            }
        }
        panic!("fixture server stopped");
    })
    .await;
    if clicked.is_err() {
        eprintln!(
            "credential_failure_window={}",
            dump_window(state, "credential-fresh-focus-failed")
                .await
                .display()
        );
    }
    clicked.expect("fresh human page received the trusted click and focused username");
    sequence
}

/// Native keys a person presses in the sign-in browser, as one input line.
async fn person_presses(
    state: &mut DaemonState,
    controller: &str,
    sequence: u64,
    events: Vec<Value>,
) -> u64 {
    let mut input = control("input", controller);
    input["sequence"] = json!(sequence);
    input["expectedSurfaceGeneration"] =
        json!(state.window_display().unwrap().surface().generation);
    input["events"] = json!(events);
    assert_eq!(
        assert_success(&command(&input, state).await)["status"],
        "applied"
    );
    sequence + 1
}

/// With the username focused, the person types the fixture's username and
/// password and submits; answers once the success page rendered.
async fn person_signs_in_on_the_form(
    state: &mut DaemonState,
    controller: &str,
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    person: &ChromeMain,
    sequence: u64,
    password: &str,
) -> u64 {
    let focused = state.window_display().unwrap().info().await.unwrap();
    assert!(
        focused
            .windows
            .iter()
            .any(|window| window.mapped && window.focused && window.pid == Some(person.pid)),
        "the owned human Chrome window has native focus before keys"
    );
    let mut events = Vec::new();
    events.extend(super::interaction::native_inserted_events("fixture"));
    events.extend(super::interaction::native_key_chord_events("Tab", None));
    // Deliberate nosecret test fixture only.
    events.extend(super::interaction::native_inserted_events(password));
    events.extend(super::interaction::native_key_chord_events("Enter", None));
    let sequence = person_presses(state, controller, sequence, events).await;
    let submitted = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(path) = seen.recv().await {
            if path == "/settled" {
                return;
            }
        }
        panic!("fixture server stopped");
    })
    .await;
    if submitted.is_err() {
        let path = dump_window(state, "credential-submit-failed").await;
        eprintln!("credential_failure_window={}", path.display());
    }
    submitted.expect("human sign-in submitted and rendered success");
    sequence
}

/// A synthetic password form submitted through human sign-in mode, in a
/// fresh profile the driver made for this browser and throws away: in any
/// role, Chrome's offer to save new passwords starts off and the person's
/// sign-in itself is untouched. A caller-selected profile is never
/// rewritten. A browser host's managed profile, the vault, keeps the offer
/// (the vault journey below).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_new_profile_credential_save_preference_preserves_human_signin() {
    let env = EnvGuard::new(&["AGENT_BROWSER_WINDOW_STREAM", "DISPLAY"]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let (url, mut seen, server) = credential_site().await;
    let mut state = DaemonState::new();
    assert_success(&command(&json!({"action":"navigate","url":url}), &mut state).await);
    let automation = ChromeMain::observe(&state).await;
    let profile = automation.user_data_dir().to_string();
    let preferences = |profile: &str| -> Value {
        serde_json::from_slice(
            &std::fs::read(std::path::Path::new(profile).join("Default/Preferences")).unwrap(),
        )
        .unwrap()
    };
    let launched = preferences(&profile);
    assert_eq!(launched["credentials_enable_service"], false);
    assert!(
        launched
            .get("signin")
            .is_none_or(|signin| signin.get("allowed").is_none()),
        "no Chrome-account sign-in policy is added"
    );
    let automated_page = automated_form_page(&mut state).await;
    let (x, y, _) = window_point(&state, 100.0, 70.0).await;
    while seen.try_recv().is_ok() {}
    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 600_000).await.0);
    let person = ChromeMain::observe(&state).await;
    person.assert_without_automation();
    assert_eq!(person.user_data_dir(), profile);
    let sequence = person_presses_the_username(
        &mut state,
        &controller,
        &mut seen,
        &automated_page,
        (x, y),
        2,
    )
    .await;
    person_signs_in_on_the_form(
        &mut state,
        &controller,
        &mut seen,
        &person,
        sequence,
        "nosecret",
    )
    .await;
    let display = state.window_display().unwrap();
    let screenshot = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let captured = display
                .capture(super::display::CaptureRequest {
                    patches: false,
                    cursor: true,
                    wait_ms: 250,
                    budget_bytes: 4 * 1024 * 1024,
                    ..Default::default()
                })
                .await
                .unwrap();
            let Some((capture, _)) = captured.frame else {
                continue;
            };
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(capture.data.unwrap())
                .unwrap();
            let image = image::load_from_memory(&bytes).unwrap().to_rgb8();
            let pixel = image.get_pixel(image.width() / 2, image.height() * 3 / 4).0;
            if pixel[1] > 250 && (234..=245).contains(&pixel[0]) && (234..=245).contains(&pixel[2])
            {
                return bytes;
            }
        }
    })
    .await
    .expect("native pixels show the rendered success page");
    if let Some(directory) = std::env::var_os("AMBIT_HOST_SAVE_EVIDENCE") {
        let host = super::workspace_role::current().unwrap().is_browser_host();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            std::path::PathBuf::from(directory).join(if host { "host.jpeg" } else { "code.jpeg" }),
            screenshot,
        )
        .unwrap();
    }
    assert_success(&command(&control("release", &controller), &mut state).await);
    assert_eq!(
        preferences(&profile)["credentials_enable_service"],
        false,
        "human hand-back keeps the profile preference"
    );
    assert_success(&command(&json!({"action":"navigate","url":url}), &mut state).await);
    assert_success(&command(&json!({"action":"close"}), &mut state).await);
    // A caller-selected fixture profile is never rewritten by these defaults.
    let selected = tempfile::tempdir().unwrap();
    std::fs::create_dir(selected.path().join("Default")).unwrap();
    let selected_preferences = selected.path().join("Default/Preferences");
    std::fs::write(
        &selected_preferences,
        b"{\"credentials_enable_service\":true}",
    )
    .unwrap();
    assert_success(
        &command(
            &json!({"action":"launch","headless":true,"profile":selected.path().to_string_lossy()}),
            &mut state,
        )
        .await,
    );
    let preferences: Value =
        serde_json::from_slice(&std::fs::read(&selected_preferences).unwrap()).unwrap();
    assert_eq!(
        preferences["credentials_enable_service"], true,
        "caller-selected profile remains unchanged"
    );
    assert_success(&command(&json!({"action":"close"}), &mut state).await);
    server.abort();
}

/// Automation → sign-in mode → automation on one profile, as the Product's
/// dock drives it through the control protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_sign_in_relaunches_without_automation_and_hands_back() {
    let env = EnvGuard::new(&["AGENT_BROWSER_WINDOW_STREAM", "DISPLAY"]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let site = Site::start().await;
    let mut state = DaemonState::new();
    let viewer = open_form(&mut state, &site).await;

    // Under automation the page truthfully sees automation.
    let automation = ChromeMain::observe(&state).await;
    assert_eq!(
        automation.devtools_switches(),
        ["--remote-debugging-port=0"]
    );
    assert_eq!(evaluate(&mut state, "navigator.webdriver").await, true);
    assert_eq!(site.reports("load")[0]["webdriver"], "true");
    // Calibrated with DevTools, used without it: the window keeps its
    // geometry and the field fills the page.
    let (x, y, _) = window_point(&state, 320.0, 240.0).await;

    let controller = acquire(&mut state).await;
    let before = viewer.mark();
    let (entered, enter_time) = sign_in(&mut state, &controller, 1, 600_000).await;
    let entered_at = Instant::now();
    let entered = assert_success(&entered).clone();
    assert_eq!(entered["status"], "applied");
    assert_eq!(entered["lastSequence"], 1);
    let signing_in = entered["surface"]["generation"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(enter_time < Duration::from_secs(8), "{enter_time:?}");

    // The same browser, profile and flags, without the automation channel.
    let person = ChromeMain::observe(&state).await;
    assert_ne!(person.pid, automation.pid);
    assert!(
        !process_alive(automation.pid),
        "the automation browser still runs"
    );
    person.assert_without_automation();
    assert!(person.has("--restore-last-session"));
    assert_eq!(person.args[0], automation.args[0]);
    assert_eq!(person.user_data_dir(), automation.user_data_dir());
    assert_eq!(person.managed_switches(), automation.managed_switches());
    assert!(state.browser.is_none());
    viewer.frame_of(&signing_in, before).await;

    // The restored tabs reloaded without automation, and the page sees it.
    let load = site.wait_for_report("load", 1).await;
    assert_eq!(load["webdriver"], "false");
    assert!(load["cookie"].contains("ambit_sign_in=1"), "{load:?}");
    assert!(load["cookie"].contains("ambit_session=1"), "{load:?}");

    // Every agent command is refused for the sign-in, before any effect.
    for agent in [
        json!({ "action": "snapshot" }),
        json!({ "action": "evaluate", "script": "1" }),
        json!({ "action": "navigate", "url": site.page("/never") }),
        json!({ "action": "tab_list" }),
        json!({ "action": "launch" }),
        json!({ "action": "close" }),
    ] {
        let message = assert_refused(
            &command(&agent, &mut state).await,
            "browser_controlled_by_user",
        );
        assert!(message.contains("signing in"), "{message}");
    }
    assert_eq!(ChromeMain::observe(&state).await.pid, person.pid);
    assert!(state.browser.is_none());
    assert!(!site.visited("/never"));
    let inspected = assert_success(
        &command(
            &json!({ "action": "ambit_browser_control", "op": "inspect" }),
            &mut state,
        )
        .await,
    )
    .clone();
    assert_eq!(inspected["supported"], true);
    assert_eq!(inspected["controlled"], true);
    assert!(inspected.get("filesSupported").is_none(), "{inspected}");
    // Another controller cannot take the browser, and navigation is Chrome's.
    let mut competing = control("acquire", &uuid::Uuid::new_v4().to_string());
    competing["expiresAt"] = json!(lease_expiry());
    assert_refused(
        &command(&competing, &mut state).await,
        "browser_control_conflict",
    );
    let mut navigate = control("input", &controller);
    navigate["sequence"] = json!(2);
    navigate["expectedSurfaceGeneration"] = json!(signing_in);
    navigate["events"] = json!([{ "type": "navigation", "action": "reload" }]);
    let message = assert_refused(
        &command(&navigate, &mut state).await,
        "browser_control_invalid",
    );
    assert!(message.contains("address bar"), "{message}");
    assert_success(&renew(&mut state, &controller).await);

    // The person's own input reaches the page through the display alone.
    let mut sequence = 2;
    let pointing_attempts = point_until_seen(
        &mut state,
        &site,
        (&controller, &signing_in),
        &mut sequence,
        (x, y),
    )
    .await;
    let native_input_ready = entered_at.elapsed();
    let mut typed = control("input", &controller);
    typed["sequence"] = json!(sequence);
    typed["expectedSurfaceGeneration"] = json!(signing_in);
    typed["events"] = person_types((x, y));
    assert_eq!(
        assert_success(&command(&typed, &mut state).await)["status"],
        "applied"
    );
    let Some(submitted) = site.report("submit", 0).await else {
        let window = dump_window(&state, "typed").await;
        panic!(
            "the typed form was not submitted; the window: {}; page reports: {:?}",
            window.display(),
            site.reports.lock().unwrap()
        );
    };
    assert_eq!(submitted["value"], TYPED);
    assert_eq!(submitted["webdriver"], "false");
    let signed_in = site.wait_for_report("signed_in", 0).await;
    assert_eq!(signed_in["recentSignIn"], "true", "{signed_in:?}");
    assert_eq!(signed_in["recentSession"], "true", "{signed_in:?}");
    viewer.never_failed_since(before);

    // Hand back: automation again, on the same profile, tabs and cookies.
    let before = viewer.mark();
    let started = Instant::now();
    let released = command(&control("release", &controller), &mut state).await;
    let hand_back_time = started.elapsed();
    let released = assert_success(&released).clone();
    assert_eq!(released["status"], "released");
    assert!(
        hand_back_time < Duration::from_secs(8),
        "{hand_back_time:?}"
    );
    let handed_back = released["surface"]["generation"]
        .as_str()
        .unwrap()
        .to_string();
    let again = ChromeMain::observe(&state).await;
    assert!(!process_alive(person.pid), "the sign-in browser still runs");
    assert_eq!(again.devtools_switches(), ["--remote-debugging-port=0"]);
    assert!(again.has("--restore-last-session"));
    assert_eq!(again.user_data_dir(), automation.user_data_dir());
    assert_eq!(again.managed_switches(), automation.managed_switches());
    viewer.frame_of(&handed_back, before).await;
    viewer.never_failed_since(before);
    assert_eq!(
        site.wait_for_report("load", 2).await["webdriver"],
        "true",
        "the restored page sees automation again"
    );

    // A command that names its target runs at once; key input, which goes
    // to whatever has focus, waits for an observation. Then the agent finds
    // its session intact.
    assert_eq!(evaluate(&mut state, "1").await, 1);
    assert_refused(
        &command(&json!({ "action": "press", "key": "Enter" }), &mut state).await,
        "browser_observation_required",
    );
    let started = Instant::now();
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    let first_observation_time = started.elapsed();
    assert_eq!(evaluate(&mut state, "navigator.webdriver").await, true);
    assert_eq!(evaluate(&mut state, "location.pathname").await, "/");
    assert!(evaluate(&mut state, "document.cookie")
        .await
        .as_str()
        .unwrap()
        .contains("ambit_sign_in=1"));
    // The restored DOM can show the signed-in page even when its cookies
    // were lost. A real navigation must send them to the fixture, which a
    // cached page cannot prove: the persistent and session cookies from
    // before the sign-in, and the persistent and session HttpOnly cookies
    // the sign-in set, which only a quit that ends the session keeps.
    let loads = site.reports("load").len();
    assert_success(
        &command(
            &json!({ "action": "navigate", "url": site.page("/") }),
            &mut state,
        )
        .await,
    );
    let restored = site.wait_for_report("load", loads).await;
    assert!(
        restored["cookie"].contains("ambit_sign_in=1")
            && restored["cookie"].contains("ambit_session=1"),
        "{restored:?}"
    );
    assert_eq!(restored["recentSignIn"], "true", "{restored:?}");
    assert_eq!(restored["recentSession"], "true", "{restored:?}");
    let tabs = command(&json!({ "action": "tab_list" }), &mut state).await;
    let urls: Vec<String> = assert_success(&tabs)["tabs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tab| tab["url"].as_str().map(str::to_string))
        .collect();
    assert!(urls.contains(&site.page("/second")), "{urls:?}");
    assert!(urls.contains(&site.page("/")), "{urls:?}");
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    assert_refused(
        &renew(&mut state, &controller).await,
        "browser_control_stale",
    );

    println!(
        "SIGN_IN_TRANSITIONS {}",
        json!({
            "enterMs": enter_time.as_millis(),
            "nativeInputReadyMs": native_input_ready.as_millis(),
            "pointingAttempts": pointing_attempts,
            "handBackMs": hand_back_time.as_millis(),
            "firstObservationMs": first_observation_time.as_millis(),
        })
    );
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// A person leaves the page mid-task: it guards its unload with
/// `beforeunload` and shows a modal dialog. The hand-back still quits the
/// sign-in browser on its own, neither held by the guard nor by the dialog,
/// and the session cookie the sign-in set survives into automation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_hand_back_quits_past_an_open_dialog_and_a_beforeunload_guard() {
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "AGENT_BROWSER_SOCKET_DIR",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let logs = tempfile::tempdir().unwrap();
    env.set("AGENT_BROWSER_SOCKET_DIR", logs.path().to_str().unwrap());
    let site = Site::start().await;
    let mut state = DaemonState::new();
    for path in ["/login", "/guarded"] {
        assert_success(
            &command(
                &json!({ "action": "navigate", "url": site.page(path) }),
                &mut state,
            )
            .await,
        );
    }
    assert_eq!(site.wait_for_report("load", 0).await["webdriver"], "true");
    let (x, y, _) = window_point(&state, 320.0, 240.0).await;

    let controller = acquire(&mut state).await;
    let (entered, _) = sign_in(&mut state, &controller, 1, 600_000).await;
    let surface = assert_success(&entered)["surface"]["generation"]
        .as_str()
        .unwrap()
        .to_string();
    let person = ChromeMain::observe(&state).await;
    person.assert_without_automation();
    assert_eq!(site.wait_for_report("load", 1).await["webdriver"], "false");

    // The person's click and key arm the guard, sign in and open the dialog.
    let mut sequence = 2;
    point_until_seen(
        &mut state,
        &site,
        (&controller, &surface),
        &mut sequence,
        (x, y),
    )
    .await;
    let mut pressed = control("input", &controller);
    pressed["sequence"] = json!(sequence);
    pressed["expectedSurfaceGeneration"] = json!(surface);
    pressed["events"] = json!([
        { "type": "input_mouse", "eventType": "mousePressed", "x": x, "y": y, "button": "left", "buttons": 1, "clickCount": 1 },
        { "type": "input_mouse", "eventType": "mouseReleased", "x": x, "y": y, "button": "left", "buttons": 0, "clickCount": 1 },
        { "type": "input_keyboard", "eventType": "keyDown", "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65 },
        { "type": "input_keyboard", "eventType": "keyUp", "key": "a", "code": "KeyA", "windowsVirtualKeyCode": 65 }
    ]);
    assert_eq!(
        assert_success(&command(&pressed, &mut state).await)["status"],
        "applied"
    );
    let Some(guarded) = site.report("guarded", 0).await else {
        let window = dump_window(&state, "guarded").await;
        panic!(
            "the person's key never reached the page; the window: {}; page reports: {:?}",
            window.display(),
            site.reports.lock().unwrap()
        );
    };
    assert_eq!(guarded["webdriver"], "false");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(site.reports("dismissed").is_empty(), "the dialog is open");

    let loads = site.reports("load").len();
    let started = Instant::now();
    let released = command(&control("release", &controller), &mut state).await;
    let hand_back_time = started.elapsed();
    assert_eq!(assert_success(&released)["status"], "released");
    assert!(
        hand_back_time < Duration::from_secs(8),
        "{hand_back_time:?}"
    );
    assert!(!process_alive(person.pid), "the sign-in browser still runs");
    assert_eq!(
        ChromeMain::observe(&state).await.devtools_switches(),
        ["--remote-debugging-port=0"]
    );
    let session_log =
        std::fs::read_to_string(logs.path().join(format!("{}.log", state.session_id)))
            .unwrap_or_default();
    assert!(
        !session_log.contains("did not quit on its own"),
        "{session_log}"
    );

    // The restored page's own request carries every cookie, including the
    // session cookie set seconds before the hand-back.
    let restored = site.wait_for_report("load", loads).await;
    assert_eq!(restored["webdriver"], "true");
    assert!(
        restored["cookie"].contains("ambit_session=1"),
        "{restored:?}"
    );
    assert_eq!(restored["recentSignIn"], "true", "{restored:?}");
    assert_eq!(restored["recentSession"], "true", "{restored:?}");
    println!(
        "HAND_BACK_GUARDED {}",
        json!({ "handBackMs": hand_back_time.as_millis() })
    );
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// Inside a size class a cropping presenter leaves the framebuffer larger
/// than the window. Sign-in relaunches Chrome at the window's size, and so
/// does the hand-back, with no presenter connected to correct either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_sign_in_and_hand_back_keep_the_window_size_inside_a_size_class() {
    use super::stream::layout;
    let env = EnvGuard::new(&["AGENT_BROWSER_WINDOW_STREAM", "DISPLAY"]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let site = Site::start().await;
    let mut state = DaemonState::new();
    assert_success(
        &command(
            &json!({ "action": "navigate", "url": site.page("/") }),
            &mut state,
        )
        .await,
    );
    let display = state.window_display().expect("an owned browser window");
    let features = display.info().await.unwrap().features;
    if !features.iter().any(|feature| feature == "sizeClass") {
        eprintln!("SIZE_CLASS_UNAVAILABLE: this helper keeps the framebuffer at the window");
        assert_success(&command(&json!({ "action": "close" }), &mut state).await);
        return;
    }
    let framebuffer = |display: &super::display::DisplayClient| {
        let surface = display.surface();
        (surface.width, surface.height)
    };
    // What a cropping presenter's layout leaves while no viewer is connected.
    layout::apply(&display, 780, 600, true).await.unwrap();
    assert_eq!(display.window(), (1560, 1200));
    assert_ne!(framebuffer(&display), (1560, 1200), "a larger size class");

    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 600_000).await.0);
    let signing_in = state.window_display().expect("the sign-in window");
    assert_eq!(
        signing_in.window(),
        (1560, 1200),
        "sign-in keeps the window"
    );
    // The dock narrows during sign-in, in a size class, and then closes.
    layout::apply(&signing_in, 700, 500, true).await.unwrap();
    assert_eq!(signing_in.window(), (1400, 1000));
    assert_ne!(
        framebuffer(&signing_in),
        (1400, 1000),
        "a larger size class"
    );

    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    let automation = state.window_display().expect("the automation window");
    assert_eq!(
        automation.window(),
        (1400, 1000),
        "hand-back keeps the window"
    );
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    assert_eq!(evaluate(&mut state, "innerWidth").await, 700);
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// The watchdog ends a sign-in nobody is using, and a person closing the
/// browser ends it without relaunching automation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_sign_in_ends_when_idle_and_when_the_person_closes_the_browser() {
    let env = EnvGuard::new(&["AGENT_BROWSER_WINDOW_STREAM", "DISPLAY"]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let site = Site::start().await;
    let mut state = DaemonState::new();
    let viewer = open_form(&mut state, &site).await;
    let automation = ChromeMain::observe(&state).await;

    // Renewal keeps the lease but is not presence: the idle bound ends it.
    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 10_000).await.0);
    let person = ChromeMain::observe(&state).await;
    let idle_from = Instant::now();
    while idle_from.elapsed() < Duration::from_millis(10_300) {
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        let renewed = renew(&mut state, &controller).await;
        if renewed["success"] != true {
            assert_refused(&renewed, "browser_control_stale");
            break;
        }
    }
    // The maintenance tick's own expiry path hands the browser back.
    maintain(&mut state).await;
    let again = ChromeMain::observe(&state).await;
    assert!(!process_alive(person.pid));
    assert_eq!(again.devtools_switches(), ["--remote-debugging-port=0"]);
    assert_eq!(again.user_data_dir(), automation.user_data_dir());
    assert_refused(
        &renew(&mut state, &controller).await,
        "browser_control_stale",
    );
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    assert_eq!(evaluate(&mut state, "navigator.webdriver").await, true);

    // The person closes the sign-in browser: sign-in ends, nothing relaunches.
    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 600_000).await.0);
    let person = ChromeMain::observe(&state).await;
    let before = viewer.mark();
    // SAFETY: signalling the sign-in browser this test's daemon launched.
    unsafe {
        libc::kill(person.pid as i32, libc::SIGTERM);
    }
    // The maintenance tick notices the exit on a later tick once the
    // process can be reaped; nothing relaunches.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            maintain(&mut state).await;
            if state.window_display().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "the closed sign-in browser was never noticed"
    );
    assert!(!process_alive(person.pid));
    assert!(state.browser.is_none());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        viewer.seen.lock().unwrap()[before..]
            .iter()
            .any(|seen| seen["type"] == "status" && seen["connected"] == false),
        "the view learns the browser is gone"
    );
    assert_refused(
        &renew(&mut state, &controller).await,
        "browser_control_stale",
    );
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );

    // The agent's continuation observes first, which launches the browser
    // normally into the retained profile.
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    assert_success(
        &command(
            &json!({ "action": "navigate", "url": site.page("/") }),
            &mut state,
        )
        .await,
    );
    let relaunched = ChromeMain::observe(&state).await;
    assert_eq!(relaunched.user_data_dir(), automation.user_data_dir());
    assert!(evaluate(&mut state, "document.cookie")
        .await
        .as_str()
        .unwrap()
        .contains("ambit_sign_in=1"));
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// A sign-in window that never appears returns the browser to automation
/// and ends the lease inside the relay's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_sign_in_that_cannot_start_returns_the_browser_to_automation() {
    use std::os::unix::fs::PermissionsExt;
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "AGENT_BROWSER_DISPLAY_HELPER",
        "AMBIT_TEST_DISPLAY_HELPER",
        "AMBIT_TEST_DISPLAY_HELPER_FAIL_ONCE",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    // The display helper refuses exactly once when asked to: for the
    // sign-in window, never for automation before or after it.
    let helper = std::env::var("AGENT_BROWSER_DISPLAY_HELPER")
        .expect("the qualified display helper for this test");
    let scratch = tempfile::tempdir().unwrap();
    let wrapper = scratch.path().join("browser-display");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\nif rm \"$AMBIT_TEST_DISPLAY_HELPER_FAIL_ONCE\" 2>/dev/null; then exit 1; fi\nexec \"$AMBIT_TEST_DISPLAY_HELPER\" \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let fail_once = scratch.path().join("fail-once");
    env.set("AMBIT_TEST_DISPLAY_HELPER", &helper);
    env.set(
        "AMBIT_TEST_DISPLAY_HELPER_FAIL_ONCE",
        fail_once.to_str().unwrap(),
    );
    env.set("AGENT_BROWSER_DISPLAY_HELPER", wrapper.to_str().unwrap());

    let site = Site::start().await;
    let mut state = DaemonState::new();
    let viewer = open_form(&mut state, &site).await;
    let automation = ChromeMain::observe(&state).await;
    let controller = acquire(&mut state).await;
    std::fs::write(&fail_once, b"").unwrap();
    let before = viewer.mark();
    let (refused, elapsed) = sign_in(&mut state, &controller, 1, 600_000).await;
    let message = assert_refused(&refused, "browser_control_unavailable");
    assert!(
        message.contains("back under the agent's control"),
        "{message}"
    );
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    assert!(
        !fail_once.exists(),
        "the sign-in window's helper was refused"
    );

    // Automation is back on the same profile and the lease has ended.
    let again = ChromeMain::observe(&state).await;
    assert_eq!(again.devtools_switches(), ["--remote-debugging-port=0"]);
    assert_eq!(again.user_data_dir(), automation.user_data_dir());
    viewer.never_failed_since(before);
    assert_refused(
        &renew(&mut state, &controller).await,
        "browser_control_stale",
    );
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    assert_eq!(evaluate(&mut state, "location.pathname").await, "/");
    assert_refused(
        &command(
            &json!({ "action": "keyboard", "subaction": "type", "text": "x" }),
            &mut state,
        )
        .await,
        "browser_observation_required",
    );
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// Production, run 7bb8369f: after a sign-in hand-back every command failed
/// with the bare `browser_active_page_ambiguous` until the browser was
/// closed, because a launch that could not tell which page its window shows
/// failed as a whole. A relaunched window has no focus, so telling needs
/// every restored tab to answer, and a background tab whose renderer is
/// still busy loading does not; it also held every window layout, which
/// waited on each page in turn. Automation now comes back with the person's
/// tabs, and the next command acts, or is refused alone with the open tabs
/// listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_hand_back_with_a_busy_restored_tab_keeps_the_browser_and_its_tabs() {
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "AGENT_BROWSER_SOCKET_DIR",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    let logs = tempfile::tempdir().unwrap();
    env.set("AGENT_BROWSER_SOCKET_DIR", logs.path().to_str().unwrap());
    let site = Site::start().await;
    let mut state = DaemonState::new();
    let _viewer = open_form(&mut state, &site).await;
    // A heavy page in a background tab; the person stays on the form.
    assert_success(
        &command(
            &json!({ "action": "tab_new", "url": site.page("/busy") }),
            &mut state,
        )
        .await,
    );
    assert_success(
        &command(
            &json!({ "action": "tab_switch", "tabId": "t2" }),
            &mut state,
        )
        .await,
    );

    let controller = acquire(&mut state).await;
    let (entered, _) = sign_in(&mut state, &controller, 1, 600_000).await;
    assert_success(&entered);
    // Hand back while the restored heavy page loads again.
    site.hold_busy_pages(true);
    let loads = site.reports("load").len();
    let started = Instant::now();
    let released = command(&control("release", &controller), &mut state).await;
    let hand_back_time = started.elapsed();
    let session_log =
        std::fs::read_to_string(logs.path().join(format!("{}.log", state.session_id)))
            .unwrap_or_default();
    println!(
        "HAND_BACK_BUSY {}",
        json!({ "handBackMs": hand_back_time.as_millis(), "sessionLog": session_log })
    );
    assert_eq!(assert_success(&released)["status"], "released");
    assert!(
        hand_back_time < Duration::from_secs(8),
        "{hand_back_time:?}"
    );
    assert!(
        state.browser.is_some(),
        "automation did not come back: {session_log}"
    );
    assert!(
        !session_log.contains("did not quit on its own"),
        "{session_log}"
    );
    // The restored form's own request carries the cookies the site set
    // before the sign-in, its session cookie included: both relaunches kept
    // them while a tab was busy. The sign-in browser's own restored pages
    // may still report their loads after the release began.
    let mut seen = loads;
    let restored = loop {
        let report = site.wait_for_report("load", seen).await;
        if report["webdriver"] == "true" {
            break report;
        }
        seen += 1;
    };
    assert!(
        restored["cookie"].contains("ambit_session=1")
            && restored["cookie"].contains("ambit_sign_in=1"),
        "{restored:?}"
    );

    let url = command(&json!({ "action": "url" }), &mut state).await;
    if url["success"] != true {
        assert_eq!(url["code"], "browser_active_page_ambiguous", "{url:#}");
        assert!(url["data"]["tabs"].is_array(), "{url:#}");
    }
    // Every tab is restored; a busy one commits its address when it can.
    let restored: Vec<String> = ["/second", "/", "/busy"]
        .iter()
        .map(|path| site.page(path))
        .collect();
    let mut urls = Vec::new();
    for _ in 0..25 {
        let tabs = command(&json!({ "action": "tab_list" }), &mut state).await;
        urls = assert_success(&tabs)["tabs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tab| tab["url"].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        if restored.iter().all(|url| urls.contains(url)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(restored.iter().all(|url| urls.contains(url)), "{urls:?}");
    // Once the heavy page settles, the browser is observed as usual.
    site.hold_busy_pages(false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_success(&command(&json!({ "action": "snapshot" }), &mut state).await);
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// A site that remembers who visited: a lasting cookie on its page, a
/// session-only HttpOnly cookie for a person's browser (a page that reports
/// `navigator.webdriver` false), and what the page reads back from its
/// localStorage and IndexedDB.
struct CustodySite {
    origin: String,
    reports: Arc<Mutex<Vec<HashMap<String, String>>>>,
    server: tokio::task::JoinHandle<()>,
}

const CUSTODY_PAGE: &str = r#"<!doctype html><title>Custody fixture</title><body>custody
<script>
const open = indexedDB.open('custody', 1);
open.onupgradeneeded = () => open.result.createObjectStore('store');
open.onsuccess = () => {
  const read = open.result.transaction('store').objectStore('store').get('k');
  read.onsuccess = () => fetch('/report?' + new URLSearchParams({kind: 'load',
    webdriver: String(navigator.webdriver), ls: localStorage.getItem('token') || '',
    idb: read.result || ''}));
};
</script>"#;

const WRITE_STORAGE: &str = r#"(async () => {
  localStorage.setItem('token', 'ls-1');
  return await new Promise((resolve, reject) => {
    const open = indexedDB.open('custody', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('store');
    open.onsuccess = () => {
      const write = open.result.transaction('store', 'readwrite');
      write.objectStore('store').put('idb-1', 'k');
      write.oncomplete = () => resolve(true);
      write.onerror = () => reject(write.error);
    };
  });
})()"#;

impl CustodySite {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let reports: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::default();
        let recorded = reports.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut buffer = [0u8; 8192];
                    let size = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..size]).to_string();
                    let target = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let cookie = request
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .starts_with("cookie:")
                                .then(|| line[7..].trim().to_string())
                        })
                        .unwrap_or_default();
                    let (headers, body) = if let Some(query) = target.strip_prefix("/report?") {
                        let mut report: HashMap<String, String> =
                            url::form_urlencoded::parse(query.as_bytes())
                                .into_owned()
                                .collect();
                        report.insert("cookie".into(), cookie);
                        let person = report.get("webdriver").map(String::as_str) == Some("false");
                        recorded.lock().unwrap().push(report);
                        let set = if person {
                            "Set-Cookie: person=1; Path=/; HttpOnly; SameSite=Lax\r\n"
                        } else {
                            ""
                        };
                        (set, "")
                    } else if target == "/" {
                        (
                            "Content-Type: text/html\r\nSet-Cookie: kept=1; Path=/; Max-Age=86400; SameSite=Lax\r\n",
                            CUSTODY_PAGE,
                        )
                    } else {
                        ("", "")
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\n{headers}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            origin,
            reports,
            server,
        }
    }

    fn page(&self) -> String {
        format!("{}/", self.origin)
    }

    /// The `index`-th page load the site saw, once it arrives.
    async fn load(&self, index: usize) -> HashMap<String, String> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(report) = self
                .reports
                .lock()
                .unwrap()
                .iter()
                .filter(|report| report.get("kind").map(String::as_str) == Some("load"))
                .nth(index)
            {
                return report.clone();
            }
            assert!(
                Instant::now() < deadline,
                "load {index} never came: {:?}",
                self.reports.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn loads(&self) -> usize {
        self.reports
            .lock()
            .unwrap()
            .iter()
            .filter(|report| report.get("kind").map(String::as_str) == Some("load"))
            .count()
    }
}

impl Drop for CustodySite {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn tab_urls(tabs: &Value) -> Vec<String> {
    assert_success(tabs)["tabs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tab| tab["url"].as_str().map(str::to_string))
        .collect()
}

/// Unit 4a (contract `browser-profile-custody.md`): on one browser host the
/// agent stores state in a site and a person signs in (a session-only cookie
/// set in the browser without automation); the hand-back's graceful stop
/// packs the profile, which is exported with the host's stop. The host is
/// wiped. A fresh host imports the unit and its first launch is still signed
/// in (lasting and session cookies, localStorage, IndexedDB) with no tab of
/// the old host, and the person's browser there reports no automation. The
/// role is fixed per process, so the journey runs in its own process as a
/// browser host, with a throwaway home per host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_a_signed_in_profile_moves_to_a_fresh_host_and_stays_signed_in() {
    const CHILD: &str = "AMBIT_PROFILE_JOURNEY_SCRATCH";
    let Some(scratch) = std::env::var_os(CHILD).map(std::path::PathBuf::from) else {
        let scratch = tempfile::Builder::new()
            .prefix("ab-profile-journey-")
            .tempdir_in(std::env::var_os("TMPDIR").unwrap_or("/var/tmp".into()))
            .unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native::sign_in_e2e_tests::e2e_a_signed_in_profile_moves_to_a_fresh_host_and_stays_signed_in",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, scratch.path())
            .env(crate::native::workspace_role::VARIABLE, "browser_host")
            .status()
            .unwrap();
        assert!(status.success(), "the journey's process failed: {status}");
        return;
    };
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "HOME",
        "AGENT_BROWSER_NAMESPACE",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    env.remove("AGENT_BROWSER_NAMESPACE");
    let (first_home, second_home) = (scratch.join("first"), scratch.join("second"));
    std::fs::create_dir_all(&first_home).unwrap();
    std::fs::create_dir_all(&second_home).unwrap();
    let site = CustodySite::start().await;
    let unit = scratch.join("handed.tar");

    // The first host: an empty managed profile, the agent's storage and a
    // person's sign-in, packed by the hand-back's graceful stop.
    env.set("HOME", first_home.to_str().unwrap());
    let first_profile = first_home.join(".agent-browser/profile-host/profile");
    let mut state = DaemonState::new();
    let installed = command(&json!({"action":"profile_import","fresh":true}), &mut state).await;
    assert_eq!(assert_success(&installed)["installed"], true, "{installed}");
    assert_success(&command(&json!({"action":"navigate","url":site.page()}), &mut state).await);
    let automation = ChromeMain::observe(&state).await;
    assert_eq!(automation.user_data_dir(), first_profile.to_str().unwrap());
    assert_eq!(evaluate(&mut state, WRITE_STORAGE).await, true);
    let controller = acquire(&mut state).await;
    let loads = site.loads();
    let (entered, _) = sign_in(&mut state, &controller, 1, 600_000).await;
    assert_eq!(assert_success(&entered)["status"], "applied");
    let person = site.load(loads).await;
    assert_eq!(person["webdriver"], "false", "{person:?}");
    let started = Instant::now();
    let released = command(&control("release", &controller), &mut state).await;
    let hand_back = started.elapsed();
    assert_eq!(assert_success(&released)["status"], "released");
    assert!(first_home
        .join(".agent-browser/profile-host/unit.tar")
        .is_file());
    let exported = command(
        &json!({"action":"profile_export","archive":unit.to_str().unwrap(),"stop":true}),
        &mut state,
    )
    .await;
    let exported = assert_success(&exported).clone();
    assert!(state.browser.is_none(), "--stop leaves the browser stopped");
    assert_eq!(exported["bytes"], std::fs::metadata(&unit).unwrap().len());
    assert_eq!(exported["manifest"]["format"], "ambit.browser-profile.v1");
    let origins: Vec<&str> = exported["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["origin"].as_str())
        .collect();
    assert!(origins.contains(&"http://127.0.0.1"), "cookies: {exported}");
    assert!(
        origins.contains(&site.origin.as_str()),
        "IndexedDB: {exported}"
    );
    let unit_bytes = std::fs::read(&unit).unwrap();
    assert!(
        !exported["entries"].to_string().contains("person"),
        "the index names no cookie: {exported}"
    );
    drop(state);
    std::fs::remove_dir_all(&first_home).unwrap();

    // A fresh host: the unit restores a signed-in profile and no tab.
    env.set("HOME", second_home.to_str().unwrap());
    let second_profile = second_home.join(".agent-browser/profile-host/profile");
    let mut state = DaemonState::new();
    let installed = command(
        &json!({"action":"profile_import","archive":unit.to_str().unwrap()}),
        &mut state,
    )
    .await;
    assert_eq!(assert_success(&installed)["installed"], true, "{installed}");
    assert!(!unit.exists(), "the import consumed the unit");
    let first_tabs = tab_urls(&command(&json!({"action":"tab_list"}), &mut state).await);
    let restoring = ChromeMain::observe(&state).await;
    assert_eq!(restoring.user_data_dir(), second_profile.to_str().unwrap());
    assert!(
        restoring.has("--restore-last-session"),
        "session cookies restored"
    );
    assert!(
        !first_tabs.iter().any(|url| url.starts_with(&site.origin)),
        "no tab of the old host: {first_tabs:?}"
    );
    assert_eq!(first_tabs.len(), 1, "{first_tabs:?}");
    let loads = site.loads();
    assert_success(&command(&json!({"action":"navigate","url":site.page()}), &mut state).await);
    let restored = site.load(loads).await;
    assert!(
        restored["cookie"].contains("kept=1"),
        "lasting cookie: {restored:?}"
    );
    assert!(
        restored["cookie"].contains("person=1"),
        "session cookie: {restored:?}"
    );
    assert_eq!(restored["ls"], "ls-1", "{restored:?}");
    assert_eq!(restored["idb"], "idb-1", "{restored:?}");

    // The person's browser on the restored profile reports no automation.
    let controller = acquire(&mut state).await;
    let loads = site.loads();
    let (entered, _) = sign_in(&mut state, &controller, 1, 600_000).await;
    assert_eq!(assert_success(&entered)["status"], "applied");
    ChromeMain::observe(&state)
        .await
        .assert_without_automation();
    let person = site.load(loads).await;
    assert_eq!(person["webdriver"], "false", "{person:?}");
    assert!(person["cookie"].contains("person=1"), "{person:?}");
    let window = dump_window(&state, "restored-profile").await;
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    println!(
        "PROFILE_CUSTODY {}",
        json!({
            "handBackMs": hand_back.as_millis(),
            "unitBytes": unit_bytes.len(),
            "files": exported["manifest"]["files"],
            "entries": exported["entries"].as_array().map(Vec::len),
            "firstTabs": first_tabs,
            "window": window,
        })
    );
    assert_success(&command(&json!({ "action": "close" }), &mut state).await);
}

/// A real native-input sign-in, its session-only HTTP cookie, and a visible
/// account page survive graceful export/import into a fresh Host. A separate
/// fresh profile receives no login. No automation fills the human browser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_human_login_survives_profile_checkpoint_and_isolated_profile_stays_signed_out() {
    const TEST: &str = "native::sign_in_e2e_tests::e2e_human_login_survives_profile_checkpoint_and_isolated_profile_stays_signed_out";
    const CHILD: &str = "AMBIT_HUMAN_PROFILE_JOURNEY";
    let Some(scratch) = std::env::var_os(CHILD).map(std::path::PathBuf::from) else {
        let scratch = tempfile::Builder::new()
            .prefix("ab-human-profile-")
            .tempdir_in(std::env::var_os("TMPDIR").unwrap_or("/var/tmp".into()))
            .unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                TEST,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, scratch.path())
            .env(crate::native::workspace_role::VARIABLE, "browser_host")
            .status()
            .unwrap();
        assert!(
            status.success(),
            "native human-login journey failed: {status}"
        );
        return;
    };
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "HOME",
        "AGENT_BROWSER_NAMESPACE",
        "AGENT_BROWSER_REQUIRE_SANDBOX",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    env.remove("AGENT_BROWSER_NAMESPACE");
    let (url, mut seen, server) = credential_site().await;
    env.set("AGENT_BROWSER_REQUIRE_SANDBOX", "1");
    let account = format!("{url}account");
    let first = scratch.join("first");
    let restored = scratch.join("restored");
    let unrelated = scratch.join("unrelated");
    for home in [&first, &restored, &unrelated] {
        std::fs::create_dir_all(home).unwrap();
    }
    env.set("HOME", first.to_str().unwrap());
    let mut state = DaemonState::new();
    assert_success(&command(&json!({"action":"profile_import","fresh":true}), &mut state).await);
    assert_success(&command(&json!({"action":"navigate","url":url}), &mut state).await);
    assert!(!ChromeMain::observe(&state).await.has("--no-sandbox"));
    let automated = automated_form_page(&mut state).await;
    let center = evaluate(&mut state,"(()=>{const r=document.querySelector('[name=username]').getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2}})()").await;
    let (x, y, _) = window_point(
        &state,
        center["x"].as_f64().unwrap(),
        center["y"].as_f64().unwrap(),
    )
    .await;
    let controller = acquire(&mut state).await;
    let (entered, _) = sign_in(&mut state, &controller, 1, 600_000).await;
    assert_eq!(assert_success(&entered)["status"], "applied");
    let person = ChromeMain::observe(&state).await;
    person.assert_without_automation();
    assert!(!person.has("--no-sandbox"));
    let sequence =
        person_presses_the_username(&mut state, &controller, &mut seen, &automated, (x, y), 2)
            .await;
    person_signs_in_on_the_form(
        &mut state,
        &controller,
        &mut seen,
        &person,
        sequence,
        "nosecret-human-profile",
    )
    .await;
    let painted = Instant::now();
    let signed_in_window = loop {
        let path = dump_window(&state, "human-profile-signed-in").await;
        let pixels = image::open(&path).unwrap().to_rgb8();
        let pixel = pixels.get_pixel(pixels.width() / 2, pixels.height() - 32);
        if pixel[0] >= 230
            && pixel[0] <= 250
            && pixel[1] >= 250
            && pixel[2] >= 230
            && pixel[2] <= 250
        {
            break path;
        }
        assert!(
            painted.elapsed() < Duration::from_secs(8),
            "the human login success page did not paint"
        );
        tokio::task::yield_now().await;
    };
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    assert_success(&command(&json!({"action":"navigate","url":account}), &mut state).await);
    assert_eq!(
        evaluate(&mut state, "document.querySelector('h1').textContent").await,
        "Signed in"
    );
    assert!(!ChromeMain::observe(&state).await.has("--no-sandbox"));
    let archive = scratch.join("profile.tar");
    let receipt = assert_success(
        &command(
            &json!({"action":"profile_export","archive":archive.to_str().unwrap(),"stop":true}),
            &mut state,
        )
        .await,
    )
    .clone();
    drop(state);
    std::fs::remove_dir_all(&first).unwrap();

    env.set("HOME", restored.to_str().unwrap());
    let mut state = DaemonState::new();
    assert_success(
        &command(
            &json!({"action":"profile_import","archive":archive.to_str().unwrap()}),
            &mut state,
        )
        .await,
    );
    assert_success(&command(&json!({"action":"navigate","url":account}), &mut state).await);
    assert_eq!(
        evaluate(&mut state, "document.querySelector('h1').textContent").await,
        "Signed in"
    );
    evaluate(
        &mut state,
        "new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))",
    )
    .await;
    let restored_window = dump_window(&state, "human-profile-restored").await;
    assert_success(&command(&json!({"action":"close"}), &mut state).await);
    drop(state);

    env.set("HOME", unrelated.to_str().unwrap());
    let mut state = DaemonState::new();
    assert_success(&command(&json!({"action":"profile_import","fresh":true}), &mut state).await);
    assert_success(&command(&json!({"action":"navigate","url":account}), &mut state).await);
    assert_eq!(
        evaluate(&mut state, "document.querySelector('h1').textContent").await,
        "Sign in required"
    );
    evaluate(
        &mut state,
        "new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))",
    )
    .await;
    let unrelated_window = dump_window(&state, "human-profile-unrelated").await;
    assert_success(&command(&json!({"action":"close"}), &mut state).await);
    println!(
        "HUMAN_PROFILE_RETENTION {}",
        json!({"unitBytes":receipt["bytes"],"signedInWindow":signed_in_window,"restoredWindow":restored_window,"unrelatedWindow":unrelated_window,"restored":true,"unrelatedSignedIn":false})
    );
    server.abort();
}

/// The usernames Chrome saved for `realm` in `profile`'s password store
/// (`Default/Login Data`); a site the person told Chrome never to save for
/// is not one.
fn saved_usernames(profile: &std::path::Path, realm: &str) -> Vec<String> {
    let store = profile.join("Default/Login Data");
    if !store.exists() {
        return Vec::new();
    }
    super::profile_host::sqlite::rows(
        &store,
        &format!(
            "SELECT username_value FROM logins WHERE signon_realm = '{realm}' AND blacklisted_by_user = 0"
        ),
    )
    .expect("Chrome's password store reads")
    .into_iter()
    .filter_map(|row| match row.into_iter().next() {
        Some(super::profile_host::sqlite::Column::Text(username)) => Some(username),
        _ => None,
    })
    .collect()
}

/// After a successful sign-in, the person accepts Chrome's own offer to save
/// the password, as the offer's announcement tells them: Alt+Shift+A focuses
/// the offer Chrome showed without focus, Enter presses its default button,
/// Save. Answers the next input sequence and the windows Chrome showed
/// beside its own, for the evidence.
async fn person_accepts_chromes_save_offer(
    state: &mut DaemonState,
    controller: &str,
    person: &ChromeMain,
    sequence: u64,
) -> (u64, Vec<Value>) {
    let display = state.window_display().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let windows = loop {
        let windows: Vec<Value> = display
            .info()
            .await
            .unwrap()
            .windows
            .iter()
            .filter(|window| window.mapped && window.pid == Some(person.pid))
            .map(|window| {
                json!({"x":window.x,"y":window.y,"width":window.width,
                "height":window.height,"type":window.window_type})
            })
            .collect();
        if windows.len() > 1 || Instant::now() >= deadline {
            break windows;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let mut events = super::interaction::native_key_chord_events("a", Some(1 | 8));
    events.extend(super::interaction::native_key_chord_events("Enter", None));
    let sequence = person_presses(state, controller, sequence, events).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    eprintln!(
        "vault_offer_window={}",
        dump_window(state, "vault-offer").await.display()
    );
    (sequence, windows)
}

/// The sealed profile is the vault (PLAN O4). On a browser host whose Chrome
/// runs with `--password-store=basic` (no OS keyring), a person signs in on
/// the site through the private sign-in path and accepts Chrome's own offer
/// to save the password; the hand-back's graceful stop packs it into the
/// unit, `export --stop` hands that over and the host is wiped. A fresh host
/// imports the unit: its `Login Data` holds the password before Chrome first
/// starts, and Chrome fills the site's form from it for the person. A
/// conversation's profile, which the driver makes for one browser and
/// throws away, refuses to save the same sign-in. The role is fixed per
/// process, so each runs in its own, with a throwaway home.
fn vault_password() -> &'static str {
    if std::env::var_os("AMBIT_VAULT_SHORT_CREDENTIAL").is_some() {
        "1234" // Deliberate public nosecret fixture.
    } else {
        "nosecret café <&\" + \u{1f680}"
    }
}

/// The real CLI starts a fresh daemon with only the imported unit as its
/// credential source. Its replies cross the same output boundary as MCP.
async fn vault_cli(scratch: &std::path::Path, args: &[&str]) -> Value {
    let executable = std::env::var_os("AGENT_BROWSER_TEST_CLI")
        .expect("the vault journey needs the matching CLI beside its test harness");
    let mut command = tokio::process::Command::new(executable);
    command
        .args(["--session", "v", "--json"])
        .args(args)
        .env("HOME", scratch.join("cli-home"))
        .env("AGENT_BROWSER_SOCKET_DIR", scratch.join("s"))
        .env("AGENT_BROWSER_NAMESPACE", "v")
        .env("AGENT_BROWSER_REQUIRE_SANDBOX", "1")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(45), command.output())
        .await
        .expect("the vault CLI command finished")
        .expect("the matching vault CLI runs");
    let response: Value =
        serde_json::from_slice(&output.stdout).expect("the vault CLI answered one JSON envelope");
    let code = response["code"]
        .as_str()
        .filter(|code| {
            code.len() <= 64
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
        .unwrap_or("no_native_code");
    assert!(
        output.status.success() && response["success"] == true,
        "the vault CLI action {} answered {code} with exit {:?}",
        args[0],
        output.status.code()
    );
    response["data"].clone()
}

fn vault_agent_frames(action: &str, directory: &std::path::Path) -> [Value; 3] {
    [
        json!({"action":"ambit_browser_agent","type":"hello","id":1,"protocol":1,
            "channel":uuid::Uuid::new_v4().to_string(),"actionId":action,"ownerGeneration":"1",
            "binding":{"version":1,"namespace":"v","session":"v","requireSandbox":true,"browserHost":true}}),
        json!({"action":"ambit_browser_agent","type":"site_sessions.offer","id":2,"sites":[]}),
        json!({"action":"ambit_browser_agent","type":"sequence","id":1234,"actionId":action,
            "ownerGeneration":"1","directory":directory,"steps":[{"op":"agent_browser_eval","arguments":{
                "script":"JSON.stringify([document.forms[0].password.value,...window.vaultFixtureCanaries].flatMap(value=>[value,encodeURIComponent(value),new URLSearchParams({p:value}).toString().slice(2),Array.from(value,c=>'&#'+c.codePointAt(0)+';').join(''),JSON.stringify(value)]))"}},
                {"op":"agent_browser_eval","arguments":{"script":"'Ordinary control data'"}}]}),
    ]
}

#[test]
fn vault_agent_fixture_frames_follow_the_native_protocol() {
    let frames = vault_agent_frames(
        &uuid::Uuid::new_v4().to_string(),
        std::path::Path::new("/vault-fixture"),
    );
    for frame in frames {
        assert!(
            super::agent_channel::frame::Frame::parse(&frame).is_ok(),
            "the vault fixture sends a valid native frame"
        );
    }
}

/// The host hands the same real daemon to an agent channel before the CLI
/// observes its network again. The short fixture also equals a protocol id;
/// no credential input supplies it to the registry.
async fn vault_agent_output_is_redacted(scratch: &std::path::Path, password: &str) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (scratch, password);
        panic!("the managed Linux vault fixture requires Unix sockets");
    }
    #[cfg(unix)]
    {
        use tokio::io::AsyncBufReadExt;
        let socket = tokio::net::UnixStream::connect(scratch.join("s/namespaces/v/run/v.sock"))
            .await
            .unwrap();
        let (reader, mut writer) = socket.into_split();
        let mut reader = tokio::io::BufReader::new(reader);
        let action = uuid::Uuid::new_v4().to_string();
        let directory = scratch.join("a");
        std::fs::create_dir(&directory).unwrap();
        let frames = vault_agent_frames(&action, &directory);
        let mut response = Value::Null;
        for frame in frames {
            let mut bytes = serde_json::to_vec(&frame).unwrap();
            bytes.push(b'\n');
            writer.write_all(&bytes).await.unwrap();
            let mut line = String::new();
            let read = tokio::time::timeout(Duration::from_secs(45), reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(
                read, 0,
                "the native agent replied before closing its socket"
            );
            response = serde_json::from_str(&line).unwrap();
            assert_eq!(
                response["id"], frame["id"],
                "the agent reply matched its frame"
            );
            assert_eq!(
                response["success"], true,
                "the agent handoff frame succeeded (code {})",
                response["code"]
            );
        }
        let result = response.pointer("/steps/0/result/structuredContent/response/data/result");
        let values = result
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str::<Value>(text).ok());
        let forms = values.as_ref().and_then(Value::as_array);
        let ordinary_unchanged = response
            .pointer("/steps/1/result/structuredContent/response/data/result")
            .is_some_and(|value| value == "Ordinary control data");
        let originals: Vec<String> = [password, "nosecret-acc", "nosecret-prof"]
            .into_iter()
            .flat_map(|password| {
                let form = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("p", password)
                    .finish();
                let form = form[2..].to_owned();
                [
                    password.to_owned(),
                    form.replace('+', "%20"),
                    form,
                    password
                        .chars()
                        .map(|c| format!("&#{};", u32::from(c)))
                        .collect(),
                    serde_json::to_string(password).unwrap(),
                ]
            })
            .collect();
        let native = response.pointer("/steps/0/result/structuredContent/response");
        println!(
            "VAULT_AGENT {}",
            json!({
            "stepIsError":response["steps"][0]["result"]["isError"],
            "stepHasInlineResult":native.is_some(),
                "nativeSuccess":native.map(|native|native["success"].clone()),
                "nativeCode":native.map(|native|native["code"].clone()),
                "resultKind":result.map(|value|match value {Value::Null=>"null",Value::Bool(_)=>"boolean",Value::Number(_)=>"number",Value::String(_)=>"string",Value::Array(_)=>"array",Value::Object(_)=>"object"}),
                "forms":forms.map(Vec::len),
                "ordinaryUnchanged":ordinary_unchanged,
                "credentialIdentityPreserved":response["id"] == 1234,
                "originalsPresent":forms.map(|forms|forms.iter().zip(&originals).map(|(value,original)|value.as_str().is_some_and(|value|value.contains(original))).collect::<Vec<_>>()),
                "markersPresent":forms.map(|forms|forms.iter().map(|value|value.as_str().is_some_and(|value|value.contains("[redacted credential]"))).collect::<Vec<_>>()),
                "anyCanaryText":response.to_string().contains("nosecret")
            })
        );
        ordinary_unchanged
            && values
                .as_ref()
                .and_then(Value::as_array)
                .is_some_and(|forms| {
                    forms.len() == 15
                        && forms.chunks_exact(5).all(|forms| {
                            forms[..4]
                                .iter()
                                .all(|value| value == "[redacted credential]")
                                && forms[4]
                                    == serde_json::to_string("[redacted credential]").unwrap()
                        })
                })
    }
}

// nosecret: a public synthetic value absent from all launch stores.
const LATE_VAULT_PASSWORD: &str = "nosecret-late-native-store-17";

async fn change_owned_chromes_password(scratch: &std::path::Path, profile_name: &str) -> Value {
    // This profile was created by vault_cli in this fixture's private HOME.
    // The setup connection never goes through the daemon or its registry.
    let active = std::fs::read_to_string(vault_cli_profile(scratch).join("DevToolsActivePort"))
        .expect("the owned synthetic Chrome advertises its private automation endpoint");
    let mut lines = active.lines();
    let port = lines.next().unwrap().parse::<u16>().unwrap();
    let path = lines.next().unwrap();
    assert!(path.starts_with("/devtools/browser/"));
    let client = super::cdp::client::CdpClient::connect(&format!("ws://127.0.0.1:{port}{path}"))
        .await
        .unwrap_or_else(|_| {
            panic!("the fixture's own synthetic Chrome accepts its setup connection")
        });
    let target = client
        .send_command(
            "Target.createTarget",
            Some(json!({"url":"chrome://password-manager/passwords","hidden":true,"background":true})),
            None,
        )
        .await
        .unwrap();
    let target = target["targetId"].as_str().unwrap();
    let attached = client
        .send_command(
            "Target.attachToTarget",
            Some(json!({"targetId":target,"flatten":true})),
            None,
        )
        .await
        .unwrap();
    let session = attached["sessionId"].as_str().unwrap();
    let expression = format!(
        r#"(async () => {{
          if (document.readyState !== 'complete') await new Promise(resolve =>
            window.addEventListener('load', resolve, {{once:true}}));
          const api = chrome.passwordsPrivate;
          if (!api) return {{available:false}};
          const entries = (await api.getSavedPasswordList()).filter(entry => entry.username === 'fixture');
          if (entries.length !== 1) return {{available:true, entries:entries.length, changed:false}};
          const expected = {};
          const changed = await new Promise(resolve => {{
            const finish = changed => {{ clearTimeout(deadline); api.onSavedPasswordsListChanged.removeListener(listener); resolve(changed); }};
            const listener = () => finish(true);
            const deadline = setTimeout(() => finish(false), 8000);
            api.onSavedPasswordsListChanged.addListener(listener);
            api.changeCredential({{...entries[0],password:expected}}).catch(() => finish(false));
          }});
          const started = performance.now();
          const details = await api.requestCredentialsDetails([entries[0].id]);
          const firstReadMillis = performance.now() - started;
          const current = (await api.getSavedPasswordList()).filter(entry => entry.username === 'fixture');
          const currentDetails = current.length === 1 ? await api.requestCredentialsDetails([current[0].id]) : [];
          return {{available:true, entries:entries.length, changed,
            nativeReadMatches:details.length === 1 && details[0].password === expected,
            nativeReadMillis:firstReadMillis,
            currentEntries:current.length, currentDetails:currentDetails.length,
            oldIdStillCurrent:current.length === 1 && current[0].id === entries[0].id,
            nativeFreshReadMatches:currentDetails.length === 1 && currentDetails[0].password === expected,
            nativeBothReadsMillis:performance.now() - started}};
        }})()"#,
        serde_json::to_string(LATE_VAULT_PASSWORD).unwrap()
    );
    let response = client
        .send_command(
            "Runtime.evaluate",
            Some(json!({"expression":expression,"awaitPromise":true,"returnByValue":true})),
            Some(session),
        )
        .await
        .unwrap_or_else(|_| panic!("Chrome's native synthetic store mutation answered"));
    let result = response["result"]["value"].clone();
    client
        .send_command("Target.closeTarget", Some(json!({"targetId":target})), None)
        .await
        .unwrap();
    let started = Instant::now();
    let store = vault_cli_profile(scratch)
        .join(profile_name)
        .join("Login Data");
    let rows = super::profile_host::sqlite::rows(&store, "SELECT password_value FROM logins");
    // nosecret: independently encoded basic-store ciphertext for the fixture.
    let expected = b"v10\x84\xec\xcf\x4f\x08\x80\x5d\xeb\x91\xdf\xf1\xb6\xd7\xff\x15\x89\xa0\xc3\xc2\x34\x9b\x1f\xe4\x8c\x6d\x53\x6f\xd1\x26\x70\x88\xe2";
    let has_expected = rows.as_ref().is_ok_and(|rows| {
        rows.iter().any(|row| {
            matches!(row.as_slice(), [super::profile_host::sqlite::Column::Blob(value)] if value.as_slice() == expected)
        })
    });
    println!(
        "VAULT_RUNTIME_FILE_READ {}",
        json!({"readable":rows.is_ok(),"newValuePresent":has_expected,
            "filePresent":store.is_file(),"queryFailed":matches!(rows,Err("the profile's database could not be read")),
            "rows":rows.as_ref().ok().map(Vec::len),"readMicros":started.elapsed().as_micros()})
    );
    println!("VAULT_RUNTIME_NATIVE_READ {}", result);
    assert_eq!(result["available"], true);
    assert_eq!(result["entries"], 1);
    assert_eq!(result["changed"], true);
    assert_eq!(result["nativeReadMatches"], true);
    result
}

fn vault_cli_profile(scratch: &std::path::Path) -> std::path::PathBuf {
    scratch.join("cli-home/.agent-browser/namespaces/v/state/profile-host/profile")
}

#[test]
fn vault_cli_profile_uses_the_native_namespace_state_root() {
    let scratch = tempfile::tempdir().unwrap();
    let env = EnvGuard::new(&["HOME", "AGENT_BROWSER_NAMESPACE"]);
    env.set("HOME", scratch.path().join("cli-home").to_str().unwrap());
    env.set("AGENT_BROWSER_NAMESPACE", "v");
    assert_eq!(
        vault_cli_profile(scratch.path()),
        super::state::get_state_dir().join("profile-host/profile")
    );
}

async fn imported_vault_output_is_redacted(
    scratch: &std::path::Path,
    unit: &std::path::Path,
    profile_name: &str,
    url: &str,
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
) {
    std::fs::create_dir_all(scratch.join("cli-home")).unwrap();
    std::fs::create_dir_all(scratch.join("s")).unwrap();
    let source = scratch.join("source-profile");
    std::fs::create_dir(&source).unwrap();
    super::profile_host::unit::unpack(&mut std::fs::File::open(unit).unwrap(), &source, u32::MAX)
        .unwrap();
    if profile_name != "Default" {
        std::fs::rename(source.join("Default"), source.join(profile_name)).unwrap();
        let local_state = source.join("Local State");
        let mut preferences: Value =
            serde_json::from_slice(&std::fs::read(&local_state).unwrap()).unwrap();
        preferences["profile"]["last_used"] = json!(profile_name);
        preferences["profile"]["last_active_profiles"] = json!([profile_name]);
        let cache = preferences["profile"]["info_cache"]
            .as_object_mut()
            .unwrap();
        let profile = cache.remove("Default").unwrap();
        cache.insert(profile_name.into(), profile);
        std::fs::write(local_state, serde_json::to_vec(&preferences).unwrap()).unwrap();
    }
    // SQLite's own backup preserves Chrome's real schema and committed WAL.
    // Only test setup invokes Python; the driver never starts a decrypt process.
    let script = scratch.join("vault-stores.py");
    std::fs::write(&script, include_str!("test_fixtures/vault-stores.py")).unwrap();
    let prepared = std::process::Command::new("python3")
        .arg(script)
        .arg(&source)
        .arg(profile_name)
        .output()
        .unwrap();
    assert!(
        prepared.status.success(),
        "the synthetic stores were prepared"
    );
    let imported = scratch.join("cli-unit.tar");
    super::profile_host::unit::pack(&source, &mut std::fs::File::create(&imported).unwrap())
        .unwrap();
    vault_cli(
        scratch,
        &["profile", "import", "--archive", imported.to_str().unwrap()],
    )
    .await;
    vault_cli(scratch, &["open", &format!("{url}?verify")]).await;
    let late = std::env::var_os("AMBIT_VAULT_LATE_STORE_PROBE").is_some();
    let password = if late {
        // Chrome exposes saved values to the page after actual user input,
        // as in the ordinary imported-vault journey below.
        vault_cli(scratch, &["snapshot"]).await;
        vault_cli(scratch, &["press", "Tab"]).await;
        let before = vault_cli(scratch, &["eval", "Boolean(document.forms[0].password.value) && document.forms[0].password.matches(':autofill')"]).await;
        assert_eq!(
            before["result"], true,
            "Chrome autofilled before the new store commit"
        );
        let committed = change_owned_chromes_password(scratch, profile_name).await;
        println!("VAULT_RUNTIME_COMMIT {}", committed);
        println!("VAULT_RUNTIME_STAGE reopen_blank");
        vault_cli(scratch, &["open", "about:blank"]).await;
        println!("VAULT_RUNTIME_STAGE reopen_form");
        vault_cli(scratch, &["open", &format!("{url}?verify")]).await;
        LATE_VAULT_PASSWORD
    } else {
        vault_password()
    };
    vault_cli(scratch, &["network", "requests"]).await;
    vault_cli(scratch, &["snapshot"]).await;
    vault_cli(scratch, &["press", "Tab"]).await;
    let script = r#"(async () => {
      const field = document.forms[0].password;
      const password = field.value;
      const passwords = [password, ...window.vaultFixtureCanaries];
      for (const [i, value] of passwords.entries()) {
        await fetch('/vault-observed?' + new URLSearchParams({i,password:value}));
      }
      return {filled:password.length > 0, autofilled:field.matches(':autofill'),
        embedded:'credential=' + password + ';done', control:'Ordinary control data', forms:passwords.flatMap(value => [
        value, encodeURIComponent(value), new URLSearchParams({p:value}).toString().slice(2),
        Array.from(value, c=>'&#'+c.codePointAt(0)+';').join(''), JSON.stringify(value)])};
    })()"#;
    let evaluated = vault_cli(scratch, &["eval", script]).await;
    let agent_redacted = vault_agent_output_is_redacted(scratch, password).await;
    let requests = vault_cli(
        scratch,
        &["network", "requests", "--filter", "vault-observed"],
    )
    .await;
    vault_cli(scratch, &["close"]).await;

    println!(
        "VAULT_FILL {}",
        json!({"profile":profile_name,"filled":evaluated["result"]["filled"],
        "autofilled":evaluated["result"]["autofilled"]})
    );

    let site_received = tokio::time::timeout(Duration::from_secs(8), async {
        let expected = [password, "nosecret-acc", "nosecret-prof"];
        let mut received = [false; 3];
        while let Some(path) = seen.recv().await {
            if let Some(query) = path.strip_prefix("/vault-observed?") {
                let values: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();
                if let Some(index) = values
                    .get("i")
                    .and_then(|index| index.parse::<usize>().ok())
                {
                    if let Some(wanted) = expected.get(index) {
                        received[index] =
                            values.get("password").is_some_and(|value| value == wanted);
                    }
                }
                if received.iter().all(|received| *received) {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    let marker = "[redacted credential]";
    let embedded_redacted = evaluated["result"]["embedded"] == format!("credential={marker};done");
    let ordinary_unchanged = evaluated["result"]["control"] == "Ordinary control data";
    let forms = evaluated["result"]["forms"].as_array();
    let eval_redacted = forms.is_some_and(|forms| {
        forms.len() == 15
            && forms.chunks_exact(5).all(|forms| {
                forms[..4].iter().all(|value| value == marker)
                    && forms[4] == serde_json::to_string(marker).unwrap()
            })
    });
    let network_redacted = requests["requests"].as_array().is_some_and(|requests| {
        requests.len() == 3
            && requests.iter().all(|request| {
                request["url"].as_str().is_some_and(|url| {
                    url.contains(marker) && !url.contains("nosecret") && !url.contains(password)
                })
            })
    });
    println!(
        "VAULT_OUTPUT {}",
        json!({"profile":profile_name,"stores":3,"syntheticAccountStore":true,
        "freshProcess":true,"siteReceived":site_received,
        "filled":evaluated["result"]["filled"],"autofilled":evaluated["result"]["autofilled"],
        "shortCredential":password.len() < 8,"runtimeArrival":late,"evalEmbeddedRedacted":embedded_redacted,
        "ordinaryUnchanged":ordinary_unchanged,
        "evalRedacted":eval_redacted,"agentRedacted":agent_redacted,"networkRedacted":network_redacted})
    );
    assert!(
        site_received
            && evaluated["result"]["filled"] == true
            && evaluated["result"]["autofilled"] == true,
        "the fresh daemon's Chrome autofilled the imported vault password"
    );
    assert!(
        embedded_redacted && ordinary_unchanged,
        "the saved vault password is masked inside eval data while ordinary data is unchanged"
    );
    assert!(
        network_redacted,
        "the saved vault password escaped network output"
    );
    assert!(
        eval_redacted,
        "the saved vault password escaped eval output"
    );
    assert!(
        agent_redacted,
        "the agent did not confirm masked saved-vault output after handoff"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_a_short_password_chrome_saved_on_a_host_stays_redacted() {
    let env = EnvGuard::new(&["AMBIT_VAULT_SHORT_CREDENTIAL"]);
    env.set("AMBIT_VAULT_SHORT_CREDENTIAL", "1");
    vault_journey().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_a_late_password_store_commit_stays_redacted_after_native_autofill() {
    let env = EnvGuard::new(&["AMBIT_VAULT_LATE_STORE_PROBE"]);
    env.set("AMBIT_VAULT_LATE_STORE_PROBE", "1");
    vault_journey().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn e2e_a_password_chrome_saved_on_a_host_fills_on_a_fresh_host_and_a_conversation_saves_none()
{
    vault_journey().await;
}

async fn vault_journey() {
    const CHILD: &str = "AMBIT_VAULT_JOURNEY_SCRATCH";
    let Some(scratch) = std::env::var_os(CHILD).map(std::path::PathBuf::from) else {
        let failed: Vec<_> = ["browser_host", "code"]
            .into_iter()
            .filter(|role| {
                let scratch = tempfile::Builder::new()
                    .prefix("ab-vault-journey-")
                    .tempdir_in(std::env::var_os("TMPDIR").unwrap_or("/var/tmp".into()))
                    .unwrap();
                !std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "native::sign_in_e2e_tests::e2e_a_password_chrome_saved_on_a_host_fills_on_a_fresh_host_and_a_conversation_saves_none",
                        "--ignored",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(CHILD, scratch.path())
                    .env(crate::native::workspace_role::VARIABLE, role)
                    .status()
                    .unwrap()
                    .success()
            })
            .collect();
        assert!(
            failed.is_empty(),
            "the journeys whose process failed: {failed:?}"
        );
        return;
    };
    let env = EnvGuard::new(&[
        "AGENT_BROWSER_WINDOW_STREAM",
        "DISPLAY",
        "HOME",
        "AGENT_BROWSER_NAMESPACE",
    ]);
    env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
    env.set("DISPLAY", "");
    env.remove("AGENT_BROWSER_NAMESPACE");
    let host = super::workspace_role::current().unwrap().is_browser_host();
    let (first_home, second_home) = (scratch.join("first"), scratch.join("second"));
    std::fs::create_dir_all(&first_home).unwrap();
    std::fs::create_dir_all(&second_home).unwrap();
    let (url, mut seen, server) = credential_site().await;
    let unit = scratch.join("handed.tar");

    // A person signs in through the private sign-in path and accepts
    // Chrome's offer to save the password.
    env.set("HOME", first_home.to_str().unwrap());
    let mut state = DaemonState::new();
    if host {
        let installed = command(&json!({"action":"profile_import","fresh":true}), &mut state).await;
        assert_eq!(assert_success(&installed)["installed"], true, "{installed}");
    }
    assert_success(&command(&json!({"action":"navigate","url":url}), &mut state).await);
    let profile = std::path::PathBuf::from(ChromeMain::observe(&state).await.user_data_dir());
    if host {
        assert_eq!(
            profile,
            first_home.join(".agent-browser/profile-host/profile")
        );
    }
    let automated_page = automated_form_page(&mut state).await;
    let (x, y, _) = window_point(&state, 100.0, 70.0).await;
    while seen.try_recv().is_ok() {}
    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 600_000).await.0);
    let person = ChromeMain::observe(&state).await;
    person.assert_without_automation();
    assert!(
        person.has("--password-store=basic"),
        "no OS keyring holds the password"
    );
    let sequence = person_presses_the_username(
        &mut state,
        &controller,
        &mut seen,
        &automated_page,
        (x, y),
        2,
    )
    .await;
    let sequence = person_signs_in_on_the_form(
        &mut state,
        &controller,
        &mut seen,
        &person,
        sequence,
        vault_password(),
    )
    .await;
    let (_, offered) =
        person_accepts_chromes_save_offer(&mut state, &controller, &person, sequence).await;
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    let saved = saved_usernames(&profile, &url);
    if !host {
        assert_eq!(
            saved,
            Vec::<String>::new(),
            "a conversation's profile saves no password; Chrome showed {offered:?}"
        );
        println!(
            "VAULT {}",
            json!({"role":"code","offered":offered,"saved":saved})
        );
        assert_success(&command(&json!({"action":"close"}), &mut state).await);
        server.abort();
        return;
    }
    let exported = command(
        &json!({"action":"profile_export","archive":unit.to_str().unwrap(),"stop":true}),
        &mut state,
    )
    .await;
    assert_eq!(
        assert_success(&exported)["manifest"]["format"],
        "ambit.browser-profile.v1",
        "{exported}"
    );
    assert_eq!(
        saved_usernames(&profile, &url),
        ["fixture"],
        "Chrome saved the password in the host's profile; Chrome showed {offered:?}"
    );
    drop(state);
    std::fs::remove_dir_all(&first_home).unwrap();
    for (directory, profile) in [("d", "Default"), ("p", "Profile 1")] {
        imported_vault_output_is_redacted(
            &scratch.join(directory),
            &unit,
            profile,
            &url,
            &mut seen,
        )
        .await;
    }

    // A fresh host: the unit carries the password store, and Chrome fills
    // the site's form from it for the person.
    env.set("HOME", second_home.to_str().unwrap());
    let mut state = DaemonState::new();
    let installed = command(
        &json!({"action":"profile_import","archive":unit.to_str().unwrap()}),
        &mut state,
    )
    .await;
    assert_eq!(assert_success(&installed)["installed"], true, "{installed}");
    let imported = second_home.join(".agent-browser/profile-host/profile");
    assert_eq!(
        saved_usernames(&imported, &url),
        ["fixture"],
        "the imported profile's Login Data holds the password before Chrome starts"
    );
    let verify = format!("{url}?verify");
    assert_success(&command(&json!({"action":"navigate","url":verify}), &mut state).await);
    let automated_page = automated_form_page(&mut state).await;
    let (x, y, _) = window_point(&state, 100.0, 70.0).await;
    while seen.try_recv().is_ok() {}
    let controller = acquire(&mut state).await;
    assert_success(&sign_in(&mut state, &controller, 1, 600_000).await.0);
    let person = ChromeMain::observe(&state).await;
    person.assert_without_automation();
    assert_eq!(person.user_data_dir(), imported.to_str().unwrap());
    // The press on the username opens Chrome's list of saved sign-ins; the
    // person takes the first, closes the list and submits. A form Chrome
    // filled when it loaded shows its values to the page once the person
    // acts, and taking the same sign-in again changes nothing, so the page
    // reports what its fields hold when it is submitted too.
    let sequence = person_presses_the_username(
        &mut state,
        &controller,
        &mut seen,
        &automated_page,
        (x, y),
        2,
    )
    .await;
    let mut events = super::interaction::native_key_chord_events("ArrowDown", None);
    events.extend(super::interaction::native_key_chord_events("Enter", None));
    events.extend(super::interaction::native_key_chord_events("Escape", None));
    events.extend(super::interaction::native_key_chord_events("Enter", None));
    person_presses(&mut state, &controller, sequence, events).await;
    let filled = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(path) = seen.recv().await {
            let Some(query) = path.strip_prefix("/values?") else {
                continue;
            };
            let values: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
            if values.get("password").map(String::as_str) == Some(vault_password()) {
                return values;
            }
        }
        panic!("fixture server stopped");
    })
    .await;
    if filled.is_err() {
        eprintln!(
            "vault_fill_window={}",
            dump_window(&state, "vault-fill-failed").await.display()
        );
    }
    let filled = filled.expect("Chrome filled the site's form from the imported profile");
    assert_eq!(filled["username"], "fixture", "{filled:?}");
    assert_eq!(
        assert_success(&command(&control("release", &controller), &mut state).await)["status"],
        "released"
    );
    println!(
        "VAULT {}",
        json!({"role":"browser_host","offered":offered,"filled":{"why":filled["why"],"autofilled":filled["autofilled"]}})
    );
    assert_success(&command(&json!({"action":"close"}), &mut state).await);
    server.abort();
}
