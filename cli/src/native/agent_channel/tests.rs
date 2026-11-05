//! The channel's protocol over real connections, with a scripted browser:
//! what a frame does from its arrival to its reply and its ledger entry.
//! The daemon's own browser behind it is proven against a real Chrome by
//! `e2e_agent_channel` in `cli/tests`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::Notify;

use super::*;

const CHANNEL_A: &str = "5b0c0b1e-6f0a-4c1c-9d59-0e3f2b7a9c11";
const CHANNEL_B: &str = "5b0c0b1e-6f0a-4c1c-9d59-0e3f2b7a9c22";
const CHANNEL_C: &str = "5b0c0b1e-6f0a-4c1c-9d59-0e3f2b7a9c33";
const ACTION: &str = "8c1f0e2a-3b4c-4d5e-8f60-718293a4b5c6";

#[test]
fn program_transport_admission_has_only_exact_native_owner_coordinates() {
    let valid = json!({"action":PROGRAM_ACTION,"protocol":1,"channel":CHANNEL_A,
        "actionId":ACTION,"ownerGeneration":"9223372036854775807",
        "programId":"01234567-89ab-4cde-8fab-0123456789ab"});
    assert!(ProgramTransportWire::read(valid.clone()).is_ok());
    for (field, invalid) in [
        ("protocol", json!(2)),
        ("action", json!("launch")),
        ("channel", json!("00000000-0000-0000-0000-000000000000")),
        ("ownerGeneration", json!("01")),
        ("ownerGeneration", json!("9223372036854775808")),
        ("programId", json!("not-a-program")),
        ("endpoint", json!("ws://127.0.0.1:19/arbitrary")),
    ] {
        let mut request = valid.clone();
        request[field] = invalid;
        assert!(ProgramTransportWire::read(request).is_err(), "{field}");
    }
}

/// A browser whose steps do what the test says: `agent_browser_get_url`
/// fails, `agent_browser_wait_ms` waits for the test's go-ahead, and
/// `agent_browser_get_html` answers with as many bytes as its selector says.
#[derive(Default)]
struct Scripted {
    values: crate::native::site_sessions::redaction::Redaction,
    landed: Option<Value>,
    result_text: Option<String>,
    field_states: Option<Value>,
    custody: Option<tokio::sync::broadcast::Sender<(ChannelId, Value)>>,
    ran: StdMutex<Vec<String>>,
    started: Notify,
    custody_closed: Notify,
    go: Notify,
    /// Each channel told it ended, with how many steps had run by then.
    ended: StdMutex<Vec<(String, usize)>>,
    cleanup_fails: bool,
}

impl Scripted {
    fn ran(&self) -> Vec<String> {
        self.ran.lock().unwrap().clone()
    }

    fn ended(&self) -> Vec<(String, usize)> {
        self.ended.lock().unwrap().clone()
    }
}

impl Browser for Scripted {
    fn conceal(&self, value: &str) {
        self.values.register(value);
    }

    fn redact(&self, value: &mut Value) {
        self.values.scrub_protocol(value);
    }

    fn redact_step(&self, op: &str, value: &mut Value) {
        self.values.scrub_tool(value, op);
    }
    async fn action_files(
        &self,
        _: ChannelId,
        owner: Owner,
        files: Option<Vec<crate::native::playwright::files::Receipt>>,
        _: &Ledger,
    ) -> Result<Value, String> {
        self.go.notify_one();
        Ok(match files {
            Some(files) => json!({"actionId":owner.action.to_string(),"registered":files.len()}),
            None => json!({"actionId":owner.action.to_string(),"released":true}),
        })
    }
    async fn program_request(
        &self,
        _: ChannelId,
        _: Owner,
        request: crate::native::playwright::remote::Request,
        _: &Ledger,
    ) -> Result<Value, String> {
        match request {
            crate::native::playwright::remote::Request::Status { .. }
            | crate::native::playwright::remote::Request::Close { .. } => {
                self.go.notify_one();
                Ok(json!({"state":"closed","nativeInputSettled":true}))
            }
            _ => Err("The scripted browser serves only the tested metadata request.".into()),
        }
    }
    fn custody_events(&self) -> Option<tokio::sync::broadcast::Receiver<(ChannelId, Value)>> {
        self.custody.as_ref().map(|events| events.subscribe())
    }

    async fn site_request(
        &self,
        _: ChannelId,
        request: SiteRequest,
        _: Arc<Ledger>,
    ) -> Result<Value, &'static str> {
        match request {
            SiteRequest::Refuse { site, .. } => {
                self.go.notify_one();
                Ok(json!({"site":site,"attached":false}))
            }
            SiteRequest::Attach { site, .. } => Ok(json!({"site":site,"attached":true})),
            _ => Err("The scripted browser serves only the tested custody request."),
        }
    }

    async fn step(&self, frame: &FrameContext<'_>, step: &PreparedStep) -> StepRecord {
        self.ran.lock().unwrap().push(step.op.clone());
        if step.op == "agent_browser_wait_ms" {
            if let Some(events) = &self.custody {
                let _=events.send((frame.channel,json!({"type":"site_session.need",
                    "requestId":"11111111-1111-4111-8111-111111111111","site":"https://example.com","pageGeneration":"g"})));
            }
        }
        let text = match step.op.as_str() {
            "agent_browser_wait_ms" => {
                self.started.notify_one();
                self.go.notified().await;
                "waited".to_string()
            }
            "agent_browser_get_html" => {
                let size: usize = step.call.command["selector"]
                    .as_str()
                    .and_then(|size| size.trim_start_matches('#').parse().ok())
                    .unwrap_or(1);
                "h".repeat(size)
            }
            op => op.to_string(),
        };
        let text = self.result_text.as_ref().cloned().unwrap_or(text);
        let succeeded = step.op != "agent_browser_get_url";
        let response = if succeeded {
            json!({ "success": true, "data": { "text": text } })
        } else {
            json!({ "success": false, "error": "No page.", "code": "browser_operation_failed" })
        };
        StepRecord {
            op: step.op.clone(),
            result: json!({ "isError": !succeeded,
                "content": [{ "type": "text", "text": text }],
                "structuredContent": { "response": response } }),
            succeeded,
            landed: self.landed.clone(),
            timing: StepTiming {
                queue_us: 10,
                op_us: 100,
                motion_us: 0,
            },
        }
    }

    async fn finish(&self, frame: &FrameContext<'_>, asks: &Asks<'_>) -> Finish {
        Finish {
            browser: json!({ "namespace": frame.binding.namespace,
                "session": frame.binding.session,
                "page": { "targetId": "T", "loaderId": "L", "pageGeneration": "G",
                    "url": "https://example.test/", "title": "Example" },
                "capture": { "status": if asks.capture { "taken" } else { "not_requested" } } }),
            observation: asks.observe.then(|| {
                json!({ "viewport": { "width": 800, "height": 600 },
                    "candidates": [], "omitted": 0, "frames": [], "canvasCoverage": 0 })
            }),
            resolved: (!asks.resolve.is_empty()).then(|| json!([])),
            field_states: (!asks.fields.is_empty())
                .then(|| self.field_states.clone().unwrap_or_else(|| json!([]))),
            queue_us: 5,
            observe_us: 50,
        }
    }

    async fn channel_closed(&self, _: ChannelId) {
        self.custody_closed.notify_one();
    }

    async fn holder_clear(
        &self,
        ledger: &Ledger,
        host: &holder::HostGeneration,
        holder: &holder::Holder,
    ) -> Result<holder::Status, &'static str> {
        ledger.cleaned_holder(host, holder)
    }

    async fn end(&self, channel: ChannelId) -> Result<(), String> {
        let ran = self.ran.lock().unwrap().len();
        self.ended.lock().unwrap().push((channel.to_string(), ran));
        if self.cleanup_fails {
            Err("fixture cleanup failure".into())
        } else {
            Ok(())
        }
    }
}

const DIGEST: &str = "sha256:540f433f3536f8432ca701d0bfea8b176fc630ca2120ff7ac22ac1082621c4a8";

fn holder_fixture() -> (holder::HostGeneration, holder::Holder) {
    let window_ref = format!("browser-view:bh-{CHANNEL_A}:native-view");
    (
        holder::HostGeneration {
            id: CHANNEL_A.into(),
            tenant_id: CHANNEL_B.into(),
            profile_id: CHANNEL_C.into(),
            generation: "9223372036854775807".into(),
            authority_epoch: "9007199254740993".into(),
            window_ref: window_ref.clone(),
        },
        holder::Holder {
            id: ACTION.into(),
            user_id: CHANNEL_B.into(),
            run_id: CHANNEL_C.into(),
            grant_id: CHANNEL_A.into(),
            window_ref,
        },
    )
}

fn holder_endpoint(host: &holder::HostGeneration) -> Arc<Endpoint> {
    let endpoint = Endpoint::for_host(
        Identity {
            namespace: DaemonNamespace::started_in(host.profile_id.replace('-', "")),
            session: "browser".into(),
            require_sandbox: true,
            browser_host: true,
        },
        host.clone(),
    )
    .unwrap();
    let _ = endpoint.artifact.value.set(Ok(DIGEST.into()));
    Arc::new(endpoint)
}

#[test]
fn private_host_boot_requires_the_actual_role_namespace_session_and_sandbox() {
    let (host, _) = holder_fixture();
    let identity = Identity {
        namespace: DaemonNamespace::started_in(host.profile_id.replace('-', "")),
        session: "browser".into(),
        require_sandbox: true,
        browser_host: true,
    };
    assert!(Endpoint::for_boot(identity.clone(), host.boot()).is_ok());
    let mut wrong_role = identity.clone();
    wrong_role.browser_host = false;
    let mut wrong_namespace = identity.clone();
    wrong_namespace.namespace = DaemonNamespace::started_in("other");
    let mut wrong_session = identity.clone();
    wrong_session.session = "other".into();
    let mut wrong_sandbox = identity;
    wrong_sandbox.require_sandbox = false;
    for invalid in [wrong_role, wrong_namespace, wrong_session, wrong_sandbox] {
        assert!(Endpoint::for_boot(invalid, host.boot()).is_err());
    }
}

/// Reader-first compatibility is explicit: an old Host is not an HR3 Host.
/// Role capture is process-start state, so exercise each role in its own
/// process as the existing workspace-role tests do.
#[test]
fn legacy_roles_cannot_adopt_private_holder_authority_without_boot() {
    const TEST: &str = "native::agent_channel::tests::legacy_roles_cannot_adopt_private_holder_authority_without_boot";
    const CHILD: &str = "AMBIT_HR3_LEGACY_ROLE_TEST_CHILD";
    let role = match std::env::var(CHILD) {
        Ok(role) => role,
        Err(_) => {
            for role in ["browser_host", "code", "absent"] {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap());
                child
                    .args(["--exact", TEST, "--nocapture"])
                    .env(CHILD, role)
                    .env_remove(lifecycle::BOOT_ENV);
                if role == "absent" {
                    child.env_remove("AMBIT_WORKSPACE_ROLE");
                } else {
                    child.env("AMBIT_WORKSPACE_ROLE", role);
                }
                let output = child.output().unwrap();
                assert!(
                    output.status.success(),
                    "{role}: {}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        }
    };
    crate::test_utils::e2e(move || async move {
        let (host, holder) = holder_fixture();
        let env = crate::test_utils::EnvGuard::new(&[
            lifecycle::BOOT_ENV,
            "AGENT_BROWSER_REQUIRE_SANDBOX",
            "AGENT_BROWSER_NAMESPACE",
        ]);
        env.remove(lifecycle::BOOT_ENV);
        env.set("AGENT_BROWSER_REQUIRE_SANDBOX", "1");
        env.set("AGENT_BROWSER_NAMESPACE", &host.profile_id.replace('-', ""));
        let state = Arc::new(tokio::sync::Mutex::new(
            crate::native::actions::DaemonState::new(),
        ));
        let (namespace, custody, control, operations) = {
            let state = state.lock().await;
            (
                state.namespace.clone(),
                state.site_custody.clone(),
                state.browser_control.clone(),
                state.playwright_operations.clone(),
            )
        };
        let agents =
            AgentChannels::for_daemon("browser", namespace.clone(), state.clone(), custody.clone())
                .await
                .unwrap();
        // The daemon's sole lifecycle listener branch is gated by this value.
        assert!(!agents.strict_host());
        let _ = agents.endpoint.artifact.value.set(Ok(DIGEST.into()));
        agents.endpoint.artifact.started.call_once(|| {});
        let binding = json!({"version":1,"namespace":host.profile_id.replace('-',""),"session":"browser","requireSandbox":true,"browserHost":role=="browser_host"});
        let first = hello(CHANNEL_A, json!({"binding":binding}));
        let mut public = Host::open_native(&agents, first.clone()).await;
        let greeting = public.reply().await;
        assert_eq!(greeting["success"], true, "{role}: {greeting}");
        assert!(!greeting["data"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!(lifecycle::FEATURE)));
        let inspected = crate::native::daemon::execute_control_command(
            &state,
            &control,
            &operations,
            &agents,
            &json!({"action":crate::native::browser_control::ACTION,"op":"inspect"}),
            None,
            std::time::Instant::now(),
        )
        .await;
        assert_eq!(
            inspected["success"], true,
            "legacy public control stays usable: {inspected}"
        );
        let private = holder::Binding {
            host: host.clone(),
            holder: holder.clone(),
        };
        assert!(agents.bind_control(&private).is_err());
        assert!(agents
            .pending_control_acquire(&private, &operations)
            .is_err());
        let mut claimed = first;
        claimed["channel"] = json!(CHANNEL_B);
        claimed["binding"]["holder"] = json!(holder);
        let mut refused = Host::open_native(&agents, claimed).await;
        assert_eq!(
            refused.reply().await["success"],
            false,
            "a legacy channel cannot infer a current holder"
        );
        let _ = refused.writer.shutdown().await;
        refused.served.await.unwrap();
        for request in [
            lifecycle::Request::Attach { host: host.clone() },
            lifecycle::Request::Status { host: host.clone() },
            lifecycle::Request::Activate {
                host: host.clone(),
                holder: holder.clone(),
                expected_previous_holder_id: None,
            },
            lifecycle::Request::Quiesce {
                host: host.clone(),
                holder: holder.clone(),
            },
        ] {
            let refused = agents.lifecycle_request(request).await;
            assert_eq!(refused["success"], false);
            assert!(refused.get("data").is_none());
        }
        let valid = serde_json::to_value(host.boot()).unwrap();
        let mut partial = valid.clone();
        partial.as_object_mut().unwrap().remove("authorityEpoch");
        let mut numeric = valid.clone();
        numeric["generation"] = json!(1);
        for malformed in [
            "".to_owned(),
            "{}".into(),
            "null".into(),
            partial.to_string(),
            numeric.to_string(),
            serde_json::to_string(&host).unwrap(),
        ] {
            env.set(lifecycle::BOOT_ENV, &malformed);
            assert!(
                AgentChannels::for_daemon(
                    "browser",
                    namespace.clone(),
                    state.clone(),
                    custody.clone()
                )
                .await
                .is_err(),
                "a supplied invalid/partial Boot never falls back: role={role}"
            );
        }
        // Even changing the environment to a valid Boot cannot promote an
        // already constructed legacy daemon into the new protocol.
        env.set(lifecycle::BOOT_ENV, &valid.to_string());
        assert!(!agents.strict_host());
        assert!(agents.bind_control(&private).is_err());
        assert!(!control.lock().await.holder_has_custody());
        assert!(state.lock().await.browser.is_none());
        public.writer.shutdown().await.unwrap();
        public.served.await.unwrap();
    });
}

#[test]
fn unfinished_stopped_channel_cannot_be_reopened_after_ledger_eviction() {
    let (host, holder) = holder_fixture();
    let endpoint = holder_endpoint(&host);
    endpoint.activate_holder(&host, &holder, None).unwrap();
    let unfinished = ChannelId::parse(CHANNEL_A).unwrap();
    assert!(endpoint.ledger.open_bound(unfinished, Some(&holder)));
    endpoint.ledger.end(unfinished); // Stop is not serve/cleanup completion.
    for number in 1..=1024 {
        let channel = ChannelId::parse(&uuid::Uuid::from_u128(number).to_string()).unwrap();
        assert!(endpoint.ledger.open_bound(channel, Some(&holder)));
        endpoint.ledger.end(channel);
        endpoint.ledger.finished_channel(channel, Ok(()));
    }
    assert_eq!(endpoint.holder_status(&host).unwrap().pending_channels, 1);
    assert!(!endpoint.ledger.open_bound(unfinished,Some(&holder)),"forgetting a stopped descriptor must not admit a second serve into the same pending inventory slot");
}

fn holder_hello(
    channel: &str,
    host: &holder::HostGeneration,
    holder: &holder::Holder,
    action: &str,
) -> Value {
    hello(
        channel,
        json!({"actionId":action,"ownerGeneration":"1", "binding":{"version":1,"namespace":host.profile_id.replace('-', ""),"session":"browser","requireSandbox":true,"browserHost":true,"holder":holder}}),
    )
}

#[tokio::test]
async fn holder_quiescence_stops_different_actions_and_waits_for_actual_work() {
    let (host, holder) = holder_fixture();
    let endpoint = holder_endpoint(&host);
    let browser = Arc::new(Scripted::default());
    assert_eq!(
        endpoint
            .activate_holder(&host, &holder, None)
            .unwrap()
            .phase,
        Some(holder::Phase::Active)
    );
    let (_directory, path) = directory();
    let mut channels = Vec::new();
    for (channel, action) in [(CHANNEL_A, ACTION), (CHANNEL_B, CHANNEL_C)] {
        let mut connection = Host::open(
            &endpoint,
            &browser,
            holder_hello(channel, &host, &holder, action),
        )
        .await;
        assert_eq!(connection.reply().await["success"], true);
        let mut frame = sequence(
            2,
            "1",
            json!([step("agent_browser_wait_ms", json!({"ms":1})), title()]),
            &path,
        );
        frame["actionId"] = json!(action);
        connection.send(frame).await;
        tokio::time::timeout(Duration::from_secs(5), browser.started.notified())
            .await
            .unwrap();
        channels.push(connection);
    }
    let draining = {
        let (endpoint, host, holder, browser) = (
            endpoint.clone(),
            host.clone(),
            holder.clone(),
            browser.clone(),
        );
        tokio::spawn(async move {
            endpoint
                .quiesce_holder(&host, &holder, browser.as_ref())
                .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), browser.custody_closed.notified())
        .await
        .unwrap();
    let status = endpoint.holder_status(&host).unwrap();
    assert_eq!(status.phase, Some(holder::Phase::Draining));
    assert_eq!(status.pending_channels, 2);
    assert!(!draining.is_finished());
    assert_eq!(
        endpoint
            .activate_holder(&host, &holder, None)
            .unwrap()
            .phase,
        Some(holder::Phase::Draining)
    );
    let mut successor = holder.clone();
    successor.id = CHANNEL_C.into();
    successor.run_id = CHANNEL_B.into();
    assert!(endpoint
        .activate_holder(&host, &successor, Some(&holder.id))
        .is_err());
    let mut late = Host::open(
        &endpoint,
        &browser,
        holder_hello(CHANNEL_C, &host, &holder, ACTION),
    )
    .await;
    assert_eq!(
        late.reply().await["success"],
        false,
        "old holder cannot open another channel during drain"
    );
    late.writer.shutdown().await.unwrap();
    drop(late.writer);
    late.served.await.unwrap();
    draining.abort();
    assert!(
        draining.await.unwrap_err().is_cancelled(),
        "losing the lifecycle caller cannot cancel old native work or make it clean"
    );
    browser.go.notify_waiters();
    for channel in channels {
        channel.served.await.unwrap();
    }
    assert_eq!(
        endpoint.holder_status(&host).unwrap().phase,
        Some(holder::Phase::Draining)
    );
    assert!(endpoint
        .activate_holder(&host, &successor, Some(&holder.id))
        .is_err());
    let clean = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.quiesce_holder(&host, &holder, browser.as_ref()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(clean.phase, Some(holder::Phase::Clean));
    assert_eq!(clean.host, host);
    assert_eq!(clean.holder, Some(holder.clone()));
    assert_eq!(
        browser.ran(),
        vec!["agent_browser_wait_ms", "agent_browser_wait_ms"],
        "neither queued step starts after the holder fence"
    );
    assert_eq!(browser.ended().len(), 2);
    assert_eq!(
        endpoint
            .quiesce_holder(&host, &holder, browser.as_ref())
            .await
            .unwrap(),
        clean,
        "lost acknowledgement is recoverable by exact replay"
    );
    assert!(endpoint.activate_holder(&host, &successor, None).is_err());
    assert_eq!(
        endpoint
            .activate_holder(&host, &successor, Some(&holder.id))
            .unwrap()
            .holder,
        Some(successor.clone())
    );
    assert!(
        endpoint.activate_holder(&host, &holder, None).is_err(),
        "delayed activation A after B must not reopen A"
    );
    assert!(endpoint
        .quiesce_holder(&host, &holder, browser.as_ref())
        .await
        .is_err());
    let mut stale = host.clone();
    stale.generation = "1".into();
    assert!(endpoint.holder_status(&stale).is_err());
    assert!(endpoint
        .activate_holder(&stale, &successor, Some(&holder.id))
        .is_err());
    let mut stale_window = host.clone();
    stale_window.window_ref.push_str("-other");
    assert!(endpoint.holder_status(&stale_window).is_err());
    assert!(endpoint
        .quiesce_holder(&stale_window, &successor, browser.as_ref())
        .await
        .is_err());
}

#[tokio::test]
async fn holder_cleanup_failure_is_retained_and_never_reopens_on_retry() {
    let (host, holder) = holder_fixture();
    let endpoint = holder_endpoint(&host);
    let browser = Arc::new(Scripted {
        cleanup_fails: true,
        ..Default::default()
    });
    endpoint.activate_holder(&host, &holder, None).unwrap();
    let mut channel = Host::open(
        &endpoint,
        &browser,
        holder_hello(CHANNEL_A, &host, &holder, ACTION),
    )
    .await;
    assert_eq!(channel.reply().await["success"], true);
    let failed = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.quiesce_holder(&host, &holder, browser.as_ref()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(failed.phase, Some(holder::Phase::Draining));
    assert!(failed.error.is_some());
    assert_eq!(
        endpoint
            .quiesce_holder(&host, &holder, browser.as_ref())
            .await
            .unwrap(),
        failed
    );
    assert_eq!(
        endpoint.activate_holder(&host, &holder, None).unwrap(),
        failed
    );
    let mut successor = holder.clone();
    successor.id = CHANNEL_C.into();
    assert!(endpoint
        .activate_holder(&host, &successor, Some(&holder.id))
        .is_err());
    channel.served.await.unwrap();
}

#[tokio::test]
async fn holder_coordinates_do_not_mint_lifecycle_authority_on_public_wire() {
    let (host, holder) = holder_fixture();
    let endpoint = holder_endpoint(&host);
    let browser = Arc::new(Scripted::default());
    let mut channel = Host::open(
        &endpoint,
        &browser,
        holder_hello(CHANNEL_A, &host, &holder, ACTION),
    )
    .await;
    assert_eq!(
        channel.reply().await["success"],
        false,
        "hello must not activate a claimed Run"
    );
    channel.writer.shutdown().await.unwrap();
    drop(channel.writer);
    channel.served.await.unwrap();
    for kind in ["holder.activate", "holder.quiesce", "holder.status"] {
        assert!(Frame::parse(
            &json!({"action":super::ACTION,"type":kind,"id":1,"host":host,"holder":holder,"trusted":true})
        )
        .is_err());
    }
    endpoint.activate_holder(&host, &holder, None).unwrap();
    let mut forged = holder.clone();
    forged.run_id = CHANNEL_B.into();
    let mut channel = Host::open(
        &endpoint,
        &browser,
        holder_hello(CHANNEL_B, &host, &forged, ACTION),
    )
    .await;
    assert_eq!(
        channel.reply().await["success"],
        false,
        "another Run cannot use the activated holder id"
    );
    channel.writer.shutdown().await.unwrap();
    drop(channel.writer);
    channel.served.await.unwrap();
    assert!(browser.ran().is_empty());
}

fn endpoint() -> Arc<Endpoint> {
    endpoint_role(false)
}

fn endpoint_role(browser_host: bool) -> Arc<Endpoint> {
    Arc::new(Endpoint::with_digest(
        Identity {
            namespace: DaemonNamespace::started_in("thread"),
            session: "browser".into(),
            require_sandbox: true,
            browser_host,
        },
        DIGEST,
    ))
}

/// The host's side of one connection to the endpoint.
struct Host {
    lines: BufReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
    served: tokio::task::JoinHandle<()>,
}

impl Host {
    /// The real daemon channel owner, including its immutable boot policy.
    async fn open_native(agents: &Arc<AgentChannels>, first: Value) -> Self {
        let (host, daemon) = tokio::io::duplex(16 << 20);
        let (lines, mut writer) = tokio::io::split(host);
        writer.write_all(line(&first).as_bytes()).await.unwrap();
        let agents = agents.clone();
        let served = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(daemon);
            let mut reader = BufReader::new(read);
            let mut first = String::new();
            reader.read_line(&mut first).await.unwrap();
            agents
                .serve(
                    &crate::native::stream::IdleActivity::new(),
                    first,
                    &mut reader,
                    &mut write,
                    &mut VecDeque::new(),
                    &mut Vec::new(),
                )
                .await;
        });
        Self {
            lines: BufReader::new(lines),
            writer,
            served,
        }
    }

    /// Opens a connection whose first line is `first`.
    async fn open<B: Browser + Send + Sync + 'static>(
        endpoint: &Arc<Endpoint>,
        browser: &Arc<B>,
        first: Value,
    ) -> Self {
        let (host, daemon) = tokio::io::duplex(16 << 20);
        let (lines, mut writer) = tokio::io::split(host);
        writer.write_all(line(&first).as_bytes()).await.unwrap();
        let (endpoint, browser) = (endpoint.clone(), browser.clone());
        let served = tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(daemon);
            let mut reader = BufReader::new(read);
            let mut first = String::new();
            reader.read_line(&mut first).await.unwrap();
            endpoint
                .serve(
                    browser.as_ref(),
                    &crate::native::stream::IdleActivity::new(),
                    first,
                    &mut reader,
                    &mut write,
                    &mut VecDeque::new(),
                    &mut Vec::new(),
                )
                .await;
        });
        Self {
            lines: BufReader::new(lines),
            writer,
            served,
        }
    }

    /// Opens a channel and says hello, answering the hello's reply.
    async fn hello<B: Browser + Send + Sync + 'static>(
        endpoint: &Arc<Endpoint>,
        browser: &Arc<B>,
        extra: Value,
    ) -> (Self, Value) {
        let mut host = Self::open(endpoint, browser, hello(CHANNEL_A, extra)).await;
        let reply = host.reply().await;
        (host, reply)
    }

    async fn send(&mut self, frame: Value) {
        self.writer
            .write_all(line(&frame).as_bytes())
            .await
            .unwrap();
    }

    async fn reply(&mut self) -> Value {
        let mut text = String::new();
        tokio::time::timeout(Duration::from_secs(10), self.lines.read_line(&mut text))
            .await
            .expect("a reply in time")
            .unwrap();
        assert!(text.ends_with('\n'), "one line: {text:?}");
        serde_json::from_str(&text).unwrap()
    }

    /// Whether the endpoint closed the connection without another line.
    async fn closed(&mut self) -> bool {
        let mut text = String::new();
        matches!(
            tokio::time::timeout(Duration::from_secs(10), self.lines.read_line(&mut text)).await,
            Ok(Ok(0))
        )
    }
}

fn line(frame: &Value) -> String {
    let mut frame = frame.clone();
    if frame.get("action").is_none() {
        let mut forwarded = serde_json::Map::new();
        forwarded.insert("action".into(), json!(super::ACTION));
        forwarded.extend(frame.as_object().unwrap().clone());
        frame = Value::Object(forwarded);
    }
    format!("{frame}\n")
}

fn hello(channel: &str, extra: Value) -> Value {
    let mut frame = json!({ "type": "hello", "id": 1, "protocol": 1, "channel": channel,
        "binding": { "version": 1, "namespace": "thread", "session": "browser",
            "requireSandbox": true } });
    frame
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    frame
}

fn sequence(id: u64, generation: &str, steps: Value, directory: &Path) -> Value {
    json!({ "type": "sequence", "id": id, "actionId": ACTION, "ownerGeneration": generation,
        "directory": directory, "steps": steps })
}

fn op_status(id: u64, generation: &str, of: Option<(&str, u64)>, wait_ms: u64) -> Value {
    let mut frame = json!({ "type": "op_status", "id": id, "actionId": ACTION,
        "ownerGeneration": generation, "waitMs": wait_ms });
    if let Some((channel, frame_id)) = of {
        frame["of"] = json!({ "channel": channel, "id": frame_id });
    }
    frame
}

fn step(op: &str, arguments: Value) -> Value {
    json!({ "op": op, "arguments": arguments })
}

fn title() -> Value {
    step("agent_browser_get_title", json!({}))
}

fn semantic_landing(texts: Value) -> Value {
    json!({"changedNodes": 2, "target":{"backendNodeId":42},
        "changedText":{"texts":texts,"omitted":0,"pageGeneration":"G","backendNodeId":42}})
}

fn native_field(node: i64) -> Value {
    json!({"targetId":"T","loaderId":"L","pageGeneration":"G","frameId":"F",
        "frameLoaderId":"FL","origin":"https://example.test","backendNodeId":node})
}

#[tokio::test]
async fn field_reads_have_no_selector_count_cap_and_are_never_replayed_as_fresh_proof() {
    let fields: Vec<Value> = (1..=40)
        .map(|node| {
            json!({"field":native_field(node),
        "expect":{"kind":"text","value":format!("nosecret-{node}")}})
        })
        .collect();
    let states: Vec<Value> = (1..=40)
        .map(|node| {
            json!({"field":native_field(node),
        "status":"available","kind":"text","value":format!("nosecret-{node}"),"matches":true})
        })
        .collect();
    let browser = Arc::new(Scripted {
        field_states: Some(json!(states)),
        ..Scripted::default()
    });
    let endpoint = endpoint();
    let (_directory, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    let mut request = sequence(2, "41", json!([]), &path);
    request["fields"] = json!(fields);
    host.send(request).await;
    let observed = host.reply().await;
    assert_eq!(observed["success"], true, "{observed}");
    assert_eq!(observed["fieldStates"], json!(states));
    assert!(browser.ran().is_empty());
    host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
    let retained = host.reply().await;
    assert_eq!(retained["data"]["state"], "settled", "{retained}");
    assert!(
        retained["data"]["result"].get("fieldStates").is_none(),
        "{retained}"
    );
}

#[tokio::test]
async fn field_proof_over_the_reply_byte_bound_refuses_the_complete_proof() {
    let browser = Arc::new(Scripted {
        field_states: Some(json!([
            {"field":native_field(1),"status":"available","kind":"text",
             "value":"x".repeat(MAX_REPLY_BYTES),"matches":false}
        ])),
        ..Scripted::default()
    });
    let endpoint = endpoint();
    let (_directory, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    let mut request = sequence(2, "41", json!([]), &path);
    request["fields"] =
        json!([{"field":native_field(1),"expect":{"kind":"text","value":"nosecret"}}]);
    host.send(request).await;
    let observed = host.reply().await;
    assert_eq!(
        observed["fieldStates"],
        json!({"status":"unavailable","code":"field_proof_too_large"})
    );
    assert!(line(&observed).len() <= MAX_REPLY_BYTES);
}

#[tokio::test]
async fn malformed_private_frames_conceal_before_parse_and_never_reflect_incoming_keys_or_scalars()
{
    // nosecret: deliberately public parser/refusal fixtures.
    let literal = "nosecret-private#copy";
    let copies = [
        literal.to_string(),
        "nosecret-private%23copy".to_string(),
        "nosecret-private&#35;copy".to_string(),
    ];
    for (index, copy) in copies.iter().enumerate() {
        let browser = Arc::new(Scripted::default());
        let endpoint = endpoint();
        let (_directory, path) = directory();
        let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
        let mut request = sequence(2, "41", json!([]), &path);
        request["fields"] = json!([{"field":native_field(1),"expect":{
            "kind":"credential","value":literal,"credential":{"origin":"https://example.test"}}}]);
        match index {
            0 => request["fields"][0]["expect"][copy] = json!(true),
            1 => request["fields"][0]["field"]["backendNodeId"] = json!(copy),
            _ => request["type"] = json!(copy),
        }
        host.send(request).await;
        let refusal = host.reply().await;
        assert_eq!(refusal["code"], "agent_channel_protocol", "{refusal}");
        for copy in &copies {
            assert!(leaks(&refusal, copy).is_empty(), "{refusal}");
        }
        let mut echo = json!({"known":literal});
        browser.redact(&mut echo);
        assert_eq!(
            echo["known"],
            crate::native::site_sessions::redaction::MARKER
        );
        host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
        let retained = host.reply().await;
        for copy in &copies {
            assert!(leaks(&retained, copy).is_empty(), "{retained}");
        }
        assert!(browser.ran().is_empty());
    }
}

/// Where `needle` survives in `value`: the JSON pointer of every key and
/// string carrying it, so a leak names its path.
fn leaks(value: &Value, needle: &str) -> Vec<String> {
    fn walk(value: &Value, needle: &str, at: String, found: &mut Vec<String>) {
        match value {
            Value::String(text) if text.contains(needle) => found.push(at),
            Value::Array(values) => {
                for (index, value) in values.iter().enumerate() {
                    walk(value, needle, format!("{at}/{index}"), found);
                }
            }
            Value::Object(values) => {
                for (key, value) in values {
                    let at = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
                    if key.contains(needle) {
                        found.push(at.clone());
                    }
                    walk(value, needle, at, found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(value, needle, String::new(), &mut found);
    found
}

#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn e2e_semantic_registered_values_survive_real_dispatch_only_as_redacted_bounded_data() {
    crate::test_utils::e2e(|| async {
        use tokio::io::AsyncReadExt;
        let (_d, path) = directory();
        let env = crate::test_utils::EnvGuard::new(&[
            "AGENT_BROWSER_WINDOW_STREAM",
            "DISPLAY",
            "AGENT_BROWSER_SESSION",
            "AGENT_BROWSER_NAMESPACE",
            "AGENT_BROWSER_SOCKET_DIR",
        ]);
        env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
        env.set("DISPLAY", "");
        env.set("AGENT_BROWSER_SESSION", "browser");
        env.set("AGENT_BROWSER_NAMESPACE", "thread");
        env.set("AGENT_BROWSER_SOCKET_DIR", path.to_str().unwrap());
        // nosecret: synthetic values in an isolated tool-owned fixture/browser.
        let canary = "fixture-registered-credential-canary";
        let html = format!("<!doctype html><title>Report</title><h2 id=result>Waiting</h2><button id=run type=button onclick=\"result.textContent='Report ready {canary}'\">Generate report</button><!--{}-->","h".repeat(70_000));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let html = html.clone();
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    let _ = stream.read(&mut request).await;
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",html.len());
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        let state = Arc::new(tokio::sync::Mutex::new(
            crate::native::actions::DaemonState::new(),
        ));
        let custody = state.lock().await.site_custody.clone();
        let browser = Arc::new(super::dispatch::DaemonBrowser::new(state.clone(), custody));
        let endpoint = endpoint_role(true);
        let (mut host, admitted) = Host::hello(&endpoint, &browser,
        json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}})).await;
        assert_eq!(admitted["success"], true, "{admitted}");
        host.send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
            .await;
        let offered = host.reply().await;
        assert_eq!(offered["success"], true, "{offered}");
        let mut open = sequence(
            3,
            "41",
            json!([step("agent_browser_open", json!({"url":url}))]),
            &path,
        );
        open["observe"] = json!(true);
        host.send(open).await;
        let opened = host.reply().await;
        assert_eq!(opened["success"], true, "{opened}");
        let generation = opened["browser"]["page"]["pageGeneration"]
            .as_str()
            .unwrap()
            .to_owned();
        let target = opened["observation"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["name"] == "Generate report")
            .unwrap()["backendNodeId"]
            .clone();
        {
            let state = state.lock().await;
            let client = &state.browser.as_ref().unwrap().client;
            // The open step launched the browser: the channel's custody met it
            // before the step navigated, so the page's registry is the one every
            // reply is redacted with.
            assert!(client.site_preparation_required());
            let values = client.site_context().values;
            values.register(canary);
            values.register(&generation);
        }
        let mut click = step("agent_browser_click", json!({"selector":"#run"}));
        click["preconditions"] =
            json!({"pageGeneration":generation,"backendNodeId":target,"effects":"read"});
        host.send(sequence(4, "41", json!([click.clone()]), &path))
            .await;
        let refused = host.reply().await;
        assert_eq!(
            refused["steps"][0]["result"]["structuredContent"]["response"]["code"],
            "browser_effect_refused"
        );
        assert_eq!(refused["steps"][0]["timing"]["motionUs"], 0);
        // The fixture's named commit grants only this observed node/document.
        click["preconditions"]["effects"] = json!("commit");
        host.send(sequence(
            5,
            "41",
            json!([
                click,
                step("agent_browser_get_html", json!({"selector":"body"}))
            ]),
            &path,
        ))
        .await;
        let acted = host.reply().await;
        assert_eq!(acted["success"], true, "{acted}");
        assert_eq!(leaks(&acted, canary), Vec::<String>::new());
        assert_eq!(acted["browser"]["page"]["pageGeneration"], generation);
        let landed = &acted["steps"][0]["landed"];
        assert_eq!(landed["changedText"]["pageGeneration"], generation);
        assert_eq!(
            landed["changedText"]["backendNodeId"],
            landed["target"]["backendNodeId"]
        );
        assert_eq!(
            landed["changedText"]["texts"],
            json!([format!(
                "Report ready {}",
                crate::native::site_sessions::redaction::MARKER
            )])
        );
        host.send(op_status(6, "41", Some((CHANNEL_A, 5)), 0)).await;
        let status = host.reply().await;
        assert_eq!(leaks(&status, canary), Vec::<String>::new());
        assert_eq!(status["data"]["result"]["steps"][0]["landed"], *landed);
        let saved = std::fs::read_to_string(
            status["data"]["result"]["steps"][1]["result"]["path"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(!saved.contains(canary));
        assert!(saved.contains(crate::native::site_sessions::redaction::MARKER));
        drop(host.writer);
        drop(host.lines);
        tokio::time::timeout(Duration::from_secs(10), host.served)
            .await
            .unwrap()
            .unwrap();
        let mut state = state.lock().await;
        let closed =
            crate::native::actions::execute_command(&json!({"action":"close"}), &mut state).await;
        assert_eq!(closed["success"], true);
        server.abort();
    });
}

/// A plan step is agent input like any other: on Chrome's error page the
/// channel runs a typing step its ceiling admits, and the driver refuses it
/// (`error_pages`), while a plan's navigation away from the page still runs.
#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn e2e_a_plan_step_is_refused_on_chrome_error_pages() {
    crate::test_utils::e2e(|| async {
        let (_d, path) = directory();
        let env = crate::test_utils::EnvGuard::new(&[
            "AGENT_BROWSER_WINDOW_STREAM",
            "DISPLAY",
            "AGENT_BROWSER_SESSION",
            "AGENT_BROWSER_NAMESPACE",
            "AGENT_BROWSER_SOCKET_DIR",
        ]);
        env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
        env.set("DISPLAY", "");
        env.set("AGENT_BROWSER_SESSION", "browser");
        env.set("AGENT_BROWSER_NAMESPACE", "thread");
        env.set("AGENT_BROWSER_SOCKET_DIR", path.to_str().unwrap());
        let (url, server) =
            crate::native::e2e_tests::serve_self_signed("<title>Proceeded</title>").await;
        let state = Arc::new(tokio::sync::Mutex::new(
            crate::native::actions::DaemonState::new(),
        ));
        let custody = state.lock().await.site_custody.clone();
        let browser = Arc::new(super::dispatch::DaemonBrowser::new(state.clone(), custody));
        let endpoint = endpoint_role(true);
        let (mut host, admitted) = Host::hello(&endpoint, &browser,
        json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}})).await;
        assert_eq!(admitted["success"], true, "{admitted}");
        host.send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
            .await;
        let offered = host.reply().await;
        assert_eq!(offered["success"], true, "{offered}");
        // The warning, then the page as the plan observes it.
        host.send(sequence(
            3,
            "41",
            json!([step("agent_browser_open", json!({ "url": url }))]),
            &path,
        ))
        .await;
        let opened = host.reply().await;
        let mut observe = sequence(4, "41", json!([title()]), &path);
        observe["observe"] = json!(true);
        host.send(observe).await;
        let observed = host.reply().await;
        assert_eq!(observed["success"], true, "{opened} {observed}");
        let generation = observed["browser"]["page"]["pageGeneration"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut typing = step(
            "agent_browser_keyboard_type",
            json!({ "text": "thisisunsafe" }),
        );
        typing["preconditions"] = json!({ "pageGeneration": generation, "effects": "fill" });
        host.send(sequence(5, "41", json!([typing]), &path)).await;
        let refused = host.reply().await;
        let response = &refused["steps"][0]["result"]["structuredContent"]["response"];
        assert_eq!(response["code"], "browser_error_page", "{refused}");
        assert_eq!(
            response["data"],
            json!({ "failedUrl": url, "netError": "net::ERR_CERT_AUTHORITY_INVALID" }),
            "{refused}"
        );
        host.send(sequence(
            6,
            "41",
            json!([step(
                "agent_browser_open",
                json!({ "url": "data:text/html,<title>Plain</title>" })
            )]),
            &path,
        ))
        .await;
        let left = host.reply().await;
        assert_eq!(left["success"], true, "{left}");
        drop(host.writer);
        drop(host.lines);
        tokio::time::timeout(Duration::from_secs(10), host.served)
            .await
            .unwrap()
            .unwrap();
        let mut state = state.lock().await;
        let closed =
            crate::native::actions::execute_command(&json!({"action":"close"}), &mut state).await;
        assert_eq!(closed["success"], true);
        server.abort();
    });
}

#[tokio::test]
async fn semantic_registry_scrubs_before_reply_ledger_and_retained_result_without_erasing_identity()
{
    let canary = "synthetic-credential-canary";
    let browser = Arc::new(Scripted {
        landed: Some(semantic_landing(json!(["Report ready", canary]))),
        result_text: Some(format!("{} {canary}", "h".repeat(70_000))),
        ..Scripted::default()
    });
    browser.values.register(canary);
    // Even when a stored value equals an identity, typed native identity survives.
    browser.values.register("G");
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([title()]), &path)).await;
    let reply = host.reply().await;
    assert_eq!(leaks(&reply, canary), Vec::<String>::new());
    assert_eq!(reply["browser"]["page"]["pageGeneration"], "G");
    let landing = &reply["steps"][0]["landed"];
    assert_eq!(landing["changedText"]["pageGeneration"], "G");
    assert_eq!(landing["changedText"]["backendNodeId"], 42);
    assert_eq!(
        landing["changedText"]["texts"],
        json!([
            "Report ready",
            crate::native::site_sessions::redaction::MARKER
        ])
    );
    host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
    let status = host.reply().await;
    assert_eq!(leaks(&status, canary), Vec::<String>::new());
    let kept = &status["data"]["result"]["steps"][0];
    assert_eq!(kept["landed"], *landing);
    let saved = std::fs::read_to_string(kept["result"]["path"].as_str().unwrap()).unwrap();
    assert!(!saved.contains(canary));
    assert!(saved.contains(crate::native::site_sessions::redaction::MARKER));
    drop(host.writer);
    drop(host.lines);
    tokio::time::timeout(Duration::from_secs(10), host.served)
        .await
        .unwrap()
        .unwrap();
    let mut reopened = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(reopened.reply().await["success"], true);
    reopened
        .send(op_status(2, "41", Some((CHANNEL_A, 2)), 0))
        .await;
    let recovered = reopened.reply().await;
    assert_eq!(leaks(&recovered, canary), Vec::<String>::new());
    assert_eq!(recovered["data"]["result"]["steps"][0]["landed"], *landing);
}

#[tokio::test]
async fn semantic_registry_expansion_drops_only_optional_text_before_retention() {
    // 4 x 113 chars / 972 UTF-8 bytes before scrub; expansion stays below
    // each 200-char cap but exceeds the aggregate 1024-byte contract.
    let secret = "canary88";
    let original = format!("{}{}", secret.repeat(6), "界".repeat(65));
    assert!(original.chars().count() <= 200 && original.len() * 4 <= 1024);
    let browser = Arc::new(Scripted {
        landed: Some(semantic_landing(json!([
            original, original, original, original
        ]))),
        ..Scripted::default()
    });
    browser.values.register(secret);
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([title()]), &path)).await;
    let reply = host.reply().await;
    assert!(
        reply["steps"][0]["landed"].get("changedText").is_none(),
        "{reply}"
    );
    assert_eq!(reply["steps"][0]["landed"]["changedNodes"], 2);
    assert_eq!(reply["steps"][0]["landed"]["target"]["backendNodeId"], 42);
    assert_eq!(reply["browser"]["page"]["pageGeneration"], "G");
    host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
    assert!(host.reply().await["data"]["result"]["steps"][0]["landed"]
        .get("changedText")
        .is_none());
}

#[tokio::test]
async fn semantic_registry_remains_scrubbed_when_a_new_owner_fences_the_running_channel() {
    let canary = "cancelled-credential-canary";
    let browser = Arc::new(Scripted {
        landed: Some(semantic_landing(json!([canary]))),
        result_text: Some(canary.into()),
        ..Scripted::default()
    });
    browser.values.register(canary);
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut old, _) = Host::hello(&endpoint, &browser, json!({})).await;
    old.send(sequence(2, "41", json!([wait(), title()]), &path))
        .await;
    browser.started.notified().await;
    let mut new = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(new.reply().await["success"], true);
    new.send(op_status(2, "42", Some((CHANNEL_A, 2)), 0)).await;
    assert_eq!(new.reply().await["data"]["state"], "running");
    browser.go.notify_one();
    let stopped = old.reply().await;
    assert_eq!(stopped["steps"].as_array().unwrap().len(), 1);
    assert_eq!(leaks(&stopped, canary), Vec::<String>::new());
    new.send(op_status(3, "42", Some((CHANNEL_A, 2)), 0)).await;
    let status = new.reply().await;
    assert_eq!(status["data"]["state"], "settled");
    assert_eq!(leaks(&status, canary), Vec::<String>::new());
    assert_eq!(browser.ran(), ["agent_browser_wait_ms"]);
}

/// A credential the person wrote (C-BS1-1) is admitted on its fill step,
/// and whatever echoes it never carries it out of the daemon: the reply,
/// the landed block, the ledger's answer with the step's arguments, the
/// retained result, every file under the Action's directory, and the
/// answer a recovering channel reads. The hello says the daemon reads it.
#[tokio::test]
async fn a_credential_is_admitted_on_its_fill_and_never_leaves_the_daemon() {
    use crate::native::site_sessions::redaction::MARKER;
    // nosecret: a synthetic credential.
    let credential = "correct horse b@ttery staple";
    let browser = Arc::new(Scripted {
        landed: Some(semantic_landing(json!([format!("Signed in {credential}")]))),
        result_text: Some(format!("{} {credential}", "h".repeat(70_000))),
        ..Scripted::default()
    });
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, admitted) = Host::hello(&endpoint, &browser, json!({})).await;
    assert!(
        admitted["data"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!("credential")),
        "{admitted}"
    );
    let mut fill = step(
        "agent_browser_fill",
        json!({ "selector": "@e3", "text": credential }),
    );
    fill["preconditions"] = json!({ "pageGeneration": "G", "backendNodeId": 42,
        "effects": "fill", "credential": { "origin": "https://shop.example" } });
    host.send(sequence(2, "41", json!([fill]), &path)).await;
    let reply = host.reply().await;
    assert_eq!(reply["success"], true, "{reply}");
    assert_eq!(browser.ran(), ["agent_browser_fill"]);
    assert_eq!(leaks(&reply, credential), Vec::<String>::new());
    assert_eq!(
        reply["steps"][0]["landed"]["changedText"]["texts"],
        json!([format!("Signed in {MARKER}")])
    );
    host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
    let status = host.reply().await;
    assert_eq!(leaks(&status, credential), Vec::<String>::new());
    let kept = &status["data"]["result"]["steps"][0];
    assert_eq!(kept["arguments"]["text"], MARKER, "{status}");
    assert_eq!(kept["arguments"]["selector"], "@e3");
    let mut files = vec![path.clone()];
    let mut read = 0;
    while let Some(next) = files.pop() {
        if next.is_dir() {
            files.extend(
                std::fs::read_dir(&next)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else {
            let bytes = std::fs::read(&next).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(credential),
                "{}",
                next.display()
            );
            read += 1;
        }
    }
    assert!(read > 0, "the retained result was written");
    drop(host.writer);
    drop(host.lines);
    tokio::time::timeout(Duration::from_secs(10), host.served)
        .await
        .unwrap()
        .unwrap();
    let mut reopened = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(reopened.reply().await["success"], true);
    reopened
        .send(op_status(2, "41", Some((CHANNEL_A, 2)), 0))
        .await;
    assert_eq!(
        leaks(&reopened.reply().await, credential),
        Vec::<String>::new()
    );
}

/// What a host reads a reply by is the daemon's own vocabulary, so no
/// registered value rewrites it, however short or equal: an accepted
/// hello's data, a reply's code, each step's op and its result's own code,
/// a status's state. What a page or a frame supplied is redacted still.
#[tokio::test]
async fn a_registered_value_equal_to_the_protocols_vocabulary_leaves_it_as_it_is() {
    use crate::native::site_sessions::redaction::MARKER;
    let canary = "nosecret-page-canary";
    let browser = Arc::new(Scripted {
        landed: Some(semantic_landing(json!([canary]))),
        ..Scripted::default()
    });
    // Deliberate nosecret fixtures: what a person writes may be any text.
    for value in [
        canary,
        "motion",
        "agent_browser_run_playwright",
        "agent_browser_get_title",
        "agent_browser_get_url",
        "browser_operation_failed",
        "agent_channel_protocol",
        "settled",
    ] {
        browser.values.register(value);
    }
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, hello) = Host::hello(&endpoint, &browser, json!({})).await;
    assert_eq!(
        hello["data"]["features"],
        json!(["motion", "credential", "fieldState", "inputTargets"]),
        "{hello}"
    );
    assert_eq!(
        hello["data"]["excludedOps"],
        json!(["agent_browser_run_playwright"])
    );
    let steps = json!([title(), step("agent_browser_get_url", json!({}))]);
    host.send(sequence(2, "41", steps, &path)).await;
    let reply = host.reply().await;
    let ops = |steps: &Value| {
        steps
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["op"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ops(&reply["steps"]),
        ["agent_browser_get_title", "agent_browser_get_url"],
        "{reply}"
    );
    assert_eq!(
        reply["steps"][1]["result"]["structuredContent"]["response"]["code"],
        "browser_operation_failed",
        "{reply}"
    );
    assert_eq!(
        reply["steps"][0]["landed"]["changedText"]["texts"],
        json!([MARKER])
    );
    host.send(json!({ "type": "sequence", "id": 3, "steps": "none" }))
        .await;
    let refused = host.reply().await;
    assert_eq!(refused["code"], "agent_channel_protocol", "{refused}");
    host.send(op_status(4, "41", Some((CHANNEL_A, 2)), 0)).await;
    let status = host.reply().await;
    assert_eq!(status["data"]["state"], "settled", "{status}");
    let kept = &status["data"]["result"]["steps"];
    assert_eq!(
        ops(kept),
        ["agent_browser_get_title", "agent_browser_get_url"],
        "{status}"
    );
    assert_eq!(
        kept[1]["result"]["structuredContent"]["response"]["code"], "browser_operation_failed",
        "{status}"
    );
    assert_eq!(kept[0]["landed"]["changedText"]["texts"], json!([MARKER]));
    host.send(op_status(5, "41", None, 0)).await;
    let listed = host.reply().await;
    let entries = listed["data"]["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry["state"] == "settled" && ops(&entry["result"]["steps"]).len() == 2),
        "{listed}"
    );
    assert_eq!(leaks(&listed, canary), Vec::<String>::new());
}

/// A host-only frame's data is its owner's: site custody carries the state
/// the host seals, a program or file frame its receipts. Its reply keeps
/// that data whichever path answers it, on an idle channel as beside a
/// running sequence.
#[tokio::test]
async fn a_host_only_reply_keeps_its_data_on_an_idle_channel_as_beside_a_sequence() {
    let browser = Arc::new(Scripted::default());
    // A value of the site's state, registered when it was captured.
    browser.values.register("https://example.com");
    let endpoint = endpoint_role(true);
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(
        &endpoint,
        &browser,
        json!({"binding":{"version":1,
        "namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}}),
    )
    .await;
    let refuse = |id: u64| {
        json!({"type":"site_session.refuse","id":id,
        "requestId":"11111111-1111-4111-8111-111111111111","site":"https://example.com",
        "reason":"denied"})
    };
    host.send(refuse(2)).await;
    let idle = host.reply().await;
    assert_eq!(idle["id"], 2, "{idle}");
    // That refusal released a waiter nobody held yet.
    browser.go.notified().await;
    host.send(sequence(3, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    host.send(refuse(4)).await;
    let beside = host.reply().await;
    assert_eq!(beside["id"], 4, "{beside}");
    assert_eq!(host.reply().await["id"], 3);
    assert_eq!(
        beside["data"],
        json!({"site":"https://example.com","attached":false})
    );
    assert_eq!(idle["data"], beside["data"], "{idle}");
}

/// The daemon's own browser over a DevTools connection that answers what
/// an observation reads of a page whose main frame holds `fields` text
/// fields, and counts the native field identity reads it is asked for:
/// each call carrying the identity request, by the nodes it covers.
struct Devtools {
    browser: Arc<dispatch::DaemonBrowser>,
    identities: Arc<StdMutex<Vec<usize>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Devtools {
    async fn start(fields: usize) -> Self {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let identities = Arc::new(StdMutex::new(Vec::new()));
        let counted = identities.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let attached = json!({"method":"Target.attachedToTarget","params":{"sessionId":"S1",
                "waitingForDebugger":false,"targetInfo":{"targetId":"T1","type":"page",
                "url":"https://example.test/"}}});
            socket
                .send(Message::Text(attached.to_string()))
                .await
                .unwrap();
            while let Some(Ok(Message::Text(text))) = socket.next().await {
                let command: Value = serde_json::from_str(&text).unwrap();
                let result = observed_page(&command, fields, &counted);
                let reply = json!({ "id": command["id"], "result": result });
                if socket.send(Message::Text(reply.to_string())).await.is_err() {
                    break;
                }
            }
        });
        let mut manager =
            crate::native::browser::tests::test_manager(vec![crate::native::browser::PageInfo {
                tab_id: 1,
                label: None,
                target_id: "T1".into(),
                session_id: "S1".into(),
                url: "https://example.test/".into(),
                title: "Fields".into(),
                target_type: "page".into(),
            }])
            .await;
        manager.client = Arc::new(
            crate::native::cdp::client::CdpClient::connect(&format!("ws://{address}"))
                .await
                .unwrap(),
        );
        let mut state = crate::native::actions::DaemonState::new();
        state.browser = Some(manager);
        let custody = state.site_custody.clone();
        Self {
            browser: Arc::new(dispatch::DaemonBrowser::new(
                Arc::new(tokio::sync::Mutex::new(state)),
                custody,
            )),
            identities,
            server,
        }
    }
}

impl Drop for Devtools {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// What the page answers `command`: its main frame `F` of document `L`,
/// the channel's world, a scan listing `fields` text fields, their handles,
/// nodes, facts and accessibility, focus on the third, nothing under the
/// pointer; an identity read of any nodes answers each available in the
/// page's origin.
fn observed_page(command: &Value, fields: usize, identities: &StdMutex<Vec<usize>>) -> Value {
    let params = &command["params"];
    let node = |object: &Value| {
        object
            .as_str()
            .and_then(|object| object.strip_prefix("element-"))
            .and_then(|node| node.parse::<i64>().ok())
    };
    match command["method"].as_str().unwrap_or_default() {
        "Page.getFrameTree" => {
            json!({"frameTree":{"frame":{"id":"F","loaderId":"L","url":"https://example.test/"}}})
        }
        "Page.createIsolatedWorld" => json!({ "executionContextId": 7 }),
        "Runtime.evaluate" => {
            let expression = params["expression"].as_str().unwrap_or_default();
            if expression == "globalThis.__ambitObserved" {
                json!({"result":{"type":"object","objectId":"observed"}})
            } else if expression == super::target::FOCUSED {
                json!({"result":{"type":"object","subtype":"node","objectId":"element-3"}})
            } else if expression.contains("':hover'") {
                json!({"result":{"type":"object","subtype":"null","value":null}})
            } else if expression.contains("createTreeWalker") {
                let facts: Vec<Value> = (1..=fields)
                    .map(|n| {
                        json!({"kind":"field","inputType":"text","multiline":false,"secret":false,
                        "documentOrigin":"https://example.test","origin":null,"autocomplete":null,
                        "controls":false,"download":false,"text":"","frameOrigin":null,
                        "box":{"x":10,"y":40 * n,"width":200,"height":30}})
                    })
                    .collect();
                json!({"result":{"type":"object","value":{"viewport":{"width":800,"height":600},
                    "total":fields,"facts":facts,"frames":[],"canvasCoverage":0}}})
            } else {
                json!({"result":{"type":"boolean","value":true}})
            }
        }
        "Runtime.getProperties" => json!({ "result": (0..fields)
            .map(|index| json!({"name":index.to_string(),
                "value":{"objectId":format!("element-{}", index + 1)}}))
            .collect::<Vec<_>>() }),
        "DOM.describeNode" => json!({"node":{"backendNodeId":node(&params["objectId"])}}),
        "Accessibility.getPartialAXTree" => json!({"nodes":[{
            "backendDOMNodeId":params["backendNodeId"],"role":{"value":"textbox"},
            "name":{"value":format!("Field {}", params["backendNodeId"])},"ignored":false}]}),
        "DOM.resolveNode" => {
            json!({"object":{"objectId":format!("element-{}", params["backendNodeId"])}})
        }
        "Runtime.callFunctionOn" => {
            let declaration = params["functionDeclaration"].as_str().unwrap_or_default();
            if declaration.contains(super::target::FACTS) {
                return json!({"result":{"type":"object","value":{"kind":"field","inputType":"text",
                    "multiline":false,"secret":false,"documentOrigin":"https://example.test",
                    "origin":null,"method":null,"autocomplete":null,"controls":false,
                    "download":false,"text":"","frameOrigin":null,
                    "box":{"x":10,"y":120,"width":200,"height":30}}}});
            }
            let arguments = params["arguments"].as_array().cloned().unwrap_or_default();
            if !arguments
                .iter()
                .any(|argument| argument["value"] == json!({"kind":"identity"}))
            {
                return json!({"result":{"type":"undefined"}});
            }
            let nodes = arguments
                .iter()
                .filter(|argument| argument.get("objectId").is_some())
                .count();
            identities.lock().unwrap().push(nodes);
            json!({"result":{"type":"object","value":
                vec![json!({"status":"available","origin":"https://example.test"}); nodes]}})
        }
        _ => json!({}),
    }
}

/// A frame reads native field identity only when it asks (`identify`): an
/// observation that does not ask reads none, and one that asks reads every
/// candidate's in one identity read of the frame that owns them, whatever
/// their number.
#[tokio::test]
async fn an_observation_reads_field_identity_only_when_its_frame_asks_and_then_once() {
    let devtools = Devtools::start(5).await;
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, hello) = Host::hello(&endpoint, &devtools.browser, json!({})).await;
    assert_eq!(hello["success"], true, "{hello}");
    let mut observe = sequence(2, "41", json!([]), &path);
    observe["observe"] = json!(true);
    host.send(observe.clone()).await;
    let plain = host.reply().await;
    let candidates = plain["observation"]["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 5, "{plain}");
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate.get("field").is_none()),
        "{plain}"
    );
    assert_eq!(
        *devtools.identities.lock().unwrap(),
        Vec::<usize>::new(),
        "an observation that does not ask reads no field identity"
    );

    observe["id"] = json!(3);
    observe["identify"] = json!(true);
    host.send(observe).await;
    let identified = host.reply().await;
    assert_eq!(identified["success"], true, "{identified}");
    let candidates = identified["observation"]["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 5, "{identified}");
    for candidate in candidates {
        let field = &candidate["field"];
        assert_eq!(field["targetId"], "T1", "{candidate}");
        assert_eq!(field["loaderId"], "L");
        assert_eq!(field["frameId"], "F");
        assert_eq!(field["frameLoaderId"], "L");
        assert_eq!(field["origin"], "https://example.test");
        assert_eq!(field["backendNodeId"], candidate["backendNodeId"]);
        assert!(field["pageGeneration"].is_string());
    }
    assert_eq!(
        *devtools.identities.lock().unwrap(),
        [5],
        "one identity read covers every candidate of the frame"
    );
}

/// An input target resolves to the node its step's own check finds
/// (`target::find`), as the candidate a selector's resolution carries, with
/// its native field identity when the frame asks; one that finds no node,
/// a pointer over nothing, answers that nothing matched.
#[tokio::test]
async fn an_input_target_resolves_to_the_node_its_step_acts_on_or_to_none() {
    let devtools = Devtools::start(5).await;
    let endpoint = endpoint();
    let (_d, path) = directory();
    let (mut host, hello) = Host::hello(&endpoint, &devtools.browser, json!({})).await;
    assert_eq!(hello["success"], true, "{hello}");
    let mut resolve = sequence(2, "41", json!([]), &path);
    resolve["resolve"] = json!([{ "target": "focus" }, { "target": "pointer" }]);
    resolve["identify"] = json!(true);
    host.send(resolve).await;
    let reply = host.reply().await;
    assert_eq!(reply["success"], true, "{reply}");
    let resolved = reply["resolved"].as_array().unwrap();
    assert_eq!(resolved.len(), 2, "{reply}");
    let mut focus = resolved[0].clone();
    let field = focus.as_object_mut().unwrap().remove("field").unwrap();
    assert_eq!(
        focus,
        json!({ "target": "focus", "matches": 1, "ref": "e1", "backendNodeId": 3,
            "role": "textbox", "name": "Field 3", "states": {},
            "box": { "x": 10.0, "y": 120.0, "width": 200.0, "height": 30.0 },
            "effect": { "inputType": "text" } })
    );
    assert_eq!(field["backendNodeId"], 3, "{field}");
    assert_eq!(field["origin"], "https://example.test", "{field}");
    assert_eq!(resolved[1], json!({ "target": "pointer", "matches": 0 }));
    assert_eq!(*devtools.identities.lock().unwrap(), [1]);
}

fn wait() -> Value {
    step("agent_browser_wait_ms", json!({ "ms": 1 }))
}

fn directory() -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap();
    (directory, path)
}

#[tokio::test]
async fn a_hello_answers_the_catalog_the_driver_digest_and_the_channels_bounds() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_host, reply) = Host::hello(&endpoint, &browser, json!({})).await;
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["success"], true, "{reply}");
    let data = &reply["data"];
    assert_eq!(data["protocol"], 1);
    assert_eq!(data["sessionCustody"], 4);
    assert_eq!(data["catalog"], crate::mcp::host_bound::catalog_identity());
    assert!(data["catalog"].get("tools").is_none());
    assert_eq!(data["driverArtifactDigest"], DIGEST);
    assert_eq!(
        data["features"],
        json!(["motion", "credential", "fieldState", "inputTargets"])
    );
    assert_eq!(data["excludedOps"], json!(["agent_browser_run_playwright"]));
    assert_eq!(
        data["limits"],
        json!({ "maxInFlight": 4, "maxRequestBytes": 2097152, "maxReplyBytes": 4194304,"maxCustodyBytes":8389632,"maxCustodyChunkBytes":1048576,
            "ledgerEntries": 256, "ledgerBytes": 16777216, "candidates": 60, "resolve": 30 })
    );
}

/// A browser host's daemon adds what only that role serves: its profile
/// custody (C-CD-P) and the private Program transport. A conversation's
/// daemon lists neither, so a host sends neither to it.
#[tokio::test]
async fn only_a_browser_hosts_hello_lists_profile_custody_and_the_program_transport() {
    let browser = Arc::new(Scripted::default());
    let (_conversation, reply) = Host::hello(&endpoint_role(false), &browser, json!({})).await;
    assert_eq!(
        reply["data"]["features"],
        json!(["motion", "credential", "fieldState", "inputTargets"]),
        "{reply}"
    );
    let (_host, reply) = Host::hello(
        &endpoint_role(true),
        &browser,
        json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}}),
    )
    .await;
    assert_eq!(
        reply["data"]["features"],
        json!([
            "motion",
            "credential",
            "fieldState",
            "inputTargets",
            "profile",
            "browser-program-relay-v1"
        ]),
        "{reply}"
    );
}

#[tokio::test]
async fn a_hello_is_refused_for_another_binding_protocol_channel_or_owner() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    for (extra, code) in [
        (
            json!({ "binding": { "version": 1, "namespace": "other", "session": "browser", "requireSandbox": true } }),
            "agent_channel_binding",
        ),
        (
            json!({ "binding": { "version": 1, "namespace": "thread", "session": "other", "requireSandbox": true } }),
            "agent_channel_binding",
        ),
        (
            json!({ "binding": { "version": 1, "namespace": "thread", "session": "browser", "requireSandbox": false } }),
            "agent_channel_binding",
        ),
        (json!({ "protocol": 2 }), "agent_channel_protocol"),
    ] {
        let (_host, reply) = Host::hello(&endpoint, &browser, extra.clone()).await;
        assert_eq!(reply["success"], false, "{extra}");
        assert_eq!(reply["code"], code, "{extra}");
        assert_eq!(reply["id"], 1);
    }
    // A channel id is used once, and a hello once per channel.
    let (mut first, reply) = Host::hello(&endpoint, &browser, json!({})).await;
    assert_eq!(reply["success"], true);
    first.send(hello(CHANNEL_B, json!({ "id": 2 }))).await;
    assert_eq!(first.reply().await["code"], "agent_channel_protocol");
    let (_reused, reply) = Host::hello(&endpoint, &browser, json!({})).await;
    assert_eq!(reply["code"], "agent_channel_protocol");
    // An owner older than one the daemon saw for the Action is fenced.
    let mut newer = Host::open(
        &endpoint,
        &browser,
        hello(
            CHANNEL_B,
            json!({ "actionId": ACTION, "ownerGeneration": "42" }),
        ),
    )
    .await;
    assert_eq!(newer.reply().await["success"], true);
    let mut older = Host::open(
        &endpoint,
        &browser,
        hello(
            CHANNEL_C,
            json!({ "actionId": ACTION, "ownerGeneration": "41" }),
        ),
    )
    .await;
    assert_eq!(older.reply().await["code"], "agent_channel_fenced");
    // A connection whose hello was refused opened no channel to end.
    drop(older.writer);
    drop(older.lines);
    tokio::time::timeout(Duration::from_secs(10), older.served)
        .await
        .unwrap()
        .unwrap();
    assert!(browser.ended().is_empty(), "{:?}", browser.ended());
}

/// D127 (the warm browser pool): a daemon started without a namespace (a
/// warm browser no thread owns yet) serves the namespace of the first hello
/// an Action owns, and only that one from then on. Nothing without an owner
/// binds it, and a name no namespace may have never does.
#[tokio::test]
async fn a_daemon_started_without_a_namespace_serves_the_first_owned_hellos() {
    let env = crate::test_utils::EnvGuard::new(&[
        "AGENT_BROWSER_NAMESPACE",
        "AGENT_BROWSER_REQUIRE_SANDBOX",
    ]);
    env.remove("AGENT_BROWSER_NAMESPACE");
    env.set("AGENT_BROWSER_REQUIRE_SANDBOX", "1");
    let warm = Arc::new(Endpoint::with_digest(
        Identity::of_daemon("browser", DaemonNamespace::of_daemon()),
        DIGEST,
    ));
    let browser = Arc::new(Scripted::default());
    let owned = |channel: &str, namespace: &str, generation: &str| {
        hello(
            channel,
            json!({ "actionId": ACTION, "ownerGeneration": generation,
                "binding": { "version": 1, "namespace": namespace, "session": "browser",
                    "requireSandbox": true } }),
        )
    };
    let mut answers = Vec::new();
    for frame in [
        // No owner: the theme push, which binds nothing.
        hello(CHANNEL_A, json!({})),
        // No namespace may be empty or carry a path.
        owned(CHANNEL_A, "", "1"),
        owned(CHANNEL_A, "../thread", "1"),
        // A hello refused for its session binds nothing either.
        hello(
            CHANNEL_A,
            json!({ "actionId": ACTION, "ownerGeneration": "1",
                "binding": { "version": 1, "namespace": "intruder", "session": "other",
                    "requireSandbox": true } }),
        ),
        // The first owned hello binds.
        owned(CHANNEL_A, "thread", "1"),
        // Then another namespace is refused, owned or not.
        owned(CHANNEL_B, "other", "2"),
        hello(
            CHANNEL_B,
            json!({ "binding": { "version": 1, "namespace": "other", "session": "browser",
                "requireSandbox": true } }),
        ),
        // And its own is served, owned or not.
        hello(CHANNEL_B, json!({})),
    ] {
        let mut host = Host::open(&warm, &browser, frame).await;
        let reply = host.reply().await;
        answers.push((reply["success"] == true, reply["code"].clone()));
    }
    let refused = (false, json!("agent_channel_binding"));
    assert_eq!(
        answers,
        [
            refused.clone(),
            refused.clone(),
            refused.clone(),
            refused.clone(),
            (true, Value::Null),
            refused.clone(),
            refused,
            (true, Value::Null),
        ]
    );
}

/// A daemon started in a namespace serves only its own, whatever an owned
/// hello names first.
#[tokio::test]
async fn a_daemon_started_in_a_namespace_is_never_rebound() {
    let env = crate::test_utils::EnvGuard::new(&[
        "AGENT_BROWSER_NAMESPACE",
        "AGENT_BROWSER_REQUIRE_SANDBOX",
    ]);
    env.set("AGENT_BROWSER_NAMESPACE", "thread");
    env.set("AGENT_BROWSER_REQUIRE_SANDBOX", "1");
    let started = Arc::new(Endpoint::with_digest(
        Identity::of_daemon("browser", DaemonNamespace::of_daemon()),
        DIGEST,
    ));
    let browser = Arc::new(Scripted::default());
    let (_other, reply) = Host::hello(
        &started,
        &browser,
        json!({ "actionId": ACTION, "ownerGeneration": "1",
            "binding": { "version": 1, "namespace": "other", "session": "browser",
                "requireSandbox": true } }),
    )
    .await;
    assert_eq!(reply["code"], "agent_channel_binding");
    let (_own, reply) = Host::hello(
        &started,
        &browser,
        json!({ "actionId": ACTION, "ownerGeneration": "1" }),
    )
    .await;
    assert_eq!(reply["success"], true, "{reply}");
}

#[tokio::test]
async fn frames_before_a_hello_or_off_the_agent_action_are_refused_in_step() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let mut host = Host::open(
        &endpoint,
        &browser,
        sequence(1, "1", json!([title()]), &path),
    )
    .await;
    let refused = host.reply().await;
    assert_eq!(refused["code"], "agent_channel_protocol", "{refused}");
    assert_eq!(refused["steps"], json!([]));
    host.send(hello(CHANNEL_A, json!({ "id": 2 }))).await;
    assert_eq!(host.reply().await["success"], true);
    // A control operation on the agent connection never runs.
    host.send(
        json!({ "action": "ambit_browser_control", "op": "acquire", "id": 3,
        "controllerId": "aabbccdd-1111-4222-8333-123456789abc", "expiresAt": 1 }),
    )
    .await;
    let control = host.reply().await;
    assert_eq!(control["id"], 3);
    assert_eq!(control["code"], "agent_channel_protocol", "{control}");
    assert!(browser.ran().is_empty());
    // A line that is not a frame at all ends the connection.
    host.writer.write_all(b"not json\n").await.unwrap();
    assert!(host.closed().await);
}

#[tokio::test]
async fn a_sequence_runs_its_steps_in_order_and_answers_each_with_the_frame_timing() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    let mut frame = sequence(
        7,
        "41",
        json!([
            step(
                "agent_browser_open",
                json!({ "url": "https://example.com/pricing" })
            ),
            step("agent_browser_get_text", json!({ "selector": "main" }))
        ]),
        &path,
    );
    frame["observe"] = json!(true);
    let frame_steps = frame["steps"].clone();
    host.send(frame).await;
    let reply = host.reply().await;
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["success"], true, "{reply}");
    assert!(reply.get("code").is_none());
    let steps = reply["steps"].as_array().unwrap();
    assert_eq!(
        steps
            .iter()
            .map(|step| step["op"].clone())
            .collect::<Vec<_>>(),
        [json!("agent_browser_open"), json!("agent_browser_get_text")]
    );
    assert_eq!(
        steps[0]["timing"],
        json!({ "queueUs": 10, "opUs": 100, "motionUs": 0 })
    );
    assert_eq!(reply["browser"]["page"]["pageGeneration"], "G");
    assert_eq!(reply["observation"]["candidates"], json!([]));
    assert_eq!(
        reply["timing"],
        json!({ "queueUs": 25, "opUs": 200, "motionUs": 0, "observeUs": 50 })
    );
    assert_eq!(
        browser.ran(),
        ["agent_browser_open", "agent_browser_get_text"]
    );
    // Its outcome is in the ledger, as the reply carried it, with each
    // step's arguments beside its result.
    host.send(op_status(8, "41", Some((CHANNEL_A, 7)), 0)).await;
    let status = host.reply().await;
    assert_eq!(status["data"]["state"], "settled", "{status}");
    let kept = status["data"]["result"]["steps"].as_array().unwrap();
    for (index, (kept, answered)) in kept.iter().zip(steps).enumerate() {
        let mut answered = answered.clone();
        answered["arguments"] = frame_steps[index]["arguments"].clone();
        assert_eq!(*kept, answered);
    }
    assert_eq!(kept.len(), 2);
    assert_eq!(status["data"]["result"]["browser"], reply["browser"]);
    assert_eq!(status["data"]["result"]["success"], true);
}

#[tokio::test]
async fn a_sequence_stops_at_its_first_step_that_does_not_succeed() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(
        2,
        "41",
        json!([title(), step("agent_browser_get_url", json!({})), title()]),
        &path,
    ))
    .await;
    let reply = host.reply().await;
    assert_eq!(reply["success"], false);
    assert!(reply.get("code").is_none(), "{reply}");
    assert_eq!(reply["steps"].as_array().unwrap().len(), 2);
    assert_eq!(reply["steps"][1]["result"]["isError"], true);
    assert_eq!(
        browser.ran(),
        ["agent_browser_get_title", "agent_browser_get_url"]
    );
}

#[tokio::test]
async fn a_frame_with_an_invalid_step_is_refused_before_any_step_runs() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    for (id, bad, message) in [
        (
            2,
            step(
                "agent_browser_run_playwright",
                json!({ "code": "return 1" }),
            ),
            "agent_browser_run_playwright runs on the file protocol, not on the agent channel.",
        ),
        (
            3,
            step("agent_browser_click", json!({ "selector": "#go" })),
            "A step that acts on an element carries the pageGeneration and effects preconditions.",
        ),
        (
            4,
            step("agent_browser_batch", json!({})),
            "Tool is not in the host-bound browser profile.",
        ),
    ] {
        host.send(sequence(id, "41", json!([title(), bad]), &path))
            .await;
        let reply = host.reply().await;
        assert_eq!(reply["code"], "browser_operation_rejected", "{reply}");
        assert_eq!(reply["error"], message);
        assert_eq!(reply["data"], json!({ "step": 1 }));
        assert_eq!(reply["steps"], json!([]));
        host.send(op_status(100 + id, "41", Some((CHANNEL_A, id)), 0))
            .await;
        assert_eq!(host.reply().await["data"]["state"], "not_started");
    }
    assert!(browser.ran().is_empty());
}

#[tokio::test]
async fn a_second_sequence_sent_while_one_is_unanswered_is_refused_and_never_starts() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    host.send(sequence(3, "41", json!([title()]), &path)).await;
    host.send(op_status(4, "41", Some((CHANNEL_A, 3)), 0)).await;
    // Let the endpoint read both while the first runs.
    tokio::time::sleep(Duration::from_millis(50)).await;
    browser.go.notify_one();
    assert_eq!(host.reply().await["success"], true);
    let second = host.reply().await;
    assert_eq!(second["id"], 3);
    assert_eq!(second["code"], "agent_channel_protocol", "{second}");
    assert_eq!(host.reply().await["data"]["state"], "not_started");
    assert_eq!(browser.ran(), ["agent_browser_wait_ms"]);
}

#[tokio::test]
async fn a_connection_that_ends_mid_sequence_keeps_the_prefix_and_starts_nothing_more() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([title(), wait(), title()]), &path))
        .await;
    host.send(sequence(3, "41", json!([title()]), &path)).await;
    browser.started.notified().await;
    // The host goes away while the second step runs.
    drop(host.writer);
    drop(host.lines);
    tokio::time::sleep(Duration::from_millis(50)).await;
    browser.go.notify_one();
    tokio::time::timeout(Duration::from_secs(10), host.served)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        browser.ran(),
        ["agent_browser_get_title", "agent_browser_wait_ms"]
    );
    // The channel ended once its running step was done, and only then.
    assert_eq!(browser.ended(), [(CHANNEL_A.to_string(), 2)]);
    // A new channel of the same owner reads what happened.
    let mut reopened = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(reopened.reply().await["success"], true);
    reopened
        .send(op_status(2, "41", Some((CHANNEL_A, 2)), 0))
        .await;
    let settled = reopened.reply().await;
    assert_eq!(settled["data"]["state"], "settled", "{settled}");
    assert_eq!(settled["data"]["result"]["success"], true);
    let steps = settled["data"]["result"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 2, "the acknowledged prefix: {settled}");
    reopened
        .send(op_status(3, "41", Some((CHANNEL_A, 3)), 0))
        .await;
    assert_eq!(reopened.reply().await["data"]["state"], "not_started");
    reopened
        .send(op_status(4, "41", Some((CHANNEL_A, 9)), 0))
        .await;
    assert_eq!(reopened.reply().await["data"]["state"], "not_started");
}

#[tokio::test]
async fn a_newer_owner_fences_the_older_ones_channel_between_its_steps() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut old, _) = Host::hello(&endpoint, &browser, json!({})).await;
    old.send(sequence(2, "41", json!([wait(), title()]), &path))
        .await;
    browser.started.notified().await;
    let mut new = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(new.reply().await["success"], true);
    // Asking what happened registers the newer owner, which stops the old
    // channel before its next step.
    new.send(op_status(2, "42", Some((CHANNEL_A, 2)), 0)).await;
    assert_eq!(new.reply().await["data"]["state"], "running");
    browser.go.notify_one();
    let stopped = old.reply().await;
    assert_eq!(stopped["success"], true, "{stopped}");
    assert_eq!(stopped["steps"].as_array().unwrap().len(), 1);
    assert_eq!(browser.ran(), ["agent_browser_wait_ms"]);
    // Nothing more starts on the old channel, and its owner is refused.
    old.send(sequence(3, "41", json!([title()]), &path)).await;
    assert_eq!(old.reply().await["code"], "agent_channel_fenced");
    old.send(op_status(4, "41", None, 0)).await;
    assert_eq!(old.reply().await["code"], "agent_channel_fenced");
    new.send(op_status(3, "42", Some((CHANNEL_A, 2)), 0)).await;
    let settled = new.reply().await;
    assert_eq!(settled["data"]["state"], "settled");
    assert_eq!(
        settled["data"]["result"]["steps"].as_array().unwrap().len(),
        1
    );
    assert_eq!(browser.ran(), ["agent_browser_wait_ms"]);
}

#[tokio::test]
async fn op_status_answers_each_state_and_can_wait_for_a_running_frame() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut runner, _) = Host::hello(&endpoint, &browser, json!({})).await;
    runner.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    let mut asker = Host::open(&endpoint, &browser, hello(CHANNEL_B, json!({}))).await;
    assert_eq!(asker.reply().await["success"], true);
    asker
        .send(op_status(2, "41", Some((CHANNEL_A, 2)), 0))
        .await;
    assert_eq!(asker.reply().await["data"]["state"], "running");
    // A frame not yet received on a live channel may still arrive.
    asker
        .send(op_status(3, "41", Some((CHANNEL_A, 9)), 0))
        .await;
    assert_eq!(asker.reply().await["data"]["state"], "running");
    // A channel this daemon never saw.
    asker
        .send(op_status(4, "41", Some((CHANNEL_C, 1)), 0))
        .await;
    assert_eq!(asker.reply().await["data"]["state"], "unknown");
    // A held answer comes as soon as the frame settles.
    asker
        .send(op_status(5, "41", Some((CHANNEL_A, 2)), 10_000))
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    browser.go.notify_one();
    let settled = asker.reply().await;
    assert_eq!(settled["data"]["state"], "settled", "{settled}");
    assert_eq!(runner.reply().await["success"], true);
    // Without `of`: every entry of the Action, in the order received.
    asker.send(op_status(6, "41", None, 0)).await;
    let entries = asker.reply().await;
    let listed = entries["data"]["entries"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{entries}");
    assert_eq!(listed[0]["channel"], CHANNEL_A);
    assert_eq!(listed[0]["id"], 2);
    assert_eq!(listed[0]["state"], "settled");
    // Another Action's frame is not answered.
    asker
        .send(json!({ "type": "op_status", "id": 7, "actionId": "11111111-2222-4333-8444-555555555555",
            "ownerGeneration": "1", "of": { "channel": CHANNEL_A, "id": 2 } }))
        .await;
    assert_eq!(asker.reply().await["code"], "agent_channel_protocol");
}

#[tokio::test]
async fn a_reply_over_its_bound_sends_its_largest_results_to_files_and_cuts_nothing() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    let html = |size: usize| {
        step(
            "agent_browser_get_html",
            json!({ "selector": format!("#{size}") }),
        )
    };
    // Each result carries its text twice (the model's text and the data).
    host.send(sequence(
        2,
        "41",
        json!([html(3 << 19), html(3 << 19), html(50_000), html(10)]),
        &path,
    ))
    .await;
    let mut text = String::new();
    host.lines.read_line(&mut text).await.unwrap();
    assert!(text.len() <= reply::MAX_REPLY_BYTES, "{}", text.len());
    let reply: Value = serde_json::from_str(&text).unwrap();
    let steps = reply["steps"].as_array().unwrap();
    // One of the two 3 MiB results had to leave the line; the rest fit.
    let referenced: Vec<usize> = (0..4)
        .filter(|index| reply::is_reference(&steps[*index]["result"]))
        .collect();
    assert_eq!(referenced.len(), 1, "{referenced:?}");
    let reference = &steps[referenced[0]]["result"];
    let file = std::fs::read(reference["path"].as_str().unwrap()).unwrap();
    assert_eq!(reference["sizeBytes"], file.len());
    let written: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(
        written["content"][0]["text"].as_str().unwrap().len(),
        3 << 19
    );
    assert_eq!(steps[3]["result"]["content"][0]["text"], "h".repeat(10));
    // The ledger keeps every result over 64 KiB as a reference, one file each.
    host.send(op_status(3, "41", Some((CHANNEL_A, 2)), 0)).await;
    let status = host.reply().await;
    let kept = status["data"]["result"]["steps"].as_array().unwrap();
    for (index, step) in kept.iter().take(3).enumerate() {
        assert!(reply::is_reference(&step["result"]), "{index}");
        assert!(step["result"]["path"].is_string());
    }
    assert_eq!(kept[3]["result"], steps[3]["result"]);
    assert_eq!(std::fs::read_dir(path.join("steps")).unwrap().count(), 3);
}

#[tokio::test]
async fn frames_past_the_read_ahead_bound_close_the_connection() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    let mut pad = op_status(3, "41", None, 0);
    pad["pad"] = json!("p".repeat(3 << 20));
    let _ = host.writer.write_all(line(&pad).as_bytes()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    browser.go.notify_one();
    // The running frame still answers; then the connection ends.
    assert_eq!(host.reply().await["success"], true);
    assert!(host.closed().await);
}

#[tokio::test]
async fn a_paused_sequence_emits_need_and_accepts_the_reply_without_command_deadlock() {
    let (events, _) = tokio::sync::broadcast::channel(16);
    let browser = Arc::new(Scripted {
        custody: Some(events),
        ..Scripted::default()
    });
    let endpoint = endpoint_role(true);
    let (_directory, path) = directory();
    let (mut host, hello) = Host::hello(&endpoint, &browser, json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}})).await;
    assert_eq!(hello["data"]["sessionCustody"], 4);
    assert_eq!(hello["data"]["limits"]["maxRequestBytes"], 2 << 20);
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    let need = host.reply().await;
    assert_eq!(need["type"], "site_session.need");
    assert!(need.get("id").is_none());
    host.send(
        json!({"type":"site_session.refuse","id":3,"requestId":need["requestId"],
        "site":need["site"],"reason":"denied"}),
    )
    .await;
    let attached = host.reply().await;
    assert_eq!(attached["id"], 3);
    assert_eq!(attached["success"], true);
    let sequence = host.reply().await;
    assert_eq!(sequence["id"], 2);
    assert_eq!(sequence["success"], true);
}

#[tokio::test]
async fn immutable_host_binding_gates_custody_and_remote_programs() {
    let browser = Arc::new(Scripted::default());
    let forged = json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}});
    let (_, denied) = Host::hello(&endpoint(), &browser, forged.clone()).await;
    assert_eq!(denied["code"], "agent_channel_binding");
    let (_, denied) = Host::hello(&endpoint_role(true), &browser, json!({})).await;
    assert_eq!(denied["code"], "agent_channel_binding");
    let (mut standalone, accepted) = Host::hello(&endpoint(), &browser, json!({})).await;
    assert_eq!(accepted["success"], true);
    standalone
        .send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
        .await;
    assert_eq!(standalone.reply().await["success"], false);
    standalone.send(json!({"type":"program.status","id":3,"programId":"6b87fd14-4712-45e1-829e-95ee008fd783","actionId":ACTION,"ownerGeneration":"1"})).await;
    assert_eq!(standalone.reply().await["code"], "agent_channel_binding");
}

#[tokio::test]
async fn remote_status_settles_independently_beside_an_unanswered_sequence() {
    let endpoint = endpoint_role(true);
    let browser = Arc::new(Scripted::default());
    let (_directory, path) = directory();
    let (mut host,hello)=Host::hello(&endpoint,&browser,json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}})).await;
    assert_eq!(hello["success"], true);
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    host.send(json!({"type":"program.status","id":3,"programId":"6b87fd14-4712-45e1-829e-95ee008fd783","actionId":ACTION,"ownerGeneration":"41"})).await;
    let reply = host.reply().await;
    assert_eq!(
        reply["id"], 3,
        "metadata must settle without waiting behind sequence2"
    );
    assert_eq!(reply["data"]["nativeInputSettled"], true);
    assert_eq!(host.reply().await["id"], 2);
}

#[tokio::test]
async fn native_file_registration_answers_without_holding_a_program_slot_or_sequence() {
    let endpoint = endpoint_role(true);
    let browser = Arc::new(Scripted::default());
    let (_directory, path) = directory();
    let(mut host,hello)=Host::hello(&endpoint,&browser,json!({"binding":{"version":1,"namespace":"thread","session":"browser","requireSandbox":true,"browserHost":true}})).await;
    assert_eq!(hello["success"], true);
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    host.send(
        json!({"type":"action.files","id":3,"actionId":ACTION,"ownerGeneration":"41","files":[]}),
    )
    .await;
    let staged = host.reply().await;
    assert_eq!(staged["id"], 3);
    assert_eq!(staged["data"]["registered"], 0);
    assert_eq!(host.reply().await["id"], 2);
    host.send(
        json!({"type":"action.files.release","id":4,"actionId":ACTION,"ownerGeneration":"41"}),
    )
    .await;
    assert_eq!(host.reply().await["data"]["released"], true);
}

#[tokio::test]
async fn a_need_while_the_channel_is_idle_is_delivered_only_to_its_owner() {
    let (events, _) = tokio::sync::broadcast::channel(16);
    let browser = Arc::new(Scripted {
        custody: Some(events.clone()),
        ..Scripted::default()
    });
    let endpoint = endpoint();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    let _ = events.send((
        ChannelId::parse(CHANNEL_B).unwrap(),
        json!({"type":"site_session.need","site":"https://other.com"}),
    ));
    let _ = events.send((
        ChannelId::parse(CHANNEL_A).unwrap(),
        json!({"type":"site_session.need","site":"https://example.com"}),
    ));
    assert_eq!(host.reply().await["site"], "https://example.com");
}

#[tokio::test]
async fn a_channel_that_ends_is_told_to_the_browser_after_its_last_step() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_d, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([title(), title()]), &path))
        .await;
    assert_eq!(host.reply().await["success"], true);
    assert!(browser.ended().is_empty(), "a live channel has not ended");
    drop(host.writer);
    drop(host.lines);
    tokio::time::timeout(Duration::from_secs(10), host.served)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(browser.ended(), [(CHANNEL_A.to_string(), 2)]);
}

#[tokio::test]
async fn channel_eof_fences_custody_before_the_running_step_settles() {
    let (endpoint, browser) = (endpoint(), Arc::new(Scripted::default()));
    let (_directory, path) = directory();
    let (mut host, _) = Host::hello(&endpoint, &browser, json!({})).await;
    host.send(sequence(2, "41", json!([wait()]), &path)).await;
    browser.started.notified().await;
    drop(host.writer);
    drop(host.lines);
    let fenced =
        tokio::time::timeout(Duration::from_secs(1), browser.custody_closed.notified()).await;
    browser.go.notify_one();
    tokio::time::timeout(Duration::from_secs(10), host.served)
        .await
        .unwrap()
        .unwrap();
    assert!(
        fenced.is_ok(),
        "custody authority must end on EOF while ordinary input still settles"
    );
}

/// Strict boot and canonical native control custody, against actual Chrome.
/// The composed Daytona proof separately establishes provider view/peer targeting.
#[test]
#[ignore = "requires the qualified native Chrome image and display helper"]
fn e2e_private_holder_quiescence_real_chrome_barrier_program_and_cleanup_failure() {
    crate::test_utils::e2e(|| async {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::AsyncReadExt;
        use tokio_tungstenite::tungstenite::Message;
        let (host, holder) = holder_fixture();
        let (_directory, path) = directory();
        let env = crate::test_utils::EnvGuard::new(&[
            "AGENT_BROWSER_WINDOW_STREAM",
            "DISPLAY",
            "AGENT_BROWSER_SESSION",
            "AGENT_BROWSER_NAMESPACE",
            "AGENT_BROWSER_SOCKET_DIR",
            "AGENT_BROWSER_REQUIRE_SANDBOX",
            "AMBIT_WORKSPACE_ROLE",
            lifecycle::BOOT_ENV,
        ]);
        env.set("AGENT_BROWSER_WINDOW_STREAM", "1");
        env.set("DISPLAY", "");
        env.set("AGENT_BROWSER_SESSION", "browser");
        env.set("AGENT_BROWSER_NAMESPACE", &host.profile_id.replace('-', ""));
        env.set("AGENT_BROWSER_SOCKET_DIR", path.to_str().unwrap());
        env.set("AGENT_BROWSER_REQUIRE_SANDBOX", "1");
        env.set("AMBIT_WORKSPACE_ROLE", "browser_host");
        env.set(
            lifecycle::BOOT_ENV,
            &serde_json::to_string(&host.boot()).unwrap(),
        );
        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hold", listener.local_addr().unwrap());
        let server = {
            let (reached, release) = (reached.clone(), release.clone());
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let (reached, release) = (reached.clone(), release.clone());
                    tokio::spawn(async move {
                        let mut request = [0; 4096];
                        let count = stream.read(&mut request).await.unwrap();
                        if String::from_utf8_lossy(&request[..count]).starts_with("GET /hold ") {
                            reached.notify_one();
                            release.notified().await;
                        }
                        let html="<!doctype html><title>Old active settled</title><input><script>window.keys=[];addEventListener('keydown',e=>keys.push('down:'+e.key));addEventListener('keyup',e=>keys.push('up:'+e.key));</script>";
                        let reply=format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",html.len());
                        let _ = stream.write_all(reply.as_bytes()).await;
                    });
                }
            })
        };
        let state = Arc::new(tokio::sync::Mutex::new(
            crate::native::actions::DaemonState::new(),
        ));
        let (custody, namespace, control, operations) = {
            let state = state.lock().await;
            (
                state.site_custody.clone(),
                state.namespace.clone(),
                state.browser_control.clone(),
                state.playwright_operations.clone(),
            )
        };
        let agents = AgentChannels::for_daemon("browser", namespace, state.clone(), custody)
            .await
            .unwrap();
        assert_eq!(
            agents
                .lifecycle_request(lifecycle::Request::Attach { host: host.clone() })
                .await["success"],
            true
        );
        let endpoint = &agents.endpoint;
        let browser = &agents.browser;
        endpoint.activate_holder(&host, &holder, None).unwrap();
        let mut a =
            Host::open_native(&agents, holder_hello(CHANNEL_A, &host, &holder, ACTION)).await;
        assert_eq!(a.reply().await["success"], true);
        a.send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
            .await;
        assert_eq!(a.reply().await["success"], true);
        a.send(sequence(
            3,
            "1",
            json!([step(
                "agent_browser_open",
                json!({"url":"data:text/html,<title>Initial</title>"})
            )]),
            &path,
        ))
        .await;
        let opened = a.reply().await;
        assert_eq!(opened["success"], true, "{opened}");
        let mut b =
            Host::open_native(&agents, holder_hello(CHANNEL_B, &host, &holder, CHANNEL_C)).await;
        assert_eq!(b.reply().await["success"], true);
        a.send(sequence(
            4,
            "1",
            json!([
                step("agent_browser_open", json!({"url":url})),
                step(
                    "agent_browser_open",
                    json!({"url":"data:text/html,<title>STALE A</title>"})
                )
            ]),
            &path,
        ))
        .await;
        tokio::time::timeout(Duration::from_secs(20), reached.notified())
            .await
            .expect("Chrome reached the controlled navigation barrier");
        let mut queued = sequence(
            2,
            "1",
            json!([step(
                "agent_browser_open",
                json!({"url":"data:text/html,<title>STALE B</title>"})
            )]),
            &path,
        );
        queued["actionId"] = json!(CHANNEL_C);
        b.send(queued).await;
        b.send(json!({"type":"program.status","id":3,"actionId":CHANNEL_C,"ownerGeneration":"1","programId":CHANNEL_A})).await;
        assert_eq!(
            b.reply().await["id"],
            3,
            "independent metadata proves B's sequence is waiting behind A"
        );
        // The exact old person's acquire is admitted while Active, then
        // actually waits behind Chrome's held navigation. Its existing
        // pending takeover must be visible before a drain can become Clean.
        let mut pending = control.lock().await.interrupts().subscribe();
        let queued_acquire = {
            let (state, control, operations, agents) = (
                state.clone(),
                control.clone(),
                operations.clone(),
                agents.clone(),
            );
            let binding = holder::Binding {
                host: host.clone(),
                holder: holder.clone(),
            };
            tokio::spawn(async move {
                let command = json!({"action":crate::native::browser_control::ACTION,"op":"acquire","controllerId":CHANNEL_A,"expiresAt":crate::native::stream::timestamp_ms()+20_000});
                crate::native::daemon::execute_control_command(
                    &state,
                    &control,
                    &operations,
                    &agents,
                    &command,
                    Some(&binding),
                    std::time::Instant::now(),
                )
                .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), pending.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(control.lock().await.holder_has_custody());
        assert!(!queued_acquire.is_finished());
        let drain = {
            let (agents, host, holder) = (agents.clone(), host.clone(), holder.clone());
            tokio::spawn(async move {
                agents
                    .endpoint
                    .quiesce_holder(&host, &holder, &agents.browser)
                    .await
            })
        };
        endpoint
            .ledger
            .holder_stopped(Some(ChannelId::parse(CHANNEL_A).unwrap()))
            .await;
        let pending = endpoint.holder_status(&host).unwrap();
        assert_eq!(pending.phase, Some(holder::Phase::Draining));
        assert_eq!(pending.pending_channels, 2);
        assert!(!drain.is_finished());
        let mut next = holder.clone();
        next.id = CHANNEL_C.into();
        next.run_id = CHANNEL_B.into();
        assert!(endpoint
            .activate_holder(&host, &next, Some(&holder.id))
            .is_err());
        release.notify_one();
        let clean = tokio::time::timeout(Duration::from_secs(20), drain)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(clean.phase, Some(holder::Phase::Clean), "{clean:?}");
        let queued_acquire = queued_acquire.await.unwrap();
        assert_eq!(queued_acquire["code"],"browser_control_stale","an acquire admitted before drain must recheck after native command custody: {queued_acquire}");
        assert!(!control.lock().await.holder_has_custody());
        println!("HR3_QUEUED_ACQUIRE {queued_acquire}");
        let old = a.reply().await;
        let queued = b.reply().await;
        assert_eq!(
            old["steps"].as_array().unwrap().len(),
            1,
            "old second navigation never starts"
        );
        assert_eq!(
            queued["steps"][0]["result"]["structuredContent"]["response"]["code"], FENCED,
            "{queued}"
        );
        a.served.await.unwrap();
        b.served.await.unwrap();
        assert_eq!(
            state
                .lock()
                .await
                .browser
                .as_ref()
                .unwrap()
                .evaluate("document.title", None)
                .await
                .unwrap(),
            json!("Old active settled")
        );
        println!("HR3_BARRIER {}", serde_json::to_string(&clean).unwrap());
        endpoint
            .activate_holder(&host, &next, Some(&holder.id))
            .unwrap();
        let mut c = Host::open_native(&agents, holder_hello(CHANNEL_C, &host, &next, ACTION)).await;
        assert_eq!(c.reply().await["success"], true);
        c.send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
            .await;
        assert_eq!(c.reply().await["success"], true);
        c.send(json!({"type":"program.open","id":3,"actionId":ACTION,"ownerGeneration":"1","programId":CHANNEL_B,"timeoutMs":60000})).await;
        let program = c.reply().await;
        assert_eq!(program["success"], true, "{program}");
        assert!(state.lock().await.playwright_operations.active());
        let (mut socket, _) =
            tokio_tungstenite::connect_async(program["data"]["endpoint"].as_str().unwrap())
                .await
                .unwrap();
        for (id, method, params) in [
            (1, "Browser.getVersion", json!({})),
            (
                2,
                "Target.attachToTarget",
                json!({"targetId":program["data"]["targetId"],"flatten":true}),
            ),
        ] {
            socket
                .send(Message::Text(
                    json!({"id":id,"method":method,"params":params}).to_string(),
                ))
                .await
                .unwrap();
            loop {
                let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if let Message::Text(text) = message {
                    let reply: Value = serde_json::from_str(&text).unwrap();
                    if reply["id"] == id {
                        assert!(reply.get("error").is_none(), "{reply}");
                        if id == 2 {
                            socket.send(Message::Text(json!({"id":3,"method":"Input.dispatchKeyEvent","sessionId":reply["result"]["sessionId"],"params":{"type":"keyDown","key":"Shift","code":"ShiftLeft","windowsVirtualKeyCode":16,"nativeVirtualKeyCode":16,"modifiers":8}}).to_string())).await.unwrap();
                        }
                        break;
                    }
                }
            }
        }
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Message::Text(text) = message {
                let reply: Value = serde_json::from_str(&text).unwrap();
                if reply["id"] == 3 {
                    assert!(reply.get("error").is_none(), "{reply}");
                    break;
                }
            }
        }
        let program_clean = tokio::time::timeout(
            Duration::from_secs(20),
            endpoint.quiesce_holder(&host, &next, browser),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            program_clean.phase,
            Some(holder::Phase::Clean),
            "{program_clean:?}"
        );
        c.served.await.unwrap();
        let held_state = state.lock().await;
        assert!(
            !held_state.playwright_operations.active(),
            "Program operation slot must be released before clean"
        );
        let keys = held_state
            .browser
            .as_ref()
            .unwrap()
            .evaluate("window.keys", None)
            .await
            .unwrap();
        assert!(
            keys.as_array().unwrap().contains(&json!("down:Shift")),
            "{keys}"
        );
        assert!(
            keys.as_array().unwrap().contains(&json!("up:Shift")),
            "held native input must be released before clean: {keys}"
        );
        drop(held_state);
        drop(socket);
        println!(
            "HR3_PROGRAM {}",
            serde_json::to_string(&program_clean).unwrap()
        );
        let mut person = next.clone();
        person.id = CHANNEL_B.into();
        person.run_id = CHANNEL_A.into();
        endpoint
            .activate_holder(&host, &person, Some(&next.id))
            .unwrap();
        let control_command = |op: &str, controller: &str| {
            let mut value = json!({"action":crate::native::browser_control::ACTION,"op":op,"controllerId":controller});
            if op == "acquire" {
                value["expiresAt"] = json!(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_millis() as u64
                        + 20_000
                );
            }
            crate::native::browser_control::ControlRequest::parse(&value)
                .unwrap()
                .bind(holder::Binding {
                    host: host.clone(),
                    holder: person.clone(),
                })
        };
        {
            let held = state.lock().await;
            let native = held.browser.as_ref().unwrap();
            held.browser_control
                .lock()
                .await
                .execute(
                    control_command("acquire", CHANNEL_A),
                    Some((&native.client, native.active_session_id().unwrap())),
                )
                .await
                .unwrap();
        }
        assert!(
            endpoint
                .quiesce_holder(&host, &person, browser)
                .await
                .is_err(),
            "a person holding the window withholds Clean"
        );
        assert_eq!(
            endpoint.holder_status(&host).unwrap().phase,
            Some(holder::Phase::Draining)
        );
        {
            let held = state.lock().await;
            let native = held.browser.as_ref().unwrap();
            held.browser_control
                .lock()
                .await
                .execute(
                    control_command("release", CHANNEL_A),
                    Some((&native.client, native.active_session_id().unwrap())),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            endpoint
                .quiesce_holder(&host, &person, browser)
                .await
                .unwrap()
                .phase,
            Some(holder::Phase::Clean)
        );
        // Retaining the exact old scope cannot reopen human custody after
        // Clean. A pre-check at link open alone would fail this test.
        {
            let held = state.lock().await;
            let native = held.browser.as_ref().unwrap();
            let delayed = held
                .browser_control
                .lock()
                .await
                .execute(
                    control_command("acquire", CHANNEL_B),
                    Some((&native.client, native.active_session_id().unwrap())),
                )
                .await
                .unwrap_err();
            assert_eq!(delayed.code, "browser_control_stale");
            assert!(!held.browser_control.lock().await.holder_has_custody());
            held.browser_control.lock().await.observed();
            println!("HR3_DELAYED_CONTROL_REFUSED code={}", delayed.code);
        }
        // A real native CDP disconnect makes cleanup unknown/failed; it must
        // never become a clean handoff merely because all awaits returned.
        let mut failed = next.clone();
        failed.id = CHANNEL_A.into();
        failed.run_id = CHANNEL_A.into();
        endpoint
            .activate_holder(&host, &failed, Some(&person.id))
            .unwrap();
        let channel = "5b0c0b1e-6f0a-4c1c-9d59-0e3f2b7a9c44";
        let mut d = Host::open_native(&agents, holder_hello(channel, &host, &failed, ACTION)).await;
        assert_eq!(d.reply().await["success"], true);
        d.send(json!({"type":"site_sessions.offer","id":2,"sites":[]}))
            .await;
        assert_eq!(d.reply().await["success"], true);
        d.send(sequence(3, "1", json!([title()]), &path)).await;
        let read = d.reply().await;
        assert_eq!(read["success"], true, "{read}");
        {
            let held_state = state.lock().await;
            let native = held_state.browser.as_ref().unwrap();
            held_state.browser_control.lock().await.agent_input("input_keyboard",json!({"type":"keyDown","key":"Shift","code":"ShiftLeft","windowsVirtualKeyCode":16,"nativeVirtualKeyCode":16,"modifiers":8}),&native.client,native.active_session_id().unwrap()).await.unwrap();
            native.client.disconnect();
        }
        let refused = tokio::time::timeout(
            Duration::from_secs(20),
            endpoint.quiesce_holder(&host, &failed, browser),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(refused.phase, Some(holder::Phase::Draining));
        assert!(refused.error.is_some());
        d.served.await.unwrap();
        assert!(endpoint
            .activate_holder(&host, &holder, Some(&failed.id))
            .is_err());
        println!(
            "HR3_CLEANUP_FAILURE {}",
            serde_json::to_string(&refused).unwrap()
        );
        let _ = Box::pin(crate::native::actions::execute_command(
            &json!({"action":"close"}),
            &mut *state.lock().await,
        ))
        .await;
        server.abort();
        let _ = server.await;
    });
}
