//! A viewer on the stream's WebSocket negotiates video, is sent units instead
//! of frames while subscribed, and returns to frames, whole, when it stops.
//! A paced viewer acknowledges frames until `started`, so the frames in
//! flight stay owed across a subscription that ends before its first unit.
//! The display is played by the test: frames on its frame channel, pictures
//! through the picture channel's fake with the real encoder.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use super::video::testing::{Change, FakeScreen, RED};
use super::{FrameMetadata, IdleActivity, StreamServer};
use crate::native::display::pictures::fake::FakeHelper;
use crate::native::display::{DisplayClient, TestPictures};
use crate::native::video::{encodes, VideoCodec};

type Viewer =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// What arrives on the viewer's socket.
#[derive(Debug)]
enum Received {
    Record(Value),
    /// A binary message's header.
    Binary(Value),
}

async fn receive(viewer: &mut Viewer) -> Received {
    receive_until(viewer, Instant::now() + Duration::from_secs(5))
        .await
        .expect("a message")
}

/// What arrives on the viewer's socket before `deadline`, if anything.
async fn receive_until(viewer: &mut Viewer, deadline: Instant) -> Option<Received> {
    loop {
        let message = tokio::time::timeout_at(deadline, viewer.next())
            .await
            .ok()?
            .expect("an open socket")
            .unwrap();
        match message {
            Message::Text(text) => {
                return Some(Received::Record(serde_json::from_str(&text).unwrap()))
            }
            Message::Binary(bytes) => {
                let end = 4 + u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
                let header: Value = serde_json::from_slice(&bytes[4..end]).unwrap();
                if header["track"] == "video" {
                    // This connection negotiates whole legacy units. The
                    // transport fixture consumes a complete body; real
                    // decoder/paint acknowledgement is qualified separately.
                    assert_eq!(
                        header["byteLength"].as_u64(),
                        Some((bytes.len() - end) as u64)
                    );
                }
                return Some(Received::Binary(header));
            }
            _ => continue,
        }
    }
}

/// The next video record, skipping everything else.
async fn video_record(viewer: &mut Viewer) -> Value {
    loop {
        if let Received::Record(record) = receive(viewer).await {
            if record["type"] == "video" {
                return record;
            }
        }
    }
}

/// The next video unit's header; a frame arriving first is a failure.
async fn video_unit(viewer: &mut Viewer) -> Value {
    loop {
        match receive(viewer).await {
            Received::Binary(header) if header["track"] == "video" => {
                send(viewer, json!({"type":"ack","track":"video","streamId":header["streamId"],"seq":header["seq"]})).await;
                return header;
            }
            Received::Binary(header) => panic!("a frame while served video: {header}"),
            Received::Record(_) => continue,
        }
    }
}

async fn send(viewer: &mut Viewer, message: Value) {
    viewer
        .send(Message::Text(message.to_string()))
        .await
        .unwrap();
}

/// The helper's frame channel: a whole frame when forced, otherwise nothing
/// changed after the capture's wait. Counts the captures asked for.
fn serve_frames(frames: tokio::net::UnixStream, asked: Arc<AtomicUsize>) {
    tokio::spawn(async move {
        let mut frames = BufReader::new(frames);
        let mut line = String::new();
        while frames.read_line(&mut line).await.is_ok_and(|read| read > 0) {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            asked.fetch_add(1, Ordering::SeqCst);
            let data = if request["force"] == true {
                json!({"changed":true,"width":2560,"height":1440,"encoding":"jpeg","data":"AA==",
                    "cursorIncluded":false,"quality":85,"timings":{"waitUs":0}})
            } else {
                let wait = request["waitMs"].as_u64().unwrap_or(0).min(100);
                tokio::time::sleep(Duration::from_millis(wait)).await;
                json!({"changed": false})
            };
            let reply = json!({"id": request["id"], "success": true, "data": data});
            if frames
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_video_viewer_is_sent_units_instead_of_frames_and_returns_to_frames_whole() {
    if !encodes(VideoCodec::Av1Full) {
        eprintln!("libaom.so.3 is absent: no encoder to serve video with");
        return;
    }
    let TestPictures {
        display,
        control: _control,
        frames,
        helper,
    } = DisplayClient::test_pictures();
    let screen = FakeScreen::new(helper);
    let asked = Arc::new(AtomicUsize::new(0));
    serve_frames(frames, asked.clone());
    let (server, _slot) = StreamServer::start_without_client(
        0,
        "video-viewer".into(),
        true,
        Arc::new(IdleActivity::new()),
    )
    .await
    .unwrap();
    server.set_display(Some(display)).await;
    let (mut viewer, _) = tokio_tungstenite::connect_async(format!(
        "ws://127.0.0.1:{}/?frames=binary&patches=1&cursor=viewer&visible=crop&video=av1,av1-444",
        server.port()
    ))
    .await
    .unwrap();
    assert_eq!(
        video_record(&mut viewer).await,
        json!({"type":"video","state":"available","codec":"av1-444"})
    );
    // Frames flow until the viewer subscribes.
    loop {
        if let Received::Binary(header) = receive(&mut viewer).await {
            assert_eq!(header["type"], "frame");
            break;
        }
    }

    send(
        &mut viewer,
        json!({"type":"video","enabled":true,"generation":1}),
    )
    .await;
    let started = video_record(&mut viewer).await;
    assert_eq!(started["state"], "started");
    assert_eq!(started["generation"], 1);
    let first = video_unit(&mut viewer).await;
    assert_eq!(first["streamId"], started["streamId"]);
    assert_eq!(first["codecString"], started["codecString"]);
    assert_eq!(
        (first["seq"].as_u64(), first["key"].as_bool()),
        (Some(1), Some(true))
    );
    assert_eq!(first["codec"], "av1-444");
    assert_eq!(first["surface"]["cursorIncluded"], false);

    // With every viewer on video, the window's frames stop being captured.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stopped_at = asked.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        asked.load(Ordering::SeqCst),
        stopped_at,
        "no frame captures while on video"
    );

    // Video consumption is not frame credit. A faster encoder can already
    // have queued refinement of the first picture; consume it before the
    // picture captured after this damage, retaining gap-free stream order.
    let stream = first["streamId"].clone();
    let initial_picture = first["ts"].as_u64().unwrap();
    screen.paint(100, 140, RED);
    let mut previous = first["seq"].as_u64().unwrap();
    let mut last = loop {
        let unit = video_unit(&mut viewer).await;
        assert_eq!(unit["seq"], previous + 1, "no gap");
        assert_eq!(unit["streamId"], stream);
        previous += 1;
        if unit["ts"].as_u64().unwrap() > initial_picture {
            break unit;
        }
    };

    // A key request is answered with a key unit, in the same epoch.
    send(
        &mut viewer,
        json!({"type":"video","keyframe":true,"generation":1}),
    )
    .await;
    loop {
        let unit = video_unit(&mut viewer).await;
        assert_eq!(unit["seq"], last["seq"].as_u64().unwrap() + 1, "no gap");
        last = unit;
        if last["key"] == true {
            break;
        }
    }
    assert_eq!(last["streamId"], stream);

    // Stopping is answered `stopped`, and frames resume with a whole one.
    send(
        &mut viewer,
        json!({"type":"video","enabled":false,"generation":2}),
    )
    .await;
    let mut stopped = false;
    let whole = loop {
        match receive(&mut viewer).await {
            Received::Record(record) if record["type"] == "video" => {
                assert_eq!(
                    record,
                    json!({"type":"video","state":"stopped","codec":"av1-444","generation":2})
                );
                stopped = true;
            }
            Received::Binary(header) if header["type"] == "frame" => break header,
            Received::Binary(header) => {
                assert!(!stopped, "a unit after stopped: {header}");
            }
            Received::Record(_) => {}
        }
    };
    assert!(stopped, "stopped precedes the frames");
    assert!(
        whole.get("patches").is_none() && whole.get("baseSeq").is_none(),
        "{whole}"
    );
    assert!(
        asked.load(Ordering::SeqCst) > stopped_at,
        "frames are captured again"
    );
    server.shutdown().await;
}

/// The paced viewer's frame window (`frameWindow`), which the edge's window
/// mirrors.
const WINDOW: usize = 8;

/// How long without a frame means the producer holds the next one.
const HELD: Duration = Duration::from_secs(1);

/// The next frame's sequence, if one arrives before `deadline`; a unit is a
/// failure.
async fn frame_until(viewer: &mut Viewer, deadline: Instant) -> Option<u64> {
    loop {
        match receive_until(viewer, deadline).await? {
            Received::Binary(header) if header["type"] == "frame" => {
                return Some(header["seq"].as_u64().expect("a frame's sequence"))
            }
            Received::Binary(header) => panic!("a unit while served frames: {header}"),
            Received::Record(_) => continue,
        }
    }
}

/// The frames the producer's credit lets through: a new frame is published
/// each time the last one arrived, until the producer holds one.
async fn frames_until_held(server: &StreamServer, viewer: &mut Viewer) -> Vec<u64> {
    let mut sent = Vec::new();
    loop {
        server.broadcast_screencast_frame("AA==", &FrameMetadata::default());
        match frame_until(viewer, Instant::now() + HELD).await {
            Some(seq) => sent.push(seq),
            None => return sent,
        }
    }
}

/// The next video record. Units may precede it; a frame may not, since no
/// frame is sent while a subscription is served.
async fn video_record_while_served(viewer: &mut Viewer) -> Value {
    loop {
        match receive(viewer).await {
            Received::Record(record) if record["type"] == "video" => return record,
            Received::Binary(header) if header["type"] == "frame" => {
                panic!("a frame while served video: {header}")
            }
            _ => continue,
        }
    }
}

/// Asks for video and waits until the subscription asks its helper for a
/// picture: the producer serves the viewer video from then on.
async fn subscribe(viewer: &mut Viewer, pictures: &mpsc::Receiver<Value>) {
    send(
        viewer,
        json!({"type":"video","enabled":true,"generation":1}),
    )
    .await;
    tokio::task::block_in_place(|| pictures.recv_timeout(Duration::from_secs(5)))
        .expect("the subscription asks for a picture");
}

/// A paced video viewer of a stream whose display serves frames, with the
/// frames delivered to it and not acknowledged.
struct Owing {
    server: StreamServer,
    viewer: Viewer,
    /// Oldest first.
    owed: Vec<u64>,
    _control: tokio::net::UnixStream,
}

impl Owing {
    /// The viewer, owing three frames or more, and the display's picture
    /// helper, which nothing has asked for a picture yet.
    async fn connect() -> (Self, FakeHelper) {
        let TestPictures {
            display,
            control,
            frames,
            helper,
        } = DisplayClient::test_pictures();
        serve_frames(frames, Arc::new(AtomicUsize::new(0)));
        let (server, _) = StreamServer::start_without_client(
            0,
            "owed-frames".into(),
            true,
            Arc::new(IdleActivity::new()),
        )
        .await
        .unwrap();
        server.set_display(Some(display)).await;
        let (mut viewer, _) = tokio_tungstenite::connect_async(format!(
            "ws://127.0.0.1:{}/?frames=binary&patches=1&cursor=viewer&visible=crop&video=av1,av1-444&pacing=ack&frameWindow={WINDOW}",
            server.port()
        ))
        .await
        .unwrap();
        assert_eq!(
            video_record(&mut viewer).await,
            json!({"type":"video","state":"available","codec":"av1-444"})
        );
        // The display's whole frame for a new viewer, two more, and any
        // other already on its way.
        let mut owed = Vec::new();
        while owed.len() < 3 {
            if !owed.is_empty() {
                server.broadcast_screencast_frame("AA==", &FrameMetadata::default());
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            owed.push(frame_until(&mut viewer, deadline).await.expect("a frame"));
        }
        while let Some(seq) = frame_until(&mut viewer, Instant::now() + HELD).await {
            owed.push(seq);
        }
        let owing = Self {
            server,
            viewer,
            owed,
            _control: control,
        };
        (owing, helper)
    }

    /// After a subscription that ended before its first unit: frames resume
    /// on the credit the frames in flight leave (the edge's window holds
    /// them too), and a cumulative acknowledgement releases them.
    async fn resume_owing(mut self) {
        let resumed = frames_until_held(&self.server, &mut self.viewer).await;
        assert_eq!(
            resumed.len(),
            WINDOW - self.owed.len(),
            "frames {:?} were in flight when the viewer subscribed, then {resumed:?} were sent",
            self.owed
        );
        let newest = resumed.last().or(self.owed.last()).copied();
        send(&mut self.viewer, json!({"type":"ack","seq":newest})).await;
        assert!(
            !frames_until_held(&self.server, &mut self.viewer)
                .await
                .is_empty(),
            "the acknowledgement of the newest frame releases every frame in flight"
        );
        self.server.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_in_flight_stay_owed_when_the_viewer_stops_video_before_its_first_unit() {
    if !encodes(VideoCodec::Av1Full) {
        eprintln!("libaom.so.3 is absent: no encoder to serve video with");
        return;
    }
    let (mut owing, mut helper) = Owing::connect().await;
    // The helper answers no picture: the subscription has no first unit.
    let (asked, pictures) = mpsc::channel();
    std::thread::spawn(move || {
        while let Some(request) = helper.next_request() {
            if asked.send(request).is_err() {
                return;
            }
        }
    });
    subscribe(&mut owing.viewer, &pictures).await;
    send(
        &mut owing.viewer,
        json!({"type":"video","enabled":false,"generation":2}),
    )
    .await;
    assert_eq!(
        video_record_while_served(&mut owing.viewer).await,
        json!({"type":"video","state":"stopped","codec":"av1-444","generation":2})
    );
    owing.resume_owing().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_in_flight_stay_owed_when_the_producer_ends_video_before_its_first_unit() {
    if !encodes(VideoCodec::Av1Full) {
        eprintln!("libaom.so.3 is absent: no encoder to serve video with");
        return;
    }
    let (mut owing, helper) = Owing::connect().await;
    // The helper's first answer contradicts itself, which ends every
    // subscription before any unit.
    let screen = FakeScreen::new(helper);
    screen.changes.send(Change::Break).unwrap();
    subscribe(&mut owing.viewer, &screen.requests).await;
    assert_eq!(
        video_record_while_served(&mut owing.viewer).await,
        json!({"type":"video","state":"unavailable","codec":"av1-444","generation":1})
    );
    owing.resume_owing().await;
}

/// The viewer stops acknowledging frames at `started`, and the edge's
/// window stops awaiting them there: frames resume on the whole window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_in_flight_are_forgotten_at_started() {
    if !encodes(VideoCodec::Av1Full) {
        eprintln!("libaom.so.3 is absent: no encoder to serve video with");
        return;
    }
    let (mut owing, helper) = Owing::connect().await;
    let screen = FakeScreen::new(helper);
    subscribe(&mut owing.viewer, &screen.requests).await;
    let started = video_record_while_served(&mut owing.viewer).await;
    assert_eq!(started["state"], "started", "{started}");
    let first = video_unit(&mut owing.viewer).await;
    assert_eq!(first["streamId"], started["streamId"]);
    send(
        &mut owing.viewer,
        json!({"type":"video","enabled":false,"generation":2}),
    )
    .await;
    assert_eq!(
        video_record_while_served(&mut owing.viewer).await,
        json!({"type":"video","state":"stopped","codec":"av1-444","generation":2})
    );
    let resumed = frames_until_held(&owing.server, &mut owing.viewer).await;
    assert_eq!(
        resumed.len(),
        WINDOW,
        "frames {:?} were in flight at started, then {resumed:?} were sent",
        owing.owed
    );
    owing.server.shutdown().await;
}
