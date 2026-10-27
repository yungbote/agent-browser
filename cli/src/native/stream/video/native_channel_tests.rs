//! Actual StreamServer/WS, native codec and shared-memory boundary. The helper
//! is a protocol fixture; these tests do not claim real X11/browser acceptance.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use crate::native::display::DisplayClient;
use crate::native::stream::{IdleActivity, StreamServer};

fn noise(width: u32, height: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
    let mut random = 0x01234567u32;
    for _ in 0..width * height {
        for _ in 0..3 {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            pixels.push(random as u8);
        }
        pixels.push(0);
    }
    pixels
}

type Viewer =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn next(viewer: &mut Viewer) -> (Value, Vec<u8>) {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), viewer.next())
            .await
            .expect("native writer progress")
            .expect("open WS")
            .expect("valid WS");
        match message {
            Message::Text(text) => return (serde_json::from_str(&text).unwrap(), Vec::new()),
            Message::Binary(bytes) => {
                let end = 4 + u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
                return (
                    serde_json::from_slice(&bytes[4..end]).unwrap(),
                    bytes[end..].to_vec(),
                );
            }
            _ => {}
        }
    }
}

/// A chunked page's video receiver: a `received` receipt for every part and
/// an ACK once a picture is whole, as the page sends them.
#[derive(Default)]
struct Painter {
    /// The first part's header of the picture being received.
    picture: Value,
    received: usize,
    /// The first part's header of each picture painted, in order.
    painted: Vec<Value>,
}

impl Painter {
    /// One part of the picture being received: the replies it is owed.
    fn take(&mut self, part: &Value, body: &[u8]) -> Vec<Value> {
        if part["offset"] == 0 {
            self.picture = part.clone();
            self.received = 0;
        }
        assert_eq!(
            (&part["streamId"], &part["seq"]),
            (&self.picture["streamId"], &self.picture["seq"]),
            "one picture at a time"
        );
        assert_eq!(part["offset"], self.received, "contiguous parts");
        self.received += body.len();
        let (stream, seq) = (&part["streamId"], &part["seq"]);
        let mut replies = vec![json!({"type":"received","track":"video",
            "streamId":stream,"seq":seq,"offset":self.received})];
        if self.picture["byteLength"] == self.received {
            replies.push(json!({"type":"ack","track":"video","streamId":stream,"seq":seq}));
            self.painted.push(self.picture.clone());
        }
        replies
    }
}

async fn send_all(viewer: &mut Viewer, replies: Vec<Value>) {
    for reply in replies {
        viewer.send(Message::Text(reply.to_string())).await.unwrap();
    }
}

/// Receives the viewer's video as the page does until the first part of a
/// picture of `window`, and returns that part. No picture is ever retired,
/// so no `started` may come.
async fn paint_until(viewer: &mut Viewer, painter: &mut Painter, window: (u32, u32)) -> Value {
    loop {
        let (record, body) = next(viewer).await;
        assert_ne!(
            (&record["type"], &record["state"]),
            (&json!("video"), &json!("started")),
            "a layout change retired a picture: {record}"
        );
        if record["type"] != "media" || record["track"] != "video" {
            continue;
        }
        if record["offset"] == 0
            && (&record["visible"]["width"], &record["visible"]["height"])
                == (&json!(window.0), &json!(window.1))
        {
            return record;
        }
        let replies = painter.take(&record, &body);
        send_all(viewer, replies).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_presentation_change_completes_the_native_pictures_in_flight_and_the_next_follows_it() {
    assert!(crate::native::video::encodes(
        crate::native::video::VideoCodec::Av1Full
    ));
    let crate::native::display::TestPictures {
        display,
        control,
        frames,
        mut helper,
    } = DisplayClient::test_pictures();
    let geometry = Arc::new(Mutex::new((640u32, 480u32)));
    let controlled = geometry.clone();
    let control_task = tokio::spawn(async move {
        let mut peer = BufReader::new(control);
        let mut line = String::new();
        while peer.read_line(&mut line).await.unwrap() > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            if request["op"] == "resize" {
                *controlled.lock().unwrap() = (
                    request["width"].as_u64().unwrap() as u32,
                    request["height"].as_u64().unwrap() as u32,
                );
            }
            let (width, height) = *controlled.lock().unwrap();
            let data = json!({"width":width,"height":height,"focusWindow":7,
                "features":["captureWait","cursorIdentity","pictures"],
                "windows":[{"id":7,"pid":1,"x":0,"y":0,"width":width,"height":height,
                    "mapped":true,"focused":true,"overrideRedirect":false,"windowType":"normal"}]});
            let reply = json!({"id":request["id"],"success":true,"data":data});
            if peer
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let frame_task = tokio::spawn(async move {
        let mut peer = BufReader::new(frames);
        let mut line = String::new();
        while peer.read_line(&mut line).await.unwrap() > 0 {
            let request: Value = serde_json::from_str(&line).unwrap();
            line.clear();
            let reply = json!({"id":request["id"],"success":true,"data":{
                "changed":true,"width":640,"height":480,"encoding":"jpeg","data":"AA==",
                "cursorIncluded":request["cursor"],"quality":85}});
            if peer
                .get_mut()
                .write_all(format!("{reply}\n").as_bytes())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let picture_geometry = geometry.clone();
    let picture_thread = std::thread::spawn(move || {
        let mut previous = None;
        while let Some(request) = helper.next_request() {
            let window = *picture_geometry.lock().unwrap();
            if previous != Some(window) || request["force"] == true {
                let pixels = noise(window.0, window.1);
                helper.paint_image(window.0, window.1, &pixels);
                helper.answer(
                    &request,
                    json!({"changed":true,"width":window.0,"height":window.1,
                    "stride":window.0*4,"rows":[[0,window.1]],"cursorIncluded":false}),
                );
                previous = Some(window);
            } else {
                helper.answer(&request, json!({"changed":false}));
            }
        }
    });
    {
        let layout = display.layout().await;
        display
            .resize(&layout, 640, 480, Some(7), false)
            .await
            .unwrap();
    }
    let (server, _) = StreamServer::start_without_client(
        0,
        "chunks-layout".into(),
        true,
        Arc::new(IdleActivity::new()),
    )
    .await
    .unwrap();
    server.set_display(Some(display.clone())).await;
    let viewer_id = uuid::Uuid::new_v4();
    let target = format!("ws://127.0.0.1:{}/?frames=binary&cursor=viewer&visible=crop&video=av1-444&videoCapacity=coded&videoFraming=chunks&width=320&height=240", server.port());
    let mut request = target.into_client_request().unwrap();
    request.headers_mut().insert(
        "x-ambit-browser-viewer",
        viewer_id.to_string().parse().unwrap(),
    );
    let (mut viewer, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    // A secondary B viewer declares no presenter identity. Subscribed with
    // the presenter, it shares its first picture, which both keep in flight
    // across the same layout.
    let target = format!("ws://127.0.0.1:{}/?frames=binary&cursor=viewer&visible=crop&video=av1-444&videoCapacity=coded&videoFraming=chunks", server.port());
    let (mut secondary, _) = tokio_tungstenite::connect_async(target).await.unwrap();
    for peer in [&mut viewer, &mut secondary] {
        loop {
            let (record, _) = next(peer).await;
            if record["type"] == "video" && record["state"] == "available" {
                break;
            }
        }
    }
    for peer in [&mut viewer, &mut secondary] {
        peer.send(Message::Text(
            json!({"type":"video","enabled":true,"generation":1}).to_string(),
        ))
        .await
        .unwrap();
    }
    // Every part is taken as it arrives; its receipts wait until the layout
    // has applied, so both pictures are still in flight when it does.
    let (mut painter, mut withheld) = (Painter::default(), Vec::new());
    let (mut secondary_painter, mut secondary_withheld) = (Painter::default(), Vec::new());
    let mut old_streams = Vec::new();
    for (peer, painter, withheld) in [
        (&mut viewer, &mut painter, &mut withheld),
        (
            &mut secondary,
            &mut secondary_painter,
            &mut secondary_withheld,
        ),
    ] {
        loop {
            let (record, body) = next(peer).await;
            if record["type"] == "media" && record["track"] == "video" {
                assert_eq!(record["offset"], 0);
                assert!(record["byteLength"].as_u64().unwrap() > 3072);
                assert!(!body.is_empty() && body.len() <= 1024);
                withheld.extend(painter.take(&record, &body));
                old_streams.push(record["streamId"].clone());
                break;
            }
        }
    }
    let (old_stream, old_secondary) = (old_streams[0].clone(), old_streams[1].clone());
    // No received-prefix or paint ACK exists. The live native writer must
    // still publish records and apply the real in-band presentation request.
    server
        .frame_tx
        .send(json!({"type":"activity","sample":"during-partial"}).to_string())
        .unwrap();
    loop {
        let (record, body) = next(&mut viewer).await;
        if record["type"] == "media" && record["track"] == "video" {
            withheld.extend(painter.take(&record, &body));
        }
        if record["type"] == "activity" {
            assert_eq!(record["sample"], "during-partial");
            break;
        }
    }
    let presentation_at = std::time::Instant::now();
    viewer
        .send(Message::Text(
            json!({"type":"presentation","width":160,"height":120}).to_string(),
        ))
        .await
        .unwrap();
    loop {
        let (record, body) = next(&mut viewer).await;
        if record["type"] == "media" && record["track"] == "video" {
            withheld.extend(painter.take(&record, &body));
        }
        if record["type"] == "presentation" && record["applied"]["width"] == 320 {
            break;
        }
    }
    // The receipts go out with the path's rate, as the media edge relays it:
    // whole 16 KiB parts, so neither viewer falls a second behind the
    // producer (that begins a new epoch for a reason of its own).
    let rate = json!({"type":"rate","generation":1,"bitsPerSecond":226_188_078u64,
        "burstBytes":7_068_377u64});
    withheld.push(rate.clone());
    secondary_withheld.push(rate);
    send_all(&mut viewer, withheld).await;
    send_all(&mut secondary, secondary_withheld).await;
    let followed = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            paint_until(&mut viewer, &mut painter, (320, 240)),
            paint_until(&mut secondary, &mut secondary_painter, (320, 240)),
        )
    })
    .await;
    let next_window_ms = presentation_at.elapsed().as_secs_f64() * 1000.0;
    let applied_window = display.window();
    println!(
        "NATIVE_B_PRESENTATION {}",
        json!({"appliedWindow":applied_window,"layoutEpoch":display.layout_epoch(),
        "painted":painter.painted.len(),"secondaryPainted":secondary_painter.painted.len(),
        "nextWindowFirstPartMs":followed.is_ok().then_some(next_window_ms)})
    );
    let _ = viewer.close(None).await;
    let _ = secondary.close(None).await;
    server.shutdown().await;
    drop(server);
    drop(display);
    control_task.abort();
    frame_task.abort();
    let _ = control_task.await;
    let _ = frame_task.await;
    picture_thread.join().unwrap();
    assert_eq!(
        applied_window,
        (320, 240),
        "the native layout itself applied"
    );
    let (next_picture, next_secondary) =
        followed.expect("the next capture follows the applied window");
    for (painter, next, stream) in [
        (&painter, &next_picture, &old_stream),
        (&secondary_painter, &next_secondary, &old_secondary),
    ] {
        let held = painter.painted.first().expect("a picture painted");
        assert_eq!(
            (&held["streamId"], &held["seq"]),
            (stream, &json!(1)),
            "the picture in flight completed and was painted"
        );
        assert_eq!(
            (&held["visible"]["width"], &held["visible"]["height"]),
            (&json!(640), &json!(480)),
            "under its own geometry"
        );
        for (index, picture) in painter.painted.iter().enumerate() {
            assert_eq!(
                (&picture["streamId"], &picture["seq"]),
                (stream, &json!(index + 1))
            );
        }
        assert_eq!(
            (&next["streamId"], &next["seq"]),
            (stream, &json!(painter.painted.len() + 1)),
            "the next capture continues the epoch"
        );
        if painter
            .painted
            .last()
            .is_some_and(|last| last["coded"] != next["coded"])
        {
            assert_eq!(next["key"], true, "a new coded size begins at a key unit");
        }
    }
}
