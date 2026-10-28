//! The agent channel against a real browser: a host-bound MCP client starts
//! the daemon over the file protocol, as the host's first step does, then a
//! channel speaks to the daemon's socket exactly as the toolbox's agent route
//! writes: one line per frame, `{"action":"ambit_browser_agent", …}`, and one
//! reply line per frame, in order.
//!
//! Needs Chrome (`AMBIT_TEST_CHROME_EXECUTABLE`) with a working sandbox, Xvfb,
//! and the display helper (`AGENT_BROWSER_DISPLAY_HELPER`) for the owned
//! window the motion layer drives. `AMBIT_AGENT_CHANNEL_EVIDENCE` names a
//! directory each test writes its measurements to. Run them one at a time
//! (`--test-threads=1`), with `--release` for timings an image would show.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_agent-browser");
const NAMESPACE: &str = "3f2a9c1e5b7d4e6f8a0b1c2d3e4f5a6b";
/// The host's config, and a pooled browser's thread's: the one its runners
/// take once the browser is bound to it.
const CONFIG: &str = "config.json";
const THREAD_CONFIG: &str = "thread.json";
const ACTION: &str = "8c1f0e2a-3b4c-4d5e-8f60-718293a4b5c6";
const REQUIRES: &str =
    "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER";

/// Pages the browser loads, served on the loopback.
struct Site {
    origin: String,
}

impl Site {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || serve(stream));
            }
        });
        Self { origin }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.origin, path)
    }
}

fn serve(mut stream: std::net::TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request = String::new();
    if reader.read_line(&mut request).is_err() {
        return;
    }
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() || header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body);
    let target = request.split_whitespace().nth(1).unwrap_or("/").to_string();
    let path = target.split('?').next().unwrap_or("/");
    let (status, page) = page(path);
    match path {
        "/slow" => thread::sleep(Duration::from_millis(1500)),
        "/slower" => thread::sleep(Duration::from_millis(3000)),
        _ => {}
    }
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

const STYLE: &str =
    "<style>body{margin:0;font:16px sans-serif}button,input,a{font:16px sans-serif}</style>";

fn page(path: &str) -> (&'static str, String) {
    let html = match path {
        "/" => format!("<!doctype html><title>Home</title>{STYLE}<main><h1>Home</h1><a href=\"/pricing\">Pricing</a></main>"),
        "/pricing" => format!(
            "<!doctype html><title>Pricing</title>{STYLE}<main style=\"padding:24px\"><h1>Pricing</h1>\
             <p>Starter $9 a month. Team $29 a month.</p>\
             <button id=compare aria-expanded=false aria-controls=plans style=\"position:absolute;left:24px;top:610px;width:180px;height:40px\" \
             onclick=\"this.setAttribute('aria-expanded','true');plans.hidden=false\">Compare plans</button>\
             <section id=plans hidden><p>Starter vs Team</p></section></main>"
        ),
        "/form" => format!(
            "<!doctype html><title>Forms</title>{STYLE}<main style=\"padding:16px\">\
             <form id=search action=\"/results\" method=get><input id=q name=q aria-label=Search><button id=go>Search</button></form>\
             <form id=signup action=\"/submit\" method=post><input id=name name=name aria-label=Name style=\"width:420px\">\
             <input id=password type=password name=password aria-label=Password autocomplete=current-password>\
             <input id=code name=code aria-label=Code autocomplete=one-time-code>\
             <input id=toggled name=toggled aria-label=Toggled type=password>\
             <button id=send>Send</button></form>\
             <button id=plain type=button>Plain</button>\
             <a id=file href=\"/report.csv\" download>Report</a>\
             <input id=upload type=file aria-label=Upload>\
             <script>setTimeout(()=>{{document.getElementById('toggled').type='text'}},50)</script></main>"
        ),
        "/field-proof"=>format!("<!doctype html><title>nosecret proof</title>{STYLE}<input id=long aria-label=Long><input id=opaque aria-label=Opaque type=password><select id=choice aria-label=Choice><option value=m>First label</option><option value=l>m</option></select><script>for(let i=0;i<40;i++){{const input=document.createElement('input');input.id='batch'+i;input.setAttribute('aria-label','Batch '+i);input.value='nosecret-'+i;document.body.append(input)}}choice.addEventListener('change',()=>{{choice.selectedIndex=0}});Object.defineProperty(HTMLSelectElement.prototype,'options',{{get(){{throw Error('page override')}}}})</script>"),
        "/sign-in" => format!(
            "<!doctype html><title>Sign in</title>{STYLE}<main style=\"padding:16px\">\
             <form id=signin action=\"/submit\" method=post><input id=user name=user aria-label=User>\
             <input id=pass type=password name=pass aria-label=Pass autocomplete=current-password>\
             <input id=steer type=password name=steer aria-label=Steer autocomplete=new-password oninput=\"if(this.value.length===3)other.focus()\">\
             <button id=enter>Sign in</button></form>\
             <button id=reveal type=button onclick=\"echo.textContent='Typed '+pass.value\">Reveal</button><p id=echo></p>\
             <iframe id=other name=other style=\"width:420px;height:80px\"></iframe></main>\
             <script>window.__keys=[];window.__pastes=0;window.__framed=[];\
             addEventListener('message',e=>__framed.push(e.data));\
             addEventListener('keydown',e=>__keys.push(e.isTrusted?e.key:'untrusted'),true);\
             addEventListener('paste',()=>__pastes++,true);\
             other.src=new URLSearchParams(location.search).get('frame')</script>"
        ),
        "/other-sign-in" => format!(
            "<!doctype html><title>Other</title>{STYLE}<input id=otherpass type=password aria-label=\"Other pass\" autocomplete=current-password>\
             <script>addEventListener('focus',()=>otherpass.focus());otherpass.addEventListener('input',()=>parent.postMessage('typed','*'))</script>"
        ),
        "/input-targets" => format!(
            "<!doctype html><title>Input targets</title>{STYLE}<main style=\"padding:24px\">\
             <form id=order action=\"/submit\" method=post><input id=item name=item aria-label=Item>\
             <button id=place>Place order</button></form>\
             <button id=note type=button style=\"position:absolute;left:24px;top:240px;width:180px;height:40px\" \
             onclick=\"said.textContent='Noted'\">Note</button><p id=said></p></main>\
             <script>window.__keys=[];addEventListener('keydown',e=>__keys.push(e.key),true)</script>"
        ),
        "/pointer" => format!(
            "<!doctype html><title>Pointer</title>{STYLE}<main style=\"height:100000px\"></main>\
             <script>window.__seen=[];\
             addEventListener('mousemove',e=>__seen.push(['move',e.clientX,e.clientY]),true);\
             addEventListener('wheel',e=>__seen.push(['wheel',e.deltaX,e.deltaY]),true)</script>"
        ),
        "/results" => format!("<!doctype html><title>Results</title>{STYLE}<main><h1>Results</h1></main>"),
        "/submit" => format!("<!doctype html><title>Submitted</title>{STYLE}<main><h1>Submitted</h1></main>"),
        "/slow" => format!("<!doctype html><title>Slow</title>{STYLE}<main><h1>Slow</h1></main>"),
        "/slow-link" => format!(
            "<!doctype html><title>Slow link</title>{STYLE}<main style=\"padding:24px\"><a id=slow href=\"/slow\">Go slowly</a></main>"
        ),
        "/slower" => format!("<!doctype html><title>Slower</title>{STYLE}<main><h1>Slower</h1></main>"),
        "/slower-link" => format!(
            "<!doctype html><title>Slower link</title>{STYLE}<main style=\"padding:24px\"><a id=slow href=\"/slower\">Go slower</a></main>"
        ),
        "/cover" => format!(
            "<!doctype html><title>Cover</title>{STYLE}\
             <button id=target style=\"position:absolute;left:700px;top:500px;width:160px;height:48px\">Target</button>\
             <div id=banner style=\"display:none;position:fixed;left:0;right:0;top:460px;height:140px;background:#333;color:#fff\">Accept cookies</div>\
             <script>let shown=false;addEventListener('pointermove',()=>{{if(!shown){{shown=true;setTimeout(()=>{{banner.style.display='block'}},40)}}}},true)</script>"
        ),
        "/keys" => format!(
            "<!doctype html><title>Keys</title>{STYLE}<main style=\"padding:24px\"><input id=k aria-label=Keys></main>\
             <script>window.__keys=[];addEventListener('keydown',e=>__keys.push('down '+e.key),true);addEventListener('keyup',e=>__keys.push('up '+e.key),true)</script>"
        ),
        "/large" => {
            let mut body = String::new();
            for index in 0..3000 {
                body.push_str(&format!(
                    "<div class=row><a href=\"/item/{index}\">Item {index}</a> <button>Add {index}</button> <input aria-label=\"Qty {index}\" value=1></div>"
                ));
            }
            format!("<!doctype html><title>Large</title>{STYLE}<main>{body}</main>")
        }
        "/tabs/a" => format!("<!doctype html><title>Tab A</title>{STYLE}<main><h1>Tab A</h1></main>"),
        "/tabs/b" => format!("<!doctype html><title>Tab B</title>{STYLE}<main><h1>Tab B</h1></main>"),
        "/missing" => return ("404 Not Found", format!("<!doctype html><title>Missing</title>{STYLE}<h1>Missing</h1>")),
        _ => format!("<!doctype html><title>Page</title>{STYLE}<main>{path}</main>"),
    };
    ("200 OK", html)
}

/// The host side: its configuration, its spawned MCP client, and the daemon
/// socket its channels connect to.
struct Host {
    directory: TempDir,
    site: Site,
    /// Whether its daemon writes the debug log beside its socket.
    debug: bool,
    /// Whether its daemon runs in a browser host's workspace role, which
    /// its channels' hellos state.
    browser_host: bool,
    /// Whether its browser has an owned window, whose display helper takes
    /// the pointer; without one, input goes over DevTools.
    owned_window: bool,
}

impl Host {
    /// A host whose first step, over the file protocol, starts the daemon
    /// and opens the site's home page.
    fn new() -> Self {
        Self::opened(false, false)
    }

    /// A host whose daemon writes its debug log, so a test can read every
    /// file the daemon wrote.
    fn debugged() -> Self {
        Self::opened(true, false)
    }

    /// A browser host's: its daemon runs with that workspace role.
    fn browser_host() -> Self {
        Self::opened(false, true)
    }

    /// A host whose browser has no owned window: its input goes over
    /// DevTools.
    fn devtools() -> Self {
        let mut host = Self::empty();
        host.owned_window = false;
        host.open()
    }

    fn opened(debug: bool, browser_host: bool) -> Self {
        let mut host = Self::empty();
        host.debug = debug;
        host.browser_host = browser_host;
        host.open()
    }

    fn open(self) -> Self {
        self.write_config(CONFIG, Some(NAMESPACE));
        let opened = self.mcp("agent_browser_open", json!({ "url": self.site.url("/") }));
        assert_eq!(opened["isError"], false, "{opened}");
        self
    }

    /// A pooled browser's host (D127): the pool worker's config names no
    /// namespace, and its one cheap read starts the daemon unbound.
    fn pooled() -> Self {
        let host = Self::empty();
        host.write_config(CONFIG, None);
        host.write_config(THREAD_CONFIG, Some(NAMESPACE));
        let read = host.mcp("agent_browser_get_url", json!({}));
        assert_eq!(read["isError"], false, "{read}");
        host
    }

    fn empty() -> Self {
        let host = Self {
            directory: tempfile::tempdir().unwrap(),
            site: Site::start(),
            debug: false,
            browser_host: false,
            owned_window: true,
        };
        fs::create_dir(host.path("captures")).unwrap();
        fs::create_dir(host.path("sockets")).unwrap();
        fs::create_dir_all(host.path("actions/one")).unwrap();
        host
    }

    fn write_config(&self, name: &str, namespace: Option<&str>) {
        let mut config = json!({ "version": 1, "session": "browser",
            "requireSandbox": true, "browserHost": self.browser_host,
            "captureDirectory": self.path("captures") });
        if let Some(namespace) = namespace {
            config["namespace"] = json!(namespace);
        }
        fs::write(self.path(name), config.to_string()).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().canonicalize().unwrap().join(name)
    }

    /// The Action's private directory, as the host names it.
    fn action_directory(&self) -> PathBuf {
        self.path("actions/one")
    }

    /// The host-bound MCP client as the host spawns it: the binding's
    /// environment and none of the test's own.
    fn client_of(&self, config: &str) -> Command {
        let mut command = Command::new(BIN);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("AGENT_BROWSER_") {
                command.env_remove(key);
            }
        }
        command
            .args(["mcp", "--host-bound-config"])
            .arg(self.path(config))
            .env("AGENT_BROWSER_SOCKET_DIR", self.path("sockets"))
            .env("AGENT_BROWSER_NO_WEBMCP", "1")
            .env("AGENT_BROWSER_IDLE_TIMEOUT", "120s")
            .env("DISPLAY", "")
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if self.owned_window {
            command.env("AGENT_BROWSER_WINDOW_STREAM", "1");
        }
        if let Ok(chrome) = std::env::var("AMBIT_TEST_CHROME_EXECUTABLE") {
            command.env("AGENT_BROWSER_EXECUTABLE_PATH", chrome);
        }
        if let Ok(helper) = std::env::var("AGENT_BROWSER_DISPLAY_HELPER") {
            command.env("AGENT_BROWSER_DISPLAY_HELPER", helper);
        }
        if self.debug {
            command.env("AGENT_BROWSER_DEBUG", "1");
        }
        if self.browser_host {
            command.env("AMBIT_WORKSPACE_ROLE", "browser_host");
        } else {
            command.env_remove("AMBIT_WORKSPACE_ROLE");
        }
        command
    }

    /// A host-bound MCP call over the file protocol: a fresh client per
    /// call, which starts the daemon when none runs.
    fn mcp(&self, name: &str, arguments: Value) -> Value {
        self.mcp_of(CONFIG, name, arguments)
    }

    /// A call by the client of the host-bound config `config`.
    fn mcp_of(&self, config: &str, name: &str, arguments: Value) -> Value {
        let mut child = self.client_of(config).spawn().unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{}",
            tool_call(name, arguments)
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(reply.get("error").is_none(), "{reply}");
        reply["result"].clone()
    }

    fn socket(&self) -> PathBuf {
        self.path(&format!("sockets/namespaces/{NAMESPACE}/run/browser.sock"))
    }

    /// A new connection to the daemon, as the toolbox dials it.
    fn connect(&self) -> Channel {
        self.connect_at(&self.socket())
    }

    /// A new connection to the daemon listening at `socket`.
    fn connect_at(&self, socket: &Path) -> Channel {
        let stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        Channel {
            reader: BufReader::new(stream.try_clone().unwrap()),
            stream,
            channel: uuid(),
            next: 1,
            browser_host: self.browser_host,
        }
    }

    /// A channel whose hello was accepted.
    fn channel(&self) -> Channel {
        let mut channel = self.connect();
        let greeting = channel.hello();
        assert_eq!(greeting["success"], true, "{greeting}");
        channel
    }

    /// A person's control operation, as the toolbox's control route sends it
    /// on a connection of its own. Answers the reply and how long it took.
    fn control(&self, op: &str, controller: &str) -> (Value, Duration) {
        let mut request = json!({ "action": "ambit_browser_control", "op": op,
            "controllerId": controller });
        if op == "acquire" {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            request["expiresAt"] = json!(now.as_millis() as u64 + 20_000);
        }
        let started = Instant::now();
        let mut stream = UnixStream::connect(self.socket()).unwrap();
        stream.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        (serde_json::from_str(&line).unwrap(), started.elapsed())
    }
}

impl Drop for Host {
    /// The host ends its session through its binding, as it began it: the
    /// daemon closes its browser and exits. A CLI with other launch settings
    /// would restart that daemon instead of closing it.
    /// A pooled host closes through its thread's config first: once bound,
    /// the browser refuses its worker's.
    fn drop(&mut self) {
        for config in [THREAD_CONFIG, CONFIG] {
            if !self.path(config).exists() {
                continue;
            }
            let Ok(mut child) = self.client_of(config).spawn() else {
                continue;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "{}", tool_call("agent_browser_close", json!({})));
            }
            let _ = child.wait_with_output();
        }
    }
}

fn tool_call(name: &str, arguments: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": arguments } })
}

/// One agent channel on its own daemon connection.
struct Channel {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
    channel: String,
    next: u64,
    browser_host: bool,
}

impl Channel {
    /// Writes `frame` as the toolbox forwards it: the agent action first,
    /// then the frame's members, compact, on one line.
    fn send(&mut self, frame: &Value) {
        let members = frame.to_string();
        let line = format!("{{\"action\":\"ambit_browser_agent\",{}\n", &members[1..]);
        self.stream.write_all(line.as_bytes()).unwrap();
    }

    fn reply(&mut self, id: u64) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        assert!(line.len() <= 4 << 20, "a reply line over 4 MiB");
        let reply: Value =
            serde_json::from_str(&line).unwrap_or_else(|error| panic!("{error}: {line:?}"));
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    /// The next frame id on this channel.
    fn id(&mut self) -> u64 {
        let id = self.next;
        self.next += 1;
        id
    }

    /// Sends `frame` under the next id and answers its reply and round trip.
    fn call(&mut self, mut frame: Value) -> (Value, Duration) {
        let id = self.id();
        frame["id"] = json!(id);
        let started = Instant::now();
        self.send(&frame);
        let reply = self.reply(id);
        (reply, started.elapsed())
    }

    fn hello(&mut self) -> Value {
        let frame = json!({ "type": "hello", "protocol": 1, "channel": self.channel,
            "binding": { "version": 1, "namespace": NAMESPACE, "session": "browser",
                "requireSandbox": true, "browserHost": self.browser_host },
            "actionId": ACTION, "ownerGeneration": "41" });
        self.call(frame).0
    }

    /// Runs `steps` in one sequence frame of the Action's directory.
    fn run(&mut self, host: &Host, steps: Value) -> Value {
        self.call(sequence(host, steps)).0
    }

    /// Resolves `selectors` on the page as it is: its generation and each
    /// node's `backendNodeId`.
    fn resolve(&mut self, host: &Host, selectors: &[&str]) -> (Value, Vec<Value>) {
        let mut frame = sequence(host, json!([]));
        frame["resolve"] = json!(selectors);
        let (reply, _) = self.call(frame);
        assert_eq!(reply["success"], true, "{reply}");
        let nodes = reply["resolved"]
            .as_array()
            .unwrap()
            .iter()
            .map(|resolved| resolved["backendNodeId"].clone())
            .collect();
        (reply["browser"]["page"]["pageGeneration"].clone(), nodes)
    }
}

fn sequence(host: &Host, steps: Value) -> Value {
    json!({ "type": "sequence", "actionId": ACTION, "ownerGeneration": "41",
        "directory": host.action_directory(), "steps": steps })
}

fn step(op: &str, arguments: Value) -> Value {
    json!({ "op": op, "arguments": arguments })
}

/// A judged step: what the plan chose it on, and the plan's ceiling.
fn judged(op: &str, arguments: Value, generation: &Value, node: &Value, effects: &str) -> Value {
    json!({ "op": op, "arguments": arguments, "preconditions": {
        "pageGeneration": generation, "backendNodeId": node, "effects": effects } })
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// The native response a step answered.
fn response(reply: &Value, index: usize) -> &Value {
    &reply["steps"][index]["result"]["structuredContent"]["response"]
}

fn micros(value: &Value) -> u64 {
    value.as_u64().unwrap_or_default()
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_field_state_is_fresh_complete_native_and_private() {
    let host = Host::new();
    let mut channel = host.connect();
    let greeting = channel.hello();
    assert_eq!(greeting["success"], true);
    assert!(greeting["data"]["features"]
        .as_array()
        .unwrap()
        .contains(&json!("fieldState")));
    let opened = channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({"url":host.site.url("/field-proof")})
        )]),
    );
    assert_eq!(opened["success"], true, "{opened}");
    // A frame that does not ask for native field identity reads none:
    // neither its candidates nor its resolutions carry one.
    let mut discover = sequence(&host, json!([]));
    discover["resolve"] = json!(["#long", "#opaque", "#choice"]);
    discover["observe"] = json!(true);
    let unasked = channel.call(discover.clone()).0;
    let nodes: Vec<&Value> = unasked["resolved"]
        .as_array()
        .unwrap()
        .iter()
        .chain(unasked["observation"]["candidates"].as_array().unwrap())
        .collect();
    assert!(
        nodes.len() > 3 && nodes.iter().all(|node| node.get("field").is_none()),
        "{unasked}"
    );
    discover["identify"] = json!(true);
    let initial = channel.call(discover).0;
    let fields: Vec<Value> = initial["resolved"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["field"].clone())
        .collect();
    assert!(
        fields.iter().all(Value::is_object),
        "native identities missing"
    );
    let generation = initial["browser"]["page"]["pageGeneration"].clone();
    let mut receipts = Vec::new();
    for length in [199, 200, 201, 2049] {
        let value = format!("{}nosecret-end", "x".repeat(length - 12));
        let mut fill = judged(
            "agent_browser_fill",
            json!({"selector":"#long","text":value}),
            &generation,
            &fields[0]["backendNodeId"],
            "fill",
        );
        fill["preconditions"]["field"] = fields[0].clone();
        let landed = channel.run(&host, json!([fill]));
        assert_eq!(landed["success"], true, "{landed}");
        assert_eq!(
            landed["steps"][0]["landed"]["target"]["fieldState"]["matches"], true,
            "{landed}"
        );
        let mut query = sequence(&host, json!([]));
        query["observe"] = json!(true);
        query["fields"] = json!([{"field":fields[0],"expect":{"kind":"text","value":value}}]);
        let observed = channel.call(query.clone()).0;
        assert_eq!(observed["fieldStates"][0]["value"], value);
        assert_eq!(observed["fieldStates"][0]["matches"], true);
        let legacy = host.mcp("agent_browser_get_value", json!({"selector":"#long"}));
        assert_eq!(
            legacy["structuredContent"]["response"]["data"]["value"], value,
            "{legacy}"
        );
        query["fields"][0]["expect"]["value"] = json!(format!("{value}different"));
        assert_eq!(channel.call(query).0["fieldStates"][0]["matches"], false);
        receipts.push(json!({"length":length,"complete":true,"suffixRefused":true}));
    }
    let mut select = judged(
        "agent_browser_select",
        json!({"selector":"#choice","values":["m"]}),
        &generation,
        &fields[2]["backendNodeId"],
        "fill",
    );
    select["preconditions"]["field"] = fields[2].clone();
    let selected = channel.run(&host, json!([select]));
    assert_eq!(
        selected["success"], false,
        "The change handler resets the intended selection"
    );
    // The operation correctly refuses its changed selection; its proof must
    // still distinguish raw m from the other option's label m.
    let mut raw = sequence(&host, json!([]));
    raw["fields"] = json!([{"field":fields[2],"expect":{"kind":"selected","values":["l"]}}]);
    let current = channel.call(raw).0;
    assert_eq!(current["fieldStates"][0]["values"], json!(["m"]));
    assert_eq!(current["fieldStates"][0]["matches"], false);
    // nosecret: an explicit public fixture, entered through the private frame.
    let credential = "nosecret-opaque-42";
    let mut fill = judged(
        "agent_browser_fill",
        json!({"selector":"#opaque","text":credential}),
        &generation,
        &fields[1]["backendNodeId"],
        "fill",
    );
    fill["preconditions"]["field"] = fields[1].clone();
    fill["preconditions"]["credential"] = json!({"origin":host.site.origin});
    let placed = channel.run(&host, json!([fill]));
    assert_eq!(placed["success"], true, "{placed}");
    let mut private = sequence(&host, json!([]));
    private["fields"] = json!([{"field":fields[1],"expect":{"kind":"credential","value":credential,"credential":{"origin":host.site.origin}}}]);
    let matched = channel.call(private.clone()).0;
    assert_eq!(matched["fieldStates"][0]["matches"], true);
    assert!(matched["fieldStates"][0].get("value").is_none());
    let hidden = host.mcp("agent_browser_get_value", json!({"selector":"#opaque"}));
    assert_eq!(hidden["isError"], true, "{hidden}");
    assert!(!hidden.to_string().contains(credential));
    // Public fixture mutation through the existing test-only eval surface.
    let clear = channel.run(
        &host,
        json!([step(
            "agent_browser_eval",
            json!({"script":"document.querySelector('#opaque').value=''"})
        )]),
    );
    assert_eq!(clear["success"], true, "{clear}");
    let cleared = channel.call(private).0;
    assert_eq!(cleared["fieldStates"][0]["matches"], false);
    for reply in [&placed, &matched, &cleared] {
        assert!(!reply.to_string().contains(credential));
    }
    let mut observe = sequence(&host, json!([]));
    observe["observe"] = json!(true);
    observe["identify"] = json!(true);
    let all = channel.call(observe).0;
    let batch:Vec<Value>=all["observation"]["candidates"].as_array().unwrap().iter().filter(|candidate|candidate["name"].as_str().is_some_and(|name|name.starts_with("Batch "))).map(|candidate|json!({"field":candidate["field"],"expect":{"kind":"text","value":format!("nosecret-{}",candidate["name"].as_str().unwrap().trim_start_matches("Batch "))}})).collect();
    assert_eq!(batch.len(), 40, "The real page's whole visible batch");
    let mut query = sequence(&host, json!([]));
    query["fields"] = json!(batch);
    let observed = channel.call(query).0;
    assert_eq!(observed["fieldStates"].as_array().unwrap().len(), 40);
    assert!(observed["fieldStates"]
        .as_array()
        .unwrap()
        .iter()
        .all(|proof| proof["matches"] == true));
    evidence(
        "d205-field-state",
        &json!({"ordinary":receipts,"rawSelectResetRefused":true,"opaqueClearRefusedWithoutValue":true,"batchFields":40}),
    );
}

/// p50 and p95 of `values`.
fn quantiles(values: &[u64]) -> Value {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let at = |q: f64| sorted[((sorted.len() - 1) as f64 * q).round() as usize];
    json!({ "n": sorted.len(), "p50": at(0.5), "p95": at(0.95), "min": sorted[0],
        "max": sorted[sorted.len() - 1] })
}

/// Writes `value` as `<evidence>/<name>.json` when an evidence directory is
/// named.
fn evidence(name: &str, value: &Value) {
    if let Ok(directory) = std::env::var("AMBIT_AGENT_CHANNEL_EVIDENCE") {
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            PathBuf::from(directory).join(format!("{name}.json")),
            serde_json::to_string_pretty(value).unwrap(),
        )
        .unwrap();
    }
}

/// Stage times of one-step frames running `steps`, `count` times.
fn stage_times(channel: &mut Channel, host: &Host, steps: Value, count: usize) -> Value {
    let (mut queue, mut op, mut observe, mut round) = (vec![], vec![], vec![], vec![]);
    for _ in 0..count {
        let (reply, elapsed) = channel.call(sequence(host, steps.clone()));
        assert_eq!(reply["success"], true, "{reply}");
        queue.push(micros(&reply["timing"]["queueUs"]));
        op.push(micros(&reply["timing"]["opUs"]));
        observe.push(micros(&reply["timing"]["observeUs"]));
        round.push(elapsed.as_micros() as u64);
    }
    json!({ "queueUs": quantiles(&queue), "opUs": quantiles(&op),
        "observeUs": quantiles(&observe), "roundTripUs": quantiles(&round) })
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_frames_and_what_each_stage_costs() {
    let host = Host::new();
    // The first hello waits for the driver's digest, hashed once per daemon.
    let mut channel = host.connect();
    let started = Instant::now();
    let greeting = channel.hello();
    let first_hello = started.elapsed();
    assert_eq!(greeting["success"], true, "{greeting}");
    let binary = fs::read(fs::canonicalize(BIN).unwrap()).unwrap();
    assert_eq!(
        greeting["data"]["driverArtifactDigest"],
        format!("sha256:{:x}", Sha256::digest(&binary)),
        "the hello states the digest of the daemon's own executable"
    );
    let mut hellos = vec![];
    for _ in 0..10 {
        let mut other = host.connect();
        let started = Instant::now();
        assert_eq!(other.hello()["success"], true);
        hellos.push(started.elapsed().as_micros() as u64);
    }

    // A two-step named sequence with an observation.
    let mut frame = sequence(
        &host,
        json!([
            step(
                "agent_browser_open",
                json!({ "url": host.site.url("/pricing") })
            ),
            step("agent_browser_get_text", json!({ "selector": "main" }))
        ]),
    );
    frame["observe"] = json!(true);
    let (named, _) = channel.call(frame);
    assert_eq!(named["success"], true, "{named}");
    assert_eq!(named["steps"].as_array().unwrap().len(), 2);
    assert!(response(&named, 1)["data"]["text"]
        .as_str()
        .unwrap()
        .contains("Starter $9"));
    assert_eq!(
        named["steps"][0]["landed"]["navigation"]["httpStatus"], 200,
        "{named}"
    );
    assert!(
        named["steps"][1].get("landed").is_none(),
        "a read lands nothing"
    );
    let candidates = named["observation"]["candidates"].as_array().unwrap();
    let compare = candidates
        .iter()
        .find(|candidate| candidate["name"] == "Compare plans")
        .unwrap_or_else(|| panic!("{named}"));
    assert_eq!(compare["effect"], json!({ "controls": true }));

    let get_title = stage_times(
        &mut channel,
        &host,
        json!([step("agent_browser_get_title", json!({}))]),
        30,
    );
    let get_text = stage_times(
        &mut channel,
        &host,
        json!([step(
            "agent_browser_get_text",
            json!({ "selector": "main" })
        )]),
        30,
    );

    // A judged click on the candidate the observation offered, under read:
    // a disclosure is admitted under every ceiling, and it lands expanded.
    let generation = named["browser"]["page"]["pageGeneration"].clone();
    let (clicked, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_click",
            json!({ "selector": compare["ref"] }),
            &generation,
            &compare["backendNodeId"],
            "read"
        )]),
    ));
    assert_eq!(clicked["success"], true, "{clicked}");
    assert_eq!(
        clicked["steps"][0]["landed"]["target"]["expanded"], true,
        "{clicked}"
    );
    let mut clicks = vec![clicked["steps"][0]["timing"].clone()];

    // A 20-character fill under fill.
    let mut fills = vec![];
    let mut observations = vec![];
    for _ in 0..3 {
        let (opened, _) = channel.call(sequence(
            &host,
            json!([step(
                "agent_browser_open",
                json!({ "url": host.site.url("/form") })
            )]),
        ));
        assert_eq!(opened["success"], true, "{opened}");
        let (generation, nodes) = channel.resolve(&host, &["#name", "#go"]);
        let (filled, _) = channel.call(sequence(
            &host,
            json!([judged(
                "agent_browser_fill",
                json!({ "selector": "#name", "text": "Ada Lovelace, 1843." }),
                &generation,
                &nodes[0],
                "fill"
            )]),
        ));
        assert_eq!(filled["success"], true, "{filled}");
        assert_eq!(
            filled["steps"][0]["landed"]["target"]["value"],
            "Ada Lovelace, 1843."
        );
        fills.push(filled["steps"][0]["timing"].clone());
        // An observation of the simple page.
        let mut observe = sequence(&host, json!([]));
        observe["observe"] = json!(true);
        let (observed, _) = channel.call(observe);
        assert!(
            observed["observation"]["candidates"]
                .as_array()
                .unwrap()
                .len()
                >= 9
        );
        observations.push(micros(&observed["timing"]["observeUs"]));
        let (clicked, _) = channel.call(sequence(
            &host,
            json!([judged(
                "agent_browser_click",
                json!({ "selector": "#go" }),
                &generation,
                &nodes[1],
                "read"
            )]),
        ));
        assert_eq!(clicked["success"], true, "{clicked}");
        clicks.push(clicked["steps"][0]["timing"].clone());
    }

    // An observation of a large page lists its first 60 candidates.
    let (opened, _) = channel.call(sequence(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/large") })
        )]),
    ));
    assert_eq!(opened["success"], true, "{opened}");
    let mut large = vec![];
    let mut omitted = 0;
    for _ in 0..5 {
        let mut observe = sequence(&host, json!([]));
        observe["observe"] = json!(true);
        let (observed, _) = channel.call(observe);
        let observation = &observed["observation"];
        assert_eq!(observation["candidates"].as_array().unwrap().len(), 60);
        omitted = micros(&observation["omitted"]);
        assert!(omitted > 0, "{observation}");
        large.push(micros(&observed["timing"]["observeUs"]));
    }
    // The same observation for a frame that asks for each candidate's
    // native field identity (`identify`), read per frame that owns them.
    let mut identified = vec![];
    for _ in 0..5 {
        let mut observe = sequence(&host, json!([]));
        observe["observe"] = json!(true);
        observe["identify"] = json!(true);
        let (observed, _) = channel.call(observe);
        let candidates = observed["observation"]["candidates"].as_array().unwrap();
        assert_eq!(candidates.len(), 60);
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate["field"]["backendNodeId"] == candidate["backendNodeId"]),
            "{observed}"
        );
        identified.push(micros(&observed["timing"]["observeUs"]));
    }

    let measured = json!({
        "firstHelloUs": first_hello.as_micros() as u64,
        "helloRoundTripUs": quantiles(&hellos),
        "getTitle": get_title,
        "getText": get_text,
        "judgedClick": clicks,
        "fill20Characters": fills,
        "observeFormUs": quantiles(&observations),
        "observeLargeUs": quantiles(&large),
        "observeLargeIdentifiedUs": quantiles(&identified),
        "largeOmitted": omitted,
        "binary": BIN,
    });
    println!("{}", serde_json::to_string_pretty(&measured).unwrap());
    evidence("e2e-frames-and-costs", &measured);
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_refusals_by_hit_test_ceiling_and_secret_field() {
    let host = Host::new();
    let mut channel = host.channel();
    let mut seen = serde_json::Map::new();

    // The banner covers the target once the pointer moves: the hit test at
    // the end of travel refuses the press, and nothing lands.
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/cover") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#target"]);
    let (covered, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_click",
            json!({ "selector": "#target" }),
            &generation,
            &nodes[0],
            "commit"
        )]),
    ));
    assert_eq!(covered["success"], false, "{covered}");
    assert_eq!(response(&covered, 0)["code"], "browser_observation_stale");
    assert_eq!(response(&covered, 0)["data"]["precondition"], "hitTest");
    assert!(covered["steps"][0].get("landed").is_none());
    seen.insert("hitTest".into(), response(&covered, 0).clone());

    // The form: its secret fields are marked and carry no value.
    let mut opened = sequence(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/form") })
        )]),
    );
    opened["observe"] = json!(true);
    // The toggled field turns from a password into text 50 ms after load.
    thread::sleep(Duration::from_millis(100));
    let (form, _) = channel.call(opened);
    assert_eq!(form["success"], true, "{form}");
    thread::sleep(Duration::from_millis(100));
    let mut observe = sequence(&host, json!([]));
    observe["observe"] = json!(true);
    let (observed, _) = channel.call(observe);
    let candidates = observed["observation"]["candidates"].as_array().unwrap();
    for name in ["Password", "Code", "Toggled"] {
        let candidate = candidates
            .iter()
            .find(|candidate| candidate["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {observed}"));
        assert_eq!(candidate["secret"], true, "{candidate}");
        assert!(candidate.get("value").is_none(), "{candidate}");
    }
    let (generation, nodes) = channel.resolve(
        &host,
        &[
            "#name",
            "#q",
            "#send",
            "#plain",
            "#password",
            "#toggled",
            "#code",
        ],
    );
    let refused =
        |channel: &mut Channel, op: &str, arguments: Value, node: &Value, effects: &str| {
            let (reply, _) = channel.call(sequence(
                &host,
                json!([judged(op, arguments, &generation, node, effects)]),
            ));
            assert_eq!(reply["success"], false, "{reply}");
            assert!(reply["steps"][0].get("landed").is_none(), "{reply}");
            response(&reply, 0).clone()
        };

    // A fill under read is refused; the same fill under fill is typed.
    let ceiling = refused(
        &mut channel,
        "agent_browser_fill",
        json!({ "selector": "#name", "text": "Ada" }),
        &nodes[0],
        "read",
    );
    assert_eq!(ceiling["code"], "browser_effect_refused", "{ceiling}");
    assert_eq!(ceiling["data"]["precondition"], "effects");
    seen.insert("fillUnderRead".into(), ceiling);
    let (filled, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_fill",
            json!({ "selector": "#name", "text": "Ada" }),
            &generation,
            &nodes[0],
            "fill"
        )]),
    ));
    assert_eq!(filled["success"], true, "{filled}");
    // A GET form's field is typed under read.
    let (searched, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_fill",
            json!({ "selector": "#q", "text": "plans" }),
            &generation,
            &nodes[1],
            "read"
        )]),
    ));
    assert_eq!(searched["success"], true, "{searched}");

    // Submitting a POST form, or pressing a plain button, needs commit.
    for (selector, node, name) in [
        ("#send", &nodes[2], "postSubmitUnderFill"),
        ("#plain", &nodes[3], "plainButtonUnderFill"),
    ] {
        let commit = refused(
            &mut channel,
            "agent_browser_click",
            json!({ "selector": selector }),
            node,
            "fill",
        );
        assert_eq!(commit["code"], "browser_effect_refused", "{commit}");
        seen.insert(name.into(), commit);
    }

    // Nothing types into a secret field, under any ceiling; the field that
    // was a password when its document started stays secret.
    for (selector, node, name) in [
        ("#password", &nodes[4], "password"),
        ("#toggled", &nodes[5], "toggledPassword"),
        ("#code", &nodes[6], "oneTimeCode"),
    ] {
        let secret = refused(
            &mut channel,
            "agent_browser_fill",
            json!({ "selector": selector, "text": "hunter2" }),
            node,
            "commit",
        );
        assert_eq!(secret["code"], "browser_effect_refused", "{secret}");
        assert_eq!(secret["data"]["observed"]["secret"], true, "{secret}");
        seen.insert(name.into(), secret);
    }
    let (values, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_eval", json!({ "script":
            "JSON.stringify([...document.querySelectorAll('#password,#toggled,#code')].map(e => e.value))" }))]),
    ));
    assert_eq!(
        response(&values, 0)["data"]["result"],
        "[\"\",\"\",\"\"]",
        "{values}"
    );

    // A judged step without its preconditions refuses the whole frame.
    let (rejected, _) = channel.call(sequence(
        &host,
        json!([
            step("agent_browser_get_title", json!({})),
            step("agent_browser_click", json!({ "selector": "#plain" }))
        ]),
    ));
    assert_eq!(rejected["code"], "browser_operation_rejected", "{rejected}");
    assert_eq!(rejected["data"], json!({ "step": 1 }));
    assert_eq!(rejected["steps"], json!([]));
    evidence("e2e-refusals", &Value::Object(seen));
}

/// A credential the person wrote (C-BS1-1, D205): typed key by key into the
/// secret field of exactly its origin, under `fill`; refused without it, for
/// another origin, for a field in a frame of another origin, under `read`,
/// on a paste and with a character only a paste enters. Whatever echoes it,
/// it never leaves the daemon: no reply, ledger answer or file the daemon
/// wrote (its debug log, retained results, captures) carries it.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_a_credential_the_person_wrote_types_only_into_its_origin() {
    // nosecret: a synthetic credential on a loopback fixture.
    let credential = "correct horse b@ttery 42";
    let host = Host::debugged();
    let mut channel = host.channel();
    let origin = host.site.origin.clone();
    // The frame's origin differs from the page's by its port.
    let framing = Site::start();
    let other = framing.origin.clone();
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url(&format!("/sign-in?frame={}", framing.url("/other-sign-in"))) })
        )]),
    );
    // The frame of the other origin loads after the page.
    for _ in 0..50 {
        let mut observe = sequence(&host, json!([]));
        observe["observe"] = json!(true);
        if channel.call(observe).0["observation"]["frames"]
            .to_string()
            .contains("/other-sign-in")
        {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let (generation, nodes) = channel.resolve(&host, &["#pass", "#reveal", "#steer"]);
    let fill = |selector: &str, node: &Value, text: &str, effects: &str, by: Option<&str>| {
        let mut step = judged(
            "agent_browser_fill",
            json!({ "selector": selector, "text": text }),
            &generation,
            node,
            effects,
        );
        if let Some(by) = by {
            step["preconditions"]["credential"] = json!({ "origin": by });
        }
        step
    };
    let pass =
        |text: &str, effects: &str, by: Option<&str>| fill("#pass", &nodes[0], text, effects, by);
    let mut replies = Vec::new();
    let mut seen = serde_json::Map::new();
    let mut refused = |channel: &mut Channel, name: &str, step: Value, code: &str| {
        let (reply, _) = channel.call(sequence(&host, json!([step])));
        assert_eq!(reply["success"], false, "{name}: {reply}");
        let answered = if reply["steps"]
            .as_array()
            .is_some_and(|steps| !steps.is_empty())
        {
            response(&reply, 0).clone()
        } else {
            reply.clone()
        };
        assert_eq!(answered["code"], code, "{name}: {reply}");
        seen.insert(name.into(), answered);
        replies.push(reply);
    };

    // Without a credential nothing types into a secret field, as before.
    refused(
        &mut channel,
        "noCredential",
        pass(credential, "commit", None),
        "browser_effect_refused",
    );
    // A credential is typed only into a field of its own origin, under fill.
    refused(
        &mut channel,
        "otherOrigin",
        pass(credential, "fill", Some(&other)),
        "browser_effect_refused",
    );
    refused(
        &mut channel,
        "underRead",
        pass(credential, "read", Some(&origin)),
        "browser_effect_refused",
    );
    // Never through the clipboard: not as a paste, not with a character only
    // a paste enters; and the origin is the page's exact serialization.
    let mut paste = judged(
        "agent_browser_keyboard_insert_text",
        json!({ "text": credential }),
        &generation,
        &nodes[0],
        "fill",
    );
    paste["preconditions"]["credential"] = json!({ "origin": origin });
    refused(&mut channel, "paste", paste, "browser_operation_rejected");
    refused(
        &mut channel,
        "pastedCharacter",
        pass("pässwort", "fill", Some(&origin)),
        "browser_operation_rejected",
    );
    refused(
        &mut channel,
        "inexactOrigin",
        pass(credential, "fill", Some(&format!("{origin}/"))),
        "browser_operation_rejected",
    );
    let (untouched, _) = channel.call(sequence(
        &host,
        json!([step(
            "agent_browser_eval",
            json!({ "script": "pass.value.length" })
        )]),
    ));
    assert_eq!(response(&untouched, 0)["data"]["result"], 0, "{untouched}");

    // The credential of the page's origin, under fill: typed key by key.
    let mut typed = sequence(&host, json!([pass(credential, "fill", Some(&origin))]));
    typed["observe"] = json!(true);
    typed["capture"] = json!(true);
    let (typed, _) = channel.call(typed);
    assert_eq!(typed["success"], true, "{typed}");
    let typed_id = typed["id"].as_u64().unwrap();
    let (checked, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_eval", json!({ "script": format!(
            "JSON.stringify([pass.value === {}, __keys.filter(k => !['Shift','Control','Alt','Meta'].includes(k)).length, __keys.includes('Control'), __pastes])",
            serde_json::to_string(credential).unwrap()) }))]),
    ));
    assert_eq!(
        response(&checked, 0)["data"]["result"],
        format!("[true,{},false,0]", credential.chars().count()),
        "{checked}"
    );
    // The page writes it percent-encoded, as HTML character references, as
    // both mixed and form-encoded as Chrome submits a form (each space a
    // `+`): each form is the credential, so each reads the marker.
    let (encoded, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_eval", json!({ "script":
            "JSON.stringify([encodeURIComponent(pass.value), [...pass.value].map(c => '&#' + c.codePointAt(0) + ';').join(''), pass.value.replace('@', '&#x40;').replace('o', '%6F'), new URLSearchParams({ p: pass.value }).toString().slice(2)])" }))]),
    ));
    assert_eq!(
        response(&encoded, 0)["data"]["result"],
        json!(vec!["[redacted credential]"; 4]).to_string(),
        "{encoded}"
    );

    // A page that moves focus into a frame of another origin while the
    // credential goes in stops it at that frame: the keys before went into
    // the field of its origin, none reached the frame.
    let (steered, _) = channel.call(sequence(
        &host,
        json!([fill("#steer", &nodes[2], credential, "fill", Some(&origin))]),
    ));
    let stopped = response(&steered, 0);
    assert_eq!(
        stopped["code"], "browser_operation_interrupted",
        "{steered}"
    );
    assert_eq!(stopped["data"]["charactersTyped"], 3, "{steered}");
    seen.insert("frameOfAnotherOrigin".into(), stopped.clone());
    let (framed, _) = channel.call(sequence(
        &host,
        json!([step(
            "agent_browser_eval",
            json!({ "script":
            "JSON.stringify([steer.value.length, __framed.length, document.activeElement.id])" })
        )]),
    ));
    assert_eq!(
        response(&framed, 0)["data"]["result"],
        "[3,0,\"other\"]",
        "{framed}"
    );
    assert_ne!(other, origin);

    // The page echoes what was typed: every answer carries the marker.
    let (echoed, _) = channel.call(sequence(
        &host,
        json!([
            judged(
                "agent_browser_click",
                json!({ "selector": "#reveal" }),
                &generation,
                &nodes[1],
                "commit"
            ),
            step("agent_browser_get_text", json!({ "selector": "#echo" }))
        ]),
    ));
    assert_eq!(echoed["success"], true, "{echoed}");
    assert!(
        echoed.to_string().contains("[redacted credential]"),
        "{echoed}"
    );
    let (status, _) = channel.call(json!({ "type": "op_status", "actionId": ACTION,
        "ownerGeneration": "41", "waitMs": 0,
        "of": { "channel": channel.channel, "id": typed_id } }));
    assert_eq!(
        status["data"]["result"]["steps"][0]["arguments"]["text"], "[redacted credential]",
        "{status}"
    );
    for reply in replies
        .iter()
        .chain([&typed, &checked, &encoded, &framed, &echoed, &status])
    {
        assert!(!reply.to_string().contains(credential), "{reply}");
    }
    // Every file under the host's directory: the daemon's debug log, the
    // Action's retained results and captures, the sockets' state.
    let mut files = vec![host.directory.path().to_path_buf()];
    let (mut read, mut log) = (0, false);
    while let Some(next) = files.pop() {
        if next.is_dir() {
            files.extend(
                fs::read_dir(&next)
                    .unwrap()
                    .flatten()
                    .map(|entry| entry.path()),
            );
        } else if let Ok(bytes) = fs::read(&next) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(credential), "{}", next.display());
            log |= next.extension().is_some_and(|extension| extension == "log");
            read += 1;
        }
    }
    assert!(
        read > 0 && log,
        "read {read} files, the debug log among them: {log}"
    );
    seen.insert("typed".into(), typed["steps"][0].clone());
    evidence("e2e-credential", &Value::Object(seen));
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_open_many_pages_and_the_theme() {
    let host = Host::new();
    let mut channel = host.channel();
    let (home, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_get_url", json!({}))]),
    ));
    let home_target = home["browser"]["page"]["targetId"].clone();

    let urls = [
        host.site.url("/tabs/a"),
        host.site.url("/tabs/b"),
        host.site.url("/missing"),
    ];
    let started = Instant::now();
    let (opened, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_open_many", json!({ "urls": urls }))]),
    ));
    let elapsed = started.elapsed();
    assert_eq!(opened["success"], true, "{opened}");
    let tabs = response(&opened, 0)["data"]["tabs"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(tabs.len(), 3, "{opened}");
    assert_eq!(tabs[0]["page"]["title"], "Tab A");
    assert_eq!(tabs[1]["httpStatus"], 200);
    assert_eq!(tabs[2]["httpStatus"], 404);
    let landed = &opened["steps"][0]["landed"];
    let opened_ids: Vec<&Value> = landed["openedTabs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tab| &tab["tabId"])
        .collect();
    let answered_ids: Vec<&Value> = tabs.iter().map(|tab| &tab["tabId"]).collect();
    assert_eq!(opened_ids, answered_ids, "{landed}");
    // The active tab did not change.
    assert_eq!(
        opened["browser"]["page"]["targetId"], home_target,
        "{opened}"
    );

    // A page is read by switching to it by its target id, then back home.
    let (read, _) = channel.call(sequence(
        &host,
        json!([
            step(
                "agent_browser_tab_switch",
                json!({ "tab": tabs[0]["page"]["targetId"] })
            ),
            step("agent_browser_read", json!({})),
            step("agent_browser_tab_switch", json!({ "tab": home_target }))
        ]),
    ));
    assert_eq!(read["success"], true, "{read}");
    assert!(
        read["steps"][1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Tab A"),
        "{read}"
    );
    assert_eq!(read["browser"]["page"]["targetId"], home_target);

    // The theme is a session operation: it lands nothing.
    let (themed, _) = channel.call(sequence(
        &host,
        json!([step("agent_browser_set_theme", json!({ "theme": "dark" }))]),
    ));
    assert_eq!(themed["success"], true, "{themed}");
    assert_eq!(response(&themed, 0)["data"]["theme"], "dark", "{themed}");
    assert!(themed["steps"][0].get("landed").is_none(), "{themed}");
    evidence(
        "e2e-open-many-and-theme",
        &json!({ "openManyRoundTripUs": elapsed.as_micros() as u64, "tabs": tabs,
            "landed": landed, "theme": response(&themed, 0)["data"] }),
    );
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_ledger_answers_and_a_dropped_connection() {
    let host = Host::new();
    let mut runner = host.channel();
    let mut asker = host.channel();
    let status = |asker: &mut Channel, channel: &str, id: u64, wait: u64| {
        let (reply, _) = asker.call(json!({ "type": "op_status", "actionId": ACTION,
            "ownerGeneration": "41", "of": { "channel": channel, "id": id }, "waitMs": wait }));
        assert_eq!(reply["success"], true, "{reply}");
        reply["data"].clone()
    };
    let wait = step("agent_browser_wait_ms", json!({ "ms": 1500 }));
    let title = step("agent_browser_get_title", json!({}));

    // Running while it runs; a second sequence sent meanwhile never starts.
    let first = runner.id();
    let mut frame = sequence(&host, json!([wait, title]));
    frame["id"] = json!(first);
    runner.send(&frame);
    let second = runner.id();
    let mut frame = sequence(&host, json!([title]));
    frame["id"] = json!(second);
    runner.send(&frame);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(
        status(&mut asker, &runner.channel, first, 0)["state"],
        "running"
    );
    assert_eq!(status(&mut asker, &uuid(), 1, 0)["state"], "unknown");
    let settled = runner.reply(first);
    assert_eq!(settled["success"], true, "{settled}");
    let refused = runner.reply(second);
    assert_eq!(refused["code"], "agent_channel_protocol", "{refused}");
    assert_eq!(
        status(&mut asker, &runner.channel, second, 0)["state"],
        "not_started"
    );
    let answered = status(&mut asker, &runner.channel, first, 0);
    assert_eq!(answered["state"], "settled");
    assert_eq!(answered["result"]["steps"].as_array().unwrap().len(), 2);
    assert_eq!(
        answered["result"]["steps"][0]["arguments"],
        json!({ "ms": 1500 })
    );

    // The connection drops while the first of two steps runs: that step
    // completes and is recorded, and the second never starts.
    let dropped = runner.id();
    let mut frame = sequence(&host, json!([wait, title]));
    frame["id"] = json!(dropped);
    runner.send(&frame);
    thread::sleep(Duration::from_millis(300));
    let dropped_channel = runner.channel.clone();
    drop(runner);
    let prefix = status(&mut asker, &dropped_channel, dropped, 5000);
    assert_eq!(prefix["state"], "settled", "{prefix}");
    let steps = prefix["result"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 1, "{prefix}");
    assert_eq!(steps[0]["op"], "agent_browser_wait_ms");
    // Nothing more of that channel will ever start.
    assert_eq!(
        status(&mut asker, &dropped_channel, dropped + 1, 0)["state"],
        "not_started"
    );
    evidence("e2e-ledger", &json!({ "dropped": prefix }));
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_take_control_during_a_step_and_during_the_landed_wait() {
    let host = Host::new();
    let mut channel = host.channel();
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/form") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#name"]);

    // During a step: the typing stops at the next key. `type` sends keys
    // whatever the text's length; a fill this long is one paste.
    let id = channel.id();
    let mut frame = sequence(
        &host,
        json!([judged(
            "agent_browser_type",
            json!({ "selector": "#name", "text": "abcdefghij".repeat(6) }),
            &generation,
            &nodes[0],
            "fill"
        )]),
    );
    frame["id"] = json!(id);
    channel.send(&frame);
    thread::sleep(Duration::from_millis(600));
    let controller = uuid();
    let (acquired, during_step) = host.control("acquire", &controller);
    assert_eq!(acquired["success"], true, "{acquired}");
    let interrupted = channel.reply(id);
    let answer = response(&interrupted, 0);
    assert_eq!(
        answer["code"], "browser_operation_interrupted",
        "{interrupted}"
    );
    assert!(answer["data"]["charactersTyped"].as_u64().unwrap() > 0);
    assert_eq!(
        interrupted["steps"][0]["landed"]["pending"], true,
        "{interrupted}"
    );
    // While a person holds the browser, a step is refused and nothing is read.
    let mut held = sequence(&host, json!([step("agent_browser_get_title", json!({}))]));
    held["observe"] = json!(true);
    let (refused, _) = channel.call(held);
    assert_eq!(
        response(&refused, 0)["code"],
        "browser_controlled_by_user",
        "{refused}"
    );
    assert_eq!(refused["observation"]["status"], "unavailable");
    let (released, _) = host.control("release", &controller);
    assert_eq!(released["success"], true, "{released}");

    // During the landed wait: a link to a page that takes 1.5 s to answer
    // is clicked; its landing waits for the commit, and a person taking
    // control ends that wait at once, without waiting for it.
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/slow-link") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#slow"]);
    let id = channel.id();
    let mut frame = sequence(
        &host,
        json!([judged(
            "agent_browser_click",
            json!({ "selector": "#slow" }),
            &generation,
            &nodes[0],
            "read"
        )]),
    );
    frame["id"] = json!(id);
    let sent = Instant::now();
    channel.send(&frame);
    thread::sleep(Duration::from_millis(500));
    let controller = uuid();
    let asked = sent.elapsed();
    let (acquired, during_wait) = host.control("acquire", &controller);
    assert_eq!(acquired["success"], true, "{acquired}");
    let clicked = channel.reply(id);
    let answered = sent.elapsed();
    assert_eq!(clicked["success"], true, "{clicked}");
    let landed = &clicked["steps"][0]["landed"];
    assert_eq!(landed["pending"], true, "{clicked}");
    assert!(landed.get("navigation").is_none(), "{landed}");
    // The step held custody from about when it was sent: its landing ended
    // shortly after the takeover was asked, not at the commit 1.5 s later.
    // The frame's reply waits for the person's acquire to finish, since the
    // frame reads its page under custody after the step.
    let op = Duration::from_micros(micros(&clicked["steps"][0]["timing"]["opUs"]));
    let after_takeover = op.saturating_sub(asked);
    assert!(
        after_takeover < Duration::from_millis(400),
        "the landing ended {after_takeover:?} after the takeover was asked: {clicked}"
    );
    assert_eq!(
        clicked["browser"]["capture"]["code"], "browser_controlled_by_user",
        "{clicked}"
    );
    let (released, _) = host.control("release", &controller);
    assert_eq!(released["success"], true, "{released}");
    evidence(
        "e2e-take-control",
        &json!({ "acquireDuringStepUs": during_step.as_micros() as u64,
            "acquireDuringLandedWaitUs": during_wait.as_micros() as u64,
            "landingEndedAfterTakeoverUs": after_takeover.as_micros() as u64,
            "clickAnsweredAfterUs": answered.as_micros() as u64,
            "interruptedStep": interrupted["steps"][0], "pendingLanding": landed }),
    );
}

/// A page between documents answers nothing until its navigation commits,
/// so nothing waits on it: a click whose page takes 3 s to answer ends at
/// its 1 s deadline with `pending`, and the frame's reads say why; a judged
/// step sent next is refused at once, which also shows the first reply came
/// before the commit; and the host's wait for the load then observes the
/// page the click went to.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_a_page_between_documents_is_not_waited_on() {
    let host = Host::new();
    let mut channel = host.channel();
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/slower-link") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#slow"]);
    let click = |timeout: u64| {
        json!({ "op": "agent_browser_click",
            "arguments": { "selector": "#slow", "timeoutMs": timeout },
            "preconditions": { "pageGeneration": generation,
                "backendNodeId": nodes[0], "effects": "read" } })
    };
    let pending = json!({ "status": "unavailable", "code": "browser_navigation_pending" });

    let mut frame = sequence(&host, json!([click(1000)]));
    frame["observe"] = json!(true);
    frame["resolve"] = json!(["#slow"]);
    let (clicked, clicked_round) = channel.call(frame);
    assert_eq!(clicked["success"], true, "{clicked}");
    let landed = &clicked["steps"][0]["landed"];
    assert_eq!(landed["pending"], true, "{clicked}");
    assert!(landed.get("navigation").is_none(), "{landed}");
    assert_eq!(
        landed["target"],
        json!({ "backendNodeId": nodes[0] }),
        "{landed}"
    );
    assert_eq!(clicked["observation"], pending, "{clicked}");
    assert_eq!(clicked["resolved"], pending, "{clicked}");
    assert_eq!(
        clicked["browser"]["capture"]["code"], "browser_navigation_pending",
        "{clicked}"
    );

    let (refused, refused_round) = channel.call(sequence(&host, json!([click(1000)])));
    assert_eq!(refused["success"], false, "{refused}");
    assert_eq!(
        response(&refused, 0)["code"],
        "browser_navigation_pending",
        "{refused}"
    );
    assert_eq!(response(&refused, 0)["data"], json!({}), "{refused}");
    assert!(
        refused["steps"][0].get("landed").is_none(),
        "a refused step has no landing: {refused}"
    );

    let mut waited = sequence(
        &host,
        json!([step(
            "agent_browser_wait_for_load",
            json!({ "state": "domcontentloaded", "timeoutMs": 10000 })
        )]),
    );
    waited["observe"] = json!(true);
    let (loaded, loaded_round) = channel.call(waited);
    assert_eq!(loaded["success"], true, "{loaded}");
    assert!(loaded["observation"]["candidates"].is_array(), "{loaded}");
    assert!(
        loaded["browser"]["page"]["url"]
            .as_str()
            .is_some_and(|url| url.ends_with("/slower")),
        "{loaded}"
    );
    evidence(
        "e2e-navigation-pending",
        &json!({ "clickRoundTripUs": clicked_round.as_micros() as u64,
            "clickTiming": clicked["timing"], "clickLanded": landed,
            "refusedRoundTripUs": refused_round.as_micros() as u64,
            "refusal": response(&refused, 0),
            "waitRoundTripUs": loaded_round.as_micros() as u64,
            "waitTiming": loaded["timing"] }),
    );
}

/// With no person holding the browser, a file chooser a step's click opens
/// shows no dialog and holds nothing: the landing names it, and an upload
/// step fills the input.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_a_chooser_a_step_opens_is_named_and_uploaded_into() {
    let host = Host::new();
    let mut channel = host.channel();
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/form") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#upload"]);
    let (clicked, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_click",
            json!({ "selector": "#upload" }),
            &generation,
            &nodes[0],
            "commit"
        )]),
    ));
    assert_eq!(clicked["success"], true, "{clicked}");
    let chooser = &clicked["steps"][0]["landed"]["fileChooser"];
    assert_eq!(chooser["mode"], "selectSingle", "{clicked}");
    assert_eq!(chooser["backendNodeId"], nodes[0], "{clicked}");

    let file = host.path("upload.bin");
    fs::write(&file, [5, 6]).unwrap();
    let (uploaded, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_upload",
            json!({ "selector": "#upload", "files": [file] }),
            &generation,
            &nodes[0],
            "commit"
        )]),
    ));
    assert_eq!(uploaded["success"], true, "{uploaded}");
    let (read, _) = channel.call(sequence(
        &host,
        json!([step(
            "agent_browser_eval",
            json!({ "script": "document.getElementById('upload').files[0].size" })
        )]),
    ));
    assert_eq!(response(&read, 0)["data"]["result"], 2, "{read}");
}

#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_end_releases_the_keys_its_steps_held() {
    let host = Host::new();
    let mut channel = host.channel();
    channel.run(
        &host,
        json!([step(
            "agent_browser_open",
            json!({ "url": host.site.url("/keys") })
        )]),
    );
    let (generation, nodes) = channel.resolve(&host, &["#k"]);
    let keys = |channel: &mut Channel| {
        let (read, _) = channel.call(sequence(
            &host,
            json!([step(
                "agent_browser_eval",
                json!({ "script": "JSON.stringify(window.__keys)" })
            )]),
        ));
        serde_json::from_str::<Vec<String>>(response(&read, 0)["data"]["result"].as_str().unwrap())
            .unwrap()
    };
    let hold_shift = |channel: &mut Channel| {
        let (held, _) = channel.call(sequence(
            &host,
            json!([judged(
                "agent_browser_keydown",
                json!({ "key": "Shift" }),
                &generation,
                &nodes[0],
                "read"
            )]),
        ));
        assert_eq!(held["success"], true, "{held}");
    };
    // The page shows nothing contentful, so Chrome holds its first paint,
    // and drops a press sent before it. The open's landing makes the page
    // paint, so this click, sent at once, focuses the field.
    let (focused, _) = channel.call(sequence(
        &host,
        json!([judged(
            "agent_browser_click",
            json!({ "selector": "#k" }),
            &generation,
            &nodes[0],
            "read"
        )]),
    ));
    assert_eq!(focused["success"], true, "{focused}");
    let (active, _) = channel.call(sequence(
        &host,
        json!([step(
            "agent_browser_eval",
            json!({ "script": "document.activeElement.id" })
        )]),
    ));
    assert_eq!(response(&active, 0)["data"]["result"], "k", "{active}");

    // A channel that ends with Shift held releases it.
    hold_shift(&mut channel);
    drop(channel);
    thread::sleep(Duration::from_millis(500));
    let mut next = host.channel();
    let released = keys(&mut next);
    assert!(released.contains(&"down Shift".to_string()), "{released:?}");
    assert!(released.contains(&"up Shift".to_string()), "{released:?}");

    // What a channel held is released by the last channel that acted: an
    // older channel that ends after another acted leaves it held.
    hold_shift(&mut next);
    let mut later = host.channel();
    let before = keys(&mut later).len();
    drop(next);
    thread::sleep(Duration::from_millis(500));
    let still = keys(&mut later);
    assert_eq!(
        still.iter().filter(|key| *key == "up Shift").count(),
        1,
        "released while another channel acts: {still:?}"
    );
    assert_eq!(still.len(), before);
    drop(later);
    thread::sleep(Duration::from_millis(500));
    let mut last = host.channel();
    let finally = keys(&mut last);
    assert_eq!(
        finally.iter().filter(|key| *key == "up Shift").count(),
        2,
        "{finally:?}"
    );
    evidence("e2e-held-keys", &json!({ "keys": finally }));
}

/// Input targets (C-AC-IT): a `resolve` entry names what has focus or what
/// is under the pointer, the nodes a keyboard step and a pointer button act
/// on, found by the lookup the step's own check makes. A step under
/// `commit` bound to the node its input target resolved to runs; bound to
/// a node focus has since left, it is refused and nothing is pressed.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_input_targets_resolve_to_the_node_their_step_acts_on() {
    let host = Host::new();
    let mut channel = host.channel();
    let run = |channel: &mut Channel, steps: Value| channel.call(sequence(&host, steps)).0;
    let open = |channel: &mut Channel| {
        let opened = run(
            channel,
            json!([step(
                "agent_browser_open",
                json!({ "url": host.site.url("/input-targets") })
            )]),
        );
        assert_eq!(opened["success"], true, "{opened}");
    };
    // The page generation and each entry's resolution.
    let resolved = |channel: &mut Channel, entries: Value| {
        let mut frame = sequence(&host, json!([]));
        frame["resolve"] = entries;
        let (reply, _) = channel.call(frame);
        assert_eq!(reply["success"], true, "{reply}");
        (
            reply["browser"]["page"]["pageGeneration"].clone(),
            reply["resolved"].as_array().unwrap().clone(),
        )
    };
    let focus_on = |channel: &mut Channel, selector: &str, generation: &Value, node: &Value| {
        let focused = run(
            channel,
            json!([judged(
                "agent_browser_focus",
                json!({ "selector": selector }),
                generation,
                node,
                "read"
            )]),
        );
        assert_eq!(focused["success"], true, "{focused}");
    };
    // The keys the page saw, the text the button writes, and where it is.
    let page = |channel: &mut Channel| {
        let script = "JSON.stringify([window.__keys, said.textContent, location.pathname])";
        let read = run(
            channel,
            json!([step("agent_browser_eval", json!({ "script": script }))]),
        );
        serde_json::from_str::<Value>(response(&read, 0)["data"]["result"].as_str().unwrap())
            .unwrap()
    };

    // Where nothing has focus, focus is the body.
    open(&mut channel);
    let (_, unfocused) = resolved(&mut channel, json!([{ "target": "focus" }, "body"]));
    assert_eq!(unfocused[0]["target"], "focus", "{unfocused:?}");
    assert_eq!(unfocused[0]["matches"], 1, "{unfocused:?}");
    assert_eq!(
        unfocused[0]["backendNodeId"], unfocused[1]["backendNodeId"],
        "{unfocused:?}"
    );

    // Focus on the field: its input target and its selector name one node,
    // and Enter under commit, bound to it, submits its POST form.
    let (generation, nodes) = channel.resolve(&host, &["#item", "#note"]);
    focus_on(&mut channel, "#item", &generation, &nodes[0]);
    let (generation, focused) = resolved(&mut channel, json!([{ "target": "focus" }, "#item"]));
    let focus = focused[0].clone();
    assert_eq!(focus["target"], "focus", "{focus}");
    assert_eq!(focus["matches"], 1, "{focus}");
    assert_eq!(focus["backendNodeId"], nodes[0], "{focus}");
    assert_eq!(focused[1]["backendNodeId"], nodes[0], "{focused:?}");
    assert_eq!(focus["role"], "textbox", "{focus}");
    assert_eq!(focus["name"], "Item", "{focus}");
    let pressed = run(
        &mut channel,
        json!([judged(
            "agent_browser_press",
            json!({ "key": "Enter" }),
            &generation,
            &focus["backendNodeId"],
            "commit"
        )]),
    );
    assert_eq!(pressed["success"], true, "{pressed}");
    let loaded = run(
        &mut channel,
        json!([
            step(
                "agent_browser_wait_for_load",
                json!({ "state": "domcontentloaded", "timeoutMs": 10000 })
            ),
            step("agent_browser_get_title", json!({}))
        ]),
    );
    assert_eq!(loaded["success"], true, "{loaded}");
    assert_eq!(
        response(&loaded, 1)["data"]["title"],
        "Submitted",
        "{pressed} {loaded}"
    );

    // Focus moved on: the press bound to the field is refused, and nothing
    // was pressed. Focus reaches the button by Tab, as native focus reaches
    // a tab stop that is not a text field.
    open(&mut channel);
    let (generation, nodes) = channel.resolve(&host, &["#item", "#note"]);
    focus_on(&mut channel, "#item", &generation, &nodes[0]);
    let (_, focused) = resolved(&mut channel, json!([{ "target": "focus" }]));
    assert_eq!(focused[0]["backendNodeId"], nodes[0], "{focused:?}");
    focus_on(&mut channel, "#note", &generation, &nodes[1]);
    let before = page(&mut channel);
    let moved = run(
        &mut channel,
        json!([judged(
            "agent_browser_press",
            json!({ "key": "Enter" }),
            &generation,
            &focused[0]["backendNodeId"],
            "commit"
        )]),
    );
    assert_eq!(moved["success"], false, "{moved}");
    let refusal = response(&moved, 0).clone();
    assert_eq!(refusal["code"], "browser_observation_stale", "{refusal}");
    assert_eq!(
        refusal["data"]["precondition"], "backendNodeId",
        "{refusal}"
    );
    assert_eq!(refusal["data"]["observed"], nodes[1], "{refusal}");
    assert!(moved["steps"][0].get("landed").is_none(), "{moved}");
    assert_eq!(page(&mut channel), before, "nothing was pressed");

    // The pointer over the button: its input target is the button, and a
    // press and release there under commit, bound to it, click it.
    let (generation, note) = resolved(&mut channel, json!(["#note"]));
    let bounds = &note[0]["box"];
    let centre =
        |at: &str, size: &str| bounds[at].as_f64().unwrap() + bounds[size].as_f64().unwrap() / 2.0;
    let hovered = run(
        &mut channel,
        json!([step(
            "agent_browser_mouse_move",
            json!({ "x": centre("x", "width"), "y": centre("y", "height") })
        )]),
    );
    assert_eq!(hovered["success"], true, "{hovered}");
    let (_, pointed) = resolved(&mut channel, json!([{ "target": "pointer" }]));
    let pointer = pointed[0].clone();
    assert_eq!(pointer["target"], "pointer", "{pointer}");
    assert_eq!(pointer["matches"], 1, "{pointer}");
    assert_eq!(
        pointer["backendNodeId"], note[0]["backendNodeId"],
        "{pointer}"
    );
    assert_eq!(pointer["role"], "button", "{pointer}");
    assert_eq!(pointer["name"], "Note", "{pointer}");
    let clicked = run(
        &mut channel,
        json!([
            judged(
                "agent_browser_mouse_down",
                json!({}),
                &generation,
                &pointer["backendNodeId"],
                "commit"
            ),
            judged(
                "agent_browser_mouse_up",
                json!({}),
                &generation,
                &pointer["backendNodeId"],
                "commit"
            )
        ]),
    );
    assert_eq!(clicked["success"], true, "{clicked}");
    assert_eq!(
        page(&mut channel),
        json!([before[0], "Noted", "/input-targets"])
    );

    let measured = json!({ "unfocused": unfocused[0], "focus": focus, "pointer": pointer,
        "focusMoved": refusal, "pressLanded": pressed["steps"][0]["landed"] });
    println!("{}", serde_json::to_string_pretty(&measured).unwrap());
    evidence("e2e-input-targets", &measured);
}

/// The hello names what the daemon's role serves (C-CD-P): a conversation's
/// lists the channel's features; a browser host's adds its profile custody
/// and the private Program transport, which a host sends only to a daemon
/// that lists them.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_only_a_browser_hosts_hello_lists_profile_custody() {
    let features = |host: &Host| {
        let greeting = host.connect().hello();
        assert_eq!(greeting["success"], true, "{greeting}");
        greeting["data"]["features"].clone()
    };
    assert_eq!(
        features(&Host::new()),
        json!(["motion", "credential", "fieldState", "inputTargets"])
    );
    assert_eq!(
        features(&Host::browser_host()),
        json!([
            "motion",
            "credential",
            "fieldState",
            "inputTargets",
            "profile",
            "browser-program-relay-v1"
        ])
    );
}

/// A mouse value beyond the bound every leg admits (a coordinate outside 0
/// to 32768, a wheel delta beyond 32768 either way) refuses before anything
/// reaches the page, in the same words on the owned window as over
/// DevTools, and leaves no trace: the page has not scrolled or seen a
/// wheel, and the next wheel, which names no point, turns where it would
/// have. The evidence keeps what each leg answered and what the page saw.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_a_mouse_value_beyond_the_bound_refuses_on_both_legs() {
    const TURNED: &str = "scrollY > 0 && __seen.some(event => event[0] === 'wheel')";
    let mut legs = serde_json::Map::new();
    for (leg, host) in [("ownedWindow", Host::new()), ("devtools", Host::devtools())] {
        let mut channel = host.channel();
        let mut run = |op: &str, arguments: Value| {
            let reply = channel.run(&host, json!([step(op, arguments)]));
            response(&reply, 0).clone()
        };
        let opened = run(
            "agent_browser_open",
            json!({ "url": host.site.url("/pointer") }),
        );
        assert_eq!(opened["success"], true, "{opened}");
        let page = json!({ "script": "JSON.stringify([scrollY, __seen])" });
        let wheel = run("agent_browser_mouse_wheel", json!({ "dy": 1e12 }));
        let point = run("agent_browser_mouse_move", json!({ "x": 1e9, "y": 10 }));
        let refused = run("agent_browser_eval", page.clone())["data"]["result"].clone();
        let turned = run("agent_browser_mouse_wheel", json!({ "dy": 100 }));
        let settled = run(
            "agent_browser_wait_for_function",
            json!({ "expression": TURNED }),
        );
        let after = run("agent_browser_eval", page)["data"]["result"].clone();
        legs.insert(
            leg.into(),
            json!({ "wheel": wheel, "point": point, "refused": refused, "turned": turned,
                "settled": settled, "after": after }),
        );
    }
    let legs = Value::Object(legs);
    evidence("mouse_value_beyond_the_bound", &legs);
    eprintln!("MOUSE_VALUE_BEYOND_THE_BOUND {legs}");
    for leg in ["ownedWindow", "devtools"] {
        let seen = &legs[leg];
        assert_eq!(
            seen["wheel"]["error"],
            "Invalid wheel delta: each axis must be finite and at most 32768",
            "{leg}: {seen}"
        );
        assert_eq!(
            seen["point"]["error"],
            "Invalid mouse point: each coordinate must be finite and from 0 to 32768",
            "{leg}: {seen}"
        );
        let (scrolled, events): (f64, Vec<Value>) =
            serde_json::from_str(seen["refused"].as_str().unwrap()).unwrap();
        assert_eq!(scrolled, 0.0, "{leg}: {seen}");
        assert!(
            events.iter().all(|event| event[0] != "wheel"),
            "{leg}: {seen}"
        );
        assert_eq!(seen["turned"]["success"], true, "{leg}: {seen}");
        assert_eq!(seen["settled"]["success"], true, "{leg}: {seen}");
    }
}

/// Keeps `REQUIRES` in one place for the ignore reasons above.
#[test]
fn the_real_browser_suite_names_what_it_requires() {
    assert!(REQUIRES.contains("AMBIT_TEST_CHROME_EXECUTABLE"));
}

/// A pooled browser (D127) is no thread's until the first hello an Action
/// owns binds it; from then on its thread's runners, which take the file
/// protocol in the thread's namespace, reach that same daemon and its page,
/// never a second browser of their own.
#[test]
#[ignore = "requires AMBIT_TEST_CHROME_EXECUTABLE, Xvfb and AGENT_BROWSER_DISPLAY_HELPER"]
fn e2e_agent_channel_a_bound_pooled_browser_is_its_threads_runners_browser() {
    let host = Host::pooled();
    let home = host.path("sockets");
    let thread = host.path(&format!("sockets/namespaces/{NAMESPACE}/run"));
    assert!(
        UnixStream::connect(thread.join("browser.sock")).is_err(),
        "an unbound pooled browser is no thread's"
    );
    let mut channel = host.connect_at(&home.join("browser.sock"));
    let greeting = channel.hello();
    assert_eq!(greeting["success"], true, "{greeting}");
    let page = host.site.url("/");
    let opened = host.mcp_of(THREAD_CONFIG, "agent_browser_open", json!({ "url": page }));
    assert_eq!(opened["isError"], false, "{opened}");
    let read = channel.run(&host, json!([step("agent_browser_get_url", json!({}))]));
    assert_eq!(read["browser"]["page"]["url"], page, "{read}");
    assert_eq!(
        fs::read_to_string(thread.join("browser.pid")).unwrap(),
        fs::read_to_string(home.join("browser.pid")).unwrap(),
        "the thread's runner found the pooled daemon"
    );
}
