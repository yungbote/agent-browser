//! Exact attached/captured values at the model output boundary. The registry
//! survives detach: a value already copied by a page must remain redacted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) const MARKER: &str = "[redacted credential]";

#[derive(Clone, Default)]
pub(crate) struct Redaction(Arc<RwLock<BTreeMap<String, bool>>>);

impl Redaction {
    pub(crate) fn register(&self, value: &str) {
        self.insert(value, false);
    }

    /// The source knows this value is a credential, including a short one.
    pub(crate) fn register_credential(&self, value: &str) {
        self.insert(value, true);
    }

    fn insert(&self, value: &str, credential: bool) {
        if value.is_empty() {
            return;
        }
        let mut values = self.0.write().unwrap_or_else(|error| error.into_inner());
        *values.entry(value.to_owned()).or_default() |= credential;
    }

    /// Keys may carry stored values too. Never print an input in an error.
    pub(crate) fn register_tree(&self, value: &Value) {
        match value {
            Value::String(text) => self.register(text),
            Value::Number(number) => self.register(&number.to_string()),
            Value::Bool(boolean) => self.register(&boolean.to_string()),
            Value::Array(values) => values.iter().for_each(|value| self.register_tree(value)),
            Value::Object(values) => {
                // Structured-clone tags describe encoding, not stored values.
                // Registering `object` or `$` would damage unrelated replies.
                match values.get("$").and_then(Value::as_str) {
                    Some("object" | "map") => {
                        if let Some(entries) = values.get("entries").and_then(Value::as_array) {
                            for entry in entries {
                                self.register_tree(entry);
                            }
                        }
                    }
                    Some("set") => {
                        if let Some(value) = values.get("values") {
                            self.register_tree(value);
                        }
                    }
                    Some("undefined") => {}
                    Some(_) => {
                        for (key, value) in values {
                            if !["$", "kind", "type"].contains(&key.as_str()) {
                                self.register_tree(value);
                            }
                        }
                    }
                    None => {
                        for (key, value) in values {
                            self.register(key);
                            self.register_tree(value);
                        }
                    }
                }
            }
            Value::Null => {}
        }
    }

    /// An output no registered value can occur in, in any form, is left
    /// as it is.
    pub(crate) fn scrub(&self, value: &mut Value) {
        let values = self.0.read().unwrap_or_else(|error| error.into_inner());
        let forms = forms_for_output(&values, longest_value(value));
        if !forms.is_empty() {
            scrub(value, &forms);
        }
    }

    /// A native response's envelope is protocol: its id, its outcome and its
    /// failure code. Everything else in it may carry what the page or a
    /// program supplied: its data, by the tool's rule; and by the protocol
    /// rule, which keeps typed identities, its error and warning text (a
    /// dialog's message) and its page feedback (`browser`).
    pub(crate) fn scrub_response(&self, op: &str, response: &mut Value) {
        let Some(fields) = response.as_object_mut() else {
            return self.scrub(response);
        };
        for (key, value) in fields {
            match key.as_str() {
                "id" | "success" | "code" => {}
                "data" => self.scrub_tool_data(op, value),
                _ => self.scrub_protocol(value),
            }
        }
    }

    pub(crate) fn scrub_tool(&self, result: &mut Value, op: &str) {
        if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
            for item in content {
                if item["type"] == "text" {
                    if let Some(text) = item["text"].as_str() {
                        if let Ok(mut parsed) = serde_json::from_str::<Value>(text) {
                            if parsed.get("success").is_some() {
                                self.scrub_response(op, &mut parsed);
                            } else {
                                self.scrub_tool_data(op, &mut parsed);
                            }
                            item["text"] = Value::String(parsed.to_string());
                        } else {
                            self.scrub(&mut item["text"]);
                        }
                    }
                }
            }
        }
        if let Some(response) = result.pointer_mut("/structuredContent/response") {
            self.scrub_response(op, response);
        }
        if let Some(browser) = result.pointer_mut("/structuredContent/browser") {
            self.scrub_protocol(browser);
        }
    }

    fn scrub_tool_data(&self, op: &str, data: &mut Value) {
        let op = op.strip_prefix("agent_browser_").unwrap_or(op);
        if matches!(op, "eval" | "evaluate" | "run_playwright") {
            self.scrub(data);
        } else {
            // An invocation's native envelope is protocol; its output is arbitrary
            // website data and cannot borrow identity exemptions from that envelope.
            if matches!(op, "webmcp_invoke" | "webmcp_result" | "webmcp_cancel") {
                if let Some(output) = data.get_mut("output") {
                    self.scrub(output);
                }
            }
            if op == "webmcp_list" {
                if let Some(tools) = data.get_mut("tools").and_then(Value::as_array_mut) {
                    for tool in tools {
                        for field in ["inputSchema", "annotations"] {
                            if let Some(value) = tool.get_mut(field) {
                                self.scrub(value);
                            }
                        }
                    }
                }
            }
            self.scrub_protocol(data);
        }
    }

    /// CDP and observation identity is not site data. Runtime's by-value
    /// payload is site data, including arbitrary nested JSON and keys.
    pub(crate) fn scrub_protocol(&self, value: &mut Value) {
        match value {
            Value::Array(values) => {
                for value in values {
                    self.scrub_protocol(value);
                }
            }
            Value::Object(values) => {
                let remote = values
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| {
                        [
                            "string",
                            "object",
                            "number",
                            "boolean",
                            "bigint",
                            "undefined",
                            "symbol",
                            "function",
                        ]
                        .contains(&kind)
                    });
                for (key, value) in values {
                    if remote && key == "value" {
                        self.scrub(value);
                    } else if ![
                        "id",
                        "sessionId",
                        "requestId",
                        "executionContextId",
                        "contextId",
                        "objectId",
                        "backendNodeId",
                        "nodeId",
                        "targetId",
                        "frameId",
                        "loaderId",
                        "frameLoaderId",
                        "pageGeneration",
                        "channel",
                        "namespace",
                        "session",
                        "actionId",
                        "ownerGeneration",
                        "driverArtifactDigest",
                        "snapshotDigest",
                        "snapshotRef",
                        "itemRef",
                    ]
                    .contains(&key.as_str())
                    {
                        self.scrub_protocol(value);
                    }
                }
            }
            Value::String(_) => self.scrub(value),
            _ => {}
        }
    }
}

/// Matching forms are transient work bounded by the output being scrubbed.
fn forms_for_output(values: &BTreeMap<String, bool>, longest: usize) -> Vec<Form<'_>> {
    let mut unique = BTreeSet::new();
    let mut forms = Vec::new();
    // A value's shortest form is its own text: a value longer than every
    // output leaf cannot occur in that output in any form.
    for (raw, &credential) in values.iter().filter(|(raw, _)| raw.len() <= longest) {
        forms.push(Form::Text { raw, credential });
        let encodings = Encoding::ALL
            .into_iter()
            .flat_map(|encoding| {
                let first = encoding.encode(raw);
                let repeat = matches!(encoding, Encoding::Json) && first != raw.as_str();
                std::iter::successors(Some(first), move |previous| {
                    if !repeat || previous.len() >= longest {
                        return None;
                    }
                    let next = encoding.encode(previous);
                    (next != *previous && next.len() <= longest).then_some(next)
                })
                .map(move |encoded| (encoding, encoded))
            })
            .filter(|(_, encoded)| encoded.len() <= longest && encoded != raw);
        // Values are distinct, so their texts are. Their encodings may
        // coincide (hex in either case of digits always does): each is
        // kept once under each masking rule it falls under.
        for (encoding, encoded) in encodings {
            let credential = credential && encoding.spells_text();
            let digest: [u8; 32] = Sha256::digest(encoded.as_bytes()).into();
            if unique.insert((credential, encoded.len(), digest)) {
                forms.push(Form::Encoded {
                    encoded,
                    credential,
                });
            }
        }
    }
    forms
}

/// The characters a spelling of a character other than itself starts
/// with: a percent-encoded byte, an HTML character reference and a space
/// form-encoded.
const ESCAPES: [char; 3] = ['%', '&', '+'];

/// One form a registered value may take in an output. `credential` when it
/// spells the text of a value the source knows is a credential.
enum Form<'a> {
    /// Its text with each character as itself, percent-encoded (its UTF-8
    /// bytes, hex in either case) or an HTML character reference (decimal,
    /// hexadecimal or named), and each space also as `+`, mixed freely: as
    /// a URL, a form submission or a page writes it, and as the backend
    /// masks it (`withoutBrowserSecrets`).
    Text { raw: &'a str, credential: bool },
    /// One whole-value encoding of it.
    Encoded { encoded: String, credential: bool },
}

impl Form<'_> {
    /// Its shortest spelling.
    fn shortest(&self) -> &str {
        match self {
            Self::Text { raw, .. } => raw,
            Self::Encoded { encoded, .. } => encoded,
        }
    }

    /// Whether a match of this form `bytes` long inside longer text is the
    /// value: a known credential's text, however spelled, at any length;
    /// any other form from eight bytes. A shorter generic value, or any
    /// value's bytes written short as base64 or hex, occurs by chance in
    /// prose, numbers and encoded payloads.
    fn masks_within(&self, bytes: usize) -> bool {
        let (Self::Text { credential, .. } | Self::Encoded { credential, .. }) = self;
        bytes >= 8 || *credential
    }

    /// The characters a spelling of this form can begin with: its first
    /// character, and for its text also `%` and `&`, which begin an escaped
    /// first character, and `+` when its first character is a space.
    fn initials(&self) -> Vec<char> {
        let Some(first) = self.shortest().chars().next() else {
            return Vec::new();
        };
        match self {
            Self::Text { .. } if first == ' ' => vec![first, '%', '&', '+'],
            Self::Text { .. } => vec![first, '%', '&'],
            Self::Encoded { .. } => vec![first],
        }
    }

    /// Where this form ends when it starts at `at` in `output`: its longest
    /// spelling there.
    fn ends_at(&self, output: &str, at: usize) -> Option<usize> {
        match self {
            Self::Text { raw, .. } => spelled_at(output, at, raw),
            Self::Encoded { encoded, .. } => output[at..]
                .starts_with(encoded.as_str())
                .then(|| at + encoded.len()),
        }
    }

    /// Whether the whole of `output` is this form.
    fn is_whole(&self, output: &str) -> bool {
        self.ends_at(output, 0) == Some(output.len())
    }
}

#[derive(Clone, Copy)]
enum Encoding {
    Base64,
    Hex,
    UpperHex,
    Json,
}

impl Encoding {
    const ALL: [Self; 4] = [Self::Base64, Self::Hex, Self::UpperHex, Self::Json];

    /// Whether this encoding spells the value's text, escaping only some
    /// characters (JSON), rather than writing its bytes in a dense alphabet
    /// where a short run occurs by chance (base64, hex).
    fn spells_text(self) -> bool {
        matches!(self, Self::Json)
    }

    fn encode(self, value: &str) -> String {
        match self {
            Self::Base64 => STANDARD.encode(value.as_bytes()),
            Self::Hex => hex::encode(value.as_bytes()),
            Self::UpperHex => hex::encode_upper(value.as_bytes()),
            Self::Json => {
                let mut escaped = serde_json::to_string(value).expect("a string is JSON encodable");
                escaped.pop();
                escaped.remove(0);
                escaped
            }
        }
    }
}

/// Where `raw` spelled as text (`Form::Text`) from `at` in `output` ends,
/// its longest spelling there: every way each character may be written is
/// followed, so a character reference to `&` and a literal `&` both stay
/// open until the next character decides.
fn spelled_at(output: &str, at: usize, raw: &str) -> Option<usize> {
    let mut ends = vec![at];
    for character in raw.chars() {
        let mut next = Vec::new();
        for &from in &ends {
            for end in character_forms(output.as_bytes(), from, character)
                .into_iter()
                .flatten()
            {
                if !next.contains(&end) {
                    next.push(end);
                }
            }
        }
        if next.is_empty() {
            return None;
        }
        ends = next;
    }
    ends.into_iter().max()
}

/// The ends of each way `character` may be written from `from`: as itself,
/// as its percent-encoded UTF-8 bytes, as an HTML character reference, and
/// a space as `+`, as a form encodes it
/// (`application/x-www-form-urlencoded`).
fn character_forms(output: &[u8], from: usize, character: char) -> [Option<usize>; 4] {
    let mut utf8 = [0u8; 4];
    let bytes = character.encode_utf8(&mut utf8).as_bytes();
    let rest = &output[from..];
    [
        rest.starts_with(bytes).then_some(bytes.len()),
        percent_encoded(rest, bytes),
        character_reference(rest, character),
        (character == ' ' && rest.first() == Some(&b'+')).then_some(1),
    ]
    .map(|length| length.map(|length| from + length))
}

/// The length of `bytes` percent-encoded at the start of `rest`.
fn percent_encoded(rest: &[u8], bytes: &[u8]) -> Option<usize> {
    for (index, &byte) in bytes.iter().enumerate() {
        let &[b'%', high, low] = rest.get(index * 3..index * 3 + 3)? else {
            return None;
        };
        let digit = |digit: u8| char::from(digit).to_digit(16);
        if digit(high)? * 16 + digit(low)? != u32::from(byte) {
            return None;
        }
    }
    Some(bytes.len() * 3)
}

/// The length of an HTML character reference to `character` at the start
/// of `rest`: `&#` and decimal digits, `&#x` or `&#X` and hexadecimal
/// digits, or the named reference of `& < > " ' #`, then `;`.
fn character_reference(rest: &[u8], character: char) -> Option<usize> {
    let after = rest.strip_prefix(b"&")?;
    let Some(numeric) = after.strip_prefix(b"#") else {
        let name: &[u8] = match character {
            '&' => b"amp",
            '<' => b"lt",
            '>' => b"gt",
            '"' => b"quot",
            '\'' => b"apos",
            '#' => b"num",
            _ => return None,
        };
        return (after.strip_prefix(name)?.first() == Some(&b';')).then_some(name.len() + 2);
    };
    let (radix, digits, prefix) = match numeric.first() {
        Some(b'x' | b'X') => (16, &numeric[1..], 3),
        _ => (10, numeric, 2),
    };
    let count = digits
        .iter()
        .take_while(|digit| char::from(**digit).is_digit(radix))
        .count();
    let point = digits[..count].iter().try_fold(0u32, |point, digit| {
        point
            .checked_mul(radix)?
            .checked_add(char::from(*digit).to_digit(radix)?)
    })?;
    (count > 0 && digits.get(count) == Some(&b';') && point == u32::from(character))
        .then_some(prefix + count + 1)
}

fn longest_value(value: &Value) -> usize {
    match value {
        Value::String(value) => value.len(),
        Value::Number(_) | Value::Bool(_) => value.to_string().len(),
        Value::Array(values) => values.iter().map(longest_value).max().unwrap_or(0),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| key.len().max(longest_value(value)))
            .max()
            .unwrap_or(0),
        Value::Null => 0,
    }
}

/// `value` with each matching original span replaced by the marker: the whole
/// value as soon as a form matches; within longer text as its form allows
/// (`Form::masks_within`). Small generic storage settings and short base64
/// or hex retain whole-value matching so they do not erase ordinary prose,
/// numbers or encoded payloads. Every position is examined, inside an
/// earlier match too, and overlapping matches are masked as one span.
fn text(value: &str, forms: &[Form<'_>]) -> String {
    // With no escape introducer, every spelling is its literal bytes.
    let literal = !value.contains(ESCAPES);
    if forms.iter().any(|form| {
        if literal {
            form.shortest() == value
        } else {
            form.is_whole(value)
        }
    }) {
        return MARKER.into();
    }
    // Public marker spans are already concealed. A larger original
    // credential crossing a marker still matches before this exemption.
    let mut markers: Vec<std::ops::Range<usize>> = Vec::new();
    for (start, _) in value.match_indices(MARKER) {
        if let Some(span) = markers.last_mut().filter(|span| span.end == start) {
            span.end += MARKER.len();
        } else {
            markers.push(start..start + MARKER.len());
        }
    }
    let mut marker_at = 0;
    // A position is tried against each form a spelling of which can begin
    // with its character (`Form::initials`): every form is still tried
    // wherever it can start, and only there.
    let mut starting: BTreeMap<char, Vec<&Form<'_>>> = BTreeMap::new();
    for form in forms {
        for initial in form.initials() {
            starting.entry(initial).or_default().push(form);
        }
    }
    let mut spans: Vec<std::ops::Range<usize>> = Vec::new();
    let mut at = 0;
    while let Some((start, character, candidates)) =
        value[at..].char_indices().find_map(|(offset, character)| {
            starting
                .get(&character)
                .map(|candidates| (at + offset, character, candidates))
        })
    {
        at = start + character.len_utf8();
        while markers.get(marker_at).is_some_and(|span| span.end <= start) {
            marker_at += 1;
        }
        // Match the original bytes once. A shorter literal encoding must
        // not rewrite the inside of a longer percent or HTML spelling first.
        let end = candidates
            .iter()
            .filter_map(|form| {
                let end = if literal {
                    let shortest = form.shortest();
                    value[start..]
                        .starts_with(shortest)
                        .then(|| start + shortest.len())
                } else {
                    form.ends_at(value, start)
                };
                end.filter(|end| form.masks_within(end - start))
            })
            .filter(|end| {
                !markers
                    .get(marker_at)
                    .is_some_and(|span| span.start <= start && *end <= span.end)
            })
            .max();
        if let Some(end) = end {
            match spans.last_mut() {
                Some(span) if start < span.end => span.end = span.end.max(end),
                _ => spans.push(start..end),
            }
        }
    }
    let mut result = String::with_capacity(value.len());
    let mut copied = 0;
    for span in spans {
        result.push_str(&value[copied..span.start]);
        result.push_str(MARKER);
        copied = span.end;
    }
    result.push_str(&value[copied..]);
    result
}

fn scrub(value: &mut Value, forms: &[Form<'_>]) {
    match value {
        Value::String(text_value) => *text_value = text(text_value, forms),
        Value::Number(_) | Value::Bool(_) => {
            let scalar = value.to_string();
            if forms.iter().any(|form| form.is_whole(&scalar)) {
                *value = Value::String(MARKER.into());
            }
        }
        Value::Array(values) => values.iter_mut().for_each(|value| scrub(value, forms)),
        Value::Object(values) => {
            let original = std::mem::take(values);
            for (key, mut value) in original {
                scrub(&mut value, forms);
                values.insert(text(&key, forms), value);
            }
        }
        Value::Null => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn semantic_page_generation_is_typed_identity_but_runtime_data_is_not() {
        let registry = Redaction::default();
        registry.register("generation-canary");
        let mut protocol = json!({"pageGeneration":"generation-canary", "result":{
            "type":"object","value":{"pageGeneration":"generation-canary","targetId":"generation-canary"}}});
        registry.scrub_protocol(&mut protocol);
        assert_eq!(protocol["pageGeneration"], "generation-canary");
        assert_eq!(protocol["result"]["value"]["pageGeneration"], MARKER);
        assert_eq!(protocol["result"]["value"]["targetId"], MARKER);
    }

    #[test]
    fn webmcp_output_does_not_inherit_native_identity_exemptions() {
        let registry = Redaction::default();
        let canary = "website-result-canary";
        registry.register(canary);
        let response = json!({"success":true,"data":{"invocationId":"invocation-1",
            "toolName":"report","frameId":canary,"status":"completed",
            "output":{"id":canary,"targetId":canary,"pageGeneration":canary,
                canary:{"nested":{"sessionId":canary}}}}});
        for op in [
            "agent_browser_webmcp_invoke",
            "agent_browser_webmcp_result",
            "agent_browser_webmcp_cancel",
            "webmcp_invoke",
            "webmcp_result",
            "webmcp_cancel",
        ] {
            let mut result = json!({"content":[{"type":"text","text":response.to_string()}],
            "structuredContent":{"response":response}});
            registry.scrub_tool(&mut result, op);
            let text: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            for response in [&text, &result["structuredContent"]["response"]] {
                assert_eq!(response["data"]["frameId"], canary);
                assert!(!response["data"]["output"].to_string().contains(canary));
                assert_eq!(response["data"]["output"]["id"], MARKER);
                assert_eq!(
                    response["data"]["output"][MARKER]["nested"]["sessionId"],
                    MARKER
                );
            }
            let mut native = response.clone();
            registry.scrub_response(op, &mut native);
            assert_eq!(native, result["structuredContent"]["response"]);
        }
    }

    #[test]
    fn a_response_keeps_its_envelope_and_redacts_everything_the_page_supplied() {
        let registry = Redaction::default();
        let canary = "dialog-registered-canary";
        registry.register(canary);
        // Even a stored value equal to the envelope or an identity leaves
        // them intact.
        for protocol in ["r1", "browser_operation_failed", "G"] {
            registry.register(protocol);
        }
        let response = json!({"id":"r1","success":false,"code":"browser_operation_failed",
            "error":format!("Failed near {canary}"),
            "warning":format!("A JavaScript alert dialog is blocking the page: \"{canary}\""),
            "browser":{"namespace":"thread","session":"browser","page":{"targetId":"T",
                "pageGeneration":"G","title":canary,"url":format!("https://example.test/?q={canary}")}},
            "data":{"text":format!("Report ready {canary}")}});
        let mut scrubbed = response.clone();
        registry.scrub_response("agent_browser_click", &mut scrubbed);
        assert!(!scrubbed.to_string().contains(canary), "{scrubbed}");
        for (pointer, kept) in [
            ("/id", "r1"),
            ("/code", "browser_operation_failed"),
            ("/browser/page/pageGeneration", "G"),
        ] {
            assert_eq!(scrubbed.pointer(pointer).unwrap(), kept, "{pointer}");
        }
        assert_eq!(scrubbed["success"], false);
        assert_eq!(
            scrubbed["warning"],
            format!("A JavaScript alert dialog is blocking the page: \"{MARKER}\"")
        );
        assert_eq!(scrubbed["browser"]["page"]["title"], MARKER);
        assert_eq!(scrubbed["data"]["text"], format!("Report ready {MARKER}"));
        // The host-bound result carries the same response in both places.
        let mut result = json!({"content":[{"type":"text","text":response.to_string()}],
            "structuredContent":{"response":response}});
        registry.scrub_tool(&mut result, "agent_browser_click");
        assert!(!result.to_string().contains(canary), "{result}");
        assert_eq!(result["structuredContent"]["response"], scrubbed);
    }

    #[test]
    fn website_schemas_and_program_json_are_data_even_when_their_keys_look_like_identity() {
        let registry = Redaction::default();
        let canary = "schema-canary";
        registry.register(canary);
        let arbitrary = json!({"pageGeneration":canary,"targetId":canary,canary:canary});
        for op in [
            "evaluate",
            "eval",
            "run_playwright",
            "agent_browser_evaluate",
            "agent_browser_eval",
            "agent_browser_run_playwright",
        ] {
            let mut response = json!({"success":true,"data":arbitrary});
            registry.scrub_response(op, &mut response);
            assert!(!response.to_string().contains(canary), "{op}");
        }
        for op in ["webmcp_list", "agent_browser_webmcp_list"] {
            let mut response = json!({"success":true,"data":{"tools":[{"frameId":canary,
                "inputSchema":arbitrary,"annotations":arbitrary}]}});
            registry.scrub_response(op, &mut response);
            let tool = &response["data"]["tools"][0];
            assert_eq!(tool["frameId"], canary);
            assert!(!tool["inputSchema"].to_string().contains(canary));
            assert!(!tool["annotations"].to_string().contains(canary));
        }
    }

    #[test]
    fn exact_values_and_their_common_encodings_leave_no_model_value() {
        let registry = Redaction::default();
        let canary = "fixture-secret /+?";
        registry.register(canary);
        let mut output = json!({ canary: [canary, urlencoding::encode(canary),
            STANDARD.encode(canary), hex::encode(canary), hex::encode_upper(canary)],
            "safe": "a useful answer" });
        registry.scrub(&mut output);
        assert_eq!(output[MARKER], json!(vec![MARKER; 5]));
        assert_eq!(output["safe"], "a useful answer");
    }

    /// A URL or a page writes a value with any of its characters
    /// percent-encoded (hex in either case) or as an HTML character
    /// reference, mixed freely: every such form is the value (the forms the
    /// backend masks, `withoutBrowserSecrets`). Another value is not.
    #[test]
    fn percent_encoded_and_html_escaped_forms_mixed_freely_leave_no_model_value() {
        let registry = Redaction::default();
        // Deliberate nosecret fixtures, including the brief's public example.
        registry.register("hunter#2");
        registry.register("nosecret🔐<&");
        let mut output = json!({
            "plain": "hunter#2",
            "percent": "hunter%232",
            "mixedPercent": "h%75nter%232",
            "html": "hunter&#35;2",
            "hexHtml": "hunter&#x23;2",
            "namedHtml": "hunter&num;2",
            "hunter%232": ["hunter&#00035;2"],
            "unicode": ["nosecret%F0%9F%94%90%3C%26", "nosecret&#128272;&lt;&amp;"],
            "inProse": "the field holds hunter&#x23;2 now",
            "unrelated": "Hunter#2",
        });
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!({
                "plain": MARKER,
                "percent": MARKER,
                "mixedPercent": MARKER,
                "html": MARKER,
                "hexHtml": MARKER,
                "namedHtml": MARKER,
                MARKER: [MARKER],
                "unicode": [MARKER, MARKER],
                "inProse": format!("the field holds {MARKER} now"),
                "unrelated": "Hunter#2",
            })
        );
    }

    /// A spelling may escape a value's first character too: percent-encoded,
    /// as an HTML character reference, or a leading space as `+`, inside
    /// longer text as well as whole.
    #[test]
    fn a_spelling_that_escapes_the_first_character_is_the_value() {
        let registry = Redaction::default();
        // Deliberate nosecret fixtures.
        registry.register("hunter#2");
        registry.register(" leading space value");
        let mut output = json!([
            "x &#x68;unter#2 y",
            "q=%68unter%232&n=1",
            "a+leading+space+value",
            "x hunter#2 y",
        ]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([
                format!("x {MARKER} y"),
                format!("q={MARKER}&n=1"),
                format!("a{MARKER}"),
                format!("x {MARKER} y"),
            ])
        );
    }

    /// A form submission writes each space as `+`
    /// (`application/x-www-form-urlencoded`), as Chrome does for a GET form
    /// and `URLSearchParams`: a value with spaces read back that way is the
    /// value, alone, in a query or mixed with the other forms. A `+` the
    /// value holds is not spelled as a space.
    #[test]
    fn a_form_encoded_space_leaves_no_model_value() {
        let registry = Redaction::default();
        // Deliberate nosecret fixtures.
        registry.register("correct horse b@ttery");
        registry.register("nosecret+plus");
        let mut output = json!({
            "form": "correct+horse+b%40ttery",
            "query": "https://example.test/sign-in?user=ada&pass=correct+horse+b%40ttery&next=1",
            "mixed": "correct%20horse+b&#64;ttery",
            "plus": "nosecret%2Bplus",
            "notAPlus": "nosecret plus",
        });
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!({
                "form": MARKER,
                "query": format!("https://example.test/sign-in?user=ada&pass={MARKER}&next=1"),
                "mixed": MARKER,
                "plus": MARKER,
                "notAPlus": "nosecret plus",
            })
        );
    }

    /// When no registered value can occur in an output, in any form, the
    /// output is left as it is: no string is copied and no object rebuilt,
    /// as with nothing registered at all.
    #[test]
    fn an_output_no_registered_value_can_occur_in_is_left_untouched() {
        let longer = Redaction::default();
        longer.register_credential(&"nosecret-longer-than-every-leaf-".repeat(64));
        for registry in [Redaction::default(), longer] {
            let mut reply = json!({"data":"iVBORw0KGgo".repeat(64),
                "nested":{"key":"value","items":["one",2,true]}});
            let unchanged = reply.clone();
            let buffers = |reply: &Value| {
                let key = reply["nested"].as_object().unwrap().keys().next().unwrap();
                [
                    reply["data"].as_str().unwrap(),
                    reply["nested"]["items"][0].as_str().unwrap(),
                    key.as_str(),
                ]
                .map(str::as_ptr)
            };
            let before = buffers(&reply);
            registry.scrub(&mut reply);
            registry.scrub_protocol(&mut reply);
            assert_eq!(reply, unchanged);
            assert_eq!(buffers(&reply), before, "the same buffers, not copies");
        }
    }

    #[test]
    fn custody_registry_retains_one_copy_of_a_large_value() {
        let registry = Redaction::default();
        let canary = "nosecret-capacity-registry-".to_owned() + &"x".repeat(5 * 1024 * 1024);
        registry.register(&canary);
        registry.register(&canary);
        let retained = registry
            .0
            .read()
            .unwrap()
            .keys()
            .map(String::len)
            .sum::<usize>();
        assert_eq!(
            retained,
            canary.len(),
            "encoding variants are transient output work, not permanent state copies"
        );
        let started = std::time::Instant::now();
        let mut ordinary = json!({"text":"A useful ordinary browser result."});
        registry.scrub(&mut ordinary);
        eprintln!(
            "registry_receipt={{\"inputBytes\":{},\"retainedBytes\":{},\"ordinaryScrubUs\":{}}}",
            canary.len(),
            retained,
            started.elapsed().as_micros()
        );
        assert_eq!(ordinary["text"], "A useful ordinary browser result.");
    }

    #[test]
    fn lazy_encodings_preserve_substrings_overlap_and_json_escaping() {
        let registry = Redaction::default();
        registry.register("nosecret-prefix");
        registry.register("nosecret-prefix-longer");
        registry.register("nosecret-\"quoted\"\n雪");
        let mut output = json!([
            "before nosecret-prefix-longer after",
            "before nosecret-prefix after",
            "nosecret-\\\"quoted\\\"\\n雪",
            STANDARD.encode("nosecret-prefix-longer"),
            "safe answer",
        ]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([
                format!("before {MARKER} after"),
                format!("before {MARKER} after"),
                MARKER,
                MARKER,
                "safe answer",
            ])
        );
    }

    #[test]
    fn a_json_encoded_secret_inside_a_serialized_agent_array_stays_redacted() {
        let registry = Redaction::default();
        let password = "nosecret café <&\" + \u{1f680}";
        registry.register(password);
        let forms = json!([password, serde_json::to_string(password).unwrap()]);
        let mut output = json!({"success":true,"data":{"result":forms.to_string()}});
        registry.scrub_response("agent_browser_eval", &mut output);
        let decoded: Value =
            serde_json::from_str(output["data"]["result"].as_str().unwrap()).unwrap();
        assert_eq!(
            decoded,
            json!([MARKER, serde_json::to_string(MARKER).unwrap()])
        );
    }

    #[test]
    fn json_escaping_masks_every_observed_depth_without_reformatting_control_data() {
        for password in ["nosecret ordinary", "nosecret café <&\" \\\n\0"] {
            let registry = Redaction::default();
            registry.register(password);
            for depth in 0..10 {
                let mut value = json!({"credential":password,"safe":"Ordinary control data"});
                let mut control = json!({"safe":"quote \" backslash \\ newline\n café"});
                for _ in 0..depth {
                    value = json!(value.to_string());
                    control = json!(control.to_string());
                }
                let unchanged = control.clone();
                registry.scrub(&mut value);
                registry.scrub(&mut control);
                assert_eq!(control, unchanged, "ordinary data keeps its exact bytes");
                for _ in 0..depth {
                    value = serde_json::from_str(value.as_str().unwrap()).unwrap();
                }
                assert_eq!(
                    value,
                    json!({"credential":MARKER,"safe":"Ordinary control data"}),
                    "depth {depth}"
                );
            }
        }
    }

    #[test]
    fn json_form_generation_stops_at_the_output_bound_and_fixed_point_without_duplicates() {
        for password in ["nosecret ordinary", "\"\\\n\0café"] {
            let values = BTreeMap::from([(password.to_owned(), false)]);
            for longest in 0..256 {
                let forms = forms_for_output(&values, longest);
                assert!(forms.iter().all(|form| form.shortest().len() <= longest));
                let unique: BTreeSet<_> = forms
                    .iter()
                    .map(|form| (matches!(form, Form::Text { .. }), form.shortest()))
                    .collect();
                assert_eq!(unique.len(), forms.len());
            }
        }
        let values = BTreeMap::from([("nosecret".to_owned(), false)]);
        let forms = forms_for_output(&values, 1024);
        assert_eq!(forms.len(), 4, "stable JSON spelling adds no repeated form");
    }

    #[test]
    fn captured_scalars_are_redacted_and_empty_values_do_not_erase_everything() {
        let registry = Redaction::default();
        registry.register("");
        registry.register_tree(&json!([42, true, null]));
        let mut output = json!([42, true, false, "ordinary text"]);
        registry.scrub(&mut output);
        assert_eq!(output, json!([MARKER, MARKER, false, "ordinary text"]));
    }

    #[test]
    fn short_storage_values_do_not_destroy_neighboring_text_or_protocol_ids() {
        let registry = Redaction::default();
        registry.register("a");
        registry.register("true");
        let mut value = json!({"prose":"a useful answer", "stored":"a", "boolean":true});
        registry.scrub(&mut value);
        assert_eq!(value["prose"], "a useful answer");
        assert_eq!(value["stored"], MARKER);
        assert_eq!(value["boolean"], MARKER);
        let mut protocol = json!({"id":42,"sessionId":"a","backendNodeId":42,"success":true,
            "result":{"type":"boolean","value":true},"title":"a useful answer"});
        registry.register("42");
        registry.scrub_protocol(&mut protocol);
        assert_eq!(protocol["id"], 42);
        assert_eq!(protocol["sessionId"], "a");
        assert_eq!(protocol["backendNodeId"], 42);
        assert_eq!(protocol["success"], true);
        assert_eq!(protocol["result"]["value"], MARKER);
        assert_eq!(protocol["title"], "a useful answer");
    }

    #[test]
    fn credential_knowledge_upgrades_monotonically_without_another_value_copy() {
        for credential_first in [false, true] {
            let registry = Redaction::default();
            if credential_first {
                registry.register_credential("q");
            }
            registry.register("q");
            registry.register_credential("q");
            registry.register("q");
            registry.register_credential("");
            assert_eq!(
                *registry.0.read().unwrap(),
                BTreeMap::from([("q".to_owned(), true)])
            );
            let mut output =
                json!(["XqY", "X%71Y", "X&#113;Y", "X&#x71;Y", "XcQ==Y", "X71Y", "XYZ"]);
            registry.scrub(&mut output);
            assert_eq!(
                output,
                json!([
                    format!("X{MARKER}Y"),
                    format!("X{MARKER}Y"),
                    format!("X{MARKER}Y"),
                    format!("X{MARKER}Y"),
                    "XcQ==Y",
                    "X71Y",
                    "XYZ"
                ])
            );
        }
    }

    /// JSON escaping spells a value's text, changing only the characters
    /// JSON escapes: a known credential JSON-escaped, at each depth a
    /// serialization nests it, is masked inside longer text at any length,
    /// as its literal text is.
    #[test]
    fn a_short_credential_json_escaped_inside_longer_text_is_masked() {
        let registry = Redaction::default();
        // Deliberate nosecret fixture: JSON-escaped `a\"b`, then `a\\\"b`.
        registry.register_credential("a\"b");
        let once = json!({"p":"a\"b","q":"plain"}).to_string();
        let mut output = json!([once, json!(once).to_string()]);
        registry.scrub(&mut output);
        let masked = json!({"p":MARKER,"q":"plain"}).to_string();
        assert_eq!(output, json!([masked, json!(masked).to_string()]));
    }

    /// A known credential's own text is masked at any length, spelled
    /// literally or escaped. Its base64 and hex follow every value's rule:
    /// masked whole, and inside longer text from eight bytes. The hex or
    /// base64 of a short credential is a few characters that occur by
    /// chance in numbers and in encoded payloads, such as a screenshot a
    /// program reads, which reach the model intact.
    #[test]
    fn a_short_credentials_encodings_leave_numbers_and_base64_payloads_intact() {
        let registry = Redaction::default();
        // Deliberate nosecret fixtures: hex 7137 and base64 cTc=; hex
        // 616263 (six bytes) and 61626364 (eight).
        registry.register_credential("q7");
        registry.register_credential("abc");
        registry.register_credential("abcd");
        let screenshot = format!("iVBORw0KGgoAAAANSUhEUgAA7137{}cTc=", "A".repeat(1024));
        assert!(STANDARD.decode(&screenshot).is_ok());
        let mut reply = json!({"data":screenshot,"metadata":{"offsetTop":0}});
        registry.scrub_protocol(&mut reply);
        assert_eq!(reply["data"], screenshot);
        let mut output = json!([
            "Order 71370 shipped",
            "width 7137px",
            "x616263y",
            "the code is q7 now",
            "q%37",
            "Xq&#55;Y",
            "x61626364y",
            "xYWJjZA==y",
            "cTc=",
            "7137",
        ]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([
                "Order 71370 shipped",
                "width 7137px",
                "x616263y",
                format!("the code is {MARKER} now"),
                MARKER,
                format!("X{MARKER}Y"),
                format!("x{MARKER}y"),
                format!("x{MARKER}y"),
                MARKER,
                MARKER,
            ])
        );
    }

    #[test]
    fn short_credentials_mask_literal_prose_and_preserve_public_markers() {
        let registry = Redaction::default();
        registry.register_credential("a");
        let mut output = json!([
            "a useful answer",
            "XYZ 123",
            format!("XYZ{MARKER}XYZ"),
            format!("a{MARKER}a")
        ]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([
                format!("{MARKER} useful {MARKER}nswer"),
                "XYZ 123",
                format!("XYZ{MARKER}XYZ"),
                MARKER.repeat(3)
            ])
        );
        let once = output.clone();
        registry.scrub(&mut output);
        assert_eq!(output, once);
    }

    /// A match may start inside an earlier one and reach past it: every
    /// position is examined, and overlapping matches are masked as one
    /// span, so no part of a credential survives another's shorter mask,
    /// spelled literally or escaped. Matches that only touch stay apart.
    #[test]
    fn a_match_starting_inside_an_earlier_match_is_masked_to_its_end() {
        let registry = Redaction::default();
        registry.register_credential("pass");
        registry.register_credential("ssword12");
        registry.register("nosecret-alpha-");
        registry.register("alpha-beta-gamma");
        let mut output = json!([
            "password12",
            "my password12 here",
            "p%61ssword12",
            "the nosecret-alpha-beta-gamma value",
            "passssword12",
            "pass ssword12",
        ]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([
                MARKER,
                format!("my {MARKER} here"),
                MARKER,
                format!("the {MARKER} value"),
                MARKER.repeat(2),
                format!("{MARKER} {MARKER}"),
            ])
        );
        let once = output.clone();
        registry.scrub(&mut output);
        assert_eq!(output, once);
    }

    #[test]
    fn adjacent_public_markers_do_not_expose_their_boundary_as_original_text() {
        let registry = Redaction::default();
        registry.register_credential("][");
        let mut output = json!([MARKER.repeat(3), "X][Y"]);
        registry.scrub(&mut output);
        assert_eq!(output, json!([MARKER.repeat(3), format!("X{MARKER}Y")]));
        let once = output.clone();
        registry.scrub(&mut output);
        assert_eq!(output, once);
    }

    #[test]
    fn an_original_credential_containing_the_public_marker_is_still_matched() {
        let registry = Redaction::default();
        let password = format!("nosecret-before{MARKER}nosecret-after");
        registry.register_credential(&password);
        let mut output = json!([password, format!("X{password}Y"), format!("X{MARKER}Y")]);
        registry.scrub(&mut output);
        assert_eq!(
            output,
            json!([MARKER, format!("X{MARKER}Y"), format!("X{MARKER}Y")])
        );
        let once = output.clone();
        registry.scrub(&mut output);
        assert_eq!(output, once);
    }

    #[test]
    fn native_redaction_cost_receipt_preserves_bounded_ordinary_and_credential_data() {
        let registry = Redaction::default();
        let observed: Vec<_> = (0..64)
            .map(|index| {
                let password = format!("nosecret-cost-{index:03}-café");
                registry.register_credential(&password);
                format!("prefix {password} suffix")
            })
            .collect();
        let ordinary = "Ordinary control data. ".repeat(1500);
        let input = json!({"ordinary":ordinary,"observed":observed});
        let started = std::time::Instant::now();
        for _ in 0..3 {
            let mut output = input.clone();
            registry.scrub(&mut output);
            assert_eq!(output["ordinary"], ordinary);
            assert_eq!(
                output["observed"],
                json!(vec![format!("prefix {MARKER} suffix"); 64])
            );
        }
        println!(
            "redaction_cost_receipt={}",
            json!({"registeredValues":64,"inputBytes":input.to_string().len(),
                "ordinaryBytes":ordinary.len(),"repetitions":3,
                "totalUs":started.elapsed().as_micros()})
        );
    }
}
