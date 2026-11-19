//! Complete field state at the channel's read fence. Identity, current and
//! recorded sensitivity, and value access share one synchronous isolated-
//! world function. A separate physical input can happen later; this proof
//! does not make an earlier value timeless.

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::ceiling::Credential;
use super::target::Recorders;
use crate::native::actions::DaemonState;
use crate::native::cdp::client::CdpClient;

/// Internal host-command source binding, after public argument validation.
pub(crate) const COMMAND_FIELD: &str = "ambitField";
pub(crate) const SELECTED_VALUES: &str = "ambitSelectedValues";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldIdentity {
    pub(crate) target_id: String,
    pub(crate) loader_id: String,
    pub(crate) page_generation: String,
    pub(crate) frame_id: String,
    pub(crate) frame_loader_id: String,
    pub(crate) origin: String,
    pub(crate) backend_node_id: i64,
}

impl FieldIdentity {
    pub(crate) fn valid(&self) -> bool {
        self.backend_node_id > 0
            && [
                &self.target_id,
                &self.loader_id,
                &self.page_generation,
                &self.frame_id,
                &self.frame_loader_id,
                &self.origin,
            ]
            .iter()
            .all(|value| !value.is_empty())
    }
}

// Deliberately no Debug: a private credential expectation must never enter
// diagnostics, including an error while parsing or comparing it.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum FieldExpectation {
    Text {
        value: String,
    },
    Checked {
        state: String,
    },
    Selected {
        values: Vec<String>,
    },
    Credential {
        value: String,
        credential: Credential,
    },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FieldRead {
    pub(crate) field: FieldIdentity,
    pub(crate) expect: FieldExpectation,
}

/// The handles one frame's identity read holds, released together after it.
const IDENTITIES: &str = "agent-browser-channel-identity";

struct IsolatedNode {
    object: String,
    context: i64,
}

async fn release(client: &CdpClient, session: &str, object: &str) {
    let _ = client
        .send_command(
            "Runtime.releaseObject",
            Some(json!({"objectId":object})),
            Some(session),
        )
        .await;
}

/// Native DOM prototype getters avoid page-world overrides and own
/// accessors. The only credential result is a boolean. Values arrive as
/// CDP CallArguments, never interpolated source code.
const READ: &str = r#"function(expected, request) {
    const get = (prototype, name, node) => Object.getOwnPropertyDescriptor(prototype, name).get.call(node);
    const own = get(Node.prototype, 'ownerDocument', this);
    if (own !== document || !get(Node.prototype, 'isConnected', this)) return {status:'unavailable', code:'field_identity_changed'};
    const tag = get(Element.prototype, 'localName', this);
    if (typeof globalThis.__ambitSecret !== 'function') return {status:'unavailable', code:'field_recorder_unavailable'};
    if (request.kind === 'identity') {
        globalThis.__ambitSecret(this);
        return {status:'available', origin:globalThis.origin};
    }
    if (globalThis.origin !== expected.origin) return {status:'unavailable', code:'field_identity_changed'};
    const credential = request.kind === 'credential';
    // Keep C-BS1-1's document URL-origin policy. Effective frame origin is
    // needed for ordinary srcdoc state, not authority to widen credentials.
    if (credential && (request.credential.origin !== expected.origin
        || request.credential.origin !== location.origin)) return {status:'unavailable', code:'field_credential_origin'};
    if (globalThis.__ambitSecret(this, credential) && !credential) return {status:'unavailable', code:'field_sensitive'};
    const attr = (name) => Element.prototype.getAttribute.call(this, name);
    const inputType = tag === 'input' ? get(HTMLInputElement.prototype, 'type', this) : '';
    if (request.kind === 'legacyValue') {
        const value = tag === 'input' ? get(HTMLInputElement.prototype,'value',this)
            : tag === 'textarea' ? get(HTMLTextAreaElement.prototype,'value',this)
            : tag === 'select' ? get(HTMLSelectElement.prototype,'value',this) : '';
        return {status:'available',kind:'text',value,matches:true};
    }
    if (request.kind === 'checked') {
        let state;
        if (tag === 'input' && (inputType === 'checkbox' || inputType === 'radio'))
            state = String(get(HTMLInputElement.prototype, 'checked', this));
        else if (['checkbox','radio','switch','menuitemcheckbox','menuitemradio'].includes(attr('role'))
            && ['true','false','mixed'].includes(attr('aria-checked'))) state = attr('aria-checked');
        else return {status:'unavailable', code:'field_kind_unavailable'};
        return {status:'available', kind:'checked', state, matches:state === request.state};
    }
    if (request.kind === 'selected') {
        if (tag !== 'select') return {status:'unavailable', code:'field_kind_unavailable'};
        const options = get(HTMLSelectElement.prototype, 'options', this);
        const values = [];
        for (let i=0; i<options.length; i++) {
            const option = options.item(i);
            if (get(HTMLOptionElement.prototype, 'selected', option)) values.push(get(HTMLOptionElement.prototype, 'value', option));
        }
        return {status:'available', kind:'selected', values,
            matches:values.length === request.values.length && values.every((value,i) => value === request.values[i])};
    }
    let value;
    if (tag === 'input' && !['checkbox','radio','file','button','submit','reset','image','hidden'].includes(inputType))
        value = get(HTMLInputElement.prototype, 'value', this);
    else if (tag === 'textarea') value = get(HTMLTextAreaElement.prototype, 'value', this);
    else if (get(HTMLElement.prototype, 'isContentEditable', this)) value = get(Node.prototype, 'textContent', this);
    else return {status:'unavailable', code:'field_kind_unavailable'};
    if (credential) return {status:'available', kind:'credential', matches:value === request.value};
    return {status:'available', kind:'text', value, matches:value === request.value};
}"#;

fn find_frame<'a>(tree: &'a Value, id: &str) -> Option<&'a Value> {
    if tree["frame"]["id"] == id {
        return Some(&tree["frame"]);
    }
    tree["childFrames"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|child| find_frame(child, id))
}

fn frames<'a>(tree: &'a Value, into: &mut Vec<&'a Value>) {
    if tree["frame"].is_object() {
        into.push(&tree["frame"]);
    }
    for child in tree["childFrames"].as_array().into_iter().flatten() {
        frames(child, into);
    }
}

async fn frame_tree(client: &CdpClient, session: &str) -> Result<Value, &'static str> {
    client
        .send_command_no_params("Page.getFrameTree", Some(session))
        .await
        .map(|result| result["frameTree"].clone())
        .map_err(|_| "field_document_unavailable")
}

/// No page-world fallback. A backend node resolved in another frame's
/// context still has to pass ownerDocument === document in that context.
async fn isolated_node(
    client: &CdpClient,
    recorders: &Recorders,
    session: &str,
    frame: &str,
    backend_node_id: i64,
) -> Result<IsolatedNode, &'static str> {
    let context = recorders
        .frame_world(client, session, frame)
        .await
        .map_err(|_| "field_world_unavailable")?;
    let resolved = client
        .send_command(
            "DOM.resolveNode",
            Some(
                json!({"backendNodeId":backend_node_id, "executionContextId":context,
                "objectGroup":super::target::WORLD}),
            ),
            Some(session),
        )
        .await
        .map_err(|_| "field_node_unavailable")?;
    resolved["object"]["objectId"]
        .as_str()
        .map(|object| IsolatedNode {
            object: object.to_string(),
            context,
        })
        .ok_or("field_node_unavailable")
}

async fn call(
    client: &CdpClient,
    session: &str,
    node: &IsolatedNode,
    field: &FieldIdentity,
    request: Value,
) -> Result<Value, &'static str> {
    let result = client
        .send_command(
            "Runtime.callFunctionOn",
            Some(json!({"executionContextId":node.context,
                "functionDeclaration":format!("function(node,expected,request){{return ({READ}).call(node,expected,request);}}"),
                "arguments":[{"objectId":node.object},{"value":field},{"value":request}], "returnByValue":true})),
            Some(session),
        )
        .await
        .map_err(|_| "field_read_unavailable")?;
    if result.get("exceptionDetails").is_some() {
        return Err("field_read_unavailable");
    }
    result["result"]
        .get("value")
        .filter(|value| value.is_object())
        .cloned()
        .ok_or("field_read_unavailable")
}

fn session<'a>(state: &'a DaemonState, page: &'a str, frame: &str) -> &'a str {
    state
        .iframe_sessions
        .get(frame)
        .map(String::as_str)
        .unwrap_or(page)
}

/// Discovers ownership from native frame trees and isolated document
/// identity, without reading a field's contents. Callers pass only a
/// backend node and its native session; they never construct FieldIdentity.
pub(crate) async fn identify(
    state: &DaemonState,
    recorders: &Recorders,
    node_session: &str,
    backend_node_id: i64,
) -> Result<FieldIdentity, &'static str> {
    identify_many(state, recorders, &[(node_session, backend_node_id)])
        .await
        .remove(0)
}

/// `identify` for each of `nodes` at once, its cost per frame, not per
/// node: one frame tree per session; then, in each frame of it while nodes
/// remain unplaced, one world, their handles resolved together, one
/// synchronous identity read of them all and one fence for those it placed.
/// A node is placed in the first frame whose isolated document owns it.
pub(crate) async fn identify_many(
    state: &DaemonState,
    recorders: &Recorders,
    nodes: &[(&str, i64)],
) -> Vec<Result<FieldIdentity, &'static str>> {
    let Some(browser) = state.browser.as_ref() else {
        return vec![Err("field_browser_unavailable"); nodes.len()];
    };
    let Ok(page) = browser.active_session_id() else {
        return vec![Err("field_page_unavailable"); nodes.len()];
    };
    let client = &browser.client;
    let top = match frame_tree(client, page).await {
        Ok(top) => top,
        Err(code) => return vec![Err(code); nodes.len()],
    };
    let mut results = vec![Err("field_identity_unavailable"); nodes.len()];
    let mut sessions: Vec<&str> = Vec::new();
    for &(session, _) in nodes {
        if !sessions.contains(&session) {
            sessions.push(session);
        }
    }
    for session in sessions {
        let mut pending: Vec<usize> = (0..nodes.len())
            .filter(|&index| nodes[index].0 == session)
            .collect();
        let tree = if client.page_of(session) != page {
            Err("field_identity_changed")
        } else if session == page {
            Ok(top.clone())
        } else {
            frame_tree(client, session).await
        };
        let tree = match tree {
            Ok(tree) => tree,
            Err(code) => {
                for index in pending {
                    results[index] = Err(code);
                }
                continue;
            }
        };
        let mut owners = Vec::new();
        frames(&tree, &mut owners);
        for frame in owners {
            if pending.is_empty() {
                break;
            }
            let (Some(frame_id), Some(loader_id), Some(frame_loader_id), Some(target_id)) = (
                frame["id"].as_str(),
                top["frame"]["loaderId"].as_str(),
                frame["loaderId"].as_str(),
                client.target_for_session(page),
            ) else {
                continue;
            };
            let Ok(context) = recorders.frame_world(client, session, frame_id).await else {
                continue;
            };
            let resolved = join_all(pending.iter().map(|&index| {
                client.send_command(
                    "DOM.resolveNode",
                    Some(
                        json!({"backendNodeId":nodes[index].1, "executionContextId":context,
                        "objectGroup":IDENTITIES}),
                    ),
                    Some(session),
                )
            }))
            .await;
            let held: Vec<(usize, String)> = pending
                .iter()
                .zip(resolved)
                .filter_map(|(&index, resolved)| {
                    Some((
                        index,
                        resolved.ok()?["object"]["objectId"].as_str()?.to_string(),
                    ))
                })
                .collect();
            if held.is_empty() {
                continue;
            }
            let mut arguments = vec![json!({"value":{"kind":"identity"}})];
            arguments.extend(held.iter().map(|(_, object)| json!({"objectId":object})));
            let read = client
                .send_command(
                    "Runtime.callFunctionOn",
                    Some(json!({"executionContextId":context, "arguments":arguments,
                        "returnByValue":true,
                        "functionDeclaration":format!("function(request,...nodes){{const read={READ};return nodes.map((node)=>read.call(node,null,request));}}")})),
                    Some(session),
                )
                .await;
            let _ = client
                .send_command(
                    "Runtime.releaseObjectGroup",
                    Some(json!({"objectGroup":IDENTITIES})),
                    Some(session),
                )
                .await;
            let read = read
                .ok()
                .filter(|response| response.get("exceptionDetails").is_none())
                .and_then(|response| response["result"]["value"].as_array().cloned())
                .filter(|values| values.len() == held.len())
                .unwrap_or_default();
            let owned = FieldIdentity {
                target_id,
                loader_id: loader_id.to_string(),
                page_generation: client.page_generation(page),
                frame_id: frame_id.to_string(),
                frame_loader_id: frame_loader_id.to_string(),
                origin: String::new(),
                backend_node_id: 0,
            };
            // Frame.securityOrigin uses the sentinel :// for srcdoc. The
            // isolated owning document supplies its effective origin, with
            // no parent-origin inference or page-world accessor.
            let placed: Vec<(usize, Result<FieldIdentity, &'static str>)> = held
                .iter()
                .zip(read)
                .filter(|(_, result)| result["status"] == "available")
                .map(|(&(index, _), result)| {
                    let field = result["origin"].as_str().map(|origin| FieldIdentity {
                        origin: origin.to_string(),
                        backend_node_id: nodes[index].1,
                        ..owned.clone()
                    });
                    (index, field.ok_or("field_origin_unavailable"))
                })
                .collect();
            if placed.is_empty() {
                continue;
            }
            let fenced = fence(state, &owned).await;
            for (index, field) in placed {
                results[index] = fenced.and(field);
                pending.retain(|&other| other != index);
            }
        }
    }
    results
}

/// Checks native loaders/generation before and after the synchronous read.
/// A page transition invalidates the response even when its old object is
/// still reachable through DevTools.
async fn fence(state: &DaemonState, field: &FieldIdentity) -> Result<(), &'static str> {
    let browser = state.browser.as_ref().ok_or("field_browser_unavailable")?;
    let page = browser
        .active_session_id()
        .map_err(|_| "field_page_unavailable")?;
    let top = frame_tree(&browser.client, page).await?;
    if browser.client.target_for_session(page).as_deref() != Some(&field.target_id)
        || browser.client.page_generation(page) != field.page_generation
        || top["frame"]["loaderId"] != field.loader_id
    {
        return Err("field_identity_changed");
    }
    let frame_session = session(state, page, &field.frame_id);
    let tree = if frame_session == page {
        top
    } else {
        frame_tree(&browser.client, frame_session).await?
    };
    let frame = find_frame(&tree, &field.frame_id).ok_or("field_identity_changed")?;
    if frame["loaderId"] != field.frame_loader_id {
        return Err("field_identity_changed");
    }
    Ok(())
}

/// The same source fence for a judged physical target; no value is read.
pub(crate) async fn check_identity(
    state: &DaemonState,
    recorders: &Recorders,
    field: &FieldIdentity,
    backend_node_id: i64,
) -> Result<(), &'static str> {
    if field.backend_node_id != backend_node_id {
        return Err("field_identity_changed");
    }
    fence(state, field).await?;
    let browser = state.browser.as_ref().unwrap();
    let page = browser.active_session_id().unwrap();
    let frame_session = session(state, page, &field.frame_id);
    let node = isolated_node(
        &browser.client,
        recorders,
        frame_session,
        &field.frame_id,
        field.backend_node_id,
    )
    .await?;
    let result = call(
        &browser.client,
        frame_session,
        &node,
        field,
        json!({"kind":"identity"}),
    )
    .await;
    release(&browser.client, frame_session, &node.object).await;
    let result = result?;
    if result["status"] != "available" || result["origin"] != field.origin {
        return Err("field_identity_changed");
    }
    fence(state, field).await
}

/// A host-bound legacy value/selection uses the same owning isolated frame.
/// The optional channel identity is native data, never reconstituted from a ref.
pub(crate) async fn bound_node(
    state: &DaemonState,
    recorders: &Recorders,
    selector: &str,
    expected: Option<&FieldIdentity>,
) -> Result<(FieldIdentity, crate::native::agent_channel::target::Node), &'static str> {
    let browser = state.browser.as_ref().ok_or("field_browser_unavailable")?;
    let page = browser
        .active_session_id()
        .map_err(|_| "field_page_unavailable")?;
    crate::native::element::set_active_frame(state.active_frame.as_ref());
    let (object, node_session) = crate::native::element::resolve_element_object_id(
        &browser.client,
        page,
        &state.ref_map,
        selector,
        &state.iframe_sessions,
    )
    .await
    .map_err(|_| "field_node_unavailable")?;
    let described = browser
        .client
        .send_command(
            "DOM.describeNode",
            Some(json!({"objectId":object})),
            Some(&node_session),
        )
        .await;
    release(&browser.client, &node_session, &object).await;
    let described = described.map_err(|_| "field_node_unavailable")?;
    let backend = described["node"]["backendNodeId"]
        .as_i64()
        .ok_or("field_node_unavailable")?;
    let field = if let Some(expected) = expected {
        check_identity(state, recorders, expected, backend).await?;
        expected.clone()
    } else {
        identify(state, recorders, &node_session, backend).await?
    };
    let frame_session = session(state, page, &field.frame_id);
    let node = isolated_node(
        &browser.client,
        recorders,
        frame_session,
        &field.frame_id,
        backend,
    )
    .await?;
    Ok((
        field,
        crate::native::agent_channel::target::Node {
            backend_node_id: backend,
            session: frame_session.to_string(),
            object: node.object,
        },
    ))
}

pub(crate) async fn legacy_value(
    state: &DaemonState,
    recorders: &Recorders,
    selector: &str,
) -> Result<String, &'static str> {
    let (field, node) = bound_node(state, recorders, selector, None).await?;
    let browser = state.browser.as_ref().unwrap();
    let context = recorders
        .frame_world(&browser.client, &node.session, &field.frame_id)
        .await
        .map_err(|_| "field_world_unavailable");
    let result = match context {
        Ok(context) => {
            call(
                &browser.client,
                &node.session,
                &IsolatedNode {
                    object: node.object.clone(),
                    context,
                },
                &field,
                json!({"kind":"legacyValue"}),
            )
            .await
        }
        Err(code) => Err(code),
    };
    release(&browser.client, &node.session, &node.object).await;
    let result = result?;
    fence(state, &field).await?;
    result["value"].as_str().map(str::to_string).ok_or_else(|| {
        if result["code"] == "field_sensitive" {
            "field_sensitive"
        } else {
            "field_read_unavailable"
        }
    })
}

pub(crate) async fn read(
    state: &DaemonState,
    recorders: &Recorders,
    field: &FieldIdentity,
    expectation: &FieldExpectation,
) -> Value {
    read_many(
        state,
        recorders,
        &[FieldRead {
            field: field.clone(),
            expect: expectation.clone(),
        }],
    )
    .await
    .remove(0)
}

/// One synchronous read per owning document. The request's existing byte
/// limit bounds it; selector resolution's count bound is not a field cap.
/// Different documents are not globally atomic with one another.
pub(crate) async fn read_many(
    state: &DaemonState,
    recorders: &Recorders,
    reads: &[FieldRead],
) -> Vec<Value> {
    let unavailable =
        |field: &FieldIdentity, code| json!({"field":field,"status":"unavailable","code":code});
    let mut results: Vec<Value> = reads
        .iter()
        .map(|read| unavailable(&read.field, "field_read_unavailable"))
        .collect();
    let mut groups = std::collections::BTreeMap::<String, Vec<usize>>::new();
    for (index, read) in reads.iter().enumerate() {
        if matches!(&read.expect,FieldExpectation::Credential {credential,..} if !credential.names_an_exact_origin())
        {
            results[index] = unavailable(&read.field, "field_credential_origin");
            continue;
        }
        let mut document = json!(read.field);
        document.as_object_mut().unwrap().remove("backendNodeId");
        groups.entry(document.to_string()).or_default().push(index);
    }
    for indices in groups.values() {
        let exemplar = &reads[indices[0]].field;
        if let Err(code) = fence(state, exemplar).await {
            for &index in indices {
                results[index] = unavailable(&reads[index].field, code)
            }
            continue;
        }
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let frame_session = session(state, page, &exemplar.frame_id);
        let mut nodes = Vec::new();
        let mut held = Vec::new();
        for &index in indices {
            match isolated_node(
                &browser.client,
                recorders,
                frame_session,
                &exemplar.frame_id,
                reads[index].field.backend_node_id,
            )
            .await
            {
                Ok(node) => {
                    nodes.push(node);
                    held.push(index);
                }
                Err(code) => results[index] = unavailable(&reads[index].field, code),
            }
        }
        let Some(first) = nodes.first() else { continue };
        let mut arguments = vec![
            json!({"value":held.iter().map(|&index|&reads[index].field).collect::<Vec<_>>()}),
            json!({"value":held.iter().map(|&index|&reads[index].expect).collect::<Vec<_>>()}),
        ];
        arguments.extend(nodes.iter().map(|node| json!({"objectId":node.object})));
        let read = browser.client.send_command("Runtime.callFunctionOn",Some(json!({
            "executionContextId":first.context,"arguments":arguments,"returnByValue":true,
            "functionDeclaration":format!("function(fields,requests,...nodes){{const read={READ};const results=[];for(let i=0;i<nodes.length;i++)if(requests[i].kind==='credential')results[i]=read.call(nodes[i],fields[i],requests[i]);for(let i=0;i<nodes.length;i++)if(requests[i].kind!=='credential')results[i]=read.call(nodes[i],fields[i],requests[i]);return results;}}"),
        })),Some(frame_session)).await;
        // Handles belong to this read, never to the observation or a target.
        for node in &nodes {
            let _ = browser
                .client
                .send_command(
                    "Runtime.releaseObject",
                    Some(json!({"objectId":node.object})),
                    Some(frame_session),
                )
                .await;
        }
        let after = fence(state, exemplar).await;
        for (position, &index) in held.iter().enumerate() {
            results[index] = if let Err(code) = after {
                unavailable(&reads[index].field, code)
            } else {
                read.as_ref()
                    .ok()
                    .filter(|response| response.get("exceptionDetails").is_none())
                    .and_then(|response| response["result"]["value"].as_array())
                    .filter(|values| values.len() == held.len())
                    .and_then(|values| values[position].as_object())
                    .map(|value| {
                        let mut value = Value::Object(value.clone());
                        value["field"] = json!(reads[index].field);
                        value
                    })
                    .unwrap_or_else(|| unavailable(&reads[index].field, "field_read_unavailable"))
            };
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::actions::{
        close_current_browser, execute_command, execute_command_past_table,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // All values in this module are deliberate nosecret fixtures. No real
    // account, browser profile, provider or credential is used.
    struct Site {
        origin: String,
        task: tokio::task::JoinHandle<()>,
    }

    impl Site {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut request = [0; 4096];
                        let _ = socket.read(&mut request).await;
                        let html = "<!doctype html><title>nosecret field proof</title>\
                            <input id=plain><input id=check type=checkbox><input id=opaque type=password>\
                            <textarea id=payment autocomplete=cc-number>nosecret</textarea>\
                            <select id=privateSelect autocomplete=cc-type><option>nosecret</option></select>\
                            <select id=choice><option value=m>First label</option><option value=l>m</option></select>\
                            <iframe id=child srcdoc='<input id=inside>'></iframe>\
                            <script>if(location.pathname==='/cross')Object.defineProperty(HTMLInputElement.prototype,'value',{get(){return 'nosecret-page-override'}})</script>";
                        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", html.len(), html);
                        let _ = socket.write_all(response.as_bytes()).await;
                    });
                }
            });
            Self { origin, task }
        }
    }

    impl Drop for Site {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn evaluate(state: &DaemonState, expression: &str) {
        let browser = state.browser.as_ref().unwrap();
        let result = browser
            .client
            .send_command(
                "Runtime.evaluate",
                Some(json!({
                    "expression":expression, "returnByValue":true, "awaitPromise":true,
                })),
                Some(browser.active_session_id().unwrap()),
            )
            .await
            .unwrap();
        assert!(
            result.get("exceptionDetails").is_none(),
            "Fixture mutation failed"
        );
    }

    async fn field(state: &DaemonState, recorders: &Recorders, selector: &str) -> FieldIdentity {
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let (object, session) = crate::native::element::resolve_element_object_id(
            &browser.client,
            page,
            &state.ref_map,
            selector,
            &state.iframe_sessions,
        )
        .await
        .unwrap();
        let described = browser
            .client
            .send_command(
                "DOM.describeNode",
                Some(json!({"objectId":object})),
                Some(&session),
            )
            .await
            .unwrap();
        identify(
            state,
            recorders,
            &session,
            described["node"]["backendNodeId"].as_i64().unwrap(),
        )
        .await
        .unwrap()
    }

    fn text(value: &str) -> FieldExpectation {
        FieldExpectation::Text {
            value: value.into(),
        }
    }

    #[tokio::test]
    #[ignore = "requires tool-owned sandboxed Chrome in the qualified workspace image"]
    async fn e2e_shadow_field_sensitivity_mutations_stay_private() {
        let site = Site::start().await;
        let profile = tempfile::TempDir::new().unwrap();
        let mut state = DaemonState::new();
        let launched = execute_command_past_table(
            &json!({"action":"launch", "headless":true,
                "profile":profile.path().join("chrome").to_string_lossy()}),
            &mut state,
        )
        .await;
        assert_eq!(launched["success"], true);
        let navigated =
            execute_command(&json!({"action":"navigate", "url":site.origin}), &mut state).await;
        assert_eq!(navigated["success"], true);
        let recorders = Recorders::default();
        let _plain = field(&state, &recorders, "#plain").await;
        for (mode, attribute, sensitive, ordinary) in [
            ("open", "type", "password", "text"),
            ("closed", "type", "password", "text"),
            ("open", "autocomplete", "one-time-code", "off"),
            ("closed", "autocomplete", "one-time-code", "off"),
        ] {
            evaluate(&state, &format!("{{const host=document.createElement('div');document.body.append(host);const root=host.attachShadow({{mode:'{mode}'}});const input=document.createElement('input');root.append(input);globalThis.__nosecretShadowNode=input}}" )).await;
            let browser = state.browser.as_ref().unwrap();
            let page = browser.active_session_id().unwrap();
            let resolved = browser
                .client
                .send_command(
                    "Runtime.evaluate",
                    Some(json!({
                        "expression":"globalThis.__nosecretShadowNode", "returnByValue":false,
                    })),
                    Some(page),
                )
                .await
                .unwrap();
            let described = browser
                .client
                .send_command(
                    "DOM.describeNode",
                    Some(json!({
                        "objectId":resolved["result"]["objectId"],
                    })),
                    Some(page),
                )
                .await
                .unwrap();
            let identity = identify(
                &state,
                &recorders,
                page,
                described["node"]["backendNodeId"].as_i64().unwrap(),
            )
            .await
            .unwrap();
            let node = isolated_node(
                &browser.client,
                &recorders,
                page,
                &identity.frame_id,
                identity.backend_node_id,
            )
            .await
            .unwrap();
            let response = browser.client.send_command("Runtime.callFunctionOn",Some(json!({
                "objectId":node.object,
                "functionDeclaration":format!("function(expected,request){{Element.prototype.setAttribute.call(this,'{attribute}','{sensitive}');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(this,request.value);Element.prototype.setAttribute.call(this,'{attribute}','{ordinary}');return ({READ}).call(this,expected,request)}}"),
                "arguments":[{"value":identity},{"value":{"kind":"text","value":"nosecret-shadow-private"}}],
                "returnByValue":true,
            })),Some(page)).await.unwrap();
            let result = &response["result"]["value"];
            assert!(response.get("exceptionDetails").is_none());
            eprintln!(
                "D205_SHADOW_FIELD_PROOF {}",
                json!({"mode":mode,"attribute":attribute,"status":result["status"],"kind":result["kind"],
                    "hasRawValue":result.get("value").is_some(),
                    "matchesPrivateFixture":result["value"] == "nosecret-shadow-private"})
            );
            assert_eq!(
                result["code"], "field_sensitive",
                "A {mode} shadow-root {attribute} mutation escaped sensitivity custody"
            );
            assert!(result.get("value").is_none());
            // A fresh ordinary field in that same root remains readable,
            // while the replaced private node cannot supply current proof.
            let ordinary_value = format!(
                "{}nosecret-shadow-end",
                "x".repeat(2049 - "nosecret-shadow-end".len())
            );
            let replacement = browser.client.send_command("Runtime.callFunctionOn",Some(json!({
                "objectId":node.object,
                "functionDeclaration":"function(value){const input=Document.prototype.createElement.call(document,'input');Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,value);Element.prototype.replaceWith.call(this,input);return input}",
                "arguments":[{"value":ordinary_value}],"returnByValue":false,
            })),Some(page)).await.unwrap();
            assert!(replacement.get("exceptionDetails").is_none());
            let described = browser
                .client
                .send_command(
                    "DOM.describeNode",
                    Some(json!({
                        "objectId":replacement["result"]["objectId"],
                    })),
                    Some(page),
                )
                .await
                .unwrap();
            let ordinary_field = identify(
                &state,
                &recorders,
                page,
                described["node"]["backendNodeId"].as_i64().unwrap(),
            )
            .await
            .unwrap();
            let ordinary_read =
                read(&state, &recorders, &ordinary_field, &text(&ordinary_value)).await;
            assert_eq!(ordinary_read["matches"], true);
            assert_eq!(ordinary_read["value"], ordinary_value);
            assert_eq!(
                read(&state, &recorders, &identity, &text("nosecret")).await["status"],
                "unavailable"
            );
            release(
                &browser.client,
                page,
                replacement["result"]["objectId"].as_str().unwrap(),
            )
            .await;
            release(&browser.client, page, &node.object).await;
        }
        close_current_browser(&mut state, crate::native::stream::ClosedReason::Closed).await;
    }

    #[tokio::test]
    #[ignore = "requires tool-owned sandboxed Chrome in the qualified workspace image"]
    async fn e2e_atomic_field_state_native_identity_values_and_secret_absence() {
        let site = Site::start().await;
        let other = Site::start().await;
        let profile = tempfile::TempDir::new().unwrap();
        let mut state = DaemonState::new();
        let launched = execute_command_past_table(
            &json!({"action":"launch", "headless":true,
            "profile":profile.path().join("chrome").to_string_lossy()}),
            &mut state,
        )
        .await;
        assert!(
            launched["success"] == true,
            "Tool-owned Chrome did not launch"
        );
        let navigated =
            execute_command(&json!({"action":"navigate", "url":site.origin}), &mut state).await;
        assert!(navigated["success"] == true, "Fixture navigation failed");
        let recorders = Recorders::default();
        let plain = field(&state, &recorders, "#plain").await;
        let mut receipts = Vec::new();
        for selector in ["#payment", "#privateSelect"] {
            let sensitive = field(&state, &recorders, selector).await;
            let result = read(&state, &recorders, &sensitive, &text("nosecret")).await;
            assert_eq!(result["code"], "field_sensitive");
            assert!(result.get("value").is_none());
        }
        evaluate(&state, "for(let i=0;i<40;i++)document.body.insertAdjacentHTML('beforeend',`<input id=batch${i} value=nosecret-field-${i}>`)").await;
        let mut batch = Vec::new();
        for index in 0..40 {
            batch.push(FieldRead {
                field: field(&state, &recorders, &format!("#batch{index}")).await,
                expect: text(&format!("nosecret-field-{index}")),
            });
        }
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let context = recorders
            .frame_world(&browser.client, page, &plain.frame_id)
            .await
            .unwrap();
        // A microtask queued by the first field read clears the last field.
        // Forty separate async reads would observe the clear partway through;
        // one synchronous document read observes every field before it.
        browser.client.send_command("Runtime.evaluate",Some(json!({"contextId":context,
            "expression":"globalThis.__nosecretOriginalSecret=globalThis.__ambitSecret;{let queued=false;const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;globalThis.__ambitSecret=(el,mark)=>{if(!queued){queued=true;queueMicrotask(()=>set.call(document.querySelector('#batch39'),'nosecret-cleared'));}return globalThis.__nosecretOriginalSecret(el,mark)}}",
            "returnByValue":true})),Some(page)).await.unwrap();
        let observed = read_many(&state, &recorders, &batch).await;
        assert_eq!(observed.len(), 40);
        assert!(
            observed.iter().all(|value| value["matches"] == true),
            "Fields of one document were read across asynchronous tasks"
        );
        let fresh = read_many(&state, &recorders, &batch).await;
        assert_eq!(
            fresh[39]["matches"], false,
            "A fresh batch reused the old match"
        );
        assert_eq!(fresh[39]["value"], "nosecret-cleared");
        let browser = state.browser.as_ref().unwrap();
        browser.client.send_command("Runtime.evaluate",Some(json!({"contextId":context,
            "expression":"globalThis.__ambitSecret=globalThis.__nosecretOriginalSecret;delete globalThis.__nosecretOriginalSecret",
            "returnByValue":true})),Some(browser.active_session_id().unwrap())).await.unwrap();
        for length in [199, 200, 201, 2049] {
            let value = format!("{}nosecret-end", "x".repeat(length - "nosecret-end".len()));
            evaluate(
                &state,
                &format!(
                    "document.querySelector('#plain').value={}",
                    serde_json::to_string(&value).unwrap()
                ),
            )
            .await;
            let result = read(&state, &recorders, &plain, &text(&value)).await;
            assert_eq!(result["value"].as_str(), Some(value.as_str()));
            assert_eq!(result["matches"], true);
            assert_eq!(
                legacy_value(&state, &recorders, "#plain").await.unwrap(),
                value
            );
            let changed = format!("{}different", &value[..value.len() - 3]);
            assert_eq!(
                read(&state, &recorders, &plain, &text(&changed)).await["matches"],
                false
            );
            receipts.push(result);
        }
        evaluate(&state, "document.querySelector('#plain').value=''").await;
        let cleared_plain = read(&state, &recorders, &plain, &text("nosecret-prior-value")).await;
        assert_eq!(cleared_plain["value"], "");
        assert_eq!(cleared_plain["matches"], false);
        evaluate(&state, "globalThis.origin='https://nosecret-fake.example';Object.defineProperty(HTMLInputElement.prototype,'value',{get(){return 'page-override'},set(){throw Error('override')}});Object.defineProperty(document.querySelector('#plain'),'value',{get(){return 'own-override'}})").await;
        let result = read(&state, &recorders, &plain, &text("own-override")).await;
        assert_eq!(
            result["matches"], false,
            "A page accessor substituted for native state"
        );
        assert!(result["value"] != "page-override" && result["value"] != "own-override");
        assert_eq!(
            legacy_value(&state, &recorders, "#plain").await.unwrap(),
            ""
        );

        let check = field(&state, &recorders, "#check").await;
        assert_eq!(
            read(
                &state,
                &recorders,
                &check,
                &FieldExpectation::Checked {
                    state: "false".into()
                }
            )
            .await["matches"],
            true
        );
        evaluate(&state, "document.querySelector('#check').checked=true").await;
        assert_eq!(
            read(
                &state,
                &recorders,
                &check,
                &FieldExpectation::Checked {
                    state: "true".into()
                }
            )
            .await["matches"],
            true
        );

        let select = field(&state, &recorders, "#choice").await;
        let intended = FieldExpectation::Selected {
            values: vec!["m".into()],
        };
        assert_eq!(
            read(&state, &recorders, &select, &intended).await["matches"],
            true
        );
        evaluate(&state, "document.querySelector('#choice').selectedIndex=1").await;
        let selected = read(&state, &recorders, &select, &intended).await;
        assert_eq!(selected["values"], json!(["l"]));
        assert_eq!(
            selected["matches"], false,
            "An option label impersonated the raw selected value"
        );
        receipts.push(selected);
        // The native resolver keeps its established last label/value match
        // policy, while its receipt remembers the raw value before handlers.
        evaluate(&state,"Object.defineProperty(HTMLSelectElement.prototype,'options',{get(){throw Error('page override')}});document.querySelector('#choice').addEventListener('change',()=>{document.querySelector('#choice').selectedIndex=0})").await;
        let changed = execute_command(
            &json!({"action":"select","selector":"#choice","values":["m"],COMMAND_FIELD:select}),
            &mut state,
        )
        .await;
        assert_eq!(changed["success"], true, "{changed}");
        assert_eq!(changed["data"][SELECTED_VALUES], json!(["l"]));
        assert_eq!(
            read(
                &state,
                &recorders,
                &select,
                &FieldExpectation::Selected {
                    values: vec!["l".into()]
                }
            )
            .await["matches"],
            false
        );

        // Queue both changes in the same synchronous function as the read,
        // before MutationObserver delivery can run.
        for (attribute, sensitive) in [("type", "password"), ("autocomplete", "one-time-code")] {
            evaluate(
                &state,
                "document.body.insertAdjacentHTML('beforeend','<input id=pending>')",
            )
            .await;
            let pending = field(&state, &recorders, "#pending").await;
            let browser = state.browser.as_ref().unwrap();
            let page = browser.active_session_id().unwrap();
            let object = isolated_node(
                &browser.client,
                &recorders,
                page,
                &pending.frame_id,
                pending.backend_node_id,
            )
            .await
            .unwrap();
            let function = format!("function(expected,request){{Element.prototype.setAttribute.call(this,'{attribute}','{sensitive}');Element.prototype.setAttribute.call(this,'{attribute}','text');return ({READ}).call(this,expected,request);}}");
            let response = browser.client.send_command("Runtime.callFunctionOn", Some(json!({
                "objectId":object.object, "functionDeclaration":function,
                "arguments":[{"value":pending},{"value":{"kind":"text","value":"nosecret"}}], "returnByValue":true,
            })), Some(page)).await.unwrap();
            let result = &response["result"]["value"];
            assert_eq!(
                result["code"], "field_sensitive",
                "A pending sensitivity record was lost"
            );
            assert!(result.get("value").is_none());
            evaluate(&state, "document.querySelector('#pending').remove()").await;
        }

        let opaque = field(&state, &recorders, "#opaque").await;
        let credential = "nosecret-private-fixture-9e26<&%";
        // Test writes use CDP arguments as the production read does.
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let object = isolated_node(
            &browser.client,
            &recorders,
            page,
            &opaque.frame_id,
            opaque.backend_node_id,
        )
        .await
        .unwrap();
        browser.client.send_command("Runtime.callFunctionOn", Some(json!({"objectId":object.object,
            "functionDeclaration":"function(value){Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(this,value)}",
            "arguments":[{"value":credential}], "returnByValue":true})), Some(page)).await.unwrap();
        let expected = FieldExpectation::Credential {
            value: credential.into(),
            credential: Credential {
                origin: site.origin.clone(),
            },
        };
        let matched = read(&state, &recorders, &opaque, &expected).await;
        assert_eq!(matched["matches"], true);
        assert!(matched.get("value").is_none() && matched.get("length").is_none());
        evaluate(&state, "document.querySelector('#opaque').type='text';document.querySelector('#opaque').setAttribute('autocomplete','off')").await;
        assert_eq!(
            read(&state, &recorders, &opaque, &text(credential)).await["code"],
            "field_sensitive"
        );
        assert_eq!(
            legacy_value(&state, &recorders, "#opaque")
                .await
                .unwrap_err(),
            "field_sensitive"
        );
        let browser = state.browser.as_ref().unwrap();
        browser.client.send_command("Runtime.callFunctionOn", Some(json!({"objectId":object.object,
            "functionDeclaration":"function(){Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(this,'')}", "returnByValue":true})), Some(browser.active_session_id().unwrap())).await.unwrap();
        let cleared = read(&state, &recorders, &opaque, &expected).await;
        assert_eq!(cleared["matches"], false);
        receipts.extend([matched, cleared]);

        let mut wrong = opaque.clone();
        wrong.origin = other.origin.clone();
        assert_eq!(
            read(&state, &recorders, &wrong, &expected).await["status"],
            "unavailable"
        );
        wrong = opaque.clone();
        wrong.loader_id.push_str("-wrong");
        assert_eq!(
            read(&state, &recorders, &wrong, &expected).await["status"],
            "unavailable"
        );
        wrong = opaque.clone();
        wrong.frame_id.push_str("-wrong");
        assert_eq!(
            read(&state, &recorders, &wrong, &expected).await["status"],
            "unavailable"
        );

        evaluate(&state, "new Promise(resolve=>{const f=document.querySelector('#child');if(f.contentDocument.querySelector('#inside'))resolve();else f.onload=resolve;})").await;
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let tree = frame_tree(&browser.client, page).await.unwrap();
        let child_id = tree["childFrames"][0]["frame"]["id"].as_str().unwrap();
        let context = recorders
            .frame_world(&browser.client, page, child_id)
            .await
            .unwrap();
        let inner = browser
            .client
            .send_command(
                "Runtime.evaluate",
                Some(
                    json!({"expression":"document.querySelector('#inside')", "contextId":context}),
                ),
                Some(page),
            )
            .await
            .unwrap();
        let described = browser
            .client
            .send_command(
                "DOM.describeNode",
                Some(json!({"objectId":inner["result"]["objectId"]})),
                Some(page),
            )
            .await
            .unwrap();
        let metadata = browser.client.send_command("Runtime.callFunctionOn",Some(json!({
            "objectId":inner["result"]["objectId"],
            "functionDeclaration":"function(){return {owns:this.ownerDocument===document,connected:this.isConnected,urlOrigin:location.origin,effectiveOrigin:globalThis.origin,recorder:typeof globalThis.__ambitSecret}}",
            "returnByValue":true,
        })),Some(page)).await.unwrap();
        println!(
            "D205_CHILD_REALM {}",
            json!({"frame":tree["childFrames"][0]["frame"],"realm":metadata["result"]["value"]})
        );
        let child = identify(
            &state,
            &recorders,
            page,
            described["node"]["backendNodeId"].as_i64().unwrap(),
        )
        .await
        .unwrap();
        assert_ne!(child.frame_id, plain.frame_id);
        assert_eq!(
            read(&state, &recorders, &child, &text("")).await["matches"],
            true
        );
        wrong = child.clone();
        wrong.frame_id = plain.frame_id.clone();
        wrong.frame_loader_id = plain.frame_loader_id.clone();
        assert_eq!(
            read(&state, &recorders, &wrong, &text("")).await["status"],
            "unavailable",
            "A parent-world wrapper authorized a child-frame field"
        );

        // The daemon must consume attachments while a child loads; waiting
        // for onload before its normal event drain can strand a new OOPIF
        // paused at startup. React to CDP events, without fixed delays.
        let client = state.browser.as_ref().unwrap().client.clone();
        let page_session = state
            .browser
            .as_ref()
            .unwrap()
            .active_session_id()
            .unwrap()
            .to_string();
        let mut events = client.subscribe();
        let navigation = client.send_command("Runtime.evaluate", Some(json!({
            "expression":format!("new Promise(resolve=>{{const f=document.querySelector('#child');f.onload=()=>resolve(true);f.removeAttribute('srcdoc');f.src={};}})",serde_json::to_string(&format!("{}/cross",other.origin)).unwrap()),
            "awaitPromise":true,"returnByValue":true,
        })),Some(&page_session));
        tokio::pin!(navigation);
        loop {
            tokio::select! {
                result = &mut navigation => { assert!(result.unwrap().get("exceptionDetails").is_none()); break; }
                event = events.recv() => { if event.is_ok() { state.drain_cdp_events_background().await.unwrap(); } }
            }
        }
        state.drain_cdp_events_background().await.unwrap();
        let browser = state.browser.as_ref().unwrap();
        let page = browser.active_session_id().unwrap();
        let tree = frame_tree(&browser.client, page).await.unwrap();
        let frame_id = tree["childFrames"][0]["frame"]["id"].as_str().unwrap();
        let frame_session = session(&state, page, frame_id);
        let context = recorders
            .frame_world(&browser.client, frame_session, frame_id)
            .await
            .unwrap();
        let inner = browser
            .client
            .send_command(
                "Runtime.evaluate",
                Some(json!({"expression":"document.querySelector('#plain')", "contextId":context})),
                Some(frame_session),
            )
            .await
            .unwrap();
        let described = browser
            .client
            .send_command(
                "DOM.describeNode",
                Some(json!({"objectId":inner["result"]["objectId"]})),
                Some(frame_session),
            )
            .await
            .unwrap();
        let cross = identify(
            &state,
            &recorders,
            frame_session,
            described["node"]["backendNodeId"].as_i64().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(cross.origin, other.origin);
        let cross_read = read(&state, &recorders, &cross, &text("")).await;
        assert_eq!(
            cross_read["matches"], true,
            "A cross-origin field used the page's accessor or was lost"
        );
        assert_eq!(cross_read["value"], "");
        assert_eq!(
            read(&state, &recorders, &child, &text("")).await["status"],
            "unavailable"
        );
        let denied_credential = FieldExpectation::Credential {
            value: credential.into(),
            credential: Credential {
                origin: site.origin.clone(),
            },
        };
        let refused = read(&state, &recorders, &cross, &denied_credential).await;
        assert_eq!(refused["code"], "field_credential_origin");
        assert!(refused.get("value").is_none());

        // Re-render and cross-document navigation both invalidate old fields.
        evaluate(
            &state,
            "document.querySelector('#opaque').outerHTML='<input id=opaque type=password>'",
        )
        .await;
        assert_eq!(
            read(&state, &recorders, &opaque, &expected).await["status"],
            "unavailable"
        );
        let navigated = execute_command(
            &json!({"action":"navigate", "url":other.origin}),
            &mut state,
        )
        .await;
        assert!(navigated["success"] == true);
        assert_eq!(
            read(&state, &recorders, &child, &text("")).await["status"],
            "unavailable"
        );
        let serialized = serde_json::to_string(&receipts).unwrap();
        assert!(
            !serialized.contains(credential),
            "A native proof exposed the opaque fixture"
        );
        println!(
            "D205_ATOMIC_FIELD_PROOF {}",
            json!({"ordinaryLengths":[199,200,201,2049],
            "changedSuffixRefused":true,"nativeGetters":true,"pendingTypeAndAutocompleteLatched":true,
            "selectRawValue":true,"opaqueMatchThenClear":true,"noOpaqueValue":true,
            "sameOriginChildFrame":true,"crossOriginChildNativeGetter":true,
            "sameNodeClear":true,"sameDocumentBatchFields":40,"freshBatchNotStale":true,
            "wrongDocumentFrameOriginRefused":true,"rerenderRefused":true})
        );
        close_current_browser(&mut state, crate::native::stream::ClosedReason::Closed).await;
    }
}
