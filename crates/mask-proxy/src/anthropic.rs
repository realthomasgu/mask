// the Messages API, both directions

use std::collections::HashMap;
use std::sync::Arc;

use mask_core::{Level, RequestMap, Tail, encode};
use serde_json::{Map, Value, json};

use crate::sse::{Event, Sse};
use crate::walk::{At, Shield, Stop, Walk, echo_key};

// top level fields that go out as they are
const UNTOUCHED: [&str; 12] = [
    "model",
    "metadata",
    "max_tokens",
    "thinking",
    "output_config",
    "stream",
    "tool_choice",
    "temperature",
    "top_p",
    "top_k",
    "service_tier",
    "betas",
];
const WALKED: [&str; 3] = ["system", "tools", "messages"];

/// Claude Code puts a billing line in the first system block. The API
/// wants it back unchanged.
fn attribution(text: &str) -> bool {
    text.len() <= 300
        && text.starts_with("x-anthropic-billing-header: ")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .;:=_-".contains(&b))
}

pub(crate) fn request(w: &mut Walk, body: &mut Value) -> Result<(), Stop> {
    let Value::Object(top) = body else {
        return Err(Stop::Json);
    };
    // fixed order, so the same history gets the same fakes on each turn
    if let Some(v) = top.get_mut("system") {
        let n = w.at.key("system");
        system(w, v)?;
        w.at.back(n);
    }
    if let Some(Value::Array(tools)) = top.get_mut("tools") {
        let n = w.at.key("tools");
        for (i, t) in tools.iter_mut().enumerate() {
            let n = w.at.idx(i);
            tool(w, t)?;
            w.at.back(n);
        }
        w.at.back(n);
    }
    if let Some(Value::Array(msgs)) = top.get_mut("messages") {
        let n = w.at.key("messages");
        for (i, m) in msgs.iter_mut().enumerate() {
            let n = w.at.idx(i);
            message(w, m)?;
            w.at.back(n);
        }
        w.at.back(n);
    }
    for (k, v) in top.iter_mut() {
        if WALKED.contains(&k.as_str()) || UNTOUCHED.contains(&k.as_str()) {
            continue;
        }
        let n = w.at.key(k);
        w.lean(v, Level::Lean)?;
        w.at.back(n);
    }
    Ok(())
}

fn system(w: &mut Walk, v: &mut Value) -> Result<(), Stop> {
    match v {
        Value::String(s) => w.text(s, Level::Std),
        Value::Array(blocks) => {
            for (i, b) in blocks.iter_mut().enumerate() {
                let n = w.at.idx(i);
                if b.get("type").and_then(Value::as_str) == Some("text") {
                    if let Some(Value::String(s)) = b.get_mut("text")
                        && !(i == 0 && attribution(s))
                    {
                        let n = w.at.key("text");
                        w.text(s, Level::Std)?;
                        w.at.back(n);
                    }
                } else {
                    w.lean(b, Level::Lean)?;
                }
                w.at.back(n);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn tool(w: &mut Walk, t: &mut Value) -> Result<(), Stop> {
    let Value::Object(fields) = t else {
        return Ok(());
    };
    for (k, v) in fields.iter_mut() {
        let n = w.at.key(k);
        match k.as_str() {
            "name" | "type" | "cache_control" => {}
            "description" => w.leaves(v, Level::Std)?,
            "input_schema" => schema(w, v)?,
            _ => w.lean(v, Level::Lean)?,
        }
        w.at.back(n);
    }
    Ok(())
}

// prose, enums and defaults of a JSON schema. Property names are keys and
// `required` repeats them, so both stay.
fn schema(w: &mut Walk, v: &mut Value) -> Result<(), Stop> {
    let Value::Object(fields) = v else {
        return Ok(());
    };
    for (k, v) in fields.iter_mut() {
        let n = w.at.key(k);
        match k.as_str() {
            "description" | "title" | "enum" | "default" | "const" | "examples" => {
                w.leaves(v, Level::Std)?
            }
            "properties" | "patternProperties" | "$defs" | "definitions" | "dependentSchemas" => {
                if let Value::Object(named) = v {
                    for (name, sub) in named.iter_mut() {
                        let n = w.at.key(name);
                        schema(w, sub)?;
                        w.at.back(n);
                    }
                }
            }
            "anyOf" | "oneOf" | "allOf" | "prefixItems" => {
                if let Value::Array(subs) = v {
                    for (i, sub) in subs.iter_mut().enumerate() {
                        let n = w.at.idx(i);
                        schema(w, sub)?;
                        w.at.back(n);
                    }
                }
            }
            "items"
            | "additionalProperties"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contains"
            | "propertyNames"
            | "unevaluatedItems"
            | "unevaluatedProperties" => schema(w, v)?,
            _ => {}
        }
        w.at.back(n);
    }
    Ok(())
}

fn message(w: &mut Walk, m: &mut Value) -> Result<(), Stop> {
    let Value::Object(fields) = m else {
        return Ok(());
    };
    let role = fields
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("user")
        .to_owned();
    for (k, v) in fields.iter_mut() {
        let n = w.at.key(k);
        match k.as_str() {
            "role" | "output_config" => {}
            "content" => content(w, v, &role)?,
            _ => w.lean(v, Level::Lean)?,
        }
        w.at.back(n);
    }
    Ok(())
}

fn prose(w: &mut Walk, s: &mut String, role: &str) -> Result<(), Stop> {
    match role {
        "assistant" => {
            let key = w.echo_key(&[b"text", s.as_bytes()]);
            w.echo(s, key)
        }
        "system" => w.text(s, Level::Std),
        _ => w.text(s, Level::Full),
    }
}

fn content(w: &mut Walk, v: &mut Value, role: &str) -> Result<(), Stop> {
    match v {
        Value::String(s) => prose(w, s, role),
        Value::Array(blocks) => {
            for (i, b) in blocks.iter_mut().enumerate() {
                let n = w.at.idx(i);
                block(w, b, role)?;
                w.at.back(n);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn block(w: &mut Walk, b: &mut Value, role: &str) -> Result<(), Stop> {
    let Value::Object(fields) = b else {
        return Ok(());
    };
    let kind = fields
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match kind.as_str() {
        "text" => {
            if let Some(Value::String(s)) = fields.get_mut("text") {
                let n = w.at.key("text");
                prose(w, s, role)?;
                w.at.back(n);
            }
        }
        "tool_use" => {
            let id = fields
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(input) = fields.get_mut("input") {
                let n = w.at.key("input");
                let mut rel = At::default();
                tool_input(w, input, &id, &mut rel)?;
                w.at.back(n);
            }
        }
        "tool_result" => {
            if let Some(v) = fields.get_mut("content") {
                let n = w.at.key("content");
                content(w, v, "user")?;
                w.at.back(n);
            }
        }
        // signed by the provider, cannot change
        "thinking" | "redacted_thinking" => {}
        "image" | "document" => attachment(w, fields)?,
        // blocks the provider made itself come back as they went
        _ if role == "assistant" => {}
        _ => w.lean(b, Level::Lean)?,
    }
    Ok(())
}

fn tool_input(w: &mut Walk, v: &mut Value, id: &str, rel: &mut At) -> Result<(), Stop> {
    match v {
        Value::String(s) => {
            let key = w.echo_key(&[
                b"tool",
                id.as_bytes(),
                rel.as_str().as_bytes(),
                s.as_bytes(),
            ]);
            w.echo(s, key)?;
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                let (n, r) = (w.at.idx(i), rel.idx(i));
                tool_input(w, item, id, rel)?;
                w.at.back(n);
                rel.back(r);
            }
        }
        Value::Object(fields) => {
            for (k, item) in fields.iter_mut() {
                let (n, r) = (w.at.key(k), rel.key(k));
                tool_input(w, item, id, rel)?;
                w.at.back(n);
                rel.back(r);
            }
        }
        _ => {}
    }
    Ok(())
}

fn attachment(w: &mut Walk, fields: &mut Map<String, Value>) -> Result<(), Stop> {
    for k in ["title", "context"] {
        if let Some(Value::String(s)) = fields.get_mut(k) {
            let n = w.at.key(k);
            w.text(s, Level::Full)?;
            w.at.back(n);
        }
    }
    let Some(Value::Object(source)) = fields.get_mut("source") else {
        return w.attachment();
    };
    let n = w.at.key("source");
    let kind = source
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match kind.as_str() {
        "text" => {
            if let Some(Value::String(s)) = source.get_mut("data") {
                let n = w.at.key("data");
                w.text(s, Level::Full)?;
                w.at.back(n);
            }
        }
        "content" => {
            if let Some(v) = source.get_mut("content") {
                let n = w.at.key("content");
                content(w, v, "user")?;
                w.at.back(n);
            }
        }
        _ => w.attachment()?,
    }
    w.at.back(n);
    Ok(())
}

// rehydrates the string leaves of a tool call and pins each one
fn tool_leaves(shield: &Shield, map: &RequestMap, v: &mut Value, id: &str, rel: &mut At) -> bool {
    match v {
        Value::String(s) => {
            let (real, swaps) = map.rehydrate_logged(s);
            let key = echo_key(
                &shield.masker,
                &[
                    b"tool",
                    id.as_bytes(),
                    rel.as_str().as_bytes(),
                    real.as_bytes(),
                ],
            );
            shield.pins.put(key, encode(&swaps));
            *s = real;
            !swaps.is_empty()
        }
        Value::Array(items) => {
            let mut changed = false;
            for (i, item) in items.iter_mut().enumerate() {
                let r = rel.idx(i);
                changed |= tool_leaves(shield, map, item, id, rel);
                rel.back(r);
            }
            changed
        }
        Value::Object(fields) => {
            let mut changed = false;
            for (k, item) in fields.iter_mut() {
                let r = rel.key(k);
                changed |= tool_leaves(shield, map, item, id, rel);
                rel.back(r);
            }
            changed
        }
        _ => false,
    }
}

fn pin_text(shield: &Shield, map: &RequestMap, real: &str, tail: &Tail) {
    if real.is_empty() {
        return;
    }
    let key = echo_key(&shield.masker, &[b"text", real.as_bytes()]);
    shield.pins.put(key, encode(&tail.swaps(map)));
}

/// A reply that came in one piece. None if nothing in it changed.
pub(crate) fn reply_json(shield: &Shield, map: &RequestMap, body: &[u8]) -> Option<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(body).ok()?;
    let blocks = value.get_mut("content")?.as_array_mut()?;
    let mut changed = false;
    for b in blocks {
        match b.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(Value::String(s)) = b.get_mut("text") {
                    let mut tail = Tail::logged();
                    let mut out = tail.push(map, s.as_bytes());
                    out.extend(tail.finish(map));
                    let real = String::from_utf8(out).ok()?;
                    pin_text(shield, map, &real, &tail);
                    changed |= real != *s;
                    *s = real;
                }
            }
            Some("tool_use") => {
                let id = b.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
                if let Some(input) = b.get_mut("input") {
                    changed |= tool_leaves(shield, map, input, &id, &mut At::default());
                }
            }
            _ => {}
        }
    }
    changed.then(|| serde_json::to_vec(&value).ok())?
}

enum Open {
    Text { tail: Tail, real: String },
    Tool { id: String, json: String },
}

/// A streamed reply. Bytes in from the provider, bytes out for the client.
pub(crate) struct Reply {
    shield: Arc<Shield>,
    map: Arc<RequestMap>,
    sse: Sse,
    open: HashMap<u64, Open>,
}

fn delta(index: u64, body: Value) -> Vec<u8> {
    let data = json!({"type": "content_block_delta", "index": index, "delta": body});
    format!("event: content_block_delta\ndata: {data}\n\n").into_bytes()
}

impl Reply {
    pub fn new(shield: Arc<Shield>, map: Arc<RequestMap>) -> Reply {
        Reply {
            shield,
            map,
            sse: Sse::default(),
            open: HashMap::new(),
        }
    }

    /// true while tool arguments pile up and the client hears nothing
    pub fn waiting(&self) -> bool {
        self.open
            .values()
            .any(|o| matches!(o, Open::Tool { json, .. } if !json.is_empty()))
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for ev in self.sse.push(chunk) {
            self.event(ev, &mut out);
        }
        out
    }

    /// the stream is over, let go of anything still held
    pub fn end(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut left: Vec<u64> = self.open.keys().copied().collect();
        left.sort_unstable();
        for index in left {
            self.close(index, &mut out);
        }
        out.extend(self.sse.rest());
        out
    }

    fn event(&mut self, ev: Event, out: &mut Vec<u8>) {
        let ours = match ev.name.as_str() {
            "content_block_start" | "content_block_delta" | "content_block_stop" => true,
            "" => ev.data.contains("\"content_block_"),
            _ => false,
        };
        let parsed = ours
            .then(|| serde_json::from_str::<Value>(&ev.data).ok())
            .flatten();
        let Some(mut data) = parsed else {
            out.extend(ev.raw);
            return;
        };
        let Some(index) = data.get("index").and_then(Value::as_u64) else {
            out.extend(ev.raw);
            return;
        };
        match data.get("type").and_then(Value::as_str) {
            Some("content_block_start") => {
                let block = data.get("content_block");
                let kind = block.and_then(|b| b.get("type")).and_then(Value::as_str);
                match kind {
                    Some("text") => {
                        let first = block
                            .and_then(|b| b.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let mut tail = Tail::logged();
                        let real = String::from_utf8_lossy(&tail.push(&self.map, first.as_bytes()))
                            .into_owned();
                        if real == first {
                            out.extend(ev.raw);
                        } else {
                            data["content_block"]["text"] = Value::String(real.clone());
                            out.extend(
                                format!("event: content_block_start\ndata: {data}\n\n").bytes(),
                            );
                        }
                        self.open.insert(index, Open::Text { tail, real });
                    }
                    Some("tool_use") => {
                        let id = block
                            .and_then(|b| b.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        self.open.insert(
                            index,
                            Open::Tool {
                                id,
                                json: String::new(),
                            },
                        );
                        out.extend(ev.raw);
                    }
                    _ => out.extend(ev.raw),
                }
            }
            Some("content_block_delta") => {
                let kind = data
                    .get("delta")
                    .and_then(|d| d.get("type"))
                    .and_then(Value::as_str);
                match (self.open.get_mut(&index), kind) {
                    (Some(Open::Text { tail, real }), Some("text_delta")) => {
                        let text = data["delta"]["text"].as_str().unwrap_or("");
                        let got = tail.push(&self.map, text.as_bytes());
                        let got = String::from_utf8_lossy(&got).into_owned();
                        real.push_str(&got);
                        if got == text {
                            out.extend(ev.raw);
                        } else if !got.is_empty() {
                            out.extend(delta(index, json!({"type": "text_delta", "text": got})));
                        }
                    }
                    (Some(Open::Tool { json, .. }), Some("input_json_delta")) => {
                        // held until the block closes
                        json.push_str(data["delta"]["partial_json"].as_str().unwrap_or(""));
                    }
                    _ => out.extend(ev.raw),
                }
            }
            Some("content_block_stop") => {
                self.close(index, out);
                out.extend(ev.raw);
            }
            _ => out.extend(ev.raw),
        }
    }

    fn close(&mut self, index: u64, out: &mut Vec<u8>) {
        match self.open.remove(&index) {
            Some(Open::Text { mut tail, mut real }) => {
                let rest = tail.finish(&self.map);
                if !rest.is_empty() {
                    let rest = String::from_utf8_lossy(&rest).into_owned();
                    real.push_str(&rest);
                    out.extend(delta(index, json!({"type": "text_delta", "text": rest})));
                }
                pin_text(&self.shield, &self.map, &real, &tail);
            }
            Some(Open::Tool { id, json }) => {
                if json.is_empty() {
                    return;
                }
                let mut text = json;
                // cut off arguments do not parse, those pass as they are
                if let Ok(mut input) = serde_json::from_str::<Value>(&text)
                    && tool_leaves(&self.shield, &self.map, &mut input, &id, &mut At::default())
                {
                    text = input.to_string();
                }
                out.extend(delta(
                    index,
                    json!({"type": "input_json_delta", "partial_json": text}),
                ));
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::tests::{sent, shield};

    const EMAIL: &str = "sarah.chen@acme-corp.com";

    #[test]
    fn billing_line_is_spotted() {
        assert!(attribution(
            "x-anthropic-billing-header: cc_version=2.1.353.7d5; cc_entrypoint=sdk-cli;"
        ));
        assert!(attribution(
            "x-anthropic-billing-header: cc_version=9.0.0.abc; cc_entrypoint=cli; cch=00;"
        ));
        assert!(!attribution(
            "x-anthropic-billing-header: mail sarah@acme-corp.com"
        ));
        assert!(!attribution("x-anthropic-billing-header: a\nmore text"));
        assert!(!attribution("You are a helpful assistant."));
    }

    #[test]
    fn a_first_system_block_without_the_billing_line_is_masked() {
        let body =
            json!({"system": [{"type": "text", "text": format!("mail {EMAIL}")}], "messages": []});
        let (out, _) = sent(&shield(), &body).ok().unwrap();
        assert!(!out.to_string().contains("acme-corp"));
    }

    #[test]
    fn system_role_messages_take_both_shapes() {
        let body = json!({"messages": [
            {"role": "system", "content": "cwd is /Users/alex/x", "output_config": {"effort": "high"}},
            {"role": "system", "content": [{"type": "text", "text": "cwd is /Users/alex/x", "cache_control": {"type": "ephemeral"}}]}
        ]});
        let (out, _) = sent(&shield(), &body).ok().unwrap();
        let a = out["messages"][0]["content"].as_str().unwrap();
        assert!(!a.contains("alex"), "{a}");
        assert_eq!(out["messages"][1]["content"][0]["text"], a);
        assert_eq!(
            out["messages"][0]["output_config"],
            body["messages"][0]["output_config"]
        );
    }

    #[test]
    fn tool_results_come_as_text_or_blocks() {
        let body = json!({"messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": format!("1\t{EMAIL}"), "cache_control": {"type": "ephemeral"}},
            {"type": "tool_result", "tool_use_id": "toolu_2", "is_error": false, "content": [{"type": "text", "text": format!("2\t{EMAIL}")}]}
        ]}]});
        let (out, map) = sent(&shield(), &body).ok().unwrap();
        assert!(!out.to_string().contains("acme-corp"));
        let fake = out["messages"][0]["content"][0]["content"]
            .as_str()
            .unwrap();
        assert_eq!(map.rehydrate(fake), format!("1\t{EMAIL}"));
        assert_eq!(out["messages"][0]["content"][0]["tool_use_id"], "toolu_1");
    }

    #[test]
    fn thinking_goes_back_untouched_and_still_gets_checked() {
        let think = |t: &str| {
            json!({"messages": [{"role": "assistant", "content": [
                {"type": "thinking", "thinking": t, "signature": "c2ln"},
                {"type": "redacted_thinking", "data": "b3BhcXVl"}
            ]}]})
        };
        let body = think("the user wants 8.8.4.4 pinged");
        let (out, map) = sent(&shield(), &body).ok().unwrap();
        assert_eq!(out, body);
        assert!(map.is_empty());
        assert!(
            matches!(sent(&shield(), &think("ask alex")), Err(Stop::Leak(at)) if at == "/messages/0/content/0/thinking")
        );
    }

    #[test]
    fn blocks_the_provider_made_are_left_alone() {
        let made = json!({"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {"query": "who owns 8.8.4.4"}});
        let body = json!({"messages": [
            {"role": "assistant", "content": [made.clone()]},
            {"role": "user", "content": [{"type": "search_result", "source": "https://x.test", "title": "9.9.9.9", "note": {"id": "n1"}}]}
        ]});
        let (out, _) = sent(&shield(), &body).ok().unwrap();
        assert_eq!(out["messages"][0]["content"][0], made);
        let got = &out["messages"][1]["content"][0];
        assert_ne!(got["title"], "9.9.9.9");
        assert_eq!(got["type"], "search_result");
    }

    #[test]
    fn schema_keywords_as_property_names_stay() {
        let body = json!({"messages": [], "tools": [{"name": "t", "input_schema": {
            "type": "object",
            "properties": {
                "default": {"type": "string", "description": "home is /Users/alex"},
                "enum": {"type": "array", "items": {"type": "string", "enum": ["/Users/alex/a"]}},
                "who": {"anyOf": [{"const": "/Users/alex/b"}, {"type": "null"}]}
            },
            "required": ["default", "enum"]
        }}]});
        let (out, _) = sent(&shield(), &body).ok().unwrap();
        let props = &out["tools"][0]["input_schema"]["properties"];
        assert!(props.get("default").is_some() && props.get("enum").is_some());
        assert_eq!(props["default"]["type"], "string");
        assert!(!out.to_string().contains("alex"));
        assert_eq!(
            out["tools"][0]["input_schema"]["required"],
            body["tools"][0]["input_schema"]["required"]
        );
    }

    #[test]
    fn an_assistant_turn_never_seen_is_masked_as_new() {
        let body = json!({"messages": [{"role": "assistant", "content": [
            {"type": "text", "text": format!("I mailed {EMAIL}")},
            {"type": "tool_use", "id": "toolu_9", "name": "Read", "input": {"file_path": "/Users/alex/x", "limit": 5}}
        ]}]});
        let (out, map) = sent(&shield(), &body).ok().unwrap();
        assert!(!out.to_string().contains("acme-corp") && !out.to_string().contains("alex"));
        assert_eq!(out["messages"][0]["content"][1]["input"]["limit"], 5);
        assert_eq!(map.reals().count(), 2);
    }

    fn reply(map: RequestMap) -> (Reply, Arc<Shield>) {
        let s = Arc::new(shield());
        (Reply::new(Arc::clone(&s), Arc::new(map)), s)
    }

    fn masked(text: &str) -> (String, RequestMap) {
        let s = shield();
        let mut map = RequestMap::new();
        let out = s.masker.mask(text, Level::Full, &mut map).unwrap();
        (out.text, map)
    }

    fn start(index: u64, block: Value) -> String {
        let d = json!({"type": "content_block_start", "index": index, "content_block": block});
        format!("event: content_block_start\ndata: {d}\n\n")
    }

    fn stop(index: u64) -> String {
        format!(
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{index}   }}\n\n"
        )
    }

    fn text_of(out: &[u8]) -> String {
        String::from_utf8_lossy(out)
            .split("\n\n")
            .filter_map(|e| e.lines().find_map(|l| l.strip_prefix("data: ")))
            .filter_map(|d| serde_json::from_str::<Value>(d).ok())
            .filter_map(|d| {
                let delta = &d["delta"];
                delta["text"]
                    .as_str()
                    .or(delta["partial_json"].as_str())
                    .map(str::to_owned)
            })
            .collect()
    }

    #[test]
    fn a_fake_split_over_deltas_is_held_then_swapped() {
        let (fake, map) = masked(EMAIL);
        let (mut r, s) = reply(map);
        let (a, b) = fake.split_at(4);
        let mut out = r.push(start(0, json!({"type": "text", "text": ""})).as_bytes());
        let plain =
            String::from_utf8(delta(0, json!({"type": "text_delta", "text": "to "}))).unwrap();
        // an event with nothing to swap keeps its bytes
        assert_eq!(r.push(plain.as_bytes()), plain.as_bytes());
        // all of it held, nothing goes out
        assert!(
            r.push(&delta(0, json!({"type": "text_delta", "text": a})))
                .is_empty()
        );
        out.extend(r.push(&delta(0, json!({"type": "text_delta", "text": b}))));
        out.extend(r.push(&delta(
            0,
            json!({"type": "text_delta", "text": format!(" and {a}")}),
        )));
        let end = r.push(stop(0).as_bytes());
        // the held tail comes out before the stop, and the stop keeps its bytes
        assert!(end.ends_with(stop(0).as_bytes()));
        out.extend(end);
        assert_eq!(text_of(&out), format!("{EMAIL} and {a}"));
        // and the block is pinned under what the client saw
        let key = echo_key(
            &s.masker,
            &[b"text", format!("to {EMAIL} and {a}").as_bytes()],
        );
        assert!(s.pins.get(&key).is_some());
    }

    #[test]
    fn tool_arguments_wait_for_the_whole_json() {
        let (fake, map) = masked(EMAIL);
        let (mut r, _) = reply(map);
        let args = json!({"to": fake, "body": "line\n\"q\""}).to_string();
        let (a, b) = args.split_at(9);
        assert!(!r.waiting());
        r.push(
            start(
                1,
                json!({"type": "tool_use", "id": "toolu_1", "name": "Send", "input": {}}),
            )
            .as_bytes(),
        );
        assert!(
            r.push(&delta(
                1,
                json!({"type": "input_json_delta", "partial_json": ""})
            ))
            .is_empty()
        );
        assert!(!r.waiting());
        assert!(
            r.push(&delta(
                1,
                json!({"type": "input_json_delta", "partial_json": a})
            ))
            .is_empty()
        );
        assert!(r.waiting());
        assert!(
            r.push(&delta(
                1,
                json!({"type": "input_json_delta", "partial_json": b})
            ))
            .is_empty()
        );
        let out = r.push(stop(1).as_bytes());
        assert!(!r.waiting());
        let got: Value = serde_json::from_str(&text_of(&out)).unwrap();
        assert_eq!(got, json!({"to": EMAIL, "body": "line\n\"q\""}));
    }

    #[test]
    fn arguments_with_no_fake_keep_their_bytes() {
        let (_, map) = masked(EMAIL);
        let (mut r, _) = reply(map);
        r.push(
            start(
                0,
                json!({"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {}}),
            )
            .as_bytes(),
        );
        r.push(&delta(
            0,
            json!({"type": "input_json_delta", "partial_json": "{\"p\":  1.0,"}),
        ));
        r.push(&delta(
            0,
            json!({"type": "input_json_delta", "partial_json": " \"q\": \"x\"}"}),
        ));
        assert_eq!(
            text_of(&r.push(stop(0).as_bytes())),
            "{\"p\":  1.0, \"q\": \"x\"}"
        );
    }

    #[test]
    fn cut_off_arguments_pass_as_they_are() {
        let (fake, map) = masked(EMAIL);
        let (mut r, _) = reply(map);
        r.push(
            start(
                0,
                json!({"type": "tool_use", "id": "toolu_1", "name": "Send", "input": {}}),
            )
            .as_bytes(),
        );
        let cut = format!("{{\"to\": \"{fake}");
        r.push(&delta(
            0,
            json!({"type": "input_json_delta", "partial_json": cut}),
        ));
        // no stop event, the stream just ends
        assert_eq!(text_of(&r.end()), cut);
    }

    #[test]
    fn other_events_and_loose_bytes_pass() {
        let (_, map) = masked(EMAIL);
        let (mut r, _) = reply(map);
        let raw = "event: message_delta\ndata: {\"type\":\"message_delta\",\"index\":0}   \n\nevent: error\ndata: {\"type\":\"error\"}\n\n: note\n\nevent: content_block_delta\ndata: not json\n\n";
        assert_eq!(r.push(raw.as_bytes()), raw.as_bytes());
        assert!(r.push(b"event: ping\ndata: {\"ty").is_empty());
        assert_eq!(r.end(), b"event: ping\ndata: {\"ty");
    }

    #[test]
    fn a_plain_reply_is_pinned_even_with_nothing_to_swap() {
        let s = shield();
        let map = RequestMap::new();
        let body = json!({"content": [{"type": "text", "text": "ping 8.8.4.4"}], "id": "msg_1"})
            .to_string();
        assert!(reply_json(&s, &map, body.as_bytes()).is_none());
        // the same text in the next request goes out as the model wrote it
        let next = json!({"messages": [{"role": "assistant", "content": [{"type": "text", "text": "ping 8.8.4.4"}]}]});
        let (out, _) = sent(&s, &next).ok().unwrap();
        assert_eq!(out, next);
        // a proxy that never saw the reply masks it
        let (out, _) = sent(&shield(), &next).ok().unwrap();
        assert_ne!(out, next);
    }
}
