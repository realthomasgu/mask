// masks the string values of one request body and checks the result

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use http::StatusCode;
use mask_core::{Level, Masker, RequestMap, Swap, Verifier, decode, encode, replay};
use serde_json::Value;

use crate::anthropic;
use crate::error::MaskError;
use crate::pins::{PinKey, Pins};

/// What to do with images, PDFs and other bodies Mask cannot read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Attachments {
    #[default]
    Allow,
    Block,
}

pub struct MaskConfig {
    pub masker: Masker,
    /// pin cache file. None keeps pins in memory.
    pub cache: Option<PathBuf>,
    pub attachments: Attachments,
}

impl MaskConfig {
    pub fn new(masker: Masker) -> MaskConfig {
        MaskConfig {
            masker,
            cache: None,
            attachments: Attachments::Allow,
        }
    }
}

pub(crate) struct Shield {
    pub masker: Masker,
    pub pins: Pins,
    attachments: Attachments,
    warned: AtomicBool,
}

/// How a body gets walked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Messages,
    Json,
}

pub(crate) enum Stop {
    Json,
    Detector,
    Leak(String),
    Attachment,
}

impl Stop {
    pub fn error(self) -> MaskError {
        let why = match self {
            Stop::Json => "The body is not valid JSON, so Mask cannot check it.".to_owned(),
            Stop::Detector => "A detector failed.".to_owned(),
            Stop::Leak(at) => format!("A private value would have left unmasked at {at}."),
            Stop::Attachment => {
                "It carries an attachment and the attachments policy is block.".to_owned()
            }
        };
        MaskError::new(
            StatusCode::BAD_REQUEST,
            "mask_blocked",
            format!("Mask blocked this request. {why} Nothing left this machine."),
        )
    }
}

pub(crate) struct Outbound {
    /// None means the original bytes go out
    pub body: Option<Vec<u8>>,
    pub map: RequestMap,
}

impl Shield {
    pub fn new(config: MaskConfig) -> Shield {
        let pins = match config.cache.as_deref().map(Pins::open) {
            Some(Ok(pins)) => pins,
            Some(Err(e)) => {
                eprintln!("mask: pin cache is off for this run, {e}");
                Pins::memory()
            }
            None => Pins::memory(),
        };
        Shield {
            masker: config.masker,
            pins,
            attachments: config.attachments,
            warned: AtomicBool::new(false),
        }
    }

    /// a body mask cannot read at all
    pub fn opaque(&self) -> Result<(), Stop> {
        if self.attachments == Attachments::Block {
            return Err(Stop::Attachment);
        }
        if !self.warned.swap(true, Ordering::Relaxed) {
            eprintln!(
                "mask: an attachment went out unread. Mask does not look inside images or files."
            );
        }
        Ok(())
    }

    pub fn request(&self, shape: Shape, body: &[u8]) -> Result<Outbound, Stop> {
        let mut value: Value = serde_json::from_slice(body).map_err(|_| Stop::Json)?;
        let corpus = std::str::from_utf8(body).map_err(|_| Stop::Json)?;
        let orig = value.clone();
        let mut walk = Walk::new(self, corpus);
        match shape {
            Shape::Messages => anthropic::request(&mut walk, &mut value)?,
            Shape::Json => walk.lean(&mut value, Level::Std)?,
        }
        // A value caught in one leaf can sit bare in another, where its
        // rule needs context that is missing. Those leaves get a second go.
        for _ in 0..3 {
            let redo = walk.audit(&value, &orig)?;
            if redo.is_empty() {
                break;
            }
            for (path, known) in redo {
                walk.redo(&mut value, &orig, &path, &known)?;
            }
        }
        if let Some(at) = walk.audit(&value, &orig)?.into_iter().next() {
            return Err(Stop::Leak(at.0));
        }
        let body = match walk.changed {
            true => Some(serde_json::to_vec(&value).map_err(|_| Stop::Json)?),
            false => None,
        };
        Ok(Outbound {
            body,
            map: walk.map,
        })
    }
}

/// Where the walk stands, as a JSON pointer.
#[derive(Default)]
pub(crate) struct At(String);

impl At {
    pub fn key(&mut self, k: &str) -> usize {
        let n = self.0.len();
        self.0.push('/');
        if k.contains(['~', '/']) {
            self.0.push_str(&k.replace('~', "~0").replace('/', "~1"));
        } else {
            self.0.push_str(k);
        }
        n
    }

    pub fn idx(&mut self, i: usize) -> usize {
        let n = self.0.len();
        self.0.push('/');
        self.0.push_str(&i.to_string());
        n
    }

    pub fn back(&mut self, n: usize) {
        self.0.truncate(n);
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(crate) struct Walk<'a> {
    shield: &'a Shield,
    // the request as it came in
    corpus: &'a str,
    pub map: RequestMap,
    pub changed: bool,
    pub at: At,
    // where the fakes sit in each leaf that changed
    fakes: HashMap<String, Vec<Range<usize>>>,
    // leaves that hold the bytes the model wrote
    echoed: HashSet<String>,
    // leaves that went through `text`, those can be masked again
    levels: HashMap<String, Level>,
}

type Known = [(Range<usize>, String)];
// a leaf to mask again, with the known values in its original text
type Redo = (String, Vec<(Range<usize>, String)>);

fn skip_key(k: &str) -> bool {
    matches!(k, "id" | "type" | "signature" | "data")
        || k.ends_with("_id")
        || k.starts_with("encrypted_")
}

fn level_tag(level: Level) -> &'static [u8] {
    match level {
        Level::Lean => b"lean",
        Level::Std => b"std",
        Level::Full => b"full",
    }
}

impl<'a> Walk<'a> {
    fn new(shield: &'a Shield, corpus: &'a str) -> Walk<'a> {
        Walk {
            shield,
            corpus,
            map: RequestMap::new(),
            changed: false,
            at: At::default(),
            fakes: HashMap::new(),
            echoed: HashSet::new(),
            levels: HashMap::new(),
        }
    }

    // remember where the fakes landed in the leaf at hand
    fn note(&mut self, swaps: &[Swap]) {
        if swaps.is_empty() {
            self.fakes.remove(self.at.as_str());
            return;
        }
        let mut shift = 0isize;
        let ranges = swaps
            .iter()
            .map(|s| {
                let start = (s.start as isize + shift) as usize;
                shift += s.fake.len() as isize - (s.end - s.start) as isize;
                start..start + s.fake.len()
            })
            .collect();
        self.fakes.insert(self.at.as_str().to_owned(), ranges);
    }

    /// Masks one string. A block seen before gets the fakes it got then.
    pub fn text(&mut self, s: &mut String, level: Level) -> Result<(), Stop> {
        if s.is_empty() {
            return Ok(());
        }
        self.levels.insert(self.at.as_str().to_owned(), level);
        let key = block_key(&self.shield.masker, level, s);
        if let Some(swaps) = self.shield.pins.get(&key).and_then(|b| decode(&b)) {
            // text that reads as a fake from an earlier block needs a fresh pass
            let covered = self
                .map
                .literals(s)
                .iter()
                .all(|&(a, b)| swaps.iter().any(|w| w.start <= a && b <= w.end));
            if covered && let Some(out) = replay(s, &swaps, &mut self.map) {
                self.note(&swaps);
                if !swaps.is_empty() {
                    *s = out;
                    self.changed = true;
                }
                return Ok(());
            }
        }
        *s = self.fresh(s, level, key, &[])?;
        Ok(())
    }

    // runs the detectors and pins the result
    fn fresh(&mut self, s: &str, level: Level, key: PinKey, known: &Known) -> Result<String, Stop> {
        let masked = self
            .shield
            .masker
            .mask_with(s, level, &mut self.map, Some(self.corpus), known)
            .map_err(|_| Stop::Detector)?;
        let swaps: Vec<Swap> = masked
            .hits
            .iter()
            .map(|h| Swap {
                start: h.span.start,
                end: h.span.end,
                fake: h.fake.clone(),
                boundary: h.boundary,
                variant: false,
                kind: Some(h.span.kind),
            })
            .collect();
        self.shield.pins.put(key, encode(&swaps));
        self.note(&swaps);
        self.changed |= !swaps.is_empty();
        Ok(masked.text)
    }

    // masks one leaf again, this time with the values found elsewhere
    fn redo(
        &mut self,
        body: &mut Value,
        orig: &Value,
        path: &str,
        known: &Known,
    ) -> Result<(), Stop> {
        let leak = || Stop::Leak(path.to_owned());
        let level = *self.levels.get(path).ok_or_else(leak)?;
        let text = orig
            .pointer(path)
            .and_then(Value::as_str)
            .ok_or_else(leak)?;
        self.at = At(path.to_owned());
        let key = block_key(&self.shield.masker, level, text);
        let out = self.fresh(text, level, key, known)?;
        *body.pointer_mut(path).ok_or_else(leak)? = Value::String(out);
        Ok(())
    }

    /// Text the model wrote in an earlier turn. Goes back out byte for
    /// byte if the reply passed through here, else it is masked as new.
    pub fn echo(&mut self, s: &mut String, key: PinKey) -> Result<(), Stop> {
        if let Some(swaps) = self.shield.pins.get(&key).and_then(|b| decode(&b))
            && let Some(out) = replay(s, &swaps, &mut self.map)
        {
            self.echoed.insert(self.at.as_str().to_owned());
            if !swaps.is_empty() {
                *s = out;
                self.changed = true;
            }
            return Ok(());
        }
        self.text(s, Level::Full)
    }

    pub fn echo_key(&self, parts: &[&[u8]]) -> PinKey {
        echo_key(&self.shield.masker, parts)
    }

    /// each string leaf, minus ids, types and opaque blobs
    pub fn lean(&mut self, v: &mut Value, level: Level) -> Result<(), Stop> {
        match v {
            Value::String(s) => self.text(s, level)?,
            Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    let n = self.at.idx(i);
                    self.lean(item, level)?;
                    self.at.back(n);
                }
            }
            Value::Object(fields) => {
                for (k, item) in fields.iter_mut() {
                    if skip_key(k) {
                        continue;
                    }
                    let n = self.at.key(k);
                    self.lean(item, level)?;
                    self.at.back(n);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// each string leaf, no exceptions
    pub fn leaves(&mut self, v: &mut Value, level: Level) -> Result<(), Stop> {
        match v {
            Value::String(s) => self.text(s, level)?,
            Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    let n = self.at.idx(i);
                    self.leaves(item, level)?;
                    self.at.back(n);
                }
            }
            Value::Object(fields) => {
                for (k, item) in fields.iter_mut() {
                    let n = self.at.key(k);
                    self.leaves(item, level)?;
                    self.at.back(n);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn attachment(&mut self) -> Result<(), Stop> {
        self.shield.opaque()
    }

    // A second pass over what will go out, blind to how the walk got
    // there. Gives back the leaves that need another go, each with the
    // known values in its original text. A leak nothing can fix is an error.
    fn audit(&self, body: &Value, orig: &Value) -> Result<Vec<Redo>, Stop> {
        let verifier = Verifier::new(&self.shield.masker, &self.map).map_err(|_| Stop::Detector)?;
        let mut leaks = Vec::new();
        self.check(&verifier, body, &mut At::default(), false, &mut leaks)?;
        let mut redo = Vec::new();
        for path in leaks {
            let text = orig.pointer(&path).and_then(Value::as_str);
            match (self.levels.contains_key(&path), text) {
                (true, Some(text)) => redo.push((path, verifier.known(text))),
                _ => return Err(Stop::Leak(path)),
            }
        }
        Ok(redo)
    }

    fn check(
        &self,
        v: &Verifier,
        value: &Value,
        at: &mut At,
        blob: bool,
        leaks: &mut Vec<String>,
    ) -> Result<(), Stop> {
        let mut look = |text: &str, fakes: &[Range<usize>], at: &At| match v.leaks(text, fakes) {
            Ok(false) => Ok(()),
            Ok(true) => {
                leaks.push(at.as_str().to_owned());
                Ok(())
            }
            Err(_) => Err(Stop::Detector),
        };
        match value {
            Value::String(s) => {
                if blob || self.echoed.contains(at.as_str()) {
                    return Ok(());
                }
                let fakes = self.fakes.get(at.as_str()).map_or(&[][..], Vec::as_slice);
                look(s, fakes, at)
            }
            Value::Number(n) => look(&n.to_string(), &[], at),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let n = at.idx(i);
                    self.check(v, item, at, false, leaks)?;
                    at.back(n);
                }
                Ok(())
            }
            Value::Object(fields) => {
                // base64 and signed blobs hold no readable text
                let kind = fields.get("type").and_then(Value::as_str);
                let sealed = matches!(kind, Some("base64" | "redacted_thinking"));
                for (k, item) in fields {
                    let n = at.key(k);
                    // a key cannot be masked, so a hit there is final
                    if v.leaks(k, &[]).map_err(|_| Stop::Detector)? {
                        return Err(Stop::Leak(at.as_str().to_owned()));
                    }
                    let blob =
                        k == "signature" || k.starts_with("encrypted_") || (sealed && k == "data");
                    self.check(v, item, at, blob, leaks)?;
                    at.back(n);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn block_key(masker: &Masker, level: Level, text: &str) -> PinKey {
    masker.mac(&[b"block", masker.policy(), level_tag(level), text.as_bytes()])
}

pub(crate) fn echo_key(masker: &Masker, parts: &[&[u8]]) -> PinKey {
    let mut all: Vec<&[u8]> = vec![b"echo"];
    all.extend(parts);
    masker.mac(&all)
}

/// Rehydrates each string leaf. True if anything changed.
pub(crate) fn restore(map: &RequestMap, v: &mut Value) -> bool {
    match v {
        Value::String(s) => {
            let out = map.rehydrate(s);
            let changed = out != *s;
            *s = out;
            changed
        }
        Value::Array(items) => items.iter_mut().fold(false, |c, x| restore(map, x) | c),
        Value::Object(fields) => fields.values_mut().fold(false, |c, x| restore(map, x) | c),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use mask_core::{Key, Kind, Term};
    use proptest::collection::vec;
    use proptest::prelude::*;
    use serde_json::json;

    pub fn shield() -> Shield {
        let terms = vec![
            Term::new("alex", Kind::PathUser),
            Term::new("Project Falcon", Kind::Custom),
        ];
        let masker = Masker::new(Key::new([7; 32]), terms).unwrap();
        Shield::new(MaskConfig::new(masker))
    }

    pub fn sent(shield: &Shield, body: &Value) -> Result<(Value, RequestMap), Stop> {
        let raw = body.to_string();
        let out = shield.request(Shape::Messages, raw.as_bytes())?;
        let bytes = out.body.unwrap_or(raw.into_bytes());
        Ok((serde_json::from_slice(&bytes).unwrap(), out.map))
    }

    #[test]
    fn pointer_escapes_slashes() {
        let mut at = At::default();
        let a = at.key("a/b");
        let b = at.idx(3);
        at.key("c~d");
        assert_eq!(at.as_str(), "/a~1b/3/c~0d");
        at.back(b);
        assert_eq!(at.as_str(), "/a~1b");
        at.back(a);
        assert_eq!(at.as_str(), "");
    }

    #[test]
    fn a_fake_that_spells_a_term_is_no_leak() {
        // the masker may hand out a name the dictionary also knows
        let s = shield();
        let body = json!({"messages": [{"role": "user", "content": "x"}]});
        let raw = body.to_string();
        let mut walk = Walk::new(&s, &raw);
        let n = walk.at.key("k");
        walk.note(&[Swap {
            start: 3,
            end: 7,
            fake: "alex".to_owned(),
            boundary: true,
            variant: false,
            kind: None,
        }]);
        walk.at.back(n);
        let orig = json!({});
        let clean = |v: Value| walk.audit(&v, &orig).map(|r| r.is_empty());
        assert!(matches!(clean(json!({"k": "hi alex"})), Ok(true)));
        assert!(matches!(clean(json!({"k": "alex hi"})), Err(Stop::Leak(_))));
        assert!(matches!(clean(json!({"j": "hi alex"})), Err(Stop::Leak(_))));
    }

    #[test]
    fn blobs_are_not_read() {
        let s = shield();
        let walk = Walk::new(&s, "");
        let blob = json!({"a": {"type": "base64", "data": "/alex/"}, "signature": "+alex+", "encrypted_content": "alex"});
        let orig = json!({});
        assert!(walk.audit(&blob, &orig).is_ok());
        assert!(
            walk.audit(&json!({"type": "text", "data": "alex"}), &orig)
                .is_err()
        );
        assert!(
            walk.audit(&json!([7, {"n": 4111111111111111u64}]), &orig)
                .is_ok()
        );
    }

    const SNIPPETS: &[&str] = &[
        "sarah.chen@acme-corp.com",
        "bob@gmail.com",
        "+1 (415) 555-0132",
        "4111 1111 1111 1111",
        "536-90-4399",
        "8.8.8.8",
        "/Users/alex/src",
        "/home/j.doe/work",
        "DB_PASSWORD=hunter2hunter2",
        "postgres://app:s3cr3t-Pw9@db.internal:5432/main",
        "Project Falcon",
        "alex",
    ];

    fn text() -> impl Strategy<Value = String> {
        let piece = prop_oneof![
            4 => "[a-zA-Z]{1,8}",
            3 => "[ \n\t.,;:/@_=\"'-]{1,3}",
            2 => "[0-9]{1,6}",
            1 => "[éüñ中🙂]{1,2}",
            // spaced, since two values run together can hide one another
            4 => prop::sample::select(SNIPPETS).prop_map(|s| format!(" {s} ")),
        ];
        vec(piece, 0..16).prop_map(|v| v.concat())
    }

    fn body(blocks: &[String]) -> Value {
        let content: Vec<Value> = blocks[1..]
            .iter()
            .map(|b| json!({"type": "text", "text": b}))
            .collect();
        json!({
            "model": "m",
            "system": blocks[0],
            "messages": [
                {"role": "user", "content": content},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": blocks[0]}]}
            ],
            "extra": {"note": blocks[blocks.len() - 1]}
        })
    }

    #[test]
    fn a_value_caught_in_one_leaf_is_masked_in_the_others() {
        let s = shield();
        // the assignment rule needs its key, the bare copies have none
        let body = json!({
            "system": "they typed hunter2hunter2 into chat",
            "messages": [
                {"role": "user", "content": "DB_PASSWORD=hunter2hunter2"},
                {"role": "user", "content": [{"type": "text", "text": "is hunter2hunter2 safe?"}]}
            ],
            "extra": {"note": "hunter2hunter2"}
        });
        let (out, map) = sent(&s, &body).ok().unwrap();
        assert!(!out.to_string().contains("hunter2"), "{out}");
        let fake = out["extra"]["note"].as_str().unwrap();
        assert_eq!(out["system"], format!("they typed {fake} into chat"));
        assert_eq!(out["messages"][0]["content"], format!("DB_PASSWORD={fake}"));
        let mut back = out.clone();
        restore(&map, &mut back);
        assert_eq!(back, body);
        // the fixed layout is pinned, so the next turn needs no second go
        let (again, _) = sent(&s, &body).ok().unwrap();
        assert_eq!(again, out);
        // where mask may not write, the request still stops
        let mut stuck = body.clone();
        stuck["model"] = json!("hunter2hunter2");
        assert!(matches!(sent(&s, &stuck), Err(Stop::Leak(at)) if at == "/model"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn a_whole_request_round_trips_and_repeats(blocks in vec(text(), 1..6)) {
            let body = body(&blocks);
            let first = shield();
            let (out, map) = match sent(&first, &body) {
                Ok(got) => got,
                Err(stop) => return Err(TestCaseError::fail(stop.error().message)),
            };
            let mut back = out.clone();
            restore(&map, &mut back);
            prop_assert_eq!(&back, &body);
            // pinned
            let (again, _) = sent(&first, &body).ok().expect("second pass");
            prop_assert_eq!(&again, &out);
            // and from nothing, in another process
            let (fresh, _) = sent(&shield(), &body).ok().expect("fresh pass");
            prop_assert_eq!(&fresh, &out);
        }
    }
}
