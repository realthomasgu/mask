use std::collections::HashMap;
use std::ops::Range;

use crate::dict::{Dict, Term};
use crate::draw::Key;
use crate::map::RequestMap;
use crate::pii::Pii;
use crate::secrets::Secrets;
use crate::span::{Detector, Error, Kind, Level, Span, Tier, resolve};
use crate::surrogate;

pub struct Hit {
    pub span: Span,
    pub fake: String,
    /// the fake only counts between non-word chars
    pub boundary: bool,
}

pub struct Masked {
    pub text: String,
    /// one per replaced span, in text order
    pub hits: Vec<Hit>,
}

pub struct Masker {
    key: Key,
    detectors: Vec<(Tier, Box<dyn Detector>)>,
    policy: [u8; 32],
}

const KNOWN: &str = "seen-elsewhere";

// bump when a detector change should void cached results
const POLICY: &[u8] = b"1";

fn policy(key: &Key, terms: &[Term]) -> [u8; 32] {
    let mut lines: Vec<String> = terms
        .iter()
        .map(|t| {
            let fixed = t.fixed.as_deref().unwrap_or("");
            format!(
                "{}\0{}\0{fixed}",
                t.text.trim().to_lowercase(),
                t.kind.name()
            )
        })
        .collect();
    lines.sort();
    lines.dedup();
    let mut parts: Vec<&[u8]> = vec![b"policy", POLICY];
    parts.extend(lines.iter().map(String::as_bytes));
    key.mac(&parts)
}

impl Masker {
    /// tier 1 to 3 with the given dictionary terms
    pub fn new(key: Key, terms: Vec<Term>) -> Result<Masker, Error> {
        let mut m = Masker::bare(key);
        m.policy = policy(&m.key, &terms);
        m.add(Tier::Secret, Box::new(Secrets));
        m.add(Tier::Pii, Box::new(Pii));
        m.add(Tier::Dict, Box::new(Dict::new(terms)?));
        Ok(m)
    }

    /// no detectors at all
    pub fn bare(key: Key) -> Masker {
        let policy = policy(&key, &[]);
        Masker {
            key,
            detectors: Vec::new(),
            policy,
        }
    }

    /// keyed hash, for cache keys
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        self.key.mac(parts)
    }

    /// changes when the dictionary does
    pub fn policy(&self) -> &[u8; 32] {
        &self.policy
    }

    pub(crate) fn dict_spans(&self, text: &str, out: &mut Vec<Span>) -> Result<(), Error> {
        for (tier, d) in &self.detectors {
            if *tier == Tier::Dict {
                d.scan(text, Level::Std, out)?;
            }
        }
        Ok(())
    }

    pub fn add(&mut self, tier: Tier, detector: Box<dyn Detector>) {
        self.detectors.push((tier, detector));
    }

    /// Runs the detectors and settles overlaps. Any detector error fails the lot.
    pub fn find(&self, text: &str, level: Level) -> Result<Vec<Span>, Error> {
        let mut spans = Vec::new();
        for (tier, d) in &self.detectors {
            if *tier == Tier::Model && level != Level::Full {
                continue;
            }
            d.scan(text, level, &mut spans)?;
        }
        Ok(resolve(text, spans))
    }

    pub fn mask(&self, text: &str, level: Level, map: &mut RequestMap) -> Result<Masked, Error> {
        self.mask_in(text, level, map, None)
    }

    /// `corpus` is the rest of the request. A fake that shows up in it is
    /// passed over, since the reply could mean either one.
    pub fn mask_in(
        &self,
        text: &str,
        level: Level,
        map: &mut RequestMap,
        corpus: Option<&str>,
    ) -> Result<Masked, Error> {
        self.mask_with(text, level, map, corpus, &[])
    }

    /// `known` marks values found elsewhere in the request that no rule
    /// caught here. Each one gets the fake it already has.
    pub fn mask_with(
        &self,
        text: &str,
        level: Level,
        map: &mut RequestMap,
        corpus: Option<&str>,
        known: &[(Range<usize>, String)],
    ) -> Result<Masked, Error> {
        let mut spans = self.find(text, level)?;
        // text that reads as an earlier fake gets a fake of its own
        for (s, e) in map.literals(text) {
            spans.push(Span::new(s, e, Kind::Custom, Tier::Model, "fake-literal"));
        }
        for (at, fake) in known {
            let mut span = Span::new(at.start, at.end, Kind::Custom, Tier::Model, KNOWN);
            span.fixed = Some(fake.clone());
            spans.push(span);
        }
        self.apply_in(text, spans, map, corpus)
    }

    /// Swaps each span for a fake and records fake to real in `map`.
    /// Rehydrating the result with the new entries gives `text` back, or this fails.
    pub fn apply(
        &self,
        text: &str,
        spans: Vec<Span>,
        map: &mut RequestMap,
    ) -> Result<Masked, Error> {
        self.apply_in(text, spans, map, None)
    }

    pub fn apply_in(
        &self,
        text: &str,
        spans: Vec<Span>,
        map: &mut RequestMap,
        corpus: Option<&str>,
    ) -> Result<Masked, Error> {
        let spans = resolve(text, spans);
        if spans.is_empty() {
            return Ok(Masked {
                text: text.to_owned(),
                hits: Vec::new(),
            });
        }
        for round in 0..8 {
            let mut local = RequestMap::new();
            let mut seen: HashMap<(Kind, &str), String> = HashMap::new();
            let mut fakes = Vec::with_capacity(spans.len());
            let mut out = String::with_capacity(text.len());
            let mut at = 0;
            for (i, s) in spans.iter().enumerate() {
                let real = &text[s.start..s.end];
                out.push_str(&text[at..s.start]);
                // a fake pressed against a letter cannot use word edges
                let tight = out.chars().next_back().is_some_and(char::is_alphanumeric)
                    || text[s.end..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric)
                    || spans.get(i + 1).is_some_and(|n| n.start == s.end);
                let fake = match seen.get(&(s.kind, real)) {
                    Some(f) if !tight => f.clone(),
                    _ => self.pick(text, corpus, s, real, tight, round, map, &mut local)?,
                };
                seen.insert((s.kind, real), fake.clone());
                out.push_str(&fake);
                fakes.push(fake);
                at = s.end;
            }
            out.push_str(&text[at..]);
            if local.rehydrate(&out) == text {
                map.merge(&local);
                let hits = spans
                    .into_iter()
                    .zip(fakes)
                    .map(|(span, fake)| {
                        let boundary = local.edge(&fake).unwrap_or(false);
                        Hit {
                            span,
                            fake,
                            boundary,
                        }
                    })
                    .collect();
                return Ok(Masked { text: out, hits });
            }
        }
        Err(Error::Collision)
    }

    #[allow(clippy::too_many_arguments)]
    fn pick(
        &self,
        text: &str,
        corpus: Option<&str>,
        span: &Span,
        real: &str,
        tight: bool,
        round: u32,
        shared: &RequestMap,
        local: &mut RequestMap,
    ) -> Result<String, Error> {
        let used = |s: &str| text.contains(s) || corpus.is_some_and(|c| c.contains(s));
        // shaped fakes for two spans can share a token and trip each other
        // up on the way back, so the late rounds open with a codename
        let from = round * 16 + if round >= 4 { 12 } else { 0 };
        for n in from..from + 20 {
            let f = match (&span.fixed, n) {
                // same value, same fake as before
                (Some(choice), 0) if span.rule == KNOWN => surrogate::Fake {
                    text: choice.clone(),
                    boundary: shared.edge(choice).unwrap_or(false),
                },
                (Some(choice), 0) => surrogate::fixed(real, choice),
                // the shaped fakes ran out, take a codename
                _ if n % 16 >= 12 => surrogate::fallback(&self.key, real, n),
                _ => surrogate::fake(&self.key, span.kind, real, n),
            };
            // a fake that already sits in the text would rehydrate wrong
            if f.text == real || f.text.is_empty() || used(&f.text) {
                continue;
            }
            if shared.taken(&f.text, real) || local.taken(&f.text, real) {
                continue;
            }
            if !local.insert(&f.text, real, f.boundary && !tight, false) {
                continue;
            }
            for (vf, vr, b) in surrogate::variants(span.kind, &f.text, real) {
                if !used(&vf) && !shared.taken(&vf, &vr) {
                    local.insert(&vf, &vr, b, true);
                }
            }
            return Ok(f.text);
        }
        Err(Error::Collision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(terms: &[(&str, Kind)]) -> Masker {
        let terms = terms.iter().map(|(t, k)| Term::new(t, *k)).collect();
        Masker::new(Key::new([9; 32]), terms).unwrap()
    }

    fn sp(text: &str, needle: &str, kind: Kind) -> Span {
        let s = text.find(needle).unwrap();
        Span::new(s, s + needle.len(), kind, Tier::Model, "test")
    }

    #[test]
    fn masks_and_restores() {
        let m = masker(&[("Project Falcon", Kind::Custom)]);
        let text = "Email sarah.chen@acme-corp.com about Project Falcon, card 4111 1111 1111 1111, \
                    from 8.8.8.8 in /Users/sarah/work. DB_PASSWORD=hunter2hunter2";
        let mut map = RequestMap::new();
        let got = m.mask(text, Level::Std, &mut map).unwrap();
        assert_eq!(got.hits.len(), 6);
        for real in [
            "sarah.chen@acme-corp.com",
            "Project Falcon",
            "4111 1111 1111 1111",
            "8.8.8.8",
            "/Users/sarah/",
            "hunter2hunter2",
        ] {
            assert!(!got.text.contains(real), "{real} leaked into {}", got.text);
        }
        assert!(got.text.starts_with("Email ") && got.text.contains(" about "));
        assert_eq!(map.rehydrate(&got.text), text);
        assert_eq!(map.reals().count(), 6);
    }

    #[test]
    fn clean_text_comes_back_untouched() {
        let m = masker(&[]);
        let mut map = RequestMap::new();
        let got = m
            .mask("nothing private here", Level::Std, &mut map)
            .unwrap();
        assert_eq!(got.text, "nothing private here");
        assert!(got.hits.is_empty() && map.is_empty());
    }

    #[test]
    fn same_value_same_fake_across_blocks() {
        let m = masker(&[]);
        let mut map = RequestMap::new();
        let a = m
            .mask("ping sarah@acme-corp.com", Level::Std, &mut map)
            .unwrap();
        let b = m
            .mask(
                "cc sarah@acme-corp.com and bob@acme-corp.com",
                Level::Std,
                &mut map,
            )
            .unwrap();
        let fake = &a.hits[0].fake;
        assert_eq!(&b.hits[0].fake, fake);
        let dom = fake.split_once('@').unwrap().1;
        assert!(b.hits[1].fake.ends_with(dom));
        assert_eq!(
            map.rehydrate(&b.text),
            "cc sarah@acme-corp.com and bob@acme-corp.com"
        );
    }

    #[test]
    fn user_choice_is_used() {
        let mut t = Term::new("Project Falcon", Kind::Custom);
        t.fixed = Some("Project Kestrel".to_owned());
        let m = Masker::new(Key::new([9; 32]), vec![t]).unwrap();
        let mut map = RequestMap::new();
        let got = m
            .mask(
                "ship Project Falcon, then PROJECT FALCON",
                Level::Std,
                &mut map,
            )
            .unwrap();
        assert_eq!(got.text, "ship Project Kestrel, then PROJECT KESTREL");
        assert_eq!(
            map.rehydrate(&got.text),
            "ship Project Falcon, then PROJECT FALCON"
        );
    }

    #[test]
    fn model_writes_the_fake_in_another_case() {
        let m = masker(&[]);
        let text = "Ask John Smith.";
        let mut map = RequestMap::new();
        let got = m
            .apply(text, vec![sp(text, "John Smith", Kind::Person)], &mut map)
            .unwrap();
        let fake = &got.hits[0].fake;
        let (g, s) = fake.split_once(' ').unwrap();
        let reply = format!(
            "Dear {s}, or {}, or MR. {}!",
            g.to_lowercase(),
            s.to_uppercase()
        );
        assert_eq!(map.rehydrate(&reply), "Dear Smith, or john, or MR. SMITH!");
    }

    #[test]
    fn a_fake_already_in_the_text_is_skipped() {
        let m = masker(&[]);
        let plain = "Ask John.";
        let mut map = RequestMap::new();
        let first = m
            .apply(plain, vec![sp(plain, "John", Kind::Person)], &mut map)
            .unwrap();
        let fake = first.hits[0].fake.clone();

        // now the text itself holds that name
        let text = format!("Ask John and {fake}.");
        let mut map = RequestMap::new();
        let got = m
            .apply(&text, vec![sp(&text, "John", Kind::Person)], &mut map)
            .unwrap();
        assert_ne!(got.hits[0].fake, fake);
        assert_eq!(map.rehydrate(&got.text), text);
    }

    #[test]
    fn a_fake_in_the_rest_of_the_request_is_skipped() {
        let m = masker(&[]);
        let text = "Ask John.";
        let mut map = RequestMap::new();
        let first = m
            .apply(text, vec![sp(text, "John", Kind::Person)], &mut map)
            .unwrap();
        let fake = first.hits[0].fake.clone();

        let corpus = format!("{{\"other\":\"{fake} wrote this\"}}");
        let mut map = RequestMap::new();
        let spans = vec![sp(text, "John", Kind::Person)];
        let got = m.apply_in(text, spans, &mut map, Some(&corpus)).unwrap();
        assert_ne!(got.hits[0].fake, fake);
        assert!(!corpus.contains(&got.hits[0].fake));
    }

    #[test]
    fn text_that_reads_as_an_earlier_fake_is_masked_too() {
        let m = masker(&[]);
        let mut map = RequestMap::new();
        let a = m
            .mask("mail sarah@acme-corp.com", Level::Std, &mut map)
            .unwrap();
        let fake = a.hits[0].fake.clone();
        // a later block holds the fake as plain text
        let text = format!("is {fake} a real address?");
        let b = m.mask(&text, Level::Std, &mut map).unwrap();
        assert!(!b.text.contains(&fake), "{}", b.text);
        assert_eq!(map.rehydrate(&b.text), text);
        assert_eq!(map.rehydrate(&a.text), "mail sarah@acme-corp.com");
    }

    #[test]
    fn a_known_value_keeps_its_fake_where_no_rule_fires() {
        let m = masker(&[]);
        let mut map = RequestMap::new();
        let a = m
            .mask("DB_PASSWORD=hunter2hunter2", Level::Std, &mut map)
            .unwrap();
        let fake = a.hits[0].fake.clone();
        // bare in prose, the assignment rule stays quiet
        let text = "they typed hunter2hunter2 into chat";
        assert!(m.find(text, Level::Std).unwrap().is_empty());
        let at = text.find("hunter2").unwrap();
        let known = [(at..at + 14, fake.clone())];
        let b = m
            .mask_with(text, Level::Std, &mut map, None, &known)
            .unwrap();
        assert_eq!(b.text, format!("they typed {fake} into chat"));
        assert_eq!(map.rehydrate(&b.text), text);
        assert_eq!(map.reals().count(), 1);
    }

    #[test]
    fn hits_carry_the_edge_flag() {
        let m = masker(&[]);
        let text = "Ask John about 8.8.8.8";
        let mut map = RequestMap::new();
        let mut spans = m.find(text, Level::Std).unwrap();
        spans.push(sp(text, "John", Kind::Person));
        let got = m.apply(text, spans, &mut map).unwrap();
        assert!(got.hits[0].boundary);
        assert!(!got.hits[1].boundary);
    }

    #[test]
    fn policy_follows_the_dictionary() {
        let a = masker(&[("Acme", Kind::Custom)]);
        let b = masker(&[("acme ", Kind::Custom)]);
        let c = masker(&[("Acme", Kind::Custom), ("Falcon", Kind::Custom)]);
        assert_eq!(a.policy(), b.policy());
        assert_ne!(a.policy(), c.policy());
        assert_ne!(a.policy(), masker(&[]).policy());
    }

    #[test]
    fn spans_glued_to_letters_still_round_trip() {
        let m = masker(&[]);
        let text = "xJohnSmithy";
        let spans = vec![
            Span::new(1, 5, Kind::Person, Tier::Model, "t"),
            Span::new(5, 10, Kind::Person, Tier::Model, "t"),
        ];
        let mut map = RequestMap::new();
        let got = m.apply(text, spans, &mut map).unwrap();
        assert_ne!(got.text, text);
        assert_eq!(map.rehydrate(&got.text), text);
    }

    #[test]
    fn spans_that_share_a_token_fall_back_to_codenames() {
        let m = masker(&[]);
        // "-Pw" and "Pw9@db.i" both map Pw, and one fake ends up inside the other
        let text = "x3t-Pw9@db.internal and y3t-Pw9@db.internal";
        let a = text.find("-Pw").unwrap();
        let b = text.rfind("Pw9@db.i").unwrap();
        let spans = vec![
            Span::new(a, a + 3, Kind::PathUser, Tier::Secret, "t"),
            Span::new(b, b + 8, Kind::PathUser, Tier::Secret, "t"),
        ];
        let mut map = RequestMap::new();
        let got = m.apply(text, spans, &mut map).unwrap();
        assert_eq!(map.rehydrate(&got.text), text);
    }

    #[test]
    fn model_tier_runs_only_at_full() {
        struct Always;
        impl Detector for Always {
            fn scan(&self, text: &str, _: Level, out: &mut Vec<Span>) -> Result<(), Error> {
                out.push(Span::new(
                    0,
                    text.len(),
                    Kind::Person,
                    Tier::Model,
                    "always",
                ));
                Ok(())
            }
        }
        let mut m = Masker::bare(Key::new([9; 32]));
        m.add(Tier::Model, Box::new(Always));
        assert!(m.find("Jane Roe", Level::Std).unwrap().is_empty());
        assert!(m.find("Jane Roe", Level::Lean).unwrap().is_empty());
        assert_eq!(m.find("Jane Roe", Level::Full).unwrap().len(), 1);
    }

    #[test]
    fn a_detector_error_fails_the_block() {
        struct Broken;
        impl Detector for Broken {
            fn scan(&self, _: &str, _: Level, _: &mut Vec<Span>) -> Result<(), Error> {
                Err(Error::Detect("boom".to_owned()))
            }
        }
        let mut m = masker(&[]);
        m.add(Tier::Pii, Box::new(Broken));
        let mut map = RequestMap::new();
        assert!(m.mask("sarah@acme-corp.com", Level::Std, &mut map).is_err());
        assert!(map.is_empty());
    }

    #[test]
    fn secrets_outrank_pii_inside_them() {
        let m = masker(&[]);
        // password@host reads as an email too
        let text = "postgres://ops:s3cr3t-Pw9@db.acme-corp.com:5432";
        let spans = m.find(text, Level::Std).unwrap();
        assert_eq!(spans.len(), 1, "{spans:?}");
        assert_eq!(spans[0].rule, "url-credentials");
        assert_eq!(&text[spans[0].start..spans[0].end], "s3cr3t-Pw9");
    }
}
