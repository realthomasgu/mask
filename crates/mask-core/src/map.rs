use std::collections::HashMap;

use zeroize::Zeroize;

use crate::stream::{Swap, Tail};

pub(crate) struct Ent {
    pub fake: String,
    pub real: String,
    /// needs non-word chars on both sides to match
    pub boundary: bool,
    /// case or format variant, not something mask put in the text
    pub variant: bool,
}

/// fake to real, for one request. Lives in memory and wipes itself.
#[derive(Default)]
pub struct RequestMap {
    pub(crate) ents: Vec<Ent>,
    idx: HashMap<String, usize>,
    // ent ids by first byte of the fake, longest first
    first: Vec<Vec<usize>>,
}

impl RequestMap {
    pub fn new() -> RequestMap {
        RequestMap::default()
    }

    pub fn len(&self) -> usize {
        self.ents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ents.is_empty()
    }

    pub fn get(&self, fake: &str) -> Option<&str> {
        self.idx.get(fake).map(|&i| self.ents[i].real.as_str())
    }

    /// real values mask swapped out, variants left out
    pub fn reals(&self) -> impl Iterator<Item = &str> {
        self.ents
            .iter()
            .filter(|e| !e.variant)
            .map(|e| e.real.as_str())
    }

    /// true if this fake already stands for some other real value
    pub(crate) fn taken(&self, fake: &str, real: &str) -> bool {
        self.idx
            .get(fake)
            .is_some_and(|&i| !self.ents[i].variant && self.ents[i].real != real)
    }

    /// false if the fake is taken. A variant never replaces anything.
    pub(crate) fn insert(&mut self, fake: &str, real: &str, boundary: bool, variant: bool) -> bool {
        if fake.is_empty() || fake == real {
            return false;
        }
        if let Some(&i) = self.idx.get(fake) {
            let e = &mut self.ents[i];
            if e.real == real {
                e.boundary &= boundary;
                e.variant &= variant;
                return true;
            }
            if e.variant && !variant {
                e.real.zeroize();
                e.real = real.to_owned();
                e.boundary = boundary;
                e.variant = false;
                return true;
            }
            return false;
        }
        let id = self.ents.len();
        self.ents.push(Ent {
            fake: fake.to_owned(),
            real: real.to_owned(),
            boundary,
            variant,
        });
        self.idx.insert(fake.to_owned(), id);
        if self.first.is_empty() {
            self.first = vec![Vec::new(); 256];
        }
        let ents = &self.ents;
        let slot = &mut self.first[fake.as_bytes()[0] as usize];
        let at = slot.partition_point(|&j| ents[j].fake.len() >= fake.len());
        slot.insert(at, id);
        true
    }

    pub(crate) fn merge(&mut self, other: &RequestMap) {
        for e in &other.ents {
            self.insert(&e.fake, &e.real, e.boundary, e.variant);
        }
    }

    pub(crate) fn starting_with(&self, b: u8) -> &[usize] {
        self.first.get(b as usize).map_or(&[], Vec::as_slice)
    }

    pub fn stream(&self) -> crate::Rehydrator<'_> {
        crate::Rehydrator::new(self)
    }

    pub fn rehydrate(&self, text: &str) -> String {
        if self.is_empty() {
            return text.to_owned();
        }
        let mut s = self.stream();
        let mut out = s.push(text.as_bytes());
        out.extend(s.finish());
        String::from_utf8(out).expect("utf8 in, utf8 out")
    }

    /// same, plus where each real value landed
    pub fn rehydrate_logged(&self, text: &str) -> (String, Vec<Swap>) {
        let mut t = Tail::logged();
        let mut out = t.push(self, text.as_bytes());
        out.extend(t.finish(self));
        let out = String::from_utf8(out).expect("utf8 in, utf8 out");
        (out, t.swaps(self))
    }

    /// Stretches of `text` that read as one of our fakes. Sending them out
    /// as they are would bring back the wrong value.
    pub fn literals(&self, text: &str) -> Vec<(usize, usize)> {
        if self.is_empty() {
            return Vec::new();
        }
        let (_, swaps) = self.rehydrate_logged(text);
        // log offsets are in the output, walk them back to the input
        let mut shift = 0isize;
        swaps
            .iter()
            .map(|s| {
                let start = (s.start as isize + shift) as usize;
                shift += s.fake.len() as isize - (s.end - s.start) as isize;
                (start, start + s.fake.len())
            })
            .collect()
    }

    pub(crate) fn edge(&self, fake: &str) -> Option<bool> {
        self.idx.get(fake).map(|&i| self.ents[i].boundary)
    }

    /// (real, fake, needs word edges) for each value mask swapped out
    pub(crate) fn real_edges(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        self.ents
            .iter()
            .filter(|e| !e.variant)
            .map(|e| (e.real.as_str(), e.fake.as_str(), e.boundary))
    }
}

impl Drop for RequestMap {
    fn drop(&mut self) {
        for e in &mut self.ents {
            e.real.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str, bool)]) -> RequestMap {
        let mut m = RequestMap::new();
        for (f, r, b) in pairs {
            assert!(m.insert(f, r, *b, false));
        }
        m
    }

    #[test]
    fn swaps_fakes_back() {
        let m = map(&[("nora@bluefin-labs.com", "sarah@acme.com", false)]);
        assert_eq!(
            m.rehydrate("mail nora@bluefin-labs.com today"),
            "mail sarah@acme.com today"
        );
        assert_eq!(m.rehydrate("nothing here"), "nothing here");
    }

    #[test]
    fn longest_fake_wins() {
        let m = map(&[("ab", "1", false), ("abc", "2", false), ("b", "3", false)]);
        assert_eq!(m.rehydrate("abc ab b xab"), "2 1 3 x1");
    }

    #[test]
    fn name_tokens_need_word_edges() {
        let m = map(&[("Marcus", "John", true)]);
        assert_eq!(m.rehydrate("Marcus, Marcus."), "John, John.");
        assert_eq!(m.rehydrate("Marcuson xMarcus"), "Marcuson xMarcus");
        assert_eq!(m.rehydrate("/home/Marcus/x_Marcus"), "/home/John/x_John");
        assert_eq!(m.rehydrate("éMarcus Marcusé"), "éMarcus Marcusé");
    }

    #[test]
    fn falls_back_to_a_shorter_fake_when_edges_fail() {
        let m = map(&[("Marcus", "John", true), ("Mar", "X", false)]);
        assert_eq!(m.rehydrate("Marcuson"), "Xcuson");
    }

    #[test]
    fn output_is_not_rescanned() {
        let m = map(&[("aa", "bb", false), ("bb", "cc", false)]);
        assert_eq!(m.rehydrate("aabb"), "bbcc");
    }

    #[test]
    fn taken_fakes_are_refused() {
        let mut m = map(&[("f", "one", false)]);
        assert!(m.insert("f", "one", false, false));
        assert!(!m.insert("f", "two", false, false));
        assert!(!m.insert("same", "same", false, false));
        assert!(!m.insert("", "x", false, false));
        assert_eq!(m.get("f"), Some("one"));
        assert!(m.taken("f", "two"));
        assert!(!m.taken("f", "one"));
    }

    #[test]
    fn real_entry_replaces_a_variant() {
        let mut m = RequestMap::new();
        assert!(m.insert("marcus", "john", true, true));
        assert!(!m.insert("marcus", "bob", true, true));
        assert!(!m.taken("marcus", "pete"));
        assert!(m.insert("marcus", "pete", true, false));
        assert_eq!(m.get("marcus"), Some("pete"));
        assert_eq!(m.reals().collect::<Vec<_>>(), ["pete"]);
    }

    #[test]
    fn literals_come_back_in_input_offsets() {
        let m = map(&[("Marcus", "Jo", true), ("n@b.io", "sarah@acme.com", false)]);
        let text = "é Marcus, n@b.io Marcusx Marcus";
        let got: Vec<&str> = m
            .literals(text)
            .into_iter()
            .map(|(s, e)| &text[s..e])
            .collect();
        assert_eq!(got, ["Marcus", "n@b.io", "Marcus"]);
        assert!(m.literals("nothing").is_empty());
        assert!(RequestMap::new().literals(text).is_empty());
    }

    #[test]
    fn merge_keeps_existing_entries() {
        let mut a = map(&[("f1", "r1", false)]);
        let b = map(&[("f1", "other", false), ("f2", "r2", false)]);
        a.merge(&b);
        assert_eq!(a.get("f1"), Some("r1"));
        assert_eq!(a.get("f2"), Some("r2"));
    }
}
