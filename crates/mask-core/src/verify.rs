use std::ops::Range;

use aho_corasick::AhoCorasick;

use crate::engine::Masker;
use crate::map::RequestMap;
use crate::span::Error;

/// Last look at text on its way out. Knows each real value of the request
/// and each dictionary term.
pub struct Verifier<'a> {
    masker: &'a Masker,
    ac: Option<AhoCorasick>,
    // per real value, its word edge rule and its fake
    edges: Vec<bool>,
    fakes: Vec<String>,
}

impl<'a> Verifier<'a> {
    pub fn new(masker: &'a Masker, map: &RequestMap) -> Result<Verifier<'a>, Error> {
        let mut reals = Vec::new();
        let mut edges = Vec::new();
        let mut fakes = Vec::new();
        for (real, fake, edge) in map.real_edges() {
            reals.push(real);
            edges.push(edge);
            fakes.push(fake.to_owned());
        }
        let ac = if reals.is_empty() {
            None
        } else {
            Some(AhoCorasick::new(&reals).map_err(|e| Error::Detect(e.to_string()))?)
        };
        Ok(Verifier {
            masker,
            ac,
            edges,
            fakes,
        })
    }

    // each place a real value of the request shows up, with the pattern id
    fn reals<'t>(&'t self, text: &'t str) -> impl Iterator<Item = (usize, usize, usize)> + 't {
        let found = self
            .ac
            .iter()
            .flat_map(move |ac| ac.find_overlapping_iter(text));
        found.filter_map(move |m| {
            let (s, e, id) = (m.start(), m.end(), m.pattern().as_usize());
            if self.edges[id] {
                let prev = text[..s].chars().next_back();
                let next = text[e..].chars().next();
                if prev.is_some_and(char::is_alphanumeric)
                    || next.is_some_and(char::is_alphanumeric)
                {
                    return None;
                }
            }
            Some((s, e, id))
        })
    }

    /// Known values in text that has not been masked yet, each with the
    /// fake it already has.
    pub fn known(&self, text: &str) -> Vec<(Range<usize>, String)> {
        self.reals(text)
            .map(|(s, e, id)| (s..e, self.fakes[id].clone()))
            .collect()
    }

    /// True if a real value or a term sits in `text` outside the `fakes`
    /// ranges. A fake may spell a real value by chance, that is no leak.
    pub fn leaks(&self, text: &str, fakes: &[Range<usize>]) -> Result<bool, Error> {
        let inside = |s: usize, e: usize| fakes.iter().any(|f| f.start <= s && e <= f.end);
        if self.reals(text).any(|(s, e, _)| !inside(s, e)) {
            return Ok(true);
        }
        let mut spans = Vec::new();
        self.masker.dict_spans(text, &mut spans)?;
        Ok(spans.iter().any(|s| !inside(s.start, s.end)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, Kind, Level, Term};

    fn masker() -> Masker {
        let terms = vec![
            Term::new("Project Falcon", Kind::Custom),
            Term::new("thomas", Kind::PathUser),
        ];
        Masker::new(Key::new([9; 32]), terms).unwrap()
    }

    #[test]
    fn masked_text_is_clean_and_the_original_is_not() {
        let m = masker();
        let text = "mail sarah@acme-corp.com about Project Falcon from /Users/thomas/x";
        let mut map = RequestMap::new();
        let out = m.mask(text, Level::Std, &mut map).unwrap();
        let v = Verifier::new(&m, &map).unwrap();
        assert!(!v.leaks(&out.text, &[]).unwrap());
        assert!(v.leaks(text, &[]).unwrap());
        assert!(v.leaks("cc sarah@acme-corp.com", &[]).unwrap());
        assert!(v.leaks("PROJECT FALCON ships", &[]).unwrap());
        assert!(!v.leaks("nothing to see", &[]).unwrap());
    }

    #[test]
    fn names_need_word_edges_and_other_values_do_not() {
        let m = masker();
        let mut map = RequestMap::new();
        m.mask("/Users/sarah/x key 8.8.8.8", Level::Std, &mut map)
            .unwrap();
        let v = Verifier::new(&m, &map).unwrap();
        assert!(v.leaks("ask sarah.", &[]).unwrap());
        assert!(!v.leaks("sarahs and xsarah", &[]).unwrap());
        assert!(v.leaks("x8.8.8.8x", &[]).unwrap());
    }

    #[test]
    fn a_hit_inside_a_fake_is_fine() {
        let m = masker();
        let map = RequestMap::new();
        let v = Verifier::new(&m, &map).unwrap();
        let text = "hi Thomas, bye thomas";
        assert!(v.leaks(text, &[]).unwrap());
        let first = 3..9;
        assert!(v.leaks(text, std::slice::from_ref(&first)).unwrap());
        assert!(!v.leaks(text, &[3..9, 15..21]).unwrap());
        // only part of the hit is covered
        assert!(v.leaks(text, &[3..9, 16..21]).unwrap());
    }

    #[test]
    fn known_values_come_with_their_fakes() {
        let m = masker();
        let mut map = RequestMap::new();
        let out = m
            .mask("PASSWORD=hunter2hunter2", Level::Std, &mut map)
            .unwrap();
        let v = Verifier::new(&m, &map).unwrap();
        let text = "try hunter2hunter2 or xhunter2hunter2";
        let got = v.known(text);
        assert_eq!(got.len(), 2);
        assert_eq!(&text[got[0].0.clone()], "hunter2hunter2");
        assert_eq!(got[0].1, out.hits[0].fake);
        assert!(v.known("nothing").is_empty());
    }

    #[test]
    fn empty_map_and_no_terms() {
        let m = Masker::new(Key::new([9; 32]), Vec::new()).unwrap();
        let map = RequestMap::new();
        let v = Verifier::new(&m, &map).unwrap();
        assert!(!v.leaks("sarah@acme-corp.com", &[]).unwrap());
    }
}
