use aho_corasick::{AhoCorasick, AhoCorasickBuilder, Input, MatchKind};

use crate::span::{Detector, Error, Kind, Level, Span, Tier};

#[derive(Clone, Debug)]
pub struct Term {
    pub text: String,
    pub kind: Kind,
    /// replacement picked by the user
    pub fixed: Option<String>,
}

impl Term {
    pub fn new(text: &str, kind: Kind) -> Term {
        Term {
            text: text.to_owned(),
            kind,
            fixed: None,
        }
    }
}

/// Whole word, case blind matching over user and environment terms.
pub struct Dict {
    ac: Option<AhoCorasick>,
    terms: Vec<Term>,
}

impl Dict {
    pub fn new(terms: Vec<Term>) -> Result<Dict, Error> {
        let mut seen = std::collections::HashSet::new();
        let terms: Vec<Term> = terms
            .into_iter()
            .map(|mut t| {
                t.text = t.text.trim().to_owned();
                t
            })
            .filter(|t| t.text.chars().filter(|c| c.is_alphanumeric()).count() >= 2)
            .filter(|t| seen.insert(t.text.to_lowercase()))
            .collect();
        if terms.is_empty() {
            return Ok(Dict { ac: None, terms });
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(terms.iter().map(|t| t.text.as_str()))
            .map_err(|e| Error::Detect(e.to_string()))?;
        Ok(Dict {
            ac: Some(ac),
            terms,
        })
    }

    pub fn len(&self) -> usize {
        self.terms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }
}

impl Detector for Dict {
    fn scan(&self, text: &str, _level: Level, out: &mut Vec<Span>) -> Result<(), Error> {
        let Some(ac) = &self.ac else {
            return Ok(());
        };
        let mut at = 0;
        while let Some(m) = ac.find(Input::new(text).span(at..text.len())) {
            let (s, e) = (m.start(), m.end());
            let prev = text[..s].chars().next_back();
            let next = text[e..].chars().next();
            let term = &self.terms[m.pattern().as_usize()];
            let whole = !prev.is_some_and(char::is_alphanumeric)
                && !next.is_some_and(char::is_alphanumeric);
            // short terms only count inside a path or an email
            let short = term.text.chars().count() < 4;
            let anchored = matches!(prev, Some('/' | '\\' | '@')) || next == Some('@');
            if whole && (!short || anchored) {
                let mut span = Span::new(s, e, term.kind, Tier::Dict, "dictionary");
                span.fixed = term.fixed.clone();
                out.push(span);
                at = e;
            } else {
                at = s + text[s..].chars().next().map_or(1, char::len_utf8);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(terms: &[&str]) -> Dict {
        Dict::new(terms.iter().map(|t| Term::new(t, Kind::Custom)).collect()).unwrap()
    }

    fn scan<'a>(d: &Dict, text: &'a str) -> Vec<&'a str> {
        let mut out = Vec::new();
        d.scan(text, Level::Std, &mut out).unwrap();
        out.iter().map(|s| &text[s.start..s.end]).collect()
    }

    #[test]
    fn whole_words_in_any_case() {
        let d = dict(&["Project Falcon", "Acme"]);
        assert_eq!(
            scan(&d, "PROJECT FALCON at acme, (Acme) and project falcon."),
            ["PROJECT FALCON", "acme", "Acme", "project falcon"]
        );
        assert!(scan(&d, "Acmeology macme project falcons").is_empty());
    }

    #[test]
    fn longest_term_wins() {
        let d = dict(&["Acme", "Acme Holdings"]);
        assert_eq!(
            scan(&d, "Acme Holdings and Acme"),
            ["Acme Holdings", "Acme"]
        );
    }

    #[test]
    fn a_rejected_match_does_not_hide_the_next_one() {
        let d = dict(&["anna", "nabu"]);
        assert_eq!(scan(&d, "annabu nabu"), ["nabu"]);
    }

    #[test]
    fn short_terms_need_a_path_or_an_email() {
        let d = dict(&["tg", "Ann"]);
        assert_eq!(
            scan(&d, "/home/tg/x tg@host.io C:\\Users\\tg ann@x.io x@ann.io"),
            ["tg", "tg", "tg", "ann", "ann"]
        );
        assert!(scan(&d, "tg said hi to Ann, a tg-bot").is_empty());
    }

    #[test]
    fn terms_carry_kind_and_choice() {
        let mut t = Term::new("Project Falcon", Kind::Custom);
        t.fixed = Some("Project Kestrel".to_owned());
        let d = Dict::new(vec![t, Term::new("thomas", Kind::PathUser)]).unwrap();
        let mut out = Vec::new();
        d.scan("thomas runs project falcon", Level::Std, &mut out)
            .unwrap();
        assert_eq!(out[0].kind, Kind::PathUser);
        assert_eq!(out[0].tier, Tier::Dict);
        assert_eq!(out[1].fixed.as_deref(), Some("Project Kestrel"));
    }

    #[test]
    fn junk_terms_are_dropped() {
        let d = dict(&["", " ", "x", "--", "Acme", "acme", " ACME "]);
        assert_eq!(d.len(), 1);
        assert!(dict(&[]).is_empty());
        assert!(scan(&dict(&[]), "anything").is_empty());
    }

    #[test]
    fn non_ascii_neighbours() {
        let d = dict(&["Chloé", "Acme"]);
        assert_eq!(scan(&d, "é Chloé, Acme"), ["Chloé", "Acme"]);
        assert!(scan(&d, "éAcme Acmeé").is_empty());
    }
}
