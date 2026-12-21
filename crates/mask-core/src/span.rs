use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Secret,
    Jwt,
    Pem,
    Password,
    Email,
    Phone,
    Card,
    Ssn,
    Iban,
    Ip,
    PathUser,
    Person,
    Address,
    Custom,
}

impl Kind {
    // codes go to disk, so add new kinds at the end
    const ALL: [Kind; 14] = [
        Kind::Secret,
        Kind::Jwt,
        Kind::Pem,
        Kind::Password,
        Kind::Email,
        Kind::Phone,
        Kind::Card,
        Kind::Ssn,
        Kind::Iban,
        Kind::Ip,
        Kind::PathUser,
        Kind::Person,
        Kind::Address,
        Kind::Custom,
    ];

    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Option<Kind> {
        Kind::ALL.get(code as usize).copied()
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Secret => "secret",
            Kind::Jwt => "jwt",
            Kind::Pem => "pem",
            Kind::Password => "password",
            Kind::Email => "email",
            Kind::Phone => "phone",
            Kind::Card => "card",
            Kind::Ssn => "ssn",
            Kind::Iban => "iban",
            Kind::Ip => "ip",
            Kind::PathUser => "username",
            Kind::Person => "person",
            Kind::Address => "address",
            Kind::Custom => "custom",
        }
    }
}

// resolver rank, first wins
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Secret,
    Dict,
    Pii,
    Model,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// tier 1 to 3 without the entropy rule
    Lean,
    /// tier 1 to 3
    Std,
    /// everything
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    pub tier: Tier,
    pub rule: &'static str,
    /// replacement picked by the user
    pub fixed: Option<String>,
}

impl Span {
    pub fn new(start: usize, end: usize, kind: Kind, tier: Tier, rule: &'static str) -> Span {
        Span {
            start,
            end,
            kind,
            tier,
            rule,
            fixed: None,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Detect(String),
    /// no fake survived the round trip check
    Collision,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Detect(why) => write!(f, "detector failed, {why}"),
            Error::Collision => f.write_str("no usable fake for a value"),
        }
    }
}

impl std::error::Error for Error {}

pub trait Detector: Send + Sync {
    fn scan(&self, text: &str, level: Level, out: &mut Vec<Span>) -> Result<(), Error>;
}

/// Drops junk spans and settles overlaps. Result is sorted and disjoint.
pub fn resolve(text: &str, mut spans: Vec<Span>) -> Vec<Span> {
    spans.retain(|s| {
        s.start < s.end
            && s.end <= text.len()
            && text.is_char_boundary(s.start)
            && text.is_char_boundary(s.end)
            && text[s.start..s.end].chars().any(char::is_alphanumeric)
    });
    // stable, so the first detector wins an exact tie
    spans.sort_by_key(|s| (s.tier, Reverse(s.end - s.start), s.start));
    let mut kept: BTreeMap<usize, Span> = BTreeMap::new();
    for s in spans {
        let clash = kept
            .range(..s.end)
            .next_back()
            .is_some_and(|(_, k)| k.end > s.start);
        if !clash {
            kept.insert(s.start, s);
        }
    }
    kept.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(start: usize, end: usize, tier: Tier) -> Span {
        Span::new(start, end, Kind::Custom, tier, "t")
    }

    fn ranges(v: &[Span]) -> Vec<(usize, usize)> {
        v.iter().map(|s| (s.start, s.end)).collect()
    }

    #[test]
    fn kind_codes_round_trip() {
        for (i, k) in Kind::ALL.iter().enumerate() {
            assert_eq!(k.code() as usize, i);
            assert_eq!(Kind::from_code(k.code()), Some(*k));
        }
        assert_eq!(Kind::from_code(200), None);
    }

    #[test]
    fn secret_beats_dict_beats_pii_beats_model() {
        let text = "abcdefghij";
        let got = resolve(
            text,
            vec![
                sp(0, 6, Tier::Model),
                sp(2, 5, Tier::Pii),
                sp(3, 5, Tier::Dict),
                sp(4, 8, Tier::Secret),
            ],
        );
        assert_eq!(ranges(&got), [(4, 8)]);

        let got = resolve(text, vec![sp(0, 4, Tier::Model), sp(2, 6, Tier::Pii)]);
        assert_eq!(ranges(&got), [(2, 6)]);
        let got = resolve(text, vec![sp(0, 4, Tier::Pii), sp(2, 6, Tier::Dict)]);
        assert_eq!(ranges(&got), [(2, 6)]);
    }

    #[test]
    fn longer_span_wins_a_tie() {
        let got = resolve(
            "abcdefghij",
            vec![
                sp(0, 3, Tier::Pii),
                sp(1, 9, Tier::Pii),
                sp(9, 10, Tier::Pii),
            ],
        );
        assert_eq!(ranges(&got), [(1, 9), (9, 10)]);
    }

    #[test]
    fn junk_spans_go() {
        let text = "aé -- b";
        let got = resolve(
            text,
            vec![
                sp(3, 3, Tier::Pii),
                sp(5, 2, Tier::Pii),
                sp(0, 99, Tier::Pii),
                sp(1, 2, Tier::Pii),
                sp(4, 6, Tier::Pii),
                sp(0, 1, Tier::Pii),
            ],
        );
        assert_eq!(ranges(&got), [(0, 1)]);
    }

    #[test]
    fn output_is_sorted() {
        let got = resolve(
            "abcdefghij",
            vec![
                sp(7, 9, Tier::Model),
                sp(0, 2, Tier::Model),
                sp(3, 5, Tier::Secret),
            ],
        );
        assert_eq!(ranges(&got), [(0, 2), (3, 5), (7, 9)]);
    }
}
