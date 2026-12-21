use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use crate::draw::{Draw, Key};
use crate::secrets;
use crate::span::Kind;

static GIVEN: LazyLock<Vec<&str>> =
    LazyLock::new(|| include_str!("../data/given.txt").lines().collect());
static SURNAMES: LazyLock<Vec<&str>> =
    LazyLock::new(|| include_str!("../data/surnames.txt").lines().collect());
static GIVEN_SET: LazyLock<HashSet<String>> =
    LazyLock::new(|| GIVEN.iter().map(|n| n.to_lowercase()).collect());
static NAME_SET: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let all = GIVEN.iter().chain(SURNAMES.iter());
    all.map(|n| n.to_lowercase()).collect()
});

#[rustfmt::skip]
const ADJ: &[&str] = &[
    "amber", "arctic", "ashen", "azure", "brisk", "bronze", "cobalt", "copper", "coral",
    "crimson", "dusky", "ember", "feral", "frosty", "gilded", "golden", "hollow", "indigo",
    "ivory", "lunar", "mellow", "misty", "nimble", "noble", "ochre", "olive", "quiet", "rapid",
    "russet", "rustic", "sable", "sandy", "scarlet", "silent", "silver", "slate", "solar",
    "stark", "steady", "stormy", "tawny", "umber", "velvet", "vivid", "windy", "wintry",
];

#[rustfmt::skip]
const NOUN: &[&str] = &[
    "kestrel", "osprey", "heron", "condor", "egret", "finch", "gannet", "harrier", "ibis",
    "jackdaw", "lapwing", "magpie", "merlin", "nuthatch", "oriole", "petrel", "plover",
    "puffin", "quail", "starling", "thrush", "alder", "aspen", "birch", "cedar", "cypress",
    "hawthorn", "juniper", "larch", "linden", "poplar", "rowan", "spruce", "sycamore",
    "willow", "agate", "basalt", "beryl", "flint", "garnet", "granite", "jasper", "obsidian",
    "quartz", "shale", "topaz", "zircon", "bluff", "canyon", "delta", "fjord", "glacier",
    "gorge", "harbor", "inlet", "isthmus", "lagoon", "prairie", "ridge", "summit", "tundra",
    "badger", "bison", "cougar", "coyote", "dingo", "ferret", "gazelle", "ibex", "jackal",
    "lemur", "marten", "ocelot", "otter", "panther", "stoat", "tapir", "walrus", "wombat",
    "anchor", "beacon", "compass", "harpoon", "lantern", "sextant", "trellis", "bastion",
    "citadel", "rampart", "turret", "comet", "meteor", "nebula", "pulsar", "quasar", "zenith",
    "bluefin", "marlin", "minnow", "sturgeon", "tarpon",
];

const SUFFIX: &[&str] = &[
    "labs",
    "works",
    "systems",
    "group",
    "tech",
    "soft",
    "data",
    "cloud",
    "logic",
    "partners",
    "digital",
    "studio",
    "media",
    "networks",
    "analytics",
    "dynamics",
];

const FREEMAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "me.com",
    "yahoo.com",
    "proton.me",
    "protonmail.com",
];

// mailbox names that say nothing about a person
#[rustfmt::skip]
const ROLES: &[&str] = &[
    "info", "support", "admin", "sales", "contact", "hello", "help", "noreply", "no", "reply",
    "team", "office", "billing", "hr", "jobs", "careers", "press", "security", "abuse",
    "postmaster", "webmaster", "root", "mail", "dev", "ops",
];

// titles and particles stay as they are
#[rustfmt::skip]
const PARTICLES: &[&str] = &[
    "mr", "mrs", "ms", "miss", "mx", "dr", "prof", "sir", "jr", "sr", "ii", "iii", "iv",
    "van", "von", "der", "den", "de", "del", "della", "di", "da", "la", "le", "bin", "ibn",
    "al", "el", "st",
];

#[rustfmt::skip]
const STREET: &[&str] = &[
    "st", "street", "ave", "avenue", "rd", "road", "blvd", "boulevard", "ln", "lane", "dr",
    "drive", "ct", "court", "pl", "place", "way", "sq", "square", "ter", "terrace", "hwy",
    "highway", "pkwy", "parkway", "cir", "circle", "trail", "row", "close", "crescent",
];

pub(crate) struct Fake {
    pub text: String,
    pub boundary: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Lower,
    Upper,
    Title,
}

fn case_of(s: &str) -> Case {
    let up = s.chars().filter(|c| c.is_uppercase()).count();
    let low = s.chars().filter(|c| c.is_lowercase()).count();
    if up == 0 {
        Case::Lower
    } else if low == 0 && up > 1 {
        Case::Upper
    } else {
        Case::Title
    }
}

/// first letter of each word up, the rest down
pub(crate) fn title(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start = true;
    for c in s.chars() {
        if start {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        start = !c.is_alphabetic();
    }
    out
}

fn recase(s: &str, case: Case) -> String {
    match case {
        Case::Lower => s.to_lowercase(),
        Case::Upper => s.to_uppercase(),
        Case::Title => title(s),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Run {
    Alpha,
    Digit,
    Other,
}

fn runs(s: &str) -> Vec<(Run, &str)> {
    let class = |c: char| {
        if c.is_alphabetic() {
            Run::Alpha
        } else if c.is_ascii_digit() {
            Run::Digit
        } else {
            Run::Other
        }
    };
    let mut out = Vec::new();
    let mut from = 0;
    let mut cur = None;
    for (i, c) in s.char_indices() {
        let k = class(c);
        if cur.is_some_and(|p| p != k) {
            out.push((cur.unwrap(), &s[from..i]));
            from = i;
        }
        cur = Some(k);
    }
    if let Some(k) = cur {
        out.push((k, &s[from..]));
    }
    out
}

fn words(s: &str) -> Vec<&str> {
    runs(s)
        .into_iter()
        .filter(|(k, _)| *k == Run::Alpha)
        .map(|(_, w)| w)
        .collect()
}

fn digits(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

/// One name token. The same token gets the same fake in any context.
fn name(key: &Key, tok: &str, n: u32) -> String {
    let low = tok.to_lowercase();
    let mut d = Draw::new(key, "name", &low, n);
    if tok.chars().count() == 1 {
        // an initial, shift it so it never maps to itself
        let from = match low.as_bytes() {
            [c @ b'a'..=b'z'] => c - b'a',
            _ => 25,
        };
        let c = (b'a' + (from + 1 + d.below(25) as u8) % 26) as char;
        return recase(&c.to_string(), case_of(tok));
    }
    let list = if GIVEN_SET.contains(&low) {
        &GIVEN
    } else {
        &SURNAMES
    };
    recase(d.pick(list), case_of(tok))
}

fn person(key: &Key, s: &str, n: u32) -> String {
    let mut out = String::new();
    for (k, r) in runs(s) {
        if k == Run::Alpha && !PARTICLES.contains(&r.to_lowercase().as_str()) {
            out.push_str(&name(key, r, n));
        } else {
            out.push_str(r);
        }
    }
    out
}

fn handle(key: &Key, s: &str, n: u32, keep_roles: bool) -> String {
    let mut out = String::new();
    for (k, r) in runs(s) {
        if k == Run::Alpha && !(keep_roles && ROLES.contains(&r.to_lowercase().as_str())) {
            out.push_str(&name(key, r, n));
        } else {
            out.push_str(r);
        }
    }
    out
}

fn domain(key: &Key, dom: &str, n: u32) -> String {
    let low = dom.to_lowercase();
    if FREEMAIL.contains(&low.as_str()) {
        return dom.to_owned();
    }
    let labels: Vec<&str> = low.split('.').collect();
    let two = labels.len() >= 3
        && labels[labels.len() - 1].len() == 2
        && ["co", "com", "org", "net", "ac", "gov", "edu"].contains(&labels[labels.len() - 2]);
    let keep = if labels.len() < 2 {
        0
    } else if two {
        2
    } else {
        1
    };
    let mut d = Draw::new(key, "domain", &low, n);
    let mut out = format!("{}-{}", d.pick(NOUN), d.pick(SUFFIX));
    for l in &labels[labels.len() - keep..] {
        out.push('.');
        out.push_str(l);
    }
    if case_of(dom) == Case::Upper {
        out = out.to_uppercase();
    }
    out
}

fn email(key: &Key, s: &str, n: u32) -> Option<String> {
    let (local, dom) = s.rsplit_once('@')?;
    let d = domain(key, dom, n);
    // machine made mailboxes get scrambled, names would look silly
    let nums = local.bytes().filter(u8::is_ascii_digit).count();
    if local.len() >= 12 && nums * 3 >= local.len() {
        let mut l = String::new();
        scramble(&mut Draw::new(key, "mailbox", local, n), local, &mut l);
        return Some(format!("{l}@{d}"));
    }
    let mut l = handle(key, local, n, true);
    if l == local && d == dom {
        l = handle(key, local, n, false);
    }
    Some(format!("{l}@{d}"))
}

fn cc_len(d: &str) -> usize {
    const TWO: &[&str] = &[
        "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46",
        "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
        "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
    ];
    if d.starts_with('1') || d.starts_with('7') {
        1
    } else if d.len() >= 2 && TWO.contains(&&d[..2]) {
        2
    } else {
        3
    }
}

/// puts new digits into the digit slots of `shape`
fn refill(shape: &str, new: &str) -> String {
    let mut it = new.chars();
    shape
        .chars()
        .map(|c| {
            if c.is_ascii_digit() {
                it.next().unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}

fn phone_digits(key: &Key, s: &str, n: u32) -> Option<String> {
    let ds = digits(s);
    if ds.len() < 7 {
        return None;
    }
    let plus = s.trim_start().starts_with('+');
    let keep = if plus {
        cc_len(&ds).min(ds.len() - 4)
    } else {
        0
    };
    let seed = if plus { format!("+{ds}") } else { ds.clone() };
    let mut d = Draw::new(key, "phone", &seed, n);
    let mut out = ds[..keep].to_owned();
    for (i, c) in ds[keep..].chars().enumerate() {
        out.push(match (i, c) {
            (0, '0') => '0',
            (0, _) => (b'2' + d.below(8) as u8) as char,
            _ => d.digit(),
        });
    }
    Some(out)
}

fn phone(key: &Key, s: &str, n: u32) -> Option<String> {
    Some(refill(s, &phone_digits(key, s, n)?))
}

pub(crate) fn luhn_ok(ds: &str) -> bool {
    let mut sum = 0;
    for (i, c) in ds.bytes().rev().enumerate() {
        let mut v = (c - b'0') as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    !ds.is_empty() && sum % 10 == 0
}

fn card(key: &Key, s: &str, n: u32) -> Option<String> {
    let ds = digits(s);
    if ds.len() < 12 {
        return None;
    }
    let mut d = Draw::new(key, "card", &ds, n);
    let mut out = ds[..1].to_owned();
    for _ in 1..ds.len() - 1 {
        out.push(d.digit());
    }
    let check = (0..10u8)
        .map(|c| (b'0' + c) as char)
        .find(|c| luhn_ok(&format!("{out}{c}")))?;
    out.push(check);
    Some(refill(s, &out))
}

fn ssn(key: &Key, s: &str, n: u32) -> Option<String> {
    let ds = digits(s);
    if ds.len() != 9 {
        return None;
    }
    let mut d = Draw::new(key, "ssn", &ds, n);
    // the ssa hands out no area number from 900 up
    let new = format!(
        "{}{:02}{:04}",
        900 + d.below(100),
        1 + d.below(99),
        1 + d.below(9999)
    );
    Some(refill(s, &new))
}

pub(crate) fn mod97(iban: &str) -> Option<u32> {
    if iban.len() < 5 || !iban.is_ascii() {
        return None;
    }
    let mut rem = 0u32;
    for c in iban[4..].chars().chain(iban[..4].chars()) {
        let v = c.to_digit(36)?;
        rem = if v > 9 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    Some(rem)
}

fn iban(key: &Key, s: &str, n: u32) -> Option<String> {
    let norm: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();
    if norm.len() < 8 || !norm.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let mut d = Draw::new(key, "iban", &norm, n);
    let body: String = norm[4..]
        .chars()
        .map(|c| if c.is_ascii_digit() { d.digit() } else { c })
        .collect();
    let rem = mod97(&format!("{}00{body}", &norm[..2]))?;
    let new = format!("{}{:02}{body}", &norm[..2], 98 - rem);
    // letters keep their case, digits and check digits come from `new`
    let mut it = new.chars();
    Some(
        s.chars()
            .map(|c| {
                if c.is_whitespace() {
                    return c;
                }
                let f = it.next().unwrap_or(c);
                if c.is_ascii_lowercase() {
                    f.to_ascii_lowercase()
                } else {
                    f
                }
            })
            .collect(),
    )
}

fn ip(key: &Key, s: &str, n: u32) -> Option<String> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        let mut d = Draw::new(key, "ip", &v4.to_string(), n);
        // 198.18.0.0/15 is set aside for benchmarks
        let fake = Ipv4Addr::new(198, 18 + d.below(2) as u8, d.byte(), 1 + d.below(254) as u8);
        return Some(fake.to_string());
    }
    let v6 = s.parse::<Ipv6Addr>().ok()?;
    let mut d = Draw::new(key, "ip", &v6.to_string(), n);
    let mut seg = [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0];
    for s in &mut seg[2..] {
        *s = 1 + d.below(0xfffe) as u16;
    }
    Some(Ipv6Addr::from(seg).to_string())
}

/// Swaps each letter and digit for another of the same class.
fn scramble(d: &mut Draw, s: &str, out: &mut String) {
    // keep hex looking like hex
    let hex = s.len() >= 16
        && !s
            .chars()
            .any(|c| matches!(c, 'g'..='z' | 'G'..='Z') || !c.is_ascii());
    let mut esc = false;
    for c in s.chars() {
        // leave \n and friends alone
        if esc || c == '\\' {
            esc = !esc && c == '\\';
            out.push(c);
            continue;
        }
        out.push(match c {
            '0'..='9' => d.digit(),
            'a'..='z' if hex => (b'a' + d.below(6) as u8) as char,
            'A'..='Z' if hex => (b'A' + d.below(6) as u8) as char,
            c if c.is_uppercase() => (b'A' + d.below(26) as u8) as char,
            c if c.is_alphabetic() => (b'a' + d.below(26) as u8) as char,
            c => c,
        });
    }
}

fn opaque(key: &Key, kind: Kind, s: &str, n: u32) -> String {
    let mut d = Draw::new(key, kind.name(), s, n);
    let mut out = String::with_capacity(s.len());
    let keep = match kind {
        Kind::Secret => secrets::prefix_len(s),
        // header stays, payload and signature go
        Kind::Jwt => s.find('.').map_or(0, |i| i + 1),
        _ => 0,
    };
    if kind == Kind::Pem {
        // keep the BEGIN and END lines
        let head = s
            .find("-----\n")
            .or(s.find("-----\\n"))
            .or(s.find("----- "));
        let tail = s.rfind("-----END");
        if let (Some(h), Some(t)) = (head, tail)
            && h + 5 <= t
        {
            out.push_str(&s[..h + 5]);
            scramble(&mut d, &s[h + 5..t], &mut out);
            out.push_str(&s[t..]);
            return out;
        }
    }
    out.push_str(&s[..keep]);
    scramble(&mut d, &s[keep..], &mut out);
    out
}

fn address(key: &Key, s: &str, n: u32) -> String {
    let mut out = String::new();
    let mut past_street = false;
    for (k, r) in runs(s) {
        let low = r.to_lowercase();
        match k {
            Run::Digit => {
                let mut d = Draw::new(key, "housenr", r, n);
                for i in 0..r.len() {
                    out.push(if i == 0 {
                        (b'1' + d.below(9) as u8) as char
                    } else {
                        d.digit()
                    });
                }
            }
            Run::Alpha if STREET.contains(&low.as_str()) => {
                past_street = true;
                out.push_str(r);
            }
            Run::Alpha if !past_street && r.chars().count() > 2 => {
                let mut d = Draw::new(key, "street", &low, n);
                out.push_str(&recase(d.pick(&SURNAMES), case_of(r)));
            }
            _ => out.push_str(r),
        }
    }
    out
}

fn codename(key: &Key, s: &str, n: u32) -> String {
    let rs = runs(s);
    let count = rs.iter().filter(|(k, _)| *k == Run::Alpha).count();
    let mut d = Draw::new(key, "custom", &s.to_lowercase(), n);
    if count < 2 {
        return recase(d.pick(NOUN), case_of(s));
    }
    // reuse the separator between the first two words
    let first = rs.iter().position(|(k, _)| *k == Run::Alpha).unwrap_or(0);
    let sep = match rs.get(first + 1) {
        Some((Run::Other, sep)) => sep,
        _ => "",
    };
    let (a, b) = (d.pick(ADJ), d.pick(NOUN));
    recase(&format!("{a}{sep}{b}"), case_of(s))
}

/// last resort, always differs from the input
pub(crate) fn fallback(key: &Key, s: &str, n: u32) -> Fake {
    let mut d = Draw::new(key, "fallback", s, n);
    Fake {
        text: format!("{}-{}", d.pick(ADJ), d.pick(NOUN)),
        boundary: true,
    }
}

pub(crate) fn fixed(real: &str, choice: &str) -> Fake {
    let text = match case_of(real) {
        Case::Lower if real.chars().any(char::is_alphabetic) => choice.to_lowercase(),
        Case::Upper => choice.to_uppercase(),
        _ => choice.to_owned(),
    };
    Fake {
        text,
        boundary: true,
    }
}

pub(crate) fn fake(key: &Key, kind: Kind, real: &str, n: u32) -> Fake {
    let alnum = real.chars().filter(|c| c.is_alphanumeric()).count();
    let shaped = match kind {
        Kind::Email => email(key, real, n),
        Kind::Phone => phone(key, real, n),
        Kind::Card => card(key, real, n),
        Kind::Ssn => ssn(key, real, n),
        Kind::Iban => iban(key, real, n),
        Kind::Ip => ip(key, real, n),
        _ => None,
    };
    if let Some(text) = shaped {
        return Fake {
            text,
            boundary: false,
        };
    }
    let words = !words(real).is_empty();
    match kind {
        Kind::Person if words => Fake {
            text: person(key, real, n),
            boundary: true,
        },
        Kind::PathUser if words => Fake {
            text: handle(key, real, n, false),
            boundary: true,
        },
        Kind::Address if alnum >= 4 => Fake {
            text: address(key, real, n),
            boundary: true,
        },
        Kind::Custom if words => Fake {
            text: codename(key, real, n),
            boundary: true,
        },
        // too short to scramble into something that will not show up by chance
        _ if alnum < 6 => fallback(key, real, n),
        _ => Fake {
            text: opaque(key, kind, real, n),
            boundary: false,
        },
    }
}

type Pairs = Vec<(String, String, bool)>;

fn cases(f: &str, r: &str, b: bool, out: &mut Pairs) {
    out.push((f.to_lowercase(), r.to_lowercase(), b));
    out.push((f.to_uppercase(), r.to_uppercase(), b));
    out.push((title(f), title(r), b));
}

// per word pairs, so a lone surname still maps back
fn tokens(f: &str, r: &str, min: usize, out: &mut Pairs) {
    let (fw, rw) = (words(f), words(r));
    if fw.len() != rw.len() {
        return;
    }
    for (a, b) in fw.into_iter().zip(rw) {
        if a != b && b.chars().count() >= min && NAME_SET.contains(&a.to_lowercase()) {
            out.push((a.to_owned(), b.to_owned(), true));
            cases(a, b, true, out);
        }
    }
}

/// Extra forms the model may write a fake in, each with the real form it maps to.
pub(crate) fn variants(kind: Kind, fake: &str, real: &str) -> Pairs {
    let mut out = Vec::new();
    match kind {
        Kind::Person | Kind::PathUser => {
            cases(fake, real, true, &mut out);
            tokens(fake, real, 2, &mut out);
        }
        Kind::Custom | Kind::Address => cases(fake, real, true, &mut out),
        Kind::Email => {
            out.push((fake.to_lowercase(), real.to_lowercase(), false));
            out.push((fake.to_uppercase(), real.to_uppercase(), false));
            out.push((fake.replace('@', "%40"), real.replace('@', "%40"), false));
            if let (Some((fl, fd)), Some((rl, rd))) = (fake.rsplit_once('@'), real.rsplit_once('@'))
            {
                out.push((fd.to_owned(), rd.to_owned(), false));
                tokens(fl, rl, 3, &mut out);
            }
        }
        Kind::Phone => {
            let (fd, rd) = (digits(fake), digits(real));
            if fd.len() >= 7 {
                if real.trim_start().starts_with('+') {
                    out.push((format!("+{fd}"), format!("+{rd}"), false));
                }
                out.push((fd, rd, false));
            }
        }
        _ => {}
    }
    out.retain(|(f, r, _)| f != fake && f != r);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::new([42; 32])
    }

    fn f(kind: Kind, real: &str) -> String {
        fake(&key(), kind, real, 0).text
    }

    fn shape(s: &str) -> String {
        s.chars()
            .map(|c| match c {
                c if c.is_ascii_digit() => '9',
                c if c.is_uppercase() => 'A',
                c if c.is_alphabetic() => 'a',
                c => c,
            })
            .collect()
    }

    #[test]
    fn lists_are_loaded_and_clean() {
        assert_eq!(GIVEN.len(), 2000);
        assert_eq!(SURNAMES.len(), 5000);
        for n in GIVEN.iter().chain(SURNAMES.iter()) {
            assert!(
                n.len() >= 3 && n.chars().all(|c| c.is_ascii_alphabetic()),
                "{n}"
            );
            assert_eq!(*n, title(n));
        }
        for w in ADJ.iter().chain(NOUN).chain(SUFFIX) {
            assert!(w.chars().all(|c| c.is_ascii_lowercase()), "{w}");
        }
    }

    #[test]
    fn person_maps_token_by_token() {
        let full = f(Kind::Person, "John Smith");
        let (g, s) = full.split_once(' ').unwrap();
        assert_ne!(g, "John");
        assert_ne!(s, "Smith");
        assert_eq!(f(Kind::Person, "Smith"), s);
        assert_eq!(f(Kind::Person, "Mr. Smith"), format!("Mr. {s}"));
        assert_eq!(f(Kind::Person, "JOHN"), g.to_uppercase());
        assert_eq!(f(Kind::Person, "john"), g.to_lowercase());
        assert_eq!(f(Kind::Person, "Smith, John"), format!("{s}, {g}"));
        // a known given name draws from the given list
        assert!(GIVEN.contains(&g));
        assert!(SURNAMES.contains(&s));
    }

    #[test]
    fn person_keeps_initials_short() {
        let got = f(Kind::Person, "J. Smith");
        assert_eq!(shape(&got)[..3], *"A. ");
    }

    #[test]
    fn email_follows_the_person_rule() {
        let got = f(Kind::Email, "sarah.chen42@acme-corp.com");
        let (local, dom) = got.split_once('@').unwrap();
        let name = f(Kind::Person, "Sarah Chen")
            .to_lowercase()
            .replace(' ', ".");
        assert_eq!(local, format!("{name}42"));
        assert!(dom.ends_with(".com") && dom != "acme-corp.com", "{dom}");
        assert_eq!(dom.matches('-').count(), 1);
        // same domain, same fake
        let other = f(Kind::Email, "bob@acme-corp.com");
        assert_eq!(other.split_once('@').unwrap().1, dom);
    }

    #[test]
    fn email_keeps_freemail_and_roles() {
        assert!(f(Kind::Email, "sarah.chen@gmail.com").ends_with("@gmail.com"));
        assert!(f(Kind::Email, "support@acme-corp.com").starts_with("support@"));
        assert!(f(Kind::Email, "x@shop.acme.co.uk").ends_with(".co.uk"));
        assert_ne!(f(Kind::Email, "info@gmail.com"), "info@gmail.com");
        // a hex mailbox keeps its shape
        let real = "91e558e08baa7196b50ac2f86702824c@o1.ingest.acme.io";
        let got = f(Kind::Email, real);
        let local = got.split_once('@').unwrap().0;
        assert!(
            local.len() == 32 && local.chars().all(|c| c.is_ascii_hexdigit()),
            "{got}"
        );
    }

    #[test]
    fn phone_keeps_country_code_and_grouping() {
        for real in [
            "+1 (415) 555-0132",
            "+44 20 7946 0958",
            "+4915123456789",
            "(415) 555-0132",
            "415.555.0132",
            "07700 900123",
        ] {
            let got = f(Kind::Phone, real);
            assert_eq!(shape(&got), shape(real), "{real}");
            assert_ne!(got, real);
        }
        assert!(f(Kind::Phone, "+44 20 7946 0958").starts_with("+44 "));
        assert!(f(Kind::Phone, "+4915123456789").starts_with("+49"));
        assert!(f(Kind::Phone, "+1 (415) 555-0132").starts_with("+1 ("));
        assert!(f(Kind::Phone, "07700 900123").starts_with('0'));
        // same number in another format gives the same digits
        assert_eq!(
            digits(&f(Kind::Phone, "415-555-0132")),
            digits(&f(Kind::Phone, "(415) 555-0132"))
        );
    }

    #[test]
    fn card_keeps_first_digit_length_and_luhn() {
        for real in [
            "4111 1111 1111 1111",
            "5500-0000-0000-0004",
            "378282246310005",
        ] {
            let got = f(Kind::Card, real);
            assert_eq!(shape(&got), shape(real));
            assert_eq!(got.as_bytes()[0], real.as_bytes()[0]);
            assert!(luhn_ok(&digits(&got)), "{got}");
            assert_ne!(got, real);
        }
    }

    #[test]
    fn ssn_lands_in_an_unissued_area() {
        let got = f(Kind::Ssn, "536-90-4399");
        assert_eq!(shape(&got), "999-99-9999");
        assert!(got.starts_with('9'));
        assert_eq!(shape(&f(Kind::Ssn, "536904399")), "999999999");
    }

    #[test]
    fn iban_keeps_country_and_checks_out() {
        for real in ["GB82 WEST 1234 5698 7654 32", "DE89370400440532013000"] {
            let got = f(Kind::Iban, real);
            assert_eq!(shape(&got), shape(real));
            assert_eq!(got[..2], real[..2]);
            assert_ne!(got, real);
            assert_eq!(mod97(&got.replace(' ', "")), Some(1), "{got}");
        }
        assert!(f(Kind::Iban, "GB82 WEST 1234 5698 7654 32").contains("WEST"));
    }

    #[test]
    fn ip_lands_in_reserved_ranges() {
        let v4: Ipv4Addr = f(Kind::Ip, "8.8.8.8").parse().unwrap();
        assert!(v4.octets()[0] == 198 && (18..=19).contains(&v4.octets()[1]));
        let v6: Ipv6Addr = f(Kind::Ip, "2606:4700:4700::1111").parse().unwrap();
        assert_eq!(v6.segments()[..2], [0x2001, 0xdb8]);
        // different spellings of one address agree
        assert_eq!(
            f(Kind::Ip, "2606:4700:4700:0:0:0:0:1111"),
            f(Kind::Ip, "2606:4700:4700::1111")
        );
    }

    #[test]
    fn secret_keeps_prefix_and_shape() {
        let real = "AKIAIOSFODNN7EXAMPLE";
        let got = f(Kind::Secret, real);
        assert!(got.starts_with("AKIA"));
        assert_eq!(shape(&got), shape(real));
        assert_ne!(got, real);

        let real = format!("ghp_{}", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6");
        let got = f(Kind::Secret, &real);
        assert!(got.starts_with("ghp_"));
        assert_eq!(shape(&got), shape(&real));
    }

    #[test]
    fn hex_stays_hex() {
        let real = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
        let got = f(Kind::Password, real);
        assert!(got.chars().all(|c| c.is_ascii_hexdigit()), "{got}");
        assert_eq!(got.len(), real.len());
        assert_ne!(got, real);
    }

    #[test]
    fn jwt_keeps_the_header() {
        let real = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLWJ5dGVz";
        let got = f(Kind::Jwt, real);
        assert!(got.starts_with("eyJhbGciOiJIUzI1NiJ9."));
        assert_eq!(shape(&got), shape(real));
        assert_ne!(got, real);
    }

    #[test]
    fn pem_keeps_the_frame() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        let real = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----");
        let got = f(Kind::Pem, &real);
        assert!(got.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(got.ends_with("\n-----END PRIVATE KEY-----"));
        assert_eq!(shape(&got), shape(&real));
        assert!(!got.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"));

        // literal backslash n, as in a .env file
        let real = real.replace('\n', "\\n");
        let got = f(Kind::Pem, &real);
        assert_eq!(got.matches("\\n").count(), 3);
        assert!(got.starts_with("-----BEGIN PRIVATE KEY-----\\n"));
    }

    #[test]
    fn password_keeps_length_and_classes() {
        let real = "Tr0ub4dor&3-horse";
        let got = f(Kind::Password, real);
        assert_eq!(shape(&got), shape(real));
        assert_ne!(got, real);
    }

    #[test]
    fn address_keeps_the_suffix() {
        let got = f(Kind::Address, "1428 Elm Street, Springfield");
        assert_eq!(shape(&got)[..5], *"9999 ");
        assert!(got.contains(" Street, Springfield"), "{got}");
        assert!(!got.contains("Elm") && !got.starts_with("1428"));
    }

    #[test]
    fn username_is_a_lowercase_name() {
        let got = f(Kind::PathUser, "thomas");
        assert!(got.chars().all(|c| c.is_ascii_lowercase()));
        assert_eq!(got, f(Kind::Person, "Thomas").to_lowercase());
        assert!(f(Kind::PathUser, "jsmith2").ends_with('2'));
    }

    #[test]
    fn custom_terms_get_a_codename() {
        let got = f(Kind::Custom, "Project Falcon");
        let ws: Vec<&str> = got.split(' ').collect();
        assert_eq!(ws.len(), 2, "{got}");
        assert_eq!(got, title(&got));
        assert_eq!(f(Kind::Custom, "project falcon"), got.to_lowercase());
        assert_eq!(f(Kind::Custom, "PROJECT FALCON"), got.to_uppercase());
        assert!(f(Kind::Custom, "project-falcon").contains('-'));
        assert!(!f(Kind::Custom, "Falcon").contains(' '));
    }

    #[test]
    fn user_choice_follows_case() {
        assert_eq!(
            fixed("Project Falcon", "Project Kestrel").text,
            "Project Kestrel"
        );
        assert_eq!(
            fixed("project falcon", "Project Kestrel").text,
            "project kestrel"
        );
        assert_eq!(
            fixed("PROJECT FALCON", "Project Kestrel").text,
            "PROJECT KESTREL"
        );
    }

    #[test]
    fn odd_input_still_gets_a_fake() {
        for kind in [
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
        ] {
            for real in [
                "a", "7", "é1", "x y", "12-34", "@", "a@", "@b", "+", "-----", "..a",
            ] {
                let got = fake(&key(), kind, real, 0);
                assert!(!got.text.is_empty(), "{kind:?} {real:?}");
                if real.chars().any(char::is_alphanumeric) {
                    assert_ne!(got.text, real, "{kind:?} {real:?}");
                }
            }
        }
    }

    #[test]
    fn counter_gives_another_fake() {
        let k = key();
        for (kind, real) in [
            (Kind::Person, "John Smith"),
            (Kind::Email, "sarah.chen@acme-corp.com"),
            (Kind::Phone, "+1 (415) 555-0132"),
            (Kind::Secret, "AKIAIOSFODNN7EXAMPLE"),
        ] {
            assert_ne!(fake(&k, kind, real, 0).text, fake(&k, kind, real, 1).text);
        }
    }

    #[test]
    fn variants_cover_case_and_format() {
        let has = |v: &[(String, String, bool)], f: &str, r: &str| {
            v.iter().any(|(a, b, _)| a == f && b == r)
        };
        let v = variants(Kind::Person, "Marcus Parris", "John Smith");
        assert!(has(&v, "marcus parris", "john smith"));
        assert!(has(&v, "MARCUS PARRIS", "JOHN SMITH"));
        assert!(has(&v, "Parris", "Smith"));
        assert!(has(&v, "marcus", "john"));
        assert!(v.iter().all(|(_, _, b)| *b));

        let v = variants(
            Kind::Email,
            "nora.parris@bluefin-labs.com",
            "sarah.chen@acme.com",
        );
        assert!(has(&v, "bluefin-labs.com", "acme.com"));
        assert!(has(
            &v,
            "nora.parris%40bluefin-labs.com",
            "sarah.chen%40acme.com"
        ));
        assert!(has(
            &v,
            "NORA.PARRIS@BLUEFIN-LABS.COM",
            "SARAH.CHEN@ACME.COM"
        ));
        assert!(has(&v, "Nora", "Sarah"));
        assert!(has(&v, "parris", "chen"));
        // scrambled letters are not names, so no word pairs
        let v = variants(Kind::Email, "9xq1zzk@bluefin-labs.com", "4ab7cde@acme.com");
        assert!(v.iter().all(|(_, _, b)| !*b));

        let v = variants(Kind::Phone, "+1 (628) 555-0199", "+1 (415) 555-0132");
        assert!(has(&v, "16285550199", "14155550132"));
        assert!(has(&v, "+16285550199", "+14155550132"));

        assert!(variants(Kind::Secret, "AKIAxxxx", "AKIAyyyy").is_empty());
    }
}
