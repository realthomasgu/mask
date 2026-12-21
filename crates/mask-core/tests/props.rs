// round trip, chunking and determinism. All values here are made up.

use mask_core::{Key, Kind, Level, Masker, RequestMap, Span, Term, Tier, resolve};
use proptest::collection::vec;
use proptest::prelude::*;

const KINDS: [Kind; 14] = [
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
const TIERS: [Tier; 4] = [Tier::Secret, Tier::Dict, Tier::Pii, Tier::Model];

const SNIPPETS: &[&str] = &[
    "sarah.chen@acme-corp.com",
    "bob@gmail.com",
    "John Smith",
    "Dr. Maria de la Cruz",
    "+1 (415) 555-0132",
    "+44 20 7946 0958",
    "415-555-0132",
    "4111 1111 1111 1111",
    "536-90-4399",
    "GB82 WEST 1234 5698 7654 32",
    "8.8.8.8",
    "2606:4700:4700::1111",
    "/Users/thomas/src",
    "/home/j.doe/work",
    "DB_PASSWORD=hunter2hunter2",
    "token: \"q7Rz2LmX9vKp4TnB8wYc3HdF6sJg1ZaE\"",
    "AKIAIOSFODNN7EXAMPLE",
    "postgres://app:s3cr3t-Pw9@db.internal:5432/main",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLWJ5dGVz",
    "Project Falcon",
    "1428 Elm Street",
    "Acme",
];

fn key() -> Key {
    Key::new([3; 32])
}

fn masker() -> Masker {
    let terms = vec![
        Term::new("Project Falcon", Kind::Custom),
        Term::new("Acme", Kind::Custom),
        Term::new("thomas", Kind::PathUser),
    ];
    Masker::new(key(), terms).unwrap()
}

fn text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        4 => "[a-zA-Z]{1,8}",
        3 => "[ \n\t.,;:/@_=\"'-]{1,3}",
        2 => "[0-9]{1,6}",
        1 => any::<char>().prop_map(|c| c.to_string()),
        1 => "[éüñß中🙂]{1,2}",
        3 => prop::sample::select(SNIPPETS).prop_map(str::to_owned),
    ];
    vec(piece, 0..24).prop_map(|v| v.concat())
}

type RawSpan = (usize, usize, usize, usize);

fn raw_spans() -> impl Strategy<Value = Vec<RawSpan>> {
    vec(
        (0..1000usize, 0..300usize, 0..KINDS.len(), 0..TIERS.len()),
        0..8,
    )
}

fn floor(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

// any detector output, as long as it sits on char boundaries
fn spans(text: &str, raw: &[RawSpan]) -> Vec<Span> {
    raw.iter()
        .map(|&(at, len, k, t)| {
            let s = floor(text, at * text.len() / 1000);
            let e = floor(text, s + 1 + len * text.len() / 1000);
            Span::new(s, e, KINDS[k], TIERS[t], "prop")
        })
        .collect()
}

fn stream(map: &RequestMap, bytes: &[u8], cuts: &[usize]) -> Vec<u8> {
    let mut cuts: Vec<usize> = cuts.iter().map(|c| c % (bytes.len() + 1)).collect();
    cuts.sort();
    let mut s = map.stream();
    let mut out = Vec::new();
    let mut at = 0;
    for c in cuts {
        out.extend(s.push(&bytes[at..c]));
        at = c;
    }
    out.extend(s.push(&bytes[at..]));
    out.extend(s.finish());
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn round_trip_for_any_detector_output(text in text(), raw in raw_spans()) {
        let m = Masker::bare(key());
        let mut map = RequestMap::new();
        let got = m.apply(&text, spans(&text, &raw), &mut map).unwrap();
        prop_assert_eq!(&map.rehydrate(&got.text), &text);
        for h in &got.hits {
            prop_assert_ne!(&h.fake, &text[h.span.start..h.span.end]);
        }
    }

    #[test]
    fn round_trip_with_the_real_detectors(text in text()) {
        let mut map = RequestMap::new();
        let got = masker().mask(&text, Level::Std, &mut map).unwrap();
        prop_assert_eq!(&map.rehydrate(&got.text), &text);
        // a second block on the same map still comes back
        let again = format!("{text} and once more");
        let got = masker().mask(&again, Level::Std, &mut map).unwrap();
        let mut fresh = RequestMap::new();
        masker().mask(&again, Level::Std, &mut fresh).unwrap();
        prop_assert_eq!(fresh.rehydrate(&got.text), again);
    }

    #[test]
    fn any_chunking_matches_the_whole_text(
        text in text(),
        raw in raw_spans(),
        extra in vec((0..8usize, 0..4usize, "[a-zA-Zé .]{0,3}"), 0..10),
        cuts in vec(0..4000usize, 0..12),
    ) {
        let m = Masker::bare(key());
        let mut map = RequestMap::new();
        let got = m.apply(&text, spans(&text, &raw), &mut map).unwrap();
        // a reply that quotes fakes whole, recased, cut short and glued to letters
        let mut reply = got.text.clone();
        for (i, form, glue) in &extra {
            let Some(h) = got.hits.get(i % got.hits.len().max(1)) else { break };
            reply.push_str(glue);
            match form {
                0 => reply.push_str(&h.fake),
                1 => reply.push_str(&h.fake.to_lowercase()),
                2 => reply.push_str(&h.fake.to_uppercase()),
                _ => reply.push_str(&h.fake[..floor(&h.fake, h.fake.len() / 2)]),
            }
        }
        let whole = map.rehydrate(&reply);
        let chunked = stream(&map, reply.as_bytes(), &cuts);
        prop_assert_eq!(String::from_utf8_lossy(&chunked), whole);
    }

    #[test]
    fn chunking_holds_for_raw_bytes(bytes in vec(any::<u8>(), 0..64), cuts in vec(0..4000usize, 0..8)) {
        let m = Masker::bare(key());
        let text = "Zoë and John Smith";
        let mut map = RequestMap::new();
        let spans = vec![
            Span::new(0, 4, Kind::Person, Tier::Model, "prop"),
            Span::new(9, 19, Kind::Person, Tier::Model, "prop"),
        ];
        let got = m.apply(text, spans, &mut map).unwrap();
        let mut input = bytes.clone();
        input.extend(got.text.as_bytes());
        input.extend(&bytes);
        let mut s = map.stream();
        let mut whole = s.push(&input);
        whole.extend(s.finish());
        prop_assert_eq!(stream(&map, &input, &cuts), whole);
    }

    #[test]
    fn same_key_same_output(text in text(), raw in raw_spans()) {
        let run = || {
            let mut map = RequestMap::new();
            let a = masker().mask(&text, Level::Std, &mut map).unwrap();
            let b = Masker::bare(key()).apply(&text, spans(&text, &raw), &mut map).unwrap();
            let fakes: Vec<String> = a.hits.into_iter().chain(b.hits).map(|h| h.fake).collect();
            (a.text, b.text, fakes)
        };
        prop_assert_eq!(run(), run());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn resolved_spans_are_sorted_and_disjoint(text in text(), raw in raw_spans()) {
        let got = resolve(&text, spans(&text, &raw));
        for w in got.windows(2) {
            prop_assert!(w[0].end <= w[1].start);
        }
        for s in &got {
            prop_assert!(s.start < s.end && text.get(s.start..s.end).is_some());
        }
    }

    #[test]
    fn another_key_gives_other_fakes(text in text()) {
        let other = Masker::new(Key::new([4; 32]), Vec::new()).unwrap();
        let mut m1 = RequestMap::new();
        let mut m2 = RequestMap::new();
        let a = masker().mask(&text, Level::Std, &mut m1).unwrap();
        let b = other.mask(&text, Level::Std, &mut m2).unwrap();
        if a.hits.iter().any(|h| h.span.rule != "dictionary" && h.fake.len() > 8) {
            prop_assert_ne!(a.text, b.text);
        }
    }
}
