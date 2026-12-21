use crate::map::RequestMap;
use crate::span::Kind;
use crate::stream::Swap;
use crate::surrogate;

const VERSION: u8 = 1;
const NO_KIND: u8 = 0xff;

/// Packs a layout for the cache. Offsets and fakes, no real text.
pub fn encode(swaps: &[Swap]) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend((swaps.len() as u32).to_le_bytes());
    for s in swaps {
        out.extend((s.start as u32).to_le_bytes());
        out.extend((s.end as u32).to_le_bytes());
        out.push(u8::from(s.boundary) | u8::from(s.variant) << 1);
        out.push(s.kind.map_or(NO_KIND, Kind::code));
        out.extend((s.fake.len() as u32).to_le_bytes());
        out.extend(s.fake.as_bytes());
    }
    out
}

pub fn decode(mut b: &[u8]) -> Option<Vec<Swap>> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, rest) = b.split_at_checked(n)?;
        *b = rest;
        Some(head)
    }
    fn num(b: &mut &[u8]) -> Option<usize> {
        let raw = take(b, 4)?;
        Some(u32::from_le_bytes(raw.try_into().ok()?) as usize)
    }
    if take(&mut b, 1)? != [VERSION] {
        return None;
    }
    let n = num(&mut b)?;
    let mut out = Vec::new();
    for _ in 0..n {
        let start = num(&mut b)?;
        let end = num(&mut b)?;
        let flags = take(&mut b, 1)?[0];
        let kind = match take(&mut b, 1)?[0] {
            NO_KIND => None,
            c => Some(Kind::from_code(c)?),
        };
        let len = num(&mut b)?;
        let fake = std::str::from_utf8(take(&mut b, len)?).ok()?.to_owned();
        out.push(Swap {
            start,
            end,
            fake,
            boundary: flags & 1 != 0,
            variant: flags & 2 != 0,
            kind,
        });
    }
    b.is_empty().then_some(out)
}

/// Puts the fakes of a stored layout back into `text` and teaches `map`
/// the pairs. None if the layout does not fit this text or this map.
pub fn replay(text: &str, swaps: &[Swap], map: &mut RequestMap) -> Option<String> {
    if swaps.is_empty() {
        return Some(text.to_owned());
    }
    let mut local = RequestMap::new();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for s in swaps {
        if s.start < at || s.end <= s.start {
            return None;
        }
        let real = text.get(s.start..s.end)?;
        out.push_str(text.get(at..s.start)?);
        if map.taken(&s.fake, real) || !local.insert(&s.fake, real, s.boundary, s.variant) {
            return None;
        }
        if let Some(kind) = s.kind {
            for (vf, vr, b) in surrogate::variants(kind, &s.fake, real) {
                if !text.contains(&vf) && !map.taken(&vf, &vr) {
                    local.insert(&vf, &vr, b, true);
                }
            }
        }
        out.push_str(&s.fake);
        at = s.end;
    }
    out.push_str(text.get(at..)?);
    if local.rehydrate(&out) != text {
        return None;
    }
    map.merge(&local);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, Level, Masker};

    fn layout(hits: &[crate::Hit]) -> Vec<Swap> {
        hits.iter()
            .map(|h| Swap {
                start: h.span.start,
                end: h.span.end,
                fake: h.fake.clone(),
                boundary: h.boundary,
                variant: false,
                kind: Some(h.span.kind),
            })
            .collect()
    }

    #[test]
    fn layouts_survive_the_trip_to_bytes() {
        let swaps = vec![
            Swap {
                start: 3,
                end: 9,
                fake: "nora@bluefin.io".to_owned(),
                boundary: false,
                variant: false,
                kind: Some(Kind::Email),
            },
            Swap {
                start: 12,
                end: 14,
                fake: "Zoë".to_owned(),
                boundary: true,
                variant: true,
                kind: None,
            },
        ];
        let bytes = encode(&swaps);
        assert_eq!(decode(&bytes), Some(swaps));
        assert_eq!(decode(&encode(&[])), Some(Vec::new()));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
        assert_eq!(decode(&[9, 0, 0, 0, 0]), None);
        assert_eq!(decode(&[]), None);
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(decode(&long), None);
    }

    #[test]
    fn replay_gives_the_same_block_and_map() {
        let m = Masker::new(Key::new([9; 32]), Vec::new()).unwrap();
        let text = "mail sarah.chen@acme-corp.com from 8.8.8.8, twice 8.8.8.8";
        let mut first = RequestMap::new();
        let masked = m.mask(text, Level::Std, &mut first).unwrap();
        let stored = encode(&layout(&masked.hits));

        let mut again = RequestMap::new();
        let out = replay(text, &decode(&stored).unwrap(), &mut again).unwrap();
        assert_eq!(out, masked.text);
        assert_eq!(again.rehydrate(&out), text);
        // the model may write the address in caps
        let caps = masked.hits[0].fake.to_uppercase();
        assert_eq!(again.rehydrate(&caps), "SARAH.CHEN@ACME-CORP.COM");
    }

    #[test]
    fn replay_refuses_what_does_not_fit() {
        let swap = |start, end, fake: &str| Swap {
            start,
            end,
            fake: fake.to_owned(),
            boundary: false,
            variant: false,
            kind: None,
        };
        let mut map = RequestMap::new();
        // off the end, backwards, mid char
        assert!(replay("abc", &[swap(1, 9, "x")], &mut map).is_none());
        assert!(replay("abcdef", &[swap(3, 5, "x"), swap(1, 2, "y")], &mut map).is_none());
        assert!(replay("é!", &[swap(1, 2, "x")], &mut map).is_none());
        // the fake already stands for something else
        assert!(replay("one", &[swap(0, 3, "f")], &mut map).is_some());
        assert!(replay("two", &[swap(0, 3, "f")], &mut map).is_none());
        assert_eq!(map.len(), 1);
        // the text already holds the fake somewhere else
        let mut map = RequestMap::new();
        assert!(replay("ab x", &[swap(0, 2, "x")], &mut map).is_none());
        assert!(map.is_empty());
    }
}
