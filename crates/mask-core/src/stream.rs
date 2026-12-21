use crate::map::RequestMap;

/// Rehydrates a stream chunk by chunk. Holds back a tail that could still
/// turn into a fake, so the output matches a whole-text pass byte for byte.
pub struct Rehydrator<'a> {
    map: &'a RequestMap,
    buf: Vec<u8>,
    // last char before buf
    prev: Option<char>,
}

enum Next {
    Ch(char, usize),
    // cut off mid char
    Partial,
    Bad,
    End,
}

fn next_char(b: &[u8]) -> Next {
    let Some(&lead) = b.first() else {
        return Next::End;
    };
    let want = match lead {
        0x00..=0x7f => return Next::Ch(lead as char, 1),
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return Next::Bad,
    };
    let have = want.min(b.len());
    match std::str::from_utf8(&b[..have]) {
        Ok(s) => Next::Ch(s.chars().next().expect("one char"), want),
        Err(e) if e.error_len().is_none() => Next::Partial,
        Err(_) => Next::Bad,
    }
}

fn wordy(c: char) -> bool {
    c.is_alphanumeric()
}

impl<'a> Rehydrator<'a> {
    pub(crate) fn new(map: &'a RequestMap) -> Self {
        Rehydrator {
            map,
            buf: Vec::new(),
            prev: None,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        self.run(false)
    }

    /// flush what is left
    pub fn finish(mut self) -> Vec<u8> {
        self.run(true)
    }

    /// bytes held back right now
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    fn run(&mut self, eof: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buf.len());
        let mut s = 0;
        'scan: while s < self.buf.len() {
            let rest = &self.buf[s..];
            for &i in self.map.starting_with(rest[0]) {
                let e = &self.map.ents[i];
                let fake = e.fake.as_bytes();
                if e.boundary && self.prev.is_some_and(wordy) {
                    continue;
                }
                if rest.len() < fake.len() {
                    if !eof && fake.starts_with(rest) {
                        break 'scan;
                    }
                    continue;
                }
                if !rest.starts_with(fake) {
                    continue;
                }
                if e.boundary {
                    match next_char(&rest[fake.len()..]) {
                        Next::Ch(c, _) if wordy(c) => continue,
                        Next::End | Next::Partial if !eof => break 'scan,
                        _ => {}
                    }
                }
                out.extend_from_slice(e.real.as_bytes());
                s += fake.len();
                self.prev = e.fake.chars().next_back();
                continue 'scan;
            }
            match next_char(rest) {
                Next::Ch(c, n) => {
                    out.extend_from_slice(&rest[..n]);
                    self.prev = Some(c);
                    s += n;
                }
                Next::Partial if !eof => break,
                _ => {
                    out.push(rest[0]);
                    self.prev = None;
                    s += 1;
                }
            }
        }
        self.buf.drain(..s);
        out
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

    fn feed(m: &RequestMap, chunks: &[&[u8]]) -> (Vec<String>, String) {
        let mut s = m.stream();
        let mut parts = Vec::new();
        let mut all = Vec::new();
        for c in chunks {
            let out = s.push(c);
            parts.push(String::from_utf8_lossy(&out).into_owned());
            all.extend(out);
        }
        let tail = s.finish();
        parts.push(String::from_utf8_lossy(&tail).into_owned());
        all.extend(tail);
        (parts, String::from_utf8_lossy(&all).into_owned())
    }

    #[test]
    fn holds_a_split_fake() {
        let m = map(&[("nora@bluefin.com", "sarah@acme.com", false)]);
        let (parts, all) = feed(&m, &[b"mail no", b"ra@blue", b"fin.com now"]);
        assert_eq!(parts, ["mail ", "", "sarah@acme.com now", ""]);
        assert_eq!(all, "mail sarah@acme.com now");
    }

    #[test]
    fn lets_go_once_the_tail_cannot_match() {
        let m = map(&[("nora@bluefin.com", "sarah@acme.com", false)]);
        let (parts, _) = feed(&m, &[b"say no", b"thing"]);
        assert_eq!(parts, ["say ", "nothing", ""]);
    }

    #[test]
    fn plain_text_passes_straight_through() {
        let m = map(&[("zzz", "r", false)]);
        let (parts, _) = feed(&m, &[b"hello ", b"world"]);
        assert_eq!(parts, ["hello ", "world", ""]);
    }

    #[test]
    fn waits_for_the_char_after_a_name() {
        let m = map(&[("Marcus", "John", true)]);
        let (parts, all) = feed(&m, &[b"hi Marcus", b"on and Marcus", b"!"]);
        assert_eq!(parts, ["hi ", "Marcuson and ", "John!", ""]);
        assert_eq!(all, "hi Marcuson and John!");
        let (_, all) = feed(&m, &[b"hi Marcus"]);
        assert_eq!(all, "hi John");
    }

    #[test]
    fn waits_when_a_longer_fake_is_still_open() {
        let m = map(&[("ab", "1", false), ("abcd", "2", false)]);
        let (parts, _) = feed(&m, &[b"ab", b"cd"]);
        assert_eq!(parts, ["", "2", ""]);
        let (parts, _) = feed(&m, &[b"ab", b"cx"]);
        assert_eq!(parts, ["", "1cx", ""]);
        let (_, all) = feed(&m, &[b"abc"]);
        assert_eq!(all, "1c");
    }

    #[test]
    fn split_inside_a_multibyte_char() {
        let m = map(&[("Zoë", "Ann", true), ("naïve", "x", false)]);
        let text = "é Zoë naïve Zoëé".as_bytes();
        let whole = m.rehydrate("é Zoë naïve Zoëé");
        assert_eq!(whole, "é Ann x Zoëé");
        for cut in 0..=text.len() {
            let (_, all) = feed(&m, &[&text[..cut], &text[cut..]]);
            assert_eq!(all, whole, "cut at {cut}");
        }
        for cut in 0..text.len() {
            let chunks: Vec<&[u8]> = text.chunks(cut + 1).collect();
            let (_, all) = feed(&m, &chunks);
            assert_eq!(all, whole, "chunks of {}", cut + 1);
        }
    }

    #[test]
    fn bad_bytes_pass_through() {
        let m = map(&[("ab", "X", false)]);
        let mut s = m.stream();
        let mut out = s.push(&[0xff, b'a', b'b', 0xc3]);
        out.extend(s.finish());
        assert_eq!(out, [0xff, b'X', 0xc3]);
    }

    #[test]
    fn pending_counts_the_held_tail() {
        let m = map(&[("abc", "X", false)]);
        let mut s = m.stream();
        assert_eq!(s.push(b"zzab"), b"zz");
        assert_eq!(s.pending(), 2);
    }
}
