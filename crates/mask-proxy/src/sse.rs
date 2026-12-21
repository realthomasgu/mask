// server-sent events, cut on blank lines. Raw bytes stay as they came.

pub(crate) struct Event {
    /// the whole event with its blank line
    pub raw: Vec<u8>,
    pub name: String,
    pub data: String,
}

#[derive(Default)]
pub(crate) struct Sse {
    buf: Vec<u8>,
    // bytes of buf already checked for an event end
    seen: usize,
}

// end of the line that starts at `at`, as (text end, next line start).
// None if the line is still open. A lone \r at the very end stays open,
// a \n may follow it.
fn line(buf: &[u8], at: usize) -> Option<(usize, usize)> {
    let i = at + buf[at..].iter().position(|&b| b == b'\n' || b == b'\r')?;
    if buf[i] == b'\n' {
        return Some((i, i + 1));
    }
    match buf.get(i + 1) {
        Some(b'\n') => Some((i, i + 2)),
        Some(_) => Some((i, i + 1)),
        None => None,
    }
}

fn parse(raw: Vec<u8>) -> Event {
    let mut name = String::new();
    let mut data = String::new();
    let mut first = true;
    let mut at = 0;
    while at < raw.len() {
        let (end, next) = line(&raw, at).unwrap_or((raw.len(), raw.len()));
        let text = String::from_utf8_lossy(&raw[at..end]);
        at = next;
        let (field, value) = match text.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (text.as_ref(), ""),
        };
        match field {
            "event" => name = value.to_owned(),
            "data" => {
                if !first {
                    data.push('\n');
                }
                first = false;
                data.push_str(value);
            }
            _ => {}
        }
    }
    Event { raw, name, data }
}

impl Sse {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Event> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut at = self.seen;
        while let Some((end, next)) = line(&self.buf, at) {
            if end == at {
                // blank line closes the event
                let raw: Vec<u8> = self.buf.drain(..next).collect();
                out.push(parse(raw));
                at = 0;
            } else {
                at = next;
            }
        }
        self.seen = at;
        out
    }

    /// bytes of an event that never closed
    pub fn rest(&mut self) -> Vec<u8> {
        self.seen = 0;
        std::mem::take(&mut self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn feed(chunks: &[&[u8]]) -> (Vec<Event>, Vec<u8>) {
        let mut sse = Sse::default();
        let mut events = Vec::new();
        for c in chunks {
            events.extend(sse.push(c));
        }
        (events, sse.rest())
    }

    #[test]
    fn splits_on_blank_lines() {
        let (ev, rest) =
            feed(&[b"event: ping\ndata: {\"type\": \"ping\"}\n\nevent: x\ndata: 1\n\ntail"]);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].name, "ping");
        assert_eq!(ev[0].data, "{\"type\": \"ping\"}");
        assert_eq!(ev[0].raw, b"event: ping\ndata: {\"type\": \"ping\"}\n\n");
        assert_eq!(ev[1].data, "1");
        assert_eq!(rest, b"tail");
    }

    #[test]
    fn keeps_padding_and_joins_data_lines() {
        let (ev, _) = feed(&[b"data: {\"a\":1}   \ndata:two\n: note\nid: 7\n\n"]);
        assert_eq!(ev[0].data, "{\"a\":1}   \ntwo");
        assert_eq!(ev[0].name, "");
    }

    #[test]
    fn any_line_ending() {
        let (ev, rest) = feed(&[b"event: a\r\ndata: 1\r\n\r\nevent: b\rdata: 2\r\rdata: 3\n\r\n"]);
        let got: Vec<(&str, &str)> = ev
            .iter()
            .map(|e| (e.name.as_str(), e.data.as_str()))
            .collect();
        assert_eq!(got, [("a", "1"), ("b", "2"), ("", "3")]);
        assert!(rest.is_empty());
    }

    #[test]
    fn a_split_crlf_waits_for_its_other_half() {
        let (ev, rest) = feed(&[b"data: 1\r", b"\n\r", b"\ndata: 2\n\n"]);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].raw, b"data: 1\r\n\r\n");
        assert_eq!(ev[1].data, "2");
        assert!(rest.is_empty());
    }

    #[test]
    fn stray_blank_lines_pass_as_empty_events() {
        let (ev, _) = feed(&[b"\n\ndata: 1\n\n"]);
        assert_eq!(ev.len(), 3);
        assert_eq!(ev[0].raw, b"\n");
        assert_eq!(ev[2].data, "1");
    }

    fn stream() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            3 => Just(b"data: {\"k\":\"v\"}".to_vec()),
            2 => Just(b"event: delta".to_vec()),
            3 => Just(b"\n".to_vec()),
            1 => Just(b"\r\n".to_vec()),
            1 => Just(b"\r".to_vec()),
            1 => Just(b": hi".to_vec()),
            1 => proptest::collection::vec(any::<u8>(), 0..6),
        ];
        proptest::collection::vec(piece, 0..40).prop_map(|v| v.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn no_byte_lost_and_no_split_matters(bytes in stream(), cuts in proptest::collection::vec(0..400usize, 0..12)) {
            let (whole, whole_rest) = feed(&[&bytes]);
            let mut joined: Vec<u8> = whole.iter().flat_map(|e| e.raw.clone()).collect();
            joined.extend(&whole_rest);
            // a lone \r at the end may close an event once more bytes rule out \n
            prop_assert_eq!(&joined, &bytes);

            let mut cuts: Vec<usize> = cuts.into_iter().map(|c| c % (bytes.len() + 1)).collect();
            cuts.sort_unstable();
            let mut chunks = Vec::new();
            let mut at = 0;
            for c in cuts {
                chunks.push(&bytes[at..c]);
                at = c;
            }
            chunks.push(&bytes[at..]);
            let (parts, rest) = feed(&chunks);
            prop_assert_eq!(parts.len(), whole.len());
            for (a, b) in parts.iter().zip(&whole) {
                prop_assert_eq!(&a.raw, &b.raw);
                prop_assert_eq!(&a.name, &b.name);
                prop_assert_eq!(&a.data, &b.data);
            }
            prop_assert_eq!(rest, whole_rest);
        }
    }
}
