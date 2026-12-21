use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;

use crate::span::{Detector, Error, Kind, Level, Span, Tier};
use crate::surrogate::{luhn_ok, mod97};

fn re(src: &str) -> Regex {
    Regex::new(src).expect("regex")
}

static EMAIL: LazyLock<Regex> =
    LazyLock::new(|| re(r"[A-Za-z0-9][A-Za-z0-9._%+-]*@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}"));
static PHONE_INTL: LazyLock<Regex> = LazyLock::new(|| re(r"\+[1-9][0-9 ().-]{6,22}[0-9]"));
static PHONE_US: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?:\(\b[2-9][0-9]{2}\) ?|\b[2-9][0-9]{2}[ .-])[2-9][0-9]{2}[ .-][0-9]{4}\b")
});
static PHONE_CTX: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?i)\b(?:phone|tel|telephone|mobile|cell|fax|call|whatsapp)\b[^0-9+\n]{0,20}",
        r"(\(?0?[0-9]{2,5}\)?(?:[ .-]?[0-9]{2,5}){1,4})\b",
    ))
});
static CARD: LazyLock<Regex> = LazyLock::new(|| re(r"\b[2-6](?:[ -]?[0-9]){12,18}\b"));
static SSN: LazyLock<Regex> = LazyLock::new(|| re(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b"));
static SSN_CTX: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(?:ssn|social security)\b[^0-9\n]{0,20}([0-9]{9})\b"));
static IBAN: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"));
static IPV4: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"));
static IPV6: LazyLock<Regex> = LazyLock::new(|| re(r"[0-9A-Fa-f:]{6,45}"));
static HOME: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:/Users/|/home/)([A-Za-z0-9][A-Za-z0-9._-]{0,31})"));
static HOME_WIN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)\b[a-z]:\\{1,2}Users\\{1,2}([^\\/\s"'<>|:*?]{1,32})"#));

// name@2x.png and friends
#[rustfmt::skip]
const FILE_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "ts", "jsx", "tsx", "css", "html",
    "json", "md", "txt", "py", "rs", "go", "rb", "java", "yml", "yaml", "toml", "lock", "sh",
];

const SHARED_DIRS: &[&str] = &["shared", "public", "default", "guest"];

fn before(text: &str, i: usize) -> Option<char> {
    text[..i].chars().next_back()
}

fn after(text: &str, i: usize) -> Option<char> {
    text[i..].chars().next()
}

fn digit(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_digit())
}

/// true if the number runs on into more digits on either side
fn glued(text: &str, s: usize, e: usize) -> bool {
    let sep = |c: Option<char>| matches!(c, Some('.' | '-'));
    let (b, a) = (before(text, s), after(text, e));
    digit(b)
        || digit(a)
        || (sep(b) && digit(before(text, s - 1)))
        || (sep(a) && digit(after(text, e + 1)))
}

fn count_digits(s: &str) -> usize {
    s.bytes().filter(u8::is_ascii_digit).count()
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..20).contains(&b)))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // global unicast, minus the documentation block
    s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0xdb8)
}

fn ssn_ok(s: &str) -> bool {
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    let area = &d[..3];
    area != "000"
        && area != "666"
        && !area.starts_with('9')
        && &d[3..5] != "00"
        && &d[5..] != "0000"
}

/// longest prefix of `s` that ends on a group and passes `ok`
fn trim_to(s: &str, min: usize, ok: impl Fn(&str) -> bool) -> Option<&str> {
    let mut end = s.len();
    loop {
        let cand = &s[..end];
        let packed: String = cand.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if packed.len() < min {
            return None;
        }
        if ok(&packed) {
            return Some(cand);
        }
        end = cand.rfind([' ', '-'])?;
    }
}

pub struct Pii;

impl Detector for Pii {
    fn scan(&self, text: &str, _level: Level, out: &mut Vec<Span>) -> Result<(), Error> {
        let hit = |s: usize, e: usize, kind, rule| Span::new(s, e, kind, Tier::Pii, rule);

        for m in EMAIL.find_iter(text) {
            let (_, dom) = m.as_str().rsplit_once('@').expect("has an @");
            let dom = dom.to_lowercase();
            let tld = dom.rsplit('.').next().unwrap_or("");
            let example = ["example.com", "example.org", "example.net"]
                .iter()
                .any(|d| dom == *d || dom.ends_with(&format!(".{d}")));
            if !example && !FILE_EXT.contains(&tld) {
                out.push(hit(m.start(), m.end(), Kind::Email, "email"));
            }
        }

        for m in PHONE_INTL.find_iter(text) {
            let n = count_digits(m.as_str());
            let stuck = before(text, m.start()).is_some_and(char::is_alphanumeric)
                || digit(after(text, m.end()));
            let messy = ["  ", "..", "--", "()"]
                .iter()
                .any(|x| m.as_str().contains(x));
            if (8..=15).contains(&n) && !stuck && !messy {
                out.push(hit(m.start(), m.end(), Kind::Phone, "phone"));
            }
        }
        for m in PHONE_US.find_iter(text) {
            if !glued(text, m.start(), m.end()) {
                out.push(hit(m.start(), m.end(), Kind::Phone, "phone"));
            }
        }
        for c in PHONE_CTX.captures_iter(text) {
            let m = c.get(1).expect("group 1");
            if (7..=12).contains(&count_digits(m.as_str())) && !glued(text, m.start(), m.end()) {
                out.push(hit(m.start(), m.end(), Kind::Phone, "phone"));
            }
        }

        for m in CARD.find_iter(text) {
            if glued(text, m.start(), m.end()) {
                continue;
            }
            if let Some(card) = trim_to(m.as_str(), 13, luhn_ok) {
                out.push(hit(m.start(), m.start() + card.len(), Kind::Card, "card"));
            }
        }

        for m in SSN.find_iter(text) {
            if ssn_ok(m.as_str()) && !glued(text, m.start(), m.end()) {
                out.push(hit(m.start(), m.end(), Kind::Ssn, "ssn"));
            }
        }
        for c in SSN_CTX.captures_iter(text) {
            let m = c.get(1).expect("group 1");
            if ssn_ok(m.as_str()) {
                out.push(hit(m.start(), m.end(), Kind::Ssn, "ssn"));
            }
        }

        for m in IBAN.find_iter(text) {
            if let Some(iban) = trim_to(m.as_str(), 15, |p| p.len() <= 34 && mod97(p) == Some(1)) {
                out.push(hit(m.start(), m.start() + iban.len(), Kind::Iban, "iban"));
            }
        }

        for m in IPV4.find_iter(text) {
            let Ok(ip) = m.as_str().parse::<Ipv4Addr>() else {
                continue;
            };
            if public_v4(ip) && !glued(text, m.start(), m.end()) {
                out.push(hit(m.start(), m.end(), Kind::Ip, "ipv4"));
            }
        }
        for m in IPV6.find_iter(text) {
            // a lone colon on either end belongs to the text around it
            let mut s = m.as_str();
            let mut start = m.start();
            if s.starts_with(':') && !s.starts_with("::") {
                s = &s[1..];
                start += 1;
            }
            if s.ends_with(':') && !s.ends_with("::") {
                s = &s[..s.len() - 1];
            }
            let end = start + s.len();
            let stuck = before(text, start).is_some_and(char::is_alphanumeric)
                || after(text, end).is_some_and(char::is_alphanumeric);
            if stuck || s.matches(':').count() < 2 {
                continue;
            }
            if s.parse::<Ipv6Addr>().is_ok_and(public_v6) {
                out.push(hit(start, end, Kind::Ip, "ipv6"));
            }
        }

        for c in HOME.captures_iter(text).chain(HOME_WIN.captures_iter(text)) {
            let m = c.get(1).expect("group 1");
            let name = m.as_str().trim_end_matches(['.', '-']);
            if !name.is_empty() && !SHARED_DIRS.contains(&name.to_lowercase().as_str()) {
                out.push(hit(
                    m.start(),
                    m.start() + name.len(),
                    Kind::PathUser,
                    "home-dir",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> Vec<(&str, Kind)> {
        let mut out = Vec::new();
        Pii.scan(text, Level::Std, &mut out).unwrap();
        crate::resolve(text, out)
            .into_iter()
            .map(|s| (&text[s.start..s.end], s.kind))
            .collect()
    }

    fn found(text: &str, kind: Kind) -> Vec<&str> {
        scan(text)
            .into_iter()
            .filter(|h| h.1 == kind)
            .map(|h| h.0)
            .collect()
    }

    #[test]
    fn emails() {
        for (text, want) in [
            (
                "mail sarah.chen@acme-corp.com today",
                "sarah.chen@acme-corp.com",
            ),
            ("<bob+tag@mail.acme.co.uk>", "bob+tag@mail.acme.co.uk"),
            ("to=j_doe99@sub.domain.io;", "j_doe99@sub.domain.io"),
            ("Contact: A.B@X.ORG.", "A.B@X.ORG"),
        ] {
            assert_eq!(found(text, Kind::Email), [want], "{text}");
        }
    }

    #[test]
    fn not_emails() {
        for text in [
            "user@example.com and x@mail.example.org",
            "logo@2x.png icon@3x.webp",
            "lodash@4.17.21",
            "user@localhost",
            "a @ b.com",
            "@handle only",
        ] {
            assert!(found(text, Kind::Email).is_empty(), "{text}");
        }
    }

    #[test]
    fn phones() {
        for (text, want) in [
            ("call +1 (415) 555-0132 now", "+1 (415) 555-0132"),
            ("+44 20 7946 0958.", "+44 20 7946 0958"),
            ("WhatsApp +4915123456789", "+4915123456789"),
            ("at (415) 555-0132, or", "(415) 555-0132"),
            ("at 415-555-0132 or", "415-555-0132"),
            ("fax 415.555.0132", "415.555.0132"),
            ("Tel 020 7946 0958", "020 7946 0958"),
            ("mobile: 07700 900123", "07700 900123"),
        ] {
            assert_eq!(found(text, Kind::Phone), [want], "{text}");
        }
    }

    #[test]
    fn not_phones() {
        for text in [
            "2026-12-21 and 12:34:56",
            "order 020 7946 0958",
            "build 1.415.555.0132.7",
            "1+1234567890",
            "id 4155550132",
            "+1",
            "range 100-200-3000x",
        ] {
            assert!(
                found(text, Kind::Phone).is_empty(),
                "{text} {:?}",
                scan(text)
            );
        }
    }

    #[test]
    fn cards() {
        for (text, want) in [
            ("card 4111 1111 1111 1111 exp 12/29", "4111 1111 1111 1111"),
            ("5500-0000-0000-0004", "5500-0000-0000-0004"),
            ("amex 378282246310005.", "378282246310005"),
            ("4111111111111111 12", "4111111111111111"),
        ] {
            assert_eq!(found(text, Kind::Card), [want], "{text}");
        }
        for text in [
            "4111 1111 1111 1112",
            "1234567890123456",
            "ts 20261221103045123",
            "x4111111111111111",
        ] {
            assert!(found(text, Kind::Card).is_empty(), "{text}");
        }
    }

    #[test]
    fn ssns() {
        assert_eq!(found("SSN 536-90-4399.", Kind::Ssn), ["536-90-4399"]);
        assert_eq!(found("ssn: 536904399", Kind::Ssn), ["536904399"]);
        assert_eq!(
            found("Social Security number 536904399", Kind::Ssn),
            ["536904399"]
        );
        for text in [
            "000-12-3456",
            "666-12-3456",
            "912-34-5678",
            "123-00-4567",
            "123-45-0000",
            "ref 536904399",
            "1-536-90-4399",
        ] {
            assert!(found(text, Kind::Ssn).is_empty(), "{text}");
        }
    }

    #[test]
    fn ibans() {
        for (text, want) in [
            (
                "IBAN GB82 WEST 1234 5698 7654 32 please",
                "GB82 WEST 1234 5698 7654 32",
            ),
            ("DE89370400440532013000", "DE89370400440532013000"),
            (
                "pay FR14 2004 1010 0505 0001 3M02 606 NOW",
                "FR14 2004 1010 0505 0001 3M02 606",
            ),
        ] {
            assert_eq!(found(text, Kind::Iban), [want], "{text}");
        }
        assert!(found("GB82 WEST 1234 5698 7654 33", Kind::Iban).is_empty());
        assert!(found("AB12 CDEF GHIJ KLMN", Kind::Iban).is_empty());
    }

    #[test]
    fn public_ips() {
        for (text, want) in [
            ("from 8.8.8.8:53", "8.8.8.8"),
            ("host=203.0.114.7,", "203.0.114.7"),
            ("[2606:4700:4700::1111]:443", "2606:4700:4700::1111"),
            (
                "addr:2a00:1450:4001:81b::200e ok",
                "2a00:1450:4001:81b::200e",
            ),
        ] {
            assert_eq!(found(text, Kind::Ip), [want], "{text}");
        }
    }

    #[test]
    fn local_and_reserved_ips_stay() {
        for text in [
            "127.0.0.1 10.1.2.3 172.16.0.9 192.168.1.1 169.254.1.1 0.0.0.0",
            "100.64.0.1 198.18.0.7 192.0.2.1 203.0.113.9 224.0.0.1 255.255.255.255",
            "999.1.1.1 1.2.3.4.5 v1.2.3.256",
            "::1 fe80::1 fd00::1 ff02::1 2001:db8::1 ::",
            "12:34:56 00:1a:2b:3c:4d:5e std::vec a::b dead::beef",
        ] {
            assert!(found(text, Kind::Ip).is_empty(), "{text} {:?}", scan(text));
        }
    }

    #[test]
    fn home_dir_names() {
        for (text, want) in [
            ("/Users/thomas/Mask/src", "thomas"),
            ("cd /home/j.doe-2/work", "j.doe-2"),
            ("at /Users/thomas.", "thomas"),
            (r"C:\Users\Sarah Chen\x", "Sarah"),
            (r"c:\\Users\\bob\\repo", "bob"),
        ] {
            assert_eq!(found(text, Kind::PathUser), [want], "{text}");
        }
        for text in [
            "/Users/Shared/x",
            r"C:\Users\Public\Desktop",
            "/usr/home",
            "/Users/",
        ] {
            assert!(found(text, Kind::PathUser).is_empty(), "{text}");
        }
    }

    #[test]
    fn plain_text_stays_clean() {
        for text in [
            "The meeting is at 10:30 on 2026-12-21 in room 4.",
            "fn add(a: u32, b: u32) -> u32 { a + b }",
            "Total: 1,234,567.89 USD (order #4455667788)",
            "rustc 1.98.1 (abc1234 2026-08-05)",
        ] {
            assert!(scan(text).is_empty(), "{text} {:?}", scan(text));
        }
    }

    #[test]
    fn non_ascii_text_is_fine() {
        let text = "é👍 sarah@acme.io · +44 20 7946 0958 ñ /home/zoë/x 8.8.8.8 ü";
        let got = scan(text);
        assert_eq!(got.len(), 4, "{got:?}");
    }
}
