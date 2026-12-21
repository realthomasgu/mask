use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

pub struct Key([u8; 32]);

impl Key {
    pub fn new(bytes: [u8; 32]) -> Key {
        Key(bytes)
    }
}

impl Key {
    /// keyed hash over the parts, each one length prefixed
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("hmac takes any key");
        mac.update(b"mask-pin\0");
        for p in parts {
            mac.update(&(p.len() as u64).to_be_bytes());
            mac.update(p);
        }
        mac.finalize().into_bytes().into()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Byte stream from hmac in counter mode, seeded by tag, value and try count.
pub(crate) struct Draw {
    mac: Hmac<Sha256>,
    block: [u8; 32],
    used: usize,
    ctr: u32,
}

impl Draw {
    pub fn new(key: &Key, tag: &str, val: &str, n: u32) -> Draw {
        let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("hmac takes any key");
        mac.update(tag.as_bytes());
        mac.update(&[0]);
        mac.update(val.as_bytes());
        mac.update(&[0]);
        mac.update(&n.to_be_bytes());
        Draw {
            mac,
            block: [0; 32],
            used: 32,
            ctr: 0,
        }
    }

    pub fn byte(&mut self) -> u8 {
        if self.used == 32 {
            let mut mac = self.mac.clone();
            mac.update(&self.ctr.to_be_bytes());
            self.block.copy_from_slice(&mac.finalize().into_bytes());
            self.ctr += 1;
            self.used = 0;
        }
        self.used += 1;
        self.block[self.used - 1]
    }

    /// 0..n
    pub fn below(&mut self, n: usize) -> usize {
        let v = u32::from_be_bytes([self.byte(), self.byte(), self.byte(), self.byte()]);
        ((v as u64 * n as u64) >> 32) as usize
    }

    pub fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }

    pub fn digit(&mut self) -> char {
        (b'0' + self.below(10) as u8) as char
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_stream() {
        let key = Key::new([7; 32]);
        let mut a = Draw::new(&key, "t", "v", 0);
        let mut b = Draw::new(&key, "t", "v", 0);
        let xs: Vec<u8> = (0..100).map(|_| a.byte()).collect();
        let ys: Vec<u8> = (0..100).map(|_| b.byte()).collect();
        assert_eq!(xs, ys);
    }

    #[test]
    fn seed_parts_matter() {
        let key = Key::new([7; 32]);
        let first = |k: &Key, t, v, n| {
            let mut d = Draw::new(k, t, v, n);
            (0..16).map(|_| d.byte()).collect::<Vec<u8>>()
        };
        let base = first(&key, "t", "v", 0);
        assert_ne!(base, first(&key, "u", "v", 0));
        assert_ne!(base, first(&key, "t", "w", 0));
        assert_ne!(base, first(&key, "t", "v", 1));
        assert_ne!(base, first(&Key::new([8; 32]), "t", "v", 0));
        // tag and value must not run together
        assert_ne!(first(&key, "ab", "c", 0), first(&key, "a", "bc", 0));
    }

    #[test]
    fn mac_splits_its_parts() {
        let key = Key::new([7; 32]);
        assert_eq!(key.mac(&[b"a", b"bc"]), key.mac(&[b"a", b"bc"]));
        assert_ne!(key.mac(&[b"a", b"bc"]), key.mac(&[b"ab", b"c"]));
        assert_ne!(key.mac(&[b"abc"]), key.mac(&[b"abc", b""]));
        assert_ne!(key.mac(&[b"a"]), Key::new([8; 32]).mac(&[b"a"]));
    }

    #[test]
    fn below_stays_in_range() {
        let key = Key::new([1; 32]);
        let mut d = Draw::new(&key, "t", "v", 0);
        for n in [1, 2, 10, 26, 5000] {
            for _ in 0..200 {
                assert!(d.below(n) < n);
            }
        }
    }
}
