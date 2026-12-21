// keyed hash -> layout. Offsets and fakes only, so the file is safe on disk.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{Builder, ConcurrencyMode, Database, ReadableDatabase, ReadableTable, TableDefinition};

pub(crate) type PinKey = [u8; 32];

const PINS: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("pins");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

pub(crate) const MAX_AGE: u64 = 30 * 24 * 3600;
pub(crate) const MAX_BYTES: u64 = 256 * 1024 * 1024;
const DAY: u64 = 24 * 3600;
// the memory copy starts over past this many entries
const MEM_CAP: usize = 500_000;

#[derive(Default)]
pub(crate) struct Pins {
    mem: Mutex<HashMap<PinKey, Vec<u8>>>,
    pending: Mutex<Vec<(PinKey, Vec<u8>)>>,
    db: Option<Database>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn stamp(v: &[u8]) -> u64 {
    v.get(..8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

impl Pins {
    /// lives as long as the process
    pub fn memory() -> Pins {
        Pins::default()
    }

    pub fn open(path: &Path) -> Result<Pins, String> {
        Pins::open_at(path, now(), MAX_AGE, MAX_BYTES)
    }

    pub fn open_at(path: &Path, now: u64, max_age: u64, max_bytes: u64) -> Result<Pins, String> {
        if let Some(dir) = path.parent() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir).map_err(|e| e.to_string())?;
        }
        // several mask processes share the file
        let mut db = Builder::new()
            .set_concurrency_mode(ConcurrencyMode::MultiWriter)
            .create(path)
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let size = std::fs::metadata(path).map_or(0, |m| m.len());
        sweep(&mut db, now, max_age, size > max_bytes).map_err(|e| e.to_string())?;
        Ok(Pins {
            db: Some(db),
            ..Pins::default()
        })
    }

    pub fn get(&self, key: &PinKey) -> Option<Vec<u8>> {
        if let Some(v) = self.mem.lock().ok()?.get(key) {
            return Some(v.clone());
        }
        let txn = self.db.as_ref()?.begin_read().ok()?;
        let table = txn.open_table(PINS).ok()?;
        let val = table.get(key).ok()??.value().get(8..)?.to_vec();
        self.remember(*key, val.clone());
        Some(val)
    }

    /// in memory at once, on disk at the next flush
    pub fn put(&self, key: PinKey, val: Vec<u8>) {
        self.remember(key, val.clone());
        if self.db.is_some()
            && let Ok(mut p) = self.pending.lock()
        {
            p.push((key, val));
        }
    }

    fn remember(&self, key: PinKey, val: Vec<u8>) {
        if let Ok(mut mem) = self.mem.lock() {
            if mem.len() >= MEM_CAP {
                mem.clear();
            }
            mem.insert(key, val);
        }
    }

    /// Writes what `put` queued. Blocks on the disk, keep it off the hot path.
    pub fn flush(&self) {
        let Some(db) = &self.db else { return };
        let Ok(mut pending) = self.pending.lock().map(|mut p| std::mem::take(&mut *p)) else {
            return;
        };
        if pending.is_empty() {
            return;
        }
        let ts = now().to_le_bytes();
        let mut write = || -> Result<(), redb::Error> {
            let txn = db.begin_write()?;
            {
                let mut table = txn.open_table(PINS)?;
                for (key, val) in &mut pending {
                    val.splice(0..0, ts);
                    table.insert(&*key, val.as_slice())?;
                }
            }
            txn.commit()?;
            Ok(())
        };
        // a lost write costs a cache miss later and nothing else
        let _ = write();
    }
}

// drops old entries once a day, and the older half if the file outgrew its cap
fn sweep(db: &mut Database, now: u64, max_age: u64, too_big: bool) -> Result<(), redb::Error> {
    let txn = db.begin_write()?;
    let mut dropped = false;
    {
        let mut meta = txn.open_table(META)?;
        let last = meta.get("swept")?.map_or(0, |v| v.value());
        if !too_big && last != 0 && now.saturating_sub(last) < DAY {
            return Ok(());
        }
        let mut pins = txn.open_table(PINS)?;
        let mut floor = now.saturating_sub(max_age);
        if too_big {
            let mut stamps = Vec::new();
            for row in pins.iter()? {
                stamps.push(stamp(row?.1.value()));
            }
            stamps.sort_unstable();
            if let Some(&mid) = stamps.get(stamps.len() / 2) {
                floor = floor.max(mid.saturating_add(1));
            }
        }
        pins.retain(|_, v| {
            let keep = stamp(v) >= floor;
            dropped |= !keep;
            keep
        })?;
        meta.insert("swept", now)?;
    }
    txn.commit()?;
    if dropped && too_big {
        let _ = db.compact(redb::CompactionMode::default());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("mask-pins-{name}-{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn memory_only() {
        let p = Pins::memory();
        assert_eq!(p.get(&[1; 32]), None);
        p.put([1; 32], b"abc".to_vec());
        p.flush();
        assert_eq!(p.get(&[1; 32]).as_deref(), Some(&b"abc"[..]));
    }

    #[test]
    fn survives_a_restart() {
        let path = tmp("restart");
        let p = Pins::open(&path).unwrap();
        p.put([1; 32], b"abc".to_vec());
        p.put([2; 32], Vec::new());
        p.flush();
        drop(p);
        let p = Pins::open(&path).unwrap();
        assert_eq!(p.get(&[1; 32]).as_deref(), Some(&b"abc"[..]));
        assert_eq!(p.get(&[2; 32]).as_deref(), Some(&b""[..]));
        assert_eq!(p.get(&[3; 32]), None);
    }

    #[test]
    fn two_handles_share_one_file() {
        let path = tmp("shared");
        let a = Pins::open(&path).unwrap();
        let b = Pins::open(&path).unwrap();
        a.put([1; 32], b"from a".to_vec());
        a.flush();
        b.put([2; 32], b"from b".to_vec());
        b.flush();
        assert_eq!(b.get(&[1; 32]).as_deref(), Some(&b"from a"[..]));
        assert_eq!(a.get(&[2; 32]).as_deref(), Some(&b"from b"[..]));
    }

    #[test]
    fn old_entries_leave() {
        let path = tmp("age");
        let t0 = now();
        let p = Pins::open_at(&path, t0, MAX_AGE, MAX_BYTES).unwrap();
        p.put([1; 32], b"abc".to_vec());
        p.flush();
        drop(p);
        // within a day of the last sweep nothing happens
        let p = Pins::open_at(&path, t0 + 3600, 60, MAX_BYTES).unwrap();
        assert!(p.get(&[1; 32]).is_some());
        drop(p);
        let p = Pins::open_at(&path, t0 + 2 * DAY, MAX_AGE, MAX_BYTES).unwrap();
        assert!(p.get(&[1; 32]).is_some());
        drop(p);
        let p = Pins::open_at(&path, t0 + MAX_AGE + 4 * DAY, MAX_AGE, MAX_BYTES).unwrap();
        assert_eq!(p.get(&[1; 32]), None);
    }

    #[test]
    fn a_fat_file_loses_its_older_half() {
        let path = tmp("size");
        let p = Pins::open(&path).unwrap();
        p.put([1; 32], b"abc".to_vec());
        p.flush();
        drop(p);
        // same stamp everywhere, so the whole lot counts as the older half
        let p = Pins::open_at(&path, now(), MAX_AGE, 1).unwrap();
        assert_eq!(p.get(&[1; 32]), None);
        p.put([2; 32], b"new".to_vec());
        p.flush();
        assert!(p.get(&[2; 32]).is_some());
    }

    #[test]
    fn the_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let path = tmp("mode");
        let _p = Pins::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
}
