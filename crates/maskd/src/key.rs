use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use mask_core::Key;

pub fn config_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir).join("mask"));
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config").join("mask"))
}

pub fn cache_dir() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir).join("mask"));
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(".cache").join("mask"))
}

/// Reads the key file, or makes one on first use.
pub fn load() -> Result<Key, String> {
    let dir = config_dir()?;
    let path = dir.join("key");
    let fail = |what: &str, e: std::io::Error| format!("cannot {what} {}, {e}", path.display());

    // two tries, in case another mask wrote the file first
    for _ in 0..2 {
        match fs::read(&path) {
            Ok(bytes) => {
                let mode = fs::metadata(&path).map_err(|e| fail("stat", e))?.mode();
                if mode & 0o077 != 0 {
                    return Err(format!(
                        "{} is open to other users, run chmod 600 on it",
                        path.display()
                    ));
                }
                let bytes: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| format!("{} is not a 32 byte key", path.display()))?;
                return Ok(Key::new(bytes));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(fail("read", e)),
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("cannot create {}, {e}", dir.display()))?;
        let mut bytes = [0u8; 32];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|e| format!("cannot read /dev/urandom, {e}"))?;
        let made = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        match made {
            Ok(mut f) => {
                f.write_all(&bytes).map_err(|e| fail("write", e))?;
                return Ok(Key::new(bytes));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(fail("create", e)),
        }
    }
    Err(format!("cannot settle on a key at {}", path.display()))
}
