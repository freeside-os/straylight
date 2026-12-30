use crate::foundation::crypto::encode_hex;
use crate::foundation::error::StraylightError;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Generate a unique sibling temp path for `dest_path` without creating the file.
pub fn next_unique_temp_path(dest_path: &Path) -> PathBuf {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{}.{}.{}.straylight_tmp", file_name, pid, seq))
}

pub fn create_unique_temp_file(dest_path: &Path) -> Result<(PathBuf, File), String> {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create parent dirs for {:?}: {}", dest_path, e))?;
    for _ in 0..32 {
        let tmp_path = next_unique_temp_path(dest_path);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Failed to create temp file {:?}: {}", tmp_path, e));
            }
        }
    }
    Err(format!(
        "Failed to allocate unique temp file for {:?}",
        dest_path
    ))
}

pub fn write_atomic_bytes(dest_path: &Path, content: &[u8]) -> Result<(), String> {
    let (tmp_path, mut f) = create_unique_temp_file(dest_path)?;
    if let Err(e) = f
        .write_all(content)
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write temp file {:?}: {}", tmp_path, e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to rename {:?} -> {:?}: {}",
            tmp_path, dest_path, e
        ));
    }
    Ok(())
}

pub fn load_toml<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    toml::from_str(&raw).map_err(|e| format!("Failed to parse {}: {}", path.display(), e))
}

pub fn load_toml_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    if !path.exists() {
        return Ok(T::default());
    }
    load_toml(path)
}

pub fn write_toml_atomic<T: Serialize>(dest: &Path, value: &T) -> Result<(), String> {
    let body = toml::to_string_pretty(value)
        .map_err(|e| format!("Failed to serialize {}: {}", dest.display(), e))?;
    write_atomic_bytes(dest, body.as_bytes())
}

pub fn check_disk_space(path: &Path, min_bytes: u64) -> Result<(), StraylightError> {
    let check_path = path.ancestors().find(|p| p.exists()).ok_or_else(|| {
        StraylightError::TransactionFailed(format!(
            "Cannot check disk space: no existing ancestor for {}",
            path.display()
        ))
    })?;
    let stat = rustix::fs::statvfs(check_path).map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "statvfs failed for {}: {}",
            check_path.display(),
            e
        ))
    })?;
    let avail = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    if avail < min_bytes {
        return Err(StraylightError::TransactionFailed(format!(
            "Insufficient disk space on {}: {} bytes available, need at least {} bytes",
            check_path.display(),
            avail,
            min_bytes
        )));
    }
    Ok(())
}

pub struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    pub fn new() -> Result<Self, StraylightError> {
        Self::new_with_prefix("straylight-tmp")
    }

    pub fn new_with_prefix(prefix: &str) -> Result<Self, StraylightError> {
        let mut bytes = [0u8; 16];
        let mut rng = File::open("/dev/urandom").map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed opening /dev/urandom: {}", e))
        })?;
        rng.read_exact(&mut bytes).map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed reading /dev/urandom: {}", e))
        })?;
        let hex = encode_hex(&bytes);
        let dir = std::env::temp_dir().join(format!("{}-{}", prefix, hex));
        DirBuilder::new().mode(0o700).create(&dir).map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed creating temp dir: {}", e))
        })?;
        Ok(Self(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
