use crate::foundation::atomic_fs::create_unique_temp_file;
use crate::foundation::crypto::encode_hex;
use crate::foundation::error::StraylightError;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

pub fn validate_rel_key(key: &str) -> Result<(), StraylightError> {
    if key.is_empty()
        || key.starts_with('/')
        || key.contains('\\')
        || key.contains('\0')
        || key
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(StraylightError::InvalidInput(format!(
            "Invalid storage key '{}'",
            key
        )));
    }
    Ok(())
}

pub trait StorageBackend: Send + Sync {
    fn exists(&self, key: &str) -> Result<bool, StraylightError>;
    fn read_bytes(&self, key: &str) -> Result<Vec<u8>, StraylightError>;
    fn open_read(&self, key: &str) -> Result<Box<dyn Read + Send>, StraylightError>;
    fn size_bytes(&self, key: &str) -> Result<u64, StraylightError>;
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), StraylightError>;
    fn put_from_reader(
        &self,
        key: &str,
        reader: &mut dyn Read,
        expected_size: u64,
        expected_sha256: &str,
    ) -> Result<(), StraylightError>;
    fn put_if_absent_from_key(&self, src_key: &str, dst_key: &str) -> Result<(), StraylightError>;
    fn delete(&self, key: &str) -> Result<(), StraylightError>;
    fn delete_prefix(&self, prefix: &str) -> Result<usize, StraylightError>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StraylightError>;
    fn mtime_secs(&self, key: &str) -> Result<u64, StraylightError>;
    fn with_lock(
        &self,
        f: &mut dyn FnMut(&dyn StorageBackend) -> Result<(), StraylightError>,
    ) -> Result<(), StraylightError>;
}

pub struct LocalDirStorage {
    root: PathBuf,
    in_proc_lock: Mutex<()>,
}

impl LocalDirStorage {
    pub fn new(root: PathBuf) -> Result<Self, StraylightError> {
        fs::create_dir_all(&root).map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed creating storage dir {}: {}",
                root.display(),
                e
            ))
        })?;
        Ok(Self {
            root,
            in_proc_lock: Mutex::new(()),
        })
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf, StraylightError> {
        validate_rel_key(key)?;
        Ok(self.root.join(key))
    }

    fn collect_keys_recursive(
        base: &Path,
        cur: &Path,
        out: &mut Vec<String>,
    ) -> Result<(), StraylightError> {
        if !cur.is_dir() {
            return Ok(());
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                Self::collect_keys_recursive(base, &p, out)?;
            } else if p.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                out.push(rel.to_string_lossy().to_string());
            }
        }
        Ok(())
    }
}

impl StorageBackend for LocalDirStorage {
    fn exists(&self, key: &str) -> Result<bool, StraylightError> {
        Ok(self.resolve_key(key)?.is_file())
    }

    fn read_bytes(&self, key: &str) -> Result<Vec<u8>, StraylightError> {
        let path = self.resolve_key(key)?;
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StraylightError::InvalidInput(format!("Object '{}' not found", key))
            } else {
                StraylightError::TransactionFailed(format!("Failed reading {}: {}", key, e))
            }
        })
    }

    fn open_read(&self, key: &str) -> Result<Box<dyn Read + Send>, StraylightError> {
        let path = self.resolve_key(key)?;
        let file = File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StraylightError::InvalidInput(format!("Object '{}' not found", key))
            } else {
                StraylightError::TransactionFailed(format!("Failed opening {}: {}", key, e))
            }
        })?;
        Ok(Box::new(file))
    }

    fn size_bytes(&self, key: &str) -> Result<u64, StraylightError> {
        let path = self.resolve_key(key)?;
        let meta = fs::metadata(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StraylightError::InvalidInput(format!("Object '{}' not found", key))
            } else {
                StraylightError::TransactionFailed(format!("Failed statting {}: {}", key, e))
            }
        })?;
        if !meta.is_file() {
            return Err(StraylightError::InvalidInput(format!(
                "Object '{}' not found",
                key
            )));
        }
        Ok(meta.len())
    }

    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), StraylightError> {
        let dest = self.resolve_key(key)?;
        let (tmp, mut f) =
            create_unique_temp_file(&dest).map_err(StraylightError::TransactionFailed)?;
        let write_res = f
            .write_all(data)
            .and_then(|_| f.flush())
            .and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(format!(
                "Failed writing {}: {}",
                key, e
            )));
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StraylightError::TransactionFailed(format!("Failed committing {}: {}", key, e))
        })
    }

    fn put_from_reader(
        &self,
        key: &str,
        reader: &mut dyn Read,
        expected_size: u64,
        expected_sha256: &str,
    ) -> Result<(), StraylightError> {
        let dest = self.resolve_key(key)?;
        let (tmp, mut out) =
            create_unique_temp_file(&dest).map_err(StraylightError::TransactionFailed)?;

        let mut buf = [0u8; 65536];
        let mut hasher = Sha256::new();
        let mut total_bytes: u64 = 0;

        loop {
            let to_read = expected_size
                .saturating_sub(total_bytes)
                .saturating_add(1)
                .min(buf.len() as u64) as usize;
            let n = match reader.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(StraylightError::Network(format!(
                        "Failed reading upload stream for {}: {}",
                        key, e
                    )));
                }
            };
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > expected_size {
                let _ = fs::remove_file(&tmp);
                return Err(StraylightError::Integrity(format!(
                    "Uploaded stream for {} exceeded declared size {} bytes",
                    key, expected_size
                )));
            }
            hasher.update(&buf[..n]);
            if let Err(e) = out.write_all(&buf[..n]) {
                let _ = fs::remove_file(&tmp);
                return Err(StraylightError::TransactionFailed(e.to_string()));
            }
        }

        if total_bytes != expected_size {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::Integrity(format!(
                "Upload size mismatch for {}: expected {} bytes, got {}",
                key, expected_size, total_bytes
            )));
        }

        if let Err(e) = out.flush().and_then(|_| out.sync_all()) {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(e.to_string()));
        }
        drop(out);

        let actual_sha = encode_hex(&hasher.finalize());
        if actual_sha != expected_sha256 {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::Integrity(format!(
                "Uploaded tarball SHA-256 mismatch: expected {}, got {}",
                expected_sha256, actual_sha
            )));
        }

        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StraylightError::TransactionFailed(e.to_string())
        })
    }

    fn put_if_absent_from_key(&self, src_key: &str, dst_key: &str) -> Result<(), StraylightError> {
        let src = self.resolve_key(src_key)?;
        let dst = self.resolve_key(dst_key)?;
        if dst.is_file() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        }
        if fs::hard_link(&src, &dst).is_ok() {
            return Ok(());
        }
        let (tmp, mut out) =
            create_unique_temp_file(&dst).map_err(StraylightError::TransactionFailed)?;
        let mut inp =
            File::open(&src).map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        let res = std::io::copy(&mut inp, &mut out)
            .and_then(|_| out.flush())
            .and_then(|_| out.sync_all());
        drop(out);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(e.to_string()));
        }
        if dst.is_file() {
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StraylightError::TransactionFailed(e.to_string())
        })
    }

    fn delete(&self, key: &str) -> Result<(), StraylightError> {
        let path = self.resolve_key(key)?;
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        }
        Ok(())
    }

    fn delete_prefix(&self, prefix: &str) -> Result<usize, StraylightError> {
        let trimmed = prefix.trim_end_matches('/');
        validate_rel_key(trimmed)?;
        let dir = self.root.join(trimmed);
        if !dir.exists() {
            return Ok(0);
        }
        let mut keys = Vec::new();
        Self::collect_keys_recursive(&self.root, &dir, &mut keys)?;
        let count = keys.len();
        fs::remove_dir_all(&dir).map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        Ok(count)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StraylightError> {
        let trimmed = prefix.trim_end_matches('/');
        validate_rel_key(trimmed)?;
        let dir = self.root.join(trimmed);
        let mut out = Vec::new();
        Self::collect_keys_recursive(&self.root, &dir, &mut out)?;
        Ok(out)
    }

    fn mtime_secs(&self, key: &str) -> Result<u64, StraylightError> {
        let path = self.resolve_key(key)?;
        let m = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        Ok(m.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
    }

    fn with_lock(
        &self,
        f: &mut dyn FnMut(&dyn StorageBackend) -> Result<(), StraylightError>,
    ) -> Result<(), StraylightError> {
        let _guard = self
            .in_proc_lock
            .lock()
            .map_err(|_| StraylightError::TransactionFailed("Storage lock poisoned".to_string()))?;
        let lock_path = self.root.join(".registry.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        file.lock()
            .map_err(|e| StraylightError::TransactionFailed(format!("flock failed: {}", e)))?;
        f(self)
    }
}
