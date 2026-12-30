use crate::foundation::error::StraylightError;
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SyncPaths {
    pub packages_toml: PathBuf,
    pub repos_toml: PathBuf,
    pub state_toml: PathBuf,
    pub cache_dir: PathBuf,
    pub sync_state_wal: PathBuf,
    pub repo_state_toml: PathBuf,
    pub pinned_gens_toml: PathBuf,
    pub gen_names_toml: PathBuf,
    pub straylight_toml: PathBuf,
    pub boot_uki_dir: PathBuf,
    pub boot_entries_dir: PathBuf,
    pub lock_file: PathBuf,
}

impl SyncPaths {
    pub fn system_defaults() -> Self {
        Self {
            packages_toml: PathBuf::from("/etc/freeside/packages.toml"),
            repos_toml: PathBuf::from("/etc/freeside/repos.toml"),
            state_toml: PathBuf::from("/usr/lib/freeside/state.toml"),
            cache_dir: PathBuf::from("/var/cache/straylight/packages"),
            sync_state_wal: PathBuf::from("/var/lib/freeside/sync-state.toml"),
            repo_state_toml: PathBuf::from("/var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: PathBuf::from("/var/lib/freeside/pinned-generations.toml"),
            gen_names_toml: PathBuf::from("/var/lib/freeside/generation-names.toml"),
            straylight_toml: PathBuf::from(crate::foundation::config::DEFAULT_CONFIG_PATH),
            boot_uki_dir: PathBuf::from("/boot/EFI/freeside"),
            boot_entries_dir: PathBuf::from("/boot/loader/entries"),
            lock_file: PathBuf::from("/run/straylight/sync.lock"),
        }
    }

    pub fn trees_cache_dir(&self) -> PathBuf {
        self.cache_dir
            .parent()
            .unwrap_or(&self.cache_dir)
            .join("trees")
    }

    pub fn restore_check_cache_path(&self) -> PathBuf {
        self.cache_dir
            .parent()
            .unwrap_or(&self.cache_dir)
            .join("restore-check.toml")
    }

    pub fn db_dir(&self) -> PathBuf {
        self.state_toml
            .parent()
            .unwrap_or_else(|| Path::new("/usr/lib/freeside"))
            .join("db")
    }

    pub fn root_dir(&self) -> PathBuf {
        let mut p = self.state_toml.as_path();
        for expected in ["state.toml", "freeside", "lib", "usr"] {
            if p.file_name().and_then(|n| n.to_str()) == Some(expected) {
                if let Some(parent) = p.parent() {
                    p = parent;
                } else {
                    return PathBuf::from("/");
                }
            } else {
                return PathBuf::from("/");
            }
        }
        if p.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            p.to_path_buf()
        }
    }
}

pub struct SyncLock {
    _file: File,
}

impl SyncLock {
    pub fn acquire(path: &Path) -> Result<Self, StraylightError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                StraylightError::TransactionFailed(format!(
                    "Failed to create lock dir {}: {}",
                    parent.display(),
                    e
                ))
            })?;
            if parent.file_name().and_then(|n| n.to_str()) == Some("straylight") {
                fs::set_permissions(parent, Permissions::from_mode(0o700)).map_err(|e| {
                    StraylightError::TransactionFailed(format!(
                        "Failed to set permissions on lock dir {}: {}",
                        parent.display(),
                        e
                    ))
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|e| {
                StraylightError::TransactionFailed(format!(
                    "Failed to open lock {}: {}",
                    path.display(),
                    e
                ))
            })?;
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed to set permissions on lock {}: {}",
                path.display(),
                e
            ))
        })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(StraylightError::SyncInProgress(
                "another straylight transaction is already running".to_string(),
            )),
            Err(TryLockError::Error(err)) => Err(StraylightError::TransactionFailed(format!(
                "Failed to acquire lock {}: {}",
                path.display(),
                err
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_lock_enforces_0600_and_0700_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let lock_dir = dir.join("straylight");
        let lock_path = lock_dir.join("sync.lock");

        {
            let _guard = SyncLock::acquire(&lock_path).unwrap();
            let dir_mode = fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
            // Second acquire in same process must fail with SyncInProgress
            let err = SyncLock::acquire(&lock_path).err().unwrap();
            assert!(matches!(err, StraylightError::SyncInProgress(_)));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
