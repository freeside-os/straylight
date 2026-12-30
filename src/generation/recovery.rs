use crate::adapters::boot::gc_unreferenced_ukis;
use crate::foundation::atomic_fs::load_toml;
use crate::foundation::error::StraylightError;
use crate::generation::SyncEngine;
use crate::generation::ports::SystemBackend;
use crate::generation::state::SyncStateWal;
use std::fs;
use std::path::Path;

pub(crate) fn count_tmp_files_in_dir(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".straylight_tmp"))
        .count() as u64
}

pub(crate) fn clean_tmp_files_in_dir(dir: &Path) -> u64 {
    let mut freed = 0;
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".straylight_tmp")
            && let Ok(meta) = entry.metadata()
        {
            freed += meta.len();
            let _ = fs::remove_file(entry.path());
        }
    }
    freed
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn recover_interrupted(&mut self) -> Result<(Vec<String>, u64), StraylightError> {
        let mut cleaned = Vec::new();
        let mut freed: u64 = 0;

        freed += clean_tmp_files_in_dir(&self.paths.cache_dir);
        freed += clean_tmp_files_in_dir(&self.paths.boot_uki_dir);
        freed += clean_tmp_files_in_dir(&self.paths.boot_entries_dir);

        if self.paths.sync_state_wal.exists() {
            let wal: SyncStateWal = load_toml(&self.paths.sync_state_wal)
                .map_err(StraylightError::TransactionFailed)?;
            if wal.state == "staging" || wal.state == "committing" {
                cleaned.extend(
                    self.backend
                        .cleanup_staging()
                        .map_err(StraylightError::TransactionFailed)?,
                );
                let active = self.backend.active_subvolume().unwrap_or_default();
                let default_subvol = self
                    .backend
                    .default_subvolume()
                    .unwrap_or_else(|_| active.clone());
                let is_committed = wal
                    .target_gen
                    .as_ref()
                    .is_some_and(|tg| tg == &active || tg == &default_subvol);

                if !is_committed {
                    if let Some(target_gen) = &wal.target_gen {
                        let _ = self.backend.delete_generation(target_gen);
                        cleaned.push(target_gen.clone());
                    }
                    if let Some(target_entry) = &wal.target_entry {
                        let entry_path = self.paths.boot_entries_dir.join(target_entry);
                        if entry_path.exists()
                            && let Ok(m) = fs::metadata(&entry_path)
                        {
                            freed += m.len();
                            let _ = fs::remove_file(&entry_path);
                        }
                    }
                    if wal.staged_uki.is_some() {
                        freed += gc_unreferenced_ukis(
                            &self.paths.boot_uki_dir,
                            &self.paths.boot_entries_dir,
                        );
                    }
                }
            }
            let _ = fs::remove_file(&self.paths.sync_state_wal);
        } else {
            cleaned.extend(
                self.backend
                    .cleanup_staging()
                    .map_err(StraylightError::TransactionFailed)?,
            );
        }

        Ok((cleaned, freed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::btrfs::STAGING_SUBVOL_NAME;
    use crate::foundation::atomic_fs::write_toml_atomic;
    use crate::generation::test_support::{MockBackend, make_test_paths};

    #[test]
    fn test_recover_interrupted_cleans_staging_and_orphan_uki() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join(STAGING_SUBVOL_NAME)).unwrap();

        let paths = make_test_paths(&dir, dir.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let orphan_uki = paths.boot_uki_dir.join("uki-7.1.3.efi");
        fs::write(&orphan_uki, b"orphan").unwrap();
        let orphan_entry = paths.boot_entries_dir.join("freeside-1-abcd.conf");
        fs::write(
            &orphan_entry,
            b"title orphan\nefi /EFI/freeside/uki-7.1.3.efi\n",
        )
        .unwrap();
        let tmp_cache = paths.cache_dir.join(".pkg.straylight_tmp");
        fs::write(&tmp_cache, b"partial").unwrap();

        write_toml_atomic(
            &paths.sync_state_wal,
            &SyncStateWal {
                state: "staging".to_string(),
                prev_gen: "@rootfs_gen0".to_string(),
                target_gen: Some("@rootfs_1_abcd".to_string()),
                target_entry: Some("freeside-1-abcd.conf".to_string()),
                staged_uki: Some("uki-7.1.3.efi".to_string()),
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        let res = engine.prune(3, true).unwrap();
        assert!(
            res.removed_generations
                .contains(&STAGING_SUBVOL_NAME.to_string())
        );
        assert!(!pool_dir.join(STAGING_SUBVOL_NAME).exists());
        assert!(!orphan_entry.exists());
        assert!(!orphan_uki.exists());
        assert!(!tmp_cache.exists());
        assert!(!paths.sync_state_wal.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_recover_interrupted_committing_preserves_pre_reboot_default_gen() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join("@rootfs_1_abcd")).unwrap();
        backend.generations.push("@rootfs_1_abcd".to_string());
        backend.default_subvol = "@rootfs_1_abcd".to_string(); // committed, not yet rebooted

        let paths = make_test_paths(&dir, dir.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        let uki = paths.boot_uki_dir.join("uki-7.1.3.efi");
        fs::write(&uki, b"valid-uki").unwrap();
        let entry = paths.boot_entries_dir.join("freeside-1-abcd.conf");
        fs::write(&entry, b"title gen1\nefi /EFI/freeside/uki-7.1.3.efi\n").unwrap();

        write_toml_atomic(
            &paths.sync_state_wal,
            &SyncStateWal {
                state: "committing".to_string(),
                prev_gen: "@rootfs_gen0".to_string(),
                target_gen: Some("@rootfs_1_abcd".to_string()),
                target_entry: Some("freeside-1-abcd.conf".to_string()),
                staged_uki: Some("uki-7.1.3.efi".to_string()),
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        let _ = engine.prune(3, true).unwrap();
        assert!(uki.exists());
        assert!(entry.exists());
        assert!(!paths.sync_state_wal.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
