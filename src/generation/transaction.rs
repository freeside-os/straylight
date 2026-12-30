use crate::adapters::boot::{
    find_uki_in_rootfs, format_loader_entry_with_label, read_base_cmdline, stage_uki_atomic,
};
use crate::adapters::btrfs::STAGING_SUBVOL_NAME;
use crate::adapters::varlink::ProgressEvent;
use crate::foundation::atomic_fs::{write_atomic_bytes, write_toml_atomic};
use crate::foundation::error::StraylightError;
use crate::generation::paths::SyncPaths;
use crate::generation::ports::SystemBackend;
use crate::generation::state::{InstalledState, SyncStateWal};
use crate::package::run_matching_triggers;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Shared atomic generation transaction used by both `sync` and `restore`.
///
/// Protocol:
/// 1. Write WAL (`staging`)
/// 2. Snapshot `prev_gen` -> `@rootfs.next`
/// 3. Run `mutate` closure (package removals/applies)
/// 4. Run declarative triggers inside `@rootfs.next`
/// 5. Write `usr/lib/freeside/state.toml` atomically
/// 6. Stage deduplicated UKI into `/boot/EFI/freeside/` if missing
/// 7. Write WAL (`committing`)
/// 8. Commit generation (ro=true, rename, btrfs sync, set-default)
/// 9. Write systemd-boot Type #1 loader entry
/// 10. Remove WAL
pub struct GenerationTransaction {
    pub prev_gen: String,
    pub next_gen: String,
    pub target_entry_name: String,
    pub label: Option<String>,
}

impl GenerationTransaction {
    pub fn execute<B, M, F>(
        &self,
        paths: &SyncPaths,
        backend: &mut B,
        on_progress: &mut F,
        mutate: M,
    ) -> Result<bool, StraylightError>
    where
        B: SystemBackend,
        F: FnMut(ProgressEvent),
        M: FnOnce(&Path, &mut F) -> Result<(BTreeSet<String>, InstalledState), StraylightError>,
    {
        write_toml_atomic(
            &paths.sync_state_wal,
            &SyncStateWal {
                state: "staging".to_string(),
                prev_gen: self.prev_gen.clone(),
                target_gen: Some(self.next_gen.clone()),
                target_entry: Some(self.target_entry_name.clone()),
                staged_uki: None,
            },
        )
        .map_err(StraylightError::TransactionFailed)?;

        on_progress(ProgressEvent {
            phase: "snapshot".to_string(),
            message: format!("Snapshotting {} -> {}", self.prev_gen, STAGING_SUBVOL_NAME),
            current: None,
            total: None,
        });
        let staging_root = backend
            .stage_next_generation(&self.prev_gen)
            .map_err(StraylightError::TransactionFailed)?;

        let (touched_paths, new_state) = mutate(&staging_root, on_progress)?;

        // Run Phase A declarative triggers inside @rootfs.next before sealing ro=true.
        let _ran_triggers = run_matching_triggers(&staging_root, &touched_paths)
            .map_err(StraylightError::TransactionFailed)?;

        let staging_state_path = staging_root.join("usr/lib/freeside/state.toml");
        write_toml_atomic(&staging_state_path, &new_state)
            .map_err(StraylightError::TransactionFailed)?;

        // Stage deduplicated UKI from @rootfs.next/usr/lib/kernel/uki-*.efi -> /boot/EFI/freeside/
        let mut uki_updated = false;
        let mut staged_uki_name: Option<String> = None;
        let mut active_uki_name: Option<String> = None;
        if let Some(src_uki) = find_uki_in_rootfs(&staging_root)
            && let Some(fname) = src_uki.file_name().and_then(|n| n.to_str())
        {
            let fname_str = fname.to_string();
            let dest_uki = paths.boot_uki_dir.join(&fname_str);
            if !dest_uki.exists() {
                on_progress(ProgressEvent {
                    phase: "uki".to_string(),
                    message: format!("Staging UKI {}", fname_str),
                    current: None,
                    total: None,
                });
                stage_uki_atomic(&src_uki, &dest_uki)?;
                uki_updated = true;
                staged_uki_name = Some(fname_str.clone());
            }
            active_uki_name = Some(fname_str);
        }

        // WAL: committing -> flip default subvolume -> write Type #1 loader entry -> remove WAL.
        write_toml_atomic(
            &paths.sync_state_wal,
            &SyncStateWal {
                state: "committing".to_string(),
                prev_gen: self.prev_gen.clone(),
                target_gen: Some(self.next_gen.clone()),
                target_entry: Some(self.target_entry_name.clone()),
                staged_uki: staged_uki_name,
            },
        )
        .map_err(StraylightError::TransactionFailed)?;

        let base_cmdline = read_base_cmdline(&staging_root);

        on_progress(ProgressEvent {
            phase: "commit".to_string(),
            message: format!("Activating generation {}", self.next_gen),
            current: None,
            total: None,
        });
        backend
            .commit_generation(&self.next_gen)
            .map_err(StraylightError::TransactionFailed)?;

        if let Some(uki_fname) = &active_uki_name {
            let entry_path = paths.boot_entries_dir.join(&self.target_entry_name);
            let entry_body = format_loader_entry_with_label(
                &self.next_gen,
                uki_fname,
                &base_cmdline,
                self.label.as_deref(),
            );
            write_atomic_bytes(&entry_path, entry_body.as_bytes())
                .map_err(StraylightError::TransactionFailed)?;
        }
        let _ = fs::remove_file(&paths.sync_state_wal);

        Ok(uki_updated)
    }
}
