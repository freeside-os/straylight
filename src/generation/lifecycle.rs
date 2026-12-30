use crate::adapters::boot::{
    find_unreferenced_ukis, gc_unreferenced_ukis_detailed, list_uki_sizes, scan_boot_entries,
    update_loader_entry_title,
};
use crate::adapters::btrfs::parse_generation_number;
use crate::adapters::varlink::{
    GenerationDiffResult, GenerationInfo, GenerationListResult, NameResult, OrphanReport,
    PackageChange, PinResult, PruneResult, RollbackResult,
};
use crate::foundation::atomic_fs::{load_toml_or_default, write_toml_atomic};
use crate::foundation::error::StraylightError;
use crate::foundation::validation::validate_generation_name;
use crate::generation::SyncEngine;
use crate::generation::paths::SyncLock;
use crate::generation::planner::{PrunePlanInputs, RemovePlanInputs, plan_prune, plan_remove};
use crate::generation::ports::SystemBackend;
use crate::generation::query::non_empty_opt;
use crate::generation::recovery::{clean_tmp_files_in_dir, count_tmp_files_in_dir};
use crate::generation::state::{
    DesiredConfig, GenerationNames, InstalledState, PinnedGenerations, RepoCheckState,
    StraylightConfig,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn resolve_generation_selector(
    gens: &[String],
    selector: &str,
) -> Result<String, StraylightError> {
    let sel = selector.trim();
    if sel.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Generation selector cannot be empty".to_string(),
        ));
    }
    if gens.iter().any(|g| g == sel) {
        return Ok(sel.to_string());
    }
    let num_candidate = sel
        .parse::<u64>()
        .ok()
        .or_else(|| sel.strip_prefix("gen").and_then(|s| s.parse::<u64>().ok()));
    if let Some(num) = num_candidate {
        let matches: Vec<&String> = gens
            .iter()
            .filter(|g| parse_generation_number(g) == Some(num))
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            return Err(StraylightError::InvalidInput(format!(
                "Ambiguous generation number '{}': matches {:?}",
                sel, matches
            )));
        }
    }
    let hash_matches: Vec<&String> = gens
        .iter()
        .filter(|g| {
            g.strip_prefix("@rootfs_")
                .and_then(|rest| rest.split_once('_'))
                .is_some_and(|(_, hash)| hash.starts_with(sel))
        })
        .collect();
    match hash_matches.len() {
        1 => Ok(hash_matches[0].clone()),
        0 => Err(StraylightError::InvalidInput(format!(
            "Generation '{}' not found",
            sel
        ))),
        _ => Err(StraylightError::InvalidInput(format!(
            "Ambiguous generation selector '{}': matches {:?}",
            sel, hash_matches
        ))),
    }
}

pub fn resolve_generation_selector_with_names(
    gens: &[String],
    names: &BTreeMap<String, String>,
    selector: &str,
) -> Result<String, StraylightError> {
    let sel = selector.trim();
    if sel.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Generation selector cannot be empty".to_string(),
        ));
    }
    if gens.iter().any(|g| g == sel) {
        return Ok(sel.to_string());
    }
    let live_set: HashSet<&str> = gens.iter().map(String::as_str).collect();
    let label_matches: Vec<&String> = names
        .iter()
        .filter(|(g, lbl)| live_set.contains(g.as_str()) && lbl.as_str() == sel)
        .map(|(g, _)| g)
        .collect();
    if label_matches.len() == 1 {
        return Ok(label_matches[0].clone());
    }
    if label_matches.len() > 1 {
        return Err(StraylightError::InvalidInput(format!(
            "Ambiguous generation name '{}': matches {:?}",
            sel, label_matches
        )));
    }
    resolve_generation_selector(gens, sel)
}

fn collect_boot_entry_sizes(
    boot_entries_dir: &Path,
    boot_entries: &BTreeMap<String, (String, Option<String>)>,
) -> HashMap<String, u64> {
    let mut sizes = HashMap::new();
    for (fname, _) in boot_entries.values() {
        if let Ok(meta) = fs::metadata(boot_entries_dir.join(fname)) {
            sizes.insert(fname.clone(), meta.len());
        }
    }
    sizes
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn load_daemon_config(&self) -> Result<StraylightConfig, StraylightError> {
        load_toml_or_default(&self.paths.straylight_toml)
            .map_err(StraylightError::TransactionFailed)
    }

    pub(crate) fn load_gen_names(&self) -> BTreeMap<String, String> {
        let names: GenerationNames =
            load_toml_or_default(&self.paths.gen_names_toml).unwrap_or_default();
        names.names
    }

    pub(crate) fn cleanup_removed_gen_metadata(&self, removed: &[String]) {
        if removed.is_empty() {
            return;
        }
        let removed_set: HashSet<&str> = removed.iter().map(String::as_str).collect();

        let mut pinned_set = self.load_pinned_set();
        let orig_pinned_len = pinned_set.len();
        pinned_set.retain(|g| !removed_set.contains(g.as_str()));
        if pinned_set.len() != orig_pinned_len
            && let Err(e) = write_toml_atomic(
                &self.paths.pinned_gens_toml,
                &PinnedGenerations {
                    generations: pinned_set.into_iter().collect(),
                },
            )
        {
            eprintln!(
                "straylightd: failed to update {}: {}",
                self.paths.pinned_gens_toml.display(),
                e
            );
        }

        let mut names = self.load_gen_names();
        let orig_names_len = names.len();
        names.retain(|g, _| !removed_set.contains(g.as_str()));
        if names.len() != orig_names_len
            && let Err(e) =
                write_toml_atomic(&self.paths.gen_names_toml, &GenerationNames { names })
        {
            eprintln!(
                "straylightd: failed to update {}: {}",
                self.paths.gen_names_toml.display(),
                e
            );
        }
    }

    pub(crate) fn validate_unique_gen_name(
        &self,
        label: &str,
        exclude_gen: Option<&str>,
        live_gens: &[String],
    ) -> Result<(), StraylightError> {
        let live_set: HashSet<&str> = live_gens.iter().map(String::as_str).collect();
        let names = self.load_gen_names();
        for (gen_name, existing_label) in names {
            if Some(gen_name.as_str()) != exclude_gen
                && live_set.contains(gen_name.as_str())
                && existing_label == label
            {
                return Err(StraylightError::InvalidInput(format!(
                    "Generation name '{}' is already used by {}",
                    label, gen_name
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn persist_gen_name(
        &self,
        gen_name: &str,
        label: Option<&str>,
        live_gens: &[String],
    ) -> Result<(), StraylightError> {
        let live_set: HashSet<&str> = live_gens.iter().map(String::as_str).collect();
        let mut names = self.load_gen_names();
        names.retain(|g, _| live_set.contains(g.as_str()));
        match label {
            Some(lbl) => {
                names.insert(gen_name.to_string(), lbl.to_string());
            }
            None => {
                names.remove(gen_name);
            }
        }
        write_toml_atomic(&self.paths.gen_names_toml, &GenerationNames { names })
            .map_err(StraylightError::TransactionFailed)
    }

    pub fn set_generation_name(
        &self,
        selector: &str,
        raw_label: Option<&str>,
    ) -> Result<NameResult, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let names = self.load_gen_names();
        let gen_name = resolve_generation_selector_with_names(&gens, &names, selector)?;

        let label = match raw_label {
            Some(raw) => {
                let clean = validate_generation_name(raw)?;
                self.validate_unique_gen_name(&clean, Some(&gen_name), &gens)?;
                self.persist_gen_name(&gen_name, Some(&clean), &gens)?;
                update_loader_entry_title(&self.paths.boot_entries_dir, &gen_name, Some(&clean))?;
                Some(clean)
            }
            None => {
                self.persist_gen_name(&gen_name, None, &gens)?;
                update_loader_entry_title(&self.paths.boot_entries_dir, &gen_name, None)?;
                None
            }
        };

        Ok(NameResult {
            generation: gen_name,
            label,
        })
    }

    fn load_pinned_set(&self) -> BTreeSet<String> {
        let pinned: PinnedGenerations =
            load_toml_or_default(&self.paths.pinned_gens_toml).unwrap_or_default();
        pinned.generations.into_iter().collect()
    }

    fn cache_tarballs(&self) -> Vec<(PathBuf, u64)> {
        let mut items = Vec::new();
        let Ok(entries) = fs::read_dir(&self.paths.cache_dir) else {
            return items;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if (name.ends_with(".tar.gz") || name.ends_with(".tgz"))
                && let Ok(meta) = entry.metadata()
                && meta.is_file()
            {
                items.push((p, meta.len()));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    fn cache_stats(&self) -> (u64, u64) {
        let items = self.cache_tarballs();
        let bytes: u64 = items.iter().map(|(_, s)| *s).sum();
        (bytes, items.len() as u64)
    }

    fn list_prunable_cache_tarballs(&self) -> Vec<(PathBuf, u64)> {
        let desired: DesiredConfig =
            load_toml_or_default(&self.paths.packages_toml).unwrap_or_default();
        let mut protected: HashSet<PathBuf> = HashSet::new();
        for entry in desired.packages.local.values() {
            let p = Path::new(&entry.path);
            if let Ok(canon) = p.canonicalize() {
                protected.insert(canon);
            } else {
                protected.insert(p.to_path_buf());
            }
        }
        self.cache_tarballs()
            .into_iter()
            .filter(|(p, _)| {
                let key = p.canonicalize().unwrap_or_else(|_| p.clone());
                !protected.contains(&key)
            })
            .collect()
    }

    fn list_candidate_cache_trees(&self) -> Vec<(String, PathBuf, u64)> {
        let trees_dir = self.paths.trees_cache_dir();
        let Ok(entries) = fs::read_dir(&trees_dir) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(hash) = fname.strip_suffix(".toml")
                && let Ok(meta) = entry.metadata()
            {
                items.push((hash.to_string(), p, meta.len()));
            }
        }
        items.sort_by(|a, b| a.1.cmp(&b.1));
        items
    }

    fn detect_orphans(&self, gen_set: &HashSet<String>, has_staging: bool) -> OrphanReport {
        let entries = scan_boot_entries(&self.paths.boot_entries_dir);
        let mut orphan_boot_entries = Vec::new();
        let mut valid_ukis = HashSet::new();
        for (sv, (fname, uki)) in &entries {
            if gen_set.contains(sv) {
                if let Some(u) = uki {
                    valid_ukis.insert(u.clone());
                }
            } else {
                orphan_boot_entries.push(fname.clone());
            }
        }
        orphan_boot_entries.sort();
        let unreferenced_ukis = find_unreferenced_ukis(&self.paths.boot_uki_dir, &valid_ukis)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let tmp_files = count_tmp_files_in_dir(&self.paths.cache_dir)
            + count_tmp_files_in_dir(&self.paths.boot_uki_dir)
            + count_tmp_files_in_dir(&self.paths.boot_entries_dir);

        OrphanReport {
            staging_subvolume: has_staging,
            stale_wal: self.paths.sync_state_wal.exists(),
            orphan_boot_entries,
            unreferenced_ukis,
            tmp_files,
        }
    }

    pub fn list_generations(&self) -> Result<GenerationListResult, StraylightError> {
        let active = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());
        let pool = self
            .backend
            .inspect_pool()
            .map_err(StraylightError::TransactionFailed)?;
        let pinned = self.load_pinned_set();
        let gen_names = self.load_gen_names();
        let boot_entries = scan_boot_entries(&self.paths.boot_entries_dir);
        let gen_set: HashSet<String> = pool.generations.iter().map(|g| g.name.clone()).collect();
        let orphans = self.detect_orphans(&gen_set, pool.has_staging);
        let (cache_bytes, cache_files) = self.cache_stats();

        let mut generations = Vec::with_capacity(pool.generations.len());
        let mut total_exclusive_bytes: u64 = 0;

        for meta in pool.generations {
            let number = parse_generation_number(&meta.name).unwrap_or(0);
            let is_running = meta.name == active;
            let is_default = meta.name == default_subvol;
            let is_pinned = pinned.contains(&meta.name);
            let state = meta.state.or_else(|| {
                if is_running {
                    load_toml_or_default(&self.paths.state_toml).ok()
                } else {
                    None
                }
            });
            let (profile, branch, tree, package_count, created_at) = match state {
                Some(s) => {
                    let created = non_empty_opt(&s.synced_at)
                        .filter(|v| v != "0")
                        .or_else(|| meta.created_at.map(|t| t.to_string()));
                    (
                        non_empty_opt(&s.profile),
                        non_empty_opt(&s.branch),
                        non_empty_opt(&s.tree),
                        s.packages.len() as u64,
                        created,
                    )
                }
                None => (None, None, None, 0, meta.created_at.map(|t| t.to_string())),
            };
            let (has_boot_entry, kernel) = match boot_entries.get(&meta.name) {
                Some((_, uki)) => {
                    let kver = uki.as_deref().map(|u| {
                        u.strip_prefix("uki-")
                            .and_then(|s| s.strip_suffix(".efi"))
                            .unwrap_or(u)
                            .to_string()
                    });
                    (true, kver)
                }
                None => (false, None),
            };
            if let Some(excl) = meta.exclusive_bytes {
                total_exclusive_bytes = total_exclusive_bytes.saturating_add(excl);
            }
            generations.push(GenerationInfo {
                name: meta.name.clone(),
                label: gen_names.get(&meta.name).cloned(),
                number,
                is_running,
                is_default,
                is_pinned,
                created_at,
                profile,
                branch,
                tree,
                package_count,
                kernel,
                has_boot_entry,
                total_bytes: meta.total_bytes,
                exclusive_bytes: meta.exclusive_bytes,
            });
        }

        generations.sort_by(|a, b| b.number.cmp(&a.number).then_with(|| b.name.cmp(&a.name)));
        Ok(GenerationListResult {
            generations,
            total_exclusive_bytes,
            cache_bytes,
            cache_files,
            orphans,
        })
    }

    fn load_state_for_generation(
        &self,
        gen_name: &str,
        active: &str,
    ) -> Result<InstalledState, StraylightError> {
        if let Ok(Some(st)) = self.backend.read_generation_state(gen_name) {
            return Ok(st);
        }
        if gen_name == active {
            return load_toml_or_default(&self.paths.state_toml)
                .map_err(StraylightError::TransactionFailed);
        }
        Err(StraylightError::InvalidInput(format!(
            "No state.toml found for generation '{}'",
            gen_name
        )))
    }

    pub fn diff_generations(
        &self,
        from_sel: &str,
        to_sel: Option<&str>,
    ) -> Result<GenerationDiffResult, StraylightError> {
        let active = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let names = self.load_gen_names();
        let from_name = resolve_generation_selector_with_names(&gens, &names, from_sel)?;
        let to_name = match to_sel {
            Some(sel) => resolve_generation_selector_with_names(&gens, &names, sel)?,
            None => active.clone(),
        };
        let from_state = self.load_state_for_generation(&from_name, &active)?;
        let to_state = self.load_state_for_generation(&to_name, &active)?;

        let mut added = Vec::new();
        let mut updated = Vec::new();
        let mut removed = Vec::new();
        for (pkg, to_pkg) in &to_state.packages {
            match from_state.packages.get(pkg) {
                None => added.push(PackageChange {
                    name: pkg.clone(),
                    old_version: None,
                    new_version: Some(to_pkg.version.clone()),
                    size: None,
                    source: "gen".to_string(),
                    cached: false,
                }),
                Some(from_pkg) if from_pkg.sha256 != to_pkg.sha256 => {
                    updated.push(PackageChange {
                        name: pkg.clone(),
                        old_version: Some(from_pkg.version.clone()),
                        new_version: Some(to_pkg.version.clone()),
                        size: None,
                        source: "gen".to_string(),
                        cached: false,
                    });
                }
                Some(_) => {}
            }
        }
        for (pkg, from_pkg) in &from_state.packages {
            if !to_state.packages.contains_key(pkg) {
                removed.push(PackageChange {
                    name: pkg.clone(),
                    old_version: Some(from_pkg.version.clone()),
                    new_version: None,
                    size: None,
                    source: "gen".to_string(),
                    cached: false,
                });
            }
        }

        Ok(GenerationDiffResult {
            from: from_name,
            to: to_name,
            from_profile: non_empty_opt(&from_state.profile),
            to_profile: non_empty_opt(&to_state.profile),
            from_branch: non_empty_opt(&from_state.branch),
            to_branch: non_empty_opt(&to_state.branch),
            from_tree: non_empty_opt(&from_state.tree),
            to_tree: non_empty_opt(&to_state.tree),
            added,
            updated,
            removed,
        })
    }

    pub fn set_generation_pinned(
        &self,
        selector: &str,
        pinned: bool,
    ) -> Result<PinResult, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let names = self.load_gen_names();
        let name = resolve_generation_selector_with_names(&gens, &names, selector)?;
        let mut set = self.load_pinned_set();
        if pinned {
            set.insert(name.clone());
        } else {
            set.remove(&name);
        }
        write_toml_atomic(
            &self.paths.pinned_gens_toml,
            &PinnedGenerations {
                generations: set.into_iter().collect(),
            },
        )
        .map_err(StraylightError::TransactionFailed)?;
        Ok(PinResult {
            generation: name,
            pinned,
        })
    }

    pub fn rollback_generation(
        &mut self,
        selector: Option<&str>,
    ) -> Result<RollbackResult, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let active = self
            .backend
            .active_subvolume()
            .map_err(StraylightError::TransactionFailed)?;
        let previous_default = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());
        let mut gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        gens.sort_by_key(|g| parse_generation_number(g).unwrap_or(0));
        gens.reverse();

        let names = self.load_gen_names();
        let target = match selector {
            Some(sel) => resolve_generation_selector_with_names(&gens, &names, sel)?,
            None => {
                let def_num = parse_generation_number(&previous_default).unwrap_or(0);
                gens.iter()
                    .find(|g| {
                        **g != previous_default && parse_generation_number(g).unwrap_or(0) < def_num
                    })
                    .or_else(|| gens.iter().find(|g| **g != previous_default))
                    .cloned()
                    .ok_or_else(|| {
                        StraylightError::InvalidInput(
                            "No other generation available to roll back to".to_string(),
                        )
                    })?
            }
        };

        self.backend
            .set_default_generation(&target)
            .map_err(StraylightError::TransactionFailed)?;

        Ok(RollbackResult {
            reboot_required: target != active,
            generation: target,
            previous_default,
        })
    }

    pub fn remove_generations(
        &mut self,
        selectors: &[String],
        dry_run: bool,
    ) -> Result<PruneResult, StraylightError> {
        let _lock = if !dry_run {
            Some(SyncLock::acquire(&self.paths.lock_file)?)
        } else {
            None
        };
        let active = self
            .backend
            .active_subvolume()
            .map_err(StraylightError::TransactionFailed)?;
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());
        let pool = self
            .backend
            .inspect_pool()
            .map_err(StraylightError::TransactionFailed)?;
        let pinned = self.load_pinned_set();
        let gen_names = self.load_gen_names();
        let boot_entries = scan_boot_entries(&self.paths.boot_entries_dir);
        let boot_entry_sizes =
            collect_boot_entry_sizes(&self.paths.boot_entries_dir, &boot_entries);
        let uki_sizes = list_uki_sizes(&self.paths.boot_uki_dir);

        let plan = plan_remove(RemovePlanInputs {
            pool: &pool,
            active: &active,
            default_subvol: &default_subvol,
            pinned: &pinned,
            names: &gen_names,
            selectors,
            boot_entries: &boot_entries,
            boot_entry_sizes: &boot_entry_sizes,
            uki_sizes: &uki_sizes,
        })?;

        if dry_run {
            return Ok(plan.into_prune_result(true));
        }

        let mut removed_boot_entries = Vec::new();
        let mut boot_freed_bytes = 0u64;

        for g in &plan.generations_to_remove {
            self.backend
                .delete_generation(g)
                .map_err(StraylightError::TransactionFailed)?;
        }
        self.cleanup_removed_gen_metadata(&plan.generations_to_remove);
        for fname in &plan.entries_to_remove {
            let p = self.paths.boot_entries_dir.join(fname);
            if p.exists()
                && let Ok(m) = fs::metadata(&p)
                && fs::remove_file(&p).is_ok()
            {
                boot_freed_bytes = boot_freed_bytes.saturating_add(m.len());
                removed_boot_entries.push(fname.clone());
            }
        }

        // Sweep any remaining orphan boot entries referencing deleted subvolumes.
        let live_gens: HashSet<String> = self
            .backend
            .list_generations()
            .unwrap_or_default()
            .into_iter()
            .collect();
        for (sv, (fname, _)) in scan_boot_entries(&self.paths.boot_entries_dir) {
            if !live_gens.contains(&sv) {
                let p = self.paths.boot_entries_dir.join(&fname);
                if let Ok(m) = fs::metadata(&p)
                    && fs::remove_file(&p).is_ok()
                {
                    boot_freed_bytes = boot_freed_bytes.saturating_add(m.len());
                    removed_boot_entries.push(fname);
                }
            }
        }

        let (removed_ukis, uki_bytes) =
            gc_unreferenced_ukis_detailed(&self.paths.boot_uki_dir, &self.paths.boot_entries_dir);
        boot_freed_bytes = boot_freed_bytes.saturating_add(uki_bytes);
        let freed_bytes = plan
            .generations_freed_bytes
            .saturating_add(boot_freed_bytes);

        Ok(PruneResult {
            removed_generations: plan.generations_to_remove,
            freed_bytes,
            dry_run: false,
            generations_freed_bytes: plan.generations_freed_bytes,
            boot_freed_bytes,
            cache_freed_bytes: 0,
            removed_boot_entries,
            removed_ukis,
            removed_cache_files: 0,
        })
    }

    pub fn prune(
        &mut self,
        keep: usize,
        recover_only: bool,
    ) -> Result<PruneResult, StraylightError> {
        self.prune_with_options(Some(keep), recover_only, false, None, false)
    }

    pub fn prune_with_options(
        &mut self,
        keep: Option<usize>,
        recover_only: bool,
        dry_run: bool,
        older_than_secs: Option<u64>,
        clean_cache: bool,
    ) -> Result<PruneResult, StraylightError> {
        let effective_keep = match keep {
            Some(k) => k,
            None => self.load_daemon_config()?.prune.keep,
        };
        let _lock = if !dry_run {
            Some(SyncLock::acquire(&self.paths.lock_file)?)
        } else {
            None
        };
        self.prune_unlocked(
            effective_keep,
            recover_only,
            dry_run,
            older_than_secs,
            clean_cache,
        )
    }

    pub(crate) fn prune_unlocked(
        &mut self,
        keep: usize,
        recover_only: bool,
        dry_run: bool,
        older_than_secs: Option<u64>,
        clean_cache: bool,
    ) -> Result<PruneResult, StraylightError> {
        let active = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());
        let pool = self
            .backend
            .inspect_pool()
            .map_err(StraylightError::TransactionFailed)?;
        let pinned = self.load_pinned_set();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let boot_entries = scan_boot_entries(&self.paths.boot_entries_dir);
        let boot_entry_sizes =
            collect_boot_entry_sizes(&self.paths.boot_entries_dir, &boot_entries);
        let uki_sizes = list_uki_sizes(&self.paths.boot_uki_dir);
        let prunable_tarballs = if clean_cache {
            self.list_prunable_cache_tarballs()
        } else {
            Vec::new()
        };
        let candidate_trees = if clean_cache {
            self.list_candidate_cache_trees()
        } else {
            Vec::new()
        };
        let repo_state: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();

        let plan = plan_prune(PrunePlanInputs {
            pool: &pool,
            active: &active,
            default_subvol: &default_subvol,
            pinned: &pinned,
            keep,
            recover_only,
            older_than_secs,
            now_secs,
            boot_entries: &boot_entries,
            boot_entry_sizes: &boot_entry_sizes,
            uki_sizes: &uki_sizes,
            prunable_tarballs,
            candidate_trees: &candidate_trees,
            protected_remote_tree: repo_state.last_remote_tree.as_deref(),
            clean_cache,
        });

        if dry_run {
            return Ok(plan.into_prune_result(true));
        }

        let (mut removed_generations, mut boot_freed_bytes) = self.recover_interrupted()?;
        let mut removed_boot_entries = Vec::new();
        let mut cache_freed_bytes = 0u64;
        let mut removed_cache_files = 0u64;

        for g in &plan.generations_to_remove {
            self.backend
                .delete_generation(g)
                .map_err(StraylightError::TransactionFailed)?;
            removed_generations.push(g.clone());
        }
        self.cleanup_removed_gen_metadata(&plan.generations_to_remove);
        for fname in plan
            .orphan_boot_entries
            .iter()
            .chain(plan.entries_to_remove.iter())
        {
            let p = self.paths.boot_entries_dir.join(fname);
            if p.exists()
                && let Ok(em) = fs::metadata(&p)
                && fs::remove_file(&p).is_ok()
            {
                boot_freed_bytes = boot_freed_bytes.saturating_add(em.len());
                removed_boot_entries.push(fname.clone());
            }
        }

        // Sweep any orphan boot entries pointing to deleted subvolumes.
        let live_gens: HashSet<String> = self
            .backend
            .list_generations()
            .unwrap_or_default()
            .into_iter()
            .collect();
        for (sv, (fname, _)) in scan_boot_entries(&self.paths.boot_entries_dir) {
            if !live_gens.contains(&sv) {
                let p = self.paths.boot_entries_dir.join(&fname);
                if let Ok(m) = fs::metadata(&p)
                    && fs::remove_file(&p).is_ok()
                {
                    boot_freed_bytes = boot_freed_bytes.saturating_add(m.len());
                    removed_boot_entries.push(fname);
                }
            }
        }

        let (removed_ukis, uki_bytes) =
            gc_unreferenced_ukis_detailed(&self.paths.boot_uki_dir, &self.paths.boot_entries_dir);
        boot_freed_bytes = boot_freed_bytes.saturating_add(uki_bytes);
        cache_freed_bytes =
            cache_freed_bytes.saturating_add(clean_tmp_files_in_dir(&self.paths.cache_dir));

        for (path, sz) in &plan.cache_tarballs_to_remove {
            if fs::remove_file(path).is_ok() {
                cache_freed_bytes = cache_freed_bytes.saturating_add(*sz);
                removed_cache_files += 1;
            }
        }
        for (path, sz) in &plan.cache_trees_to_remove {
            if fs::remove_file(path).is_ok() {
                cache_freed_bytes = cache_freed_bytes.saturating_add(*sz);
                removed_cache_files += 1;
            }
        }

        let freed_bytes = plan
            .generations_freed_bytes
            .saturating_add(boot_freed_bytes)
            .saturating_add(cache_freed_bytes);

        Ok(PruneResult {
            removed_generations,
            freed_bytes,
            dry_run: false,
            generations_freed_bytes: plan.generations_freed_bytes,
            boot_freed_bytes,
            cache_freed_bytes,
            removed_boot_entries,
            removed_ukis,
            removed_cache_files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::boot::{DEFAULT_KERNEL_CMDLINE, format_loader_entry};
    use crate::adapters::btrfs::STAGING_SUBVOL_NAME;
    use crate::foundation::time::parse_duration_secs;
    use crate::generation::state::{
        DesiredPackages, InstalledPackage, LocalPackageEntry, SystemConfig,
    };
    use crate::generation::test_support::{MockBackend, make_test_paths};

    #[test]
    fn test_parse_duration_and_resolve_generation_selector() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_duration_secs("14d").unwrap(), 14 * 86_400);
        assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
        assert!(parse_duration_secs("0d").is_err());
        assert!(parse_duration_secs("5x").is_err());
        assert!(parse_duration_secs("").is_err());

        let gens = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_deadbeef".to_string(),
            "@rootfs_2_cafebabe".to_string(),
        ];
        assert_eq!(
            resolve_generation_selector(&gens, "@rootfs_1_deadbeef").unwrap(),
            "@rootfs_1_deadbeef"
        );
        assert_eq!(
            resolve_generation_selector(&gens, "0").unwrap(),
            "@rootfs_gen0"
        );
        assert_eq!(
            resolve_generation_selector(&gens, "gen1").unwrap(),
            "@rootfs_1_deadbeef"
        );
        assert_eq!(
            resolve_generation_selector(&gens, "cafe").unwrap(),
            "@rootfs_2_cafebabe"
        );
        assert!(resolve_generation_selector(&gens, "99").is_err());
    }

    #[test]
    fn test_generation_list_diff_pin_rollback_remove_and_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_2_cafebabe");
        fs::create_dir_all(pool_dir.join("@rootfs_gen0")).unwrap();
        fs::create_dir_all(pool_dir.join("@rootfs_1_deadbeef")).unwrap();
        fs::create_dir_all(pool_dir.join(STAGING_SUBVOL_NAME)).unwrap();
        backend.generations = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_deadbeef".to_string(),
            "@rootfs_2_cafebabe".to_string(),
        ];

        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_2_cafebabe/usr/lib/freeside/state.toml"),
        );
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let make_state =
            |tree: &str, profile: &str, synced: &str, pkgs: Vec<(&str, &str, &str)>| {
                let mut map = BTreeMap::new();
                for (n, v, h) in pkgs {
                    map.insert(
                        n.to_string(),
                        InstalledPackage {
                            version: v.to_string(),
                            sha256: h.to_string(),
                        },
                    );
                }
                InstalledState {
                    branch: "main".to_string(),
                    tree: tree.to_string(),
                    profile: profile.to_string(),
                    synced_at: synced.to_string(),
                    desired_apps: vec![],
                    local_overrides: BTreeMap::new(),
                    packages: map,
                }
            };

        let old_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(30 * 86_400)
            .to_string();
        let new_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(3600)
            .to_string();

        write_toml_atomic(
            &pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            &make_state(
                "gen0hash",
                "core",
                &old_ts,
                vec![("bash", "5.2", "h1"), ("nano", "8.1", "h2")],
            ),
        )
        .unwrap();
        write_toml_atomic(
            &pool_dir.join("@rootfs_1_deadbeef/usr/lib/freeside/state.toml"),
            &make_state(
                "deadbeef",
                "core",
                &new_ts,
                vec![("bash", "5.2", "h1"), ("nano", "8.2", "h3")],
            ),
        )
        .unwrap();
        write_toml_atomic(
            &pool_dir.join("@rootfs_2_cafebabe/usr/lib/freeside/state.toml"),
            &make_state(
                "cafebabe",
                "server",
                &new_ts,
                vec![("bash", "5.2", "h1"), ("kitty", "0.38", "h4")],
            ),
        )
        .unwrap();

        fs::write(paths.boot_uki_dir.join("uki-7.1.2.efi"), vec![1u8; 1024]).unwrap();
        fs::write(paths.boot_uki_dir.join("uki-7.1.3.efi"), vec![2u8; 2048]).unwrap();
        fs::write(paths.boot_uki_dir.join("uki-orphan.efi"), vec![3u8; 512]).unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-gen0.conf"),
            format_loader_entry("@rootfs_gen0", "uki-7.1.2.efi", DEFAULT_KERNEL_CMDLINE),
        )
        .unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-1-deadbeef.conf"),
            format_loader_entry(
                "@rootfs_1_deadbeef",
                "uki-7.1.3.efi",
                DEFAULT_KERNEL_CMDLINE,
            ),
        )
        .unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-2-cafebabe.conf"),
            format_loader_entry(
                "@rootfs_2_cafebabe",
                "uki-7.1.3.efi",
                DEFAULT_KERNEL_CMDLINE,
            ),
        )
        .unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-9-stale.conf"),
            format_loader_entry("@rootfs_9_stale", "uki-7.1.3.efi", DEFAULT_KERNEL_CMDLINE),
        )
        .unwrap();

        let local_tb = paths.cache_dir.join("localpkg-1.0.tar.gz");
        let stale_tb = paths.cache_dir.join("oldpkg-1.0.tar.gz");
        fs::write(&local_tb, vec![0u8; 400]).unwrap();
        fs::write(&stale_tb, vec![0u8; 600]).unwrap();
        let mut local_map = BTreeMap::new();
        local_map.insert(
            "localpkg".to_string(),
            LocalPackageEntry {
                path: local_tb.to_string_lossy().to_string(),
                version: "1.0".to_string(),
                sha256: "abc".to_string(),
            },
        );
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig::default(),
                packages: DesiredPackages {
                    apps: vec![],
                    local: local_map,
                },
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);

        let list = engine.list_generations().unwrap();
        assert_eq!(list.generations.len(), 3);
        assert_eq!(list.generations[0].number, 2);
        assert!(list.generations[0].is_running);
        assert!(list.generations[0].is_default);
        assert_eq!(list.generations[0].kernel.as_deref(), Some("7.1.3"));
        assert!(list.generations[0].total_bytes.is_some());
        assert!(list.generations[0].exclusive_bytes.is_some());
        assert_eq!(list.cache_files, 2);
        assert_eq!(list.cache_bytes, 1000);
        assert!(list.orphans.staging_subvolume);
        assert_eq!(
            list.orphans.orphan_boot_entries,
            vec!["freeside-9-stale.conf"]
        );
        assert_eq!(list.orphans.unreferenced_ukis, vec!["uki-orphan.efi"]);

        let diff = engine.diff_generations("0", None).unwrap();
        assert_eq!(diff.from, "@rootfs_gen0");
        assert_eq!(diff.to, "@rootfs_2_cafebabe");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "kitty");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].name, "nano");

        engine.set_generation_pinned("0", true).unwrap();
        // Removing the running generation must fail
        assert!(
            engine
                .remove_generations(&["2".to_string()], false)
                .is_err()
        );

        let dry = engine
            .prune_with_options(Some(0), false, true, Some(14 * 86_400), true)
            .unwrap();
        assert!(dry.dry_run);
        assert!(
            dry.removed_generations
                .contains(&STAGING_SUBVOL_NAME.to_string())
        );
        assert!(
            !dry.removed_generations
                .contains(&"@rootfs_gen0".to_string())
        );
        assert!(
            !dry.removed_generations
                .contains(&"@rootfs_1_deadbeef".to_string())
        );
        assert_eq!(dry.removed_cache_files, 1);
        assert_eq!(dry.cache_freed_bytes, 600);
        assert!(stale_tb.exists());

        let pruned = engine
            .prune_with_options(Some(0), false, false, Some(14 * 86_400), true)
            .unwrap();
        assert!(!pool_dir.join(STAGING_SUBVOL_NAME).exists());
        assert!(
            !paths
                .boot_entries_dir
                .join("freeside-9-stale.conf")
                .exists()
        );
        assert!(!paths.boot_uki_dir.join("uki-orphan.efi").exists());
        assert!(!stale_tb.exists());
        assert!(local_tb.exists());
        assert_eq!(pruned.removed_cache_files, 1);

        engine.set_generation_pinned("gen0", false).unwrap();
        let rm_dry = engine.remove_generations(&["0".to_string()], true).unwrap();
        assert!(rm_dry.dry_run);
        assert_eq!(rm_dry.removed_generations, vec!["@rootfs_gen0"]);
        assert_eq!(rm_dry.removed_ukis, vec!["uki-7.1.2.efi"]);
        assert!(pool_dir.join("@rootfs_gen0").exists());

        let rm_real = engine
            .remove_generations(&["0".to_string()], false)
            .unwrap();
        assert_eq!(rm_real.removed_generations, vec!["@rootfs_gen0"]);
        assert!(!pool_dir.join("@rootfs_gen0").exists());
        assert!(!paths.boot_entries_dir.join("freeside-gen0.conf").exists());
        assert!(!paths.boot_uki_dir.join("uki-7.1.2.efi").exists());

        let rb = engine.rollback_generation(None).unwrap();
        assert_eq!(rb.generation, "@rootfs_1_deadbeef");
        assert_eq!(rb.previous_default, "@rootfs_2_cafebabe");
        assert!(rb.reboot_required);
    }

    #[test]
    fn test_prune_default_keep_2_and_config_override() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_4_dddddddd");
        for g in [
            "@rootfs_gen0",
            "@rootfs_1_aaaaaaaa",
            "@rootfs_2_bbbbbbbb",
            "@rootfs_3_cccccccc",
        ] {
            fs::create_dir_all(pool_dir.join(g)).unwrap();
        }
        backend.generations = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_aaaaaaaa".to_string(),
            "@rootfs_2_bbbbbbbb".to_string(),
            "@rootfs_3_cccccccc".to_string(),
            "@rootfs_4_dddddddd".to_string(),
        ];
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_4_dddddddd/usr/lib/freeside/state.toml"),
        );
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);

        // No straylight.toml -> default keep = 2 (keeps gen3, gen2 + running gen4; removes gen1, gen0)
        let dry_default = engine
            .prune_with_options(None, false, true, None, false)
            .unwrap();
        assert_eq!(
            dry_default.removed_generations,
            vec!["@rootfs_1_aaaaaaaa".to_string(), "@rootfs_gen0".to_string(),]
        );

        // Configure keep = 1 in straylight.toml
        write_toml_atomic(
            &paths.straylight_toml,
            &StraylightConfig {
                prune: crate::generation::state::PruneConfig {
                    keep: 1,
                    auto_prune: false,
                    clean_cache: false,
                },
                ..Default::default()
            },
        )
        .unwrap();
        let dry_cfg = engine
            .prune_with_options(None, false, true, None, false)
            .unwrap();
        assert_eq!(
            dry_cfg.removed_generations,
            vec![
                "@rootfs_2_bbbbbbbb".to_string(),
                "@rootfs_1_aaaaaaaa".to_string(),
                "@rootfs_gen0".to_string(),
            ]
        );

        // Explicit keep = 3 overrides config
        let dry_override = engine
            .prune_with_options(Some(3), false, true, None, false)
            .unwrap();
        assert_eq!(
            dry_override.removed_generations,
            vec!["@rootfs_gen0".to_string()]
        );
    }

    #[test]
    fn test_generation_naming_uniqueness_boot_entry_and_remove_pinned_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_2_bbbbbbbb");
        for g in ["@rootfs_gen0", "@rootfs_1_aaaaaaaa"] {
            fs::create_dir_all(pool_dir.join(g)).unwrap();
        }
        backend.generations = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_aaaaaaaa".to_string(),
            "@rootfs_2_bbbbbbbb".to_string(),
        ];
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_2_bbbbbbbb/usr/lib/freeside/state.toml"),
        );
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::create_dir_all(&paths.cache_dir).unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-1-aaaaaaaa.conf"),
            format_loader_entry(
                "@rootfs_1_aaaaaaaa",
                "uki-7.1.3.efi",
                DEFAULT_KERNEL_CMDLINE,
            ),
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);

        let named = engine.set_generation_name("1", Some("stable")).unwrap();
        assert_eq!(named.generation, "@rootfs_1_aaaaaaaa");
        assert_eq!(named.label.as_deref(), Some("stable"));

        let entry_txt =
            fs::read_to_string(paths.boot_entries_dir.join("freeside-1-aaaaaaaa.conf")).unwrap();
        assert!(
            entry_txt.starts_with("title      Freeside OS (Generation 1 - aaaaaaaa) [stable]\n")
        );

        // Duplicate name on another live generation must fail
        let dup = engine.set_generation_name("0", Some("stable")).unwrap_err();
        assert!(matches!(dup, StraylightError::InvalidInput(_)));

        // Re-naming the same generation to the same name is allowed (idempotent)
        engine
            .set_generation_name("stable", Some("stable"))
            .unwrap();

        // Pin gen1, verify list_generations shows label, then explicitly remove it by name
        engine.set_generation_pinned("stable", true).unwrap();
        let list = engine.list_generations().unwrap();
        let gen1 = list
            .generations
            .iter()
            .find(|g| g.name == "@rootfs_1_aaaaaaaa")
            .unwrap();
        assert_eq!(gen1.label.as_deref(), Some("stable"));
        assert!(gen1.is_pinned);

        let rm = engine
            .remove_generations(&["stable".to_string()], false)
            .unwrap();
        assert_eq!(rm.removed_generations, vec!["@rootfs_1_aaaaaaaa"]);
        assert!(!pool_dir.join("@rootfs_1_aaaaaaaa").exists());
        assert!(engine.load_pinned_set().is_empty());
        assert!(engine.load_gen_names().is_empty());

        // Clear name on gen2
        engine.set_generation_name("2", Some("current")).unwrap();
        let cleared = engine.set_generation_name("current", None).unwrap();
        assert_eq!(cleared.label, None);
        assert!(engine.load_gen_names().is_empty());

        // Pruning a named generation removes its entry from generation-names.toml
        engine.set_generation_name("0", Some("old-base")).unwrap();
        let pruned = engine
            .prune_with_options(Some(0), false, false, None, false)
            .unwrap();
        assert_eq!(pruned.removed_generations, vec!["@rootfs_gen0"]);
        assert!(engine.load_gen_names().is_empty());
    }
}
