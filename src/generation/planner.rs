use crate::adapters::boot::entry_filename_for_gen;
use crate::adapters::btrfs::parse_generation_number;
use crate::adapters::varlink::{PackageChange, PruneResult, SyncResult};
use crate::foundation::error::StraylightError;
use crate::foundation::validation::validate_pkg_name;
use crate::generation::lifecycle::resolve_generation_selector_with_names;
use crate::generation::ports::PoolInspection;
use crate::generation::query::non_empty_opt;
use crate::generation::state::{DesiredConfig, InstalledState};
use crate::repository::model::{RepoPackage, RepoTreeManifest};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

/// Pre-verified filesystem facts for a local package override.
#[derive(Debug, Clone)]
pub struct LocalOverrideInfo {
    pub canonical_path: PathBuf,
    pub size: Option<u64>,
}

/// Pure, I/O-free inputs to [`plan_sync`].
#[derive(Debug, Clone)]
pub struct SyncPlanInputs<'a> {
    pub desired: &'a DesiredConfig,
    pub installed: &'a InstalledState,
    pub tree_manifest: &'a RepoTreeManifest,
    pub target_tree_hash: String,
    pub target_branch: String,
    pub is_pinned: bool,
    pub cached_repo_pkgs: &'a BTreeSet<String>,
    pub verified_locals: &'a BTreeMap<String, LocalOverrideInfo>,
}

/// Complete, pure description of a sync operation before any mutations occur.
#[derive(Debug, Clone)]
pub struct SyncPlan {
    pub target_tree_hash: String,
    pub target_branch: String,
    pub target_profile: String,
    pub previous_tree: Option<String>,
    pub previous_profile: Option<String>,
    pub previous_branch: Option<String>,
    pub target_set: BTreeSet<String>,
    pub to_install: Vec<(String, RepoPackage)>,
    pub to_update: Vec<(String, RepoPackage)>,
    pub local_to_apply: Vec<(String, PathBuf, bool)>,
    pub to_remove: Vec<String>,
    pub installed_names: Vec<String>,
    pub updated_names: Vec<String>,
    pub installed_details: Vec<PackageChange>,
    pub updated_details: Vec<PackageChange>,
    pub removed_details: Vec<PackageChange>,
    pub download_bytes: u64,
    pub download_packages: u64,
    pub cached_packages: u64,
    pub metadata_only_change: bool,
}

impl SyncPlan {
    pub fn is_noop(&self) -> bool {
        self.to_install.is_empty()
            && self.to_update.is_empty()
            && self.local_to_apply.is_empty()
            && self.to_remove.is_empty()
            && !self.metadata_only_change
    }

    pub fn into_sync_result(
        self,
        generation: Option<String>,
        uki_updated: bool,
        reboot_required: bool,
    ) -> SyncResult {
        if self.is_noop() {
            return SyncResult {
                changed: false,
                generation: None,
                tree: self.target_tree_hash,
                installed: vec![],
                removed: vec![],
                updated: vec![],
                uki_updated: false,
                reboot_required: false,
                branch: Some(self.target_branch),
                profile: Some(self.target_profile),
                previous_tree: self.previous_tree,
                previous_profile: self.previous_profile,
                previous_branch: self.previous_branch,
                installed_details: vec![],
                updated_details: vec![],
                removed_details: vec![],
                download_bytes: 0,
                download_packages: 0,
                cached_packages: 0,
                generation_name: None,
                auto_pruned: None,
            };
        }
        SyncResult {
            changed: true,
            generation,
            tree: self.target_tree_hash,
            installed: self.installed_names,
            removed: self.to_remove,
            updated: self.updated_names,
            uki_updated,
            reboot_required,
            branch: Some(self.target_branch),
            profile: Some(self.target_profile),
            previous_tree: self.previous_tree,
            previous_profile: self.previous_profile,
            previous_branch: self.previous_branch,
            installed_details: self.installed_details,
            updated_details: self.updated_details,
            removed_details: self.removed_details,
            download_bytes: self.download_bytes,
            download_packages: self.download_packages,
            cached_packages: self.cached_packages,
            generation_name: None,
            auto_pruned: None,
        }
    }
}

/// Cycle-safe transitive runtime dependency resolution within a tree manifest.
pub fn collect_transitive_deps(
    pkg_name: &str,
    tree_manifest: &RepoTreeManifest,
    visited: &mut BTreeSet<String>,
) {
    if !visited.insert(pkg_name.to_string()) {
        return;
    }
    if let Some(pkg) = tree_manifest.packages.get(pkg_name) {
        for dep in &pkg.dependencies {
            collect_transitive_deps(dep, tree_manifest, visited);
        }
    }
}

/// Compute a pure [`SyncPlan`] from desired state, installed state, repository
/// tree manifest, and pre-verified local/cache facts. Performs zero I/O.
pub fn plan_sync(inputs: SyncPlanInputs<'_>) -> Result<SyncPlan, StraylightError> {
    let desired = inputs.desired;
    let installed = inputs.installed;
    let tree_manifest = inputs.tree_manifest;
    let target_tree_hash = inputs.target_tree_hash;
    let target_branch = inputs.target_branch;
    let is_pinned = inputs.is_pinned;

    let previous_tree = non_empty_opt(&installed.tree);
    let previous_profile = non_empty_opt(&installed.profile);
    let previous_branch = non_empty_opt(&installed.branch);

    let profile_def = tree_manifest
        .profiles
        .get(&desired.system.profile)
        .ok_or_else(|| {
            StraylightError::InvalidInput(format!(
                "Profile '{}' not found in tree {}",
                desired.system.profile, target_tree_hash
            ))
        })?;

    let mut target_set: BTreeSet<String> = profile_def.packages.iter().cloned().collect();
    for app in &desired.packages.apps {
        if !tree_manifest.packages.contains_key(app) && !desired.packages.local.contains_key(app) {
            return Err(StraylightError::InvalidInput(format!(
                "Package '{}' requested in apps is not present in tree {}",
                app, target_tree_hash
            )));
        }
        if desired.packages.local.contains_key(app) {
            target_set.insert(app.clone());
        } else {
            collect_transitive_deps(app, tree_manifest, &mut target_set);
        }
    }
    for local_pkg in desired.packages.local.keys() {
        validate_pkg_name(local_pkg).map_err(StraylightError::InvalidInput)?;
        target_set.insert(local_pkg.clone());
    }

    let mut desired_apps_sorted = desired.packages.apps.clone();
    desired_apps_sorted.sort();
    desired_apps_sorted.dedup();
    let mut installed_apps_sorted = installed.desired_apps.clone();
    installed_apps_sorted.sort();
    installed_apps_sorted.dedup();
    let local_overrides_map: BTreeMap<String, String> = desired
        .packages
        .local
        .iter()
        .map(|(k, v)| (k.clone(), v.sha256.clone()))
        .collect();
    let metadata_changed = installed.tree != target_tree_hash
        || installed.profile != desired.system.profile
        || (!is_pinned && installed.branch != target_branch)
        || desired_apps_sorted != installed_apps_sorted
        || local_overrides_map != installed.local_overrides;

    // Fast-path Merkle root check: identical metadata, package set, and local SHAs.
    if !installed.tree.is_empty()
        && !metadata_changed
        && target_set.len() == installed.packages.len()
        && target_set
            .iter()
            .all(|pkg| installed.packages.contains_key(pkg))
        && desired.packages.local.iter().all(|(k, v)| {
            installed
                .packages
                .get(k)
                .is_some_and(|inst| inst.sha256 == v.sha256)
        })
    {
        return Ok(SyncPlan {
            target_tree_hash,
            target_branch,
            target_profile: desired.system.profile.clone(),
            previous_tree,
            previous_profile,
            previous_branch,
            target_set,
            to_install: vec![],
            to_update: vec![],
            local_to_apply: vec![],
            to_remove: vec![],
            installed_names: vec![],
            updated_names: vec![],
            installed_details: vec![],
            updated_details: vec![],
            removed_details: vec![],
            download_bytes: 0,
            download_packages: 0,
            cached_packages: 0,
            metadata_only_change: false,
        });
    }

    let mut to_install: Vec<(String, RepoPackage)> = Vec::new();
    let mut to_update: Vec<(String, RepoPackage)> = Vec::new();
    let mut local_to_apply: Vec<(String, PathBuf, bool)> = Vec::new();
    let mut to_remove: Vec<String> = Vec::new();

    for pkg in &target_set {
        validate_pkg_name(pkg).map_err(StraylightError::InvalidInput)?;
        if let Some(local_entry) = desired.packages.local.get(pkg) {
            let local_info = inputs.verified_locals.get(pkg).ok_or_else(|| {
                StraylightError::Integrity(format!(
                    "Local override '{}' was not verified before planning",
                    pkg
                ))
            })?;
            match installed.packages.get(pkg) {
                None => local_to_apply.push((pkg.clone(), local_info.canonical_path.clone(), true)),
                Some(inst) if inst.sha256 != local_entry.sha256 => {
                    local_to_apply.push((pkg.clone(), local_info.canonical_path.clone(), false));
                }
                Some(_) => {}
            }
            continue;
        }

        let repo_pkg = tree_manifest.packages.get(pkg).ok_or_else(|| {
            StraylightError::Integrity(format!(
                "Package '{}' in profile '{}' missing from [packages] in tree {}",
                pkg, desired.system.profile, target_tree_hash
            ))
        })?;
        match installed.packages.get(pkg) {
            None => to_install.push((pkg.clone(), repo_pkg.clone())),
            Some(inst) if inst.sha256 != repo_pkg.sha256 => {
                to_update.push((pkg.clone(), repo_pkg.clone()));
            }
            Some(_) => {}
        }
    }

    for pkg in installed.packages.keys() {
        if !target_set.contains(pkg) {
            to_remove.push(pkg.clone());
        }
    }

    let mut installed_names: Vec<String> = to_install.iter().map(|(n, _)| n.clone()).collect();
    let mut updated_names: Vec<String> = to_update.iter().map(|(n, _)| n.clone()).collect();
    let mut installed_details: Vec<PackageChange> = Vec::new();
    let mut updated_details: Vec<PackageChange> = Vec::new();
    let mut removed_details: Vec<PackageChange> = Vec::new();
    let mut download_bytes: u64 = 0;
    let mut download_packages: u64 = 0;
    let mut cached_packages: u64 = 0;

    for (name, repo_pkg) in &to_install {
        let cached = inputs.cached_repo_pkgs.contains(name);
        if cached {
            cached_packages += 1;
        } else {
            download_packages += 1;
            download_bytes = download_bytes.saturating_add(repo_pkg.size.unwrap_or(0));
        }
        installed_details.push(PackageChange {
            name: name.clone(),
            old_version: None,
            new_version: Some(repo_pkg.version.clone()),
            size: repo_pkg.size,
            source: "repo".to_string(),
            cached,
        });
    }
    for (name, repo_pkg) in &to_update {
        let cached = inputs.cached_repo_pkgs.contains(name);
        if cached {
            cached_packages += 1;
        } else {
            download_packages += 1;
            download_bytes = download_bytes.saturating_add(repo_pkg.size.unwrap_or(0));
        }
        updated_details.push(PackageChange {
            name: name.clone(),
            old_version: installed.packages.get(name).map(|p| p.version.clone()),
            new_version: Some(repo_pkg.version.clone()),
            size: repo_pkg.size,
            source: "repo".to_string(),
            cached,
        });
    }
    for (name, _, is_new) in &local_to_apply {
        let entry = &desired.packages.local[name];
        let size = inputs.verified_locals.get(name).and_then(|i| i.size);
        cached_packages += 1;
        if *is_new {
            installed_names.push(name.clone());
            installed_details.push(PackageChange {
                name: name.clone(),
                old_version: None,
                new_version: Some(entry.version.clone()),
                size,
                source: "local".to_string(),
                cached: true,
            });
        } else {
            updated_names.push(name.clone());
            updated_details.push(PackageChange {
                name: name.clone(),
                old_version: installed.packages.get(name).map(|p| p.version.clone()),
                new_version: Some(entry.version.clone()),
                size,
                source: "local".to_string(),
                cached: true,
            });
        }
    }
    for name in &to_remove {
        removed_details.push(PackageChange {
            name: name.clone(),
            old_version: installed.packages.get(name).map(|p| p.version.clone()),
            new_version: None,
            size: None,
            source: "installed".to_string(),
            cached: false,
        });
    }

    let metadata_only_change = metadata_changed
        && to_install.is_empty()
        && to_update.is_empty()
        && local_to_apply.is_empty()
        && to_remove.is_empty();

    Ok(SyncPlan {
        target_tree_hash,
        target_branch,
        target_profile: desired.system.profile.clone(),
        previous_tree,
        previous_profile,
        previous_branch,
        target_set,
        to_install,
        to_update,
        local_to_apply,
        to_remove,
        installed_names,
        updated_names,
        installed_details,
        updated_details,
        removed_details,
        download_bytes,
        download_packages,
        cached_packages,
        metadata_only_change,
    })
}

/// Pure, I/O-free plan for `prune` and `remove_generations`, shared by both
/// `--dry-run` and live execution.
#[derive(Debug, Clone, Default)]
pub struct PrunePlan {
    pub orphan_staging: bool,
    pub generations_to_remove: Vec<String>,
    pub generations_freed_bytes: u64,
    pub orphan_boot_entries: Vec<String>,
    pub entries_to_remove: Vec<String>,
    pub unreferenced_ukis: Vec<(String, u64)>,
    pub cache_tarballs_to_remove: Vec<(PathBuf, u64)>,
    pub cache_trees_to_remove: Vec<(PathBuf, u64)>,
    pub boot_freed_bytes: u64,
    pub cache_freed_bytes: u64,
    pub removed_cache_files: u64,
}

impl PrunePlan {
    pub fn into_prune_result(self, dry_run: bool) -> PruneResult {
        let mut removed_generations = Vec::new();
        if self.orphan_staging {
            removed_generations.push(crate::adapters::btrfs::STAGING_SUBVOL_NAME.to_string());
        }
        removed_generations.extend(self.generations_to_remove);

        let mut removed_boot_entries = self.orphan_boot_entries;
        removed_boot_entries.extend(self.entries_to_remove);

        let removed_ukis = self.unreferenced_ukis.into_iter().map(|(n, _)| n).collect();
        let freed_bytes = self
            .generations_freed_bytes
            .saturating_add(self.boot_freed_bytes)
            .saturating_add(self.cache_freed_bytes);

        PruneResult {
            removed_generations,
            freed_bytes,
            dry_run,
            generations_freed_bytes: self.generations_freed_bytes,
            boot_freed_bytes: self.boot_freed_bytes,
            cache_freed_bytes: self.cache_freed_bytes,
            removed_boot_entries,
            removed_ukis,
            removed_cache_files: self.removed_cache_files,
        }
    }
}

/// Inputs to [`plan_prune`]. All filesystem state is pre-collected so planning is pure.
pub struct PrunePlanInputs<'a> {
    pub pool: &'a PoolInspection,
    pub active: &'a str,
    pub default_subvol: &'a str,
    pub pinned: &'a BTreeSet<String>,
    pub keep: usize,
    pub recover_only: bool,
    pub older_than_secs: Option<u64>,
    pub now_secs: u64,
    pub boot_entries: &'a BTreeMap<String, (String, Option<String>)>,
    pub boot_entry_sizes: &'a HashMap<String, u64>,
    pub uki_sizes: &'a BTreeMap<String, u64>,
    pub prunable_tarballs: Vec<(PathBuf, u64)>,
    pub candidate_trees: &'a [(String, PathBuf, u64)],
    pub protected_remote_tree: Option<&'a str>,
    pub clean_cache: bool,
}

pub fn plan_prune(inputs: PrunePlanInputs<'_>) -> PrunePlan {
    let gen_set: HashSet<String> = inputs
        .pool
        .generations
        .iter()
        .map(|g| g.name.clone())
        .collect();
    let mut generations_to_remove = Vec::new();
    let mut remove_set = HashSet::new();
    let mut generations_freed_bytes = 0u64;

    if !inputs.recover_only {
        let mut metas = inputs.pool.generations.clone();
        metas.sort_by_key(|m| parse_generation_number(&m.name).unwrap_or(0));
        metas.reverse(); // newest first
        let mut kept = 0usize;
        for m in metas {
            if m.name == inputs.active
                || m.name == inputs.default_subvol
                || inputs.pinned.contains(&m.name)
            {
                continue;
            }
            if kept < inputs.keep {
                kept += 1;
                continue;
            }
            if let Some(min_age) = inputs.older_than_secs {
                let gen_ts = m
                    .state
                    .as_ref()
                    .and_then(|s| s.synced_at.parse::<u64>().ok())
                    .filter(|&t| t > 0)
                    .or(m.created_at);
                if let Some(ts) = gen_ts
                    && inputs.now_secs.saturating_sub(ts) < min_age
                {
                    continue;
                }
            }
            if let Some(excl) = m.exclusive_bytes {
                generations_freed_bytes = generations_freed_bytes.saturating_add(excl);
            }
            remove_set.insert(m.name.clone());
            generations_to_remove.push(m.name);
        }
    }

    let mut orphan_boot_entries = Vec::new();
    let mut entries_to_remove = Vec::new();
    let mut remaining_ukis = HashSet::new();
    let mut boot_freed_bytes = 0u64;

    for (sv, (fname, uki)) in inputs.boot_entries {
        if !gen_set.contains(sv) {
            boot_freed_bytes = boot_freed_bytes
                .saturating_add(inputs.boot_entry_sizes.get(fname).copied().unwrap_or(0));
            orphan_boot_entries.push(fname.clone());
        } else if remove_set.contains(sv) {
            boot_freed_bytes = boot_freed_bytes
                .saturating_add(inputs.boot_entry_sizes.get(fname).copied().unwrap_or(0));
            entries_to_remove.push(fname.clone());
        } else if let Some(u) = uki {
            remaining_ukis.insert(u.clone());
        }
    }
    orphan_boot_entries.sort();

    let unreferenced_ukis: Vec<(String, u64)> = inputs
        .uki_sizes
        .iter()
        .filter(|(name, _)| !remaining_ukis.contains(*name))
        .map(|(name, sz)| {
            boot_freed_bytes = boot_freed_bytes.saturating_add(*sz);
            (name.clone(), *sz)
        })
        .collect();

    let mut cache_tarballs_to_remove = Vec::new();
    let mut cache_trees_to_remove = Vec::new();
    let mut cache_freed_bytes = 0u64;
    let mut removed_cache_files = 0u64;

    if inputs.clean_cache {
        for (p, sz) in inputs.prunable_tarballs {
            cache_freed_bytes = cache_freed_bytes.saturating_add(sz);
            removed_cache_files += 1;
            cache_tarballs_to_remove.push((p, sz));
        }
        let mut protected_hashes: HashSet<&str> = HashSet::new();
        for g in &inputs.pool.generations {
            if remove_set.contains(&g.name) {
                continue;
            }
            if let Some(st) = &g.state
                && !st.tree.is_empty()
            {
                protected_hashes.insert(st.tree.as_str());
            }
        }
        if let Some(rt) = inputs.protected_remote_tree
            && !rt.is_empty()
        {
            protected_hashes.insert(rt);
        }
        for (hash, p, sz) in inputs.candidate_trees {
            if !protected_hashes.contains(hash.as_str()) {
                cache_freed_bytes = cache_freed_bytes.saturating_add(*sz);
                removed_cache_files += 1;
                cache_trees_to_remove.push((p.clone(), *sz));
            }
        }
    }

    PrunePlan {
        orphan_staging: inputs.pool.has_staging,
        generations_to_remove,
        generations_freed_bytes,
        orphan_boot_entries,
        entries_to_remove,
        unreferenced_ukis,
        cache_tarballs_to_remove,
        cache_trees_to_remove,
        boot_freed_bytes,
        cache_freed_bytes,
        removed_cache_files,
    }
}

/// Inputs to [`plan_remove`]. All filesystem state is pre-collected so planning is pure.
pub struct RemovePlanInputs<'a> {
    pub pool: &'a PoolInspection,
    pub active: &'a str,
    pub default_subvol: &'a str,
    pub pinned: &'a BTreeSet<String>,
    pub names: &'a BTreeMap<String, String>,
    pub selectors: &'a [String],
    pub boot_entries: &'a BTreeMap<String, (String, Option<String>)>,
    pub boot_entry_sizes: &'a HashMap<String, u64>,
    pub uki_sizes: &'a BTreeMap<String, u64>,
}

pub fn plan_remove(inputs: RemovePlanInputs<'_>) -> Result<PrunePlan, StraylightError> {
    let all_names: Vec<String> = inputs
        .pool
        .generations
        .iter()
        .map(|g| g.name.clone())
        .collect();
    let excl_map: HashMap<String, u64> = inputs
        .pool
        .generations
        .iter()
        .filter_map(|g| g.exclusive_bytes.map(|b| (g.name.clone(), b)))
        .collect();

    let mut targets = BTreeSet::new();
    for sel in inputs.selectors {
        let name = resolve_generation_selector_with_names(&all_names, inputs.names, sel)?;
        if name == inputs.active {
            return Err(StraylightError::InvalidInput(format!(
                "Cannot remove currently running generation '{}'",
                name
            )));
        }
        if name == inputs.default_subvol {
            return Err(StraylightError::InvalidInput(format!(
                "Cannot remove default/pending boot generation '{}'",
                name
            )));
        }
        targets.insert(name);
    }

    let mut generations_to_remove: Vec<String> = targets.iter().cloned().collect();
    generations_to_remove.sort_by_key(|g| parse_generation_number(g).unwrap_or(0));
    let generations_freed_bytes: u64 = generations_to_remove
        .iter()
        .filter_map(|g| excl_map.get(g).copied())
        .sum();

    let mut remaining_ukis = HashSet::new();
    for (sv, (_fname, uki)) in inputs.boot_entries {
        if !targets.contains(sv)
            && let Some(u) = uki
        {
            remaining_ukis.insert(u.clone());
        }
    }

    let mut entries_to_remove = Vec::new();
    let mut boot_freed_bytes = 0u64;
    for g in &generations_to_remove {
        let entry_fname = inputs
            .boot_entries
            .get(g)
            .map(|(f, _)| f.clone())
            .unwrap_or_else(|| entry_filename_for_gen(g));
        if let Some(&sz) = inputs.boot_entry_sizes.get(&entry_fname) {
            boot_freed_bytes = boot_freed_bytes.saturating_add(sz);
            entries_to_remove.push(entry_fname);
        }
    }

    let unreferenced_ukis: Vec<(String, u64)> = inputs
        .uki_sizes
        .iter()
        .filter(|(name, _)| !remaining_ukis.contains(*name))
        .map(|(name, sz)| {
            boot_freed_bytes = boot_freed_bytes.saturating_add(*sz);
            (name.clone(), *sz)
        })
        .collect();

    Ok(PrunePlan {
        orphan_staging: false,
        generations_to_remove,
        generations_freed_bytes,
        orphan_boot_entries: vec![],
        entries_to_remove,
        unreferenced_ukis,
        cache_tarballs_to_remove: vec![],
        cache_trees_to_remove: vec![],
        boot_freed_bytes,
        cache_freed_bytes: 0,
        removed_cache_files: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::ports::PoolGenerationMeta;
    use crate::generation::state::{DesiredPackages, InstalledPackage, SystemConfig};
    use crate::repository::model::ProfileDef;

    #[test]
    fn test_collect_transitive_deps_is_cycle_safe() {
        let mut pkgs = BTreeMap::new();
        pkgs.insert(
            "a".to_string(),
            RepoPackage {
                dependencies: vec!["b".to_string()],
                ..Default::default()
            },
        );
        pkgs.insert(
            "b".to_string(),
            RepoPackage {
                dependencies: vec!["a".to_string(), "c".to_string()],
                ..Default::default()
            },
        );
        pkgs.insert("c".to_string(), RepoPackage::default());
        let tree = RepoTreeManifest {
            tree: "deadbeef".to_string(),
            profiles: BTreeMap::new(),
            packages: pkgs,
        };
        let mut visited = BTreeSet::new();
        collect_transitive_deps("a", &tree, &mut visited);
        assert_eq!(
            visited,
            ["a", "b", "c"].into_iter().map(String::from).collect()
        );
    }

    #[test]
    fn test_plan_sync_noop_and_transitive_install() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["base".to_string()],
            },
        );
        let mut pkgs = BTreeMap::new();
        pkgs.insert(
            "base".to_string(),
            RepoPackage {
                version: "1.0".to_string(),
                sha256: "s_base".to_string(),
                size: Some(100),
                ..Default::default()
            },
        );
        pkgs.insert(
            "app".to_string(),
            RepoPackage {
                version: "2.0".to_string(),
                sha256: "s_app".to_string(),
                size: Some(200),
                dependencies: vec!["lib".to_string()],
                ..Default::default()
            },
        );
        pkgs.insert(
            "lib".to_string(),
            RepoPackage {
                version: "3.0".to_string(),
                sha256: "s_lib".to_string(),
                size: Some(50),
                ..Default::default()
            },
        );
        let tree = RepoTreeManifest {
            tree: "1111222233334444".to_string(),
            profiles,
            packages: pkgs,
        };

        let mut installed_pkgs = BTreeMap::new();
        installed_pkgs.insert(
            "base".to_string(),
            InstalledPackage {
                version: "1.0".to_string(),
                sha256: "s_base".to_string(),
            },
        );
        let installed = InstalledState {
            branch: "main".to_string(),
            tree: "1111222233334444".to_string(),
            profile: "core".to_string(),
            synced_at: "100".to_string(),
            desired_apps: vec![],
            local_overrides: BTreeMap::new(),
            packages: installed_pkgs,
        };

        let empty_cached = BTreeSet::new();
        let empty_locals = BTreeMap::new();

        // No-op case
        let desired_noop = DesiredConfig {
            system: SystemConfig {
                profile: "core".to_string(),
                ..Default::default()
            },
            packages: DesiredPackages::default(),
        };
        let plan_noop = plan_sync(SyncPlanInputs {
            desired: &desired_noop,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_noop.is_noop());

        // App + transitive dep install with one cached dep
        let desired_app = DesiredConfig {
            system: SystemConfig {
                profile: "core".to_string(),
                ..Default::default()
            },
            packages: DesiredPackages {
                apps: vec!["app".to_string()],
                local: BTreeMap::new(),
            },
        };
        let cached: BTreeSet<String> = ["lib".to_string()].into_iter().collect();
        let plan_app = plan_sync(SyncPlanInputs {
            desired: &desired_app,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(!plan_app.is_noop());
        assert_eq!(plan_app.installed_names, vec!["app", "lib"]);
        assert_eq!(plan_app.download_packages, 1);
        assert_eq!(plan_app.cached_packages, 1);
        assert_eq!(plan_app.download_bytes, 200);
    }

    #[test]
    fn test_plan_prune_and_remove_protect_active_default_and_pinned() {
        let pool = PoolInspection {
            has_staging: true,
            generations: vec![
                PoolGenerationMeta {
                    name: "@rootfs_gen0".to_string(),
                    state: None,
                    created_at: Some(100),
                    total_bytes: Some(1000),
                    exclusive_bytes: Some(200),
                },
                PoolGenerationMeta {
                    name: "@rootfs_1_aaaaaaaa".to_string(),
                    state: None,
                    created_at: Some(200),
                    total_bytes: Some(1000),
                    exclusive_bytes: Some(300),
                },
                PoolGenerationMeta {
                    name: "@rootfs_2_bbbbbbbb".to_string(),
                    state: None,
                    created_at: Some(300),
                    total_bytes: Some(1000),
                    exclusive_bytes: Some(400),
                },
            ],
        };
        let pinned: BTreeSet<String> = ["@rootfs_gen0".to_string()].into_iter().collect();
        let boot_entries = BTreeMap::new();
        let boot_entry_sizes = HashMap::new();
        let uki_sizes = BTreeMap::new();

        let prune_plan = plan_prune(PrunePlanInputs {
            pool: &pool,
            active: "@rootfs_2_bbbbbbbb",
            default_subvol: "@rootfs_2_bbbbbbbb",
            pinned: &pinned,
            keep: 0,
            recover_only: false,
            older_than_secs: None,
            now_secs: 1000,
            boot_entries: &boot_entries,
            boot_entry_sizes: &boot_entry_sizes,
            uki_sizes: &uki_sizes,
            prunable_tarballs: vec![],
            candidate_trees: &[],
            protected_remote_tree: None,
            clean_cache: false,
        });
        assert!(prune_plan.orphan_staging);
        assert_eq!(prune_plan.generations_to_remove, vec!["@rootfs_1_aaaaaaaa"]);
        assert_eq!(prune_plan.generations_freed_bytes, 300);

        let names = BTreeMap::new();
        // Explicit removal of a pinned generation is allowed (while prune still skips it)
        let rm_plan = plan_remove(RemovePlanInputs {
            pool: &pool,
            active: "@rootfs_2_bbbbbbbb",
            default_subvol: "@rootfs_2_bbbbbbbb",
            pinned: &pinned,
            names: &names,
            selectors: &["0".to_string()],
            boot_entries: &boot_entries,
            boot_entry_sizes: &boot_entry_sizes,
            uki_sizes: &uki_sizes,
        })
        .unwrap();
        assert_eq!(rm_plan.generations_to_remove, vec!["@rootfs_gen0"]);
    }

    #[test]
    fn test_plan_sync_resolves_multihop_and_cyclic_app_deps() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["base".to_string()],
            },
        );
        let mut pkgs = BTreeMap::new();
        for (name, deps) in [
            ("base", vec![]),
            ("app", vec!["mid"]),
            ("mid", vec!["leaf", "cycle-a"]),
            ("leaf", vec![]),
            ("cycle-a", vec!["cycle-b"]),
            ("cycle-b", vec!["cycle-a"]),
        ] {
            pkgs.insert(
                name.to_string(),
                RepoPackage {
                    version: "1.0".to_string(),
                    sha256: format!("s_{}", name),
                    size: Some(10),
                    dependencies: deps.into_iter().map(String::from).collect(),
                    ..Default::default()
                },
            );
        }
        let tree = RepoTreeManifest {
            tree: "aaaabbbbccccdddd".to_string(),
            profiles,
            packages: pkgs,
        };
        let installed = InstalledState {
            branch: "main".to_string(),
            tree: "aaaabbbbccccdddd".to_string(),
            profile: "core".to_string(),
            synced_at: "1".to_string(),
            desired_apps: vec![],
            local_overrides: BTreeMap::new(),
            packages: BTreeMap::from([(
                "base".to_string(),
                InstalledPackage {
                    version: "1.0".to_string(),
                    sha256: "s_base".to_string(),
                },
            )]),
        };
        let desired = DesiredConfig {
            system: SystemConfig {
                profile: "core".to_string(),
                ..Default::default()
            },
            packages: DesiredPackages {
                apps: vec!["app".to_string()],
                local: BTreeMap::new(),
            },
        };
        let empty_cached = BTreeSet::new();
        let empty_locals = BTreeMap::new();

        let plan = plan_sync(SyncPlanInputs {
            desired: &desired,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "aaaabbbbccccdddd".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();

        let mut got = plan.installed_names;
        got.sort();
        assert_eq!(got, vec!["app", "cycle-a", "cycle-b", "leaf", "mid"]);
        assert_eq!(plan.download_packages, 5);
        assert_eq!(plan.download_bytes, 50);
    }

    #[test]
    fn test_plan_sync_detects_metadata_only_drift() {
        let profiles = BTreeMap::from([
            (
                "core".to_string(),
                ProfileDef {
                    packages: vec!["base".to_string()],
                },
            ),
            (
                "desktop".to_string(),
                ProfileDef {
                    packages: vec!["base".to_string()],
                },
            ),
        ]);
        let pkgs = BTreeMap::from([(
            "base".to_string(),
            RepoPackage {
                version: "1.0".to_string(),
                sha256: "s_base".to_string(),
                size: Some(100),
                ..Default::default()
            },
        )]);
        let tree = RepoTreeManifest {
            tree: "1111222233334444".to_string(),
            profiles,
            packages: pkgs,
        };
        let installed = InstalledState {
            branch: "main".to_string(),
            tree: "1111222233334444".to_string(),
            profile: "core".to_string(),
            synced_at: "100".to_string(),
            desired_apps: vec![],
            local_overrides: BTreeMap::new(),
            packages: BTreeMap::from([(
                "base".to_string(),
                InstalledPackage {
                    version: "1.0".to_string(),
                    sha256: "s_base".to_string(),
                },
            )]),
        };
        let base_desired = DesiredConfig {
            system: SystemConfig {
                profile: "core".to_string(),
                ..Default::default()
            },
            packages: DesiredPackages::default(),
        };
        let empty_cached = BTreeSet::new();
        let empty_locals = BTreeMap::new();

        // 1. Branch drift (unpinned)
        let plan_branch = plan_sync(SyncPlanInputs {
            desired: &base_desired,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "pr-9".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_branch.metadata_only_change);
        assert!(!plan_branch.is_noop());
        assert!(plan_branch.to_install.is_empty());
        assert!(plan_branch.to_update.is_empty());
        assert!(plan_branch.to_remove.is_empty());

        // Same branch drift when pinned is a no-op
        let plan_pinned = plan_sync(SyncPlanInputs {
            desired: &base_desired,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "pr-9".to_string(),
            is_pinned: true,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_pinned.is_noop());

        // 2. Profile drift with identical package map
        let mut desired_profile = base_desired.clone();
        desired_profile.system.profile = "desktop".to_string();
        let plan_profile = plan_sync(SyncPlanInputs {
            desired: &desired_profile,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_profile.metadata_only_change);
        assert!(!plan_profile.is_noop());

        // 3. Tree hash drift with identical package map
        let plan_tree = plan_sync(SyncPlanInputs {
            desired: &base_desired,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "5555666677778888".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_tree.metadata_only_change);
        assert!(!plan_tree.is_noop());

        // 4. desired_apps drift with identical package map (base already in profile)
        let mut desired_apps = base_desired;
        desired_apps.packages.apps = vec!["base".to_string()];
        let plan_apps = plan_sync(SyncPlanInputs {
            desired: &desired_apps,
            installed: &installed,
            tree_manifest: &tree,
            target_tree_hash: "1111222233334444".to_string(),
            target_branch: "main".to_string(),
            is_pinned: false,
            cached_repo_pkgs: &empty_cached,
            verified_locals: &empty_locals,
        })
        .unwrap();
        assert!(plan_apps.metadata_only_change);
        assert!(!plan_apps.is_noop());
    }

    #[test]
    fn test_plan_prune_dry_run_and_live_results_match() {
        let pool = PoolInspection {
            has_staging: true,
            generations: vec![
                PoolGenerationMeta {
                    name: "@rootfs_1_aaaaaaaa".to_string(),
                    state: None,
                    created_at: Some(100),
                    total_bytes: Some(1000),
                    exclusive_bytes: Some(300),
                },
                PoolGenerationMeta {
                    name: "@rootfs_2_bbbbbbbb".to_string(),
                    state: None,
                    created_at: Some(200),
                    total_bytes: Some(1000),
                    exclusive_bytes: Some(400),
                },
            ],
        };
        let pinned = BTreeSet::new();
        let boot_entries = BTreeMap::from([
            (
                "@rootfs_1_aaaaaaaa".to_string(),
                ("gen1.conf".to_string(), Some("uki-1.efi".to_string())),
            ),
            (
                "@rootfs_2_bbbbbbbb".to_string(),
                ("gen2.conf".to_string(), Some("uki-2.efi".to_string())),
            ),
            (
                "@rootfs_99_deadbeef".to_string(),
                ("orphan.conf".to_string(), Some("uki-99.efi".to_string())),
            ),
        ]);
        let boot_entry_sizes = HashMap::from([
            ("gen1.conf".to_string(), 10),
            ("gen2.conf".to_string(), 10),
            ("orphan.conf".to_string(), 20),
        ]);
        let uki_sizes = BTreeMap::from([
            ("uki-1.efi".to_string(), 100),
            ("uki-2.efi".to_string(), 200),
            ("uki-99.efi".to_string(), 50),
        ]);
        let prunable_tarballs = vec![(PathBuf::from("/tmp/old.tar.gz"), 75)];

        let plan = plan_prune(PrunePlanInputs {
            pool: &pool,
            active: "@rootfs_2_bbbbbbbb",
            default_subvol: "@rootfs_2_bbbbbbbb",
            pinned: &pinned,
            keep: 0,
            recover_only: false,
            older_than_secs: None,
            now_secs: 1000,
            boot_entries: &boot_entries,
            boot_entry_sizes: &boot_entry_sizes,
            uki_sizes: &uki_sizes,
            prunable_tarballs,
            candidate_trees: &[],
            protected_remote_tree: None,
            clean_cache: true,
        });
        let dry = plan.clone().into_prune_result(true);
        let live = plan.into_prune_result(false);

        assert!(dry.dry_run);
        assert!(!live.dry_run);
        assert_eq!(dry.removed_generations, live.removed_generations);
        assert_eq!(dry.removed_boot_entries, live.removed_boot_entries);
        assert_eq!(dry.removed_ukis, live.removed_ukis);
        assert_eq!(dry.freed_bytes, live.freed_bytes);
        assert_eq!(dry.generations_freed_bytes, 300);
        assert_eq!(dry.boot_freed_bytes, 180); // gen1.conf(10) + orphan.conf(20) + uki-1(100) + uki-99(50)
        assert_eq!(dry.cache_freed_bytes, 75);
        assert_eq!(dry.freed_bytes, 555);
    }
}
