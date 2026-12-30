use crate::adapters::varlink::{
    ListPackagesResult, ListedPackage, PendingChanges, RepoStatusInfo, SearchPackageHit,
    SearchPackagesResult, ShowPackageResult, StatusResult,
};
use crate::foundation::atomic_fs::{load_toml, load_toml_or_default, write_toml_atomic};
use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::error::StraylightError;
use crate::foundation::time::now_epoch_secs;
use crate::foundation::validation::{validate_branch_name, validate_pkg_name, validate_tree_hash};
use crate::generation::SyncEngine;
use crate::generation::lifecycle::resolve_generation_selector_with_names;
use crate::generation::paths::SyncLock;
use crate::generation::ports::SystemBackend;
use crate::generation::state::{DesiredConfig, InstalledState, RepoCheckState};
use crate::package::manifest::PackageManifest;
use crate::package::{LedgerEntryType, parse_pkg_files_ledger};
use crate::repository::client::{RepoClient, RepoSecurityPolicy, compute_merkle_tree_hash};
use crate::repository::model::{RepoPackage, RepoTreeManifest, ReposConfig};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

type ResolvedQueryTree = (Option<RepoTreeManifest>, Option<String>, Option<String>);

const TREE_CACHE_TTL_SECS: u64 = 900;
const STATUS_AUTO_REFRESH_TTL_SECS: u64 = 12 * 3600;

pub(crate) fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

pub(crate) fn utc_timestamp_now() -> String {
    format!("{}", now_epoch_secs())
}

pub(crate) fn is_repo_status_stale(repo_state: &RepoCheckState, now_secs: u64) -> bool {
    match repo_state
        .last_checked_at
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(ts) => now_secs.saturating_sub(ts) > STATUS_AUTO_REFRESH_TTL_SECS,
        None => true,
    }
}

pub(crate) fn read_pkg_manifest_from_db(db_dir: &Path, pkg_name: &str) -> Option<PackageManifest> {
    let p = db_dir.join(format!("{}.manifest", pkg_name));
    if !p.is_file() {
        return None;
    }
    load_toml(&p).ok()
}

pub(crate) fn read_all_manifests_from_db(db_dir: &Path) -> BTreeMap<String, PackageManifest> {
    let mut out = BTreeMap::new();
    let Ok(entries) = fs::read_dir(db_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(pkg) = fname.strip_suffix(".manifest")
            && let Ok(parsed) = load_toml::<PackageManifest>(&p)
        {
            out.insert(pkg.to_string(), parsed);
        }
    }
    out
}

pub(crate) fn read_pkg_files_from_root(
    root_dir: &Path,
    pkg_name: &str,
) -> Option<(Vec<String>, u64)> {
    let files_path = root_dir
        .join("usr/lib/freeside/db")
        .join(format!("{}.files", pkg_name));
    let raw = fs::read_to_string(&files_path).ok()?;
    let parsed = parse_pkg_files_ledger(&raw).ok()?;
    let mut files = Vec::new();
    let mut total_size = 0u64;
    for entry in parsed.entries {
        if entry.entry_type == LedgerEntryType::Dir {
            continue;
        }
        let full = root_dir.join(entry.path.trim_start_matches('/'));
        if let Ok(meta) = fs::symlink_metadata(&full)
            && meta.file_type().is_file()
        {
            total_size = total_size.saturating_add(meta.len());
        }
        files.push(entry.path);
    }
    Some((files, total_size))
}

pub(crate) fn is_tarball_cached(cache_dir: &Path, repo_pkg: &RepoPackage) -> bool {
    let Some(tarball_rel) = repo_pkg.tarball.as_deref() else {
        return false;
    };
    let Some(filename) = Path::new(tarball_rel).file_name() else {
        return false;
    };
    let dest = cache_dir.join(filename);
    if !dest.exists() {
        return false;
    }
    if let Some(exp_sz) = repo_pkg.size
        && fs::metadata(&dest).ok().is_none_or(|m| m.len() != exp_sz)
    {
        return false;
    }
    compute_sha256_of_file(&dest)
        .ok()
        .is_some_and(|sha| sha == repo_pkg.sha256)
}

impl<B: SystemBackend> SyncEngine<B> {
    pub(crate) fn record_repo_check_success(
        &self,
        repo_url: &str,
        branch: &str,
        remote_tree: Option<&str>,
        remote_updated_at: Option<&str>,
    ) {
        let mut st: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        st.last_checked_at = Some(utc_timestamp_now());
        st.last_repo_url = Some(repo_url.to_string());
        st.last_branch = Some(branch.to_string());
        if let Some(tree) = remote_tree {
            st.last_remote_tree = Some(tree.to_string());
        }
        if let Some(updated) = remote_updated_at {
            st.last_remote_updated_at = Some(updated.to_string());
        }
        st.last_error = None;
        st.last_error_at = None;
        let _ = write_toml_atomic(&self.paths.repo_state_toml, &st);
    }

    pub(crate) fn record_repo_check_error(
        &self,
        repo_url: &str,
        branch: &str,
        err: &StraylightError,
    ) {
        let mut st: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        st.last_repo_url = Some(repo_url.to_string());
        st.last_branch = Some(branch.to_string());
        st.last_error = Some(err.message().to_string());
        st.last_error_at = Some(utc_timestamp_now());
        let _ = write_toml_atomic(&self.paths.repo_state_toml, &st);
    }

    pub(crate) fn resolve_repo(
        &self,
        desired: &DesiredConfig,
    ) -> Result<(String, String, RepoSecurityPolicy), StraylightError> {
        let repos_cfg: ReposConfig = if self.paths.repos_toml.exists() {
            let cfg: ReposConfig =
                load_toml(&self.paths.repos_toml).map_err(StraylightError::TransactionFailed)?;
            cfg.validate().map_err(StraylightError::InvalidInput)?;
            cfg
        } else {
            return Err(StraylightError::TransactionFailed(format!(
                "Missing {}",
                self.paths.repos_toml.display()
            )));
        };

        let default_entry = repos_cfg.default_repo().ok_or_else(|| {
            StraylightError::InvalidInput(format!(
                "Missing [repos.default] in {}",
                self.paths.repos_toml.display()
            ))
        })?;

        let branch = desired
            .system
            .branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_entry.branch.as_str())
            .to_string();
        validate_branch_name(&branch)?;

        let policy = RepoSecurityPolicy::for_repo("default", default_entry);

        if let Some(repo) = desired
            .system
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok((repo.to_string(), branch, policy));
        }

        let bin_url = default_entry
            .bin_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                StraylightError::InvalidInput(
                    "Repository 'default' has no bin_url configured".to_string(),
                )
            })?
            .to_string();
        Ok((bin_url, branch, policy))
    }

    pub(crate) fn load_effective_installed_state(
        &self,
    ) -> Result<(String, String, InstalledState), StraylightError> {
        let active = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());

        if default_subvol != active
            && let Ok(Some(staged_state)) = self.backend.read_generation_state(&default_subvol)
        {
            return Ok((active, default_subvol, staged_state));
        }
        let installed: InstalledState = load_toml_or_default(&self.paths.state_toml)
            .map_err(StraylightError::TransactionFailed)?;
        Ok((active, default_subvol, installed))
    }

    pub(crate) fn load_cached_tree(&self, tree_hash: &str) -> Option<RepoTreeManifest> {
        if validate_tree_hash(tree_hash).is_err() {
            return None;
        }
        let path = self
            .paths
            .trees_cache_dir()
            .join(format!("{}.toml", tree_hash));
        if !path.is_file() {
            return None;
        }
        let manifest: RepoTreeManifest = load_toml(&path).ok()?;
        if manifest.tree != tree_hash {
            return None;
        }
        if compute_merkle_tree_hash(&manifest) != tree_hash {
            return None;
        }
        Some(manifest)
    }

    pub(crate) fn save_cached_tree(&self, tree_hash: &str, manifest: &RepoTreeManifest) {
        if validate_tree_hash(tree_hash).is_err() {
            return;
        }
        let path = self
            .paths
            .trees_cache_dir()
            .join(format!("{}.toml", tree_hash));
        let _ = write_toml_atomic(&path, manifest);
    }

    fn refresh_repo_state(&self, desired: &DesiredConfig) {
        let Ok((repo_url, target_branch, repo_policy)) = self.resolve_repo(desired) else {
            return;
        };
        let client = match RepoClient::new(&repo_url, repo_policy) {
            Ok(c) => c,
            Err(e) => {
                self.record_repo_check_error(&repo_url, &target_branch, &e);
                return;
            }
        };
        let head = match client.fetch_head(&target_branch) {
            Ok(h) => h,
            Err(e) => {
                self.record_repo_check_error(&repo_url, &target_branch, &e);
                return;
            }
        };
        if let Err(e) = validate_tree_hash(&head.latest_tree) {
            self.record_repo_check_error(&repo_url, &target_branch, &e);
            return;
        }
        let updated_at = non_empty_opt(&head.updated_at);
        if self.load_cached_tree(&head.latest_tree).is_some() {
            self.record_repo_check_success(
                &repo_url,
                &target_branch,
                Some(&head.latest_tree),
                updated_at.as_deref(),
            );
            return;
        }
        let expected_sha = non_empty_opt(&head.tree_sha256);
        match client.fetch_tree(&head.latest_tree, expected_sha.as_deref()) {
            Ok(m) => {
                self.save_cached_tree(&head.latest_tree, &m);
                self.record_repo_check_success(
                    &repo_url,
                    &target_branch,
                    Some(&head.latest_tree),
                    updated_at.as_deref(),
                );
            }
            Err(e) => {
                self.record_repo_check_error(&repo_url, &target_branch, &e);
            }
        }
    }

    pub fn status(&self) -> Result<StatusResult, StraylightError> {
        self.status_with_refresh(false)
    }

    pub fn status_with_refresh(&self, refresh: bool) -> Result<StatusResult, StraylightError> {
        let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let mut repo_state: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if refresh || is_repo_status_stale(&repo_state, now_secs) {
            self.refresh_repo_state(&desired);
            repo_state = load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        }
        let active_subvolume = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active_subvolume.clone());
        let booted_state: InstalledState = load_toml_or_default(&self.paths.state_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let repos_cfg: Option<ReposConfig> = load_toml(&self.paths.repos_toml).ok();

        let reboot_required = default_subvol != active_subvolume;
        let mut pending_branch = None;
        let mut pending_synced_at = None;
        let mut pending_package_count = None;
        let mut pending_gen_added = Vec::new();
        let mut pending_gen_updated = Vec::new();
        let mut pending_gen_removed = Vec::new();

        let (pending_subvolume, pending_tree, pending_profile, installed) = if reboot_required {
            let staged_state = self
                .backend
                .read_generation_state(&default_subvol)
                .ok()
                .flatten();
            let p_tree = staged_state.as_ref().map(|s| s.tree.clone());
            let p_profile = staged_state.as_ref().map(|s| s.profile.clone());
            if let Some(staged) = &staged_state {
                pending_branch = non_empty_opt(&staged.branch);
                pending_synced_at = non_empty_opt(&staged.synced_at);
                pending_package_count = Some(staged.packages.len() as u64);
                for (pkg, staged_pkg) in &staged.packages {
                    match booted_state.packages.get(pkg) {
                        None => pending_gen_added.push(pkg.clone()),
                        Some(booted_pkg) if booted_pkg.sha256 != staged_pkg.sha256 => {
                            pending_gen_updated.push(pkg.clone());
                        }
                        Some(_) => {}
                    }
                }
                for pkg in booted_state.packages.keys() {
                    if !staged.packages.contains_key(pkg) {
                        pending_gen_removed.push(pkg.clone());
                    }
                }
            }
            let effective = staged_state.unwrap_or_else(|| booted_state.clone());
            (Some(default_subvol), p_tree, p_profile, effective)
        } else {
            (None, None, None, booted_state.clone())
        };

        let pinned_tree = desired
            .system
            .tree
            .clone()
            .filter(|t| !t.trim().is_empty() && t != "latest");

        let desired_branch = desired
            .system
            .branch
            .as_deref()
            .and_then(non_empty_opt)
            .or_else(|| {
                repos_cfg
                    .as_ref()
                    .and_then(|r| r.default_repo().map(|d| d.branch.clone()))
            })
            .unwrap_or_else(|| "main".to_string());

        let configured_repo_url = desired
            .system
            .repo
            .as_deref()
            .and_then(non_empty_opt)
            .or_else(|| {
                repos_cfg
                    .as_ref()
                    .and_then(|r| r.default_repo())
                    .and_then(|d| d.bin_url.as_deref())
                    .and_then(non_empty_opt)
            });

        let mut pending_changes = PendingChanges::default();
        let mut drift_detected = installed.profile != desired.system.profile;
        if installed.profile != desired.system.profile {
            pending_changes.profile_from = non_empty_opt(&installed.profile);
            pending_changes.profile_to = Some(desired.system.profile.clone());
        }
        if !installed.tree.is_empty() && pinned_tree.is_none() && installed.branch != desired_branch
        {
            drift_detected = true;
            pending_changes.branch_from = non_empty_opt(&installed.branch);
            pending_changes.branch_to = Some(desired_branch.clone());
        }
        if let Some(pin) = &pinned_tree
            && &installed.tree != pin
        {
            drift_detected = true;
            pending_changes.tree_from = non_empty_opt(&installed.tree);
            pending_changes.tree_to = Some(pin.clone());
        }
        let mut desired_apps_sorted = desired.packages.apps.clone();
        desired_apps_sorted.sort();
        desired_apps_sorted.dedup();
        let mut installed_apps_sorted = installed.desired_apps.clone();
        installed_apps_sorted.sort();
        installed_apps_sorted.dedup();

        if !installed.tree.is_empty() && desired_apps_sorted != installed_apps_sorted {
            drift_detected = true;
        }
        let desired_apps_set: BTreeSet<&str> =
            desired_apps_sorted.iter().map(String::as_str).collect();
        for app in &desired_apps_sorted {
            if !desired.packages.local.contains_key(app) && !installed.packages.contains_key(app) {
                pending_changes.add_packages.push(app.clone());
                drift_detected = true;
            }
        }
        if !installed.tree.is_empty() {
            for app in &installed_apps_sorted {
                if !desired_apps_set.contains(app.as_str())
                    && !desired.packages.local.contains_key(app)
                    && installed.packages.contains_key(app)
                {
                    pending_changes.remove_packages.push(app.clone());
                }
            }
        }
        let desired_local_map: BTreeMap<String, String> = desired
            .packages
            .local
            .iter()
            .map(|(k, v)| (k.clone(), v.sha256.clone()))
            .collect();
        if !installed.tree.is_empty() && desired_local_map != installed.local_overrides {
            drift_detected = true;
        }
        for (pkg, entry) in &desired.packages.local {
            match installed.packages.get(pkg) {
                None => {
                    drift_detected = true;
                    pending_changes.local_add.push(pkg.clone());
                }
                Some(inst) if inst.sha256 != entry.sha256 => {
                    drift_detected = true;
                    pending_changes.local_update.push(pkg.clone());
                }
                Some(_) => {}
            }
        }
        if !installed.tree.is_empty() {
            for pkg in installed.local_overrides.keys() {
                if !desired.packages.local.contains_key(pkg) && installed.packages.contains_key(pkg)
                {
                    pending_changes.local_remove.push(pkg.clone());
                }
            }
        }

        let update_available = pinned_tree.is_none()
            && !installed.tree.is_empty()
            && repo_state.last_branch.as_deref() == Some(desired_branch.as_str())
            && repo_state
                .last_remote_tree
                .as_deref()
                .is_some_and(|rt| !rt.is_empty() && rt != installed.tree);

        let repo = Some(RepoStatusInfo {
            repo_url: configured_repo_url.or(repo_state.last_repo_url),
            branch: desired_branch,
            last_checked_at: repo_state.last_checked_at,
            last_remote_tree: repo_state.last_remote_tree,
            last_remote_updated_at: repo_state.last_remote_updated_at,
            last_error: repo_state.last_error,
            last_error_at: repo_state.last_error_at,
        });

        let active_branch = booted_state.branch;
        let active_synced_at = non_empty_opt(&booted_state.synced_at);
        let active_package_count = booted_state.packages.len() as u64;
        let gen_names = self.load_gen_names();
        let active_label = gen_names.get(&active_subvolume).cloned();
        let pending_label = pending_subvolume
            .as_deref()
            .and_then(|sv| gen_names.get(sv).cloned());

        Ok(StatusResult {
            active_subvolume,
            active_label,
            active_tree: booted_state.tree,
            active_profile: booted_state.profile,
            desired_profile: desired.system.profile,
            pinned_tree,
            desired_apps: desired.packages.apps,
            drift_detected,
            pending_subvolume,
            pending_label,
            pending_tree,
            pending_profile,
            reboot_required,
            active_branch,
            active_synced_at,
            active_package_count,
            pending_branch,
            pending_synced_at,
            pending_package_count,
            pending_gen_added,
            pending_gen_updated,
            pending_gen_removed,
            repo,
            pending_changes,
            update_available,
        })
    }

    pub fn add_packages(&self, pkgs: &[String]) -> Result<Vec<String>, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let mut desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let mut set: BTreeSet<String> = desired.packages.apps.into_iter().collect();
        for p in pkgs {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                validate_pkg_name(trimmed).map_err(StraylightError::InvalidInput)?;
                set.insert(trimmed.to_string());
            }
        }
        desired.packages.apps = set.into_iter().collect();
        write_toml_atomic(&self.paths.packages_toml, &desired)
            .map_err(StraylightError::TransactionFailed)?;
        Ok(desired.packages.apps)
    }

    pub fn remove_packages(&self, pkgs: &[String]) -> Result<Vec<String>, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let mut desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let mut to_remove: HashSet<&str> = HashSet::new();
        for p in pkgs {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                validate_pkg_name(trimmed).map_err(StraylightError::InvalidInput)?;
                to_remove.insert(trimmed);
            }
        }
        desired
            .packages
            .apps
            .retain(|p| !to_remove.contains(p.as_str()));
        desired
            .packages
            .local
            .retain(|p, _| !to_remove.contains(p.as_str()));
        write_toml_atomic(&self.paths.packages_toml, &desired)
            .map_err(StraylightError::TransactionFailed)?;
        Ok(desired.packages.apps)
    }

    fn resolve_tree_for_query(
        &self,
        desired: &DesiredConfig,
        installed: &InstalledState,
        refresh: bool,
        offline: bool,
    ) -> Result<ResolvedQueryTree, StraylightError> {
        let pinned_tree = desired
            .system
            .tree
            .clone()
            .filter(|t| !t.trim().is_empty() && t != "latest");

        let fallback_cached = |preferred_tree: Option<&str>| -> Option<RepoTreeManifest> {
            if let Some(t) = preferred_tree
                && let Some(m) = self.load_cached_tree(t)
            {
                return Some(m);
            }
            let rs: RepoCheckState =
                load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
            if let Some(rt) = rs.last_remote_tree.as_deref()
                && let Some(m) = self.load_cached_tree(rt)
            {
                return Some(m);
            }
            if !installed.tree.is_empty()
                && let Some(m) = self.load_cached_tree(&installed.tree)
            {
                return Some(m);
            }
            None
        };

        let repo_res = self.resolve_repo(desired);
        let (repo_url, target_branch, repo_policy) = match repo_res {
            Ok(v) => v,
            Err(e) => {
                if let Some(m) = fallback_cached(pinned_tree.as_deref()) {
                    return Ok((
                        Some(m),
                        non_empty_opt(&installed.branch),
                        Some(format!("Using cached tree ({})", e.message())),
                    ));
                }
                if offline {
                    return Ok((None, non_empty_opt(&installed.branch), None));
                }
                return Err(e);
            }
        };

        if let Some(pin) = pinned_tree.as_deref() {
            validate_tree_hash(pin)?;
            if !refresh && let Some(m) = self.load_cached_tree(pin) {
                return Ok((Some(m), Some(target_branch), None));
            }
            if offline {
                return Ok((None, Some(target_branch), None));
            }
            let client = RepoClient::new(&repo_url, repo_policy)?;
            match client.fetch_tree(pin, None) {
                Ok(m) => {
                    self.save_cached_tree(pin, &m);
                    return Ok((Some(m), Some(target_branch), None));
                }
                Err(e) => {
                    if let Some(m) = fallback_cached(Some(pin)) {
                        return Ok((
                            Some(m),
                            Some(target_branch),
                            Some(format!(
                                "Using cached tree (repo unreachable: {})",
                                e.message()
                            )),
                        ));
                    }
                    return Err(e);
                }
            }
        }

        let repo_state: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cache_fresh = !refresh
            && repo_state.last_branch.as_deref() == Some(target_branch.as_str())
            && repo_state
                .last_checked_at
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|ts| now_secs.saturating_sub(ts) < TREE_CACHE_TTL_SECS);

        if (cache_fresh || offline)
            && let Some(rt) = repo_state.last_remote_tree.as_deref()
            && let Some(m) = self.load_cached_tree(rt)
        {
            return Ok((Some(m), Some(target_branch), None));
        }

        if offline {
            if !installed.tree.is_empty()
                && let Some(m) = self.load_cached_tree(&installed.tree)
            {
                return Ok((Some(m), Some(target_branch), None));
            }
            return Ok((None, Some(target_branch), None));
        }

        let client = RepoClient::new(&repo_url, repo_policy)?;
        let head = match client.fetch_head(&target_branch) {
            Ok(h) => h,
            Err(e) => {
                if let Some(m) = fallback_cached(None) {
                    return Ok((
                        Some(m),
                        Some(target_branch),
                        Some(format!(
                            "Using cached tree (repo unreachable: {})",
                            e.message()
                        )),
                    ));
                }
                return Err(e);
            }
        };
        validate_tree_hash(&head.latest_tree)?;

        if !refresh && let Some(m) = self.load_cached_tree(&head.latest_tree) {
            self.record_repo_check_success(
                &repo_url,
                &target_branch,
                Some(&head.latest_tree),
                non_empty_opt(&head.updated_at).as_deref(),
            );
            return Ok((Some(m), Some(target_branch), None));
        }

        let expected_sha = non_empty_opt(&head.tree_sha256);
        match client.fetch_tree(&head.latest_tree, expected_sha.as_deref()) {
            Ok(m) => {
                self.save_cached_tree(&head.latest_tree, &m);
                self.record_repo_check_success(
                    &repo_url,
                    &target_branch,
                    Some(&head.latest_tree),
                    non_empty_opt(&head.updated_at).as_deref(),
                );
                Ok((Some(m), Some(target_branch), None))
            }
            Err(e) => {
                if let Some(m) = fallback_cached(None) {
                    return Ok((
                        Some(m),
                        Some(target_branch),
                        Some(format!(
                            "Using cached tree (repo unreachable: {})",
                            e.message()
                        )),
                    ));
                }
                Err(e)
            }
        }
    }

    fn classify_origin(
        pkg: &str,
        installed: &InstalledState,
        tree_opt: Option<&RepoTreeManifest>,
    ) -> String {
        if installed.local_overrides.contains_key(pkg) {
            return "local".to_string();
        }
        if installed.desired_apps.iter().any(|a| a == pkg) {
            return "app".to_string();
        }
        if let Some(tree) = tree_opt
            && let Some(pdef) = tree.profiles.get(&installed.profile)
        {
            if pdef.packages.iter().any(|p| p == pkg) {
                return "profile".to_string();
            }
            return "dep".to_string();
        }
        "profile".to_string()
    }

    fn resolve_target_gen_state(
        &self,
        generation: Option<&str>,
    ) -> Result<(String, bool, InstalledState), StraylightError> {
        let active = self
            .backend
            .active_subvolume()
            .map_err(StraylightError::TransactionFailed)?;
        match generation {
            None => {
                let st: InstalledState = load_toml_or_default(&self.paths.state_toml)
                    .map_err(StraylightError::TransactionFailed)?;
                Ok((active, true, st))
            }
            Some(sel) => {
                let gens = self
                    .backend
                    .list_generations()
                    .map_err(StraylightError::TransactionFailed)?;
                let names = self.load_gen_names();
                let gen_name = resolve_generation_selector_with_names(&gens, &names, sel)?;
                let is_running = gen_name == active;
                let st = if is_running {
                    load_toml_or_default(&self.paths.state_toml)
                        .map_err(StraylightError::TransactionFailed)?
                } else {
                    self.backend
                        .read_generation_state(&gen_name)
                        .map_err(StraylightError::TransactionFailed)?
                        .unwrap_or_default()
                };
                Ok((gen_name, is_running, st))
            }
        }
    }

    pub fn search_packages(
        &self,
        queries: &[String],
        group: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<SearchPackagesResult, StraylightError> {
        let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let installed: InstalledState = load_toml_or_default(&self.paths.state_toml)
            .map_err(StraylightError::TransactionFailed)?;
        let (tree_opt, branch_opt, warning) =
            self.resolve_tree_for_query(&desired, &installed, refresh, offline)?;
        let tree = tree_opt.ok_or_else(|| {
            StraylightError::InvalidInput(
                "No cached repository tree available (run without --offline or run 'straylight sync')".to_string(),
            )
        })?;

        let norm_queries: Vec<String> = queries
            .iter()
            .map(|q| q.trim().to_ascii_lowercase())
            .filter(|q| !q.is_empty())
            .collect();
        let group_filter = group
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(|g| g.to_ascii_lowercase());

        let mut ranked: Vec<(u8, SearchPackageHit)> = Vec::new();
        for (name, rpkg) in &tree.packages {
            if let Some(gf) = &group_filter
                && rpkg
                    .group
                    .as_deref()
                    .map(|g| g.to_ascii_lowercase())
                    .as_deref()
                    != Some(gf.as_str())
            {
                continue;
            }
            let name_lc = name.to_ascii_lowercase();
            let desc_lc = rpkg
                .description
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let grp_lc = rpkg.group.as_deref().unwrap_or("").to_ascii_lowercase();

            if !norm_queries
                .iter()
                .all(|q| name_lc.contains(q) || desc_lc.contains(q) || grp_lc.contains(q))
            {
                continue;
            }

            let rank = if norm_queries.len() == 1 && name_lc == norm_queries[0] {
                0
            } else if norm_queries.iter().any(|q| name_lc.starts_with(q)) {
                1
            } else if norm_queries.iter().any(|q| name_lc.contains(q)) {
                2
            } else {
                3
            };

            let inst = installed.packages.get(name);
            let is_local = installed.local_overrides.contains_key(name)
                || desired.packages.local.contains_key(name);
            let pending_add = desired.packages.apps.iter().any(|a| a == name) && inst.is_none();
            let pending_remove = inst.is_some()
                && installed.desired_apps.iter().any(|a| a == name)
                && !desired.packages.apps.iter().any(|a| a == name)
                && !desired.packages.local.contains_key(name);
            let update_available = inst.is_some_and(|i| !is_local && i.sha256 != rpkg.sha256);

            ranked.push((
                rank,
                SearchPackageHit {
                    name: name.clone(),
                    version: rpkg.version.clone(),
                    description: rpkg.description.clone(),
                    group: rpkg.group.clone(),
                    installed_version: inst.map(|i| i.version.clone()),
                    installed_sha256: inst.map(|i| i.sha256.clone()),
                    repo_sha256: rpkg.sha256.clone(),
                    is_local,
                    pending_add,
                    pending_remove,
                    update_available,
                },
            ));
        }

        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let results = ranked.into_iter().map(|(_, hit)| hit).collect();

        Ok(SearchPackagesResult {
            branch: branch_opt,
            tree: non_empty_opt(&tree.tree),
            warning,
            results,
        })
    }

    pub fn list_packages(
        &self,
        explicit: bool,
        local: bool,
        upgradable: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ListPackagesResult, StraylightError> {
        let (gen_name, is_running, installed) = self.resolve_target_gen_state(generation)?;
        let local_manifests = if is_running {
            read_all_manifests_from_db(&self.paths.db_dir())
        } else {
            self.backend
                .read_generation_all_manifests(&gen_name)
                .map_err(StraylightError::TransactionFailed)?
        };

        let (tree_opt, branch_opt, warning) = if upgradable || refresh {
            let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
                .map_err(StraylightError::TransactionFailed)?;
            let (t_opt, b_opt, warn) =
                self.resolve_tree_for_query(&desired, &installed, refresh, offline)?;
            if upgradable && t_opt.is_none() {
                return Err(StraylightError::InvalidInput(
                    "No repository tree available to check upgradable packages (run without --offline or run 'straylight sync')".to_string(),
                ));
            }
            (
                t_opt,
                b_opt.or_else(|| non_empty_opt(&installed.branch)),
                warn,
            )
        } else {
            let rs: RepoCheckState =
                load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
            let cached_tree = non_empty_opt(&installed.tree)
                .and_then(|t| self.load_cached_tree(&t))
                .or_else(|| {
                    rs.last_remote_tree
                        .as_deref()
                        .and_then(|t| self.load_cached_tree(t))
                });
            (cached_tree, non_empty_opt(&installed.branch), None)
        };

        let mut packages = Vec::new();
        for (name, inst) in &installed.packages {
            let is_local = installed.local_overrides.contains_key(name);
            let is_app = installed.desired_apps.iter().any(|a| a == name);
            if local && !is_local {
                continue;
            }
            if explicit && !is_local && !is_app {
                continue;
            }

            let repo_pkg = tree_opt.as_ref().and_then(|t| t.packages.get(name));
            let is_upgradable = repo_pkg.is_some_and(|rp| !is_local && rp.sha256 != inst.sha256);
            let is_rebuilt = repo_pkg.is_some_and(|rp| is_upgradable && rp.version == inst.version);
            if upgradable && !is_upgradable {
                continue;
            }

            let manifest = local_manifests.get(name);
            let group = manifest
                .and_then(|m| m.package.group.clone())
                .or_else(|| repo_pkg.and_then(|rp| rp.group.clone()));
            let description = manifest
                .and_then(|m| non_empty_opt(&m.package.description))
                .or_else(|| repo_pkg.and_then(|rp| rp.description.clone()));
            let origin = Self::classify_origin(name, &installed, tree_opt.as_ref());

            packages.push(ListedPackage {
                name: name.clone(),
                version: inst.version.clone(),
                sha256: inst.sha256.clone(),
                origin,
                group,
                description,
                available_version: repo_pkg.map(|rp| rp.version.clone()),
                available_sha256: repo_pkg.map(|rp| rp.sha256.clone()),
                upgradable: is_upgradable,
                rebuilt: is_rebuilt,
            });
        }

        Ok(ListPackagesResult {
            generation: gen_name,
            profile: non_empty_opt(&installed.profile),
            branch: branch_opt,
            tree: non_empty_opt(&installed.tree),
            warning,
            packages,
        })
    }

    pub fn show_package(
        &self,
        name: &str,
        include_files: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ShowPackageResult, StraylightError> {
        validate_pkg_name(name).map_err(StraylightError::InvalidInput)?;
        let (gen_name, is_running, installed) = self.resolve_target_gen_state(generation)?;
        let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;

        let inst_pkg = installed.packages.get(name);
        let (tree_opt, branch_opt, mut warning) =
            match self.resolve_tree_for_query(&desired, &installed, refresh, offline) {
                Ok(v) => v,
                Err(e) => {
                    if inst_pkg.is_some() {
                        (
                            None,
                            non_empty_opt(&installed.branch),
                            Some(format!(
                                "Showing installed metadata only (repo unreachable: {})",
                                e.message()
                            )),
                        )
                    } else {
                        return Err(e);
                    }
                }
            };

        let repo_pkg = tree_opt.as_ref().and_then(|t| t.packages.get(name));
        if inst_pkg.is_none() && repo_pkg.is_none() {
            return Err(StraylightError::InvalidInput(format!(
                "Package '{}' not found (not installed and not in repository tree)",
                name
            )));
        }

        let local_manifest = if inst_pkg.is_some() {
            if is_running {
                read_pkg_manifest_from_db(&self.paths.db_dir(), name)
            } else {
                self.backend
                    .read_generation_pkg_manifest(&gen_name, name)
                    .map_err(StraylightError::TransactionFailed)?
            }
        } else {
            None
        };

        let all_installed_manifests = if inst_pkg.is_some() {
            if is_running {
                read_all_manifests_from_db(&self.paths.db_dir())
            } else {
                self.backend
                    .read_generation_all_manifests(&gen_name)
                    .map_err(StraylightError::TransactionFailed)?
            }
        } else {
            BTreeMap::new()
        };

        let mut required_by_set: BTreeSet<String> = BTreeSet::new();
        for (other, m) in &all_installed_manifests {
            if other != name && m.package.dependencies.iter().any(|d| d == name) {
                required_by_set.insert(other.clone());
            }
        }
        if let Some(tree) = &tree_opt {
            for (other, rp) in &tree.packages {
                if other != name && rp.dependencies.iter().any(|d| d == name) {
                    required_by_set.insert(other.clone());
                }
            }
        }

        let mut profiles: Vec<String> = Vec::new();
        if let Some(tree) = &tree_opt {
            for (pname, pdef) in &tree.profiles {
                if pdef.packages.iter().any(|p| p == name) {
                    profiles.push(pname.clone());
                }
            }
        }

        let is_local = installed.local_overrides.contains_key(name);
        let update_available = match (inst_pkg, repo_pkg) {
            (Some(i), Some(r)) => !is_local && i.sha256 != r.sha256,
            _ => false,
        };
        let rebuilt = match (inst_pkg, repo_pkg) {
            (Some(i), Some(r)) => update_available && i.version == r.version,
            _ => false,
        };

        let (pending_add, pending_remove) = if is_running {
            let padd = desired.packages.apps.iter().any(|a| a == name) && inst_pkg.is_none();
            let prem = inst_pkg.is_some()
                && installed.desired_apps.iter().any(|a| a == name)
                && !desired.packages.apps.iter().any(|a| a == name)
                && !desired.packages.local.contains_key(name);
            (padd, prem)
        } else {
            (false, false)
        };

        let description = local_manifest
            .as_ref()
            .and_then(|m| non_empty_opt(&m.package.description))
            .or_else(|| repo_pkg.and_then(|r| r.description.clone()));
        let group = local_manifest
            .as_ref()
            .and_then(|m| m.package.group.clone())
            .or_else(|| repo_pkg.and_then(|r| r.group.clone()));
        let dependencies = local_manifest
            .as_ref()
            .map(|m| m.package.dependencies.clone())
            .filter(|d| !d.is_empty())
            .or_else(|| repo_pkg.map(|r| r.dependencies.clone()))
            .unwrap_or_default();

        let (file_count, installed_size, files) = if inst_pkg.is_some() {
            let files_res = if is_running {
                read_pkg_files_from_root(&self.paths.root_dir(), name)
            } else {
                self.backend
                    .read_generation_pkg_files(&gen_name, name)
                    .map_err(StraylightError::TransactionFailed)?
            };
            match files_res {
                Some((list, sz)) => {
                    let count = list.len() as u64;
                    let out_files = if include_files { list } else { Vec::new() };
                    (Some(count), Some(sz), out_files)
                }
                None => (None, None, Vec::new()),
            }
        } else {
            (None, None, Vec::new())
        };

        let cached = repo_pkg.is_some_and(|rp| is_tarball_cached(&self.paths.cache_dir, rp));
        if offline && tree_opt.is_none() && warning.is_none() {
            warning = Some("Offline mode: no cached repository tree available".to_string());
        }

        Ok(ShowPackageResult {
            name: name.to_string(),
            installed: inst_pkg.is_some(),
            available: repo_pkg.is_some(),
            installed_version: inst_pkg.map(|i| i.version.clone()),
            available_version: repo_pkg.map(|r| r.version.clone()),
            installed_sha256: inst_pkg.map(|i| i.sha256.clone()),
            available_sha256: repo_pkg.map(|r| r.sha256.clone()),
            update_available,
            rebuilt,
            origin: inst_pkg.map(|_| Self::classify_origin(name, &installed, tree_opt.as_ref())),
            pending_add,
            pending_remove,
            description,
            group,
            dependencies,
            required_by: required_by_set.into_iter().collect(),
            profiles,
            download_size: repo_pkg.and_then(|r| r.size),
            installed_size,
            cached,
            src_commit: repo_pkg.and_then(|r| r.src_commit.clone()),
            recipe_sha256: repo_pkg.and_then(|r| r.recipe_sha256.clone()),
            generation: inst_pkg.map(|_| gen_name),
            branch: branch_opt.or_else(|| non_empty_opt(&installed.branch)),
            tree: tree_opt
                .as_ref()
                .and_then(|t| non_empty_opt(&t.tree))
                .or_else(|| non_empty_opt(&installed.tree)),
            file_count,
            files,
            warning,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::ports::SystemBackend;
    use crate::generation::state::{DesiredPackages, InstalledPackage, SystemConfig};
    use crate::generation::test_support::{MockBackend, make_test_paths, spawn_mock_http};
    use crate::repository::model::{ProfileDef, RepoEntry};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    #[test]
    fn test_status_detects_branch_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "abcd1234".to_string(),
                profile: "core".to_string(),
                synced_at: "0".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: BTreeMap::new(),
            },
        )
        .unwrap();
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "core".to_string(),
                    branch: Some("pr-142".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let engine = SyncEngine::new(paths, backend);
        let st = engine.status().unwrap();
        assert!(st.drift_detected);
        assert!(!st.reboot_required);
    }

    #[test]
    fn test_status_reports_pending_generation_and_reboot_required() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join("@rootfs.next")).unwrap();
        backend
            .commit_generation("@rootfs_1_abc")
            .expect("set default subvol");

        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "gen0".to_string(),
                profile: "core".to_string(),
                synced_at: "0".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: BTreeMap::new(),
            },
        )
        .unwrap();
        write_toml_atomic(
            &pool_dir.join("@rootfs_1_abc/usr/lib/freeside/state.toml"),
            &InstalledState {
                branch: "main".to_string(),
                tree: "abc123".to_string(),
                profile: "server".to_string(),
                synced_at: "1".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: BTreeMap::new(),
            },
        )
        .unwrap();
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "server".to_string(),
                    branch: Some("main".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let engine = SyncEngine::new(paths, backend);
        let st = engine.status().unwrap();
        assert_eq!(st.active_subvolume, "@rootfs_gen0");
        assert_eq!(st.active_profile, "core");
        assert_eq!(st.active_tree, "gen0");
        assert_eq!(st.pending_subvolume.as_deref(), Some("@rootfs_1_abc"));
        assert_eq!(st.pending_profile.as_deref(), Some("server"));
        assert_eq!(st.pending_tree.as_deref(), Some("abc123"));
        assert!(st.reboot_required);
        assert!(!st.drift_detected);
    }

    #[test]
    fn test_status_reports_pending_changes_and_repo_state() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let mut installed_pkgs = BTreeMap::new();
        installed_pkgs.insert(
            "bash".to_string(),
            InstalledPackage {
                version: "5.2".to_string(),
                sha256: "aaa".to_string(),
            },
        );
        installed_pkgs.insert(
            "nano".to_string(),
            InstalledPackage {
                version: "8.2".to_string(),
                sha256: "bbb".to_string(),
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "1700000000".to_string(),
                desired_apps: vec!["nano".to_string()],
                local_overrides: BTreeMap::new(),
                packages: installed_pkgs,
            },
        )
        .unwrap();

        let mut repos_map = BTreeMap::new();
        repos_map.insert(
            "default".to_string(),
            RepoEntry {
                branch: "main".to_string(),
                src_url: Some("https://github.com/freeside-os/packages.git".to_string()),
                bin_url: Some("https://repo.freeside.os".to_string()),
                binary_only: false,
                public_key: None,
                keys_dir: None,
                allow_unsigned: false,
                allow_insecure_http: false,
            },
        );
        write_toml_atomic(&paths.repos_toml, &ReposConfig { repos: repos_map }).unwrap();

        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "server".to_string(),
                    branch: Some("main".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages {
                    apps: vec!["kitty".to_string()],
                    local: BTreeMap::new(),
                },
            },
        )
        .unwrap();

        let recent_ts = utc_timestamp_now();
        write_toml_atomic(
            &paths.repo_state_toml,
            &RepoCheckState {
                last_checked_at: Some(recent_ts.clone()),
                last_repo_url: Some("https://repo.freeside.os".to_string()),
                last_branch: Some("main".to_string()),
                last_remote_tree: Some("9999888877776666".to_string()),
                last_remote_updated_at: None,
                last_error: Some("timeout".to_string()),
                last_error_at: Some("1700001200".to_string()),
            },
        )
        .unwrap();

        let engine = SyncEngine::new(paths, backend);
        let st = engine.status().unwrap();
        assert!(st.drift_detected);
        assert!(st.update_available);
        assert_eq!(st.active_package_count, 2);
        assert_eq!(st.pending_changes.add_packages, vec!["kitty"]);
        assert_eq!(st.pending_changes.remove_packages, vec!["nano"]);
        assert_eq!(st.pending_changes.profile_from.as_deref(), Some("core"));
        assert_eq!(st.pending_changes.profile_to.as_deref(), Some("server"));
        let repo = st.repo.unwrap();
        assert_eq!(repo.last_checked_at.as_deref(), Some(recent_ts.as_str()));
        assert_eq!(repo.last_error.as_deref(), Some("timeout"));
    }

    #[test]
    fn test_search_list_show_and_tree_cache_pipeline() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let gen0_root = pool_dir.join("@rootfs_gen0");
        let db0 = gen0_root.join("usr/lib/freeside/db");
        fs::create_dir_all(gen0_root.join("usr/bin")).unwrap();
        fs::create_dir_all(&db0).unwrap();
        fs::write(gen0_root.join("usr/bin/corepkg"), b"core-bin").unwrap();
        fs::write(db0.join("corepkg.files"), "usr/bin/corepkg\n").unwrap();
        fs::write(
            db0.join("corepkg.manifest"),
            "[package]\nname = \"corepkg\"\nversion = \"1.0.0\"\ndescription = \"Core runtime\"\ngroup = \"base\"\ndependencies = []\n",
        )
        .unwrap();
        fs::write(gen0_root.join("usr/bin/appkg"), b"app-bin-1234").unwrap();
        fs::write(db0.join("appkg.files"), "usr/bin/appkg\n").unwrap();
        fs::write(
            db0.join("appkg.manifest"),
            "[package]\nname = \"appkg\"\nversion = \"1.0.0\"\ndescription = \"User terminal app\"\ngroup = \"apps\"\ndependencies = [\"corepkg\"]\n",
        )
        .unwrap();

        let mut gen0_pkgs = BTreeMap::new();
        gen0_pkgs.insert(
            "corepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: "sha_core_v1".to_string(),
            },
        );
        gen0_pkgs.insert(
            "appkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: "sha_app_v1".to_string(),
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: String::new(),
                profile: "core".to_string(),
                synced_at: "1700000000".to_string(),
                desired_apps: vec!["appkg".to_string()],
                local_overrides: BTreeMap::new(),
                packages: gen0_pkgs,
            },
        )
        .unwrap();

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["corepkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        pkgs_map.insert(
            "corepkg".to_string(),
            RepoPackage {
                version: "1.0.0".to_string(),
                tarball: Some("objects/tgz/sha_core_v1.tar.gz".to_string()),
                sha256: "sha_core_v1".to_string(),
                size: Some(1024),
                description: Some("Core runtime".to_string()),
                group: Some("base".to_string()),
                dependencies: vec![],
                ..Default::default()
            },
        );
        pkgs_map.insert(
            "appkg".to_string(),
            RepoPackage {
                version: "2.0.0".to_string(),
                tarball: Some("objects/tgz/sha_app_v2.tar.gz".to_string()),
                sha256: "sha_app_v2".to_string(),
                size: Some(2048),
                description: Some("User terminal app".to_string()),
                group: Some("apps".to_string()),
                dependencies: vec!["corepkg".to_string()],
                ..Default::default()
            },
        );
        pkgs_map.insert(
            "ripgrep".to_string(),
            RepoPackage {
                version: "14.1.1".to_string(),
                tarball: Some("objects/tgz/sha_rg.tar.gz".to_string()),
                sha256: "sha_rg".to_string(),
                size: Some(4096),
                description: Some("Fast line-oriented search tool".to_string()),
                group: Some("tools".to_string()),
                dependencies: vec!["corepkg".to_string()],
                ..Default::default()
            },
        );
        let mut tree = RepoTreeManifest {
            tree: String::new(),
            profiles: profiles_map,
            packages: pkgs_map,
        };
        let tree_hash = compute_merkle_tree_hash(&tree);
        tree.tree = tree_hash.clone();
        let tree_toml = toml::to_string_pretty(&tree).unwrap();
        let tree_sha = format!("{:x}", Sha256::digest(tree_toml.as_bytes()));
        let head_toml = format!(
            "branch = \"main\"\nupdated_at = \"2026-12-25T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha
        );

        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        let (repo_url, stop, handle) = spawn_mock_http(routes);

        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "core".to_string(),
                    branch: None,
                    tree: None,
                    repo: Some(repo_url.clone()),
                },
                packages: DesiredPackages {
                    apps: vec!["appkg".to_string(), "ripgrep".to_string()],
                    local: BTreeMap::new(),
                },
            },
        )
        .unwrap();
        fs::create_dir_all(paths.repos_toml.parent().unwrap()).unwrap();
        fs::write(
            &paths.repos_toml,
            format!(
                "[repos.default]\nbranch = \"main\"\nsrc_url = \"https://example.com/pkg.git\"\nbin_url = \"{}\"\nallow_unsigned = true\nallow_insecure_http = true\n",
                repo_url
            ),
        )
        .unwrap();

        let engine = SyncEngine::new(paths.clone(), backend);

        let search_res = engine
            .search_packages(&["ripgrep".to_string()], None, false, false)
            .unwrap();
        assert_eq!(search_res.results.len(), 1);
        assert_eq!(search_res.results[0].name, "ripgrep");
        assert!(search_res.results[0].pending_add);
        assert!(
            paths
                .trees_cache_dir()
                .join(format!("{}.toml", tree_hash))
                .is_file()
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        let offline_search = engine
            .search_packages(&["app".to_string()], Some("apps"), false, true)
            .unwrap();
        assert_eq!(offline_search.results.len(), 1);
        assert_eq!(offline_search.results[0].name, "appkg");
        assert!(offline_search.results[0].update_available);

        let list_all = engine
            .list_packages(false, false, false, None, false, true)
            .unwrap();
        assert_eq!(list_all.packages.len(), 2);

        let list_explicit = engine
            .list_packages(true, false, false, None, false, true)
            .unwrap();
        assert_eq!(list_explicit.packages.len(), 1);
        assert_eq!(list_explicit.packages[0].name, "appkg");
        assert_eq!(list_explicit.packages[0].origin, "app");

        let list_upg = engine
            .list_packages(false, false, true, None, false, true)
            .unwrap();
        assert_eq!(list_upg.packages.len(), 1);
        assert_eq!(list_upg.packages[0].name, "appkg");
        assert_eq!(
            list_upg.packages[0].available_version.as_deref(),
            Some("2.0.0")
        );

        let show_core = engine
            .show_package("corepkg", true, None, false, true)
            .unwrap();
        assert!(show_core.installed);
        assert_eq!(show_core.origin.as_deref(), Some("profile"));
        assert_eq!(show_core.required_by, vec!["appkg", "ripgrep"]);
        assert_eq!(show_core.profiles, vec!["core"]);
        assert_eq!(show_core.installed_size, Some(8));
        assert_eq!(show_core.files, vec!["usr/bin/corepkg"]);
    }

    #[test]
    fn test_status_with_refresh_updates_and_soft_fails_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir, "@rootfs_1_oldtree1");
        let paths = make_test_paths(&dir, dir.join("usr/lib/freeside/state.toml"));

        let mut installed_pkgs = BTreeMap::new();
        installed_pkgs.insert(
            "corepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: "aaaa".to_string(),
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                branch: "main".to_string(),
                synced_at: "1700000000".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: installed_pkgs,
            },
        )
        .unwrap();

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["corepkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        pkgs_map.insert(
            "corepkg".to_string(),
            RepoPackage {
                version: "1.1.0".to_string(),
                tarball: Some("objects/tgz/bbbb.tar.gz".to_string()),
                sha256: "bbbb".to_string(),
                size: Some(12),
                ..Default::default()
            },
        );
        let mut tree_manifest_obj = RepoTreeManifest {
            tree: String::new(),
            profiles: profiles_map,
            packages: pkgs_map,
        };
        let tree_hash = compute_merkle_tree_hash(&tree_manifest_obj);
        tree_manifest_obj.tree = tree_hash.clone();
        let tree_toml = toml::to_string_pretty(&tree_manifest_obj).unwrap();
        let tree_sha256 = format!("{:x}", Sha256::digest(tree_toml.as_bytes()));
        let head_toml = format!(
            "branch = \"main\"\nupdated_at = \"2026-12-26T12:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha256
        );
        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        let (repo_url, stop, handle) = spawn_mock_http(routes);

        let mut repos_map = BTreeMap::new();
        repos_map.insert(
            "default".to_string(),
            RepoEntry {
                branch: "main".to_string(),
                src_url: Some("https://github.com/freeside-os/packages.git".to_string()),
                bin_url: Some(repo_url),
                binary_only: false,
                public_key: None,
                keys_dir: Some(dir.join("empty_keys").to_string_lossy().to_string()),
                allow_unsigned: true,
                allow_insecure_http: true,
            },
        );
        write_toml_atomic(&paths.repos_toml, &ReposConfig { repos: repos_map }).unwrap();
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "core".to_string(),
                    branch: Some("main".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let engine = SyncEngine::new(paths.clone(), backend);

        let st = engine.status_with_refresh(true).unwrap();
        assert!(st.update_available);
        let repo = st.repo.as_ref().unwrap();
        assert_eq!(repo.last_remote_tree.as_deref(), Some(tree_hash.as_str()));
        assert!(repo.last_checked_at.is_some());
        assert!(repo.last_error.is_none());
        assert!(engine.load_cached_tree(&tree_hash).is_some());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        let st_off = engine.status_with_refresh(true).unwrap();
        assert!(st_off.update_available);
        let repo_off = st_off.repo.as_ref().unwrap();
        assert_eq!(repo_off.last_checked_at, repo.last_checked_at);
        assert_eq!(
            repo_off.last_remote_tree.as_deref(),
            Some(tree_hash.as_str())
        );
        assert!(repo_off.last_error.is_some());
    }

    #[test]
    fn test_status_auto_refreshes_when_stale_over_12h() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let fresh = RepoCheckState {
            last_checked_at: Some((now - STATUS_AUTO_REFRESH_TTL_SECS).to_string()),
            ..Default::default()
        };
        let stale = RepoCheckState {
            last_checked_at: Some((now - STATUS_AUTO_REFRESH_TTL_SECS - 1).to_string()),
            ..Default::default()
        };
        assert!(!is_repo_status_stale(&fresh, now));
        assert!(is_repo_status_stale(&stale, now));
        assert!(is_repo_status_stale(&RepoCheckState::default(), now));

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir, "@rootfs_1_oldtree1");
        let paths = make_test_paths(&dir, dir.join("usr/lib/freeside/state.toml"));

        let mut installed_pkgs = BTreeMap::new();
        installed_pkgs.insert(
            "corepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: "aaaa".to_string(),
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                branch: "main".to_string(),
                synced_at: "1700000000".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: installed_pkgs,
            },
        )
        .unwrap();

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["corepkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        pkgs_map.insert(
            "corepkg".to_string(),
            RepoPackage {
                version: "1.1.0".to_string(),
                tarball: Some("objects/tgz/bbbb.tar.gz".to_string()),
                sha256: "bbbb".to_string(),
                size: Some(12),
                ..Default::default()
            },
        );
        let mut tree_manifest_obj = RepoTreeManifest {
            tree: String::new(),
            profiles: profiles_map,
            packages: pkgs_map,
        };
        let tree_hash = compute_merkle_tree_hash(&tree_manifest_obj);
        tree_manifest_obj.tree = tree_hash.clone();
        let tree_toml = toml::to_string_pretty(&tree_manifest_obj).unwrap();
        let tree_sha256 = format!("{:x}", Sha256::digest(tree_toml.as_bytes()));
        let head_toml = format!(
            "branch = \"main\"\nupdated_at = \"2026-12-26T12:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha256
        );
        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        let (repo_url, stop, handle) = spawn_mock_http(routes);

        let mut repos_map = BTreeMap::new();
        repos_map.insert(
            "default".to_string(),
            RepoEntry {
                branch: "main".to_string(),
                src_url: Some("https://github.com/freeside-os/packages.git".to_string()),
                bin_url: Some(repo_url),
                binary_only: false,
                public_key: None,
                keys_dir: Some(dir.join("empty_keys").to_string_lossy().to_string()),
                allow_unsigned: true,
                allow_insecure_http: true,
            },
        );
        write_toml_atomic(&paths.repos_toml, &ReposConfig { repos: repos_map }).unwrap();
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "core".to_string(),
                    branch: Some("main".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let engine = SyncEngine::new(paths.clone(), backend);

        let fresh_ts = (now - 60).to_string();
        write_toml_atomic(
            &paths.repo_state_toml,
            &RepoCheckState {
                last_checked_at: Some(fresh_ts.clone()),
                last_branch: Some("main".to_string()),
                last_remote_tree: Some("1111222233334444".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let st_fresh = engine.status().unwrap();
        assert!(!st_fresh.update_available);
        assert_eq!(
            st_fresh.repo.as_ref().unwrap().last_checked_at.as_deref(),
            Some(fresh_ts.as_str())
        );

        let stale_ts = (now - STATUS_AUTO_REFRESH_TTL_SECS - 10).to_string();
        write_toml_atomic(
            &paths.repo_state_toml,
            &RepoCheckState {
                last_checked_at: Some(stale_ts.clone()),
                last_branch: Some("main".to_string()),
                last_remote_tree: Some("1111222233334444".to_string()),
                last_error: Some("old timeout".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        let st_stale = engine.status().unwrap();
        assert!(st_stale.update_available);
        let repo_stale = st_stale.repo.as_ref().unwrap();
        assert_eq!(
            repo_stale.last_remote_tree.as_deref(),
            Some(tree_hash.as_str())
        );
        assert_ne!(
            repo_stale.last_checked_at.as_deref(),
            Some(stale_ts.as_str())
        );
        assert!(repo_stale.last_error.is_none());

        let _ = fs::remove_file(&paths.repo_state_toml);
        let st_missing = engine.status().unwrap();
        assert!(st_missing.update_available);
        assert_eq!(
            st_missing
                .repo
                .as_ref()
                .unwrap()
                .last_remote_tree
                .as_deref(),
            Some(tree_hash.as_str())
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }
}
