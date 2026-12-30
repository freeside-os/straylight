use crate::adapters::boot::entry_filename_for_gen;
use crate::adapters::btrfs::next_generation_name;
use crate::adapters::varlink::{ProgressEvent, SyncResult};
use crate::foundation::atomic_fs::{check_disk_space, load_toml, write_toml_atomic};
use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::error::StraylightError;
use crate::foundation::validation::{
    is_root, validate_generation_name, validate_pkg_name, validate_tree_hash,
};
use crate::generation::SyncEngine;
use crate::generation::paths::SyncLock;
use crate::generation::planner::{
    LocalOverrideInfo, SyncPlanInputs, collect_transitive_deps, plan_sync,
};
use crate::generation::ports::SystemBackend;
use crate::generation::query::{is_tarball_cached, non_empty_opt, utc_timestamp_now};
use crate::generation::state::{
    DesiredConfig, InstalledPackage, InstalledState, LocalPackageEntry,
};
use crate::generation::transaction::GenerationTransaction;
use crate::package::{apply_package_tarball, remove_package};
use crate::repository::client::RepoClient;
use crate::repository::model::RepoPackage;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Validate a local package override path stays within `cache_dir`, is root-owned
/// when running as root, and matches its declared SHA-256 digest.
pub(crate) fn validate_and_inspect_local_override(
    cache_dir: &Path,
    pkg: &str,
    local_entry: &LocalPackageEntry,
) -> Result<LocalOverrideInfo, StraylightError> {
    if local_entry.sha256.trim().is_empty() {
        return Err(StraylightError::Integrity(format!(
            "Local override '{}' is missing required sha256",
            pkg
        )));
    }
    let cache_canon = cache_dir.canonicalize().map_err(|e| {
        StraylightError::Integrity(format!(
            "Local package cache {} unavailable: {}",
            cache_dir.display(),
            e
        ))
    })?;
    let local_canon = Path::new(&local_entry.path).canonicalize().map_err(|e| {
        StraylightError::Integrity(format!(
            "Local override '{}' path '{}' invalid: {}",
            pkg, local_entry.path, e
        ))
    })?;
    if !local_canon.starts_with(&cache_canon) {
        return Err(StraylightError::Integrity(format!(
            "Local override '{}' path '{}' escapes cache directory {}",
            pkg,
            local_entry.path,
            cache_dir.display()
        )));
    }
    if is_root() {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&local_canon).map_err(|e| {
            StraylightError::Integrity(format!(
                "Failed to stat local override '{}': {}",
                local_canon.display(),
                e
            ))
        })?;
        if meta.uid() != 0 {
            return Err(StraylightError::Integrity(format!(
                "Local override '{}' at {} must be owned by root",
                pkg,
                local_canon.display()
            )));
        }
    }
    let actual_sha = compute_sha256_of_file(&local_canon).map_err(StraylightError::Integrity)?;
    if actual_sha != local_entry.sha256 {
        return Err(StraylightError::Integrity(format!(
            "Local override '{}' SHA-256 mismatch: expected {}, got {}",
            pkg, local_entry.sha256, actual_sha
        )));
    }
    let size = fs::metadata(&local_canon).ok().map(|m| m.len());
    Ok(LocalOverrideInfo {
        canonical_path: local_canon,
        size,
    })
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn sync<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        on_progress: F,
    ) -> Result<SyncResult, StraylightError> {
        self.sync_with_changes(dry_run, &[], &[], on_progress)
    }

    pub fn sync_with_changes<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        add_pkgs: &[String],
        remove_pkgs: &[String],
        on_progress: F,
    ) -> Result<SyncResult, StraylightError> {
        self.sync_with_options(dry_run, add_pkgs, remove_pkgs, None, on_progress)
    }

    pub fn sync_with_options<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        add_pkgs: &[String],
        remove_pkgs: &[String],
        name: Option<&str>,
        mut on_progress: F,
    ) -> Result<SyncResult, StraylightError> {
        // Validate any requested package list changes up front
        for p in add_pkgs.iter().chain(remove_pkgs.iter()) {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                validate_pkg_name(trimmed).map_err(StraylightError::InvalidInput)?;
            }
        }

        let _lock = if !dry_run {
            let lock = SyncLock::acquire(&self.paths.lock_file)?;
            let _ = self.recover_interrupted()?;
            Some(lock)
        } else {
            None
        };

        let daemon_cfg = self.load_daemon_config()?;

        let validated_name = match name {
            Some(raw) => {
                let clean = validate_generation_name(raw)?;
                let live_gens = self
                    .backend
                    .list_generations()
                    .map_err(StraylightError::TransactionFailed)?;
                self.validate_unique_gen_name(&clean, None, &live_gens)?;
                Some(clean)
            }
            None => None,
        };

        on_progress(ProgressEvent {
            phase: "resolve".to_string(),
            message: "Reading desired and installed state".to_string(),
            current: None,
            total: None,
        });

        let mut desired: DesiredConfig =
            load_toml(&self.paths.packages_toml).map_err(StraylightError::TransactionFailed)?;
        let orig_apps: BTreeSet<String> = desired.packages.apps.iter().cloned().collect();
        let orig_local: BTreeSet<String> = desired.packages.local.keys().cloned().collect();
        let has_pkg_changes = !add_pkgs.is_empty() || !remove_pkgs.is_empty();
        if has_pkg_changes {
            let mut set: BTreeSet<String> = desired.packages.apps.into_iter().collect();
            for p in add_pkgs {
                let t = p.trim();
                if !t.is_empty() {
                    set.insert(t.to_string());
                }
            }
            for p in remove_pkgs {
                let t = p.trim();
                if !t.is_empty() {
                    set.remove(t);
                    desired.packages.local.remove(t);
                }
            }
            desired.packages.apps = set.into_iter().collect();
        }

        let (_active_subvol, base_subvol, installed) = self.load_effective_installed_state()?;
        for app in &desired.packages.apps {
            if let Some((repo_ns, _)) = app.split_once('/')
                && repo_ns != "default"
            {
                return Err(StraylightError::InvalidInput(format!(
                    "Multi-repository runtime sync for '{}' is deferred; only default packages are supported",
                    app
                )));
            }
        }
        let (repo_url, target_branch, repo_policy) = self.resolve_repo(&desired)?;
        let client = RepoClient::new(&repo_url, repo_policy)?;

        let pinned_tree = desired
            .system
            .tree
            .clone()
            .filter(|t| !t.trim().is_empty() && t != "latest");

        let (target_tree_hash, expected_tree_sha256, is_pinned) = if let Some(pin) = pinned_tree {
            validate_tree_hash(&pin)?;
            (pin, None, true)
        } else {
            let head = match client.fetch_head(&target_branch) {
                Ok(h) => {
                    self.record_repo_check_success(
                        &repo_url,
                        &target_branch,
                        Some(&h.latest_tree),
                        non_empty_opt(&h.updated_at).as_deref(),
                    );
                    h
                }
                Err(e) => {
                    self.record_repo_check_error(&repo_url, &target_branch, &e);
                    return Err(e);
                }
            };
            validate_tree_hash(&head.latest_tree)?;
            let tsha = if head.tree_sha256.is_empty() {
                None
            } else {
                Some(head.tree_sha256)
            };
            (head.latest_tree, tsha, false)
        };

        let tree_manifest = if let Some(cached) = self.load_cached_tree(&target_tree_hash) {
            if is_pinned {
                self.record_repo_check_success(&repo_url, &target_branch, None, None);
            }
            cached
        } else {
            match client.fetch_tree(&target_tree_hash, expected_tree_sha256.as_deref()) {
                Ok(m) => {
                    self.save_cached_tree(&target_tree_hash, &m);
                    if is_pinned {
                        self.record_repo_check_success(&repo_url, &target_branch, None, None);
                    }
                    m
                }
                Err(e) => {
                    self.record_repo_check_error(&repo_url, &target_branch, &e);
                    return Err(e);
                }
            }
        };

        for p in add_pkgs {
            let t = p.trim();
            if !t.is_empty()
                && !tree_manifest.packages.contains_key(t)
                && !desired.packages.local.contains_key(t)
            {
                return Err(StraylightError::InvalidInput(format!(
                    "Package '{}' requested in apps is not present in tree {}",
                    t, target_tree_hash
                )));
            }
        }
        for p in remove_pkgs {
            let t = p.trim();
            if !t.is_empty()
                && !tree_manifest.packages.contains_key(t)
                && !orig_apps.contains(t)
                && !orig_local.contains(t)
            {
                return Err(StraylightError::InvalidInput(format!(
                    "Package '{}' requested for removal is not present in tree {} or desired config",
                    t, target_tree_hash
                )));
            }
        }

        // Pre-verify local overrides and inspect cache state before invoking pure planner.
        let mut verified_locals: BTreeMap<String, LocalOverrideInfo> = BTreeMap::new();
        for (pkg, entry) in &desired.packages.local {
            validate_pkg_name(pkg).map_err(StraylightError::InvalidInput)?;
            let info = validate_and_inspect_local_override(&self.paths.cache_dir, pkg, entry)?;
            verified_locals.insert(pkg.clone(), info);
        }

        let mut cached_repo_pkgs: BTreeSet<String> = BTreeSet::new();
        if let Some(profile_def) = tree_manifest.profiles.get(&desired.system.profile) {
            let mut candidate_set: BTreeSet<String> =
                profile_def.packages.iter().cloned().collect();
            for app in &desired.packages.apps {
                if !desired.packages.local.contains_key(app) {
                    collect_transitive_deps(app, &tree_manifest, &mut candidate_set);
                }
            }
            for pkg in candidate_set {
                if !desired.packages.local.contains_key(&pkg)
                    && let Some(repo_pkg) = tree_manifest.packages.get(&pkg)
                    && is_tarball_cached(&self.paths.cache_dir, repo_pkg)
                {
                    cached_repo_pkgs.insert(pkg);
                }
            }
        }

        let plan = plan_sync(SyncPlanInputs {
            desired: &desired,
            installed: &installed,
            tree_manifest: &tree_manifest,
            target_tree_hash: target_tree_hash.clone(),
            target_branch: target_branch.clone(),
            is_pinned,
            cached_repo_pkgs: &cached_repo_pkgs,
            verified_locals: &verified_locals,
        })?;

        if !dry_run && has_pkg_changes {
            write_toml_atomic(&self.paths.packages_toml, &desired)
                .map_err(StraylightError::TransactionFailed)?;
        }

        if plan.is_noop() {
            return Ok(plan.into_sync_result(None, false, false));
        }

        if dry_run {
            let mut res = plan.into_sync_result(None, false, true);
            res.generation_name = validated_name;
            return Ok(res);
        }

        // Preflight disk space check (at least 64 MiB free in cache)
        check_disk_space(&self.paths.cache_dir, 64 * 1024 * 1024)?;

        // Download & SHA256-verify all needed tarballs before touching Btrfs
        let mut fetch_list: Vec<(String, RepoPackage)> = Vec::new();
        fetch_list.extend(plan.to_install.iter().cloned());
        fetch_list.extend(plan.to_update.iter().cloned());

        let total_dl = fetch_list.len() as u64;
        let mut cached_tarballs: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (idx, (pkg_name, repo_pkg)) in fetch_list.iter().enumerate() {
            on_progress(ProgressEvent {
                phase: "download".to_string(),
                message: format!("Downloading {} v{}", pkg_name, repo_pkg.version),
                current: Some((idx + 1) as u64),
                total: Some(total_dl),
            });
            let tarball_rel = repo_pkg.tarball.as_deref().ok_or_else(|| {
                StraylightError::Integrity(format!(
                    "Package '{}' has no tarball URL in tree manifest",
                    pkg_name
                ))
            })?;
            let filename = Path::new(tarball_rel).file_name().ok_or_else(|| {
                StraylightError::Integrity(format!("Invalid tarball path '{}'", tarball_rel))
            })?;
            let dest = self.paths.cache_dir.join(filename);
            let verified =
                client.download_verified(tarball_rel, &dest, &repo_pkg.sha256, repo_pkg.size)?;
            cached_tarballs.insert(pkg_name.clone(), verified);
        }
        for (pkg_name, local_path, _) in &plan.local_to_apply {
            cached_tarballs.insert(pkg_name.clone(), local_path.clone());
        }

        let existing_gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let next_gen = next_generation_name(&existing_gens, &target_tree_hash);
        let target_entry_name = entry_filename_for_gen(&next_gen);

        let tx = GenerationTransaction {
            prev_gen: base_subvol,
            next_gen: next_gen.clone(),
            target_entry_name,
            label: validated_name.clone(),
        };

        let uki_updated = tx.execute(
            &self.paths,
            &mut self.backend,
            &mut on_progress,
            |staging_root, on_progress| {
                let mut touched_paths: BTreeSet<String> = BTreeSet::new();

                for pkg_name in &plan.to_remove {
                    on_progress(ProgressEvent {
                        phase: "remove".to_string(),
                        message: format!("Removing {}", pkg_name),
                        current: None,
                        total: None,
                    });
                    let db_file = staging_root
                        .join("usr/lib/freeside/db")
                        .join(format!("{}.files", pkg_name));
                    if db_file.exists() {
                        let rep = remove_package(pkg_name, staging_root)
                            .map_err(StraylightError::TransactionFailed)?;
                        touched_paths.extend(rep.removed_paths);
                    }
                }

                let total_apply = cached_tarballs.len() as u64;
                for (idx, (pkg_name, tarball_path)) in cached_tarballs.iter().enumerate() {
                    on_progress(ProgressEvent {
                        phase: "apply".to_string(),
                        message: format!("Applying {}", pkg_name),
                        current: Some((idx + 1) as u64),
                        total: Some(total_apply),
                    });
                    let rep = apply_package_tarball(tarball_path, staging_root)
                        .map_err(StraylightError::TransactionFailed)?;
                    touched_paths.extend(rep.owned_files);
                    touched_paths.extend(rep.retired_files);
                }

                let mut new_packages = BTreeMap::new();
                for pkg_name in &plan.target_set {
                    if let Some(local_entry) = desired.packages.local.get(pkg_name) {
                        new_packages.insert(
                            pkg_name.clone(),
                            InstalledPackage {
                                version: local_entry.version.clone(),
                                sha256: local_entry.sha256.clone(),
                            },
                        );
                    } else {
                        let repo_pkg = &tree_manifest.packages[pkg_name];
                        new_packages.insert(
                            pkg_name.clone(),
                            InstalledPackage {
                                version: repo_pkg.version.clone(),
                                sha256: repo_pkg.sha256.clone(),
                            },
                        );
                    }
                }
                let mut desired_apps_sorted = desired.packages.apps.clone();
                desired_apps_sorted.sort();
                desired_apps_sorted.dedup();
                let local_overrides_map: BTreeMap<String, String> = desired
                    .packages
                    .local
                    .iter()
                    .map(|(k, v)| (k.clone(), v.sha256.clone()))
                    .collect();
                let new_state = InstalledState {
                    branch: target_branch.clone(),
                    tree: target_tree_hash.clone(),
                    profile: desired.system.profile.clone(),
                    synced_at: utc_timestamp_now(),
                    desired_apps: desired_apps_sorted,
                    local_overrides: local_overrides_map,
                    packages: new_packages,
                };
                Ok((touched_paths, new_state))
            },
        )?;

        if let Some(ref lbl) = validated_name {
            let live_gens = self
                .backend
                .list_generations()
                .map_err(StraylightError::TransactionFailed)?;
            self.persist_gen_name(&next_gen, Some(lbl), &live_gens)?;
        }

        let auto_pruned = if daemon_cfg.prune.auto_prune {
            on_progress(ProgressEvent {
                phase: "prune".to_string(),
                message: format!(
                    "Auto-pruning old generations (keep {})",
                    daemon_cfg.prune.keep
                ),
                current: None,
                total: None,
            });
            match self.prune_unlocked(
                daemon_cfg.prune.keep,
                false,
                false,
                None,
                daemon_cfg.prune.clean_cache,
            ) {
                Ok(pr)
                    if !pr.removed_generations.is_empty()
                        || !pr.removed_boot_entries.is_empty()
                        || !pr.removed_ukis.is_empty()
                        || pr.removed_cache_files > 0 =>
                {
                    Some(pr)
                }
                Ok(_) => None,
                Err(e) => {
                    eprintln!("straylightd: auto-prune after sync failed: {}", e);
                    None
                }
            }
        } else {
            None
        };

        let mut res = plan.into_sync_result(Some(next_gen), uki_updated, true);
        res.generation_name = validated_name;
        res.auto_pruned = auto_pruned;
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::boot::{DEFAULT_KERNEL_CMDLINE, format_loader_entry};
    use crate::adapters::btrfs::STAGING_SUBVOL_NAME;
    use crate::generation::state::{DesiredPackages, RepoCheckState, SyncStateWal, SystemConfig};
    use crate::generation::test_support::{
        MockBackend, build_pkg_tarball_bytes, make_test_paths, spawn_mock_http,
    };
    use crate::repository::client::{RepoSecurityPolicy, compute_merkle_tree_hash};
    use crate::repository::model::{ProfileDef, RepoEntry, RepoTreeManifest, ReposConfig};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    #[test]
    fn test_sync_end_to_end_install_update_remove_uki_and_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");

        let (inst_tb, inst_sha) = build_pkg_tarball_bytes(
            "freeside-installer",
            "1.0.0",
            "usr/bin/freeside-install",
            b"installer-bin",
        );
        let inst_tb_path = dir.join("inst.tar.gz");
        fs::write(&inst_tb_path, &inst_tb).unwrap();
        apply_package_tarball(&inst_tb_path, &pool_dir.join("@rootfs_gen0")).unwrap();

        let (core_v1_tb, core_v1_sha) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"core-v1");
        let core_v1_path = dir.join("core_v1.tar.gz");
        fs::write(&core_v1_path, &core_v1_tb).unwrap();
        apply_package_tarball(&core_v1_path, &pool_dir.join("@rootfs_gen0")).unwrap();

        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let gen0_kernel_dir = pool_dir.join("@rootfs_gen0/usr/lib/kernel");
        fs::create_dir_all(&gen0_kernel_dir).unwrap();
        fs::write(
            gen0_kernel_dir.join("uki-7.1.3.efi"),
            b"mock-uki-efi-binary",
        )
        .unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::write(
            paths.boot_entries_dir.join("freeside-gen0.conf"),
            format_loader_entry("@rootfs_gen0", "uki-7.1.3.efi", DEFAULT_KERNEL_CMDLINE),
        )
        .unwrap();

        let mut gen0_pkgs = BTreeMap::new();
        gen0_pkgs.insert(
            "freeside-installer".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: inst_sha,
            },
        );
        gen0_pkgs.insert(
            "corepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: core_v1_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "tree0000".to_string(),
                profile: "core".to_string(),
                synced_at: "0".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: gen0_pkgs,
            },
        )
        .unwrap();

        let (core_v2_tb, core_v2_sha) =
            build_pkg_tarball_bytes("corepkg", "2.0.0", "usr/bin/corepkg", b"core-v2");
        let (new_tb, new_sha) =
            build_pkg_tarball_bytes("newpkg", "1.0.0", "usr/bin/newpkg", b"new-bin");

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "dev".to_string(),
            ProfileDef {
                packages: vec!["corepkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        let core_rel = format!("objects/tgz/{}.tar.gz", core_v2_sha);
        let new_rel = format!("objects/tgz/{}.tar.gz", new_sha);
        pkgs_map.insert(
            "corepkg".to_string(),
            RepoPackage {
                version: "2.0.0".to_string(),
                tarball: Some(core_rel.clone()),
                sha256: core_v2_sha.clone(),
                size: Some(core_v2_tb.len() as u64),
                ..Default::default()
            },
        );
        pkgs_map.insert(
            "newpkg".to_string(),
            RepoPackage {
                version: "1.0.0".to_string(),
                tarball: Some(new_rel.clone()),
                sha256: new_sha.clone(),
                size: Some(new_tb.len() as u64),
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
            "branch = \"main\"\nupdated_at = \"2026-12-16T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha256
        );

        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        routes.insert(format!("/{}", core_rel), core_v2_tb);
        routes.insert(format!("/{}", new_rel), new_tb);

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
                    profile: "dev".to_string(),
                    branch: None,
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);

        let apps = engine.add_packages(&["newpkg".to_string()]).unwrap();
        assert_eq!(apps, vec!["newpkg"]);

        let st = engine.status().unwrap();
        assert!(st.drift_detected);

        let short_hash: String = tree_hash.chars().take(8).collect();
        let expected_gen = format!("@rootfs_1_{}", short_hash);
        let expected_entry = format!("freeside-1-{}.conf", short_hash);

        let mut phases = Vec::new();
        let res = engine.sync(false, |ev| phases.push(ev.phase)).unwrap();
        assert!(res.changed);
        assert_eq!(res.generation.as_deref(), Some(expected_gen.as_str()));
        assert_eq!(res.installed, vec!["newpkg"]);
        assert_eq!(res.updated, vec!["corepkg"]);
        assert_eq!(res.removed, vec!["freeside-installer"]);
        assert!(res.uki_updated);
        assert!(res.auto_pruned.is_none());
        assert!(!paths.sync_state_wal.exists());

        let gen1_root = pool_dir.join(&expected_gen);
        assert!(!gen1_root.join("usr/bin/freeside-install").exists());
        assert_eq!(
            fs::read_to_string(gen1_root.join("usr/bin/corepkg")).unwrap(),
            "core-v2"
        );
        assert_eq!(
            fs::read_to_string(gen1_root.join("usr/bin/newpkg")).unwrap(),
            "new-bin"
        );
        let written_state: InstalledState =
            load_toml(&gen1_root.join("usr/lib/freeside/state.toml")).unwrap();
        assert_eq!(written_state.branch, "main");
        assert_eq!(written_state.tree, tree_hash);
        assert_eq!(written_state.profile, "dev");

        assert!(paths.boot_uki_dir.join("uki-7.1.3.efi").exists());
        let gen1_entry = paths.boot_entries_dir.join(&expected_entry);
        assert!(gen1_entry.exists());
        let entry_txt = fs::read_to_string(&gen1_entry).unwrap();
        assert!(entry_txt.contains("efi        /EFI/freeside/uki-7.1.3.efi"));
        let options_line = entry_txt
            .lines()
            .find(|line| line.starts_with("options    "))
            .expect("missing options line in loader entry");
        assert!(options_line.contains("root=gpt-auto"));
        assert!(options_line.contains("rw"));
        assert!(options_line.contains("console=ttyS0,115200n8"));
        assert!(options_line.contains("fsck.mode=skip"));
        assert!(options_line.contains(&format!("rootflags=subvol={}", expected_gen)));

        let st_pre = engine.status().unwrap();
        assert!(!st_pre.drift_detected);
        let res2 = engine.sync(false, |_| {}).unwrap();
        assert!(!res2.changed);

        engine.remove_packages(&["newpkg".to_string()]).unwrap();
        let st_removed = engine.status().unwrap();
        assert!(st_removed.drift_detected);

        engine.backend.active = expected_gen;
        let prune_res = engine.prune(0, false).unwrap();
        assert_eq!(prune_res.removed_generations, vec!["@rootfs_gen0"]);
        assert!(!paths.boot_entries_dir.join("freeside-gen0.conf").exists());
        assert!(paths.boot_uki_dir.join("uki-7.1.3.efi").exists());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sync_dry_run_is_strictly_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join(STAGING_SUBVOL_NAME)).unwrap();

        let paths = make_test_paths(&dir, dir.join("usr/lib/freeside/state.toml"));
        write_toml_atomic(
            &paths.sync_state_wal,
            &SyncStateWal {
                state: "staging".to_string(),
                prev_gen: "@rootfs_gen0".to_string(),
                target_gen: None,
                target_entry: None,
                staged_uki: None,
            },
        )
        .unwrap();

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["pkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        pkgs_map.insert(
            "pkg".to_string(),
            RepoPackage {
                version: "1.0.0".to_string(),
                tarball: Some("objects/tgz/abcd.tar.gz".to_string()),
                sha256: "abcd".to_string(),
                size: Some(4),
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
            "branch = \"main\"\nupdated_at = \"2026-12-16T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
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
                    branch: None,
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        let res = engine.sync(true, |_| {}).unwrap();
        assert!(res.changed);
        assert_eq!(res.installed, vec!["pkg"]);
        assert!(paths.sync_state_wal.exists());
        assert!(pool_dir.join(STAGING_SUBVOL_NAME).exists());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_validate_tree_hash() {
        assert!(validate_tree_hash("1111222233334444").is_ok());
        assert!(validate_tree_hash("bad").is_err());
        assert!(validate_tree_hash("../../etc/passwd").is_err());
        assert!(validate_tree_hash("zzzzzzzz").is_err());
    }

    #[test]
    fn test_local_package_override_precedence_and_revert() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (upstream_tb, upstream_sha) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"upstream-v1");
        let (local_tb, local_sha) = build_pkg_tarball_bytes(
            "corepkg",
            "1.0.1-local",
            "usr/bin/corepkg",
            b"local-override",
        );
        let local_tb_path = paths.cache_dir.join("corepkg-1.0.1-local-1.tar.gz");
        fs::write(&local_tb_path, &local_tb).unwrap();

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["corepkg".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        let up_rel = format!("objects/tgz/{}.tar.gz", upstream_sha);
        pkgs_map.insert(
            "corepkg".to_string(),
            RepoPackage {
                version: "1.0.0".to_string(),
                tarball: Some(up_rel.clone()),
                sha256: upstream_sha,
                size: Some(upstream_tb.len() as u64),
                ..Default::default()
            },
        );
        let mut tree_obj = RepoTreeManifest {
            tree: String::new(),
            profiles: profiles_map,
            packages: pkgs_map,
        };
        let tree_hash = compute_merkle_tree_hash(&tree_obj);
        tree_obj.tree = tree_hash.clone();
        let tree_toml = toml::to_string_pretty(&tree_obj).unwrap();
        let tree_sha256 = format!("{:x}", Sha256::digest(tree_toml.as_bytes()));
        let head_toml = format!(
            "branch = \"main\"\nupdated_at = \"2026-12-16T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha256
        );
        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        routes.insert(format!("/{}", up_rel), upstream_tb);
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

        let mut local_map = BTreeMap::new();
        local_map.insert(
            "corepkg".to_string(),
            LocalPackageEntry {
                path: local_tb_path.to_string_lossy().to_string(),
                version: "1.0.1-local".to_string(),
                sha256: local_sha,
            },
        );
        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: SystemConfig {
                    profile: "core".to_string(),
                    branch: None,
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages {
                    apps: vec![],
                    local: local_map,
                },
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        let res1 = engine.sync(false, |_| {}).unwrap();
        assert!(res1.changed);
        let g1 = pool_dir.join(res1.generation.unwrap());
        assert_eq!(
            fs::read_to_string(g1.join("usr/bin/corepkg")).unwrap(),
            "local-override"
        );

        engine.backend.active = g1.file_name().unwrap().to_string_lossy().to_string();
        engine.remove_packages(&["corepkg".to_string()]).unwrap();
        let res2 = engine.sync(false, |_| {}).unwrap();
        assert!(res2.changed);
        let g2 = pool_dir.join(res2.generation.unwrap());
        assert_eq!(
            fs::read_to_string(g2.join("usr/bin/corepkg")).unwrap(),
            "upstream-v1"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_switch_branches_main_and_pr_without_rollback_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let (tb_main, sha_main) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"main-bin");
        let (tb_pr, sha_pr) =
            build_pkg_tarball_bytes("corepkg", "1.1.0-pr", "usr/bin/corepkg", b"pr-bin");

        let make_tree = |ver: &str, sha: &str, sz: usize| {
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
                    version: ver.to_string(),
                    tarball: Some(format!("objects/tgz/{}.tar.gz", sha)),
                    sha256: sha.to_string(),
                    size: Some(sz as u64),
                    ..Default::default()
                },
            );
            let mut t = RepoTreeManifest {
                tree: String::new(),
                profiles: profiles_map,
                packages: pkgs_map,
            };
            let h = compute_merkle_tree_hash(&t);
            t.tree = h.clone();
            let raw = toml::to_string_pretty(&t).unwrap();
            let tsha = format!("{:x}", Sha256::digest(raw.as_bytes()));
            (h, raw, tsha)
        };

        let (h_main, raw_main, tsha_main) = make_tree("1.0.0", &sha_main, tb_main.len());
        let (h_pr, raw_pr, tsha_pr) = make_tree("1.1.0-pr", &sha_pr, tb_pr.len());

        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            format!(
                "branch = \"main\"\nupdated_at = \"2026-12-20T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
                h_main, tsha_main
            )
            .into_bytes(),
        );
        routes.insert(
            "/branches/pr-142/head.toml".to_string(),
            format!(
                "branch = \"pr-142\"\nupdated_at = \"2026-12-20T00:01:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
                h_pr, tsha_pr
            )
            .into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", h_main), raw_main.into_bytes());
        routes.insert(format!("/trees/{}.toml", h_pr), raw_pr.into_bytes());
        routes.insert(format!("/objects/tgz/{}.tar.gz", sha_main), tb_main);
        routes.insert(format!("/objects/tgz/{}.tar.gz", sha_pr), tb_pr);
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
                    branch: Some("pr-142".to_string()),
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();
        let mut engine = SyncEngine::new(paths.clone(), backend);
        let res_pr = engine.sync(false, |_| {}).unwrap();
        assert!(res_pr.changed);
        let g_pr = res_pr.generation.unwrap();
        assert_eq!(
            fs::read_to_string(pool_dir.join(&g_pr).join("usr/bin/corepkg")).unwrap(),
            "pr-bin"
        );

        engine.backend.active = g_pr;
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
        let res_main = engine.sync(false, |_| {}).unwrap();
        assert!(res_main.changed);
        let g_main = res_main.generation.unwrap();
        assert_eq!(
            fs::read_to_string(pool_dir.join(&g_main).join("usr/bin/corepkg")).unwrap(),
            "main-bin"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[test]
    fn test_repos_toml_rejects_missing_src_url_without_binary_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let mut repos_map = BTreeMap::new();
        repos_map.insert(
            "default".to_string(),
            RepoEntry {
                branch: "main".to_string(),
                src_url: None,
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
                    profile: "core".to_string(),
                    branch: None,
                    tree: None,
                    repo: None,
                },
                packages: DesiredPackages::default(),
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths, backend);
        let err = engine.sync(true, |_| {}).unwrap_err();
        assert!(matches!(err, StraylightError::InvalidInput(_)));
        assert!(err.to_string().contains("binary_only = true"));
    }

    #[test]
    fn test_per_repo_key_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let default_keys = dir.join("keys/default");
        let community_keys = dir.join("keys/community");
        fs::create_dir_all(&default_keys).unwrap();
        fs::create_dir_all(&community_keys).unwrap();

        let kp = crate::repository::publish::generate_ed25519_keypair(&community_keys).unwrap();
        assert!(kp.public_key_path.exists());

        let entry = RepoEntry {
            branch: "main".to_string(),
            src_url: Some("https://github.com/freeside-os/packages.git".to_string()),
            bin_url: Some("http://127.0.0.1:1".to_string()),
            binary_only: false,
            public_key: None,
            keys_dir: Some(default_keys.to_string_lossy().to_string()),
            allow_unsigned: false,
            allow_insecure_http: false,
        };
        let pol = RepoSecurityPolicy::for_repo("default", &entry);
        assert_eq!(pol.keys_dirs, vec![default_keys]);
    }

    #[test]
    fn test_sync_records_repo_state_and_dry_run_details() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
        );

        let (tb_core, sha_core) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"core");
        let (tb_kitty, sha_kitty) =
            build_pkg_tarball_bytes("kitty", "0.38.0", "usr/bin/kitty", b"kitty");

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
                tarball: Some(format!("objects/tgz/{}.tar.gz", sha_core)),
                sha256: sha_core.clone(),
                size: Some(tb_core.len() as u64),
                ..Default::default()
            },
        );
        pkgs_map.insert(
            "kitty".to_string(),
            RepoPackage {
                version: "0.38.0".to_string(),
                tarball: Some(format!("objects/tgz/{}.tar.gz", sha_kitty)),
                sha256: sha_kitty.clone(),
                size: Some(tb_kitty.len() as u64),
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
        let raw_tree = toml::to_string_pretty(&tree).unwrap();
        let tree_sha = format!("{:x}", Sha256::digest(raw_tree.as_bytes()));

        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            format!(
                "branch = \"main\"\nupdated_at = \"2026-12-25T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
                tree_hash, tree_sha
            )
            .into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), raw_tree.into_bytes());
        routes.insert(format!("/objects/tgz/{}.tar.gz", sha_core), tb_core.clone());
        routes.insert(
            format!("/objects/tgz/{}.tar.gz", sha_kitty),
            tb_kitty.clone(),
        );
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
                packages: DesiredPackages {
                    apps: vec!["kitty".to_string()],
                    local: BTreeMap::new(),
                },
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        let plan = engine.sync(true, |_| {}).unwrap();
        assert!(plan.changed);
        assert!(plan.generation.is_none());
        let rs_dry: RepoCheckState = load_toml(&paths.repo_state_toml).unwrap();
        assert!(rs_dry.last_checked_at.is_some());
        assert_eq!(rs_dry.last_remote_tree.as_deref(), Some(tree_hash.as_str()));
        assert!(rs_dry.last_error.is_none());
        let st_after_dry = engine.status().unwrap();
        assert_eq!(
            st_after_dry
                .repo
                .as_ref()
                .and_then(|r| r.last_remote_tree.as_deref()),
            Some(tree_hash.as_str())
        );
        assert_eq!(plan.installed_details.len(), 2);
        assert_eq!(plan.download_packages, 2);
        assert_eq!(plan.download_bytes, (tb_core.len() + tb_kitty.len()) as u64);

        let res = engine.sync(false, |_| {}).unwrap();
        assert!(res.changed);
        let rs: RepoCheckState = load_toml(&paths.repo_state_toml).unwrap();
        assert!(rs.last_checked_at.is_some());
        assert_eq!(rs.last_remote_tree.as_deref(), Some(tree_hash.as_str()));
        assert!(rs.last_error.is_none());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        let err = engine.sync(false, |_| {}).unwrap_err();
        assert!(matches!(err, StraylightError::Network(_)));
        let rs_after: RepoCheckState = load_toml(&paths.repo_state_toml).unwrap();
        assert_eq!(rs_after.last_checked_at, rs.last_checked_at);
        assert!(rs_after.last_error.is_some());
    }

    #[test]
    fn test_sync_with_name_and_auto_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let mut backend = MockBackend::new(pool_dir.clone(), "@rootfs_3_00000003");
        for g in ["@rootfs_gen0", "@rootfs_1_00000001", "@rootfs_2_00000002"] {
            fs::create_dir_all(pool_dir.join(g)).unwrap();
        }
        backend.generations = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_00000001".to_string(),
            "@rootfs_2_00000002".to_string(),
            "@rootfs_3_00000003".to_string(),
        ];

        let paths = make_test_paths(
            &dir,
            pool_dir.join("@rootfs_3_00000003/usr/lib/freeside/state.toml"),
        );
        fs::create_dir_all(&paths.boot_uki_dir).unwrap();
        fs::create_dir_all(&paths.boot_entries_dir).unwrap();
        fs::create_dir_all(&paths.cache_dir).unwrap();
        let gen3_kernel_dir = pool_dir.join("@rootfs_3_00000003/usr/lib/kernel");
        fs::create_dir_all(&gen3_kernel_dir).unwrap();
        fs::write(gen3_kernel_dir.join("uki-7.1.3.efi"), b"mock-uki").unwrap();

        let mut old_pkgs = BTreeMap::new();
        old_pkgs.insert(
            "core".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: "old".to_string(),
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "tree0000".to_string(),
                profile: "core".to_string(),
                synced_at: "100".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages: old_pkgs,
            },
        )
        .unwrap();

        let (tb_core, sha_core) =
            build_pkg_tarball_bytes("core", "2.0.0", "usr/bin/core", b"core-v2");
        let core_rel = format!("objects/tgz/{}.tar.gz", sha_core);
        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "core".to_string(),
            ProfileDef {
                packages: vec!["core".to_string()],
            },
        );
        let mut pkgs_map = BTreeMap::new();
        pkgs_map.insert(
            "core".to_string(),
            RepoPackage {
                version: "2.0.0".to_string(),
                tarball: Some(core_rel.clone()),
                sha256: sha_core,
                size: Some(tb_core.len() as u64),
                ..Default::default()
            },
        );
        let mut tree_manifest = RepoTreeManifest {
            tree: String::new(),
            profiles: profiles_map,
            packages: pkgs_map,
        };
        let tree_hash = compute_merkle_tree_hash(&tree_manifest);
        tree_manifest.tree = tree_hash.clone();
        let tree_toml = toml::to_string_pretty(&tree_manifest).unwrap();
        let tree_sha = format!("{:x}", Sha256::digest(tree_toml.as_bytes()));
        let head_toml = format!(
            "branch = \"main\"\nupdated_at = \"2026-12-29T00:00:00Z\"\nlatest_tree = \"{}\"\ntree_sha256 = \"{}\"\n",
            tree_hash, tree_sha
        );
        let mut routes = HashMap::new();
        routes.insert(
            "/branches/main/head.toml".to_string(),
            head_toml.into_bytes(),
        );
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        routes.insert(format!("/{}", core_rel), tb_core);
        let (repo_url, stop, handle) = spawn_mock_http(routes);

        let mut repos_map = BTreeMap::new();
        repos_map.insert(
            "default".to_string(),
            RepoEntry {
                branch: "main".to_string(),
                src_url: None,
                bin_url: Some(repo_url),
                binary_only: true,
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

        // Enable auto_prune with keep = 1 and pin gen0 so only gen1 is pruned
        write_toml_atomic(
            &paths.straylight_toml,
            &crate::generation::state::StraylightConfig {
                prune: crate::generation::state::PruneConfig {
                    keep: 1,
                    auto_prune: true,
                    clean_cache: false,
                },
                ..Default::default()
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths.clone(), backend);
        engine.set_generation_pinned("0", true).unwrap();

        // Dry-run with --name propagates generation_name without writing generation-names.toml
        let dry_named = engine
            .sync_with_options(true, &[], &[], Some("stable"), |_| {})
            .unwrap();
        assert!(dry_named.changed);
        assert_eq!(dry_named.generation_name.as_deref(), Some("stable"));
        assert!(engine.load_gen_names().is_empty());

        // Malformed straylight.toml fails fast before mutating anything
        fs::write(&paths.straylight_toml, b"[prune\nbroken").unwrap();
        let cfg_err = engine
            .sync_with_options(false, &[], &[], None, |_| {})
            .unwrap_err();
        assert!(matches!(cfg_err, StraylightError::TransactionFailed(_)));

        // Restore valid straylight.toml with auto_prune = true, keep = 1
        write_toml_atomic(
            &paths.straylight_toml,
            &crate::generation::state::StraylightConfig {
                prune: crate::generation::state::PruneConfig {
                    keep: 1,
                    auto_prune: true,
                    clean_cache: false,
                },
                ..Default::default()
            },
        )
        .unwrap();

        let res = engine
            .sync_with_options(false, &[], &[], Some("stable"), |_| {})
            .unwrap();
        assert!(res.changed);
        assert_eq!(res.generation_name.as_deref(), Some("stable"));
        let new_gen = res.generation.clone().unwrap();
        assert_eq!(
            engine.load_gen_names().get(&new_gen).map(String::as_str),
            Some("stable")
        );

        let short_hash: String = tree_hash.chars().take(8).collect();
        let entry_txt = fs::read_to_string(
            paths
                .boot_entries_dir
                .join(format!("freeside-4-{}.conf", short_hash)),
        )
        .unwrap();
        assert!(entry_txt.contains("[stable]"));

        // Auto-prune (keep = 1) should remove gen1 while keeping gen0 (pinned), gen2 (keep 1), gen3 (running), gen4 (default)
        let pr = res.auto_pruned.expect("expected auto_pruned summary");
        assert_eq!(pr.removed_generations, vec!["@rootfs_1_00000001"]);
        assert!(pool_dir.join("@rootfs_gen0").exists());
        assert!(pool_dir.join("@rootfs_2_00000002").exists());
        assert!(!pool_dir.join("@rootfs_1_00000001").exists());

        // Attempting another sync with the same name "stable" must fail up-front
        let dup_err = engine
            .sync_with_options(true, &[], &[], Some("stable"), |_| {})
            .unwrap_err();
        assert!(matches!(dup_err, StraylightError::InvalidInput(_)));

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }
}
