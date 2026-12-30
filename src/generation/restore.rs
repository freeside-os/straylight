use crate::adapters::boot::entry_filename_for_gen;
use crate::adapters::btrfs::next_generation_name;
use crate::adapters::varlink::{FileDrift, PackageDrift, ProgressEvent, RestoreResult};
use crate::foundation::atomic_fs::{
    check_disk_space, load_toml, load_toml_or_default, write_toml_atomic,
};
use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::error::StraylightError;
use crate::foundation::time::format_utc_rfc3339;
use crate::generation::SyncEngine;
use crate::generation::paths::SyncLock;
use crate::generation::ports::SystemBackend;
use crate::generation::query::utc_timestamp_now;
use crate::generation::state::DesiredConfig;
use crate::generation::sync::validate_and_inspect_local_override;
use crate::generation::transaction::GenerationTransaction;
use crate::package::{
    apply_package_tarball, ledger_entries_from_tarball, parse_pkg_files_ledger,
    verify_ledger_against_root,
};
use crate::repository::client::RepoClient;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const RESTORE_CHECK_CACHE_TTL_SECS: u64 = 12 * 3600;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct RestoreCheckCache {
    tree: String,
    generation: String,
    checked_at: u64,
    checked_at_utc: String,
    checked_packages: u64,
    #[serde(default)]
    drifted: Vec<PackageDrift>,
    #[serde(default)]
    check_warnings: Vec<String>,
}

fn is_restore_check_cache_fresh(
    cache: &RestoreCheckCache,
    tree: &str,
    generation: &str,
    checked_packages: u64,
    now_secs: u64,
) -> bool {
    cache.tree == tree
        && cache.generation == generation
        && cache.checked_packages == checked_packages
        && now_secs.saturating_sub(cache.checked_at) <= RESTORE_CHECK_CACHE_TTL_SECS
}

impl<B: SystemBackend> SyncEngine<B> {
    fn find_cached_tarball_by_sha(
        &self,
        desired: &DesiredConfig,
        pkg_name: &str,
        expected_sha256: &str,
    ) -> Option<PathBuf> {
        if expected_sha256.trim().is_empty() {
            return None;
        }
        if let Some(local_entry) = desired.packages.local.get(pkg_name)
            && local_entry.sha256 == expected_sha256
        {
            let local_path = Path::new(&local_entry.path);
            if local_path.is_file()
                && compute_sha256_of_file(local_path).is_ok_and(|s| s == expected_sha256)
            {
                return Some(local_path.to_path_buf());
            }
        }
        let sha_path = self
            .paths
            .cache_dir
            .join(format!("{}.tar.gz", expected_sha256));
        if sha_path.is_file()
            && compute_sha256_of_file(&sha_path).is_ok_and(|s| s == expected_sha256)
        {
            return Some(sha_path);
        }
        let Ok(entries) = fs::read_dir(&self.paths.cache_dir) else {
            return None;
        };
        let prefix = format!("{}-", pkg_name);
        let mut fallback_paths = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            if fname.starts_with(&prefix) {
                if compute_sha256_of_file(&path).is_ok_and(|s| s == expected_sha256) {
                    return Some(path);
                }
            } else {
                fallback_paths.push(path);
            }
        }
        fallback_paths
            .into_iter()
            .find(|path| compute_sha256_of_file(path).is_ok_and(|s| s == expected_sha256))
    }

    pub fn restore<F: FnMut(ProgressEvent)>(
        &mut self,
        check: bool,
        mut on_progress: F,
    ) -> Result<RestoreResult, StraylightError> {
        let active_root = self.paths.root_dir();

        on_progress(ProgressEvent {
            phase: "resolve".to_string(),
            message: "Reading installed and desired state".to_string(),
            current: None,
            total: None,
        });

        let (_active_subvol, base_subvol, installed) = self.load_effective_installed_state()?;
        let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;

        let mut warnings: Vec<String> = Vec::new();
        for app in &desired.packages.apps {
            if !installed.packages.contains_key(app) {
                warnings.push(format!(
                    "Desired app '{}' is not installed; run `straylight sync` to apply pending changes",
                    app
                ));
            }
        }
        for (pkg_name, local_entry) in &desired.packages.local {
            match installed.packages.get(pkg_name) {
                None => warnings.push(format!(
                    "Desired local package '{}' is not installed; run `straylight sync` to apply pending changes",
                    pkg_name
                )),
                Some(inst) if inst.sha256 != local_entry.sha256 => warnings.push(format!(
                    "Desired local package '{}' differs from installed version (sha256 mismatch); run `straylight sync` to apply pending changes",
                    pkg_name
                )),
                Some(_) => {}
            }
        }
        if !installed.tree.is_empty()
            && !desired.system.profile.trim().is_empty()
            && let Some(cached_tree) = self.load_cached_tree(&installed.tree)
            && let Some(profile_def) = cached_tree.profiles.get(&desired.system.profile)
        {
            for pkg in &profile_def.packages {
                if !installed.packages.contains_key(pkg)
                    && !desired.packages.local.contains_key(pkg)
                {
                    warnings.push(format!(
                        "Desired profile '{}' package '{}' is not installed; run `straylight sync` to apply pending changes",
                        desired.system.profile, pkg
                    ));
                }
            }
        }

        let checked_packages = installed.packages.len() as u64;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cache_path = self.paths.restore_check_cache_path();

        let mut drifted: Vec<PackageDrift> = Vec::new();
        let mut used_cached_check = false;

        if !check
            && let Ok(cached) = load_toml::<RestoreCheckCache>(&cache_path)
            && is_restore_check_cache_fresh(
                &cached,
                &installed.tree,
                &base_subvol,
                checked_packages,
                now_secs,
            )
        {
            on_progress(ProgressEvent {
                phase: "check".to_string(),
                message: format!(
                    "Using cached integrity check from {}",
                    cached.checked_at_utc
                ),
                current: None,
                total: None,
            });
            drifted = cached.drifted;
            warnings.extend(cached.check_warnings);
            used_cached_check = true;
        } else {
            let mut check_warnings: Vec<String> = Vec::new();

            for (idx, (pkg_name, inst_pkg)) in installed.packages.iter().enumerate() {
                on_progress(ProgressEvent {
                    phase: "check".to_string(),
                    message: format!("Checking {}", pkg_name),
                    current: Some((idx + 1) as u64),
                    total: Some(checked_packages),
                });

                let files_path = active_root
                    .join("usr/lib/freeside/db")
                    .join(format!("{}.files", pkg_name));
                if !files_path.exists() {
                    drifted.push(PackageDrift {
                        package: pkg_name.clone(),
                        version: inst_pkg.version.clone(),
                        ledger_version: 0,
                        drifts: vec![FileDrift {
                            path: format!("usr/lib/freeside/db/{}.files", pkg_name),
                            kind: "db_missing".to_string(),
                            detail: "package file database ledger is missing".to_string(),
                        }],
                    });
                    continue;
                }

                let raw = match fs::read_to_string(&files_path) {
                    Ok(r) => r,
                    Err(e) => {
                        drifted.push(PackageDrift {
                            package: pkg_name.clone(),
                            version: inst_pkg.version.clone(),
                            ledger_version: 0,
                            drifts: vec![FileDrift {
                                path: format!("usr/lib/freeside/db/{}.files", pkg_name),
                                kind: "db_corrupt".to_string(),
                                detail: format!("failed to read ledger: {}", e),
                            }],
                        });
                        continue;
                    }
                };

                let parsed = match parse_pkg_files_ledger(&raw) {
                    Ok(p) => p,
                    Err(e) => {
                        drifted.push(PackageDrift {
                            package: pkg_name.clone(),
                            version: inst_pkg.version.clone(),
                            ledger_version: 0,
                            drifts: vec![FileDrift {
                                path: format!("usr/lib/freeside/db/{}.files", pkg_name),
                                kind: "db_corrupt".to_string(),
                                detail: format!("failed to parse ledger: {}", e),
                            }],
                        });
                        continue;
                    }
                };

                if parsed.version == 2 {
                    let records = verify_ledger_against_root(&parsed.entries, &active_root);
                    if !records.is_empty() {
                        let drifts = records
                            .into_iter()
                            .map(|r| FileDrift {
                                path: r.path,
                                kind: r.kind,
                                detail: r.detail,
                            })
                            .collect();
                        drifted.push(PackageDrift {
                            package: pkg_name.clone(),
                            version: inst_pkg.version.clone(),
                            ledger_version: 2,
                            drifts,
                        });
                    }
                } else if let Some(tb_path) =
                    self.find_cached_tarball_by_sha(&desired, pkg_name, &inst_pkg.sha256)
                {
                    match ledger_entries_from_tarball(&tb_path) {
                        Ok(entries) => {
                            let records = verify_ledger_against_root(&entries, &active_root);
                            if !records.is_empty() {
                                let drifts = records
                                    .into_iter()
                                    .map(|r| FileDrift {
                                        path: r.path,
                                        kind: r.kind,
                                        detail: r.detail,
                                    })
                                    .collect();
                                drifted.push(PackageDrift {
                                    package: pkg_name.clone(),
                                    version: inst_pkg.version.clone(),
                                    ledger_version: 1,
                                    drifts,
                                });
                            }
                        }
                        Err(e) => {
                            check_warnings.push(format!(
                                "Package '{}' uses legacy v1 db and cached tarball inspection failed: {}",
                                pkg_name, e
                            ));
                        }
                    }
                } else {
                    check_warnings.push(format!(
                        "Package '{}' uses legacy v1 db and has no cached tarball for offline verification",
                        pkg_name
                    ));
                }
            }

            let cache_entry = RestoreCheckCache {
                tree: installed.tree.clone(),
                generation: base_subvol.clone(),
                checked_at: now_secs,
                checked_at_utc: format_utc_rfc3339(now_secs),
                checked_packages,
                drifted: drifted.clone(),
                check_warnings: check_warnings.clone(),
            };
            let _ = write_toml_atomic(&cache_path, &cache_entry);
            warnings.extend(check_warnings);
        }

        if check || drifted.is_empty() {
            return Ok(RestoreResult {
                check_only: check,
                checked_packages,
                clean: drifted.is_empty(),
                drifted,
                restored: vec![],
                warnings,
                generation: None,
                reboot_required: false,
                cached_check: used_cached_check,
            });
        }

        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let _ = self.recover_interrupted()?;

        check_disk_space(&self.paths.cache_dir, 64 * 1024 * 1024)?;

        let mut repair_tarballs: BTreeMap<String, PathBuf> = BTreeMap::new();
        let mut need_download: Vec<String> = Vec::new();

        for pd in &drifted {
            let pkg_name = &pd.package;
            let inst_pkg = &installed.packages[pkg_name];
            if let Some(local_entry) = desired.packages.local.get(pkg_name)
                && local_entry.sha256 == inst_pkg.sha256
            {
                let info = validate_and_inspect_local_override(
                    &self.paths.cache_dir,
                    pkg_name,
                    local_entry,
                )?;
                repair_tarballs.insert(pkg_name.clone(), info.canonical_path);
                continue;
            }
            if let Some(cached) =
                self.find_cached_tarball_by_sha(&desired, pkg_name, &inst_pkg.sha256)
            {
                repair_tarballs.insert(pkg_name.clone(), cached);
            } else {
                need_download.push(pkg_name.clone());
            }
        }

        if !need_download.is_empty() {
            if installed.tree.is_empty() {
                return Err(StraylightError::TransactionFailed(format!(
                    "Cannot download tarballs for drifted packages {:?}: installed state has no tree hash",
                    need_download
                )));
            }
            let (repo_url, _branch, repo_policy) = self.resolve_repo(&desired)?;
            let client = RepoClient::new(&repo_url, repo_policy)?;
            let tree_manifest = if let Some(cached) = self.load_cached_tree(&installed.tree) {
                cached
            } else {
                let m = client.fetch_tree(&installed.tree, None)?;
                self.save_cached_tree(&installed.tree, &m);
                m
            };

            let total_dl = need_download.len() as u64;
            for (idx, pkg_name) in need_download.iter().enumerate() {
                let inst_pkg = &installed.packages[pkg_name];
                let repo_pkg = tree_manifest.packages.get(pkg_name).ok_or_else(|| {
                    StraylightError::Integrity(format!(
                        "Drifted package '{}' not found in tree {}",
                        pkg_name, installed.tree
                    ))
                })?;
                if repo_pkg.sha256 != inst_pkg.sha256 {
                    return Err(StraylightError::Integrity(format!(
                        "Package '{}' sha256 mismatch between installed ({}) and tree {} ({})",
                        pkg_name, inst_pkg.sha256, installed.tree, repo_pkg.sha256
                    )));
                }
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
                let verified = client.download_verified(
                    tarball_rel,
                    &dest,
                    &repo_pkg.sha256,
                    repo_pkg.size,
                )?;
                repair_tarballs.insert(pkg_name.clone(), verified);
            }
        }

        let existing_gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let tree_for_gen = if installed.tree.is_empty() {
            "restore"
        } else {
            installed.tree.as_str()
        };
        let next_gen = next_generation_name(&existing_gens, tree_for_gen);
        let target_entry_name = entry_filename_for_gen(&next_gen);

        let tx = GenerationTransaction {
            prev_gen: base_subvol,
            next_gen: next_gen.clone(),
            target_entry_name,
            label: None,
        };

        let mut restored: Vec<String> = Vec::new();
        tx.execute(
            &self.paths,
            &mut self.backend,
            &mut on_progress,
            |staging_root, on_progress| {
                let mut touched_paths: BTreeSet<String> = BTreeSet::new();
                let total_apply = repair_tarballs.len() as u64;
                for (idx, (pkg_name, tarball_path)) in repair_tarballs.iter().enumerate() {
                    on_progress(ProgressEvent {
                        phase: "apply".to_string(),
                        message: format!("Restoring {}", pkg_name),
                        current: Some((idx + 1) as u64),
                        total: Some(total_apply),
                    });
                    let rep = apply_package_tarball(tarball_path, staging_root)
                        .map_err(StraylightError::TransactionFailed)?;
                    touched_paths.extend(rep.owned_files);
                    touched_paths.extend(rep.retired_files);
                    restored.push(pkg_name.clone());
                }

                let mut new_state = installed.clone();
                new_state.synced_at = utc_timestamp_now();
                Ok((touched_paths, new_state))
            },
        )?;

        Ok(RestoreResult {
            check_only: false,
            checked_packages,
            clean: false,
            drifted,
            restored,
            warnings,
            generation: Some(next_gen),
            reboot_required: true,
            cached_check: used_cached_check,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::state::{
        DesiredPackages, InstalledPackage, InstalledState, SystemConfig,
    };
    use crate::generation::test_support::{
        MockBackend, build_dir_and_file_tarball_bytes, build_pkg_tarball_bytes, make_test_paths,
    };
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_restore_clean_check_creates_no_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("cleanpkg", "1.0.0", "usr/bin/cleanpkg", b"hello-clean");
        let tb_path = dir.join("cleanpkg.tar.gz");
        fs::write(&tb_path, &tb_bytes).unwrap();
        apply_package_tarball(&tb_path, &gen0).unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "cleanpkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();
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

        let mut engine = SyncEngine::new(paths, backend);
        let res = engine.restore(true, |_| {}).unwrap();
        assert!(res.check_only);
        assert!(res.clean);
        assert_eq!(res.checked_packages, 1);
        assert!(res.drifted.is_empty());
        assert!(res.restored.is_empty());
        assert!(res.generation.is_none());
        assert!(!res.reboot_required);
        assert_eq!(
            engine.backend.list_generations().unwrap(),
            vec!["@rootfs_gen0"]
        );
    }

    #[test]
    fn test_restore_detects_dir_mode_and_file_checksum_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));

        let (tb_bytes, tb_sha) = build_dir_and_file_tarball_bytes(
            "driftpkg",
            "1.0.0",
            "usr/share/driftpkg",
            0o755,
            "usr/share/driftpkg/data",
            b"expected-data",
        );
        let tb_path = dir.join("driftpkg.tar.gz");
        fs::write(&tb_path, &tb_bytes).unwrap();
        apply_package_tarball(&tb_path, &gen0).unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "driftpkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();

        fs::set_permissions(
            gen0.join("usr/share/driftpkg"),
            Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::write(gen0.join("usr/share/driftpkg/data"), b"corrupt!-data").unwrap();

        let mut engine = SyncEngine::new(paths, backend);
        let res = engine.restore(true, |_| {}).unwrap();
        assert!(!res.clean);
        assert_eq!(res.drifted.len(), 1);
        assert_eq!(res.drifted[0].package, "driftpkg");
        assert_eq!(res.drifted[0].ledger_version, 2);
        assert!(
            res.drifted[0]
                .drifts
                .iter()
                .any(|d| { d.path == "usr/share/driftpkg" && d.kind == "mode_mismatch" })
        );
        assert!(
            res.drifted[0]
                .drifts
                .iter()
                .any(|d| { d.path == "usr/share/driftpkg/data" && d.kind == "checksum_mismatch" })
        );
    }

    #[test]
    fn test_restore_legacy_v1_falls_back_to_cached_tarball() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("v1pkg", "1.0.0", "usr/bin/v1pkg", b"good-v1");
        let cached_tb = paths.cache_dir.join("v1pkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        fs::write(
            gen0.join("usr/lib/freeside/db/v1pkg.files"),
            "usr/bin/v1pkg\n",
        )
        .unwrap();
        fs::write(gen0.join("usr/bin/v1pkg"), b"bad!-v1").unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "v1pkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths, backend);
        let res = engine.restore(true, |_| {}).unwrap();
        assert!(!res.clean);
        assert_eq!(res.drifted.len(), 1);
        assert_eq!(res.drifted[0].package, "v1pkg");
        assert_eq!(res.drifted[0].ledger_version, 1);
        assert!(
            res.drifted[0]
                .drifts
                .iter()
                .any(|d| d.path == "usr/bin/v1pkg")
        );
    }

    #[test]
    fn test_restore_warns_on_desired_missing_app() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("basepkg", "1.0.0", "usr/bin/basepkg", b"base-bin");
        let tb_path = dir.join("basepkg.tar.gz");
        fs::write(&tb_path, &tb_bytes).unwrap();
        apply_package_tarball(&tb_path, &gen0).unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "basepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();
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
                    apps: vec!["missing-app".to_string()],
                    local: BTreeMap::new(),
                },
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths, backend);
        let res = engine.restore(true, |_| {}).unwrap();
        assert!(res.clean);
        assert!(res.drifted.is_empty());
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("missing-app") && w.contains("straylight sync")),
            "expected warning recommending straylight sync, got {:?}",
            res.warnings
        );
    }

    #[test]
    fn test_restore_repairs_drifted_package_upgrades_v2_and_advances_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("v1pkg", "1.0.0", "usr/bin/v1pkg", b"good-v1");
        let cached_tb = paths.cache_dir.join("v1pkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        fs::write(
            gen0.join("usr/lib/freeside/db/v1pkg.files"),
            "usr/bin/v1pkg\n",
        )
        .unwrap();
        fs::write(gen0.join("usr/bin/v1pkg"), b"bad!-v1").unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "v1pkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();

        let mut engine = SyncEngine::new(paths, backend);
        let res = engine.restore(false, |_| {}).unwrap();
        assert!(!res.check_only);
        assert!(!res.clean);
        assert_eq!(res.restored, vec!["v1pkg"]);
        assert!(res.reboot_required);
        let next_gen = res.generation.expect("expected new generation");
        assert!(next_gen.starts_with("@rootfs_1_"));

        let gen1 = pool_dir.join(&next_gen);
        assert_eq!(fs::read(gen1.join("usr/bin/v1pkg")).unwrap(), b"good-v1");
        let db_raw = fs::read_to_string(gen1.join("usr/lib/freeside/db/v1pkg.files")).unwrap();
        let parsed = parse_pkg_files_ledger(&db_raw).unwrap();
        assert_eq!(parsed.version, 2);
        assert!(verify_ledger_against_root(&parsed.entries, &gen1).is_empty());
    }

    #[test]
    fn test_restore_uses_fresh_cached_check_and_check_flag_always_refreshes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("cachepkg", "1.0.0", "usr/bin/cachepkg", b"good-bin");
        let cached_tb = paths.cache_dir.join("cachepkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "cachepkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "aaaabbbbccccdddd".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();

        let cache_file = paths.restore_check_cache_path();
        let mut engine = SyncEngine::new(paths, backend);

        let res1 = engine.restore(true, |_| {}).unwrap();
        assert!(res1.clean);
        assert!(!res1.cached_check);
        assert!(cache_file.exists());
        let cached: RestoreCheckCache = load_toml(&cache_file).unwrap();
        assert_eq!(cached.tree, "aaaabbbbccccdddd");
        assert_eq!(cached.generation, "@rootfs_gen0");

        fs::write(gen0.join("usr/bin/cachepkg"), b"bad!-bin").unwrap();
        let res2 = engine.restore(false, |_| {}).unwrap();
        assert!(res2.cached_check);
        assert!(res2.clean);
        assert!(res2.generation.is_none());

        let res3 = engine.restore(true, |_| {}).unwrap();
        assert!(!res3.cached_check);
        assert!(!res3.clean);
        assert_eq!(res3.drifted.len(), 1);

        let res4 = engine.restore(false, |_| {}).unwrap();
        assert!(res4.cached_check);
        assert!(!res4.clean);
        assert_eq!(res4.restored, vec!["cachepkg"]);
        let next_gen = res4.generation.expect("expected restored generation");
        assert_eq!(
            fs::read(pool_dir.join(next_gen).join("usr/bin/cachepkg")).unwrap(),
            b"good-bin"
        );
    }

    #[test]
    fn test_restore_cache_invalidates_on_stale_timestamp_or_tree_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");
        let paths = make_test_paths(dir, gen0.join("usr/lib/freeside/state.toml"));
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("ttlpkg", "1.0.0", "usr/bin/ttlpkg", b"good");
        let cached_tb = paths.cache_dir.join("ttlpkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        let mut packages = BTreeMap::new();
        packages.insert(
            "ttlpkg".to_string(),
            InstalledPackage {
                version: "1.0.0".to_string(),
                sha256: tb_sha,
            },
        );
        write_toml_atomic(
            &paths.state_toml,
            &InstalledState {
                branch: "main".to_string(),
                tree: "1111222233334444".to_string(),
                profile: "core".to_string(),
                synced_at: "2026-01-01T00:00:00Z".to_string(),
                desired_apps: vec![],
                local_overrides: BTreeMap::new(),
                packages,
            },
        )
        .unwrap();

        let cache_file = paths.restore_check_cache_path();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut engine = SyncEngine::new(paths, backend);

        write_toml_atomic(
            &cache_file,
            &RestoreCheckCache {
                tree: "1111222233334444".to_string(),
                generation: "@rootfs_gen0".to_string(),
                checked_at: now_secs.saturating_sub(RESTORE_CHECK_CACHE_TTL_SECS + 10),
                checked_at_utc: "2026-01-01T00:00:00Z".to_string(),
                checked_packages: 1,
                drifted: vec![],
                check_warnings: vec![],
            },
        )
        .unwrap();
        let res_stale = engine.restore(false, |_| {}).unwrap();
        assert!(!res_stale.cached_check);
        assert!(res_stale.clean);

        write_toml_atomic(
            &cache_file,
            &RestoreCheckCache {
                tree: "deadbeefdeadbeef".to_string(),
                generation: "@rootfs_gen0".to_string(),
                checked_at: now_secs,
                checked_at_utc: utc_timestamp_now(),
                checked_packages: 1,
                drifted: vec![],
                check_warnings: vec![],
            },
        )
        .unwrap();
        let res_tree = engine.restore(false, |_| {}).unwrap();
        assert!(!res_tree.cached_check);
        assert!(res_tree.clean);
    }
}
