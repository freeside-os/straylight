use crate::btrfs::{
    BtrfsPoolGuard, POOL_MOUNT_PATH, STAGING_SUBVOL_NAME, next_generation_name,
    parse_generation_number, parse_root_mountinfo,
};
use crate::error::StraylightError;
use crate::install::{
    apply_package_tarball, compute_sha256_of_file, create_unique_temp_file, remove_package,
    validate_pkg_name, write_atomic_bytes,
};
use crate::repo::{RepoClient, RepoSecurityPolicy, validate_branch_name};
use crate::schema::{
    DesiredConfig, InstalledPackage, InstalledState, RepoPackage, ReposConfig, SyncStateWal,
    load_toml, load_toml_or_default, write_toml_atomic,
};
use crate::triggers::run_matching_triggers;
use crate::varlink::{ProgressEvent, PruneResult, StatusResult, SyncResult};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct SyncPaths {
    pub packages_toml: PathBuf,
    pub repos_toml: PathBuf,
    pub state_toml: PathBuf,
    pub cache_dir: PathBuf,
    pub sync_state_wal: PathBuf,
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
            boot_uki_dir: PathBuf::from("/boot/EFI/freeside"),
            boot_entries_dir: PathBuf::from("/boot/loader/entries"),
            lock_file: PathBuf::from("/run/straylight/sync.lock"),
        }
    }
}

pub trait SystemBackend {
    fn active_subvolume(&self) -> Result<String, String>;
    fn default_subvolume(&self) -> Result<String, String> {
        self.active_subvolume()
    }
    fn read_generation_state(&self, _gen_name: &str) -> Result<Option<InstalledState>, String> {
        Ok(None)
    }
    fn list_generations(&self) -> Result<Vec<String>, String>;
    fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String>;
    fn commit_generation(&mut self, next_name: &str) -> Result<(), String>;
    fn cleanup_staging(&mut self) -> Result<Vec<String>, String>;
    fn delete_generation(&mut self, name: &str) -> Result<(), String>;
}

pub struct LiveBtrfsBackend {
    pool_mount_path: PathBuf,
    active_pool: Option<BtrfsPoolGuard>,
}

impl LiveBtrfsBackend {
    pub fn new() -> Self {
        Self {
            pool_mount_path: PathBuf::from(POOL_MOUNT_PATH),
            active_pool: None,
        }
    }

    fn mount_info() -> Result<(String, String), String> {
        let content = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("Failed to read /proc/self/mountinfo: {}", e))?;
        let info = parse_root_mountinfo(&content)?;
        Ok((info.device, info.subvol))
    }

    fn ensure_pool(&mut self) -> Result<&mut BtrfsPoolGuard, String> {
        if self.active_pool.is_none() {
            let (device, _) = Self::mount_info()?;
            let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
            self.active_pool = Some(guard);
        }
        Ok(self.active_pool.as_mut().unwrap())
    }
}

impl Default for LiveBtrfsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemBackend for LiveBtrfsBackend {
    fn active_subvolume(&self) -> Result<String, String> {
        let (_, subvol) = Self::mount_info()?;
        Ok(subvol)
    }

    fn default_subvolume(&self) -> Result<String, String> {
        let (device, active) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        Ok(guard.default_subvolume().unwrap_or(active))
    }

    fn read_generation_state(&self, gen_name: &str) -> Result<Option<InstalledState>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let state_path = guard
            .path()
            .join(gen_name)
            .join("usr/lib/freeside/state.toml");
        if !state_path.exists() {
            return Ok(None);
        }
        load_toml(&state_path).map(Some)
    }

    fn list_generations(&self) -> Result<Vec<String>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let subs = guard.list_subvolumes()?;
        Ok(subs
            .into_iter()
            .filter(|s| s.starts_with("@rootfs_"))
            .collect())
    }

    fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String> {
        let pool = self.ensure_pool()?;
        pool.create_staging_snapshot(active_subvol)
    }

    fn commit_generation(&mut self, next_name: &str) -> Result<(), String> {
        let pool = self
            .active_pool
            .as_mut()
            .ok_or_else(|| "Btrfs pool not mounted during commit".to_string())?;
        pool.commit_staging(next_name)?;
        self.active_pool = None;
        Ok(())
    }

    fn cleanup_staging(&mut self) -> Result<Vec<String>, String> {
        let mut cleaned = Vec::new();
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        if guard.delete_subvolume_if_exists(STAGING_SUBVOL_NAME)? {
            cleaned.push(STAGING_SUBVOL_NAME.to_string());
        }
        Ok(cleaned)
    }

    fn delete_generation(&mut self, name: &str) -> Result<(), String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        guard.delete_subvolume_if_exists(name)?;
        Ok(())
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

pub fn validate_tree_hash(hash: &str) -> Result<(), StraylightError> {
    if !(8..=128).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StraylightError::InvalidInput(format!(
            "Invalid tree hash '{}': expected 8-128 hex characters",
            hash
        )));
    }
    Ok(())
}

fn entry_filename_for_gen(gen_name: &str) -> String {
    if gen_name == "@rootfs_gen0" {
        return "freeside-gen0.conf".to_string();
    }
    let suffix = gen_name
        .strip_prefix("@rootfs_")
        .unwrap_or(gen_name)
        .replace('_', "-");
    format!("freeside-{}.conf", suffix)
}

const DEFAULT_KERNEL_CMDLINE: &str = "root=gpt-auto rw console=tty0 console=ttyS0,115200n8 earlyprintk=serial,ttyS0,115200 fsck.mode=skip";

fn normalize_base_cmdline(raw: &str) -> String {
    raw.split_whitespace()
        .filter(|tok| !tok.starts_with("rootflags="))
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_base_cmdline(rootfs: &Path) -> String {
    let path = rootfs.join("usr/lib/kernel/cmdline");
    match fs::read_to_string(&path) {
        Ok(contents) => {
            let normalized = normalize_base_cmdline(&contents);
            if normalized.is_empty() {
                DEFAULT_KERNEL_CMDLINE.to_string()
            } else {
                normalized
            }
        }
        Err(_) => DEFAULT_KERNEL_CMDLINE.to_string(),
    }
}

fn format_loader_entry(gen_name: &str, uki_filename: &str, base_cmdline: &str) -> String {
    let (title, version) = if gen_name == "@rootfs_gen0" {
        ("Freeside OS (Generation 0)".to_string(), "0".to_string())
    } else if let Some(rest) = gen_name.strip_prefix("@rootfs_")
        && let Some((num, hash)) = rest.split_once('_')
    {
        (
            format!("Freeside OS (Generation {} - {})", num, hash),
            num.to_string(),
        )
    } else {
        (format!("Freeside OS ({})", gen_name), "0".to_string())
    };
    let normalized = normalize_base_cmdline(base_cmdline);
    let options = if normalized.is_empty() {
        format!("rootflags=subvol={}", gen_name)
    } else {
        format!("{} rootflags=subvol={}", normalized, gen_name)
    };
    format!(
        "title      {}\nversion    {}\nsort-key   freeside\nefi        /EFI/freeside/{}\noptions    {}\n",
        title, version, uki_filename, options
    )
}

fn find_uki_in_rootfs(rootfs: &Path) -> Option<PathBuf> {
    let kernel_dir = rootfs.join("usr/lib/kernel");
    let entries = fs::read_dir(&kernel_dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("uki-") && n.ends_with(".efi"))
        })
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}

fn gc_unreferenced_ukis(boot_uki_dir: &Path, boot_entries_dir: &Path) -> u64 {
    let mut referenced: HashSet<String> = HashSet::new();
    if let Ok(entries) = fs::read_dir(boot_entries_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&p) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("efi") {
                        let val = rest.trim();
                        if let Some(fname) = val.strip_prefix("/EFI/freeside/") {
                            referenced.insert(fname.trim().to_string());
                        }
                    }
                }
            }
        }
    }

    let mut freed = 0u64;
    if let Ok(ukis) = fs::read_dir(boot_uki_dir) {
        for entry in ukis.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("uki-") && name.ends_with(".efi") && !referenced.contains(name) {
                if let Ok(meta) = entry.metadata() {
                    freed += meta.len();
                }
                let _ = fs::remove_file(&p);
            }
        }
    }
    freed
}

fn stage_uki_atomic(src_uki: &Path, dest_uki: &Path) -> Result<(), StraylightError> {
    let meta = fs::metadata(src_uki).map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "Failed to stat UKI {}: {}",
            src_uki.display(),
            e
        ))
    })?;
    // Require UKI size + 16 MiB headroom on /boot
    check_disk_space(dest_uki, meta.len().saturating_add(16 * 1024 * 1024))?;

    let (tmp_path, mut out) =
        create_unique_temp_file(dest_uki).map_err(StraylightError::TransactionFailed)?;
    let copy_res = File::open(src_uki)
        .and_then(|mut src| io::copy(&mut src, &mut out))
        .and_then(|_| out.flush())
        .and_then(|_| out.sync_all());
    drop(out);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StraylightError::TransactionFailed(format!(
            "Failed to copy UKI {} -> {}: {}",
            src_uki.display(),
            dest_uki.display(),
            e
        )));
    }
    fs::rename(&tmp_path, dest_uki).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        StraylightError::TransactionFailed(format!(
            "Failed to rename UKI {} -> {}: {}",
            tmp_path.display(),
            dest_uki.display(),
            e
        ))
    })?;
    Ok(())
}

fn utc_timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}", secs)
}

fn clean_tmp_files_in_dir(dir: &Path) -> u64 {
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

fn check_disk_space(path: &Path, min_bytes: u64) -> Result<(), StraylightError> {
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

pub struct SyncEngine<B: SystemBackend> {
    pub paths: SyncPaths,
    pub backend: B,
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn new(paths: SyncPaths, backend: B) -> Self {
        Self { paths, backend }
    }

    fn resolve_repo(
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

    fn load_effective_installed_state(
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

    pub fn status(&self) -> Result<StatusResult, StraylightError> {
        let desired: DesiredConfig = load_toml_or_default(&self.paths.packages_toml)
            .map_err(StraylightError::TransactionFailed)?;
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

        let reboot_required = default_subvol != active_subvolume;
        let (pending_subvolume, pending_tree, pending_profile, installed) = if reboot_required {
            let staged_state = self
                .backend
                .read_generation_state(&default_subvol)
                .ok()
                .flatten();
            let p_tree = staged_state.as_ref().map(|s| s.tree.clone());
            let p_profile = staged_state.as_ref().map(|s| s.profile.clone());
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
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                load_toml::<ReposConfig>(&self.paths.repos_toml)
                    .ok()
                    .and_then(|r| r.default_repo().map(|d| d.branch.clone()))
            })
            .unwrap_or_else(|| "main".to_string());

        let mut drift_detected = installed.profile != desired.system.profile;
        if !installed.tree.is_empty() && pinned_tree.is_none() && installed.branch != desired_branch
        {
            drift_detected = true;
        }
        if let Some(pin) = &pinned_tree
            && &installed.tree != pin
        {
            drift_detected = true;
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
        for app in &desired.packages.apps {
            if !installed.packages.contains_key(app) {
                drift_detected = true;
                break;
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
                Some(inst) if inst.sha256 == entry.sha256 => {}
                _ => {
                    drift_detected = true;
                    break;
                }
            }
        }

        Ok(StatusResult {
            active_subvolume,
            active_tree: booted_state.tree,
            active_profile: booted_state.profile,
            desired_profile: desired.system.profile,
            pinned_tree,
            desired_apps: desired.packages.apps,
            drift_detected,
            pending_subvolume,
            pending_tree,
            pending_profile,
            reboot_required,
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

    pub fn prune(
        &mut self,
        keep: usize,
        recover_only: bool,
    ) -> Result<PruneResult, StraylightError> {
        let _lock = SyncLock::acquire(&self.paths.lock_file)?;
        let (mut removed_generations, mut freed_bytes) = self.recover_interrupted()?;

        if recover_only {
            return Ok(PruneResult {
                removed_generations,
                freed_bytes,
            });
        }

        let active = self
            .backend
            .active_subvolume()
            .map_err(StraylightError::TransactionFailed)?;
        let default_subvol = self
            .backend
            .default_subvolume()
            .unwrap_or_else(|_| active.clone());
        let mut gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        gens.sort_by_key(|g| parse_generation_number(g).unwrap_or(0));
        gens.reverse(); // newest first

        let mut kept = 0usize;
        for g in gens {
            if g == active || g == default_subvol {
                continue;
            }
            if kept < keep {
                kept += 1;
                continue;
            }
            self.backend
                .delete_generation(&g)
                .map_err(StraylightError::TransactionFailed)?;
            let entry_path = self.paths.boot_entries_dir.join(entry_filename_for_gen(&g));
            if entry_path.exists()
                && let Ok(m) = fs::metadata(&entry_path)
            {
                freed_bytes += m.len();
                let _ = fs::remove_file(&entry_path);
            }
            removed_generations.push(g);
        }

        freed_bytes += gc_unreferenced_ukis(&self.paths.boot_uki_dir, &self.paths.boot_entries_dir);
        freed_bytes += clean_tmp_files_in_dir(&self.paths.cache_dir);
        Ok(PruneResult {
            removed_generations,
            freed_bytes,
        })
    }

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

        on_progress(ProgressEvent {
            phase: "resolve".to_string(),
            message: "Reading desired and installed state".to_string(),
            current: None,
            total: None,
        });

        let mut desired: DesiredConfig =
            load_toml(&self.paths.packages_toml).map_err(StraylightError::TransactionFailed)?;
        if !dry_run && (!add_pkgs.is_empty() || !remove_pkgs.is_empty()) {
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
            write_toml_atomic(&self.paths.packages_toml, &desired)
                .map_err(StraylightError::TransactionFailed)?;
        } else if dry_run && (!add_pkgs.is_empty() || !remove_pkgs.is_empty()) {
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
            let head = client.fetch_head(&target_branch)?;
            validate_tree_hash(&head.latest_tree)?;
            let tsha = if head.tree_sha256.is_empty() {
                None
            } else {
                Some(head.tree_sha256)
            };
            (head.latest_tree, tsha, false)
        };

        // Fast-path Merkle root check: if branch (when unpinned), tree, and profile match and apps are present
        let apps_present = desired
            .packages
            .apps
            .iter()
            .all(|a| installed.packages.contains_key(a));
        let branch_matches = is_pinned || installed.branch == target_branch;
        if !installed.tree.is_empty()
            && branch_matches
            && installed.tree == target_tree_hash
            && installed.profile == desired.system.profile
            && apps_present
            && desired.packages.local.iter().all(|(k, v)| {
                installed
                    .packages
                    .get(k)
                    .is_some_and(|inst| inst.sha256 == v.sha256)
            })
        {
            let tree_manifest =
                client.fetch_tree(&target_tree_hash, expected_tree_sha256.as_deref())?;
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
                target_set.insert(app.clone());
            }
            for local_pkg in desired.packages.local.keys() {
                target_set.insert(local_pkg.clone());
            }
            let installed_set: BTreeSet<String> = installed.packages.keys().cloned().collect();
            if target_set == installed_set {
                return Ok(SyncResult {
                    changed: false,
                    generation: None,
                    tree: target_tree_hash,
                    installed: vec![],
                    removed: vec![],
                    updated: vec![],
                    uki_updated: false,
                    reboot_required: false,
                });
            }
        }

        let tree_manifest =
            client.fetch_tree(&target_tree_hash, expected_tree_sha256.as_deref())?;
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
            if !tree_manifest.packages.contains_key(app)
                && !desired.packages.local.contains_key(app)
            {
                return Err(StraylightError::InvalidInput(format!(
                    "Package '{}' requested in apps is not present in tree {}",
                    app, target_tree_hash
                )));
            }
            target_set.insert(app.clone());
        }
        for local_pkg in desired.packages.local.keys() {
            validate_pkg_name(local_pkg).map_err(StraylightError::InvalidInput)?;
            target_set.insert(local_pkg.clone());
        }

        let mut to_install: Vec<(String, RepoPackage)> = Vec::new();
        let mut to_update: Vec<(String, RepoPackage)> = Vec::new();
        let mut local_to_apply: Vec<(String, PathBuf, bool)> = Vec::new();
        let mut to_remove: Vec<String> = Vec::new();

        for pkg in &target_set {
            validate_pkg_name(pkg).map_err(StraylightError::InvalidInput)?;
            if let Some(local_entry) = desired.packages.local.get(pkg) {
                if local_entry.sha256.trim().is_empty() {
                    return Err(StraylightError::Integrity(format!(
                        "Local override '{}' is missing required sha256",
                        pkg
                    )));
                }
                let cache_canon = self.paths.cache_dir.canonicalize().map_err(|e| {
                    StraylightError::Integrity(format!(
                        "Local package cache {} unavailable: {}",
                        self.paths.cache_dir.display(),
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
                        self.paths.cache_dir.display()
                    )));
                }
                if crate::build::is_root() {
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
                let actual_sha =
                    compute_sha256_of_file(&local_canon).map_err(StraylightError::Integrity)?;
                if actual_sha != local_entry.sha256 {
                    return Err(StraylightError::Integrity(format!(
                        "Local override '{}' SHA-256 mismatch: expected {}, got {}",
                        pkg, local_entry.sha256, actual_sha
                    )));
                }
                match installed.packages.get(pkg) {
                    None => local_to_apply.push((pkg.clone(), local_canon, true)),
                    Some(inst) if inst.sha256 != local_entry.sha256 => {
                        local_to_apply.push((pkg.clone(), local_canon, false));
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
        for (name, _, is_new) in &local_to_apply {
            if *is_new {
                installed_names.push(name.clone());
            } else {
                updated_names.push(name.clone());
            }
        }

        if to_install.is_empty()
            && to_update.is_empty()
            && local_to_apply.is_empty()
            && to_remove.is_empty()
        {
            return Ok(SyncResult {
                changed: false,
                generation: None,
                tree: target_tree_hash,
                installed: vec![],
                removed: vec![],
                updated: vec![],
                uki_updated: false,
                reboot_required: false,
            });
        }

        if dry_run {
            return Ok(SyncResult {
                changed: true,
                generation: None,
                tree: target_tree_hash,
                installed: installed_names,
                removed: to_remove,
                updated: updated_names,
                uki_updated: false,
                reboot_required: true,
            });
        }

        // Preflight disk space check (at least 64 MiB free in cache)
        check_disk_space(&self.paths.cache_dir, 64 * 1024 * 1024)?;

        // Download & SHA256-verify all needed tarballs before touching Btrfs
        let mut fetch_list: Vec<(String, RepoPackage)> = Vec::new();
        fetch_list.extend(to_install.iter().cloned());
        fetch_list.extend(to_update.iter().cloned());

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
        for (pkg_name, local_path, _) in local_to_apply {
            cached_tarballs.insert(pkg_name, local_path);
        }

        let existing_gens = self
            .backend
            .list_generations()
            .map_err(StraylightError::TransactionFailed)?;
        let next_gen = next_generation_name(&existing_gens, &target_tree_hash);
        let target_entry_name = entry_filename_for_gen(&next_gen);

        // Write WAL: staging
        write_toml_atomic(
            &self.paths.sync_state_wal,
            &SyncStateWal {
                state: "staging".to_string(),
                prev_gen: base_subvol.clone(),
                target_gen: Some(next_gen.clone()),
                target_entry: Some(target_entry_name.clone()),
                staged_uki: None,
            },
        )
        .map_err(StraylightError::TransactionFailed)?;

        on_progress(ProgressEvent {
            phase: "snapshot".to_string(),
            message: format!("Snapshotting {} -> {}", base_subvol, STAGING_SUBVOL_NAME),
            current: None,
            total: None,
        });
        let staging_root = self
            .backend
            .stage_next_generation(&base_subvol)
            .map_err(StraylightError::TransactionFailed)?;

        let mut touched_paths: BTreeSet<String> = BTreeSet::new();

        // Apply removals first
        for pkg_name in &to_remove {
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
                let rep = remove_package(pkg_name, &staging_root)
                    .map_err(StraylightError::TransactionFailed)?;
                touched_paths.extend(rep.removed_paths);
            }
        }

        // Apply installs & updates
        let total_apply = cached_tarballs.len() as u64;
        for (idx, (pkg_name, tarball_path)) in cached_tarballs.iter().enumerate() {
            on_progress(ProgressEvent {
                phase: "apply".to_string(),
                message: format!("Applying {}", pkg_name),
                current: Some((idx + 1) as u64),
                total: Some(total_apply),
            });
            let rep = apply_package_tarball(tarball_path, &staging_root)
                .map_err(StraylightError::TransactionFailed)?;
            touched_paths.extend(rep.owned_files);
            touched_paths.extend(rep.retired_files);
        }

        // Run Phase A declarative triggers inside @rootfs.next before sealing ro=true
        let _ran_triggers = run_matching_triggers(&staging_root, &touched_paths)
            .map_err(StraylightError::TransactionFailed)?;

        // Build new state.toml inside staging generation
        let mut new_packages = BTreeMap::new();
        for pkg_name in &target_set {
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
            branch: target_branch,
            tree: target_tree_hash.clone(),
            profile: desired.system.profile.clone(),
            synced_at: utc_timestamp_now(),
            desired_apps: desired_apps_sorted,
            local_overrides: local_overrides_map,
            packages: new_packages,
        };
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
            let dest_uki = self.paths.boot_uki_dir.join(&fname_str);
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

        // WAL: committing -> flip default subvolume -> write Type #1 loader entry -> remove WAL
        write_toml_atomic(
            &self.paths.sync_state_wal,
            &SyncStateWal {
                state: "committing".to_string(),
                prev_gen: base_subvol,
                target_gen: Some(next_gen.clone()),
                target_entry: Some(target_entry_name.clone()),
                staged_uki: staged_uki_name,
            },
        )
        .map_err(StraylightError::TransactionFailed)?;

        let base_cmdline = read_base_cmdline(&staging_root);

        on_progress(ProgressEvent {
            phase: "commit".to_string(),
            message: format!("Activating generation {}", next_gen),
            current: None,
            total: None,
        });
        self.backend
            .commit_generation(&next_gen)
            .map_err(StraylightError::TransactionFailed)?;

        if let Some(uki_fname) = &active_uki_name {
            let entry_path = self.paths.boot_entries_dir.join(&target_entry_name);
            let entry_body = format_loader_entry(&next_gen, uki_fname, &base_cmdline);
            write_atomic_bytes(&entry_path, entry_body.as_bytes())
                .map_err(StraylightError::TransactionFailed)?;
        }
        let _ = fs::remove_file(&self.paths.sync_state_wal);

        Ok(SyncResult {
            changed: true,
            generation: Some(next_gen),
            tree: target_tree_hash,
            installed: installed_names,
            removed: to_remove,
            updated: updated_names,
            uki_updated,
            reboot_required: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::compute_merkle_tree_hash;
    use crate::schema::{DesiredPackages, RepoEntry, RepoTreeManifest, SystemConfig};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct MockBackend {
        pool_dir: PathBuf,
        active: String,
        default_subvol: String,
        generations: Vec<String>,
    }

    impl MockBackend {
        fn new(pool_dir: PathBuf, active: &str) -> Self {
            fs::create_dir_all(pool_dir.join(active)).unwrap();
            Self {
                pool_dir,
                active: active.to_string(),
                default_subvol: active.to_string(),
                generations: vec![active.to_string()],
            }
        }
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let to = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &to)?;
            } else if ty.is_symlink() {
                let target = fs::read_link(entry.path())?;
                std::os::unix::fs::symlink(target, to)?;
            } else {
                fs::copy(entry.path(), to)?;
            }
        }
        Ok(())
    }

    impl SystemBackend for MockBackend {
        fn active_subvolume(&self) -> Result<String, String> {
            Ok(self.active.clone())
        }

        fn default_subvolume(&self) -> Result<String, String> {
            Ok(self.default_subvol.clone())
        }

        fn read_generation_state(&self, gen_name: &str) -> Result<Option<InstalledState>, String> {
            let p = self
                .pool_dir
                .join(gen_name)
                .join("usr/lib/freeside/state.toml");
            if !p.exists() {
                return Ok(None);
            }
            load_toml(&p).map(Some)
        }

        fn list_generations(&self) -> Result<Vec<String>, String> {
            Ok(self.generations.clone())
        }

        fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String> {
            let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
            if next.exists() {
                fs::remove_dir_all(&next).unwrap();
            }
            copy_dir_recursive(&self.pool_dir.join(active_subvol), &next)
                .map_err(|e| format!("mock snapshot failed: {}", e))?;
            Ok(next)
        }

        fn commit_generation(&mut self, next_name: &str) -> Result<(), String> {
            let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
            let target = self.pool_dir.join(next_name);
            fs::rename(&next, &target).map_err(|e| format!("mock rename failed: {}", e))?;
            self.generations.push(next_name.to_string());
            self.default_subvol = next_name.to_string();
            Ok(())
        }

        fn cleanup_staging(&mut self) -> Result<Vec<String>, String> {
            let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
            if next.exists() {
                fs::remove_dir_all(&next).unwrap();
                return Ok(vec![STAGING_SUBVOL_NAME.to_string()]);
            }
            Ok(vec![])
        }

        fn delete_generation(&mut self, name: &str) -> Result<(), String> {
            self.generations.retain(|g| g != name);
            let p = self.pool_dir.join(name);
            if p.exists() {
                fs::remove_dir_all(p).unwrap();
            }
            Ok(())
        }
    }

    fn build_pkg_tarball_bytes(
        name: &str,
        version: &str,
        bin_rel: &str,
        content: &[u8],
    ) -> (Vec<u8>, String) {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let file_hash = format!("{:x}", Sha256::digest(content));
        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\ndescription = \"{}\"\ndependencies = []\n",
            name, version, name
        );
        let files_toml = format!(
            "[[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
            bin_rel,
            file_hash,
            content.len(),
            uid,
            gid
        );

        let mut buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut buf, Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let mut h = tar::Header::new_gnu();
            h.set_size(manifest.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, "meta/package.manifest", manifest.as_bytes())
                .unwrap();

            let mut h = tar::Header::new_gnu();
            h.set_size(files_toml.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, "meta/files.toml", files_toml.as_bytes())
                .unwrap();

            let mut h = tar::Header::new_gnu();
            h.set_size(content.len() as u64);
            h.set_mode(0o755);
            h.set_uid(uid as u64);
            h.set_gid(gid as u64);
            h.set_cksum();
            builder.append_data(&mut h, bin_rel, content).unwrap();
            builder.finish().unwrap();
        }
        let tarball_sha = format!("{:x}", Sha256::digest(&buf));
        (buf, tarball_sha)
    }

    fn spawn_mock_http(
        routes: HashMap<String, Vec<u8>>,
    ) -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();

        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut req_buf = [0u8; 4096];
                        let _ = stream.set_nonblocking(false);
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        if let Some(body) = routes.get(path) {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            let _ = stream.write_all(body);
                        } else {
                            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{}", addr), stop, handle)
    }

    #[test]
    fn test_sync_end_to_end_install_update_remove_uki_and_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");

        // Seed gen0 with 'freeside-installer' (to be removed) and 'corepkg' v1 (to be updated)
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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

        // Seed gen0 UKI in /usr/lib/kernel and initial entry on /boot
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

        // Write initial gen0 state.toml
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

        // Prepare remote repo (corepkg v2 + newpkg v1) with real Merkle tree hash
        let (core_v2_tb, core_v2_sha) =
            build_pkg_tarball_bytes("corepkg", "2.0.0", "usr/bin/corepkg", b"core-v2");
        let (new_tb, new_sha) =
            build_pkg_tarball_bytes("newpkg", "1.0.0", "usr/bin/newpkg", b"new-bin");

        let mut profiles_map = BTreeMap::new();
        profiles_map.insert(
            "dev".to_string(),
            crate::schema::ProfileDef {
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
                caidx: None,
                src_commit: None,
                recipe_sha256: None,
            },
        );
        pkgs_map.insert(
            "newpkg".to_string(),
            RepoPackage {
                version: "1.0.0".to_string(),
                tarball: Some(new_rel.clone()),
                sha256: new_sha.clone(),
                size: Some(new_tb.len() as u64),
                caidx: None,
                src_commit: None,
                recipe_sha256: None,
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

        // Add 'newpkg' to desired apps
        let apps = engine.add_packages(&["newpkg".to_string()]).unwrap();
        assert_eq!(apps, vec!["newpkg"]);

        // Status should show drift
        let st = engine.status().unwrap();
        assert!(st.drift_detected);

        let short_hash: String = tree_hash.chars().take(8).collect();
        let expected_gen = format!("@rootfs_1_{}", short_hash);
        let expected_entry = format!("freeside-1-{}.conf", short_hash);

        // Run Sync
        let mut phases = Vec::new();
        let res = engine.sync(false, |ev| phases.push(ev.phase)).unwrap();
        assert!(res.changed);
        assert_eq!(res.generation.as_deref(), Some(expected_gen.as_str()));
        assert_eq!(res.installed, vec!["newpkg"]);
        assert_eq!(res.updated, vec!["corepkg"]);
        assert_eq!(res.removed, vec!["freeside-installer"]);
        assert!(res.uki_updated);
        assert!(!paths.sync_state_wal.exists());

        // Verify new generation contents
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

        // Verify UKI staged to /boot/EFI/freeside/uki-7.1.3.efi and Type #1 entry written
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

        // Pre-reboot status() and sync() must read the staged default generation (no false drift!)
        let st_pre = engine.status().unwrap();
        assert!(!st_pre.drift_detected);
        let res2 = engine.sync(false, |_| {}).unwrap();
        assert!(!res2.changed);

        // Removing 'newpkg' from desired apps must immediately trigger drift_detected in status()
        engine.remove_packages(&["newpkg".to_string()]).unwrap();
        let st_removed = engine.status().unwrap();
        assert!(st_removed.drift_detected);

        // Simulate reboot into gen1 and prune gen0 (keep = 0)
        engine.backend.active = expected_gen;
        let prune_res = engine.prune(0, false).unwrap();
        assert_eq!(prune_res.removed_generations, vec!["@rootfs_gen0"]);
        assert!(!paths.boot_entries_dir.join("freeside-gen0.conf").exists());
        // uki-7.1.3.efi is still referenced by gen1 entry, so it must be retained
        assert!(paths.boot_uki_dir.join("uki-7.1.3.efi").exists());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_recover_interrupted_cleans_staging_and_orphan_uki() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join(STAGING_SUBVOL_NAME)).unwrap();

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: dir.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: dir.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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

    #[test]
    fn test_sync_dry_run_is_strictly_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        fs::create_dir_all(pool_dir.join(STAGING_SUBVOL_NAME)).unwrap();

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: dir.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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
            crate::schema::ProfileDef {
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
                caidx: None,
                src_commit: None,
                recipe_sha256: None,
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
        // Dry-run must NOT touch WAL or @rootfs.next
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
    fn test_sync_lock_enforces_0600_and_0700_dir() {
        use std::os::unix::fs::PermissionsExt;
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

    #[test]
    fn test_local_package_override_precedence_and_revert() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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
            crate::schema::ProfileDef {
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
                caidx: None,
                src_commit: None,
                recipe_sha256: None,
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
            crate::schema::LocalPackageEntry {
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

        // Removing corepkg clears [packages.local.corepkg] and reverts to upstream profile version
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
    fn test_read_base_cmdline_and_format_loader_entry_custom() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let cmdline_dir = dir.join("usr/lib/kernel");
        fs::create_dir_all(&cmdline_dir).unwrap();
        fs::write(
            cmdline_dir.join("cmdline"),
            "  root=gpt-auto   rw\n  rootflags=subvol=@rootfs_gen0   console=ttyS0,115200n8\tquiet \n",
        )
        .unwrap();

        let base = read_base_cmdline(&dir);
        assert_eq!(base, "root=gpt-auto rw console=ttyS0,115200n8 quiet");

        let entry = format_loader_entry("@rootfs_1_abcd1234", "uki-7.1.3.efi", &base);
        assert!(entry.contains(
            "options    root=gpt-auto rw console=ttyS0,115200n8 quiet rootflags=subvol=@rootfs_1_abcd1234\n"
        ));
        assert_eq!(entry.matches("rootflags=").count(), 1);

        let empty_entry = format_loader_entry("@rootfs_1_abcd1234", "uki-7.1.3.efi", "   \n");
        assert!(empty_entry.contains("options    rootflags=subvol=@rootfs_1_abcd1234\n"));
    }

    #[test]
    fn test_read_base_cmdline_missing_falls_back_to_default() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();

        let base = read_base_cmdline(&dir);
        assert_eq!(base, DEFAULT_KERNEL_CMDLINE);

        let entry = format_loader_entry("@rootfs_gen0", "uki-7.1.3.efi", &base);
        assert!(entry.contains(&format!(
            "options    {} rootflags=subvol=@rootfs_gen0\n",
            DEFAULT_KERNEL_CMDLINE
        )));
    }

    #[test]
    fn test_switch_branches_main_and_pr_without_rollback_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

        let (tb_main, sha_main) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"main-bin");
        let (tb_pr, sha_pr) =
            build_pkg_tarball_bytes("corepkg", "1.1.0-pr", "usr/bin/corepkg", b"pr-bin");

        let make_tree = |ver: &str, sha: &str, sz: usize| {
            let mut profiles_map = BTreeMap::new();
            profiles_map.insert(
                "core".to_string(),
                crate::schema::ProfileDef {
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
                    caidx: None,
                    src_commit: None,
                    recipe_sha256: None,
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

        // Sync to pr-142 first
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

        // Switch back to main without rollback error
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
        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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

        // Only community has a key; default's keys_dir is empty -> default rejects signed/unsigned manifest
        let kp = crate::repo_publish::generate_ed25519_keypair(&community_keys).unwrap();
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
    fn test_status_detects_branch_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_gen0/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/straylight/sync-state.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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
}
