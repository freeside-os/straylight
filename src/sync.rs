use crate::btrfs::{
    BtrfsPoolGuard, POOL_MOUNT_PATH, STAGING_SUBVOL_NAME, is_top_level_generation,
    next_generation_name, parse_generation_number, parse_root_mountinfo,
};
use crate::error::StraylightError;
use crate::install::{
    LedgerEntryType, apply_package_tarball, compute_sha256_of_file, create_unique_temp_file,
    ledger_entries_from_tarball, parse_pkg_files_ledger, remove_package, validate_pkg_name,
    verify_ledger_against_root, write_atomic_bytes,
};
use crate::repo::{
    RepoClient, RepoSecurityPolicy, compute_merkle_tree_hash, validate_branch_name,
};
use crate::schema::{
    DesiredConfig, InstalledPackage, InstalledState, PackageManifest, PinnedGenerations,
    RepoCheckState, RepoPackage, RepoTreeManifest, ReposConfig, SyncStateWal, load_toml,
    load_toml_or_default, write_toml_atomic,
};
use crate::triggers::run_matching_triggers;
use crate::varlink::{
    FileDrift, GenerationDiffResult, GenerationInfo, GenerationListResult, ListPackagesResult,
    ListedPackage, OrphanReport, PackageChange, PackageDrift, PendingChanges, PinResult,
    ProgressEvent, PruneResult, RepoStatusInfo, RestoreResult, RollbackResult, SearchPackageHit,
    SearchPackagesResult, ShowPackageResult, StatusResult, SyncResult,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
    pub repo_state_toml: PathBuf,
    pub pinned_gens_toml: PathBuf,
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

type ResolvedQueryTree = (Option<RepoTreeManifest>, Option<String>, Option<String>);

const TREE_CACHE_TTL_SECS: u64 = 900;
const STATUS_AUTO_REFRESH_TTL_SECS: u64 = 12 * 3600;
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

fn is_repo_status_stale(repo_state: &RepoCheckState, now_secs: u64) -> bool {
    match repo_state
        .last_checked_at
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(ts) => now_secs.saturating_sub(ts) > STATUS_AUTO_REFRESH_TTL_SECS,
        None => true,
    }
}

fn read_pkg_manifest_from_db(db_dir: &Path, pkg_name: &str) -> Option<PackageManifest> {
    let p = db_dir.join(format!("{}.manifest", pkg_name));
    if !p.is_file() {
        return None;
    }
    load_toml(&p).ok()
}

fn read_all_manifests_from_db(db_dir: &Path) -> BTreeMap<String, PackageManifest> {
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

fn read_pkg_files_from_root(root_dir: &Path, pkg_name: &str) -> Option<(Vec<String>, u64)> {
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

#[derive(Debug, Clone)]
pub struct PoolGenerationMeta {
    pub name: String,
    pub state: Option<InstalledState>,
    pub created_at: Option<u64>,
    pub total_bytes: Option<u64>,
    pub exclusive_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct PoolInspection {
    pub generations: Vec<PoolGenerationMeta>,
    pub has_staging: bool,
}

pub trait SystemBackend {
    fn active_subvolume(&self) -> Result<String, String>;
    fn default_subvolume(&self) -> Result<String, String> {
        self.active_subvolume()
    }
    fn read_generation_state(&self, _gen_name: &str) -> Result<Option<InstalledState>, String> {
        Ok(None)
    }
    fn read_generation_pkg_manifest(
        &self,
        _gen_name: &str,
        _pkg_name: &str,
    ) -> Result<Option<PackageManifest>, String> {
        Ok(None)
    }
    fn read_generation_all_manifests(
        &self,
        _gen_name: &str,
    ) -> Result<BTreeMap<String, PackageManifest>, String> {
        Ok(BTreeMap::new())
    }
    fn read_generation_pkg_files(
        &self,
        _gen_name: &str,
        _pkg_name: &str,
    ) -> Result<Option<(Vec<String>, u64)>, String> {
        Ok(None)
    }
    fn list_generations(&self) -> Result<Vec<String>, String>;
    fn inspect_pool(&self) -> Result<PoolInspection, String> {
        let mut generations = Vec::new();
        for name in self.list_generations()? {
            let state = self.read_generation_state(&name).ok().flatten();
            generations.push(PoolGenerationMeta {
                name,
                state,
                created_at: None,
                total_bytes: None,
                exclusive_bytes: None,
            });
        }
        Ok(PoolInspection {
            generations,
            has_staging: false,
        })
    }
    fn set_default_generation(&mut self, _name: &str) -> Result<(), String> {
        Err("set_default_generation is not supported by this backend".to_string())
    }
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

    fn read_generation_pkg_manifest(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<PackageManifest>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let db_dir = guard.path().join(gen_name).join("usr/lib/freeside/db");
        Ok(read_pkg_manifest_from_db(&db_dir, pkg_name))
    }

    fn read_generation_all_manifests(
        &self,
        gen_name: &str,
    ) -> Result<BTreeMap<String, PackageManifest>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let db_dir = guard.path().join(gen_name).join("usr/lib/freeside/db");
        Ok(read_all_manifests_from_db(&db_dir))
    }

    fn read_generation_pkg_files(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<(Vec<String>, u64)>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let gen_root = guard.path().join(gen_name);
        Ok(read_pkg_files_from_root(&gen_root, pkg_name))
    }

    fn list_generations(&self) -> Result<Vec<String>, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let subs = guard.list_subvolumes()?;
        Ok(subs
            .into_iter()
            .filter(|s| is_top_level_generation(s))
            .collect())
    }

    fn inspect_pool(&self) -> Result<PoolInspection, String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        let all_subvols = guard.list_subvolumes_with_ids()?;
        let has_staging = all_subvols
            .iter()
            .any(|(_, name)| name == STAGING_SUBVOL_NAME);
        let gen_subvols: Vec<(u64, String)> = all_subvols
            .into_iter()
            .filter(|(_, name)| is_top_level_generation(name))
            .collect();
        let sizes = guard.subvolume_sizes(&gen_subvols);
        let mut generations = Vec::with_capacity(gen_subvols.len());
        for (_, name) in gen_subvols {
            let subvol_path = guard.path().join(&name);
            let state_path = subvol_path.join("usr/lib/freeside/state.toml");
            let state = if state_path.exists() {
                load_toml(&state_path).ok()
            } else {
                None
            };
            let created_at = fs::metadata(&subvol_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let (total_bytes, exclusive_bytes) = match sizes.get(&name) {
                Some(&(t, e)) => (Some(t), Some(e)),
                None => (None, None),
            };
            generations.push(PoolGenerationMeta {
                name,
                state,
                created_at,
                total_bytes,
                exclusive_bytes,
            });
        }
        Ok(PoolInspection {
            generations,
            has_staging,
        })
    }

    fn set_default_generation(&mut self, name: &str) -> Result<(), String> {
        let (device, _) = Self::mount_info()?;
        let guard = BtrfsPoolGuard::mount(&device, &self.pool_mount_path)?;
        guard.set_default_subvolume(name)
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

fn count_tmp_files_in_dir(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".straylight_tmp"))
        .count() as u64
}

fn parse_boot_entry_fields(content: &str) -> (Option<String>, Option<String>) {
    let mut subvol = None;
    let mut uki = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("efi") {
            let val = rest.trim();
            if let Some(fname) = val.strip_prefix("/EFI/freeside/") {
                uki = Some(fname.trim().to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("options") {
            for tok in rest.split_whitespace() {
                if let Some(val) = tok.strip_prefix("rootflags=") {
                    for opt in val.split(',') {
                        if let Some(sv) = opt.strip_prefix("subvol=") {
                            let clean = sv.trim().trim_start_matches('/');
                            if !clean.is_empty() {
                                subvol = Some(clean.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    (subvol, uki)
}

/// Map `subvol_name -> (entry_filename, uki_filename)` for freeside loader entries.
fn scan_boot_entries(boot_entries_dir: &Path) -> BTreeMap<String, (String, Option<String>)> {
    let mut map = BTreeMap::new();
    let Ok(entries) = fs::read_dir(boot_entries_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("conf") {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Ok(content) = fs::read_to_string(&p) {
            let (subvol, uki) = parse_boot_entry_fields(&content);
            if let Some(sv) = subvol {
                map.insert(sv, (fname.to_string(), uki));
            }
        }
    }
    map
}

fn find_unreferenced_ukis(
    boot_uki_dir: &Path,
    referenced_ukis: &HashSet<String>,
) -> Vec<(String, u64)> {
    let mut unref = Vec::new();
    let Ok(ukis) = fs::read_dir(boot_uki_dir) else {
        return unref;
    };
    for entry in ukis.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("uki-") && name.ends_with(".efi") && !referenced_ukis.contains(name) {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            unref.push((name.to_string(), sz));
        }
    }
    unref.sort();
    unref
}

pub fn parse_duration_secs(raw: &str) -> Result<u64, StraylightError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Duration cannot be empty (expected e.g. 14d, 4w, 24h)".to_string(),
        ));
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_str, unit) = s.split_at(split);
    let value = num_str.parse::<u64>().map_err(|_| {
        StraylightError::InvalidInput(format!(
            "Invalid duration '{}': expected number with s/m/h/d/w suffix",
            s
        ))
    })?;
    if value == 0 {
        return Err(StraylightError::InvalidInput(format!(
            "Duration '{}' must be greater than zero",
            s
        )));
    }
    let multiplier = match unit {
        "" | "d" => 86_400u64,
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "w" => 7 * 86_400,
        other => {
            return Err(StraylightError::InvalidInput(format!(
                "Invalid duration unit '{}' in '{}' (expected s, m, h, d, or w)",
                other, s
            )));
        }
    };
    value.checked_mul(multiplier).ok_or_else(|| {
        StraylightError::InvalidInput(format!("Duration '{}' overflows u64 seconds", s))
    })
}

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

fn gc_unreferenced_ukis_detailed(
    boot_uki_dir: &Path,
    boot_entries_dir: &Path,
) -> (Vec<String>, u64) {
    let mut referenced: HashSet<String> = HashSet::new();
    if let Ok(entries) = fs::read_dir(boot_entries_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("conf") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&p) {
                let (_, uki) = parse_boot_entry_fields(&content);
                if let Some(fname) = uki {
                    referenced.insert(fname);
                }
            }
        }
    }

    let mut removed = Vec::new();
    let mut freed = 0u64;
    for (name, sz) in find_unreferenced_ukis(boot_uki_dir, &referenced) {
        if fs::remove_file(boot_uki_dir.join(&name)).is_ok() {
            freed += sz;
            removed.push(name);
        }
    }
    (removed, freed)
}

fn gc_unreferenced_ukis(boot_uki_dir: &Path, boot_entries_dir: &Path) -> u64 {
    gc_unreferenced_ukis_detailed(boot_uki_dir, boot_entries_dir).1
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

fn is_tarball_cached(cache_dir: &Path, repo_pkg: &RepoPackage) -> bool {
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

fn non_empty_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

pub struct SyncEngine<B: SystemBackend> {
    pub paths: SyncPaths,
    pub backend: B,
}

impl<B: SystemBackend> SyncEngine<B> {
    pub fn new(paths: SyncPaths, backend: B) -> Self {
        Self { paths, backend }
    }

    fn record_repo_check_success(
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

    fn record_repo_check_error(&self, repo_url: &str, branch: &str, err: &StraylightError) {
        let mut st: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        st.last_repo_url = Some(repo_url.to_string());
        st.last_branch = Some(branch.to_string());
        st.last_error = Some(err.message().to_string());
        st.last_error_at = Some(utc_timestamp_now());
        let _ = write_toml_atomic(&self.paths.repo_state_toml, &st);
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

    fn list_prunable_cache_trees(&self, gens: &[PoolGenerationMeta]) -> Vec<(PathBuf, u64)> {
        let trees_dir = self.paths.trees_cache_dir();
        let Ok(entries) = fs::read_dir(&trees_dir) else {
            return Vec::new();
        };
        let mut protected_hashes: HashSet<String> = HashSet::new();
        for g in gens {
            if let Some(st) = &g.state
                && !st.tree.is_empty()
            {
                protected_hashes.insert(st.tree.clone());
            }
        }
        let repo_state: RepoCheckState =
            load_toml_or_default(&self.paths.repo_state_toml).unwrap_or_default();
        if let Some(remote_tree) = repo_state.last_remote_tree
            && !remote_tree.is_empty()
        {
            protected_hashes.insert(remote_tree);
        }

        let mut prunable = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(hash) = fname.strip_suffix(".toml")
                && !protected_hashes.contains(hash)
                && let Ok(meta) = entry.metadata()
            {
                prunable.push((p, meta.len()));
            }
        }
        prunable.sort_by(|a, b| a.0.cmp(&b.0));
        prunable
    }

    fn load_cached_tree(&self, tree_hash: &str) -> Option<RepoTreeManifest> {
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

    fn save_cached_tree(&self, tree_hash: &str, manifest: &RepoTreeManifest) {
        if validate_tree_hash(tree_hash).is_err() {
            return;
        }
        let path = self
            .paths
            .trees_cache_dir()
            .join(format!("{}.toml", tree_hash));
        let _ = write_toml_atomic(&path, manifest);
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
                            Some(format!("Using cached tree (repo unreachable: {})", e.message())),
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
                        Some(format!("Using cached tree (repo unreachable: {})", e.message())),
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
                        Some(format!("Using cached tree (repo unreachable: {})", e.message())),
                    ));
                }
                Err(e)
            }
        }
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
                name: meta.name,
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
        let from_name = resolve_generation_selector(&gens, from_sel)?;
        let to_name = match to_sel {
            Some(sel) => resolve_generation_selector(&gens, sel)?,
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
                let gen_name = resolve_generation_selector(&gens, sel)?;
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
            let pending_add =
                desired.packages.apps.iter().any(|a| a == name) && inst.is_none();
            let pending_remove = inst.is_some()
                && installed.desired_apps.iter().any(|a| a == name)
                && !desired.packages.apps.iter().any(|a| a == name)
                && !desired.packages.local.contains_key(name);
            let update_available = inst
                .is_some_and(|i| !is_local && i.sha256 != rpkg.sha256);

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
            (t_opt, b_opt.or_else(|| non_empty_opt(&installed.branch)), warn)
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
            let is_rebuilt = repo_pkg
                .is_some_and(|rp| is_upgradable && rp.version == inst.version);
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
        let name = resolve_generation_selector(&gens, selector)?;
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

        let target = match selector {
            Some(sel) => resolve_generation_selector(&gens, sel)?,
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
        let all_names: Vec<String> = pool.generations.iter().map(|g| g.name.clone()).collect();
        let excl_map: HashMap<String, u64> = pool
            .generations
            .iter()
            .filter_map(|g| g.exclusive_bytes.map(|b| (g.name.clone(), b)))
            .collect();

        let mut targets = BTreeSet::new();
        for sel in selectors {
            let name = resolve_generation_selector(&all_names, sel)?;
            if name == active {
                return Err(StraylightError::InvalidInput(format!(
                    "Cannot remove currently running generation '{}'",
                    name
                )));
            }
            if name == default_subvol {
                return Err(StraylightError::InvalidInput(format!(
                    "Cannot remove default/pending boot generation '{}'",
                    name
                )));
            }
            if pinned.contains(&name) {
                return Err(StraylightError::InvalidInput(format!(
                    "Generation '{}' is pinned; run 'straylight gen unpin {}' first",
                    name, name
                )));
            }
            targets.insert(name);
        }

        let boot_entries = scan_boot_entries(&self.paths.boot_entries_dir);
        let mut removed_generations: Vec<String> = targets.iter().cloned().collect();
        removed_generations.sort_by_key(|g| parse_generation_number(g).unwrap_or(0));
        let generations_freed_bytes: u64 = removed_generations
            .iter()
            .filter_map(|g| excl_map.get(g).copied())
            .sum();

        let mut removed_boot_entries = Vec::new();
        let mut boot_freed_bytes = 0u64;
        let mut remaining_ukis = HashSet::new();
        for (sv, (_fname, uki)) in &boot_entries {
            if !targets.contains(sv)
                && let Some(u) = uki
            {
                remaining_ukis.insert(u.clone());
            }
        }
        let unref_ukis = find_unreferenced_ukis(&self.paths.boot_uki_dir, &remaining_ukis);

        for g in &removed_generations {
            let entry_fname = boot_entries
                .get(g)
                .map(|(f, _)| f.clone())
                .unwrap_or_else(|| entry_filename_for_gen(g));
            let entry_path = self.paths.boot_entries_dir.join(&entry_fname);
            if entry_path.exists() {
                let sz = fs::metadata(&entry_path).map(|m| m.len()).unwrap_or(0);
                boot_freed_bytes += sz;
                removed_boot_entries.push(entry_fname);
                if !dry_run {
                    let _ = fs::remove_file(&entry_path);
                }
            }
            if !dry_run {
                self.backend
                    .delete_generation(g)
                    .map_err(StraylightError::TransactionFailed)?;
            }
        }

        let mut removed_ukis = Vec::new();
        if dry_run {
            for (name, sz) in unref_ukis {
                boot_freed_bytes += sz;
                removed_ukis.push(name);
            }
        } else {
            let (ukis, uki_bytes) = gc_unreferenced_ukis_detailed(
                &self.paths.boot_uki_dir,
                &self.paths.boot_entries_dir,
            );
            removed_ukis = ukis;
            boot_freed_bytes += uki_bytes;
        }

        let freed_bytes = generations_freed_bytes.saturating_add(boot_freed_bytes);
        Ok(PruneResult {
            removed_generations,
            freed_bytes,
            dry_run,
            generations_freed_bytes,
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
        self.prune_with_options(keep, recover_only, false, None, false)
    }

    pub fn prune_with_options(
        &mut self,
        keep: usize,
        recover_only: bool,
        dry_run: bool,
        older_than_secs: Option<u64>,
        clean_cache: bool,
    ) -> Result<PruneResult, StraylightError> {
        let _lock = if !dry_run {
            Some(SyncLock::acquire(&self.paths.lock_file)?)
        } else {
            None
        };

        let mut removed_generations = Vec::new();
        let mut removed_boot_entries = Vec::new();
        let mut removed_ukis = Vec::new();
        let mut generations_freed_bytes = 0u64;
        let mut boot_freed_bytes = 0u64;
        let mut cache_freed_bytes = 0u64;
        let mut removed_cache_files = 0u64;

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

        if dry_run {
            let gen_set: HashSet<String> =
                pool.generations.iter().map(|g| g.name.clone()).collect();
            let orphans = self.detect_orphans(&gen_set, pool.has_staging);
            if orphans.staging_subvolume {
                removed_generations.push(STAGING_SUBVOL_NAME.to_string());
            }
            for fname in &orphans.orphan_boot_entries {
                let p = self.paths.boot_entries_dir.join(fname);
                boot_freed_bytes += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                removed_boot_entries.push(fname.clone());
            }
            let mut to_remove = HashSet::new();
            if !recover_only {
                let mut metas = pool.generations.clone();
                metas.sort_by_key(|m| parse_generation_number(&m.name).unwrap_or(0));
                metas.reverse();
                let mut kept = 0usize;
                for m in metas {
                    if m.name == active || m.name == default_subvol || pinned.contains(&m.name) {
                        continue;
                    }
                    if kept < keep {
                        kept += 1;
                        continue;
                    }
                    if let Some(min_age) = older_than_secs {
                        let gen_ts = m
                            .state
                            .as_ref()
                            .and_then(|s| s.synced_at.parse::<u64>().ok())
                            .filter(|&t| t > 0)
                            .or(m.created_at);
                        if let Some(ts) = gen_ts
                            && now_secs.saturating_sub(ts) < min_age
                        {
                            continue;
                        }
                    }
                    if let Some(excl) = m.exclusive_bytes {
                        generations_freed_bytes = generations_freed_bytes.saturating_add(excl);
                    }
                    to_remove.insert(m.name.clone());
                    removed_generations.push(m.name);
                }
            }
            let boot_entries = scan_boot_entries(&self.paths.boot_entries_dir);
            let mut remaining_ukis = HashSet::new();
            for (sv, (fname, uki)) in &boot_entries {
                if to_remove.contains(sv) {
                    let p = self.paths.boot_entries_dir.join(fname);
                    boot_freed_bytes += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    removed_boot_entries.push(fname.clone());
                } else if gen_set.contains(sv)
                    && let Some(u) = uki
                {
                    remaining_ukis.insert(u.clone());
                }
            }
            for (name, sz) in find_unreferenced_ukis(&self.paths.boot_uki_dir, &remaining_ukis) {
                boot_freed_bytes += sz;
                removed_ukis.push(name);
            }
            if clean_cache {
                for (_, sz) in self.list_prunable_cache_tarballs() {
                    cache_freed_bytes += sz;
                    removed_cache_files += 1;
                }
                let remaining_gens: Vec<PoolGenerationMeta> = pool
                    .generations
                    .iter()
                    .filter(|g| !to_remove.contains(&g.name))
                    .cloned()
                    .collect();
                for (_, sz) in self.list_prunable_cache_trees(&remaining_gens) {
                    cache_freed_bytes += sz;
                    removed_cache_files += 1;
                }
            }
            let freed_bytes = generations_freed_bytes + boot_freed_bytes + cache_freed_bytes;
            return Ok(PruneResult {
                removed_generations,
                freed_bytes,
                dry_run: true,
                generations_freed_bytes,
                boot_freed_bytes,
                cache_freed_bytes,
                removed_boot_entries,
                removed_ukis,
                removed_cache_files,
            });
        }

        let (rec_cleaned, rec_freed) = self.recover_interrupted()?;
        removed_generations.extend(rec_cleaned);
        boot_freed_bytes += rec_freed;

        if !recover_only {
            let mut metas = pool.generations;
            metas.sort_by_key(|m| parse_generation_number(&m.name).unwrap_or(0));
            metas.reverse(); // newest first

            let mut kept = 0usize;
            for m in metas {
                if m.name == active || m.name == default_subvol || pinned.contains(&m.name) {
                    continue;
                }
                if kept < keep {
                    kept += 1;
                    continue;
                }
                if let Some(min_age) = older_than_secs {
                    let gen_ts = m
                        .state
                        .as_ref()
                        .and_then(|s| s.synced_at.parse::<u64>().ok())
                        .filter(|&t| t > 0)
                        .or(m.created_at);
                    if let Some(ts) = gen_ts
                        && now_secs.saturating_sub(ts) < min_age
                    {
                        continue;
                    }
                }
                self.backend
                    .delete_generation(&m.name)
                    .map_err(StraylightError::TransactionFailed)?;
                if let Some(excl) = m.exclusive_bytes {
                    generations_freed_bytes = generations_freed_bytes.saturating_add(excl);
                }
                let entry_fname = entry_filename_for_gen(&m.name);
                let entry_path = self.paths.boot_entries_dir.join(&entry_fname);
                if entry_path.exists()
                    && let Ok(em) = fs::metadata(&entry_path)
                {
                    boot_freed_bytes += em.len();
                    let _ = fs::remove_file(&entry_path);
                    removed_boot_entries.push(entry_fname);
                }
                removed_generations.push(m.name);
            }
        }

        // Clean orphan boot entries pointing to deleted subvolumes
        let live_gens: HashSet<String> = self
            .backend
            .list_generations()
            .unwrap_or_default()
            .into_iter()
            .collect();
        for (sv, (fname, _)) in scan_boot_entries(&self.paths.boot_entries_dir) {
            if !live_gens.contains(&sv) {
                let p = self.paths.boot_entries_dir.join(&fname);
                if let Ok(m) = fs::metadata(&p) {
                    boot_freed_bytes += m.len();
                }
                if fs::remove_file(&p).is_ok() {
                    removed_boot_entries.push(fname);
                }
            }
        }

        let (gc_ukis, uki_bytes) =
            gc_unreferenced_ukis_detailed(&self.paths.boot_uki_dir, &self.paths.boot_entries_dir);
        removed_ukis.extend(gc_ukis);
        boot_freed_bytes += uki_bytes;
        cache_freed_bytes += clean_tmp_files_in_dir(&self.paths.cache_dir);

        if clean_cache {
            for (path, sz) in self.list_prunable_cache_tarballs() {
                if fs::remove_file(&path).is_ok() {
                    cache_freed_bytes += sz;
                    removed_cache_files += 1;
                }
            }
            let remaining_pool = self
                .backend
                .inspect_pool()
                .map(|p| p.generations)
                .unwrap_or_default();
            for (path, sz) in self.list_prunable_cache_trees(&remaining_pool) {
                if fs::remove_file(&path).is_ok() {
                    cache_freed_bytes += sz;
                    removed_cache_files += 1;
                }
            }
        }

        let freed_bytes = generations_freed_bytes + boot_freed_bytes + cache_freed_bytes;
        Ok(PruneResult {
            removed_generations,
            freed_bytes,
            dry_run: false,
            generations_freed_bytes,
            boot_freed_bytes,
            cache_freed_bytes,
            removed_boot_entries,
            removed_ukis,
            removed_cache_files,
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

        let previous_tree = non_empty_opt(&installed.tree);
        let previous_profile = non_empty_opt(&installed.profile);
        let previous_branch = non_empty_opt(&installed.branch);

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
                match client.fetch_tree(&target_tree_hash, expected_tree_sha256.as_deref()) {
                    Ok(m) => {
                        self.save_cached_tree(&target_tree_hash, &m);
                        if is_pinned {
                            self.record_repo_check_success(
                                &repo_url,
                                &target_branch,
                                None,
                                None,
                            );
                        }
                        m
                    }
                    Err(e) => {
                        self.record_repo_check_error(&repo_url, &target_branch, &e);
                        return Err(e);
                    }
                };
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
                    branch: Some(target_branch),
                    profile: Some(desired.system.profile),
                    previous_tree,
                    previous_profile,
                    previous_branch,
                    installed_details: vec![],
                    updated_details: vec![],
                    removed_details: vec![],
                    download_bytes: 0,
                    download_packages: 0,
                    cached_packages: 0,
                });
            }
        }

        let tree_manifest =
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
            };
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
        let mut installed_details: Vec<PackageChange> = Vec::new();
        let mut updated_details: Vec<PackageChange> = Vec::new();
        let mut removed_details: Vec<PackageChange> = Vec::new();
        let mut download_bytes: u64 = 0;
        let mut download_packages: u64 = 0;
        let mut cached_packages: u64 = 0;

        for (name, repo_pkg) in &to_install {
            let cached = is_tarball_cached(&self.paths.cache_dir, repo_pkg);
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
            let cached = is_tarball_cached(&self.paths.cache_dir, repo_pkg);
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
        for (name, local_path, is_new) in &local_to_apply {
            let entry = &desired.packages.local[name];
            let size = fs::metadata(local_path).ok().map(|m| m.len());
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
                branch: Some(target_branch),
                profile: Some(desired.system.profile),
                previous_tree,
                previous_profile,
                previous_branch,
                installed_details: vec![],
                updated_details: vec![],
                removed_details: vec![],
                download_bytes: 0,
                download_packages: 0,
                cached_packages: 0,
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
                branch: Some(target_branch),
                profile: Some(desired.system.profile),
                previous_tree,
                previous_profile,
                previous_branch,
                installed_details,
                updated_details,
                removed_details,
                download_bytes,
                download_packages,
                cached_packages,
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
            branch: target_branch.clone(),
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
            branch: Some(target_branch),
            profile: Some(desired.system.profile),
            previous_tree,
            previous_profile,
            previous_branch,
            installed_details,
            updated_details,
            removed_details,
            download_bytes,
            download_packages,
            cached_packages,
        })
    }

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
        for path in fallback_paths {
            if compute_sha256_of_file(&path).is_ok_and(|s| s == expected_sha256) {
                return Some(path);
            }
        }
        None
    }

    pub fn restore<F: FnMut(ProgressEvent)>(
        &mut self,
        check: bool,
        mut on_progress: F,
    ) -> Result<RestoreResult, StraylightError> {
        let active_subvol = self
            .backend
            .active_subvolume()
            .unwrap_or_else(|_| "unknown".to_string());
        let active_root = self.paths.root_dir();

        on_progress(ProgressEvent {
            phase: "resolve".to_string(),
            message: "Reading installed and desired state".to_string(),
            current: None,
            total: None,
        });

        let installed: InstalledState = load_toml_or_default(&self.paths.state_toml)
            .map_err(StraylightError::TransactionFailed)?;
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
            && let Some(cached) = load_toml::<RestoreCheckCache>(&cache_path).ok()
            && is_restore_check_cache_fresh(
                &cached,
                &installed.tree,
                &active_subvol,
                checked_packages,
                now_secs,
            )
        {
            on_progress(ProgressEvent {
                phase: "check".to_string(),
                message: format!("Using cached integrity check from {}", cached.checked_at_utc),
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
                generation: active_subvol.clone(),
                checked_at: now_secs,
                checked_at_utc: utc_timestamp_now(),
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
                        pkg_name, local_entry.path, e
                    ))
                })?;
                if !local_canon.starts_with(&cache_canon) {
                    return Err(StraylightError::Integrity(format!(
                        "Local override '{}' path '{}' escapes cache directory {}",
                        pkg_name,
                        local_entry.path,
                        self.paths.cache_dir.display()
                    )));
                }
                let actual_sha =
                    compute_sha256_of_file(&local_canon).map_err(StraylightError::Integrity)?;
                if actual_sha != local_entry.sha256 {
                    return Err(StraylightError::Integrity(format!(
                        "Local override '{}' SHA-256 mismatch: expected {}, got {}",
                        pkg_name, local_entry.sha256, actual_sha
                    )));
                }
                repair_tarballs.insert(pkg_name.clone(), local_canon);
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
                let verified =
                    client.download_verified(tarball_rel, &dest, &repo_pkg.sha256, repo_pkg.size)?;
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

        write_toml_atomic(
            &self.paths.sync_state_wal,
            &SyncStateWal {
                state: "staging".to_string(),
                prev_gen: active_subvol.clone(),
                target_gen: Some(next_gen.clone()),
                target_entry: Some(target_entry_name.clone()),
                staged_uki: None,
            },
        )
        .map_err(StraylightError::TransactionFailed)?;

        on_progress(ProgressEvent {
            phase: "snapshot".to_string(),
            message: format!("Snapshotting {} -> {}", active_subvol, STAGING_SUBVOL_NAME),
            current: None,
            total: None,
        });
        let staging_root = self
            .backend
            .stage_next_generation(&active_subvol)
            .map_err(StraylightError::TransactionFailed)?;

        let mut touched_paths: BTreeSet<String> = BTreeSet::new();
        let mut restored: Vec<String> = Vec::new();
        let total_apply = repair_tarballs.len() as u64;
        for (idx, (pkg_name, tarball_path)) in repair_tarballs.iter().enumerate() {
            on_progress(ProgressEvent {
                phase: "apply".to_string(),
                message: format!("Restoring {}", pkg_name),
                current: Some((idx + 1) as u64),
                total: Some(total_apply),
            });
            let rep = apply_package_tarball(tarball_path, &staging_root)
                .map_err(StraylightError::TransactionFailed)?;
            touched_paths.extend(rep.owned_files);
            touched_paths.extend(rep.retired_files);
            restored.push(pkg_name.clone());
        }

        let _ran_triggers = run_matching_triggers(&staging_root, &touched_paths)
            .map_err(StraylightError::TransactionFailed)?;

        let mut new_state = installed.clone();
        new_state.synced_at = utc_timestamp_now();
        let staging_state_path = staging_root.join("usr/lib/freeside/state.toml");
        write_toml_atomic(&staging_state_path, &new_state)
            .map_err(StraylightError::TransactionFailed)?;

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
                staged_uki_name = Some(fname_str.clone());
            }
            active_uki_name = Some(fname_str);
        }

        write_toml_atomic(
            &self.paths.sync_state_wal,
            &SyncStateWal {
                state: "committing".to_string(),
                prev_gen: active_subvol,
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

    fn dir_size_recursive(path: &Path) -> u64 {
        let mut total = 0u64;
        let Ok(entries) = fs::read_dir(path) else {
            return 0;
        };
        for entry in entries.flatten() {
            let Ok(ty) = entry.file_type() else {
                continue;
            };
            if ty.is_dir() {
                total += dir_size_recursive(&entry.path());
            } else if let Ok(m) = entry.metadata() {
                total += m.len();
            }
        }
        total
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

        fn read_generation_pkg_manifest(
            &self,
            gen_name: &str,
            pkg_name: &str,
        ) -> Result<Option<PackageManifest>, String> {
            let db_dir = self.pool_dir.join(gen_name).join("usr/lib/freeside/db");
            Ok(read_pkg_manifest_from_db(&db_dir, pkg_name))
        }

        fn read_generation_all_manifests(
            &self,
            gen_name: &str,
        ) -> Result<BTreeMap<String, PackageManifest>, String> {
            let db_dir = self.pool_dir.join(gen_name).join("usr/lib/freeside/db");
            Ok(read_all_manifests_from_db(&db_dir))
        }

        fn read_generation_pkg_files(
            &self,
            gen_name: &str,
            pkg_name: &str,
        ) -> Result<Option<(Vec<String>, u64)>, String> {
            let gen_root = self.pool_dir.join(gen_name);
            Ok(read_pkg_files_from_root(&gen_root, pkg_name))
        }

        fn list_generations(&self) -> Result<Vec<String>, String> {
            Ok(self.generations.clone())
        }

        fn inspect_pool(&self) -> Result<PoolInspection, String> {
            let has_staging = self.pool_dir.join(STAGING_SUBVOL_NAME).exists();
            let mut generations = Vec::new();
            for name in &self.generations {
                let p = self.pool_dir.join(name);
                let sz = dir_size_recursive(&p);
                let created_at = fs::metadata(&p)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                let state = self.read_generation_state(name).ok().flatten();
                generations.push(PoolGenerationMeta {
                    name: name.clone(),
                    state,
                    created_at,
                    total_bytes: Some(sz),
                    exclusive_bytes: Some(sz),
                });
            }
            Ok(PoolInspection {
                generations,
                has_staging,
            })
        }

        fn set_default_generation(&mut self, name: &str) -> Result<(), String> {
            if !self.generations.iter().any(|g| g == name) {
                return Err(format!("Generation '{}' not found", name));
            }
            self.default_subvol = name.to_string();
            Ok(())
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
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

    #[test]
    fn test_status_reports_pending_changes_and_repo_state() {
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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
    fn test_sync_records_repo_state_and_dry_run_details() {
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

        let (tb_core, sha_core) =
            build_pkg_tarball_bytes("corepkg", "1.0.0", "usr/bin/corepkg", b"core");
        let (tb_kitty, sha_kitty) =
            build_pkg_tarball_bytes("kitty", "0.38.0", "usr/bin/kitty", b"kitty");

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
        // Dry-run records repo observation metadata and populates details without creating a generation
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

        // Real sync writes repo_state_toml
        let res = engine.sync(false, |_| {}).unwrap();
        assert!(res.changed);
        let rs: RepoCheckState = load_toml(&paths.repo_state_toml).unwrap();
        assert!(rs.last_checked_at.is_some());
        assert_eq!(rs.last_remote_tree.as_deref(), Some(tree_hash.as_str()));
        assert!(rs.last_error.is_none());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        // Next sync against stopped server records error while preserving last_checked_at
        let err = engine.sync(false, |_| {}).unwrap_err();
        assert!(matches!(err, StraylightError::Network(_)));
        let rs_after: RepoCheckState = load_toml(&paths.repo_state_toml).unwrap();
        assert_eq!(rs_after.last_checked_at, rs.last_checked_at);
        assert!(rs_after.last_error.is_some());
    }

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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: pool_dir.join("@rootfs_2_cafebabe/usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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

        // Boot entries + UKIs + orphan boot entry + unreferenced UKI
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

        // Cache: one protected local tarball + one prunable tarball
        let local_tb = paths.cache_dir.join("localpkg-1.0.tar.gz");
        let stale_tb = paths.cache_dir.join("oldpkg-1.0.tar.gz");
        fs::write(&local_tb, vec![0u8; 400]).unwrap();
        fs::write(&stale_tb, vec![0u8; 600]).unwrap();
        let mut local_map = BTreeMap::new();
        local_map.insert(
            "localpkg".to_string(),
            crate::schema::LocalPackageEntry {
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

        // 1. list_generations detects sizes, cache stats, and orphans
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

        // 2. diff_generations compares gen0 -> running
        let diff = engine.diff_generations("0", None).unwrap();
        assert_eq!(diff.from, "@rootfs_gen0");
        assert_eq!(diff.to, "@rootfs_2_cafebabe");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].name, "kitty");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].name, "nano");

        // 3. Pin gen0 so remove/prune refuse to delete it
        engine.set_generation_pinned("0", true).unwrap();
        assert!(
            engine
                .remove_generations(&["0".to_string()], false)
                .is_err()
        );
        assert!(
            engine
                .remove_generations(&["2".to_string()], false)
                .is_err()
        );

        // Dry-run prune with keep=0, older-than=14d, clean_cache=true protects gen0 (pinned) & gen2 (running)
        let dry = engine
            .prune_with_options(0, false, true, Some(14 * 86_400), true)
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
        ); // only 1h old
        assert_eq!(dry.removed_cache_files, 1);
        assert_eq!(dry.cache_freed_bytes, 600);
        assert!(stale_tb.exists());

        // Real prune cleans staging, orphan boot entry, orphan UKI, and stale tarball (preserving local_tb)
        let pruned = engine
            .prune_with_options(0, false, false, Some(14 * 86_400), true)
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

        // 4. Unpin gen0 and explicitly remove it (dry-run then real) + GC uki-7.1.2.efi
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

        // 5. Rollback with None selects gen1 (previous generation)
        let rb = engine.rollback_generation(None).unwrap();
        assert_eq!(rb.generation, "@rootfs_1_deadbeef");
        assert_eq!(rb.previous_default, "@rootfs_2_cafebabe");
        assert!(rb.reboot_required);
    }

    #[test]
    fn test_search_list_show_and_tree_cache_pipeline() {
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
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

        // Seed gen0 with corepkg (profile) and appkg (app) + db files & manifests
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

        // Build remote tree with corepkg (same), appkg (upgraded 2.0.0), and searchpkg (available)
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
        routes.insert("/branches/main/head.toml".to_string(), head_toml.into_bytes());
        routes.insert(format!("/trees/{}.toml", tree_hash), tree_toml.into_bytes());
        let (repo_url, stop, handle) = spawn_mock_http(routes);

        write_toml_atomic(
            &paths.packages_toml,
            &DesiredConfig {
                system: crate::schema::SystemConfig {
                    profile: "core".to_string(),
                    branch: None,
                    tree: None,
                    repo: Some(repo_url.clone()),
                },
                packages: crate::schema::DesiredPackages {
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

        // 1. Search populates the tree cache and ranks matches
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

        // Stop HTTP server — offline & TTL-cached queries must still succeed
        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        let offline_search = engine
            .search_packages(&["app".to_string()], Some("apps"), false, true)
            .unwrap();
        assert_eq!(offline_search.results.len(), 1);
        assert_eq!(offline_search.results[0].name, "appkg");
        assert!(offline_search.results[0].update_available);

        // 2. List offline (all, --explicit, --upgradable)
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

        // 3. Show installed package with --files and reverse dependencies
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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: dir.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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
            crate::schema::ProfileDef {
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

        // 1. Online refresh updates repo_state_toml, caches tree, and reports update_available
        let st = engine.status_with_refresh(true).unwrap();
        assert!(st.update_available);
        let repo = st.repo.as_ref().unwrap();
        assert_eq!(repo.last_remote_tree.as_deref(), Some(tree_hash.as_str()));
        assert!(repo.last_checked_at.is_some());
        assert!(repo.last_error.is_none());
        assert!(engine.load_cached_tree(&tree_hash).is_some());

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();

        // 2. Offline refresh soft-fails: returns Ok(StatusResult) with last_error set, preserving last_checked_at & last_remote_tree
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
        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: dir.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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
            crate::schema::ProfileDef {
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

        // 1. Fresh (< 12h) status does NOT refresh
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

        // 2. Stale (> 12h) status implicitly refreshes and picks up update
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

        // 3. Missing last_checked_at implicitly refreshes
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

    fn build_dir_and_file_tarball_bytes(
        name: &str,
        version: &str,
        dir_rel: &str,
        dir_mode: u32,
        file_rel: &str,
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
            "[[files]]\npath = \"./{}\"\ntype = \"dir\"\nmode = \"{:04o}\"\nuid = {}\ngid = {}\n\n\
             [[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0644\"\nuid = {}\ngid = {}\n",
            dir_rel,
            dir_mode,
            uid,
            gid,
            file_rel,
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

            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(tar::EntryType::Directory);
            dh.set_size(0);
            dh.set_mode(dir_mode);
            dh.set_uid(uid as u64);
            dh.set_gid(gid as u64);
            dh.set_cksum();
            builder
                .append_data(&mut dh, dir_rel, std::io::empty())
                .unwrap();

            let mut fh = tar::Header::new_gnu();
            fh.set_size(content.len() as u64);
            fh.set_mode(0o644);
            fh.set_uid(uid as u64);
            fh.set_gid(gid as u64);
            fh.set_cksum();
            builder.append_data(&mut fh, file_rel, content).unwrap();
            builder.finish().unwrap();
        }
        let tarball_sha = format!("{:x}", Sha256::digest(&buf));
        (buf, tarball_sha)
    }

    #[test]
    fn test_restore_clean_check_creates_no_generation() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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

        // Drift directory mode to 0700 and corrupt file content (same length so sha256_mismatch triggers)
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
        assert!(res.drifted[0].drifts.iter().any(|d| {
            d.path == "usr/share/driftpkg" && d.kind == "mode_mismatch"
        }));
        assert!(res.drifted[0].drifts.iter().any(|d| {
            d.path == "usr/share/driftpkg/data" && d.kind == "checksum_mismatch"
        }));
    }

    #[test]
    fn test_restore_legacy_v1_falls_back_to_cached_tarball() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("v1pkg", "1.0.0", "usr/bin/v1pkg", b"good-v1");
        let cached_tb = paths.cache_dir.join("v1pkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        // Downgrade ledger to legacy v1 and corrupt installed binary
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
        assert!(res.drifted[0].drifts.iter().any(|d| d.path == "usr/bin/v1pkg"));
    }

    #[test]
    fn test_restore_warns_on_desired_missing_app() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let pool_dir = dir.join("pool");
        let backend = MockBackend::new(pool_dir.clone(), "@rootfs_gen0");
        let gen0 = pool_dir.join("@rootfs_gen0");

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };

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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
        fs::create_dir_all(&paths.cache_dir).unwrap();

        let (tb_bytes, tb_sha) =
            build_pkg_tarball_bytes("v1pkg", "1.0.0", "usr/bin/v1pkg", b"good-v1");
        let cached_tb = paths.cache_dir.join("v1pkg-1.0.0.tar.gz");
        fs::write(&cached_tb, &tb_bytes).unwrap();
        apply_package_tarball(&cached_tb, &gen0).unwrap();

        // Downgrade ledger to legacy v1 and corrupt installed binary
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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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

        // 1. --check runs full verification and writes restore-check.toml
        let res1 = engine.restore(true, |_| {}).unwrap();
        assert!(res1.clean);
        assert!(!res1.cached_check);
        assert!(cache_file.exists());
        let cached: RestoreCheckCache = load_toml(&cache_file).unwrap();
        assert_eq!(cached.tree, "aaaabbbbccccdddd");
        assert_eq!(cached.generation, "@rootfs_gen0");

        // 2. Corrupt file on disk; restore without --check reuses fresh cache
        fs::write(gen0.join("usr/bin/cachepkg"), b"bad!-bin").unwrap();
        let res2 = engine.restore(false, |_| {}).unwrap();
        assert!(res2.cached_check);
        assert!(res2.clean);
        assert!(res2.generation.is_none());

        // 3. --check always runs full check, detects drift, and refreshes cache
        let res3 = engine.restore(true, |_| {}).unwrap();
        assert!(!res3.cached_check);
        assert!(!res3.clean);
        assert_eq!(res3.drifted.len(), 1);

        // 4. restore without --check reuses the newly updated cache and repairs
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

        let paths = SyncPaths {
            packages_toml: dir.join("etc/freeside/packages.toml"),
            repos_toml: dir.join("etc/freeside/repos.toml"),
            state_toml: gen0.join("usr/lib/freeside/state.toml"),
            cache_dir: dir.join("var/cache/straylight/packages"),
            sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
            repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
            pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
            boot_uki_dir: dir.join("boot/EFI/freeside"),
            boot_entries_dir: dir.join("boot/loader/entries"),
            lock_file: dir.join("run/straylight/sync.lock"),
        };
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

        // 1. Stale timestamp (> 12h) triggers full check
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

        // 2. Different tree hash triggers full check even if timestamp is fresh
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
