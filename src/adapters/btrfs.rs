use crate::foundation::atomic_fs::load_toml;
use crate::generation::ports::{PoolGenerationMeta, PoolInspection, SystemBackend};
use crate::generation::query::{
    read_all_manifests_from_db, read_pkg_files_from_root, read_pkg_manifest_from_db,
};
use crate::generation::state::InstalledState;
use crate::package::manifest::PackageManifest;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::UNIX_EPOCH;

pub const POOL_MOUNT_PATH: &str = "/run/straylight/pool";
pub const POOL_RUN_DIR: &str = "/run/straylight";
pub const STAGING_SUBVOL_NAME: &str = "@rootfs.next";

static MOUNT_SEQ: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub device: String,
    pub subvol: String,
}

pub fn parse_root_mountinfo(content: &str) -> Result<MountInfo, String> {
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_parts: Vec<&str> = left.split_whitespace().collect();
        if left_parts.len() < 6 || left_parts[4] != "/" {
            continue;
        }
        let right_parts: Vec<&str> = right.split_whitespace().collect();
        if right_parts.len() < 2 {
            continue;
        }
        let fstype = right_parts[0];
        let device = right_parts[1].to_string();
        if fstype != "btrfs" {
            return Err(format!("Root filesystem is '{}', expected 'btrfs'", fstype));
        }
        // Field 4 (left_parts[3]) is the mounted subvolume root (e.g. "/@rootfs_1_deadbeef").
        // Fall back to Field 11 (right_parts[2], superblock options "subvol=...") if Field 4 is "/".
        let root_field = left_parts[3].trim_start_matches('/');
        let super_opts = right_parts.get(2).copied().unwrap_or("");
        let subvol = if !root_field.is_empty() {
            root_field.to_string()
        } else {
            super_opts
                .split(',')
                .find_map(|opt| opt.strip_prefix("subvol="))
                .map(|s| s.trim_start_matches('/').to_string())
                .unwrap_or_else(|| "@rootfs_gen0".to_string())
        };
        return Ok(MountInfo { device, subvol });
    }
    Err("Could not locate root (/) entry in /proc/self/mountinfo".to_string())
}

pub fn parse_generation_number(subvol_name: &str) -> Option<u64> {
    if subvol_name == "@rootfs_gen0" {
        return Some(0);
    }
    let rest = subvol_name.strip_prefix("@rootfs_")?;
    let (gen_str, _hash) = rest.split_once('_')?;
    gen_str.parse::<u64>().ok()
}

pub fn next_generation_name(existing_subvols: &[String], tree_hash: &str) -> String {
    let max_gen = existing_subvols
        .iter()
        .filter_map(|s| parse_generation_number(s))
        .max()
        .unwrap_or(0);
    let short_hash: String = tree_hash.chars().take(8).collect();
    format!("@rootfs_{}_{}", max_gen + 1, short_hash)
}

pub fn is_top_level_generation(subvol_name: &str) -> bool {
    !subvol_name.contains('/') && parse_generation_number(subvol_name).is_some()
}

pub fn nested_child_subvolumes(all_subvols: &[String], parent: &str) -> Vec<String> {
    let prefix = format!("{}/", parent);
    let mut children: Vec<String> = all_subvols
        .iter()
        .filter(|s| s.starts_with(&prefix))
        .cloned()
        .collect();
    children.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| b.cmp(a))
    });
    children
}

pub fn parse_subvolume_list_with_ids(output: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some("ID") = parts.next() else {
            continue;
        };
        let Some(id) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        if let Some(idx) = line.rfind(" path ") {
            let p = line[idx + 6..].trim().trim_start_matches('/');
            if !p.is_empty() {
                out.push((id, p.to_string()));
            }
        }
    }
    out
}

pub fn parse_qgroup_show_raw(output: &str) -> HashMap<u64, (u64, u64)> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let Some(id_str) = parts[0].strip_prefix("0/") else {
            continue;
        };
        let (Ok(id), Ok(rfer), Ok(excl)) = (
            id_str.parse::<u64>(),
            parts[1].parse::<u64>(),
            parts[2].parse::<u64>(),
        ) else {
            continue;
        };
        map.insert(id, (rfer, excl));
    }
    map
}

pub fn parse_btrfs_du_raw(output: &str) -> Option<(u64, u64)> {
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        if let (Ok(total), Ok(excl)) = (parts[0].parse::<u64>(), parts[1].parse::<u64>()) {
            return Some((total, excl));
        }
    }
    None
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .output()
        .map_err(|e| format!("Failed to execute {} {:?}: {}", program, args, e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "{} {:?} failed ({:?}): {}",
            program,
            args,
            out.status.code(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub struct BtrfsPoolGuard {
    mount_path: PathBuf,
    committed: bool,
    remove_dir_on_drop: bool,
}

impl BtrfsPoolGuard {
    pub fn mount(device: &str, mount_path: &Path) -> Result<Self, String> {
        if let Some(parent) = mount_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create pool parent {}: {}", parent.display(), e))?;
            fs::set_permissions(parent, Permissions::from_mode(0o700)).map_err(|e| {
                format!(
                    "Failed to restrict pool parent {} to 0700: {}",
                    parent.display(),
                    e
                )
            })?;
        }
        fs::create_dir_all(mount_path).map_err(|e| {
            format!(
                "Failed to create pool mount dir {}: {}",
                mount_path.display(),
                e
            )
        })?;
        fs::set_permissions(mount_path, Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Failed to restrict pool mount {} to 0700: {}",
                mount_path.display(),
                e
            )
        })?;
        let mp_str = mount_path.to_string_lossy().to_string();
        run_cmd("mount", &["-o", "subvolid=5,nosuid,nodev", device, &mp_str])?;
        Ok(Self {
            mount_path: mount_path.to_path_buf(),
            committed: false,
            remove_dir_on_drop: false,
        })
    }

    pub fn mount_unique(device: &str, base_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(base_dir)
            .map_err(|e| format!("Failed to create pool parent {}: {}", base_dir.display(), e))?;
        fs::set_permissions(base_dir, Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Failed to restrict pool parent {} to 0700: {}",
                base_dir.display(),
                e
            )
        })?;
        let pid = std::process::id();
        let mut mount_path = None;
        for _ in 0..64 {
            let seq = MOUNT_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = base_dir.join(format!("pool-{}-{}", pid, seq));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    mount_path = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "Failed to create pool mount dir {}: {}",
                        candidate.display(),
                        e
                    ));
                }
            }
        }
        let mount_path = mount_path.ok_or_else(|| {
            format!(
                "Failed to allocate unique pool mount dir under {}",
                base_dir.display()
            )
        })?;
        let mp_str = mount_path.to_string_lossy().to_string();
        if let Err(e) = run_cmd("mount", &["-o", "subvolid=5,nosuid,nodev", device, &mp_str]) {
            let _ = fs::remove_dir(&mount_path);
            return Err(e);
        }
        Ok(Self {
            mount_path,
            committed: false,
            remove_dir_on_drop: true,
        })
    }

    pub fn path(&self) -> &Path {
        &self.mount_path
    }

    pub fn mark_committed(&mut self) {
        self.committed = true;
    }

    pub fn list_subvolumes(&self) -> Result<Vec<String>, String> {
        Ok(self
            .list_subvolumes_with_ids()?
            .into_iter()
            .map(|(_, name)| name)
            .collect())
    }

    pub fn list_subvolumes_with_ids(&self) -> Result<Vec<(u64, String)>, String> {
        let mp_str = self.mount_path.to_string_lossy().to_string();
        let out = run_cmd("btrfs", &["subvolume", "list", &mp_str])?;
        Ok(parse_subvolume_list_with_ids(&out))
    }

    pub fn subvolume_sizes(&self, subvols: &[(u64, String)]) -> HashMap<String, (u64, u64)> {
        let mut sizes = HashMap::new();
        let mp_str = self.mount_path.to_string_lossy().to_string();
        if let Ok(qout) = run_cmd("btrfs", &["qgroup", "show", "--raw", &mp_str]) {
            let qmap = parse_qgroup_show_raw(&qout);
            if !qmap.is_empty() {
                for (id, name) in subvols {
                    if let Some(&pair) = qmap.get(id) {
                        sizes.insert(name.clone(), pair);
                    }
                }
                if !sizes.is_empty() {
                    return sizes;
                }
            }
        }
        for (_, name) in subvols {
            let path = self.mount_path.join(name);
            let p_str = path.to_string_lossy().to_string();
            if let Ok(du_out) = run_cmd("btrfs", &["filesystem", "du", "-s", "--raw", &p_str])
                && let Some(pair) = parse_btrfs_du_raw(&du_out)
            {
                sizes.insert(name.clone(), pair);
            }
        }
        sizes
    }

    pub fn set_default_subvolume(&self, name: &str) -> Result<(), String> {
        let target = self.mount_path.join(name);
        if !target.exists() {
            return Err(format!("Subvolume '{}' does not exist", name));
        }
        let target_str = target.to_string_lossy().to_string();
        run_cmd("btrfs", &["subvolume", "set-default", &target_str])?;
        Ok(())
    }

    pub fn default_subvolume(&self) -> Result<String, String> {
        let mp_str = self.mount_path.to_string_lossy().to_string();
        let out = run_cmd("btrfs", &["subvolume", "get-default", &mp_str])?;
        if let Some(idx) = out.rfind(" path ") {
            let p = out[idx + 6..].trim().trim_start_matches('/');
            if !p.is_empty() {
                return Ok(p.to_string());
            }
        }
        Err(format!(
            "Could not parse default subvolume from `btrfs subvolume get-default`: {}",
            out.trim()
        ))
    }

    pub fn delete_subvolume_if_exists(&self, name: &str) -> Result<bool, String> {
        let target = self.mount_path.join(name);
        if !target.exists() {
            return Ok(false);
        }
        let target_str = target.to_string_lossy().to_string();
        let _ = run_cmd("btrfs", &["property", "set", &target_str, "ro", "false"]);
        let all_subvols = self.list_subvolumes()?;
        for child in nested_child_subvolumes(&all_subvols, name) {
            let child_path = self.mount_path.join(&child);
            let child_str = child_path.to_string_lossy().to_string();
            let _ = run_cmd("btrfs", &["property", "set", &child_str, "ro", "false"]);
            run_cmd("btrfs", &["subvolume", "delete", &child_str])?;
        }
        run_cmd("btrfs", &["subvolume", "delete", &target_str])?;
        Ok(true)
    }

    pub fn create_staging_snapshot(&self, active_subvol: &str) -> Result<PathBuf, String> {
        let _ = self.delete_subvolume_if_exists(STAGING_SUBVOL_NAME);
        let src = self.mount_path.join(active_subvol);
        let dst = self.mount_path.join(STAGING_SUBVOL_NAME);
        let src_str = src.to_string_lossy().to_string();
        let dst_str = dst.to_string_lossy().to_string();
        run_cmd("btrfs", &["subvolume", "snapshot", &src_str, &dst_str])?;
        run_cmd("btrfs", &["property", "set", &dst_str, "ro", "false"])?;
        Ok(dst)
    }

    pub fn commit_staging(&mut self, final_name: &str) -> Result<(), String> {
        let staging = self.mount_path.join(STAGING_SUBVOL_NAME);
        let final_path = self.mount_path.join(final_name);
        let staging_str = staging.to_string_lossy().to_string();
        let final_str = final_path.to_string_lossy().to_string();
        let mp_str = self.mount_path.to_string_lossy().to_string();

        run_cmd("btrfs", &["property", "set", &staging_str, "ro", "true"])?;
        fs::rename(&staging, &final_path).map_err(|e| {
            format!(
                "Failed to rename {} -> {}: {}",
                staging.display(),
                final_path.display(),
                e
            )
        })?;
        run_cmd("btrfs", &["filesystem", "sync", &mp_str])?;
        run_cmd("btrfs", &["subvolume", "set-default", &final_str])?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for BtrfsPoolGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.delete_subvolume_if_exists(STAGING_SUBVOL_NAME);
        }
        let mp_str = self.mount_path.to_string_lossy().to_string();
        match run_cmd("umount", &[&mp_str]) {
            Ok(_) => {
                if self.remove_dir_on_drop {
                    let _ = fs::remove_dir(&self.mount_path);
                }
            }
            Err(e) => {
                eprintln!("straylight: warning: failed to unmount {}: {}", mp_str, e);
            }
        }
    }
}

/// Live Btrfs backend using a lazily mounted, scoped pool session so each
/// logical operation mounts `subvolid=5` at most once.
pub struct LiveBtrfsBackend {
    pool_base_dir: PathBuf,
    active_pool: Mutex<Option<BtrfsPoolGuard>>,
}

impl LiveBtrfsBackend {
    pub fn new() -> Self {
        Self {
            pool_base_dir: PathBuf::from(POOL_RUN_DIR),
            active_pool: Mutex::new(None),
        }
    }

    fn mount_info() -> Result<(String, String), String> {
        let content = fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| format!("Failed to read /proc/self/mountinfo: {}", e))?;
        let info = parse_root_mountinfo(&content)?;
        Ok((info.device, info.subvol))
    }

    fn with_pool<T>(
        &self,
        f: impl FnOnce(&BtrfsPoolGuard) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut slot = self
            .active_pool
            .lock()
            .map_err(|_| "Btrfs pool lock poisoned".to_string())?;
        if slot.is_none() {
            let (device, _) = Self::mount_info()?;
            let guard = BtrfsPoolGuard::mount_unique(&device, &self.pool_base_dir)?;
            *slot = Some(guard);
        }
        f(slot.as_ref().unwrap())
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
        let (_, active) = Self::mount_info()?;
        self.with_pool(|guard| Ok(guard.default_subvolume().unwrap_or(active)))
    }

    fn read_generation_state(&self, gen_name: &str) -> Result<Option<InstalledState>, String> {
        self.with_pool(|guard| {
            let state_path = guard
                .path()
                .join(gen_name)
                .join("usr/lib/freeside/state.toml");
            if !state_path.exists() {
                return Ok(None);
            }
            load_toml(&state_path).map(Some)
        })
    }

    fn read_generation_pkg_manifest(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<PackageManifest>, String> {
        self.with_pool(|guard| {
            let db_dir = guard.path().join(gen_name).join("usr/lib/freeside/db");
            Ok(read_pkg_manifest_from_db(&db_dir, pkg_name))
        })
    }

    fn read_generation_all_manifests(
        &self,
        gen_name: &str,
    ) -> Result<BTreeMap<String, PackageManifest>, String> {
        self.with_pool(|guard| {
            let db_dir = guard.path().join(gen_name).join("usr/lib/freeside/db");
            Ok(read_all_manifests_from_db(&db_dir))
        })
    }

    fn read_generation_pkg_files(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<(Vec<String>, u64)>, String> {
        self.with_pool(|guard| {
            let gen_root = guard.path().join(gen_name);
            Ok(read_pkg_files_from_root(&gen_root, pkg_name))
        })
    }

    fn list_generations(&self) -> Result<Vec<String>, String> {
        self.with_pool(|guard| {
            let subs = guard.list_subvolumes()?;
            Ok(subs
                .into_iter()
                .filter(|s| is_top_level_generation(s))
                .collect())
        })
    }

    fn inspect_pool(&self) -> Result<PoolInspection, String> {
        self.with_pool(|guard| {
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
        })
    }

    fn set_default_generation(&mut self, name: &str) -> Result<(), String> {
        self.with_pool(|guard| guard.set_default_subvolume(name))
    }

    fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String> {
        self.with_pool(|guard| guard.create_staging_snapshot(active_subvol))
    }

    fn commit_generation(&mut self, next_name: &str) -> Result<(), String> {
        let mut slot = self
            .active_pool
            .lock()
            .map_err(|_| "Btrfs pool lock poisoned".to_string())?;
        let mut pool = slot
            .take()
            .ok_or_else(|| "Btrfs pool not mounted during commit".to_string())?;
        pool.commit_staging(next_name)
    }

    fn cleanup_staging(&mut self) -> Result<Vec<String>, String> {
        let mut cleaned = Vec::new();
        self.with_pool(|guard| {
            if guard.delete_subvolume_if_exists(STAGING_SUBVOL_NAME)? {
                cleaned.push(STAGING_SUBVOL_NAME.to_string());
            }
            Ok(())
        })?;
        Ok(cleaned)
    }

    fn delete_generation(&mut self, name: &str) -> Result<(), String> {
        self.with_pool(|guard| {
            guard.delete_subvolume_if_exists(name)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_root_mountinfo() {
        let sample = "29 1 0:25 /@rootfs_gen0 / rw,relatime shared:1 - btrfs /dev/mapper/freeside_crypt rw,compress=zstd:3,subvol=/@rootfs_gen0\n\
                      30 29 0:25 /@var /var rw,relatime - btrfs /dev/mapper/freeside_crypt rw,subvol=/@var\n";
        let info = parse_root_mountinfo(sample).unwrap();
        assert_eq!(info.device, "/dev/mapper/freeside_crypt");
        assert_eq!(info.subvol, "@rootfs_gen0");

        // Verify Field 4 is parsed for non-gen0 generations (regression test for F-05)
        let gen1 = "29 1 0:25 /@rootfs_1_deadbeef / rw,relatime shared:1 - btrfs /dev/mapper/freeside_crypt rw,compress=zstd:3,subvol=/@rootfs_1_deadbeef\n";
        let info1 = parse_root_mountinfo(gen1).unwrap();
        assert_eq!(info1.subvol, "@rootfs_1_deadbeef");

        // Verify Field 11 fallback when Field 4 is "/"
        let field11 =
            "29 1 0:25 / / rw,relatime - btrfs /dev/vda2 rw,subvol=/@rootfs_42_cafebabe\n";
        let info42 = parse_root_mountinfo(field11).unwrap();
        assert_eq!(info42.device, "/dev/vda2");
        assert_eq!(info42.subvol, "@rootfs_42_cafebabe");

        // Non-btrfs root must be rejected
        let ext4 = "29 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n";
        assert!(parse_root_mountinfo(ext4).is_err());
    }

    #[test]
    fn test_parse_generation_number_and_next_name() {
        assert_eq!(parse_generation_number("@rootfs_gen0"), Some(0));
        assert_eq!(parse_generation_number("@rootfs_3_a1b2c3d4"), Some(3));
        assert_eq!(parse_generation_number("@var"), None);

        let existing = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_1_deadbeef".to_string(),
            "@rootfs_2_cafebabe".to_string(),
            "@var".to_string(),
        ];
        assert_eq!(
            next_generation_name(&existing, "0123456789abcdef"),
            "@rootfs_3_01234567"
        );
    }

    #[test]
    fn test_parse_subvolume_list_qgroup_and_du() {
        let list_out = "ID 256 gen 12 top level 5 path @rootfs_gen0\n\
                        ID 260 gen 44 top level 5 path @rootfs_1_deadbeef\n\
                        ID 261 gen 45 top level 5 path @var\n";
        let subvols = parse_subvolume_list_with_ids(list_out);
        assert_eq!(
            subvols,
            vec![
                (256, "@rootfs_gen0".to_string()),
                (260, "@rootfs_1_deadbeef".to_string()),
                (261, "@var".to_string()),
            ]
        );

        let qgroup_out = "Qgroupid    Referenced    Exclusive\n\
                          --------    ----------    ---------\n\
                          0/256       1048576000    125829120\n\
                          0/260       1073741824    83886080\n";
        let qmap = parse_qgroup_show_raw(qgroup_out);
        assert_eq!(qmap.get(&256), Some(&(1_048_576_000, 125_829_120)));
        assert_eq!(qmap.get(&260), Some(&(1_073_741_824, 83_886_080)));
        assert!(!qmap.contains_key(&261));

        let du_out = "     Total   Exclusive  Set shared  Filename\n\
                      1048576000   125829120   922746880  /run/straylight/pool/@rootfs_gen0\n";
        assert_eq!(
            parse_btrfs_du_raw(du_out),
            Some((1_048_576_000, 125_829_120))
        );
        assert_eq!(parse_btrfs_du_raw("header only\n"), None);
    }

    #[test]
    fn test_is_top_level_generation() {
        assert!(is_top_level_generation("@rootfs_gen0"));
        assert!(is_top_level_generation("@rootfs_1_deadbeef"));
        assert!(!is_top_level_generation("@rootfs_gen0/srv"));
        assert!(!is_top_level_generation("@rootfs_gen0/var/lib/machines"));
        assert!(!is_top_level_generation("@rootfs.next"));
        assert!(!is_top_level_generation("@var"));
    }

    #[test]
    fn test_nested_child_subvolumes() {
        let all = vec![
            "@rootfs_gen0".to_string(),
            "@rootfs_gen0/a".to_string(),
            "@rootfs_gen0/a/b".to_string(),
            "@rootfs_gen0/c".to_string(),
            "@rootfs_gen0_other/x".to_string(),
            "@var".to_string(),
        ];
        assert_eq!(
            nested_child_subvolumes(&all, "@rootfs_gen0"),
            vec![
                "@rootfs_gen0/a/b".to_string(),
                "@rootfs_gen0/c".to_string(),
                "@rootfs_gen0/a".to_string(),
            ]
        );
    }
}
