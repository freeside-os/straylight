use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const POOL_MOUNT_PATH: &str = "/run/straylight/pool";
pub const STAGING_SUBVOL_NAME: &str = "@rootfs.next";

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
        })
    }

    pub fn path(&self) -> &Path {
        &self.mount_path
    }

    pub fn mark_committed(&mut self) {
        self.committed = true;
    }

    pub fn list_subvolumes(&self) -> Result<Vec<String>, String> {
        let mp_str = self.mount_path.to_string_lossy().to_string();
        let out = run_cmd("btrfs", &["subvolume", "list", &mp_str])?;
        let mut names = Vec::new();
        for line in out.lines() {
            if let Some(idx) = line.rfind(" path ") {
                let p = line[idx + 6..].trim().trim_start_matches('/');
                names.push(p.to_string());
            }
        }
        Ok(names)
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
        if let Err(e) = run_cmd("umount", &[&mp_str]) {
            eprintln!("straylight: warning: failed to unmount {}: {}", mp_str, e);
        }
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
}
