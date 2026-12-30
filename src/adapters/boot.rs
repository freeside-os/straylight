use crate::foundation::atomic_fs::{check_disk_space, create_unique_temp_file, write_atomic_bytes};
use crate::foundation::error::StraylightError;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_KERNEL_CMDLINE: &str = "root=gpt-auto rw console=tty0 console=ttyS0,115200n8 earlyprintk=serial,ttyS0,115200 fsck.mode=skip";

pub fn entry_filename_for_gen(gen_name: &str) -> String {
    if gen_name == "@rootfs_gen0" {
        return "freeside-gen0.conf".to_string();
    }
    let suffix = gen_name
        .strip_prefix("@rootfs_")
        .unwrap_or(gen_name)
        .replace('_', "-");
    format!("freeside-{}.conf", suffix)
}

pub fn normalize_base_cmdline(raw: &str) -> String {
    raw.split_whitespace()
        .filter(|tok| !tok.starts_with("rootflags="))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn read_base_cmdline(rootfs: &Path) -> String {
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

pub fn format_loader_title(gen_name: &str, label: Option<&str>) -> (String, String) {
    let (base_title, version) = if gen_name == "@rootfs_gen0" {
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
    let title = match label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(lbl) => format!("{} [{}]", base_title, lbl),
        None => base_title,
    };
    (title, version)
}

pub fn format_loader_entry_with_label(
    gen_name: &str,
    uki_filename: &str,
    base_cmdline: &str,
    label: Option<&str>,
) -> String {
    let (title, version) = format_loader_title(gen_name, label);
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

pub fn format_loader_entry(gen_name: &str, uki_filename: &str, base_cmdline: &str) -> String {
    format_loader_entry_with_label(gen_name, uki_filename, base_cmdline, None)
}

pub fn update_loader_entry_title(
    boot_entries_dir: &Path,
    gen_name: &str,
    label: Option<&str>,
) -> Result<bool, StraylightError> {
    let entries = scan_boot_entries(boot_entries_dir);
    let Some((fname, _)) = entries.get(gen_name) else {
        return Ok(false);
    };
    let entry_path = boot_entries_dir.join(fname);
    let content = fs::read_to_string(&entry_path).map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "Failed to read boot entry {}: {}",
            entry_path.display(),
            e
        ))
    })?;
    let (new_title, _) = format_loader_title(gen_name, label);
    let title_line = format!("title      {}", new_title);
    let mut replaced = false;
    let mut lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let is_title = line
            .trim_start()
            .strip_prefix("title")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace));
        if is_title && !replaced {
            lines.push(title_line.clone());
            replaced = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        lines.insert(0, title_line);
    }
    let mut updated = lines.join("\n");
    updated.push('\n');
    write_atomic_bytes(&entry_path, updated.as_bytes())
        .map_err(StraylightError::TransactionFailed)?;
    Ok(true)
}

pub fn find_uki_in_rootfs(rootfs: &Path) -> Option<PathBuf> {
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

pub fn parse_boot_entry_fields(content: &str) -> (Option<String>, Option<String>) {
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
pub fn scan_boot_entries(boot_entries_dir: &Path) -> BTreeMap<String, (String, Option<String>)> {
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

pub fn list_uki_sizes(boot_uki_dir: &Path) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Ok(ukis) = fs::read_dir(boot_uki_dir) else {
        return out;
    };
    for entry in ukis.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("uki-") && name.ends_with(".efi") {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.insert(name.to_string(), sz);
        }
    }
    out
}

pub fn find_unreferenced_ukis(
    boot_uki_dir: &Path,
    referenced_ukis: &HashSet<String>,
) -> Vec<(String, u64)> {
    list_uki_sizes(boot_uki_dir)
        .into_iter()
        .filter(|(name, _)| !referenced_ukis.contains(name))
        .collect()
}

pub fn gc_unreferenced_ukis_detailed(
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

pub fn gc_unreferenced_ukis(boot_uki_dir: &Path, boot_entries_dir: &Path) -> u64 {
    gc_unreferenced_ukis_detailed(boot_uki_dir, boot_entries_dir).1
}

pub fn stage_uki_atomic(src_uki: &Path, dest_uki: &Path) -> Result<(), StraylightError> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_format_loader_entry_with_label_and_update_title() {
        let tmp = tempfile::tempdir().unwrap();
        let entries_dir = tmp.path().join("entries");
        fs::create_dir_all(&entries_dir).unwrap();

        let body = format_loader_entry_with_label(
            "@rootfs_1_abcd1234",
            "uki-7.1.3.efi",
            DEFAULT_KERNEL_CMDLINE,
            Some("stable"),
        );
        assert!(body.starts_with("title      Freeside OS (Generation 1 - abcd1234) [stable]\n"));
        let entry_path = entries_dir.join("freeside-1-abcd1234.conf");
        fs::write(&entry_path, &body).unwrap();

        assert!(
            update_loader_entry_title(&entries_dir, "@rootfs_1_abcd1234", Some("known-good"))
                .unwrap()
        );
        let updated = fs::read_to_string(&entry_path).unwrap();
        assert!(
            updated.starts_with("title      Freeside OS (Generation 1 - abcd1234) [known-good]\n")
        );
        assert!(updated.contains("efi        /EFI/freeside/uki-7.1.3.efi"));

        assert!(update_loader_entry_title(&entries_dir, "@rootfs_1_abcd1234", None).unwrap());
        let cleared = fs::read_to_string(&entry_path).unwrap();
        assert!(cleared.starts_with("title      Freeside OS (Generation 1 - abcd1234)\n"));

        assert!(!update_loader_entry_title(&entries_dir, "@rootfs_99_missing", Some("x")).unwrap());
    }
}
