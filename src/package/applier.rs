use crate::foundation::atomic_fs::{next_unique_temp_path, write_atomic_bytes};
use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::validation::{
    is_root, sanitize_rel_path, validate_pkg_name, validate_pkg_version,
};
use crate::package::archive::{TarMetadata, extract_and_verify_stream, read_tar_metadata};
use crate::package::ledger::{
    LedgerEntry, LedgerEntryType, format_pkg_files_ledger, parse_pkg_files_ledger,
};
use crate::package::manifest::FileRecord;
use flate2::read::GzDecoder;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

#[derive(Debug, Clone)]
pub struct InstallReport {
    pub pkg_name: String,
    pub pkg_version: String,
    pub created: u64,
    pub updated: u64,
    pub skipped: u64,
    pub owned_files: Vec<String>,
    pub retired_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RemoveReport {
    #[allow(dead_code)]
    pub pkg_name: String,
    pub removed_files: u64,
    pub kept_shared_files: u64,
    pub pruned_dirs: u64,
    pub removed_paths: Vec<String>,
}

// ---------------------------------------------------------------------------
// Permissions / ownership application
// ---------------------------------------------------------------------------

pub(crate) fn ensure_dir_all_contained(
    target_root: &Path,
    dest_dir: &Path,
    default_mode: u32,
) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut cur = dest_dir;
    while cur != target_root && !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(dir) {
            Ok(()) => {
                // Explicitly override process umask so created directories are traversable.
                fs::set_permissions(dir, Permissions::from_mode(default_mode))
                    .map_err(|e| format!("Failed to set permissions on {:?}: {}", dir, e))?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("Failed to create dir {:?}: {}", dir, e)),
        }
    }
    Ok(())
}

pub(crate) fn apply_mode_and_owner(
    path: &Path,
    mode_str: &str,
    uid: u32,
    gid: u32,
) -> Result<(), String> {
    // Apply ownership BEFORE permissions so S_ISUID / S_ISGID bits are not stripped by chown.
    apply_owner(path, uid, gid)?;

    let mode = u32::from_str_radix(mode_str, 8)
        .map_err(|e| format!("Invalid mode '{}' for {:?}: {}", mode_str, path, e))?;
    fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|e| format!("Failed to set permissions on {:?}: {}", path, e))?;

    Ok(())
}

pub(crate) fn apply_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    if let Err(err) = std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        if is_root() {
            return Err(format!(
                "lchown({}:{}) failed for {:?}: {}",
                uid,
                gid,
                path.display(),
                err
            ));
        }
        // Non-fatal only during unprivileged local development/tests
        eprintln!(
            "  Warning: lchown({}:{}) failed for {:?}: {} (continuing)",
            uid,
            gid,
            path.display(),
            err
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Diff engine: compare existing file against declared state
// ---------------------------------------------------------------------------

pub(crate) enum FileStatus {
    Missing,
    Changed,
    Identical,
}

pub(crate) fn check_regular_file_status(
    dest_path: &Path,
    expected_size: u64,
    expected_mode: &str,
    expected_uid: u32,
    expected_gid: u32,
    expected_sha256: Option<&str>,
) -> Result<FileStatus, String> {
    let lmeta = match fs::symlink_metadata(dest_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(FileStatus::Missing),
        Err(e) => return Err(format!("Failed to lstat {:?}: {}", dest_path, e)),
    };

    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Ok(FileStatus::Changed);
    }

    if lmeta.len() != expected_size {
        return Ok(FileStatus::Changed);
    }

    let current_mode = format!("{:04o}", lmeta.mode() & 0o7777);
    if current_mode != expected_mode {
        return Ok(FileStatus::Changed);
    }

    if is_root() && (lmeta.uid() != expected_uid || lmeta.gid() != expected_gid) {
        return Ok(FileStatus::Changed);
    }

    if let Some(sha) = expected_sha256 {
        let current_hash = compute_sha256_of_file(dest_path)?;
        if current_hash != sha {
            return Ok(FileStatus::Changed);
        }
    }

    Ok(FileStatus::Identical)
}

// ---------------------------------------------------------------------------
// Path containment, /etc relocation, and DB helpers
// ---------------------------------------------------------------------------

pub(crate) fn ensure_contained_parent(target_root: &Path, dest_path: &Path) -> Result<(), String> {
    let rel = dest_path
        .strip_prefix(target_root)
        .map_err(|_| format!("Destination {:?} escapes {:?}", dest_path, target_root))?;
    let mut cur = target_root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "Refusing to traverse intermediate symlink {:?} inside staging root",
                    cur
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn is_usrmerge_compat_link(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "bin" | "sbin" | "lib" | "lib64" | "usr/lib64" | "usr/sbin"
    )
}

pub(crate) fn relocate_install_path(rel_path: &str) -> String {
    const PREFIX_MAP: &[(&str, &str)] = &[
        ("etc", "usr/share/freeside/etc"),
        ("usr/sbin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("bin", "usr/bin"),
        ("usr/lib64", "usr/lib"),
        ("lib64", "usr/lib"),
        ("lib", "usr/lib"),
    ];
    for (src, dst) in PREFIX_MAP {
        if rel_path == *src {
            return (*dst).to_string();
        }
        if let Some(rest) = rel_path.strip_prefix(src).and_then(|s| s.strip_prefix('/')) {
            return format!("{}/{}", dst, rest);
        }
    }
    rel_path.to_string()
}

pub(crate) fn is_protected_dir(rel_dir: &str) -> bool {
    matches!(
        rel_dir,
        "" | "usr"
            | "usr/bin"
            | "usr/lib"
            | "usr/sbin"
            | "usr/share"
            | "usr/share/freeside"
            | "usr/share/freeside/etc"
            | "usr/lib/freeside"
            | "usr/lib/freeside/db"
            | "etc"
            | "var"
    )
}

// ---------------------------------------------------------------------------
// Single-pass package installation & removal engine
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ApplyState {
    created: u64,
    updated: u64,
    skipped: u64,
    owned_files: BTreeSet<String>,
    ledger_entries: BTreeMap<String, LedgerEntry>,
    deferred_hardlinks: Vec<(PathBuf, PathBuf)>,
}

struct TargetEntry<'a> {
    rel_path: &'a str,
    relocated: String,
    dest_path: PathBuf,
}

fn replace_symlink_atomic(target: &Path, dest: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let mut created_tmp = None;
    for _ in 0..32 {
        let cand = next_unique_temp_path(dest);
        match std::os::unix::fs::symlink(target, &cand) {
            Ok(()) => {
                created_tmp = Some(cand);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "Failed to create temp symlink {:?} -> {:?}: {}",
                    cand, target, e
                ));
            }
        }
    }
    let tmp_link = created_tmp
        .ok_or_else(|| format!("Failed to allocate unique temp symlink for {:?}", dest))?;
    if let Err(e) = apply_owner(&tmp_link, uid, gid) {
        let _ = fs::remove_file(&tmp_link);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_link, dest) {
        let _ = fs::remove_file(&tmp_link);
        return Err(format!(
            "Failed to rename symlink {:?} -> {:?}: {}",
            tmp_link, dest, e
        ));
    }
    Ok(())
}

fn apply_directory<R: Read>(
    entry: &tar::Entry<'_, R>,
    target: TargetEntry<'_>,
    target_root: &Path,
    record_map: &HashMap<String, &FileRecord>,
    state: &mut ApplyState,
) -> Result<(), String> {
    let header_mode = format!("{:04o}", entry.header().mode().unwrap_or(0o755) & 0o7777);
    let header_uid = entry.header().uid().unwrap_or(0) as u32;
    let header_gid = entry.header().gid().unwrap_or(0) as u32;
    let (dir_mode, dir_uid, dir_gid) = match record_map.get(target.rel_path).copied() {
        Some(rec) => (
            rec.mode.as_deref().unwrap_or(&header_mode),
            rec.uid.unwrap_or(header_uid),
            rec.gid.unwrap_or(header_gid),
        ),
        None => (header_mode.as_str(), header_uid, header_gid),
    };
    let mut needs_meta = true;
    if let Ok(m) = fs::symlink_metadata(&target.dest_path) {
        if m.file_type().is_symlink() {
            return Err(format!(
                "Refusing to traverse symlink {:?} as directory",
                target.dest_path
            ));
        }
        if m.file_type().is_dir() {
            let expected_mode = u32::from_str_radix(dir_mode, 8).map_err(|e| {
                format!(
                    "Invalid mode '{}' for {:?}: {}",
                    dir_mode, target.dest_path, e
                )
            })?;
            let current_mode = m.mode() & 0o7777;
            needs_meta = current_mode != expected_mode
                || (is_root() && (m.uid() != dir_uid || m.gid() != dir_gid));
        } else {
            fs::remove_file(&target.dest_path).map_err(|e| {
                format!(
                    "Failed to replace non-dir {:?} with dir: {}",
                    target.dest_path, e
                )
            })?;
            ensure_dir_all_contained(target_root, &target.dest_path, 0o755)?;
        }
    } else {
        ensure_dir_all_contained(target_root, &target.dest_path, 0o755)?;
    }
    if needs_meta {
        apply_mode_and_owner(&target.dest_path, dir_mode, dir_uid, dir_gid)?;
    }
    state.ledger_entries.insert(
        target.relocated.clone(),
        LedgerEntry {
            entry_type: LedgerEntryType::Dir,
            mode: Some(dir_mode.to_string()),
            uid: Some(dir_uid),
            gid: Some(dir_gid),
            size: None,
            digest: None,
            path: target.relocated,
        },
    );
    Ok(())
}

fn apply_symlink<R: Read>(
    entry: &tar::Entry<'_, R>,
    target: TargetEntry<'_>,
    target_root: &Path,
    rec: &FileRecord,
    state: &mut ApplyState,
) -> Result<(), String> {
    if rec.file_type != "symlink" {
        return Err(format!(
            "Package integrity failure: tar symlink '{}' declared as type '{}'",
            target.rel_path, rec.file_type
        ));
    }
    let link_target = entry
        .link_name()
        .map_err(|e| {
            format!(
                "Failed to read symlink target for {}: {}",
                target.rel_path, e
            )
        })?
        .ok_or_else(|| format!("Symlink '{}' has no link target", target.rel_path))?
        .into_owned();

    let sym_uid = rec.uid.unwrap_or(0);
    let sym_gid = rec.gid.unwrap_or(0);
    let existing = fs::symlink_metadata(&target.dest_path);
    match existing {
        Ok(m) if m.file_type().is_symlink() => {
            if fs::read_link(&target.dest_path).ok().as_deref() == Some(link_target.as_path()) {
                apply_owner(&target.dest_path, sym_uid, sym_gid)?;
                state.skipped += 1;
            } else {
                replace_symlink_atomic(&link_target, &target.dest_path, sym_uid, sym_gid)?;
                state.updated += 1;
            }
        }
        Ok(m) => {
            if m.file_type().is_dir() {
                fs::remove_dir(&target.dest_path).map_err(|e| {
                    format!(
                        "Refusing to replace non-empty directory {:?} with symlink: {}",
                        target.dest_path, e
                    )
                })?;
            }
            replace_symlink_atomic(&link_target, &target.dest_path, sym_uid, sym_gid)?;
            state.updated += 1;
        }
        Err(_) => {
            if let Some(parent) = target.dest_path.parent() {
                ensure_dir_all_contained(target_root, parent, 0o755)?;
            }
            replace_symlink_atomic(&link_target, &target.dest_path, sym_uid, sym_gid)?;
            state.created += 1;
        }
    }
    state.ledger_entries.insert(
        target.relocated.clone(),
        LedgerEntry {
            entry_type: LedgerEntryType::Symlink,
            mode: Some("0777".to_string()),
            uid: Some(sym_uid),
            gid: Some(sym_gid),
            size: None,
            digest: Some(format!("target:{}", link_target.to_string_lossy())),
            path: target.relocated.clone(),
        },
    );
    state.owned_files.insert(target.relocated);
    Ok(())
}

fn apply_regular_file<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    target: TargetEntry<'_>,
    target_root: &Path,
    rec: &FileRecord,
    state: &mut ApplyState,
) -> Result<(), String> {
    if rec.file_type != "file" {
        return Err(format!(
            "Package integrity failure: tar regular file '{}' declared as type '{}'",
            target.rel_path, rec.file_type
        ));
    }
    let expected_sha256 = rec
        .sha256
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "Package integrity failure: missing sha256 in meta/files.toml for '{}'",
                target.rel_path
            )
        })?;

    let header_mode = format!("{:04o}", entry.header().mode().unwrap_or(0o644) & 0o7777);
    let header_uid = entry.header().uid().unwrap_or(0) as u32;
    let header_gid = entry.header().gid().unwrap_or(0) as u32;
    let header_size = entry.header().size().unwrap_or(0);

    let expected_size = rec.size.unwrap_or(header_size);
    let expected_mode = rec.mode.as_deref().unwrap_or(&header_mode);
    let expected_uid = rec.uid.unwrap_or(header_uid);
    let expected_gid = rec.gid.unwrap_or(header_gid);

    match check_regular_file_status(
        &target.dest_path,
        expected_size,
        expected_mode,
        expected_uid,
        expected_gid,
        Some(expected_sha256),
    )? {
        FileStatus::Identical => {
            state.skipped += 1;
        }
        FileStatus::Missing => {
            if let Some(parent) = target.dest_path.parent() {
                ensure_dir_all_contained(target_root, parent, 0o755)?;
            }
            extract_and_verify_stream(
                entry,
                &target.dest_path,
                Some(expected_sha256),
                Some(expected_size),
            )?;
            apply_mode_and_owner(&target.dest_path, expected_mode, expected_uid, expected_gid)?;
            state.created += 1;
        }
        FileStatus::Changed => {
            if let Ok(m) = fs::symlink_metadata(&target.dest_path) {
                if m.file_type().is_symlink() {
                    fs::remove_file(&target.dest_path).map_err(|e| {
                        format!("Failed to remove symlink {:?}: {}", target.dest_path, e)
                    })?;
                } else if m.file_type().is_dir() {
                    fs::remove_dir(&target.dest_path).map_err(|e| {
                        format!(
                            "Cannot replace non-empty directory {:?} with regular file: {}",
                            target.dest_path, e
                        )
                    })?;
                }
            }
            extract_and_verify_stream(
                entry,
                &target.dest_path,
                Some(expected_sha256),
                Some(expected_size),
            )?;
            apply_mode_and_owner(&target.dest_path, expected_mode, expected_uid, expected_gid)?;
            state.updated += 1;
        }
    }
    state.ledger_entries.insert(
        target.relocated.clone(),
        LedgerEntry {
            entry_type: LedgerEntryType::File,
            mode: Some(expected_mode.to_string()),
            uid: Some(expected_uid),
            gid: Some(expected_gid),
            size: Some(expected_size),
            digest: Some(format!("sha256:{}", expected_sha256)),
            path: target.relocated.clone(),
        },
    );
    state.owned_files.insert(target.relocated);
    Ok(())
}

fn apply_deferred_hardlinks(target_root: &Path, state: &mut ApplyState) -> Result<(), String> {
    let deferred = std::mem::take(&mut state.deferred_hardlinks);
    for (dest_path, target_path) in deferred {
        ensure_contained_parent(target_root, &dest_path)?;
        ensure_contained_parent(target_root, &target_path)?;
        let target_meta = fs::symlink_metadata(&target_path).map_err(|e| {
            format!(
                "Hardlink target {:?} missing for {:?}: {}",
                target_path, dest_path, e
            )
        })?;
        let dest_existing = fs::symlink_metadata(&dest_path);
        match dest_existing {
            Ok(dm) if dm.dev() == target_meta.dev() && dm.ino() == target_meta.ino() => {
                state.skipped += 1;
            }
            Ok(dm) => {
                if dm.file_type().is_dir() {
                    fs::remove_dir(&dest_path).map_err(|e| {
                        format!(
                            "Refusing to replace non-empty directory {:?} with hardlink: {}",
                            dest_path, e
                        )
                    })?;
                } else {
                    fs::remove_file(&dest_path).map_err(|e| {
                        format!("Failed to remove existing file {:?}: {}", dest_path, e)
                    })?;
                }
                fs::hard_link(&target_path, &dest_path).map_err(|e| {
                    format!(
                        "Failed to create hardlink {:?} -> {:?}: {}",
                        dest_path, target_path, e
                    )
                })?;
                state.updated += 1;
            }
            Err(_) => {
                if let Some(parent) = dest_path.parent() {
                    ensure_dir_all_contained(target_root, parent, 0o755)?;
                }
                fs::hard_link(&target_path, &dest_path).map_err(|e| {
                    format!(
                        "Failed to create hardlink {:?} -> {:?}: {}",
                        dest_path, target_path, e
                    )
                })?;
                state.created += 1;
            }
        }
    }
    Ok(())
}

fn retire_removed_files(
    target_root: &Path,
    db_dir: &Path,
    db_path: &Path,
    pkg_name: &str,
    owned_files: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let mut retired_files: Vec<String> = Vec::new();
    if !db_path.exists() {
        return Ok(retired_files);
    }
    let old_raw = fs::read_to_string(db_path)
        .map_err(|e| format!("Failed to read existing {:?}: {}", db_path, e))?;
    let parsed_old = parse_pkg_files_ledger(&old_raw)?;
    let mut to_retire: Vec<String> = Vec::new();
    for entry in parsed_old.entries {
        if entry.entry_type == LedgerEntryType::Dir {
            continue;
        }
        if !entry.path.is_empty() && !owned_files.contains(&entry.path) {
            to_retire.push(entry.path);
        }
    }
    if !to_retire.is_empty() {
        let shared_paths = collect_other_pkg_files(db_dir, pkg_name)?;
        let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
        for rel in to_retire {
            if shared_paths.contains(&rel) {
                continue;
            }
            let full_path = target_root.join(&rel);
            if fs::symlink_metadata(&full_path).is_ok() {
                fs::remove_file(&full_path)
                    .map_err(|e| format!("Failed to remove retired file {:?}: {}", full_path, e))?;
            }
            retired_files.push(rel.clone());
            collect_candidate_dirs(&rel, &mut candidate_dirs);
        }
        let _ = prune_empty_dirs(target_root, candidate_dirs);
    }
    Ok(retired_files)
}

pub fn apply_package_tarball(
    tarball_path: &Path,
    target_root: &Path,
) -> Result<InstallReport, String> {
    let meta = read_tar_metadata(tarball_path)?;
    apply_package_tarball_with_meta(tarball_path, target_root, &meta)
}

pub fn apply_package_tarball_with_meta(
    tarball_path: &Path,
    target_root: &Path,
    meta: &TarMetadata,
) -> Result<InstallReport, String> {
    let pkg_name = meta
        .pkg_manifest
        .package
        .name
        .clone()
        .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
    let pkg_version = meta.pkg_manifest.package.version_string();
    validate_pkg_name(&pkg_name)?;
    validate_pkg_version(&pkg_version)?;

    let mut record_map: HashMap<String, &FileRecord> = HashMap::new();
    for rec in &meta.files_manifest.files {
        let clean = sanitize_rel_path(&rec.path)?;
        record_map.insert(clean, rec);
    }

    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let mut state = ApplyState::default();

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?;

    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| format!("Failed to read tarball entry: {}", e))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("Failed to read entry path: {}", e))?
            .to_string_lossy()
            .to_string();
        let rel_path = sanitize_rel_path(&raw_path)?;

        if rel_path.is_empty() || rel_path == "meta" || rel_path.starts_with("meta/") {
            continue;
        }

        let entry_type = entry.header().entry_type();
        if entry_type == EntryType::Symlink && is_usrmerge_compat_link(&rel_path) {
            continue;
        }

        let relocated = relocate_install_path(&rel_path);
        let dest_path = target_root.join(&relocated);
        ensure_contained_parent(target_root, &dest_path)?;
        let target = TargetEntry {
            rel_path: &rel_path,
            relocated,
            dest_path,
        };

        if entry_type == EntryType::Directory {
            apply_directory(&entry, target, target_root, &record_map, &mut state)?;
            continue;
        }

        // Enforce that every non-directory payload entry is declared in meta/files.toml
        let rec = record_map.get(&rel_path).copied().ok_or_else(|| {
            format!(
                "Package integrity failure: undeclared entry '{}' not in meta/files.toml",
                rel_path
            )
        })?;

        if entry_type == EntryType::Symlink {
            apply_symlink(&entry, target, target_root, rec, &mut state)?;
        } else if entry_type == EntryType::Link {
            if rec.file_type != "hardlink" {
                return Err(format!(
                    "Package integrity failure: tar hardlink '{}' declared as type '{}'",
                    rel_path, rec.file_type
                ));
            }
            let link_target_raw = entry
                .link_name()
                .map_err(|e| format!("Failed to read hardlink target for {}: {}", rel_path, e))?
                .ok_or_else(|| format!("Hardlink '{}' has no link target", rel_path))?;
            let target_sanitized = sanitize_rel_path(&link_target_raw.to_string_lossy())?;
            let target_rel = relocate_install_path(&target_sanitized);
            let target_abs = target_root.join(&target_rel);
            ensure_contained_parent(target_root, &target_abs)?;
            state
                .deferred_hardlinks
                .push((target.dest_path, target_abs));
            state.ledger_entries.insert(
                target.relocated.clone(),
                LedgerEntry {
                    entry_type: LedgerEntryType::Hardlink,
                    mode: None,
                    uid: None,
                    gid: None,
                    size: None,
                    digest: Some(format!("target:{}", target_rel)),
                    path: target.relocated.clone(),
                },
            );
            state.owned_files.insert(target.relocated);
        } else if entry_type == EntryType::Regular || entry_type == EntryType::GNUSparse {
            apply_regular_file(&mut entry, target, target_root, rec, &mut state)?;
        } else {
            return Err(format!(
                "Package integrity failure: unsupported tar entry type {:?} for '{}'",
                entry_type, rel_path
            ));
        }
    }

    // Apply deferred hardlinks after all regular files are in place
    apply_deferred_hardlinks(target_root, &mut state)?;

    // Remove retired files from previous version of this package (F-06)
    let db_dir = target_root.join("usr/lib/freeside/db");
    let db_path = db_dir.join(format!("{}.files", pkg_name));
    let retired_files = retire_removed_files(
        target_root,
        &db_dir,
        &db_path,
        &pkg_name,
        &state.owned_files,
    )?;

    // Write /usr/lib/freeside/db/<pkg>.files and <pkg>.manifest
    let entries_vec: Vec<LedgerEntry> = state.ledger_entries.into_values().collect();
    let db_content = format_pkg_files_ledger(&entries_vec);
    write_atomic_bytes(&db_path, db_content.as_bytes())?;
    let manifest_db_path = db_dir.join(format!("{}.manifest", pkg_name));
    write_atomic_bytes(&manifest_db_path, meta.pkg_manifest_raw.as_bytes())?;

    Ok(InstallReport {
        pkg_name,
        pkg_version,
        created: state.created,
        updated: state.updated,
        skipped: state.skipped,
        owned_files: state.owned_files.into_iter().collect(),
        retired_files,
    })
}

fn collect_other_pkg_files(db_dir: &Path, exclude_pkg: &str) -> Result<HashSet<String>, String> {
    let mut shared_paths: HashSet<String> = HashSet::new();
    let target_filename = format!("{}.files", exclude_pkg);
    if db_dir.exists() {
        for entry in fs::read_dir(db_dir)
            .map_err(|e| format!("Failed to read db dir {:?}: {}", db_dir, e))?
        {
            let entry = entry.map_err(|e| format!("Failed to read db entry: {}", e))?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname == target_filename || !fname.ends_with(".files") {
                continue;
            }
            let content = fs::read_to_string(entry.path())
                .map_err(|e| format!("Failed to read {:?}: {}", entry.path(), e))?;
            let parsed = parse_pkg_files_ledger(&content)?;
            for item in parsed.entries {
                if item.entry_type == LedgerEntryType::Dir {
                    continue;
                }
                if !item.path.is_empty() {
                    shared_paths.insert(item.path);
                }
            }
        }
    }
    Ok(shared_paths)
}

fn collect_candidate_dirs(rel: &str, candidate_dirs: &mut BTreeSet<String>) {
    let mut cur = Path::new(rel).parent();
    while let Some(parent) = cur {
        let p_str = parent.to_string_lossy().to_string();
        if is_protected_dir(&p_str) {
            break;
        }
        candidate_dirs.insert(p_str);
        cur = parent.parent();
    }
}

fn prune_empty_dirs(target_root: &Path, candidate_dirs: BTreeSet<String>) -> u64 {
    let mut dirs_vec: Vec<String> = candidate_dirs.into_iter().collect();
    dirs_vec.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));

    let mut pruned_dirs: u64 = 0;
    for rel_dir in dirs_vec {
        if is_protected_dir(&rel_dir) {
            continue;
        }
        let full_dir = target_root.join(&rel_dir);
        if let Ok(mut rd) = fs::read_dir(&full_dir)
            && rd.next().is_none()
            && fs::remove_dir(&full_dir).is_ok()
        {
            pruned_dirs += 1;
        }
    }
    pruned_dirs
}

pub fn remove_package(pkg_name: &str, target_root: &Path) -> Result<RemoveReport, String> {
    validate_pkg_name(pkg_name)?;
    let db_dir = target_root.join("usr/lib/freeside/db");
    let pkg_db_path = db_dir.join(format!("{}.files", pkg_name));

    if !pkg_db_path.exists() {
        return Err(format!(
            "Package '{}' is not tracked in {:?}",
            pkg_name, pkg_db_path
        ));
    }

    let pkg_files_raw = fs::read_to_string(&pkg_db_path)
        .map_err(|e| format!("Failed to read {:?}: {}", pkg_db_path, e))?;

    let shared_paths = collect_other_pkg_files(&db_dir, pkg_name)?;

    let mut removed_files: u64 = 0;
    let mut kept_shared_files: u64 = 0;
    let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
    let mut removed_paths: Vec<String> = Vec::new();

    let parsed_pkg = parse_pkg_files_ledger(&pkg_files_raw)?;
    for entry in parsed_pkg.entries {
        if entry.entry_type == LedgerEntryType::Dir {
            continue;
        }
        let rel = entry.path;
        if rel.is_empty() {
            continue;
        }
        if shared_paths.contains(&rel) {
            kept_shared_files += 1;
            continue;
        }

        let full_path = target_root.join(&rel);
        if fs::symlink_metadata(&full_path).is_ok() {
            fs::remove_file(&full_path)
                .map_err(|e| format!("Failed to remove {:?}: {}", full_path, e))?;
            removed_files += 1;
        }
        removed_paths.push(rel.clone());

        collect_candidate_dirs(&rel, &mut candidate_dirs);
    }

    fs::remove_file(&pkg_db_path)
        .map_err(|e| format!("Failed to remove db ledger {:?}: {}", pkg_db_path, e))?;
    let manifest_db_path = db_dir.join(format!("{}.manifest", pkg_name));
    if let Err(e) = fs::remove_file(&manifest_db_path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(format!(
            "Failed to remove db manifest {:?}: {}",
            manifest_db_path, e
        ));
    }

    let pruned_dirs = prune_empty_dirs(target_root, candidate_dirs);

    Ok(RemoveReport {
        pkg_name: pkg_name.to_string(),
        removed_files,
        kept_shared_files,
        pruned_dirs,
        removed_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::crypto::encode_hex;
    use crate::package::test_helpers::{make_test_dir, test_uid_gid};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};

    #[test]
    fn test_check_regular_file_status_missing() {
        match check_regular_file_status(
            Path::new("/nonexistent/path"),
            100,
            "0755",
            0,
            0,
            Some("abc123"),
        )
        .unwrap()
        {
            FileStatus::Missing => {}
            _ => panic!("Expected FileStatus::Missing"),
        }
    }

    #[test]
    fn test_check_regular_file_status_identical() {
        let dir = make_test_dir("status_identical");
        let file_path = dir.join("testfile");
        let content = b"identical content";
        fs::write(&file_path, content).unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
        let meta = fs::metadata(&file_path).unwrap();
        let mode_str = format!("{:04o}", meta.mode() & 0o7777);

        match check_regular_file_status(
            &file_path,
            content.len() as u64,
            &mode_str,
            meta.uid(),
            meta.gid(),
            Some(&hash),
        )
        .unwrap()
        {
            FileStatus::Identical => {}
            FileStatus::Changed => panic!("Expected identical, got changed"),
            FileStatus::Missing => panic!("Expected identical, got missing"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_regular_file_status_changed_size() {
        let dir = make_test_dir("status_size");
        let file_path = dir.join("testfile");
        fs::write(&file_path, b"short").unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        let mode_str = format!("{:04o}", meta.mode() & 0o7777);

        match check_regular_file_status(
            &file_path,
            99999,
            &mode_str,
            meta.uid(),
            meta.gid(),
            Some("doesntmatter"),
        )
        .unwrap()
        {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_regular_file_status_changed_sha256() {
        let dir = make_test_dir("status_sha256");
        let file_path = dir.join("testfile");
        let content = b"some data";
        fs::write(&file_path, content).unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        let mode_str = format!("{:04o}", meta.mode() & 0o7777);

        match check_regular_file_status(
            &file_path,
            content.len() as u64,
            &mode_str,
            meta.uid(),
            meta.gid(),
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        )
        .unwrap()
        {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_regular_file_status_changed_mode() {
        let dir = make_test_dir("status_mode");
        let file_path = dir.join("testfile");
        let content = b"mode test";
        fs::write(&file_path, content).unwrap();
        fs::set_permissions(&file_path, Permissions::from_mode(0o644)).unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
        let meta = fs::metadata(&file_path).unwrap();

        match check_regular_file_status(
            &file_path,
            content.len() as u64,
            "0755",
            meta.uid(),
            meta.gid(),
            Some(&hash),
        )
        .unwrap()
        {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_file_metadata_permissions() {
        let dir = make_test_dir("apply_meta");
        let file_path = dir.join("testbin");
        fs::write(&file_path, b"binary").unwrap();
        fs::set_permissions(&file_path, Permissions::from_mode(0o644)).unwrap();

        let (uid, gid) = test_uid_gid();
        apply_mode_and_owner(&file_path, "0755", uid, gid).unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o755);

        fs::remove_dir_all(&dir).unwrap();
    }

    fn build_rich_test_tarball(dest: &Path, pkg_name: &str, pkg_version: &str) {
        let (uid, gid) = test_uid_gid();
        let bin_bytes = b"#!/bin/sh\necho rich\n";
        let cfg_bytes = b"setting=1\n";

        let bin_hash = encode_hex(&Sha256::digest(bin_bytes));
        let cfg_hash = encode_hex(&Sha256::digest(cfg_bytes));

        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\n\
             description = \"rich test\"\ndependencies = []\n",
            pkg_name, pkg_version
        );
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/rich\"\ntype = \"file\"\nsha256 = \"{}\"\n\
             size = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n\n\
             [[files]]\npath = \"./usr/bin/rich-hard\"\ntype = \"hardlink\"\ntarget = \"./usr/bin/rich\"\n\n\
             [[files]]\npath = \"./usr/bin/rich-sym\"\ntype = \"symlink\"\ntarget = \"rich\"\nuid = {}\ngid = {}\n\n\
             [[files]]\npath = \"./usr/bin/dangling\"\ntype = \"symlink\"\ntarget = \"/nonexistent/target\"\nuid = {}\ngid = {}\n\n\
             [[files]]\npath = \"./etc/richpkg/rich.conf\"\ntype = \"file\"\nsha256 = \"{}\"\n\
             size = {}\nmode = \"0644\"\nuid = {}\ngid = {}\n",
            bin_hash,
            bin_bytes.len(),
            uid,
            gid,
            uid,
            gid,
            uid,
            gid,
            cfg_hash,
            cfg_bytes.len(),
            uid,
            gid,
        );

        let out_file = File::create(dest).unwrap();
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let mut h = tar::Header::new_gnu();
        let mb = manifest.as_bytes();
        h.set_size(mb.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "meta/package.manifest", mb)
            .unwrap();

        let mut h = tar::Header::new_gnu();
        let fb = files_toml.as_bytes();
        h.set_size(fb.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder.append_data(&mut h, "meta/files.toml", fb).unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_size(bin_bytes.len() as u64);
        h.set_mode(0o755);
        h.set_uid(uid as u64);
        h.set_gid(gid as u64);
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/rich", &bin_bytes[..])
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Link);
        h.set_size(0);
        h.set_link_name("./usr/bin/rich").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/rich-hard", &[][..])
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_link_name("rich").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/rich-sym", &[][..])
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_link_name("/nonexistent/target").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/dangling", &[][..])
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_size(cfg_bytes.len() as u64);
        h.set_mode(0o644);
        h.set_uid(uid as u64);
        h.set_gid(gid as u64);
        h.set_cksum();
        builder
            .append_data(&mut h, "./etc/richpkg/rich.conf", &cfg_bytes[..])
            .unwrap();

        builder.finish().unwrap();
    }

    #[test]
    fn test_apply_package_tarball_single_pass_links_relocation_and_db() {
        let dir = make_test_dir("single_pass_rich");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let tarball = dir.join("richpkg-1.0.0-1.tar.gz");
        build_rich_test_tarball(&tarball, "richpkg", "1.0.0");

        let report1 = apply_package_tarball(&tarball, &root).unwrap();
        assert_eq!(report1.created, 5);
        assert_eq!(report1.updated, 0);
        assert_eq!(report1.skipped, 0);

        let bin_meta = fs::metadata(root.join("usr/bin/rich")).unwrap();
        let hard_meta = fs::metadata(root.join("usr/bin/rich-hard")).unwrap();
        assert_eq!(bin_meta.ino(), hard_meta.ino());

        assert_eq!(
            fs::read_link(root.join("usr/bin/rich-sym")).unwrap(),
            PathBuf::from("rich")
        );
        assert_eq!(
            fs::read_link(root.join("usr/bin/dangling")).unwrap(),
            PathBuf::from("/nonexistent/target")
        );

        assert!(!root.join("etc/richpkg/rich.conf").exists());
        assert_eq!(
            fs::read_to_string(root.join("usr/share/freeside/etc/richpkg/rich.conf")).unwrap(),
            "setting=1\n"
        );

        let db_file = root.join("usr/lib/freeside/db/richpkg.files");
        assert!(db_file.exists());
        let db_raw = fs::read_to_string(&db_file).unwrap();
        let db_lines: Vec<&str> = db_raw.lines().collect();
        assert_eq!(db_lines[0], "# package-db version: 2");
        let parsed = parse_pkg_files_ledger(&db_raw).unwrap();
        assert_eq!(parsed.version, 2);
        let paths: Vec<&str> = parsed.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "usr/bin/dangling",
                "usr/bin/rich",
                "usr/bin/rich-hard",
                "usr/bin/rich-sym",
                "usr/share/freeside/etc/richpkg/rich.conf",
            ]
        );
        assert_eq!(parsed.entries[0].entry_type, LedgerEntryType::Symlink);
        assert_eq!(
            parsed.entries[0].digest.as_deref(),
            Some("target:/nonexistent/target")
        );
        assert_eq!(parsed.entries[1].entry_type, LedgerEntryType::File);
        assert_eq!(parsed.entries[2].entry_type, LedgerEntryType::Hardlink);
        assert_eq!(
            parsed.entries[2].digest.as_deref(),
            Some("target:usr/bin/rich")
        );
        assert_eq!(parsed.entries[3].entry_type, LedgerEntryType::Symlink);
        assert_eq!(parsed.entries[3].digest.as_deref(), Some("target:rich"));
        assert_eq!(parsed.entries[4].entry_type, LedgerEntryType::File);

        let report2 = apply_package_tarball(&tarball, &root).unwrap();
        assert_eq!(report2.created, 0);
        assert_eq!(report2.updated, 0);
        assert_eq!(report2.skipped, 5);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_remove_package_respects_shared_files_and_prunes_empty_dirs() {
        let dir = make_test_dir("remove_pkg");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let tarball = dir.join("richpkg-1.0.0-1.tar.gz");
        build_rich_test_tarball(&tarball, "richpkg", "1.0.0");
        apply_package_tarball(&tarball, &root).unwrap();

        let other_db = root.join("usr/lib/freeside/db/otherpkg.files");
        fs::write(&other_db, "usr/bin/rich\n").unwrap();

        let rem = remove_package("richpkg", &root).unwrap();
        assert_eq!(rem.kept_shared_files, 1);
        assert_eq!(rem.removed_files, 4);
        assert!(rem.pruned_dirs >= 1);

        assert!(root.join("usr/bin/rich").exists());
        assert!(fs::symlink_metadata(root.join("usr/bin/rich-hard")).is_err());
        assert!(fs::symlink_metadata(root.join("usr/bin/rich-sym")).is_err());
        assert!(fs::symlink_metadata(root.join("usr/bin/dangling")).is_err());
        assert!(
            !root
                .join("usr/share/freeside/etc/richpkg/rich.conf")
                .exists()
        );

        assert!(!root.join("usr/share/freeside/etc/richpkg").exists());
        assert!(root.join("usr/share/freeside/etc").exists());
        assert!(root.join("usr/bin").exists());

        assert!(!root.join("usr/lib/freeside/db/richpkg.files").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_package_tarball_rejects_parent_dir_traversal() {
        let dir = make_test_dir("reject_traversal");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let tarball = dir.join("evil-1.0.0-1.tar.gz");
        let (uid, gid) = test_uid_gid();
        let payload = b"evil";
        let hash = encode_hex(&Sha256::digest(payload));
        let manifest = "[package]\nname = \"evil\"\nversion = \"1.0.0\"\ndescription = \"evil\"\ndependencies = []\n";
        let files_toml = format!(
            "[[files]]\npath = \"../../etc/shadow\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0644\"\nuid = {}\ngid = {}\n",
            hash,
            payload.len(),
            uid,
            gid
        );

        {
            let out_file = File::create(&tarball).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (name, data) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, name, data).unwrap();
            }
            let mut h = tar::Header::new_gnu();
            h.set_size(payload.len() as u64);
            h.set_mode(0o644);
            h.as_gnu_mut().unwrap().name[..16].copy_from_slice(b"../../etc/shadow");
            h.set_cksum();
            builder.append(&h, &payload[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = apply_package_tarball(&tarball, &root).unwrap_err();
        assert!(
            err.contains("traversal") || err.contains(".."),
            "unexpected error: {}",
            err
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_package_tarball_rejects_undeclared_file_and_bad_sha256() {
        let dir = make_test_dir("reject_undeclared_and_sha");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let (uid, gid) = test_uid_gid();
        let tarball = dir.join("badsha-1.0.0-1.tar.gz");
        let manifest = "[package]\nname = \"badsha\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/a\"\ntype = \"file\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\nsize = 4\nmode = \"0755\"\nuid = {}\ngid = {}\n",
            uid, gid
        );
        {
            let out_file = File::create(&tarball).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (name, data) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
                ("usr/bin/a", b"good".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o755);
                h.set_cksum();
                builder.append_data(&mut h, name, data).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = apply_package_tarball(&tarball, &root).unwrap_err();
        assert!(
            err.contains("integrity failure"),
            "unexpected error: {}",
            err
        );
        assert!(!root.join("usr/bin/a").exists());

        let tarball2 = dir.join("undeclared-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tarball2).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (name, data) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", b"files = []\n".as_slice()),
                ("usr/bin/sneaky", b"hi".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o755);
                h.set_cksum();
                builder.append_data(&mut h, name, data).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err2 = apply_package_tarball(&tarball2, &root).unwrap_err();
        assert!(
            err2.contains("undeclared entry"),
            "unexpected error: {}",
            err2
        );
        assert!(!root.join("usr/bin/sneaky").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_mode_and_owner_preserves_setuid_bit() {
        let dir = make_test_dir("setuid_preserve");
        let file_path = dir.join("suid_bin");
        fs::write(&file_path, b"bin").unwrap();
        let (uid, gid) = test_uid_gid();

        apply_mode_and_owner(&file_path, "4755", uid, gid).unwrap();
        let mode = fs::metadata(&file_path).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o4755);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_upgrade_removes_retired_files_unless_shared() {
        let dir = make_test_dir("upgrade_retire");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        let (uid, gid) = test_uid_gid();

        let make_pkg = |path: &Path, name: &str, ver: &str, files: &[(&str, &[u8])]| {
            let mut files_toml = String::new();
            let mut entries_data = Vec::new();
            for (rel, content) in files {
                let h = encode_hex(&Sha256::digest(content));
                files_toml.push_str(&format!(
                    "[[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
                    rel, h, content.len(), uid, gid
                ));
                entries_data.push((*rel, *content));
            }
            let manifest = format!(
                "[package]\nname = \"{}\"\nversion = \"{}\"\ndescription = \"x\"\ndependencies = []\n",
                name, ver
            );
            let out_file = File::create(path).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(d.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, n, d).unwrap();
            }
            for (rel, content) in entries_data {
                let mut h = tar::Header::new_gnu();
                h.set_size(content.len() as u64);
                h.set_mode(0o755);
                h.set_cksum();
                builder.append_data(&mut h, rel, content).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        };

        let other_tb = dir.join("other-1.0.0-1.tar.gz");
        make_pkg(
            &other_tb,
            "other",
            "1.0.0",
            &[("usr/share/shared.txt", b"shared")],
        );
        apply_package_tarball(&other_tb, &root).unwrap();

        let v1_tb = dir.join("app-1.0.0-1.tar.gz");
        make_pkg(
            &v1_tb,
            "app",
            "1.0.0",
            &[
                ("usr/bin/old", b"v1"),
                ("usr/lib/app/old.so", b"so1"),
                ("usr/share/shared.txt", b"shared"),
            ],
        );
        apply_package_tarball(&v1_tb, &root).unwrap();

        let v2_tb = dir.join("app-2.0.0-1.tar.gz");
        make_pkg(&v2_tb, "app", "2.0.0", &[("usr/bin/new", b"v2")]);
        let report = apply_package_tarball(&v2_tb, &root).unwrap();

        assert!(root.join("usr/bin/new").exists());
        assert!(!root.join("usr/bin/old").exists());
        assert!(!root.join("usr/lib/app/old.so").exists());
        assert!(!root.join("usr/lib/app").exists());
        assert!(root.join("usr/share/shared.txt").exists());
        assert!(report.retired_files.contains(&"usr/bin/old".to_string()));
        assert!(
            report
                .retired_files
                .contains(&"usr/lib/app/old.so".to_string())
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_sanitize_rel_path_rejects_control_chars_and_fifo_rejected() {
        assert!(sanitize_rel_path("usr/bin/ok\nnewline").is_err());
        assert!(sanitize_rel_path("usr/bin/ok\rcr").is_err());

        let dir = make_test_dir("reject_fifo");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        let (uid, gid) = test_uid_gid();
        let tarball = dir.join("fifo-1.0.0-1.tar.gz");
        let manifest = "[package]\nname = \"fifo\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/pipe\"\ntype = \"file\"\nsha256 = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"\nsize = 0\nmode = \"0644\"\nuid = {}\ngid = {}\n",
            uid, gid
        );
        {
            let out_file = File::create(&tarball).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (name, data) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, name, data).unwrap();
            }
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(EntryType::Fifo);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_cksum();
            builder
                .append_data(&mut h, "usr/bin/pipe", &[][..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let err = apply_package_tarball(&tarball, &root).unwrap_err();
        assert!(err.contains("unsupported tar entry type"), "got: {}", err);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_package_tarball_rejects_missing_sha256_type_mismatch_and_hardlink_symlink_escape()
    {
        let dir = make_test_dir("reject_r4");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let manifest = "[package]\nname = \"r4test\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";

        let tb_nosha = dir.join("nosha-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tb_nosha).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let files_toml =
                "[[files]]\npath = \"./usr/bin/a\"\ntype = \"file\"\nsize = 2\nmode = \"0755\"\n";
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
                ("usr/bin/a", b"hi".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(d.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, n, d).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        let err1 = apply_package_tarball(&tb_nosha, &root).unwrap_err();
        assert!(err1.contains("missing sha256"), "got: {}", err1);

        let tb_mismatch = dir.join("mismatch-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tb_mismatch).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let hash = encode_hex(&Sha256::digest(b"hi"));
            let files_toml = format!(
                "[[files]]\npath = \"./usr/bin/a\"\ntype = \"symlink\"\nsha256 = \"{}\"\nsize = 2\n",
                hash
            );
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
                ("usr/bin/a", b"hi".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(d.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, n, d).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        let err2 = apply_package_tarball(&tb_mismatch, &root).unwrap_err();
        assert!(err2.contains("declared as type 'symlink'"), "got: {}", err2);

        let tb_hl_escape = dir.join("hlescape-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tb_hl_escape).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let hash = encode_hex(&Sha256::digest(b"hi"));
            let files_toml = format!(
                "[[files]]\npath = \"./usr/bin/real\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = 2\n\n\
                 [[files]]\npath = \"./usr/escape/hl\"\ntype = \"hardlink\"\ntarget = \"./usr/bin/real\"\n\n\
                 [[files]]\npath = \"./usr/escape\"\ntype = \"symlink\"\ntarget = \"{}\"\n",
                hash,
                outside.display()
            );
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
                ("usr/bin/real", b"hi".as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(d.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                builder.append_data(&mut h, n, d).unwrap();
            }
            let mut h_hl = tar::Header::new_gnu();
            h_hl.set_entry_type(EntryType::Link);
            h_hl.set_size(0);
            h_hl.set_link_name("./usr/bin/real").unwrap();
            h_hl.set_cksum();
            builder
                .append_data(&mut h_hl, "usr/escape/hl", &[][..])
                .unwrap();

            let mut h_sym = tar::Header::new_gnu();
            h_sym.set_entry_type(EntryType::Symlink);
            h_sym.set_size(0);
            h_sym.set_link_name(&outside).unwrap();
            h_sym.set_cksum();
            builder
                .append_data(&mut h_sym, "usr/escape", &[][..])
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        let err3 = apply_package_tarball(&tb_hl_escape, &root).unwrap_err();
        assert!(err3.contains("intermediate symlink"), "got: {}", err3);
        assert!(!outside.join("hl").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_relocate_install_path_normalizes_etc_and_usrmerge() {
        assert_eq!(relocate_install_path("etc"), "usr/share/freeside/etc");
        assert_eq!(
            relocate_install_path("etc/os-release"),
            "usr/share/freeside/etc/os-release"
        );
        assert_eq!(relocate_install_path("usr/sbin"), "usr/bin");
        assert_eq!(relocate_install_path("usr/sbin/getcap"), "usr/bin/getcap");
        assert_eq!(relocate_install_path("sbin/init"), "usr/bin/init");
        assert_eq!(relocate_install_path("bin/sh"), "usr/bin/sh");
        assert_eq!(
            relocate_install_path("usr/lib64/libc.so"),
            "usr/lib/libc.so"
        );
        assert_eq!(relocate_install_path("lib64/ld.so"), "usr/lib/ld.so");
        assert_eq!(relocate_install_path("lib/libfoo.so"), "usr/lib/libfoo.so");
        assert_eq!(relocate_install_path("usr/bin/ls"), "usr/bin/ls");
        assert_eq!(relocate_install_path("usr/share/doc/a"), "usr/share/doc/a");
    }

    #[test]
    fn test_install_usrmerge_usr_sbin_into_symlinked_rootfs() {
        let dir = make_test_dir("usrmerge_sbin");
        let root = dir.join("rootfs");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/lib/freeside/db")).unwrap();
        std::os::unix::fs::symlink("bin", root.join("usr/sbin")).unwrap();

        fs::write(
            root.join("usr/lib/freeside/db/libcap.files"),
            "usr/sbin/getcap\n",
        )
        .unwrap();

        let (uid, gid) = test_uid_gid();
        let content = b"getcap-bin";
        let h = encode_hex(&Sha256::digest(content));
        let files_toml = format!(
            "[[files]]\npath = \"./usr/sbin/getcap\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
            h,
            content.len(),
            uid,
            gid
        );
        let manifest = "[package]\nname = \"libcap\"\nversion = \"2.78\"\ndescription = \"x\"\ndependencies = []\n";

        let tb = dir.join("libcap-2.78-1.tar.gz");
        {
            let out_file = File::create(&tb).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(d.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, n, d).unwrap();
            }
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_mode(0o755);
            dir_hdr.set_size(0);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "usr/sbin", &[][..])
                .unwrap();

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(content.len() as u64);
            file_hdr.set_mode(0o755);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "usr/sbin/getcap", &content[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let report = apply_package_tarball(&tb, &root).unwrap();
        assert_eq!(report.owned_files, vec!["usr/bin/getcap".to_string()]);
        assert!(report.retired_files.is_empty());
        assert_eq!(
            fs::read(root.join("usr/bin/getcap")).unwrap(),
            b"getcap-bin"
        );
        assert!(
            fs::symlink_metadata(root.join("usr/sbin"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let db_raw = fs::read_to_string(root.join("usr/lib/freeside/db/libcap.files")).unwrap();
        let expected_db = format!(
            "# package-db version: 2\nd\t0755\t0\t0\t-\t-\tusr/bin\nf\t0755\t{}\t{}\t{}\tsha256:{}\tusr/bin/getcap\n",
            uid,
            gid,
            content.len(),
            h
        );
        assert_eq!(db_raw, expected_db);
        assert!(root.join("usr/lib/freeside/db/libcap.manifest").is_file());

        let rm = remove_package("libcap", &root).unwrap();
        assert_eq!(rm.removed_files, 1);
        assert!(!root.join("usr/lib/freeside/db/libcap.files").exists());
        assert!(!root.join("usr/lib/freeside/db/libcap.manifest").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_apply_package_tarball_applies_and_repairs_directory_modes() {
        let dir = make_test_dir("dir_modes");
        let root = dir.join("rootfs");
        let existing_dir = root.join("usr/lib/x86_64-freeside-linux-musl");
        fs::create_dir_all(&existing_dir).unwrap();
        fs::set_permissions(&existing_dir, Permissions::from_mode(0o700)).unwrap();

        let (uid, gid) = test_uid_gid();
        let content = b"libunwind";
        let h = encode_hex(&Sha256::digest(content));
        let files_toml = format!(
            "[[files]]\npath = \"./usr/lib/x86_64-freeside-linux-musl/libunwind.so.1\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n\n[[files]]\npath = \"./usr/share/implicit/parent/note.txt\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0644\"\nuid = {}\ngid = {}\n",
            h,
            content.len(),
            uid,
            gid,
            h,
            content.len(),
            uid,
            gid
        );
        let manifest = "[package]\nname = \"llvm\"\nversion = \"23.1.8\"\ndescription = \"x\"\ndependencies = []\n";

        let tb = dir.join("llvm-23.1.8-1.tar.gz");
        {
            let out_file = File::create(&tb).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(d.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, n, d).unwrap();
            }
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_mode(0o755);
            dir_hdr.set_size(0);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "usr/lib/x86_64-freeside-linux-musl", &[][..])
                .unwrap();

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(content.len() as u64);
            file_hdr.set_mode(0o755);
            file_hdr.set_cksum();
            builder
                .append_data(
                    &mut file_hdr,
                    "usr/lib/x86_64-freeside-linux-musl/libunwind.so.1",
                    &content[..],
                )
                .unwrap();

            let mut file_hdr2 = tar::Header::new_gnu();
            file_hdr2.set_size(content.len() as u64);
            file_hdr2.set_mode(0o644);
            file_hdr2.set_cksum();
            builder
                .append_data(
                    &mut file_hdr2,
                    "usr/share/implicit/parent/note.txt",
                    &content[..],
                )
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        apply_package_tarball(&tb, &root).unwrap();

        let repaired_mode = fs::metadata(&existing_dir).unwrap().mode() & 0o7777;
        assert_eq!(repaired_mode, 0o755);

        let implicit_mode = fs::metadata(root.join("usr/share/implicit/parent"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(implicit_mode, 0o755);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_remove_and_upgrade_with_v2_dir_rows_no_eisdir() {
        let dir = make_test_dir("v2_dir_eisdir");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let (uid, gid) = test_uid_gid();
        let v1_bytes = b"v1-tool";
        let v1_sha = encode_hex(&Sha256::digest(v1_bytes));
        let v2_bytes = b"v2-tool";
        let v2_sha = encode_hex(&Sha256::digest(v2_bytes));

        let build_pkg = |tb_path: &Path,
                         dir_path: &str,
                         file_path: &str,
                         content: &[u8],
                         sha: &str| {
            let files_toml = format!(
                "[[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
                file_path,
                sha,
                content.len(),
                uid,
                gid
            );
            let manifest = "[package]\nname = \"dirpkg\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";
            let out_file = File::create(tb_path).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            for (n, d) in [
                ("meta/package.manifest", manifest.as_bytes()),
                ("meta/files.toml", files_toml.as_bytes()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(d.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, n, d).unwrap();
            }
            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(EntryType::Directory);
            dh.set_mode(0o755);
            dh.set_size(0);
            dh.set_cksum();
            builder.append_data(&mut dh, dir_path, &[][..]).unwrap();

            let mut fh = tar::Header::new_gnu();
            fh.set_size(content.len() as u64);
            fh.set_mode(0o755);
            fh.set_uid(uid as u64);
            fh.set_gid(gid as u64);
            fh.set_cksum();
            builder.append_data(&mut fh, file_path, content).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        };

        let tb1 = dir.join("dirpkg-1.0.0-1.tar.gz");
        build_pkg(
            &tb1,
            "usr/share/dirpkg-v1",
            "usr/share/dirpkg-v1/tool",
            v1_bytes,
            &v1_sha,
        );
        apply_package_tarball(&tb1, &root).unwrap();

        let tb2 = dir.join("dirpkg-2.0.0-1.tar.gz");
        build_pkg(
            &tb2,
            "usr/share/dirpkg-v2",
            "usr/share/dirpkg-v2/tool",
            v2_bytes,
            &v2_sha,
        );
        let upg = apply_package_tarball(&tb2, &root).unwrap();
        assert_eq!(
            upg.retired_files,
            vec!["usr/share/dirpkg-v1/tool".to_string()]
        );
        assert!(!root.join("usr/share/dirpkg-v1").exists());

        let rem = remove_package("dirpkg", &root).unwrap();
        assert_eq!(rem.removed_files, 1);
        assert!(!root.join("usr/share/dirpkg-v2").exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
