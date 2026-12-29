use crate::build::is_root;
use crate::schema::PackageManifest;
pub use crate::schema::{FileRecord, FilesManifest};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use tar::{Archive, EntryType};

#[derive(Debug, Clone)]
pub struct InstallReport {
    pub pkg_name: String,
    pub pkg_version: String,
    pub created: u64,
    pub updated: u64,
    pub skipped: u64,
    #[allow(dead_code)]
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
// Package DB Ledger v2
// ---------------------------------------------------------------------------

const LEDGER_V2_HEADER: &str = "# package-db version: 2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerEntryType {
    Dir,
    File,
    Symlink,
    Hardlink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub entry_type: LedgerEntryType,
    pub mode: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub digest: Option<String>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLedger {
    pub version: u32,
    pub entries: Vec<LedgerEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDriftRecord {
    pub path: String,
    pub kind: String,
    pub detail: String,
}

fn ledger_entry_type_code(t: LedgerEntryType) -> &'static str {
    match t {
        LedgerEntryType::Dir => "d",
        LedgerEntryType::File => "f",
        LedgerEntryType::Symlink => "l",
        LedgerEntryType::Hardlink => "h",
    }
}

fn ledger_entry_type_rank(t: LedgerEntryType) -> u8 {
    match t {
        LedgerEntryType::Dir => 0,
        LedgerEntryType::File => 1,
        LedgerEntryType::Symlink => 2,
        LedgerEntryType::Hardlink => 3,
    }
}

/// Parse a `<pkg>.files` ledger (v2 TSV with header, or legacy v1 line-per-path).
pub fn parse_pkg_files_ledger(raw: &str) -> Result<ParsedLedger, String> {
    let first_non_empty = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty());

    if first_non_empty == Some(LEDGER_V2_HEADER) {
        let mut entries = Vec::new();
        let mut seen_header = false;
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !seen_header && trimmed == LEDGER_V2_HEADER {
                seen_header = true;
                continue;
            }
            if trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.splitn(7, '\t').collect();
            if parts.len() != 7 {
                return Err(format!(
                    "Malformed v2 ledger line {} (expected 7 tab-separated fields, got {}): '{}'",
                    idx + 1,
                    parts.len(),
                    line
                ));
            }
            let entry_type = match parts[0] {
                "d" => LedgerEntryType::Dir,
                "f" => LedgerEntryType::File,
                "l" => LedgerEntryType::Symlink,
                "h" => LedgerEntryType::Hardlink,
                other => {
                    return Err(format!(
                        "Malformed v2 ledger line {}: invalid entry type '{}'",
                        idx + 1,
                        other
                    ));
                }
            };
            let mode = if parts[1] == "-" {
                None
            } else {
                if parts[1].len() != 4 || u32::from_str_radix(parts[1], 8).is_err() {
                    return Err(format!(
                        "Malformed v2 ledger line {}: invalid mode '{}'",
                        idx + 1,
                        parts[1]
                    ));
                }
                Some(parts[1].to_string())
            };
            let uid = if parts[2] == "-" {
                None
            } else {
                Some(parts[2].parse::<u32>().map_err(|e| {
                    format!(
                        "Malformed v2 ledger line {}: invalid uid '{}': {}",
                        idx + 1,
                        parts[2],
                        e
                    )
                })?)
            };
            let gid = if parts[3] == "-" {
                None
            } else {
                Some(parts[3].parse::<u32>().map_err(|e| {
                    format!(
                        "Malformed v2 ledger line {}: invalid gid '{}': {}",
                        idx + 1,
                        parts[3],
                        e
                    )
                })?)
            };
            let size = if parts[4] == "-" {
                None
            } else {
                Some(parts[4].parse::<u64>().map_err(|e| {
                    format!(
                        "Malformed v2 ledger line {}: invalid size '{}': {}",
                        idx + 1,
                        parts[4],
                        e
                    )
                })?)
            };
            let digest = if parts[5] == "-" {
                None
            } else if parts[5].is_empty() {
                return Err(format!(
                    "Malformed v2 ledger line {}: empty digest field",
                    idx + 1
                ));
            } else {
                Some(parts[5].to_string())
            };
            let clean = sanitize_rel_path(parts[6])?;
            let path = relocate_install_path(&clean);
            if path.is_empty() {
                return Err(format!("Malformed v2 ledger line {}: empty path", idx + 1));
            }
            entries.push(LedgerEntry {
                entry_type,
                mode,
                uid,
                gid,
                size,
                digest,
                path,
            });
        }
        Ok(ParsedLedger {
            version: 2,
            entries,
        })
    } else {
        let mut entries = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let clean = sanitize_rel_path(trimmed)?;
            let path = relocate_install_path(&clean);
            if path.is_empty() {
                continue;
            }
            entries.push(LedgerEntry {
                entry_type: LedgerEntryType::File,
                mode: None,
                uid: None,
                gid: None,
                size: None,
                digest: None,
                path,
            });
        }
        Ok(ParsedLedger {
            version: 1,
            entries,
        })
    }
}

/// Format a slice of `LedgerEntry` into a v2 `<pkg>.files` ledger string.
pub fn format_pkg_files_ledger(entries: &[LedgerEntry]) -> String {
    let mut sorted: Vec<&LedgerEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        a.path.cmp(&b.path).then_with(|| {
            ledger_entry_type_rank(a.entry_type).cmp(&ledger_entry_type_rank(b.entry_type))
        })
    });

    let mut out = String::from(LEDGER_V2_HEADER);
    out.push('\n');
    for e in sorted {
        let type_str = ledger_entry_type_code(e.entry_type);
        let mode_str = e.mode.as_deref().unwrap_or("-");
        let uid_str = e
            .uid
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let gid_str = e
            .gid
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let size_str = e
            .size
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let digest_str = e.digest.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            type_str, mode_str, uid_str, gid_str, size_str, digest_str, e.path
        ));
    }
    out
}

/// Top-level mounted, mutable, or ephemeral runtime trees that are shadowed at boot
/// (e.g. FAT32 `/boot`, mutable `/var`, tmpfs `/run`, OverlayFS `/etc`) and must not
/// be treated as immutable `/usr` package drift.
fn is_volatile_runtime_path(rel_path: &str) -> bool {
    let first = rel_path.split('/').next().unwrap_or("");
    matches!(
        first,
        "boot" | "var" | "run" | "tmp" | "dev" | "proc" | "sys" | "etc"
    )
}

fn format_expected_owner(uid: Option<u32>, gid: Option<u32>) -> String {
    let u = uid
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string());
    let g = gid
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!("{}/{}", u, g)
}

/// Verify ledger entries against the live filesystem under `root`.
pub fn verify_ledger_against_root(entries: &[LedgerEntry], root: &Path) -> Vec<FileDriftRecord> {
    let mut drift = Vec::new();
    let running_as_root = is_root();

    for entry in entries {
        if is_volatile_runtime_path(&entry.path) {
            continue;
        }
        let full_path = root.join(&entry.path);
        let meta = match fs::symlink_metadata(&full_path) {
            Ok(m) => m,
            Err(e) => {
                drift.push(FileDriftRecord {
                    path: entry.path.clone(),
                    kind: "missing".to_string(),
                    detail: format!("not found: {}", e),
                });
                continue;
            }
        };

        match entry.entry_type {
            LedgerEntryType::Dir => {
                if !meta.file_type().is_dir() {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "type_mismatch".to_string(),
                        detail: "expected directory".to_string(),
                    });
                    continue;
                }
                if let Some(ref expected_mode_str) = entry.mode
                    && let Ok(expected_mode) = u32::from_str_radix(expected_mode_str, 8)
                {
                    let actual_mode = meta.mode() & 0o7777;
                    if actual_mode != expected_mode {
                        drift.push(FileDriftRecord {
                            path: entry.path.clone(),
                            kind: "mode_mismatch".to_string(),
                            detail: format!(
                                "expected mode {}, found {:04o}",
                                expected_mode_str, actual_mode
                            ),
                        });
                    }
                }
                if running_as_root
                    && (entry.uid.is_some_and(|u| meta.uid() != u)
                        || entry.gid.is_some_and(|g| meta.gid() != g))
                {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "owner_mismatch".to_string(),
                        detail: format!(
                            "expected uid/gid {}, found {}/{}",
                            format_expected_owner(entry.uid, entry.gid),
                            meta.uid(),
                            meta.gid()
                        ),
                    });
                }
            }
            LedgerEntryType::File => {
                if !meta.file_type().is_file() {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "type_mismatch".to_string(),
                        detail: "expected regular file".to_string(),
                    });
                    continue;
                }
                if let Some(expected_size) = entry.size
                    && meta.len() != expected_size
                {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "size_mismatch".to_string(),
                        detail: format!("expected size {}, found {}", expected_size, meta.len()),
                    });
                }
                if let Some(ref expected_mode_str) = entry.mode
                    && let Ok(expected_mode) = u32::from_str_radix(expected_mode_str, 8)
                {
                    let actual_mode = meta.mode() & 0o7777;
                    if actual_mode != expected_mode {
                        drift.push(FileDriftRecord {
                            path: entry.path.clone(),
                            kind: "mode_mismatch".to_string(),
                            detail: format!(
                                "expected mode {}, found {:04o}",
                                expected_mode_str, actual_mode
                            ),
                        });
                    }
                }
                if running_as_root
                    && (entry.uid.is_some_and(|u| meta.uid() != u)
                        || entry.gid.is_some_and(|g| meta.gid() != g))
                {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "owner_mismatch".to_string(),
                        detail: format!(
                            "expected uid/gid {}, found {}/{}",
                            format_expected_owner(entry.uid, entry.gid),
                            meta.uid(),
                            meta.gid()
                        ),
                    });
                }
                if let Some(ref expected_digest) = entry.digest
                    && let Some(expected_hex) = expected_digest.strip_prefix("sha256:")
                {
                    match compute_sha256_of_file(&full_path) {
                        Ok(actual_hex) => {
                            if actual_hex != expected_hex {
                                drift.push(FileDriftRecord {
                                    path: entry.path.clone(),
                                    kind: "checksum_mismatch".to_string(),
                                    detail: format!(
                                        "expected sha256:{}, found sha256:{}",
                                        expected_hex, actual_hex
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            drift.push(FileDriftRecord {
                                path: entry.path.clone(),
                                kind: "checksum_mismatch".to_string(),
                                detail: format!("failed to hash file: {}", e),
                            });
                        }
                    }
                }
            }
            LedgerEntryType::Symlink => {
                if !meta.file_type().is_symlink() {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "type_mismatch".to_string(),
                        detail: "expected symlink".to_string(),
                    });
                    continue;
                }
                if let Some(ref expected_digest) = entry.digest
                    && let Some(expected_target) = expected_digest.strip_prefix("target:")
                {
                    match fs::read_link(&full_path) {
                        Ok(actual_target) => {
                            if actual_target.to_string_lossy() != expected_target {
                                drift.push(FileDriftRecord {
                                    path: entry.path.clone(),
                                    kind: "symlink_mismatch".to_string(),
                                    detail: format!(
                                        "expected target '{}', found '{}'",
                                        expected_target,
                                        actual_target.to_string_lossy()
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            drift.push(FileDriftRecord {
                                path: entry.path.clone(),
                                kind: "symlink_mismatch".to_string(),
                                detail: format!("failed to readlink: {}", e),
                            });
                        }
                    }
                }
                if running_as_root
                    && (entry.uid.is_some_and(|u| meta.uid() != u)
                        || entry.gid.is_some_and(|g| meta.gid() != g))
                {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "owner_mismatch".to_string(),
                        detail: format!(
                            "expected uid/gid {}, found {}/{}",
                            format_expected_owner(entry.uid, entry.gid),
                            meta.uid(),
                            meta.gid()
                        ),
                    });
                }
            }
            LedgerEntryType::Hardlink => {
                if meta.file_type().is_dir() || meta.file_type().is_symlink() {
                    drift.push(FileDriftRecord {
                        path: entry.path.clone(),
                        kind: "type_mismatch".to_string(),
                        detail: "expected hardlink regular file".to_string(),
                    });
                    continue;
                }
                if let Some(ref expected_digest) = entry.digest
                    && let Some(target_rel) = expected_digest.strip_prefix("target:")
                {
                    let target_path = root.join(target_rel);
                    match fs::symlink_metadata(&target_path) {
                        Ok(tmeta) => {
                            if meta.dev() != tmeta.dev() || meta.ino() != tmeta.ino() {
                                drift.push(FileDriftRecord {
                                    path: entry.path.clone(),
                                    kind: "hardlink_mismatch".to_string(),
                                    detail: format!(
                                        "inode/dev mismatch with target '{}'",
                                        target_rel
                                    ),
                                });
                            }
                        }
                        Err(e) => {
                            drift.push(FileDriftRecord {
                                path: entry.path.clone(),
                                kind: "hardlink_mismatch".to_string(),
                                detail: format!("hardlink target '{}' missing: {}", target_rel, e),
                            });
                        }
                    }
                }
            }
        }
    }

    drift
}

/// Fallback for legacy v1 packages: build v2 `LedgerEntry` list from a cached tarball.
pub fn ledger_entries_from_tarball(tarball_path: &Path) -> Result<Vec<LedgerEntry>, String> {
    let meta = read_tar_metadata(tarball_path)?;
    let mut record_map: HashMap<String, &FileRecord> = HashMap::new();
    for rec in &meta.files_manifest.files {
        let clean = sanitize_rel_path(&rec.path)?;
        record_map.insert(clean, rec);
    }

    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?;

    let mut ledger_entries: BTreeMap<String, LedgerEntry> = BTreeMap::new();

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
        let rec = record_map.get(&rel_path).copied();

        match entry_type {
            EntryType::Directory => {
                let header_mode =
                    format!("{:04o}", entry.header().mode().unwrap_or(0o755) & 0o7777);
                let header_uid = entry.header().uid().unwrap_or(0) as u32;
                let header_gid = entry.header().gid().unwrap_or(0) as u32;
                let (dir_mode, dir_uid, dir_gid) = match rec {
                    Some(r) => (
                        r.mode.as_deref().unwrap_or(&header_mode).to_string(),
                        r.uid.unwrap_or(header_uid),
                        r.gid.unwrap_or(header_gid),
                    ),
                    None => (header_mode, header_uid, header_gid),
                };
                ledger_entries.insert(
                    relocated.clone(),
                    LedgerEntry {
                        entry_type: LedgerEntryType::Dir,
                        mode: Some(dir_mode),
                        uid: Some(dir_uid),
                        gid: Some(dir_gid),
                        size: None,
                        digest: None,
                        path: relocated,
                    },
                );
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()
                    .map_err(|e| format!("Failed to read symlink target for {}: {}", rel_path, e))?
                    .ok_or_else(|| format!("Symlink '{}' has no link target", rel_path))?;
                let header_uid = entry.header().uid().unwrap_or(0) as u32;
                let header_gid = entry.header().gid().unwrap_or(0) as u32;
                let uid = rec.and_then(|r| r.uid).unwrap_or(header_uid);
                let gid = rec.and_then(|r| r.gid).unwrap_or(header_gid);
                ledger_entries.insert(
                    relocated.clone(),
                    LedgerEntry {
                        entry_type: LedgerEntryType::Symlink,
                        mode: Some("0777".to_string()),
                        uid: Some(uid),
                        gid: Some(gid),
                        size: None,
                        digest: Some(format!("target:{}", link_target.to_string_lossy())),
                        path: relocated,
                    },
                );
            }
            EntryType::Link => {
                let link_target_raw = entry
                    .link_name()
                    .map_err(|e| format!("Failed to read hardlink target for {}: {}", rel_path, e))?
                    .ok_or_else(|| format!("Hardlink '{}' has no link target", rel_path))?;
                let target_sanitized = sanitize_rel_path(&link_target_raw.to_string_lossy())?;
                let target_rel = relocate_install_path(&target_sanitized);
                ledger_entries.insert(
                    relocated.clone(),
                    LedgerEntry {
                        entry_type: LedgerEntryType::Hardlink,
                        mode: None,
                        uid: None,
                        gid: None,
                        size: None,
                        digest: Some(format!("target:{}", target_rel)),
                        path: relocated,
                    },
                );
            }
            EntryType::Regular | EntryType::GNUSparse => {
                let header_mode =
                    format!("{:04o}", entry.header().mode().unwrap_or(0o644) & 0o7777);
                let header_uid = entry.header().uid().unwrap_or(0) as u32;
                let header_gid = entry.header().gid().unwrap_or(0) as u32;
                let header_size = entry.header().size().unwrap_or(0);

                let expected_size = rec.and_then(|r| r.size).unwrap_or(header_size);
                let expected_mode = rec
                    .and_then(|r| r.mode.as_deref())
                    .unwrap_or(&header_mode)
                    .to_string();
                let expected_uid = rec.and_then(|r| r.uid).unwrap_or(header_uid);
                let expected_gid = rec.and_then(|r| r.gid).unwrap_or(header_gid);
                let sha256 = match rec
                    .and_then(|r| r.sha256.as_deref())
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(s) => s.to_string(),
                    None => {
                        let mut hasher = Sha256::new();
                        io::copy(&mut entry, &mut hasher).map_err(|e| {
                            format!("Failed to hash tarball entry '{}': {}", rel_path, e)
                        })?;
                        format!("{:x}", hasher.finalize())
                    }
                };
                ledger_entries.insert(
                    relocated.clone(),
                    LedgerEntry {
                        entry_type: LedgerEntryType::File,
                        mode: Some(expected_mode),
                        uid: Some(expected_uid),
                        gid: Some(expected_gid),
                        size: Some(expected_size),
                        digest: Some(format!("sha256:{}", sha256)),
                        path: relocated,
                    },
                );
            }
            _ => {}
        }
    }

    Ok(ledger_entries.into_values().collect())
}

// ---------------------------------------------------------------------------
// Package source resolution
// ---------------------------------------------------------------------------

/// Describes where the package tarball came from so we know whether to cache it.
#[derive(Debug)]
enum PackageSource {
    /// An external tarball path — needs to be copied into the cache.
    External(PathBuf),
    /// Already lives in the cache — skip the copy step.
    Cached(PathBuf),
}

/// Given the raw CLI argument, determine if it's a tarball file path or a
/// `<name>-<version>` cache reference, and resolve to a concrete tarball path.
///
/// Resolution order:
/// 1. If the argument looks like a file path (contains '/' or ends with '.tar.gz')
///    and that file exists on disk, treat it as an external tarball.
/// 2. Otherwise, treat it as a `<name>-<version>` cache reference and search
///    `STRAYLIGHT_PKG_CACHE_ROOT` for a matching `<name>-<version>-*.tar.gz`.
fn resolve_package_input(input: &str, cache_root: &Path) -> Result<PackageSource, String> {
    let as_path = Path::new(input);

    // Heuristic: if the argument contains a path separator or has .tar.gz
    // extension, try the filesystem first.
    if input.contains('/') || input.ends_with(".tar.gz") || input.ends_with(".tgz") {
        if as_path.exists() {
            // Check if this file already lives inside the cache directory
            if let (Ok(canonical_file), Ok(canonical_cache)) =
                (as_path.canonicalize(), cache_root.canonicalize())
                && canonical_file.starts_with(&canonical_cache)
            {
                return Ok(PackageSource::Cached(canonical_file));
            }
            return Ok(PackageSource::External(as_path.to_path_buf()));
        }
        return Err(format!("Package tarball not found: {}", input));
    }

    // Not a file path — interpret as <name>-<version> cache reference.
    // Look for <cache_root>/<input>-*.tar.gz
    if !cache_root.exists() {
        return Err(format!(
            "Package '{}' not found: cache directory {:?} does not exist",
            input, cache_root
        ));
    }

    let prefix = format!("{}-", input);
    let mut candidates: Vec<PathBuf> = Vec::new();

    let entries = fs::read_dir(cache_root)
        .map_err(|e| format!("Failed to read cache directory {:?}: {}", cache_root, e))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("Failed to read cache entry: {}", e))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(&prefix) && name_str.ends_with(".tar.gz") {
            candidates.push(entry.path());
        }
    }

    match candidates.len() {
        0 => Err(format!(
            "Package '{}' not found in cache {:?}. \
             No files matching '{}-*.tar.gz' exist.",
            input, cache_root, input
        )),
        1 => Ok(PackageSource::Cached(candidates.remove(0))),
        _ => {
            // Multiple builds found — pick the most recent by filesystem mtime
            candidates.sort_by(|a, b| {
                let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
                let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
                mb.cmp(&ma) // descending — newest first
            });
            eprintln!(
                "  Note: {} cached builds found for '{}', using newest: {}",
                candidates.len(),
                input,
                candidates[0]
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
            );
            Ok(PackageSource::Cached(candidates.remove(0)))
        }
    }
}

// ---------------------------------------------------------------------------
// Environment resolution helpers
// ---------------------------------------------------------------------------

fn resolve_rw_system_root(root_override: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(r) = root_override {
        return Ok(r.to_path_buf());
    }
    std::env::var("STRAYLIGHT_RW_SYSTEM_ROOT")
        .map(PathBuf::from)
        .map_err(|_| {
            "Target rootfs required: pass --root <DIR> or set STRAYLIGHT_RW_SYSTEM_ROOT".to_string()
        })
}

fn resolve_pkg_cache_root() -> PathBuf {
    std::env::var("STRAYLIGHT_PKG_CACHE_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/cache/straylight/packages"))
}

// ---------------------------------------------------------------------------
// Cryptographic helpers
// ---------------------------------------------------------------------------

pub fn compute_sha256_of_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Failed to open file for hashing {:?}: {}", path, e))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)
        .map_err(|e| format!("Failed to compute SHA256 for {:?}: {}", path, e))?;
    Ok(format!("{:x}", hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Tarball in-memory extraction helpers
// ---------------------------------------------------------------------------

/// Extract a single file from a .tar.gz archive by its exact entry path.
/// Returns the file content as bytes, or None if the entry was not found.
#[cfg(test)]
fn extract_entry_from_tarball(
    tarball_path: &Path,
    entry_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?;

    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| format!("Failed to read tarball entry: {}", e))?;

        let path = entry
            .path()
            .map_err(|e| format!("Failed to read entry path: {}", e))?
            .to_path_buf();

        let path_str = path.to_string_lossy();
        // Match both "meta/files.toml" and "./meta/files.toml" variants
        let normalized = path_str.strip_prefix("./").unwrap_or(&path_str);
        if normalized == entry_path {
            let mut buf = Vec::new();
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed to read entry {}: {}", entry_path, e))?;
            return Ok(Some(buf));
        }
    }

    Ok(None)
}

/// Extract a specific file from a .tar.gz archive and write it to a destination path.
/// Writes atomically (temp file + rename) to prevent corruption on interruption.
#[cfg(test)]
fn extract_file_to_dest(
    tarball_path: &Path,
    entry_path: &str,
    dest_path: &Path,
) -> Result<(), String> {
    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?;

    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| format!("Failed to read tarball entry: {}", e))?;

        let path = entry
            .path()
            .map_err(|e| format!("Failed to read entry path: {}", e))?
            .to_path_buf();

        let path_str = path.to_string_lossy();
        let normalized = path_str.strip_prefix("./").unwrap_or(&path_str);
        if normalized == entry_path {
            // Create parent directories
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create parent dirs for {:?}: {}", dest_path, e)
                })?;
            }

            // Atomic write: write to temp file, then rename
            let tmp_path = dest_path.with_extension("straylight_tmp");
            {
                let mut tmp_file = File::create(&tmp_path)
                    .map_err(|e| format!("Failed to create temp file {:?}: {}", tmp_path, e))?;
                io::copy(&mut entry, &mut tmp_file)
                    .map_err(|e| format!("Failed to write to temp file {:?}: {}", tmp_path, e))?;
                tmp_file
                    .flush()
                    .map_err(|e| format!("Failed to flush temp file {:?}: {}", tmp_path, e))?;
            }

            fs::rename(&tmp_path, dest_path).map_err(|e| {
                format!("Failed to rename {:?} -> {:?}: {}", tmp_path, dest_path, e)
            })?;

            return Ok(());
        }
    }

    Err(format!(
        "Entry '{}' not found in tarball {:?}",
        entry_path, tarball_path
    ))
}

// ---------------------------------------------------------------------------
// Build ID extraction
// ---------------------------------------------------------------------------

/// Extract the build ID from a tarball filename given the package name and version.
/// Falls back to "1" if the filename doesn't match the expected pattern.
fn extract_build_id(tarball_path: &Path, pkg_name: &str, pkg_version: &str) -> String {
    tarball_path
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|s| {
            let expected_prefix = format!("{}-{}-", pkg_name, pkg_version);
            if s.starts_with(&expected_prefix) {
                let rest = &s[expected_prefix.len()..];
                let rest = rest.strip_suffix(".tar").unwrap_or(rest);
                Some(rest.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "1".to_string())
}

// ---------------------------------------------------------------------------
// Permissions / ownership application
// ---------------------------------------------------------------------------

fn ensure_dir_all_contained(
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

fn apply_mode_and_owner(path: &Path, mode_str: &str, uid: u32, gid: u32) -> Result<(), String> {
    // Apply ownership BEFORE permissions so S_ISUID / S_ISGID bits are not stripped by chown.
    apply_owner(path, uid, gid)?;

    let mode = u32::from_str_radix(mode_str, 8)
        .map_err(|e| format!("Invalid mode '{}' for {:?}: {}", mode_str, path, e))?;
    fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|e| format!("Failed to set permissions on {:?}: {}", path, e))?;

    Ok(())
}

fn apply_owner(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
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

#[cfg(test)]
fn apply_file_metadata(path: &Path, record: &FileRecord) -> Result<(), String> {
    let mode_str = record.mode.as_deref().unwrap_or("0644");
    let uid = record.uid.unwrap_or(0);
    let gid = record.gid.unwrap_or(0);
    apply_mode_and_owner(path, mode_str, uid, gid)
}

// ---------------------------------------------------------------------------
// Diff engine: compare existing file against declared state
// ---------------------------------------------------------------------------

enum FileStatus {
    Missing,
    Changed,
    Identical,
}

fn check_regular_file_status(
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

    if lmeta.uid() != expected_uid || lmeta.gid() != expected_gid {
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

#[cfg(test)]
fn check_file_status(dest_path: &Path, record: &FileRecord) -> Result<FileStatus, String> {
    check_regular_file_status(
        dest_path,
        record.size.unwrap_or(0),
        record.mode.as_deref().unwrap_or("0644"),
        record.uid.unwrap_or(0),
        record.gid.unwrap_or(0),
        record.sha256.as_deref(),
    )
}

// ---------------------------------------------------------------------------
// Path sanitization, containment, /etc relocation, and DB helpers
// ---------------------------------------------------------------------------

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub fn validate_pkg_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('-')
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'+')
    {
        return Err(format!("Invalid package name '{}'", name));
    }
    Ok(())
}

pub fn sanitize_rel_path(path: &str) -> Result<String, String> {
    if path.chars().any(|c| c.is_control()) {
        return Err(format!("Path contains control character: {:?}", path));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| format!("Non-UTF-8 path component in {:?}", path))?;
                parts.push(s.to_string());
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!("Unsafe path traversal component in '{}'", path));
            }
        }
    }
    Ok(parts.join("/"))
}

fn ensure_contained_parent(target_root: &Path, dest_path: &Path) -> Result<(), String> {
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

fn is_usrmerge_compat_link(rel_path: &str) -> bool {
    matches!(
        rel_path,
        "bin" | "sbin" | "lib" | "lib64" | "usr/lib64" | "usr/sbin"
    )
}

fn relocate_install_path(rel_path: &str) -> String {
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

pub fn create_unique_temp_file(dest_path: &Path) -> Result<(PathBuf, File), String> {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create parent dirs for {:?}: {}", dest_path, e))?;
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{}.{}.{}.straylight_tmp", file_name, pid, seq));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Failed to create temp file {:?}: {}", tmp_path, e));
            }
        }
    }
    Err(format!(
        "Failed to allocate unique temp file for {:?}",
        dest_path
    ))
}

pub fn write_atomic_bytes(dest_path: &Path, content: &[u8]) -> Result<(), String> {
    let (tmp_path, mut f) = create_unique_temp_file(dest_path)?;
    if let Err(e) = f
        .write_all(content)
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write temp file {:?}: {}", tmp_path, e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to rename {:?} -> {:?}: {}",
            tmp_path, dest_path, e
        ));
    }
    Ok(())
}

fn is_protected_dir(rel_dir: &str) -> bool {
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

const MAX_FILES_TOML_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

fn read_capped_entry<R: Read>(entry: &mut R, limit: usize, name: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    entry
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {}: {}", name, e))?;
    if buf.len() > limit {
        return Err(format!(
            "Package integrity failure: {} exceeds maximum size of {} bytes",
            name, limit
        ));
    }
    Ok(buf)
}

struct TarMetadata {
    files_manifest: FilesManifest,
    pkg_manifest: PackageManifest,
    pkg_manifest_raw: String,
}

fn read_tar_metadata(tarball_path: &Path) -> Result<TarMetadata, String> {
    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let mut files_toml_bytes: Option<Vec<u8>> = None;
    let mut pkg_manifest_bytes: Option<Vec<u8>> = None;

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?;

    for entry_result in entries {
        let mut entry = entry_result.map_err(|e| format!("Failed to read tarball entry: {}", e))?;
        let path_str = entry
            .path()
            .map_err(|e| format!("Failed to read entry path: {}", e))?
            .to_string_lossy()
            .to_string();
        let normalized = sanitize_rel_path(&path_str)?;

        if normalized == "meta/files.toml" {
            files_toml_bytes = Some(read_capped_entry(
                &mut entry,
                MAX_FILES_TOML_BYTES,
                "meta/files.toml",
            )?);
        } else if normalized == "meta/package.manifest" {
            pkg_manifest_bytes = Some(read_capped_entry(
                &mut entry,
                MAX_MANIFEST_BYTES,
                "meta/package.manifest",
            )?);
        }
    }

    let files_toml_bytes = files_toml_bytes.ok_or_else(|| {
        "Package integrity failure: meta/files.toml not found in tarball".to_string()
    })?;
    let pkg_manifest_bytes = pkg_manifest_bytes.ok_or_else(|| {
        "Package integrity failure: meta/package.manifest not found in tarball".to_string()
    })?;

    let files_toml_str = String::from_utf8(files_toml_bytes)
        .map_err(|e| format!("meta/files.toml is not valid UTF-8: {}", e))?;
    let pkg_manifest_str = String::from_utf8(pkg_manifest_bytes)
        .map_err(|e| format!("meta/package.manifest is not valid UTF-8: {}", e))?;

    let files_manifest: FilesManifest = toml::from_str(&files_toml_str)
        .map_err(|e| format!("Failed to parse meta/files.toml: {}", e))?;
    let pkg_manifest: PackageManifest = toml::from_str(&pkg_manifest_str)
        .map_err(|e| format!("Failed to parse meta/package.manifest: {}", e))?;
    if pkg_manifest
        .package
        .name
        .as_deref()
        .is_none_or(|n| n.trim().is_empty())
    {
        return Err("meta/package.manifest is missing package.name".to_string());
    }

    Ok(TarMetadata {
        files_manifest,
        pkg_manifest,
        pkg_manifest_raw: pkg_manifest_str,
    })
}

/// Verify that a package tarball's `meta/package.manifest`, `meta/files.toml`,
/// and every payload entry match the installer's integrity contract.
pub fn verify_tarball_integrity(tarball_path: &Path) -> Result<(), String> {
    let meta = read_tar_metadata(tarball_path)?;
    let mut record_map: HashMap<String, &FileRecord> = HashMap::new();
    for rec in &meta.files_manifest.files {
        let clean = sanitize_rel_path(&rec.path)?;
        record_map.insert(clean, rec);
    }

    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open package tarball {:?}: {}", tarball_path, e))?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);
    for entry_result in archive
        .entries()
        .map_err(|e| format!("Failed to read tarball entries: {}", e))?
    {
        let entry = entry_result.map_err(|e| format!("Failed to read tarball entry: {}", e))?;
        let path_str = entry
            .path()
            .map_err(|e| format!("Failed to read entry path: {}", e))?
            .to_string_lossy()
            .to_string();
        let rel_path = sanitize_rel_path(&path_str)?;
        if rel_path.is_empty() || rel_path == "meta" || rel_path.starts_with("meta/") {
            continue;
        }
        let entry_type = entry.header().entry_type();
        if entry_type == EntryType::Directory {
            continue;
        }
        let rec = record_map.get(&rel_path).copied().ok_or_else(|| {
            format!(
                "Package integrity failure in {}: undeclared entry '{}' not in meta/files.toml",
                tarball_path.display(),
                rel_path
            )
        })?;
        if entry_type == EntryType::Symlink {
            if rec.file_type != "symlink" {
                return Err(format!(
                    "Package integrity failure in {}: tar symlink '{}' declared as type '{}'",
                    tarball_path.display(),
                    rel_path,
                    rec.file_type
                ));
            }
        } else if entry_type == EntryType::Link {
            if rec.file_type != "hardlink" {
                return Err(format!(
                    "Package integrity failure in {}: tar hardlink '{}' declared as type '{}'",
                    tarball_path.display(),
                    rel_path,
                    rec.file_type
                ));
            }
        } else if entry_type == EntryType::Regular || entry_type == EntryType::GNUSparse {
            if rec.file_type != "file" {
                return Err(format!(
                    "Package integrity failure in {}: tar regular file '{}' declared as type '{}'",
                    tarball_path.display(),
                    rel_path,
                    rec.file_type
                ));
            }
            if rec.sha256.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(format!(
                    "Package integrity failure in {}: missing sha256 in meta/files.toml for '{}'",
                    tarball_path.display(),
                    rel_path
                ));
            }
        } else {
            return Err(format!(
                "Package integrity failure in {}: unsupported tar entry type {:?} for '{}'",
                tarball_path.display(),
                entry_type,
                rel_path
            ));
        }
    }
    Ok(())
}

fn extract_and_verify_stream<R: Read>(
    entry: &mut R,
    dest_path: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
) -> Result<(), String> {
    let (tmp_path, mut tmp_file) = create_unique_temp_file(dest_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total_written: u64 = 0;
    loop {
        let n = match entry.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "Failed to read archive stream for {:?}: {}",
                    dest_path, e
                ));
            }
        };
        total_written = total_written.saturating_add(n as u64);
        if let Some(exp_sz) = expected_size
            && total_written > exp_sz
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Package integrity failure for {:?}: extracted stream exceeded declared size {} bytes",
                dest_path, exp_sz
            ));
        }
        hasher.update(&buf[..n]);
        if let Err(e) = tmp_file.write_all(&buf[..n]) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write temp file {:?}: {}", tmp_path, e));
        }
    }
    if let Some(exp_sz) = expected_size
        && total_written != exp_sz
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Package integrity failure for {:?}: expected {} bytes, got {}",
            dest_path, exp_sz, total_written
        ));
    }
    if let Err(e) = tmp_file.flush().and_then(|_| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to sync temp file {:?}: {}", tmp_path, e));
    }
    drop(tmp_file);

    if let Some(expected) = expected_sha256 {
        let actual = format!("{:x}", hasher.finalize());
        if actual != expected {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Package integrity failure for {:?}: expected sha256 {}, got {}",
                dest_path, expected, actual
            ));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to rename {:?} -> {:?}: {}",
            tmp_path, dest_path, e
        ));
    }
    Ok(())
}

pub fn apply_package_tarball(
    tarball_path: &Path,
    target_root: &Path,
) -> Result<InstallReport, String> {
    let meta = read_tar_metadata(tarball_path)?;
    let pkg_name = meta
        .pkg_manifest
        .package
        .name
        .clone()
        .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
    let pkg_version = meta.pkg_manifest.package.version_string();
    validate_pkg_name(&pkg_name)?;

    let mut record_map: HashMap<String, &FileRecord> = HashMap::new();
    for rec in &meta.files_manifest.files {
        let clean = sanitize_rel_path(&rec.path)?;
        record_map.insert(clean, rec);
    }

    let file = File::open(tarball_path)
        .map_err(|e| format!("Failed to open tarball {:?}: {}", tarball_path, e))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);

    let mut stats_created: u64 = 0;
    let mut stats_updated: u64 = 0;
    let mut stats_skipped: u64 = 0;
    let mut owned_files: BTreeSet<String> = BTreeSet::new();
    let mut ledger_entries: BTreeMap<String, LedgerEntry> = BTreeMap::new();
    let mut deferred_hardlinks: Vec<(PathBuf, PathBuf)> = Vec::new();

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

        if entry_type == EntryType::Directory {
            let header_mode = format!("{:04o}", entry.header().mode().unwrap_or(0o755) & 0o7777);
            let header_uid = entry.header().uid().unwrap_or(0) as u32;
            let header_gid = entry.header().gid().unwrap_or(0) as u32;
            let (dir_mode, dir_uid, dir_gid) = match record_map.get(&rel_path).copied() {
                Some(rec) => (
                    rec.mode.as_deref().unwrap_or(&header_mode),
                    rec.uid.unwrap_or(header_uid),
                    rec.gid.unwrap_or(header_gid),
                ),
                None => (header_mode.as_str(), header_uid, header_gid),
            };
            let mut needs_meta = true;
            if let Ok(m) = fs::symlink_metadata(&dest_path) {
                if m.file_type().is_symlink() {
                    return Err(format!(
                        "Refusing to traverse symlink {:?} as directory",
                        dest_path
                    ));
                }
                if m.file_type().is_dir() {
                    let expected_mode = u32::from_str_radix(dir_mode, 8).map_err(|e| {
                        format!("Invalid mode '{}' for {:?}: {}", dir_mode, dest_path, e)
                    })?;
                    let current_mode = m.mode() & 0o7777;
                    needs_meta = current_mode != expected_mode
                        || (is_root() && (m.uid() != dir_uid || m.gid() != dir_gid));
                } else {
                    fs::remove_file(&dest_path).map_err(|e| {
                        format!("Failed to replace non-dir {:?} with dir: {}", dest_path, e)
                    })?;
                    ensure_dir_all_contained(target_root, &dest_path, 0o755)?;
                }
            } else {
                ensure_dir_all_contained(target_root, &dest_path, 0o755)?;
            }
            if needs_meta {
                apply_mode_and_owner(&dest_path, dir_mode, dir_uid, dir_gid)?;
            }
            ledger_entries.insert(
                relocated.clone(),
                LedgerEntry {
                    entry_type: LedgerEntryType::Dir,
                    mode: Some(dir_mode.to_string()),
                    uid: Some(dir_uid),
                    gid: Some(dir_gid),
                    size: None,
                    digest: None,
                    path: relocated,
                },
            );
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
            if rec.file_type != "symlink" {
                return Err(format!(
                    "Package integrity failure: tar symlink '{}' declared as type '{}'",
                    rel_path, rec.file_type
                ));
            }
            let link_target = entry
                .link_name()
                .map_err(|e| format!("Failed to read symlink target for {}: {}", rel_path, e))?
                .ok_or_else(|| format!("Symlink '{}' has no link target", rel_path))?
                .into_owned();

            let existing = fs::symlink_metadata(&dest_path);
            match existing {
                Ok(m) if m.file_type().is_symlink() => {
                    if fs::read_link(&dest_path).ok().as_deref() == Some(link_target.as_path()) {
                        stats_skipped += 1;
                    } else {
                        fs::remove_file(&dest_path).map_err(|e| {
                            format!("Failed to remove old symlink {:?}: {}", dest_path, e)
                        })?;
                        std::os::unix::fs::symlink(&link_target, &dest_path).map_err(|e| {
                            format!(
                                "Failed to create symlink {:?} -> {:?}: {}",
                                dest_path, link_target, e
                            )
                        })?;
                        stats_updated += 1;
                    }
                }
                Ok(m) => {
                    if m.file_type().is_dir() {
                        fs::remove_dir(&dest_path).map_err(|e| {
                            format!(
                                "Refusing to replace non-empty directory {:?} with symlink: {}",
                                dest_path, e
                            )
                        })?;
                    } else {
                        fs::remove_file(&dest_path).map_err(|e| {
                            format!("Failed to remove file {:?} for symlink: {}", dest_path, e)
                        })?;
                    }
                    std::os::unix::fs::symlink(&link_target, &dest_path).map_err(|e| {
                        format!(
                            "Failed to create symlink {:?} -> {:?}: {}",
                            dest_path, link_target, e
                        )
                    })?;
                    stats_updated += 1;
                }
                Err(_) => {
                    if let Some(parent) = dest_path.parent() {
                        ensure_dir_all_contained(target_root, parent, 0o755)?;
                    }
                    std::os::unix::fs::symlink(&link_target, &dest_path).map_err(|e| {
                        format!(
                            "Failed to create symlink {:?} -> {:?}: {}",
                            dest_path, link_target, e
                        )
                    })?;
                    stats_created += 1;
                }
            }
            let sym_uid = rec.uid.unwrap_or(0);
            let sym_gid = rec.gid.unwrap_or(0);
            apply_owner(&dest_path, sym_uid, sym_gid)?;
            ledger_entries.insert(
                relocated.clone(),
                LedgerEntry {
                    entry_type: LedgerEntryType::Symlink,
                    mode: Some("0777".to_string()),
                    uid: Some(sym_uid),
                    gid: Some(sym_gid),
                    size: None,
                    digest: Some(format!("target:{}", link_target.to_string_lossy())),
                    path: relocated.clone(),
                },
            );
            owned_files.insert(relocated);
            continue;
        }

        if entry_type == EntryType::Link {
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
            deferred_hardlinks.push((dest_path, target_abs));
            ledger_entries.insert(
                relocated.clone(),
                LedgerEntry {
                    entry_type: LedgerEntryType::Hardlink,
                    mode: None,
                    uid: None,
                    gid: None,
                    size: None,
                    digest: Some(format!("target:{}", target_rel)),
                    path: relocated.clone(),
                },
            );
            owned_files.insert(relocated);
            continue;
        }

        if entry_type == EntryType::Regular || entry_type == EntryType::GNUSparse {
            if rec.file_type != "file" {
                return Err(format!(
                    "Package integrity failure: tar regular file '{}' declared as type '{}'",
                    rel_path, rec.file_type
                ));
            }
            let expected_sha256 = rec
                .sha256
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    format!(
                        "Package integrity failure: missing sha256 in meta/files.toml for '{}'",
                        rel_path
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
                &dest_path,
                expected_size,
                expected_mode,
                expected_uid,
                expected_gid,
                Some(expected_sha256),
            )? {
                FileStatus::Identical => {
                    stats_skipped += 1;
                }
                FileStatus::Missing => {
                    if let Some(parent) = dest_path.parent() {
                        ensure_dir_all_contained(target_root, parent, 0o755)?;
                    }
                    extract_and_verify_stream(
                        &mut entry,
                        &dest_path,
                        Some(expected_sha256),
                        Some(expected_size),
                    )?;
                    apply_mode_and_owner(&dest_path, expected_mode, expected_uid, expected_gid)?;
                    stats_created += 1;
                }
                FileStatus::Changed => {
                    if let Ok(m) = fs::symlink_metadata(&dest_path) {
                        if m.file_type().is_symlink() {
                            fs::remove_file(&dest_path).map_err(|e| {
                                format!("Failed to remove symlink {:?}: {}", dest_path, e)
                            })?;
                        } else if m.file_type().is_dir() {
                            fs::remove_dir(&dest_path).map_err(|e| {
                                format!(
                                    "Cannot replace non-empty directory {:?} with regular file: {}",
                                    dest_path, e
                                )
                            })?;
                        }
                    }
                    extract_and_verify_stream(
                        &mut entry,
                        &dest_path,
                        Some(expected_sha256),
                        Some(expected_size),
                    )?;
                    apply_mode_and_owner(&dest_path, expected_mode, expected_uid, expected_gid)?;
                    stats_updated += 1;
                }
            }
            ledger_entries.insert(
                relocated.clone(),
                LedgerEntry {
                    entry_type: LedgerEntryType::File,
                    mode: Some(expected_mode.to_string()),
                    uid: Some(expected_uid),
                    gid: Some(expected_gid),
                    size: Some(expected_size),
                    digest: Some(format!("sha256:{}", expected_sha256)),
                    path: relocated.clone(),
                },
            );
            owned_files.insert(relocated);
        } else {
            return Err(format!(
                "Package integrity failure: unsupported tar entry type {:?} for '{}'",
                entry_type, rel_path
            ));
        }
    }

    // Apply deferred hardlinks after all regular files are in place
    for (dest_path, target_path) in deferred_hardlinks {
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
                stats_skipped += 1;
            }
            Ok(_) => {
                fs::remove_file(&dest_path).map_err(|e| {
                    format!("Failed to remove existing file {:?}: {}", dest_path, e)
                })?;
                fs::hard_link(&target_path, &dest_path).map_err(|e| {
                    format!(
                        "Failed to create hardlink {:?} -> {:?}: {}",
                        dest_path, target_path, e
                    )
                })?;
                stats_updated += 1;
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
                stats_created += 1;
            }
        }
    }

    // Remove retired files from previous version of this package (F-06)
    let db_dir = target_root.join("usr/lib/freeside/db");
    let db_path = db_dir.join(format!("{}.files", pkg_name));
    let mut retired_files: Vec<String> = Vec::new();
    if db_path.exists() {
        let old_raw = fs::read_to_string(&db_path)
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
            let shared_paths = collect_other_pkg_files(&db_dir, &pkg_name)?;
            let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
            for rel in to_retire {
                if shared_paths.contains(&rel) {
                    continue;
                }
                let full_path = target_root.join(&rel);
                if fs::symlink_metadata(&full_path).is_ok() {
                    fs::remove_file(&full_path).map_err(|e| {
                        format!("Failed to remove retired file {:?}: {}", full_path, e)
                    })?;
                }
                retired_files.push(rel.clone());
                collect_candidate_dirs(&rel, &mut candidate_dirs);
            }
            let _ = prune_empty_dirs(target_root, candidate_dirs);
        }
    }

    // Write /usr/lib/freeside/db/<pkg>.files and <pkg>.manifest
    let entries_vec: Vec<LedgerEntry> = ledger_entries.into_values().collect();
    let db_content = format_pkg_files_ledger(&entries_vec);
    write_atomic_bytes(&db_path, db_content.as_bytes())?;
    let manifest_db_path = db_dir.join(format!("{}.manifest", pkg_name));
    write_atomic_bytes(&manifest_db_path, meta.pkg_manifest_raw.as_bytes())?;

    Ok(InstallReport {
        pkg_name,
        pkg_version,
        created: stats_created,
        updated: stats_updated,
        skipped: stats_skipped,
        owned_files: owned_files.into_iter().collect(),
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

    // Collect paths owned by all other installed packages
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

    // Prune empty parent directories deepest-first
    let pruned_dirs = prune_empty_dirs(target_root, candidate_dirs);

    Ok(RemoveReport {
        pkg_name: pkg_name.to_string(),
        removed_files,
        kept_shared_files,
        pruned_dirs,
        removed_paths,
    })
}

// ---------------------------------------------------------------------------
// packages.toml registration
// ---------------------------------------------------------------------------

pub fn register_local_package_with_sha(
    config_path: &Path,
    pkg_name: &str,
    cached_path: &str,
    version: &str,
    sha256: &str,
) -> Result<(), String> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create config directory {:?}: {}", parent, e))?;
    }

    let existing_content = if config_path.exists() {
        fs::read_to_string(config_path)
            .map_err(|e| format!("Failed to read {:?}: {}", config_path, e))?
    } else {
        String::new()
    };

    let mut doc: toml::value::Table = if existing_content.is_empty() {
        toml::value::Table::new()
    } else {
        toml::from_str(&existing_content)
            .map_err(|e| format!("Failed to parse {:?}: {}", config_path, e))?
    };

    if !doc.contains_key("packages") {
        doc.insert(
            "packages".to_string(),
            toml::Value::Table(toml::value::Table::new()),
        );
    }

    let packages = doc
        .get_mut("packages")
        .and_then(|v| v.as_table_mut())
        .ok_or_else(|| "Failed to access [packages] section".to_string())?;

    if !packages.contains_key("local") {
        packages.insert(
            "local".to_string(),
            toml::Value::Table(toml::value::Table::new()),
        );
    }

    let local = packages
        .get_mut("local")
        .and_then(|v| v.as_table_mut())
        .ok_or_else(|| "Failed to access [packages.local] section".to_string())?;

    let mut entry = toml::value::Table::new();
    entry.insert(
        "path".to_string(),
        toml::Value::String(cached_path.to_string()),
    );
    entry.insert(
        "version".to_string(),
        toml::Value::String(version.to_string()),
    );
    if !sha256.is_empty() {
        entry.insert(
            "sha256".to_string(),
            toml::Value::String(sha256.to_string()),
        );
    }

    local.insert(pkg_name.to_string(), toml::Value::Table(entry));

    let output = toml::to_string_pretty(&doc)
        .map_err(|e| format!("Failed to serialize packages.toml: {}", e))?;

    write_atomic_bytes(config_path, output.as_bytes())
}

#[cfg(test)]
fn register_package(
    config_path: &Path,
    pkg_name: &str,
    cached_path: &str,
    version: &str,
) -> Result<(), String> {
    register_local_package_with_sha(config_path, pkg_name, cached_path, version, "")
}

/// Stream a local tarball from an open file into `pkg_cache_root` atomically,
/// validate its metadata, compute SHA-256, and return `(pkg_name, version, sha256, cached_path)`.
pub fn import_tarball_stream_to_cache(
    mut src: File,
    filename_hint: &str,
    pkg_cache_root: &Path,
) -> Result<(String, String, String, PathBuf), String> {
    const MAX_LOCAL_TARBALL_BYTES: u64 = 512 * 1024 * 1024;

    let src_meta = src
        .metadata()
        .map_err(|e| format!("Failed to stat local tarball FD: {}", e))?;
    if !src_meta.is_file() {
        return Err("Local package descriptor must be a regular file".to_string());
    }

    fs::create_dir_all(pkg_cache_root).map_err(|e| {
        format!(
            "Failed to create cache directory {:?}: {}",
            pkg_cache_root, e
        )
    })?;
    let staging_hint = pkg_cache_root.join("import.tar.gz");
    let (tmp_cache, mut tmp_file) = create_unique_temp_file(&staging_hint)?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total: u64 = 0;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&tmp_cache);
                return Err(format!("Failed reading local tarball stream: {}", e));
            }
        };
        total = total.saturating_add(n as u64);
        if total > MAX_LOCAL_TARBALL_BYTES {
            let _ = fs::remove_file(&tmp_cache);
            return Err(format!(
                "Local tarball exceeds maximum size of {} bytes",
                MAX_LOCAL_TARBALL_BYTES
            ));
        }
        hasher.update(&buf[..n]);
        if let Err(e) = tmp_file.write_all(&buf[..n]) {
            let _ = fs::remove_file(&tmp_cache);
            return Err(format!("Failed writing temp cache file: {}", e));
        }
    }
    if let Err(e) = tmp_file.flush().and_then(|_| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_cache);
        return Err(format!("Failed syncing temp cache file: {}", e));
    }
    drop(tmp_file);

    let sha256 = format!("{:x}", hasher.finalize());
    let meta = match read_tar_metadata(&tmp_cache) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&tmp_cache);
            return Err(e);
        }
    };
    let pkg_version = meta.pkg_manifest.package.version_string();
    let pkg_name = meta
        .pkg_manifest
        .package
        .name
        .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
    if let Err(e) = validate_pkg_name(&pkg_name) {
        let _ = fs::remove_file(&tmp_cache);
        return Err(e);
    }

    let build_id = extract_build_id(Path::new(filename_hint), &pkg_name, &pkg_version);
    let cached_filename = format!("{}-{}-{}.tar.gz", pkg_name, pkg_version, build_id);
    let dest = pkg_cache_root.join(&cached_filename);
    if let Err(e) = fs::rename(&tmp_cache, &dest) {
        let _ = fs::remove_file(&tmp_cache);
        return Err(format!("Failed to cache package to {:?}: {}", dest, e));
    }

    Ok((pkg_name, pkg_version, sha256, dest))
}

// ---------------------------------------------------------------------------
// Public entry point: install_package
// ---------------------------------------------------------------------------

pub fn install_package(input: &str) -> Result<(), String> {
    install_package_with_root(input, None)
}

pub fn install_package_with_root(input: &str, root_override: Option<&Path>) -> Result<(), String> {
    let rw_system_root = resolve_rw_system_root(root_override)?;
    let pkg_cache_root = resolve_pkg_cache_root();
    install_package_impl(input, &rw_system_root, &pkg_cache_root)
}

/// Internal implementation that accepts explicit paths, enabling direct
/// testing without environment variable mutation.
fn install_package_impl(
    input: &str,
    rw_system_root: &Path,
    pkg_cache_root: &Path,
) -> Result<(), String> {
    let source = resolve_package_input(input, pkg_cache_root)?;

    let (tarball_path, from_cache) = match &source {
        PackageSource::External(p) => (p.clone(), false),
        PackageSource::Cached(p) => (p.clone(), true),
    };

    // Cache first (eliminating external-path TOCTOU)
    let cached_path = if from_cache {
        tarball_path
    } else {
        fs::create_dir_all(pkg_cache_root).map_err(|e| {
            format!(
                "Failed to create cache directory {:?}: {}",
                pkg_cache_root, e
            )
        })?;
        // Copy external file once into a unique temp file inside pkg_cache_root,
        // then inspect metadata and atomically rename to the final cache name.
        let staging_hint = pkg_cache_root.join("import.tar.gz");
        let (tmp_cache, mut tmp_file) = create_unique_temp_file(&staging_hint)?;
        let copy_res = File::open(&tarball_path)
            .and_then(|mut src| io::copy(&mut src, &mut tmp_file))
            .and_then(|_| tmp_file.flush())
            .and_then(|_| tmp_file.sync_all());
        drop(tmp_file);
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&tmp_cache);
            return Err(format!(
                "Failed to stage external tarball {:?}: {}",
                tarball_path, e
            ));
        }

        let meta = match read_tar_metadata(&tmp_cache) {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&tmp_cache);
                return Err(e);
            }
        };
        let pkg_name = meta
            .pkg_manifest
            .package
            .name
            .as_deref()
            .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
        let pkg_version = meta.pkg_manifest.package.version_string();
        if let Err(e) = validate_pkg_name(pkg_name) {
            let _ = fs::remove_file(&tmp_cache);
            return Err(e);
        }
        let build_id = extract_build_id(&tarball_path, pkg_name, &pkg_version);
        let cached_filename = format!("{}-{}-{}.tar.gz", pkg_name, pkg_version, build_id);
        let dest = pkg_cache_root.join(&cached_filename);
        if let Err(e) = fs::rename(&tmp_cache, &dest) {
            let _ = fs::remove_file(&tmp_cache);
            return Err(format!("Failed to cache package to {:?}: {}", dest, e));
        }
        dest
    };

    let meta = read_tar_metadata(&cached_path)?;
    let pkg_name = meta
        .pkg_manifest
        .package
        .name
        .as_deref()
        .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
    validate_pkg_name(pkg_name)?;

    let _report = apply_package_tarball(&cached_path, rw_system_root)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::os::unix::fs::PermissionsExt;

    // ── Test helpers ─────────────────────────────────────────────────────

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn test_uid_gid() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    /// Create a unique temporary directory under the workspace for test isolation.
    fn make_test_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp");
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{}_{}_{}", name, std::process::id(), seq));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("cleanup old test dir");
        }
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    /// Build a minimal valid package tarball in memory and write it to `dest`.
    /// Returns the SHA256 hex hash and size of the single payload file.
    fn create_test_tarball(
        dest: &Path,
        pkg_name: &str,
        pkg_version: &str,
        file_content: &[u8],
    ) -> (String, u64) {
        let file_hash = {
            let mut h = Sha256::new();
            h.update(file_content);
            format!("{:x}", h.finalize())
        };

        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\n\
             description = \"test package\"\ndependencies = []\n",
            pkg_name, pkg_version
        );
        let (uid, gid) = test_uid_gid();
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/hello\"\nsha256 = \"{}\"\n\
             size = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
            file_hash,
            file_content.len(),
            uid,
            gid,
        );

        let out_file = File::create(dest).expect("create tarball");
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        // Add meta/package.manifest
        let manifest_bytes = manifest.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "meta/package.manifest", manifest_bytes)
            .expect("append manifest");

        // Add meta/files.toml
        let files_bytes = files_toml.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(files_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "meta/files.toml", files_bytes)
            .expect("append files.toml");

        // Add the payload file
        let mut header = tar::Header::new_gnu();
        header.set_size(file_content.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/bin/hello", file_content)
            .expect("append payload");

        builder.finish().expect("finish tarball");
        (file_hash, file_content.len() as u64)
    }

    // ── SHA256 Tests ─────────────────────────────────────────────────────

    #[test]
    fn test_compute_sha256_of_file() {
        let dir = make_test_dir("sha256");
        let file_path = dir.join("sample.txt");
        fs::write(&file_path, b"hello world\n").unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
        // Known SHA256 of "hello world\n"
        assert_eq!(
            hash,
            "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_compute_sha256_empty_file() {
        let dir = make_test_dir("sha256_empty");
        let file_path = dir.join("empty.txt");
        fs::write(&file_path, b"").unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
        // Known SHA256 of empty string
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_compute_sha256_nonexistent_file() {
        let result = compute_sha256_of_file(Path::new("/nonexistent/file.txt"));
        assert!(result.is_err());
    }

    // ── Build ID Extraction Tests ────────────────────────────────────────

    #[test]
    fn test_extract_build_id_standard() {
        let path = Path::new("build/packages/zlib-1.3.1-1.tar.gz");
        assert_eq!(extract_build_id(path, "zlib", "1.3.1"), "1");
    }

    #[test]
    fn test_extract_build_id_custom() {
        let path = Path::new("/cache/kitty-0.35.2-42.tar.gz");
        assert_eq!(extract_build_id(path, "kitty", "0.35.2"), "42");
    }

    #[test]
    fn test_extract_build_id_fallback() {
        let path = Path::new("my-custom-package.tar.gz");
        assert_eq!(extract_build_id(path, "zlib", "1.3.1"), "1");
    }

    #[test]
    fn test_extract_build_id_mismatched_name() {
        let path = Path::new("other-pkg-2.0.0-5.tar.gz");
        assert_eq!(extract_build_id(path, "zlib", "1.3.1"), "1");
    }

    // ── Tarball Extraction Tests ─────────────────────────────────────────

    #[test]
    fn test_extract_entry_from_tarball_found() {
        let dir = make_test_dir("extract_entry");
        let tarball = dir.join("test-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "test", "1.0.0", b"#!/bin/sh\necho hi\n");

        let result = extract_entry_from_tarball(&tarball, "meta/files.toml").unwrap();
        assert!(result.is_some());
        let content = String::from_utf8(result.unwrap()).unwrap();
        assert!(content.contains("[[files]]"));
        assert!(content.contains("usr/bin/hello"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_extract_entry_from_tarball_not_found() {
        let dir = make_test_dir("extract_missing");
        let tarball = dir.join("test-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "test", "1.0.0", b"content");

        let result = extract_entry_from_tarball(&tarball, "nonexistent/file.txt").unwrap();
        assert!(result.is_none());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_extract_entry_manifest() {
        let dir = make_test_dir("extract_manifest");
        let tarball = dir.join("hello-2.0.0-1.tar.gz");
        create_test_tarball(&tarball, "hello", "2.0.0", b"binary");

        let result = extract_entry_from_tarball(&tarball, "meta/package.manifest").unwrap();
        assert!(result.is_some());
        let content = String::from_utf8(result.unwrap()).unwrap();
        assert!(content.contains("name = \"hello\""));
        assert!(content.contains("version = \"2.0.0\""));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_extract_file_to_dest() {
        let dir = make_test_dir("extract_to_dest");
        let tarball = dir.join("test-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "test", "1.0.0", b"#!/bin/sh\necho hello\n");

        let dest = dir.join("output/usr/bin/hello");
        extract_file_to_dest(&tarball, "usr/bin/hello", &dest).unwrap();

        assert!(dest.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"#!/bin/sh\necho hello\n");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_extract_file_to_dest_not_found() {
        let dir = make_test_dir("extract_dest_missing");
        let tarball = dir.join("test-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "test", "1.0.0", b"x");

        let result = extract_file_to_dest(&tarball, "nonexistent", &dir.join("out"));
        assert!(result.is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── File Status / Diff Engine Tests ──────────────────────────────────

    #[test]
    fn test_check_file_status_missing() {
        let record = FileRecord {
            path: "./usr/bin/nope".to_string(),
            file_type: "file".to_string(),
            sha256: Some("abc123".to_string()),
            size: Some(100),
            mode: Some("0755".to_string()),
            uid: Some(0),
            gid: Some(0),
            target: None,
        };
        match check_file_status(Path::new("/nonexistent/path"), &record).unwrap() {
            FileStatus::Missing => {} // expected
            _ => panic!("Expected FileStatus::Missing"),
        }
    }

    #[test]
    fn test_check_file_status_identical() {
        let dir = make_test_dir("status_identical");
        let file_path = dir.join("testfile");
        let content = b"identical content";
        fs::write(&file_path, content).unwrap();

        // Compute real hash
        let hash = compute_sha256_of_file(&file_path).unwrap();
        let meta = fs::metadata(&file_path).unwrap();

        let record = FileRecord {
            path: "./testfile".to_string(),
            file_type: "file".to_string(),
            sha256: Some(hash),
            size: Some(content.len() as u64),
            mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
            uid: Some(meta.uid()),
            gid: Some(meta.gid()),
            target: None,
        };

        match check_file_status(&file_path, &record).unwrap() {
            FileStatus::Identical => {} // expected
            FileStatus::Changed => {
                panic!("Expected identical, got changed")
            }
            FileStatus::Missing => panic!("Expected identical, got missing"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_file_status_changed_size() {
        let dir = make_test_dir("status_size");
        let file_path = dir.join("testfile");
        fs::write(&file_path, b"short").unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        let record = FileRecord {
            path: "./testfile".to_string(),
            file_type: "file".to_string(),
            sha256: Some("doesntmatter".to_string()),
            size: Some(99999), // different size
            mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
            uid: Some(meta.uid()),
            gid: Some(meta.gid()),
            target: None,
        };

        match check_file_status(&file_path, &record).unwrap() {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_file_status_changed_sha256() {
        let dir = make_test_dir("status_sha256");
        let file_path = dir.join("testfile");
        let content = b"some data";
        fs::write(&file_path, content).unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        let record = FileRecord {
            path: "./testfile".to_string(),
            file_type: "file".to_string(),
            sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ),
            size: Some(content.len() as u64),
            mode: Some(format!("{:04o}", meta.mode() & 0o7777)),
            uid: Some(meta.uid()),
            gid: Some(meta.gid()),
            target: None,
        };

        match check_file_status(&file_path, &record).unwrap() {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_file_status_changed_mode() {
        let dir = make_test_dir("status_mode");
        let file_path = dir.join("testfile");
        let content = b"mode test";
        fs::write(&file_path, content).unwrap();
        fs::set_permissions(&file_path, Permissions::from_mode(0o644)).unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
        let meta = fs::metadata(&file_path).unwrap();

        let record = FileRecord {
            path: "./testfile".to_string(),
            file_type: "file".to_string(),
            sha256: Some(hash),
            size: Some(content.len() as u64),
            mode: Some("0755".to_string()), // different from 0644
            uid: Some(meta.uid()),
            gid: Some(meta.gid()),
            target: None,
        };

        match check_file_status(&file_path, &record).unwrap() {
            FileStatus::Changed => {}
            _ => panic!("Expected FileStatus::Changed"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── Package Registration Tests ───────────────────────────────────────

    #[test]
    fn test_register_package_new_file() {
        let dir = make_test_dir("register_new");
        let config = dir.join("etc/freeside/packages.toml");

        register_package(&config, "myapp", "/cache/myapp-1.0.0-1.tar.gz", "1.0.0").unwrap();

        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("[packages.local.myapp]"));
        assert!(content.contains("path = \"/cache/myapp-1.0.0-1.tar.gz\""));
        assert!(content.contains("version = \"1.0.0\""));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_register_package_append() {
        let dir = make_test_dir("register_append");
        let config = dir.join("etc/freeside/packages.toml");

        register_package(&config, "aaa", "/cache/aaa-1.0-1.tar.gz", "1.0").unwrap();
        register_package(&config, "bbb", "/cache/bbb-2.0-1.tar.gz", "2.0").unwrap();

        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("[packages.local.aaa]"));
        assert!(content.contains("[packages.local.bbb]"));
        assert!(content.contains("version = \"1.0\""));
        assert!(content.contains("version = \"2.0\""));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_register_package_update_existing() {
        let dir = make_test_dir("register_update");
        let config = dir.join("etc/freeside/packages.toml");

        register_package(&config, "myapp", "/cache/myapp-1.0.0-1.tar.gz", "1.0.0").unwrap();
        register_package(&config, "myapp", "/cache/myapp-2.0.0-1.tar.gz", "2.0.0").unwrap();

        let content = fs::read_to_string(&config).unwrap();
        // Should have the updated version, not the old one
        assert!(content.contains("version = \"2.0.0\""));
        assert!(!content.contains("version = \"1.0.0\""));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_register_package_preserves_existing_sections() {
        let dir = make_test_dir("register_preserve");
        let config = dir.join("etc/freeside/packages.toml");

        // Write a pre-existing config with [system] section
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(
            &config,
            "[system]\nprofile = \"desktop\"\ntree = \"abc123\"\n\n[packages]\napps = [\"firefox\"]\n",
        )
        .unwrap();

        register_package(&config, "kitty", "/cache/kitty-0.35-1.tar.gz", "0.35").unwrap();

        let content = fs::read_to_string(&config).unwrap();
        // Original sections must be preserved
        assert!(content.contains("profile = \"desktop\""));
        assert!(content.contains("tree = \"abc123\""));
        // New local section must exist
        assert!(content.contains("[packages.local.kitty]"));

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── Package Input Resolution Tests ───────────────────────────────────

    #[test]
    fn test_resolve_input_tarball_path() {
        let dir = make_test_dir("resolve_path");
        let tarball = dir.join("myapp-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "myapp", "1.0.0", b"x");

        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        match resolve_package_input(tarball.to_str().unwrap(), &cache).unwrap() {
            PackageSource::External(p) => assert_eq!(p, tarball),
            PackageSource::Cached(_) => panic!("Expected External"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_resolve_input_nonexistent_path() {
        let cache = Path::new("/tmp/nonexistent_cache_dir_xyz");
        let result = resolve_package_input("/no/such/file.tar.gz", cache);
        assert!(result.is_err());
    }

    #[test]
    fn test_resolve_input_cache_reference() {
        let dir = make_test_dir("resolve_cache_ref");
        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        let tarball = cache.join("kitty-0.35.2-1.tar.gz");
        create_test_tarball(&tarball, "kitty", "0.35.2", b"meow");

        match resolve_package_input("kitty-0.35.2", &cache).unwrap() {
            PackageSource::Cached(p) => assert_eq!(p, tarball),
            PackageSource::External(_) => panic!("Expected Cached"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_resolve_input_cache_reference_not_found() {
        let dir = make_test_dir("resolve_cache_miss");
        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        let result = resolve_package_input("nonexistent-1.0.0", &cache);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not found in cache"));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_resolve_input_path_inside_cache_detected() {
        let dir = make_test_dir("resolve_in_cache");
        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        let tarball = cache.join("myapp-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "myapp", "1.0.0", b"data");

        // Pass the full path, but it's inside the cache — should be Cached
        match resolve_package_input(tarball.to_str().unwrap(), &cache).unwrap() {
            PackageSource::Cached(_) => {} // expected
            PackageSource::External(_) => panic!("Expected Cached for path inside cache dir"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── Full Pipeline Integration Test ───────────────────────────────────

    #[test]
    fn test_install_package_full_pipeline() {
        let dir = make_test_dir("full_pipeline");
        let staging = dir.join("staging");
        let cache = dir.join("cache");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let tarball = dir.join("mypkg-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "mypkg", "1.0.0", b"#!/bin/sh\necho test\n");

        install_package_impl(tarball.to_str().unwrap(), &staging, &cache).unwrap();

        // Verify: payload file was extracted
        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists(), "Payload file should be installed");
        assert_eq!(fs::read(&installed).unwrap(), b"#!/bin/sh\necho test\n");

        // Verify: package was cached
        let cached = cache.join("mypkg-1.0.0-1.tar.gz");
        assert!(cached.exists(), "Tarball should be in cache");

        // Verify: offline rootfs staging does NOT leak host cache paths into etc/freeside/packages.toml
        let config = staging.join("etc/freeside/packages.toml");
        assert!(
            !config.exists(),
            "offline pkg install must not write packages.toml"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_install_package_from_cache_skips_copy() {
        let dir = make_test_dir("from_cache");
        let staging = dir.join("staging");
        let cache = dir.join("cache");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&cache).unwrap();

        // Place tarball directly in cache
        let tarball = cache.join("cached-pkg-2.0.0-1.tar.gz");
        create_test_tarball(&tarball, "cached-pkg", "2.0.0", b"cached binary");

        // Install via name reference (not path)
        install_package_impl("cached-pkg-2.0.0", &staging, &cache).unwrap();

        // Verify: payload installed
        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists());
        assert_eq!(fs::read(&installed).unwrap(), b"cached binary");

        // Verify: no duplicate file was created in cache
        let cache_files: Vec<_> = fs::read_dir(&cache)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            cache_files.len(),
            1,
            "Should still be exactly one file in cache"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_install_package_idempotent() {
        let dir = make_test_dir("idempotent");
        let staging = dir.join("staging");
        let cache = dir.join("cache");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let tarball = dir.join("idempkg-1.0.0-1.tar.gz");
        create_test_tarball(&tarball, "idempkg", "1.0.0", b"static content");

        // Install twice
        install_package_impl(tarball.to_str().unwrap(), &staging, &cache).unwrap();
        install_package_impl(tarball.to_str().unwrap(), &staging, &cache).unwrap();

        // Should still work — file is identical so it should be skipped
        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists());
        assert_eq!(fs::read(&installed).unwrap(), b"static content");

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── FilesManifest Parse Tests ────────────────────────────────────────

    #[test]
    fn test_files_manifest_parse() {
        let toml_str = r#"
[[files]]
path = "./usr/bin/kitty"
sha256 = "abc123"
size = 1024
mode = "0755"
uid = 0
gid = 0

[[files]]
path = "./usr/lib/libfoo.so"
sha256 = "def456"
size = 2048
mode = "0644"
uid = 0
gid = 0
"#;
        let manifest: FilesManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert_eq!(manifest.files[0].path, "./usr/bin/kitty");
        assert_eq!(manifest.files[0].mode.as_deref(), Some("0755"));
        assert_eq!(manifest.files[1].path, "./usr/lib/libfoo.so");
        assert_eq!(manifest.files[1].size, Some(2048));
    }

    #[test]
    fn test_files_manifest_parse_empty() {
        let toml_str = "files = []\n";
        let manifest: FilesManifest = toml::from_str(toml_str).unwrap();
        assert!(manifest.files.is_empty());
    }

    #[test]
    fn test_files_manifest_parse_invalid() {
        let toml_str = "this is not valid toml [[[";
        let result: Result<FilesManifest, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    // ── Apply Metadata Tests ─────────────────────────────────────────────

    #[test]
    fn test_apply_file_metadata_permissions() {
        let dir = make_test_dir("apply_meta");
        let file_path = dir.join("testbin");
        fs::write(&file_path, b"binary").unwrap();
        fs::set_permissions(&file_path, Permissions::from_mode(0o644)).unwrap();

        let (uid, gid) = test_uid_gid();

        let record = FileRecord {
            path: "./testbin".to_string(),
            file_type: "file".to_string(),
            sha256: Some("unused".to_string()),
            size: Some(6),
            mode: Some("0755".to_string()),
            uid: Some(uid),
            gid: Some(gid),
            target: None,
        };

        apply_file_metadata(&file_path, &record).unwrap();

        let meta = fs::metadata(&file_path).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o755);

        fs::remove_dir_all(&dir).unwrap();
    }

    // ── Single-Pass, Symlink/Hardlink, Relocation & Removal Tests ────────

    fn build_rich_test_tarball(dest: &Path, pkg_name: &str, pkg_version: &str) {
        let (uid, gid) = test_uid_gid();
        let bin_bytes = b"#!/bin/sh\necho rich\n";
        let cfg_bytes = b"setting=1\n";

        let bin_hash = {
            let mut h = Sha256::new();
            h.update(bin_bytes);
            format!("{:x}", h.finalize())
        };
        let cfg_hash = {
            let mut h = Sha256::new();
            h.update(cfg_bytes);
            format!("{:x}", h.finalize())
        };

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

        // Hardlink
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Link);
        h.set_size(0);
        h.set_link_name("./usr/bin/rich").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/rich-hard", &[][..])
            .unwrap();

        // Relative symlink
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_link_name("rich").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/rich-sym", &[][..])
            .unwrap();

        // Dangling symlink
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_link_name("/nonexistent/target").unwrap();
        h.set_cksum();
        builder
            .append_data(&mut h, "./usr/bin/dangling", &[][..])
            .unwrap();

        // /etc file (should relocate to usr/share/freeside/etc/richpkg/rich.conf)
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

        // Regular file + hardlink share inode
        let bin_meta = fs::metadata(root.join("usr/bin/rich")).unwrap();
        let hard_meta = fs::metadata(root.join("usr/bin/rich-hard")).unwrap();
        assert_eq!(bin_meta.ino(), hard_meta.ino());

        // Symlinks (relative & dangling)
        assert_eq!(
            fs::read_link(root.join("usr/bin/rich-sym")).unwrap(),
            PathBuf::from("rich")
        );
        assert_eq!(
            fs::read_link(root.join("usr/bin/dangling")).unwrap(),
            PathBuf::from("/nonexistent/target")
        );

        // /etc relocated to usr/share/freeside/etc
        assert!(!root.join("etc/richpkg/rich.conf").exists());
        assert_eq!(
            fs::read_to_string(root.join("usr/share/freeside/etc/richpkg/rich.conf")).unwrap(),
            "setting=1\n"
        );

        // DB ledger written in v2 format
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

        // Idempotent second run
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

        // Another package also owns usr/bin/rich
        let other_db = root.join("usr/lib/freeside/db/otherpkg.files");
        fs::write(&other_db, "usr/bin/rich\n").unwrap();

        let rem = remove_package("richpkg", &root).unwrap();
        assert_eq!(rem.kept_shared_files, 1);
        assert_eq!(rem.removed_files, 4);
        assert!(rem.pruned_dirs >= 1);

        // Shared file preserved; exclusive files & symlinks removed
        assert!(root.join("usr/bin/rich").exists());
        assert!(fs::symlink_metadata(root.join("usr/bin/rich-hard")).is_err());
        assert!(fs::symlink_metadata(root.join("usr/bin/rich-sym")).is_err());
        assert!(fs::symlink_metadata(root.join("usr/bin/dangling")).is_err());
        assert!(
            !root
                .join("usr/share/freeside/etc/richpkg/rich.conf")
                .exists()
        );

        // Empty subdir pruned, protected dirs preserved
        assert!(!root.join("usr/share/freeside/etc/richpkg").exists());
        assert!(root.join("usr/share/freeside/etc").exists());
        assert!(root.join("usr/bin").exists());

        // DB file deleted
        assert!(!root.join("usr/lib/freeside/db/richpkg.files").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_validate_pkg_name_rejects_traversal() {
        assert!(validate_pkg_name("straylight").is_ok());
        assert!(validate_pkg_name("libstdc++").is_ok());
        assert!(validate_pkg_name("").is_err());
        assert!(validate_pkg_name("..").is_err());
        assert!(validate_pkg_name("../etc").is_err());
        assert!(validate_pkg_name("foo/bar").is_err());
        assert!(validate_pkg_name("-flag").is_err());
    }

    #[test]
    fn test_apply_package_tarball_rejects_parent_dir_traversal() {
        let dir = make_test_dir("reject_traversal");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let tarball = dir.join("evil-1.0.0-1.tar.gz");
        let (uid, gid) = test_uid_gid();
        let payload = b"evil";
        let hash = format!("{:x}", Sha256::digest(payload));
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
            // Build raw header with .. path directly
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

        // Now test undeclared entry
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
                let h = format!("{:x}", Sha256::digest(content));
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

        // Install 'other' owning usr/share/shared.txt
        let other_tb = dir.join("other-1.0.0-1.tar.gz");
        make_pkg(
            &other_tb,
            "other",
            "1.0.0",
            &[("usr/share/shared.txt", b"shared")],
        );
        apply_package_tarball(&other_tb, &root).unwrap();

        // Install 'app' v1 owning usr/bin/old, usr/lib/app/old.so, and usr/share/shared.txt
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

        // Upgrade 'app' to v2 owning only usr/bin/new
        let v2_tb = dir.join("app-2.0.0-1.tar.gz");
        make_pkg(&v2_tb, "app", "2.0.0", &[("usr/bin/new", b"v2")]);
        let report = apply_package_tarball(&v2_tb, &root).unwrap();

        assert!(root.join("usr/bin/new").exists());
        assert!(!root.join("usr/bin/old").exists());
        assert!(!root.join("usr/lib/app/old.so").exists());
        assert!(!root.join("usr/lib/app").exists()); // pruned empty non-protected dir
        assert!(root.join("usr/share/shared.txt").exists()); // shared with 'other'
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

        // 1. Missing sha256 on regular file must be rejected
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

        // 2. file_type mismatch (regular file declared as symlink) must be rejected
        let tb_mismatch = dir.join("mismatch-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tb_mismatch).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let hash = format!("{:x}", Sha256::digest(b"hi"));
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

        // 3. Deferred hardlink whose parent becomes a symlink later in the archive must be rejected
        let tb_hl_escape = dir.join("hlescape-1.0.0-1.tar.gz");
        {
            let out_file = File::create(&tb_hl_escape).unwrap();
            let enc = GzEncoder::new(out_file, Compression::fast());
            let mut builder = tar::Builder::new(enc);
            let hash = format!("{:x}", Sha256::digest(b"hi"));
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
    fn test_import_tarball_stream_rejects_non_regular_fd() {
        let dir = make_test_dir("reject_nonreg_fd");
        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        let dir_fd = File::open(&dir).unwrap();
        let err = import_tarball_stream_to_cache(dir_fd, "pkg.tar.gz", &cache).unwrap_err();
        assert!(err.contains("regular file"), "got: {}", err);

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

        // Simulate a legacy .files ledger written before usr-merge normalization.
        fs::write(
            root.join("usr/lib/freeside/db/libcap.files"),
            "usr/sbin/getcap\n",
        )
        .unwrap();

        let (uid, gid) = test_uid_gid();
        let content = b"getcap-bin";
        let h = format!("{:x}", Sha256::digest(content));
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
        // Simulate a directory previously created under umask 0077.
        fs::set_permissions(&existing_dir, Permissions::from_mode(0o700)).unwrap();

        let (uid, gid) = test_uid_gid();
        let content = b"libunwind";
        let h = format!("{:x}", Sha256::digest(content));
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
        let manifest =
            "[package]\nname = \"llvm\"\nversion = \"23.1.8\"\ndescription = \"x\"\ndependencies = []\n";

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
            // Explicit directory entry with 0755 (should repair existing 0700).
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_mode(0o755);
            dir_hdr.set_size(0);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "usr/lib/x86_64-freeside-linux-musl", &[][..])
                .unwrap();

            // Regular file inside the repaired dir.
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

            // Regular file with missing implicit parent dirs (no Directory tar entry).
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
    fn test_ledger_v2_format_and_parse_roundtrip() {
        let entries = vec![
            LedgerEntry {
                entry_type: LedgerEntryType::Dir,
                mode: Some("0755".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: None,
                digest: None,
                path: "usr/share/doc:extra".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::File,
                mode: Some("0644".to_string()),
                uid: Some(1000),
                gid: Some(1000),
                size: Some(42),
                digest: Some("sha256:deadbeef".to_string()),
                path: "usr/share/doc:extra/readme:1.txt".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Symlink,
                mode: Some("0777".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: None,
                digest: Some("target:readme:1.txt".to_string()),
                path: "usr/share/doc:extra/link:sym".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Hardlink,
                mode: None,
                uid: None,
                gid: None,
                size: None,
                digest: Some("target:usr/share/doc:extra/readme:1.txt".to_string()),
                path: "usr/share/doc:extra/link:hard".to_string(),
            },
        ];

        let formatted = format_pkg_files_ledger(&entries);
        assert!(formatted.starts_with("# package-db version: 2\n"));

        let parsed = parse_pkg_files_ledger(&formatted).unwrap();
        assert_eq!(parsed.version, 2);
        let mut expected = entries.clone();
        expected.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(parsed.entries, expected);

        // Malformed v2 line returns error
        let bad = "# package-db version: 2\nf\t0644\t0\t0\n";
        assert!(parse_pkg_files_ledger(bad).is_err());
    }

    #[test]
    fn test_ledger_v1_legacy_fallback_parsing() {
        let v1 = "./usr/bin/foo\netc/foo.conf\n\nusr/sbin/bar\n";
        let parsed = parse_pkg_files_ledger(v1).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].entry_type, LedgerEntryType::File);
        assert_eq!(parsed.entries[0].mode, None);
        assert_eq!(parsed.entries[0].uid, None);
        assert_eq!(parsed.entries[0].gid, None);
        assert_eq!(parsed.entries[0].size, None);
        assert_eq!(parsed.entries[0].digest, None);
        assert_eq!(parsed.entries[0].path, "usr/bin/foo");
        assert_eq!(parsed.entries[1].path, "usr/share/freeside/etc/foo.conf");
        assert_eq!(parsed.entries[2].path, "usr/bin/bar");
    }

    #[test]
    fn test_apply_package_tarball_writes_v2_ledger_all_types_and_from_tarball() {
        let dir = make_test_dir("v2_all_types");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let (uid, gid) = test_uid_gid();
        let bin_bytes = b"hello-v2";
        let bin_sha = format!("{:x}", Sha256::digest(bin_bytes));
        let files_toml = format!(
            concat!(
                "[[files]]\npath = \"./usr/bin/v2bin\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n\n",
                "[[files]]\npath = \"./usr/bin/v2hard\"\ntype = \"hardlink\"\ntarget = \"./usr/bin/v2bin\"\n\n",
                "[[files]]\npath = \"./usr/bin/v2sym\"\ntype = \"symlink\"\ntarget = \"v2bin\"\nuid = {}\ngid = {}\n"
            ),
            bin_sha,
            bin_bytes.len(),
            uid,
            gid,
            uid,
            gid
        );
        let manifest =
            "[package]\nname = \"v2pkg\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";

        let tb = dir.join("v2pkg-1.0.0-1.tar.gz");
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
            builder.append_data(&mut dir_hdr, "./usr/bin", &[][..]).unwrap();

            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(bin_bytes.len() as u64);
            file_hdr.set_mode(0o755);
            file_hdr.set_uid(uid as u64);
            file_hdr.set_gid(gid as u64);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "./usr/bin/v2bin", &bin_bytes[..])
                .unwrap();

            let mut hl_hdr = tar::Header::new_gnu();
            hl_hdr.set_entry_type(EntryType::Link);
            hl_hdr.set_size(0);
            hl_hdr.set_link_name("./usr/bin/v2bin").unwrap();
            hl_hdr.set_cksum();
            builder
                .append_data(&mut hl_hdr, "./usr/bin/v2hard", &[][..])
                .unwrap();

            let mut sl_hdr = tar::Header::new_gnu();
            sl_hdr.set_entry_type(EntryType::Symlink);
            sl_hdr.set_size(0);
            sl_hdr.set_link_name("v2bin").unwrap();
            sl_hdr.set_cksum();
            builder
                .append_data(&mut sl_hdr, "./usr/bin/v2sym", &[][..])
                .unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }

        apply_package_tarball(&tb, &root).unwrap();
        let db_raw = fs::read_to_string(root.join("usr/lib/freeside/db/v2pkg.files")).unwrap();
        assert!(db_raw.starts_with("# package-db version: 2\n"));
        assert!(db_raw.contains("d\t0755\t0\t0\t-\t-\tusr/bin\n"));
        assert!(db_raw.contains(&format!(
            "f\t0755\t{}\t{}\t{}\tsha256:{}\tusr/bin/v2bin\n",
            uid,
            gid,
            bin_bytes.len(),
            bin_sha
        )));
        assert!(db_raw.contains("h\t-\t-\t-\t-\ttarget:usr/bin/v2bin\tusr/bin/v2hard\n"));
        assert!(db_raw.contains(&format!(
            "l\t0777\t{}\t{}\t-\ttarget:v2bin\tusr/bin/v2sym\n",
            uid, gid
        )));

        // Fallback helper produces matching entries
        let from_tb = ledger_entries_from_tarball(&tb).unwrap();
        let parsed = parse_pkg_files_ledger(&db_raw).unwrap();
        assert_eq!(from_tb, parsed.entries);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_remove_and_upgrade_with_v2_dir_rows_no_eisdir() {
        let dir = make_test_dir("v2_dir_eisdir");
        let root = dir.join("rootfs");
        fs::create_dir_all(&root).unwrap();

        let (uid, gid) = test_uid_gid();
        let v1_bytes = b"v1-tool";
        let v1_sha = format!("{:x}", Sha256::digest(v1_bytes));
        let v2_bytes = b"v2-tool";
        let v2_sha = format!("{:x}", Sha256::digest(v2_bytes));

        let build_pkg = |tb_path: &Path, dir_path: &str, file_path: &str, content: &[u8], sha: &str| {
            let files_toml = format!(
                "[[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
                file_path,
                sha,
                content.len(),
                uid,
                gid
            );
            let manifest =
                "[package]\nname = \"dirpkg\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";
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
        build_pkg(&tb1, "usr/share/dirpkg-v1", "usr/share/dirpkg-v1/tool", v1_bytes, &v1_sha);
        apply_package_tarball(&tb1, &root).unwrap();

        // Upgrade to v2 which retires usr/share/dirpkg-v1/tool and its v2 `d` row usr/share/dirpkg-v1
        let tb2 = dir.join("dirpkg-2.0.0-1.tar.gz");
        build_pkg(&tb2, "usr/share/dirpkg-v2", "usr/share/dirpkg-v2/tool", v2_bytes, &v2_sha);
        let upg = apply_package_tarball(&tb2, &root).unwrap();
        assert_eq!(upg.retired_files, vec!["usr/share/dirpkg-v1/tool".to_string()]);
        assert!(!root.join("usr/share/dirpkg-v1").exists());

        // Remove v2 which has a v2 `d` row usr/share/dirpkg-v2
        let rem = remove_package("dirpkg", &root).unwrap();
        assert_eq!(rem.removed_files, 1);
        assert!(!root.join("usr/share/dirpkg-v2").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_verify_ledger_against_root_drift_and_clean() {
        let dir = make_test_dir("verify_drift");
        let root = dir.join("rootfs");
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::set_permissions(root.join("usr/bin"), Permissions::from_mode(0o755)).unwrap();

        let file_path = root.join("usr/bin/app");
        fs::write(&file_path, b"good-bytes").unwrap();
        fs::set_permissions(&file_path, Permissions::from_mode(0o755)).unwrap();
        let file_sha = format!("{:x}", Sha256::digest(b"good-bytes"));

        fs::hard_link(&file_path, root.join("usr/bin/app-hard")).unwrap();
        std::os::unix::fs::symlink("app", root.join("usr/bin/app-sym")).unwrap();

        let (uid, gid) = test_uid_gid();
        let entries = vec![
            LedgerEntry {
                entry_type: LedgerEntryType::Dir,
                mode: Some("0755".to_string()),
                uid: Some(uid),
                gid: Some(gid),
                size: None,
                digest: None,
                path: "usr/bin".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::File,
                mode: Some("0755".to_string()),
                uid: Some(uid),
                gid: Some(gid),
                size: Some(10),
                digest: Some(format!("sha256:{}", file_sha)),
                path: "usr/bin/app".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Hardlink,
                mode: None,
                uid: None,
                gid: None,
                size: None,
                digest: Some("target:usr/bin/app".to_string()),
                path: "usr/bin/app-hard".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Symlink,
                mode: Some("0777".to_string()),
                uid: Some(uid),
                gid: Some(gid),
                size: None,
                digest: Some("target:app".to_string()),
                path: "usr/bin/app-sym".to_string(),
            },
        ];

        // Clean root passes with zero drift
        assert!(verify_ledger_against_root(&entries, &root).is_empty());

        // Introduce:
        // 1. dir mode mismatch (0700 vs 0755)
        fs::set_permissions(root.join("usr/bin"), Permissions::from_mode(0o700)).unwrap();
        // 2. checksum mismatch (same size 10 bytes, different content)
        fs::write(&file_path, b"evil-bytes").unwrap();
        // 3. symlink target mismatch
        fs::remove_file(root.join("usr/bin/app-sym")).unwrap();
        std::os::unix::fs::symlink("other", root.join("usr/bin/app-sym")).unwrap();
        // 4. missing file
        fs::remove_file(root.join("usr/bin/app-hard")).unwrap();

        let drift = verify_ledger_against_root(&entries, &root);
        let pairs: Vec<(&str, &str)> = drift
            .iter()
            .map(|d| (d.path.as_str(), d.kind.as_str()))
            .collect();
        assert!(pairs.contains(&("usr/bin", "mode_mismatch")));
        assert!(pairs.contains(&("usr/bin/app", "checksum_mismatch")));
        assert!(pairs.contains(&("usr/bin/app-sym", "symlink_mismatch")));
        assert!(pairs.contains(&("usr/bin/app-hard", "missing")));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_verify_ledger_skips_volatile_runtime_paths() {
        let dir = make_test_dir("verify_volatile");
        let root = dir.join("root");
        fs::create_dir_all(root.join("boot")).unwrap();
        fs::create_dir_all(root.join("var/log/journal")).unwrap();
        fs::set_permissions(root.join("boot"), Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(root.join("var/log/journal"), Permissions::from_mode(0o2755)).unwrap();

        let entries = vec![
            LedgerEntry {
                entry_type: LedgerEntryType::Dir,
                mode: Some("0755".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: None,
                digest: None,
                path: "boot".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Dir,
                mode: Some("0755".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: None,
                digest: None,
                path: "var/log/journal".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::Dir,
                mode: Some("0755".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: None,
                digest: None,
                path: "run/tpm2-tss".to_string(),
            },
            LedgerEntry {
                entry_type: LedgerEntryType::File,
                mode: Some("0644".to_string()),
                uid: Some(0),
                gid: Some(0),
                size: Some(4),
                digest: Some("sha256:abcd".to_string()),
                path: "usr/share/missing.txt".to_string(),
            },
        ];

        let drift = verify_ledger_against_root(&entries, &root);
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].path, "usr/share/missing.txt");
        assert_eq!(drift[0].kind, "missing");

        fs::remove_dir_all(&dir).unwrap();
    }
}
