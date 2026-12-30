use crate::foundation::crypto::{compute_sha256_of_file, encode_hex};
use crate::foundation::validation::{is_root, sanitize_rel_path};
use crate::package::applier::{is_usrmerge_compat_link, relocate_install_path};
use crate::package::archive::read_tar_metadata;
use crate::package::manifest::FileRecord;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use tar::{Archive, EntryType};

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
    let first_non_empty = raw.lines().map(str::trim).find(|line| !line.is_empty());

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
                        encode_hex(&hasher.finalize())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::applier::apply_package_tarball;
    use crate::package::test_helpers::{make_test_dir, test_uid_gid};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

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
        let bin_sha = encode_hex(&Sha256::digest(bin_bytes));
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
        let manifest = "[package]\nname = \"v2pkg\"\nversion = \"1.0.0\"\ndescription = \"x\"\ndependencies = []\n";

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
            builder
                .append_data(&mut dir_hdr, "./usr/bin", &[][..])
                .unwrap();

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

        let from_tb = ledger_entries_from_tarball(&tb).unwrap();
        let parsed = parse_pkg_files_ledger(&db_raw).unwrap();
        assert_eq!(from_tb, parsed.entries);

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
        let file_sha = encode_hex(&Sha256::digest(b"good-bytes"));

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

        assert!(verify_ledger_against_root(&entries, &root).is_empty());

        fs::set_permissions(root.join("usr/bin"), Permissions::from_mode(0o700)).unwrap();
        fs::write(&file_path, b"evil-bytes").unwrap();
        fs::remove_file(root.join("usr/bin/app-sym")).unwrap();
        std::os::unix::fs::symlink("other", root.join("usr/bin/app-sym")).unwrap();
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
