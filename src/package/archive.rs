use crate::foundation::atomic_fs::create_unique_temp_file;
use crate::foundation::crypto::encode_hex;
use crate::foundation::validation::sanitize_rel_path;
use crate::package::manifest::{FileRecord, FilesManifest, PackageManifest};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use tar::{Archive, EntryType};

const MAX_FILES_TOML_BYTES: usize = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

pub struct TarMetadata {
    pub files_manifest: FilesManifest,
    pub pkg_manifest: PackageManifest,
    pub pkg_manifest_raw: String,
}

pub(crate) fn read_capped_entry<R: Read>(
    entry: &mut R,
    limit: usize,
    name: &str,
) -> Result<Vec<u8>, String> {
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

pub(crate) fn read_tar_metadata(tarball_path: &Path) -> Result<TarMetadata, String> {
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

pub(crate) fn extract_and_verify_stream<R: Read>(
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
        let actual = encode_hex(&hasher.finalize());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::crypto::compute_sha256_of_file;
    use crate::package::applier::apply_package_tarball;
    use crate::package::test_helpers::{create_test_tarball, make_test_dir};
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn test_compute_sha256_of_file() {
        let dir = make_test_dir("sha256");
        let file_path = dir.join("sample.txt");
        fs::write(&file_path, b"hello world\n").unwrap();

        let hash = compute_sha256_of_file(&file_path).unwrap();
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

    #[test]
    fn test_read_tar_metadata_and_apply() {
        let dir = make_test_dir("read_tar_metadata");
        let tarball = dir.join("hello-2.0.0-1.tar.gz");
        create_test_tarball(&tarball, "hello", "2.0.0", b"#!/bin/sh\necho hi\n");

        let meta = read_tar_metadata(&tarball).unwrap();
        assert_eq!(meta.pkg_manifest.package.name.as_deref(), Some("hello"));
        assert_eq!(meta.pkg_manifest.package.version_string(), "2.0.0");
        assert!(
            meta.files_manifest
                .files
                .iter()
                .any(|f| f.path == "./usr/bin/hello")
        );

        let root = dir.join("root");
        fs::create_dir_all(&root).unwrap();
        let report = apply_package_tarball(&tarball, &root).unwrap();
        assert_eq!(report.created, 1);
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_read_tar_metadata_missing_manifest() {
        let dir = make_test_dir("missing_manifest");
        let tarball = dir.join("bad-1.0.0-1.tar.gz");
        let out_file = File::create(&tarball).unwrap();
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        builder.finish().unwrap();

        assert!(read_tar_metadata(&tarball).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
