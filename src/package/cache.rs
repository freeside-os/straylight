use crate::foundation::atomic_fs::{create_unique_temp_file, write_atomic_bytes};
use crate::foundation::crypto::encode_hex;
use crate::foundation::validation::{validate_pkg_name, validate_pkg_version};
use crate::package::applier::apply_package_tarball_with_meta;
use crate::package::archive::{read_tar_metadata, verify_tarball_integrity};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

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

    if input.contains('/') || input.ends_with(".tar.gz") || input.ends_with(".tgz") {
        if as_path.exists() {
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
            candidates.sort_by(|a, b| {
                let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
                let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
                mb.cmp(&ma)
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
// packages.toml registration & cache import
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

    let sha256 = encode_hex(&hasher.finalize());
    let meta = match read_tar_metadata(&tmp_cache) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&tmp_cache);
            return Err(e);
        }
    };
    let pkg_version = meta.pkg_manifest.package.version_string();
    let pkg_name = match meta.pkg_manifest.package.name {
        Some(n) => n,
        None => {
            let _ = fs::remove_file(&tmp_cache);
            return Err("meta/package.manifest is missing package.name".to_string());
        }
    };
    if let Err(e) = validate_pkg_name(&pkg_name).and_then(|()| validate_pkg_version(&pkg_version)) {
        let _ = fs::remove_file(&tmp_cache);
        return Err(e);
    }
    if let Err(e) = verify_tarball_integrity(&tmp_cache) {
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

    let (cached_path, meta) = if from_cache {
        let meta = read_tar_metadata(&tarball_path)?;
        let pkg_name = meta
            .pkg_manifest
            .package
            .name
            .as_deref()
            .ok_or_else(|| "meta/package.manifest is missing package.name".to_string())?;
        let pkg_version = meta.pkg_manifest.package.version_string();
        validate_pkg_name(pkg_name)?;
        validate_pkg_version(&pkg_version)?;
        (tarball_path, meta)
    } else {
        fs::create_dir_all(pkg_cache_root).map_err(|e| {
            format!(
                "Failed to create cache directory {:?}: {}",
                pkg_cache_root, e
            )
        })?;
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
        let pkg_name = match meta.pkg_manifest.package.name.as_deref() {
            Some(n) => n,
            None => {
                let _ = fs::remove_file(&tmp_cache);
                return Err("meta/package.manifest is missing package.name".to_string());
            }
        };
        let pkg_version = meta.pkg_manifest.package.version_string();
        if let Err(e) =
            validate_pkg_name(pkg_name).and_then(|()| validate_pkg_version(&pkg_version))
        {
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
        (dest, meta)
    };

    let _report = apply_package_tarball_with_meta(&cached_path, rw_system_root, &meta)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::test_helpers::{create_test_tarball, make_test_dir};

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

    #[test]
    fn test_register_package_new_file() {
        let dir = make_test_dir("register_new");
        let config = dir.join("etc/freeside/packages.toml");

        register_local_package_with_sha(
            &config,
            "myapp",
            "/cache/myapp-1.0.0-1.tar.gz",
            "1.0.0",
            "",
        )
        .unwrap();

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

        register_local_package_with_sha(&config, "aaa", "/cache/aaa-1.0-1.tar.gz", "1.0", "")
            .unwrap();
        register_local_package_with_sha(&config, "bbb", "/cache/bbb-2.0-1.tar.gz", "2.0", "")
            .unwrap();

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

        register_local_package_with_sha(
            &config,
            "myapp",
            "/cache/myapp-1.0.0-1.tar.gz",
            "1.0.0",
            "",
        )
        .unwrap();
        register_local_package_with_sha(
            &config,
            "myapp",
            "/cache/myapp-2.0.0-1.tar.gz",
            "2.0.0",
            "",
        )
        .unwrap();

        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("version = \"2.0.0\""));
        assert!(!content.contains("version = \"1.0.0\""));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_register_package_preserves_existing_sections() {
        let dir = make_test_dir("register_preserve");
        let config = dir.join("etc/freeside/packages.toml");

        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(
            &config,
            "[system]\nprofile = \"desktop\"\ntree = \"abc123\"\n\n[packages]\napps = [\"firefox\"]\n",
        )
        .unwrap();

        register_local_package_with_sha(&config, "kitty", "/cache/kitty-0.35-1.tar.gz", "0.35", "")
            .unwrap();

        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("profile = \"desktop\""));
        assert!(content.contains("tree = \"abc123\""));
        assert!(content.contains("[packages.local.kitty]"));

        fs::remove_dir_all(&dir).unwrap();
    }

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

        match resolve_package_input(tarball.to_str().unwrap(), &cache).unwrap() {
            PackageSource::Cached(_) => {}
            PackageSource::External(_) => panic!("Expected Cached for path inside cache dir"),
        }

        fs::remove_dir_all(&dir).unwrap();
    }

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

        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists(), "Payload file should be installed");
        assert_eq!(fs::read(&installed).unwrap(), b"#!/bin/sh\necho test\n");

        let cached = cache.join("mypkg-1.0.0-1.tar.gz");
        assert!(cached.exists(), "Tarball should be in cache");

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

        let tarball = cache.join("cached-pkg-2.0.0-1.tar.gz");
        create_test_tarball(&tarball, "cached-pkg", "2.0.0", b"cached binary");

        install_package_impl("cached-pkg-2.0.0", &staging, &cache).unwrap();

        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists());
        assert_eq!(fs::read(&installed).unwrap(), b"cached binary");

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

        install_package_impl(tarball.to_str().unwrap(), &staging, &cache).unwrap();
        install_package_impl(tarball.to_str().unwrap(), &staging, &cache).unwrap();

        let installed = staging.join("usr/bin/hello");
        assert!(installed.exists());
        assert_eq!(fs::read(&installed).unwrap(), b"static content");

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
    fn test_import_tarball_stream_rejects_non_regular_fd() {
        let dir = make_test_dir("reject_nonreg_fd");
        let cache = dir.join("cache");
        fs::create_dir_all(&cache).unwrap();

        let dir_fd = File::open(&dir).unwrap();
        let err = import_tarball_stream_to_cache(dir_fd, "pkg.tar.gz", &cache).unwrap_err();
        assert!(err.contains("regular file"), "got: {}", err);

        fs::remove_dir_all(&dir).unwrap();
    }
}
