use crate::foundation::atomic_fs::{
    create_unique_temp_file, load_toml, write_atomic_bytes, write_toml_atomic,
};
pub use crate::foundation::crypto::KeypairPaths;
use crate::foundation::crypto::{compute_sha256_of_file, encode_hex};
pub use crate::foundation::crypto::{
    generate_ed25519_keypair, load_ed25519_signing_key, sign_manifest_bytes,
};
use crate::foundation::error::StraylightError;
use crate::foundation::time::format_utc_rfc3339_now;
use crate::foundation::validation::{sanitize_rel_path, validate_branch_name};
use crate::package::archive::verify_tarball_integrity;
use crate::package::manifest::{
    BuildProvenance, FileRecord, FilesManifest, PackageManifest, PackageMeta,
};
use crate::repository::client::{DOMAIN_HEAD_V1, DOMAIN_TREE_V1};
use crate::repository::model::{
    HeadManifest, ProfileDef, RepoPackage, RepoTreeManifest, compute_merkle_tree_hash,
};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tar::{Archive, EntryType};

const MAX_META_TOML_BYTES: usize = 1024 * 1024;
const MAX_FILES_TOML_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ProfilesFile {
    profiles: Option<BTreeMap<String, ProfileInputDef>>,
}

#[derive(Debug, Deserialize)]
struct ProfileInputDef {
    #[serde(default)]
    inherits: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    packages: Vec<String>,
}

#[derive(Debug, Clone)]
struct LoadedPackageManifest {
    version: String,
    description: String,
    group: Option<String>,
    dependencies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GenerateRepoOptions {
    pub packages_dir: PathBuf,
    pub tarballs_dir: Option<PathBuf>,
    pub profiles_path: PathBuf,
    pub output_dir: PathBuf,
    pub branch: String,
    pub copy_artifacts: bool,
    pub signing_key: Option<PathBuf>,
    pub base_tree: Option<PathBuf>,
    pub add_tarballs: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct GenerateRepoResult {
    pub tree_hash: String,
    pub tree_sha256: String,
    pub branch: String,
    pub packages_count: usize,
    pub signed: bool,
    pub output_dir: PathBuf,
    pub head_path: PathBuf,
    pub tree_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct SignRepoResult {
    pub head_sig_paths: Vec<PathBuf>,
    pub tree_sig_paths: Vec<PathBuf>,
}

struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn io_err(e: std::io::Error) -> StraylightError {
    StraylightError::TransactionFailed(e.to_string())
}

fn read_capped_entry_string<R: Read>(
    entry: R,
    limit: usize,
    entry_name: &str,
    label: &str,
) -> Result<String, StraylightError> {
    let mut buf = Vec::new();
    entry
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() > limit {
        return Err(StraylightError::Integrity(format!(
            "{} in {} exceeded maximum size of {} bytes",
            entry_name, label, limit
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        StraylightError::Integrity(format!(
            "Invalid UTF-8 in {} of {}: {}",
            entry_name, label, e
        ))
    })
}

fn collect_branch_head_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), StraylightError> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let p = entry.path();
        if p.is_dir() {
            collect_branch_head_files(&p, out)?;
        } else if p.is_file() && p.file_name().and_then(|n| n.to_str()) == Some("head.toml") {
            out.push(p);
        }
    }
    Ok(())
}

pub fn sign_repo_dir(
    repo_dir: &Path,
    signing_key_path: &Path,
) -> Result<SignRepoResult, StraylightError> {
    let sk = load_ed25519_signing_key(signing_key_path)?;
    let mut head_files = Vec::new();
    collect_branch_head_files(&repo_dir.join("branches"), &mut head_files)?;
    head_files.sort();
    if head_files.is_empty() {
        return Err(StraylightError::InvalidInput(format!(
            "No branches/*/head.toml found in {}",
            repo_dir.display()
        )));
    }

    let mut head_sig_paths = Vec::new();
    for head_path in head_files {
        let head_bytes = fs::read(&head_path).map_err(io_err)?;
        let head_sig = sign_manifest_bytes(DOMAIN_HEAD_V1, &head_bytes, &sk);
        let sig_path = PathBuf::from(format!("{}.sig", head_path.display()));
        write_atomic_bytes(&sig_path, format!("{}\n", head_sig).as_bytes())
            .map_err(StraylightError::TransactionFailed)?;
        head_sig_paths.push(sig_path);
    }

    let mut tree_sig_paths = Vec::new();
    let trees_dir = repo_dir.join("trees");
    if trees_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&trees_dir)
            .map_err(io_err)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("toml"))
            .collect();
        entries.sort();
        for tree_path in entries {
            let tree_bytes = fs::read(&tree_path).map_err(io_err)?;
            let tree_sig = sign_manifest_bytes(DOMAIN_TREE_V1, &tree_bytes, &sk);
            let sig_path = PathBuf::from(format!("{}.sig", tree_path.display()));
            write_atomic_bytes(&sig_path, format!("{}\n", tree_sig).as_bytes())
                .map_err(StraylightError::TransactionFailed)?;
            tree_sig_paths.push(sig_path);
        }
    }

    Ok(SignRepoResult {
        head_sig_paths,
        tree_sig_paths,
    })
}

fn hash_leaf_file_into(
    h: &mut Sha256,
    relpath: &str,
    full_path: &Path,
) -> Result<(), StraylightError> {
    let meta = fs::metadata(full_path).map_err(io_err)?;
    h.update(relpath.as_bytes());
    h.update(b"\0");
    h.update(meta.len().to_string().as_bytes());
    h.update(b"\0");
    let mut f = fs::File::open(full_path).map_err(io_err)?;
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(io_err)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(())
}

fn walk_dir_leaves_into(
    h: &mut Sha256,
    relpath: &str,
    dir_path: &Path,
) -> Result<(), StraylightError> {
    let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir_path).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let child_rel = format!("{}/{}", relpath, name);
        if p.is_dir() {
            subdirs.push((child_rel, p));
        } else {
            files.push((child_rel, p));
        }
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (file_rel, file_path) in files {
        hash_leaf_file_into(h, &file_rel, &file_path)?;
    }
    for (sub_rel, sub_path) in subdirs {
        walk_dir_leaves_into(h, &sub_rel, &sub_path)?;
    }
    Ok(())
}

fn hash_file_into(h: &mut Sha256, relpath: &str, full_path: &Path) -> Result<(), StraylightError> {
    if !full_path.exists() {
        h.update(relpath.as_bytes());
        h.update(b"\0MISSING\0");
        return Ok(());
    }
    if full_path.is_dir() {
        h.update(relpath.as_bytes());
        h.update(b"\0DIR\0");
        return walk_dir_leaves_into(h, relpath, full_path);
    }
    hash_leaf_file_into(h, relpath, full_path)
}

pub fn compute_recipe_sha256(pkg_dir: &Path) -> Result<String, StraylightError> {
    let manifest_path = pkg_dir.join("package.manifest");
    if !manifest_path.is_file() {
        return Err(StraylightError::InvalidInput(format!(
            "package.manifest not found in {}",
            pkg_dir.display()
        )));
    }
    let raw = fs::read_to_string(&manifest_path).map_err(io_err)?;
    let parsed: PackageManifest = toml::from_str(&raw).map_err(|e| {
        StraylightError::InvalidInput(format!("Failed parsing {}: {}", manifest_path.display(), e))
    })?;

    let mut h = Sha256::new();
    for fixed in ["package.manifest", "package.justfile"] {
        let fpath = pkg_dir.join(fixed);
        if fpath.exists() {
            hash_file_into(&mut h, fixed, &fpath)?;
        }
    }
    let mut local_files: BTreeSet<String> = BTreeSet::new();
    for src in parsed.sources {
        if let Some(f) = src.file
            && !f.is_empty()
        {
            local_files.insert(f);
        }
    }
    for rel in local_files {
        hash_file_into(&mut h, &rel, &pkg_dir.join(&rel))?;
    }
    Ok(encode_hex(&h.finalize()))
}

pub fn read_tarball_manifest_and_provenance(
    tarball_path: &Path,
) -> Result<(String, String, Option<BuildProvenance>), StraylightError> {
    let (pkg, provenance) = read_tarball_package_meta_and_provenance(tarball_path)?;
    let version = pkg.version_string();
    let name = pkg.name.ok_or_else(|| {
        StraylightError::InvalidInput(format!(
            "meta/package.manifest in {} missing package.name",
            tarball_path.display()
        ))
    })?;
    Ok((name, version, provenance))
}

fn parse_manifest_and_provenance(
    manifest_text: Option<String>,
    build_text: Option<String>,
    label: &str,
) -> Result<(PackageMeta, Option<BuildProvenance>), StraylightError> {
    let manifest_raw = manifest_text.ok_or_else(|| {
        StraylightError::InvalidInput(format!("Tarball {} missing meta/package.manifest", label))
    })?;
    let parsed: PackageManifest = toml::from_str(&manifest_raw).map_err(|e| {
        StraylightError::InvalidInput(format!(
            "Failed parsing meta/package.manifest in {}: {}",
            label, e
        ))
    })?;
    if parsed
        .package
        .name
        .as_deref()
        .is_none_or(|n| n.trim().is_empty())
    {
        return Err(StraylightError::InvalidInput(format!(
            "meta/package.manifest in {} missing package.name",
            label
        )));
    }
    let provenance = match build_text {
        Some(raw) => Some(toml::from_str::<BuildProvenance>(&raw).map_err(|e| {
            StraylightError::InvalidInput(format!(
                "Failed parsing meta/build.toml in {}: {}",
                label, e
            ))
        })?),
        None => None,
    };
    Ok((parsed.package, provenance))
}

pub fn read_tarball_package_meta_and_provenance_from_reader<R: Read>(
    reader: R,
    label: &str,
) -> Result<(PackageMeta, Option<BuildProvenance>), StraylightError> {
    let gz = GzDecoder::new(reader);
    let mut archive = Archive::new(gz);
    let mut manifest_text: Option<String> = None;
    let mut build_text: Option<String> = None;

    for entry in archive.entries().map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let path = entry.path().map_err(io_err)?;
        let norm = path.to_string_lossy().trim_start_matches("./").to_string();
        if norm == "meta/package.manifest" {
            manifest_text = Some(read_capped_entry_string(
                entry,
                MAX_META_TOML_BYTES,
                "meta/package.manifest",
                label,
            )?);
        } else if norm == "meta/build.toml" {
            build_text = Some(read_capped_entry_string(
                entry,
                MAX_META_TOML_BYTES,
                "meta/build.toml",
                label,
            )?);
        }
        if manifest_text.is_some() && build_text.is_some() {
            break;
        }
    }

    parse_manifest_and_provenance(manifest_text, build_text, label)
}

pub fn verify_and_read_tarball_from_reader<R: Read>(
    reader: R,
    label: &str,
) -> Result<(String, PackageMeta, Option<BuildProvenance>), StraylightError> {
    let mut hashing = HashingReader {
        inner: reader,
        hasher: Sha256::new(),
    };
    let mut manifest_text: Option<String> = None;
    let mut files_text: Option<String> = None;
    let mut build_text: Option<String> = None;
    let mut payload_entries: Vec<(String, EntryType)> = Vec::new();

    {
        let gz = GzDecoder::new(&mut hashing);
        let mut archive = Archive::new(gz);
        for entry_result in archive.entries().map_err(|e| {
            StraylightError::Integrity(format!("Failed reading tar {}: {}", label, e))
        })? {
            let entry = entry_result.map_err(|e| {
                StraylightError::Integrity(format!("Failed reading tar entry in {}: {}", label, e))
            })?;
            let path_str = entry
                .path()
                .map_err(|e| {
                    StraylightError::Integrity(format!(
                        "Failed reading entry path in {}: {}",
                        label, e
                    ))
                })?
                .to_string_lossy()
                .to_string();
            let rel_path = sanitize_rel_path(&path_str).map_err(StraylightError::Integrity)?;
            if rel_path == "meta/package.manifest" {
                manifest_text = Some(read_capped_entry_string(
                    entry,
                    MAX_META_TOML_BYTES,
                    "meta/package.manifest",
                    label,
                )?);
                continue;
            }
            if rel_path == "meta/files.toml" {
                files_text = Some(read_capped_entry_string(
                    entry,
                    MAX_FILES_TOML_BYTES,
                    "meta/files.toml",
                    label,
                )?);
                continue;
            }
            if rel_path == "meta/build.toml" {
                build_text = Some(read_capped_entry_string(
                    entry,
                    MAX_META_TOML_BYTES,
                    "meta/build.toml",
                    label,
                )?);
                continue;
            }
            if rel_path.is_empty() || rel_path == "meta" || rel_path.starts_with("meta/") {
                continue;
            }
            let entry_type = entry.header().entry_type();
            if entry_type == EntryType::Directory {
                continue;
            }
            payload_entries.push((rel_path, entry_type));
        }

        let mut gz = archive.into_inner();
        std::io::copy(&mut gz, &mut std::io::sink()).map_err(|e| {
            StraylightError::Integrity(format!("Failed finishing gzip stream {}: {}", label, e))
        })?;
    }
    std::io::copy(&mut hashing, &mut std::io::sink()).map_err(|e| {
        StraylightError::Integrity(format!("Failed draining stream {}: {}", label, e))
    })?;
    let sha256 = encode_hex(&hashing.hasher.finalize());

    let files_raw = files_text.ok_or_else(|| {
        StraylightError::Integrity(format!("Tarball {} missing meta/files.toml", label))
    })?;
    let files_manifest: FilesManifest = toml::from_str(&files_raw).map_err(|e| {
        StraylightError::Integrity(format!(
            "Failed parsing meta/files.toml in {}: {}",
            label, e
        ))
    })?;
    let mut record_map: HashMap<String, &FileRecord> = HashMap::new();
    for rec in &files_manifest.files {
        let clean = sanitize_rel_path(&rec.path).map_err(StraylightError::Integrity)?;
        record_map.insert(clean, rec);
    }

    for (rel_path, entry_type) in payload_entries {
        let rec = record_map.get(&rel_path).copied().ok_or_else(|| {
            StraylightError::Integrity(format!(
                "Package integrity failure in {}: undeclared entry '{}' not in meta/files.toml",
                label, rel_path
            ))
        })?;
        if entry_type == EntryType::Symlink {
            if rec.file_type != "symlink" {
                return Err(StraylightError::Integrity(format!(
                    "Package integrity failure in {}: tar symlink '{}' declared as type '{}'",
                    label, rel_path, rec.file_type
                )));
            }
        } else if entry_type == EntryType::Link {
            if rec.file_type != "hardlink" {
                return Err(StraylightError::Integrity(format!(
                    "Package integrity failure in {}: tar hardlink '{}' declared as type '{}'",
                    label, rel_path, rec.file_type
                )));
            }
        } else if entry_type == EntryType::Regular || entry_type == EntryType::GNUSparse {
            if rec.file_type != "file" {
                return Err(StraylightError::Integrity(format!(
                    "Package integrity failure in {}: tar regular file '{}' declared as type '{}'",
                    label, rel_path, rec.file_type
                )));
            }
            if rec.sha256.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(StraylightError::Integrity(format!(
                    "Package integrity failure in {}: missing sha256 in meta/files.toml for '{}'",
                    label, rel_path
                )));
            }
        } else {
            return Err(StraylightError::Integrity(format!(
                "Package integrity failure in {}: unsupported tar entry type {:?} for '{}'",
                label, entry_type, rel_path
            )));
        }
    }

    let (pkg_meta, provenance) = parse_manifest_and_provenance(manifest_text, build_text, label)
        .map_err(|e| StraylightError::Integrity(e.message().to_string()))?;
    Ok((sha256, pkg_meta, provenance))
}

fn read_tarball_package_meta_and_provenance(
    tarball_path: &Path,
) -> Result<(PackageMeta, Option<BuildProvenance>), StraylightError> {
    let file = fs::File::open(tarball_path).map_err(io_err)?;
    let label = tarball_path.display().to_string();
    read_tarball_package_meta_and_provenance_from_reader(file, &label)
}

fn load_all_package_manifests(
    packages_dir: &Path,
) -> Result<BTreeMap<String, LoadedPackageManifest>, StraylightError> {
    if !packages_dir.is_dir() {
        return Err(StraylightError::InvalidInput(format!(
            "Packages directory not found: {}",
            packages_dir.display()
        )));
    }
    let mut manifests = BTreeMap::new();
    for entry in fs::read_dir(packages_dir).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("package.manifest");
        if !manifest_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            StraylightError::InvalidInput(format!(
                "Failed reading {}: {}",
                manifest_path.display(),
                e
            ))
        })?;
        let parsed: PackageManifest = toml::from_str(&raw).map_err(|e| {
            StraylightError::InvalidInput(format!(
                "Failed parsing {}: {}",
                manifest_path.display(),
                e
            ))
        })?;
        let dir_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| StraylightError::InvalidInput("Invalid package dir name".to_string()))?;
        let version = parsed.package.version_string();
        let name = parsed.package.name.unwrap_or_else(|| dir_name.to_string());
        manifests.insert(
            name,
            LoadedPackageManifest {
                version,
                description: parsed.package.description,
                group: parsed.package.group,
                dependencies: parsed.package.dependencies,
            },
        );
    }
    Ok(manifests)
}

fn load_profiles(
    profiles_path: &Path,
) -> Result<BTreeMap<String, ProfileInputDef>, StraylightError> {
    if !profiles_path.is_file() {
        return Err(StraylightError::InvalidInput(format!(
            "Profiles file not found: {}",
            profiles_path.display()
        )));
    }
    let raw = fs::read_to_string(profiles_path).map_err(io_err)?;
    let parsed: ProfilesFile = toml::from_str(&raw).map_err(|e| {
        StraylightError::InvalidInput(format!("Failed parsing {}: {}", profiles_path.display(), e))
    })?;
    let profiles = parsed.profiles.ok_or_else(|| {
        StraylightError::InvalidInput(format!(
            "No [profiles] table found in {}",
            profiles_path.display()
        ))
    })?;
    if profiles.is_empty() {
        return Err(StraylightError::InvalidInput(format!(
            "No [profiles] entries found in {}",
            profiles_path.display()
        )));
    }
    Ok(profiles)
}

fn collect_runtime_deps(
    pkg_name: &str,
    manifests: &BTreeMap<String, LoadedPackageManifest>,
    visited: &mut BTreeSet<String>,
) {
    if !visited.insert(pkg_name.to_string()) {
        return;
    }
    if let Some(m) = manifests.get(pkg_name) {
        for dep in &m.dependencies {
            collect_runtime_deps(dep, manifests, visited);
        }
    }
}

fn resolve_profile_packages(
    profile_name: &str,
    profiles: &BTreeMap<String, ProfileInputDef>,
    manifests: &BTreeMap<String, LoadedPackageManifest>,
) -> Result<Vec<String>, StraylightError> {
    let mut chain: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut cur: Option<&str> = Some(profile_name);

    while let Some(name) = cur {
        if !seen.insert(name.to_string()) {
            return Err(StraylightError::InvalidInput(format!(
                "Circular profile inheritance detected involving '{}'",
                name
            )));
        }
        let def = profiles
            .get(name)
            .ok_or_else(|| StraylightError::InvalidInput(format!("Unknown profile '{}'", name)))?;
        chain.push(name.to_string());
        cur = def.inherits.as_deref();
    }

    chain.reverse();
    let mut direct_packages: BTreeSet<String> = BTreeSet::new();
    for p_name in chain {
        let p_def = &profiles[&p_name];
        if !p_def.groups.is_empty() {
            let groups: BTreeSet<&str> = p_def.groups.iter().map(String::as_str).collect();
            for (pkg_name, m) in manifests {
                if m.group.as_deref().is_some_and(|g| groups.contains(g)) {
                    direct_packages.insert(pkg_name.clone());
                }
            }
        }
        for pkg_name in &p_def.packages {
            if !manifests.contains_key(pkg_name) {
                return Err(StraylightError::InvalidInput(format!(
                    "Profile '{}' references unknown package '{}'",
                    p_name, pkg_name
                )));
            }
            direct_packages.insert(pkg_name.clone());
        }
    }

    let mut resolved: BTreeSet<String> = BTreeSet::new();
    for pkg_name in direct_packages {
        collect_runtime_deps(&pkg_name, manifests, &mut resolved);
    }
    Ok(resolved.into_iter().collect())
}

/// Build a new Merkle-hashed `RepoTreeManifest` in memory by overlaying `overlaid_packages`
/// onto `base_tree` while resolving profiles from `packages_dir` and `profiles_path`.
pub fn build_overlay_tree_manifest(
    base_tree: &RepoTreeManifest,
    packages_dir: &Path,
    profiles_path: &Path,
    overlaid_packages: BTreeMap<String, RepoPackage>,
) -> Result<RepoTreeManifest, StraylightError> {
    let manifests = load_all_package_manifests(packages_dir)?;
    let profiles = load_profiles(profiles_path)?;

    let mut resolved_profiles: BTreeMap<String, ProfileDef> = BTreeMap::new();
    for profile_name in profiles.keys() {
        let pkgs = resolve_profile_packages(profile_name, &profiles, &manifests)?;
        resolved_profiles.insert(profile_name.clone(), ProfileDef { packages: pkgs });
    }

    let mut package_records = base_tree.packages.clone();
    package_records.extend(overlaid_packages);

    let mut tree_manifest = RepoTreeManifest {
        tree: String::new(),
        profiles: resolved_profiles,
        packages: package_records,
    };
    let tree_hash = compute_merkle_tree_hash(&tree_manifest);
    tree_manifest.tree = tree_hash;
    Ok(tree_manifest)
}

pub fn find_package_tarball_any_build(
    tarballs_dir: &Path,
    pkg_name: &str,
    version: &str,
) -> Option<PathBuf> {
    if !tarballs_dir.is_dir() {
        return None;
    }
    let default_name = format!("{}-{}-1.tar.gz", pkg_name, version);
    let prefix = format!("{}-{}-", pkg_name, version);
    let mut candidates: Vec<PathBuf> = fs::read_dir(tarballs_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&prefix)
                        && n.ends_with(".tar.gz")
                        && !n[prefix.len()..n.len() - 7].is_empty()
                })
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    if candidates.len() == 1 {
        return candidates.into_iter().next();
    }
    candidates.sort_by_key(|p| {
        let mtime = fs::metadata(p).and_then(|m| m.modified()).ok();
        let is_default = p.file_name().and_then(|n| n.to_str()) == Some(default_name.as_str());
        (std::cmp::Reverse(mtime), !is_default)
    });
    candidates.into_iter().next()
}

fn stage_object_tgz(src: &Path, dst: &Path) -> Result<(), StraylightError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(io_err)?;
    }
    if dst.is_file() {
        return Ok(());
    }
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }
    let (tmp, mut out) =
        create_unique_temp_file(dst).map_err(StraylightError::TransactionFailed)?;
    let mut inp = fs::File::open(src).map_err(io_err)?;
    let copy_res = std::io::copy(&mut inp, &mut out)
        .and_then(|_| out.flush())
        .and_then(|_| out.sync_all());
    drop(out);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    if dst.is_file() {
        let _ = fs::remove_file(&tmp);
        return Ok(());
    }
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        io_err(e)
    })?;
    Ok(())
}

pub fn generate_repo(opts: &GenerateRepoOptions) -> Result<GenerateRepoResult, StraylightError> {
    validate_branch_name(&opts.branch)?;
    let manifests = load_all_package_manifests(&opts.packages_dir)?;
    let profiles = load_profiles(&opts.profiles_path)?;

    let mut resolved_profiles: BTreeMap<String, ProfileDef> = BTreeMap::new();
    for profile_name in profiles.keys() {
        let pkgs = resolve_profile_packages(profile_name, &profiles, &manifests)?;
        resolved_profiles.insert(profile_name.clone(), ProfileDef { packages: pkgs });
    }

    let mut package_records: BTreeMap<String, RepoPackage> =
        if let Some(base_path) = &opts.base_tree {
            let base_manifest: RepoTreeManifest =
                load_toml(base_path).map_err(StraylightError::InvalidInput)?;
            base_manifest.packages
        } else {
            BTreeMap::new()
        };

    if let Some(tarballs_dir) = &opts.tarballs_dir {
        for (pkg_name, m) in &manifests {
            let Some(tarball) = find_package_tarball_any_build(tarballs_dir, pkg_name, &m.version)
            else {
                continue;
            };
            verify_tarball_integrity(&tarball).map_err(StraylightError::Integrity)?;
            let sha256 =
                compute_sha256_of_file(&tarball).map_err(StraylightError::TransactionFailed)?;
            let size = fs::metadata(&tarball).map_err(io_err)?.len();
            let rel = format!("objects/tgz/{}.tar.gz", sha256);
            if opts.copy_artifacts {
                stage_object_tgz(&tarball, &opts.output_dir.join(&rel))?;
            }
            package_records.insert(
                pkg_name.clone(),
                RepoPackage {
                    version: m.version.clone(),
                    tarball: Some(rel),
                    sha256,
                    size: Some(size),
                    caidx: None,
                    src_commit: None,
                    recipe_sha256: None,
                    description: (!m.description.trim().is_empty()).then(|| m.description.clone()),
                    group: m.group.clone(),
                    dependencies: m.dependencies.clone(),
                },
            );
        }
    }

    for tarball in &opts.add_tarballs {
        verify_tarball_integrity(tarball).map_err(StraylightError::Integrity)?;
        let (pkg_meta, provenance) = read_tarball_package_meta_and_provenance(tarball)?;
        let version = pkg_meta.version_string();
        let pkg_name = pkg_meta.name.unwrap_or_default();
        let sha256 = compute_sha256_of_file(tarball).map_err(StraylightError::TransactionFailed)?;
        let size = fs::metadata(tarball).map_err(io_err)?.len();
        let rel = format!("objects/tgz/{}.tar.gz", sha256);
        if opts.copy_artifacts {
            stage_object_tgz(tarball, &opts.output_dir.join(&rel))?;
        }
        let (src_commit, recipe_sha256) = match provenance {
            Some(p) => (p.src_commit, Some(p.recipe_sha256)),
            None => (None, None),
        };
        package_records.insert(
            pkg_name,
            RepoPackage {
                version,
                tarball: Some(rel),
                sha256,
                size: Some(size),
                caidx: None,
                src_commit,
                recipe_sha256,
                description: (!pkg_meta.description.trim().is_empty())
                    .then_some(pkg_meta.description),
                group: pkg_meta.group,
                dependencies: pkg_meta.dependencies,
            },
        );
    }

    let mut tree_manifest = RepoTreeManifest {
        tree: String::new(),
        profiles: resolved_profiles,
        packages: package_records,
    };
    let tree_hash = compute_merkle_tree_hash(&tree_manifest);
    tree_manifest.tree = tree_hash.clone();

    let trees_dir = opts.output_dir.join("trees");
    fs::create_dir_all(&trees_dir).map_err(io_err)?;
    let tree_toml_path = trees_dir.join(format!("{}.toml", tree_hash));
    let tree_toml = toml::to_string_pretty(&tree_manifest)
        .map_err(|e| StraylightError::TransactionFailed(format!("TOML encode error: {}", e)))?;
    write_atomic_bytes(&tree_toml_path, tree_toml.as_bytes())
        .map_err(StraylightError::TransactionFailed)?;
    let tree_sha256 = encode_hex(&Sha256::digest(tree_toml.as_bytes()));

    let branch_dir = opts.output_dir.join("branches").join(&opts.branch);
    fs::create_dir_all(&branch_dir).map_err(io_err)?;
    let head_toml_path = branch_dir.join("head.toml");
    let head_manifest = HeadManifest {
        branch: opts.branch.clone(),
        updated_at: format_utc_rfc3339_now(),
        latest_tree: tree_hash.clone(),
        tree_sha256: tree_sha256.clone(),
    };
    write_toml_atomic(&head_toml_path, &head_manifest)
        .map_err(StraylightError::TransactionFailed)?;
    if opts.branch == "main" {
        let history_path = branch_dir.join("history");
        let existing = fs::read_to_string(&history_path).unwrap_or_default();
        let mut history: Vec<&str> = existing
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != tree_hash)
            .collect();
        history.push(&tree_hash);
        let history_body = format!("{}\n", history.join("\n"));
        write_atomic_bytes(&history_path, history_body.as_bytes())
            .map_err(StraylightError::TransactionFailed)?;
    }
    let head_toml = fs::read(&head_toml_path).map_err(io_err)?;

    let mut signed = false;
    if let Some(key_path) = &opts.signing_key {
        let sk = load_ed25519_signing_key(key_path)?;
        let tree_sig = sign_manifest_bytes(DOMAIN_TREE_V1, tree_toml.as_bytes(), &sk);
        write_atomic_bytes(
            &PathBuf::from(format!("{}.sig", tree_toml_path.display())),
            format!("{}\n", tree_sig).as_bytes(),
        )
        .map_err(StraylightError::TransactionFailed)?;
        let head_sig = sign_manifest_bytes(DOMAIN_HEAD_V1, &head_toml, &sk);
        write_atomic_bytes(
            &branch_dir.join("head.toml.sig"),
            format!("{}\n", head_sig).as_bytes(),
        )
        .map_err(StraylightError::TransactionFailed)?;
        signed = true;
    }

    Ok(GenerateRepoResult {
        tree_hash,
        tree_sha256,
        branch: opts.branch.clone(),
        packages_count: tree_manifest.packages.len(),
        signed,
        output_dir: opts.output_dir.clone(),
        head_path: head_toml_path,
        tree_path: tree_toml_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::crypto::decode_hex_bytes;
    use crate::repository::client::verify_manifest_signature_with_domain;
    use std::os::unix::fs::PermissionsExt;

    fn write_manifest(packages_dir: &Path, name: &str, group: &str, version: &str, deps: &[&str]) {
        let pkg_dir = packages_dir.join(name);
        fs::create_dir_all(&pkg_dir).unwrap();
        let deps_toml = deps
            .iter()
            .map(|d| format!("\"{}\"", d))
            .collect::<Vec<_>>()
            .join(", ");
        fs::write(
            pkg_dir.join("package.manifest"),
            format!(
                "[package]\nname = \"{}\"\nversion = \"{}\"\ngroup = \"{}\"\ndependencies = [{}]\n\n[build]\ndependencies = [\"cmake\"]\n",
                name, version, group, deps_toml
            ),
        )
        .unwrap();
    }

    #[test]
    fn test_profile_inheritance_runtime_deps_and_cycle_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let packages_dir = tmp.path().join("packages");
        write_manifest(&packages_dir, "musl", "base", "1.2.6", &[]);
        write_manifest(&packages_dir, "zlib", "libs", "1.3.1", &["musl"]);
        write_manifest(&packages_dir, "openssh", "net", "9.8", &["zlib"]);
        write_manifest(&packages_dir, "cmake", "builder", "3.30", &[]);

        let manifests = load_all_package_manifests(&packages_dir).unwrap();

        let profiles_path = tmp.path().join("profiles.toml");
        fs::write(
            &profiles_path,
            r#"
[profiles.core]
groups = ["base"]

[profiles.server]
inherits = "core"
packages = ["openssh"]
"#,
        )
        .unwrap();
        let profiles = load_profiles(&profiles_path).unwrap();
        assert_eq!(
            resolve_profile_packages("core", &profiles, &manifests).unwrap(),
            vec!["musl"]
        );
        assert_eq!(
            resolve_profile_packages("server", &profiles, &manifests).unwrap(),
            vec!["musl", "openssh", "zlib"]
        );

        let cyclic_path = tmp.path().join("cyclic.toml");
        fs::write(
            &cyclic_path,
            "[profiles.a]\ninherits = \"b\"\n[profiles.b]\ninherits = \"a\"\n",
        )
        .unwrap();
        let cyclic = load_profiles(&cyclic_path).unwrap();
        assert!(resolve_profile_packages("a", &cyclic, &manifests).is_err());
    }

    #[test]
    fn test_keygen_generate_sign_and_verify_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let packages_dir = tmp.path().join("packages");
        let tarballs_dir = tmp.path().join("tarballs");
        let output_dir = tmp.path().join("repo");
        let keys_dir = tmp.path().join("keys");
        fs::create_dir_all(&tarballs_dir).unwrap();

        let write_valid_tb = |path: &Path, name: &str, ver: &str, prov: Option<&str>| {
            let f = fs::File::create(path).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut tb = tar::Builder::new(enc);
            let man = format!("[package]\nname = \"{}\"\nversion = \"{}\"\n", name, ver);
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(man.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            tb.append_data(&mut h1, "meta/package.manifest", man.as_bytes())
                .unwrap();
            let files = b"files = []\n";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(files.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            tb.append_data(&mut h2, "meta/files.toml", &files[..])
                .unwrap();
            if let Some(p) = prov {
                let mut h3 = tar::Header::new_gnu();
                h3.set_size(p.len() as u64);
                h3.set_mode(0o644);
                h3.set_cksum();
                tb.append_data(&mut h3, "meta/build.toml", p.as_bytes())
                    .unwrap();
            }
            tb.finish().unwrap();
        };

        write_manifest(&packages_dir, "musl", "base", "1.2.6", &[]);
        write_manifest(&packages_dir, "libstdc++", "base", "14.2.0", &[]);
        write_valid_tb(
            &tarballs_dir.join("musl-1.2.6-1.tar.gz"),
            "musl",
            "1.2.6",
            None,
        );
        write_valid_tb(
            &tarballs_dir.join("libstdc++-14.2.0-1.tar.gz"),
            "libstdc++",
            "14.2.0",
            None,
        );

        let profiles_path = tmp.path().join("profiles.toml");
        fs::write(&profiles_path, "[profiles.core]\ngroups = [\"base\"]\n").unwrap();

        let kp = generate_ed25519_keypair(&keys_dir).unwrap();
        assert_eq!(kp.key_id.len(), 16);
        assert_eq!(
            fs::metadata(&kp.secret_key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let pub_hex = fs::read_to_string(&kp.public_key_path).unwrap();
        let pub_bytes = decode_hex_bytes::<32>(&pub_hex).unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_bytes).unwrap();

        // Generate unsigned first, then sign via sign_repo_dir
        let res1 = generate_repo(&GenerateRepoOptions {
            packages_dir: packages_dir.clone(),
            tarballs_dir: Some(tarballs_dir.clone()),
            profiles_path: profiles_path.clone(),
            output_dir: output_dir.clone(),
            branch: "main".to_string(),
            copy_artifacts: true,
            signing_key: None,
            base_tree: None,
            add_tarballs: vec![],
        })
        .unwrap();
        assert!(!res1.signed);
        assert_eq!(res1.packages_count, 2);
        assert_eq!(res1.branch, "main");

        let sign_res = sign_repo_dir(&output_dir, &kp.secret_key_path).unwrap();
        assert_eq!(sign_res.tree_sig_paths.len(), 1);
        assert_eq!(sign_res.head_sig_paths.len(), 1);

        let head_bytes = fs::read(output_dir.join("branches/main/head.toml")).unwrap();
        let head_sig = fs::read_to_string(&sign_res.head_sig_paths[0]).unwrap();
        verify_manifest_signature_with_domain(DOMAIN_HEAD_V1, &head_bytes, &head_sig, &[vk])
            .unwrap();

        let tree_bytes = fs::read(
            output_dir
                .join("trees")
                .join(format!("{}.toml", res1.tree_hash)),
        )
        .unwrap();
        let tree_sig = fs::read_to_string(&sign_res.tree_sig_paths[0]).unwrap();
        verify_manifest_signature_with_domain(DOMAIN_TREE_V1, &tree_bytes, &tree_sig, &[vk])
            .unwrap();

        // Second generation signs inline and produces objects/tgz/<sha256>.tar.gz
        let res2 = generate_repo(&GenerateRepoOptions {
            packages_dir: packages_dir.clone(),
            tarballs_dir: Some(tarballs_dir),
            profiles_path: profiles_path.clone(),
            output_dir: output_dir.clone(),
            branch: "main".to_string(),
            copy_artifacts: true,
            signing_key: Some(kp.secret_key_path.clone()),
            base_tree: None,
            add_tarballs: vec![],
        })
        .unwrap();
        assert!(res2.signed);
        assert_eq!(res2.tree_hash, res1.tree_hash);

        let parsed_tree: RepoTreeManifest = toml::from_str(
            &fs::read_to_string(
                output_dir
                    .join("trees")
                    .join(format!("{}.toml", res2.tree_hash)),
            )
            .unwrap(),
        )
        .unwrap();
        let lib_rec = &parsed_tree.packages["libstdc++"];
        assert!(
            lib_rec
                .tarball
                .as_deref()
                .unwrap()
                .starts_with("objects/tgz/")
        );
        assert!(
            output_dir
                .join(lib_rec.tarball.as_deref().unwrap())
                .is_file()
        );
        assert_eq!(compute_merkle_tree_hash(&parsed_tree), res2.tree_hash);

        // Delta generation with --base-tree and --add-tarball inherits unchanged musl/libstdc++
        let extra_tb = tmp.path().join("musl-1.2.6-new.tar.gz");
        write_valid_tb(
            &extra_tb,
            "musl",
            "1.2.7",
            Some(
                "pkg = \"musl\"\nversion = \"1.2.7\"\nrecipe_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\nsrc_commit = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n",
            ),
        );
        let res_pr = generate_repo(&GenerateRepoOptions {
            packages_dir,
            tarballs_dir: None,
            profiles_path,
            output_dir: output_dir.clone(),
            branch: "pr-142".to_string(),
            copy_artifacts: true,
            signing_key: Some(kp.secret_key_path),
            base_tree: Some(res2.tree_path),
            add_tarballs: vec![extra_tb],
        })
        .unwrap();
        let pr_tree: RepoTreeManifest = load_toml(
            &output_dir
                .join("trees")
                .join(format!("{}.toml", res_pr.tree_hash)),
        )
        .unwrap();
        assert_eq!(pr_tree.packages["musl"].version, "1.2.7");
        assert_eq!(
            pr_tree.packages["musl"].src_commit.as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert_eq!(pr_tree.packages["libstdc++"].version, "14.2.0");
    }

    #[test]
    fn test_generate_repo_rejects_undeclared_symlink_tarball() {
        let tmp = tempfile::tempdir().unwrap();
        let packages_dir = tmp.path().join("packages");
        let tarballs_dir = tmp.path().join("tarballs");
        let output_dir = tmp.path().join("repo");
        fs::create_dir_all(&tarballs_dir).unwrap();
        write_manifest(&packages_dir, "base-files", "base", "1.0.0", &[]);

        let bad_tb = tarballs_dir.join("base-files-1.0.0-1.tar.gz");
        {
            let f = fs::File::create(&bad_tb).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
            let mut tb = tar::Builder::new(enc);
            let man = b"[package]\nname = \"base-files\"\nversion = \"1.0.0\"\n";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(man.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            tb.append_data(&mut h1, "meta/package.manifest", &man[..])
                .unwrap();
            let files = b"files = []\n";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(files.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            tb.append_data(&mut h2, "meta/files.toml", &files[..])
                .unwrap();
            let mut h3 = tar::Header::new_gnu();
            h3.set_entry_type(tar::EntryType::Symlink);
            h3.set_size(0);
            h3.set_mode(0o777);
            h3.set_cksum();
            tb.append_link(&mut h3, "etc/os-release", "../usr/lib/os-release")
                .unwrap();
            tb.finish().unwrap();
        }

        let profiles_path = tmp.path().join("profiles.toml");
        fs::write(&profiles_path, "[profiles.core]\ngroups = [\"base\"]\n").unwrap();

        let err = generate_repo(&GenerateRepoOptions {
            packages_dir,
            tarballs_dir: Some(tarballs_dir),
            profiles_path,
            output_dir,
            branch: "main".to_string(),
            copy_artifacts: false,
            signing_key: None,
            base_tree: None,
            add_tarballs: vec![],
        })
        .unwrap_err();
        assert!(err.message().contains("undeclared entry 'etc/os-release'"));
    }

    #[test]
    fn test_compute_recipe_sha256_deterministic() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("zlib");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("package.manifest"),
            "[package]\nname = \"zlib\"\nversion = \"1.3.1\"\n\n[[sources]]\nfile = \"fix.patch\"\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("package.justfile"), "build:\n    true\n").unwrap();
        fs::write(pkg_dir.join("fix.patch"), b"diff --git a b\n").unwrap();

        let h1 = compute_recipe_sha256(&pkg_dir).unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, compute_recipe_sha256(&pkg_dir).unwrap());
        fs::write(pkg_dir.join("fix.patch"), b"diff --git a c\n").unwrap();
        assert_ne!(h1, compute_recipe_sha256(&pkg_dir).unwrap());
    }

    #[test]
    fn test_compute_recipe_sha256_nested_dir_matches_os_walk_format() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("nestedpkg");
        fs::create_dir_all(pkg_dir.join("files/sub")).unwrap();
        fs::write(
            pkg_dir.join("package.manifest"),
            "[package]\nname = \"nestedpkg\"\nversion = \"1.0.0\"\n\n[[sources]]\nfile = \"files\"\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("files/a.txt"), b"hello").unwrap();
        fs::write(pkg_dir.join("files/sub/b.txt"), b"world").unwrap();

        let rust_hash = compute_recipe_sha256(&pkg_dir).unwrap();

        // Manually compute exact Python os.walk byte sequence (single \0DIR\0 for top-level "files")
        let mut h = Sha256::new();
        let manifest_bytes = fs::read(pkg_dir.join("package.manifest")).unwrap();
        h.update(b"package.manifest\0");
        h.update(manifest_bytes.len().to_string().as_bytes());
        h.update(b"\0");
        h.update(&manifest_bytes);
        h.update(b"files\0DIR\0");
        h.update(b"files/a.txt\x005\x00hello");
        h.update(b"files/sub/b.txt\x005\x00world");
        let expected = encode_hex(&h.finalize());

        assert_eq!(rust_hash, expected);
    }

    #[test]
    fn test_load_ed25519_signing_key_raw_hex_and_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = [0x42u8; 32];
        let raw_path = tmp.path().join("raw.key");
        let hex_path = tmp.path().join("hex.key");
        let bad_path = tmp.path().join("bad.key");

        fs::write(&raw_path, seed).unwrap();
        fs::write(&hex_path, format!("{}\n", encode_hex(&seed))).unwrap();
        fs::write(&bad_path, b"not-a-key").unwrap();

        let sk_raw = load_ed25519_signing_key(&raw_path).unwrap();
        let sk_hex = load_ed25519_signing_key(&hex_path).unwrap();
        assert_eq!(
            sign_manifest_bytes(b"d\n", b"p", &sk_raw),
            sign_manifest_bytes(b"d\n", b"p", &sk_hex)
        );
        assert!(load_ed25519_signing_key(&bad_path).is_err());
    }

    #[test]
    fn test_generate_repo_populates_package_metadata_from_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let packages_dir = tmp.path().join("packages");
        let tarballs_dir = tmp.path().join("tarballs");
        let out_dir = tmp.path().join("repo");
        fs::create_dir_all(&tarballs_dir).unwrap();

        let pkg_dir = packages_dir.join("ripgrep");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("package.manifest"),
            "[package]\nname = \"ripgrep\"\nversion = \"14.1.1\"\ndescription = \"Fast line-oriented search\"\ngroup = \"tools\"\ndependencies = [\"musl\"]\n",
        )
        .unwrap();
        let profiles_path = tmp.path().join("profiles.toml");
        fs::write(
            &profiles_path,
            "[profiles.core]\npackages = [\"ripgrep\"]\n",
        )
        .unwrap();

        let tb_path = tarballs_dir.join("ripgrep-14.1.1-1.tar.gz");
        {
            let file = fs::File::create(&tb_path).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(enc);
            let manifest_bytes =
                b"[package]\nname = \"ripgrep\"\nversion = \"14.1.1\"\ndescription = \"Fast line-oriented search\"\ngroup = \"tools\"\ndependencies = [\"musl\"]\n";
            let files_bytes = b"files = []\n";
            for (name, bytes) in [
                ("meta/package.manifest", manifest_bytes.as_slice()),
                ("meta/files.toml", files_bytes.as_slice()),
            ] {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(bytes.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, bytes).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }

        let res = generate_repo(&GenerateRepoOptions {
            packages_dir,
            tarballs_dir: Some(tarballs_dir),
            profiles_path,
            output_dir: out_dir,
            branch: "main".to_string(),
            copy_artifacts: false,
            signing_key: None,
            base_tree: None,
            add_tarballs: vec![],
        })
        .unwrap();
        let tree: RepoTreeManifest = load_toml(&res.tree_path).unwrap();
        let rg = &tree.packages["ripgrep"];
        assert_eq!(rg.description.as_deref(), Some("Fast line-oriented search"));
        assert_eq!(rg.group.as_deref(), Some("tools"));
        assert_eq!(rg.dependencies, vec!["musl"]);
    }

    #[test]
    fn test_build_overlay_tree_manifest_in_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let packages_dir = tmp.path().join("packages");
        write_manifest(&packages_dir, "musl", "base", "1.2.6", &[]);
        write_manifest(&packages_dir, "zlib", "base", "1.3.2", &["musl"]);
        let profiles_path = tmp.path().join("profiles.toml");
        fs::write(&profiles_path, "[profiles.core]\ngroups = [\"base\"]\n").unwrap();

        let mut base_pkgs = BTreeMap::new();
        base_pkgs.insert(
            "musl".to_string(),
            RepoPackage {
                version: "1.2.6".to_string(),
                sha256: "1".repeat(64),
                ..Default::default()
            },
        );
        let base_tree = RepoTreeManifest {
            tree: "base".to_string(),
            profiles: BTreeMap::new(),
            packages: base_pkgs,
        };

        let mut overlay = BTreeMap::new();
        overlay.insert(
            "zlib".to_string(),
            RepoPackage {
                version: "1.3.2".to_string(),
                tarball: Some(format!("objects/tgz/{}.tar.gz", "2".repeat(64))),
                sha256: "2".repeat(64),
                size: Some(42),
                ..Default::default()
            },
        );

        let result =
            build_overlay_tree_manifest(&base_tree, &packages_dir, &profiles_path, overlay)
                .unwrap();
        assert_eq!(result.tree, compute_merkle_tree_hash(&result));
        assert_eq!(result.packages["musl"].version, "1.2.6");
        assert_eq!(result.packages["zlib"].version, "1.3.2");
        assert_eq!(result.profiles["core"].packages, vec!["musl", "zlib"]);
    }
}
