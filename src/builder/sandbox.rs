use crate::foundation::atomic_fs::load_toml;
use crate::foundation::config::{SandboxConfig, SandboxMode, load_host_straylight_config};
use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::validation::{is_root, sanitize_rel_path};
use crate::package::manifest::PackageManifest;
use crate::repository::client::{RepoClient, RepoSecurityPolicy};
use crate::repository::model::ReposConfig;
use crate::repository::publish::find_package_tarball_any_build;
use flate2::read::GzDecoder;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tar::{Archive, EntryType};

const SANDBOX_GROUPS: [&str; 2] = ["base", "builder"];
const DEFAULT_REPOS_PATH: &str = "/etc/freeside/repos.toml";
const FALLBACK_REPOS_PATH: &str = "/usr/share/freeside/etc/freeside/repos.toml";

/// Explicit overrides from CLI flags or environment variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxOverrides {
    pub mode: Option<SandboxMode>,
    pub fetch_missing: Option<bool>,
    pub repo_url: Option<String>,
    pub branch: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub public_key: Option<String>,
    pub keys_dir: Option<PathBuf>,
    pub allow_unsigned: Option<bool>,
    pub allow_insecure_http: Option<bool>,
}

/// Fully resolved sandbox build options (CLI > env > /etc/freeside/straylight.toml > defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOptions {
    pub mode: SandboxMode,
    pub fetch_missing: bool,
    pub repo_url: Option<String>,
    pub branch: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub public_key: Option<String>,
    pub keys_dir: Option<PathBuf>,
    pub allow_unsigned: bool,
    pub allow_insecure_http: bool,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self::resolve(
            &SandboxOverrides::default(),
            &SandboxOverrides::default(),
            &SandboxConfig::default(),
        )
    }
}

fn parse_env_bool(var: &str) -> Result<Option<bool>, String> {
    let raw = match std::env::var(var) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => return Ok(None),
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        other => Err(format!(
            "Invalid boolean value '{}' for {}: expected true/false or 1/0",
            other, var
        )),
    }
}

fn non_empty_env(var: &str) -> Option<String> {
    std::env::var(var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl SandboxOverrides {
    pub fn from_env() -> Result<Self, String> {
        let mode = match non_empty_env("STRAYLIGHT_SANDBOX_MODE") {
            Some(v) => Some(v.parse::<SandboxMode>()?),
            None => None,
        };
        Ok(Self {
            mode,
            fetch_missing: parse_env_bool("STRAYLIGHT_SANDBOX_FETCH_MISSING")?,
            repo_url: non_empty_env("STRAYLIGHT_SANDBOX_REPO_URL"),
            branch: non_empty_env("STRAYLIGHT_SANDBOX_BRANCH"),
            cache_dir: non_empty_env("STRAYLIGHT_SANDBOX_CACHE_DIR").map(PathBuf::from),
            public_key: non_empty_env("STRAYLIGHT_SANDBOX_PUBLIC_KEY"),
            keys_dir: non_empty_env("STRAYLIGHT_SANDBOX_KEYS_DIR").map(PathBuf::from),
            allow_unsigned: parse_env_bool("STRAYLIGHT_SANDBOX_ALLOW_UNSIGNED")?,
            allow_insecure_http: parse_env_bool("STRAYLIGHT_SANDBOX_ALLOW_INSECURE_HTTP")?,
        })
    }
}

fn non_empty_opt(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

impl SandboxOptions {
    /// Merge configuration with strict precedence: CLI > env > config file > built-in defaults.
    pub fn resolve(
        cli: &SandboxOverrides,
        env: &SandboxOverrides,
        file_cfg: &SandboxConfig,
    ) -> Self {
        Self {
            mode: cli.mode.or(env.mode).unwrap_or(file_cfg.mode),
            fetch_missing: cli
                .fetch_missing
                .or(env.fetch_missing)
                .unwrap_or(file_cfg.fetch_missing),
            repo_url: non_empty_opt(&cli.repo_url)
                .or_else(|| non_empty_opt(&env.repo_url))
                .or_else(|| non_empty_opt(&file_cfg.repo_url)),
            branch: non_empty_opt(&cli.branch)
                .or_else(|| non_empty_opt(&env.branch))
                .or_else(|| non_empty_opt(&file_cfg.branch)),
            cache_dir: cli
                .cache_dir
                .clone()
                .or_else(|| env.cache_dir.clone())
                .or_else(|| non_empty_opt(&file_cfg.cache_dir).map(PathBuf::from)),
            public_key: non_empty_opt(&cli.public_key)
                .or_else(|| non_empty_opt(&env.public_key))
                .or_else(|| non_empty_opt(&file_cfg.public_key)),
            keys_dir: cli
                .keys_dir
                .clone()
                .or_else(|| env.keys_dir.clone())
                .or_else(|| non_empty_opt(&file_cfg.keys_dir).map(PathBuf::from)),
            allow_unsigned: cli
                .allow_unsigned
                .or(env.allow_unsigned)
                .unwrap_or(file_cfg.allow_unsigned),
            allow_insecure_http: cli
                .allow_insecure_http
                .or(env.allow_insecure_http)
                .unwrap_or(file_cfg.allow_insecure_http),
        }
    }

    pub fn load_with_cli(cli: &SandboxOverrides) -> Result<Self, String> {
        let env = SandboxOverrides::from_env()?;
        let host_cfg = load_host_straylight_config()?;
        Ok(Self::resolve(cli, &env, &host_cfg.sandbox))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPackageSpec {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TarballSource {
    Local,
    Cached,
    Downloaded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarball {
    pub name: String,
    pub path: PathBuf,
    pub source: TarballSource,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssemblySummary {
    pub total: usize,
    pub local: usize,
    pub cached: usize,
    pub downloaded: usize,
}

fn load_all_manifests(packages_dir: &Path) -> Result<BTreeMap<String, PackageManifest>, String> {
    if !packages_dir.is_dir() {
        return Err(format!(
            "Packages directory does not exist: {}",
            packages_dir.display()
        ));
    }
    let mut manifests = BTreeMap::new();
    let entries = fs::read_dir(packages_dir)
        .map_err(|e| format!("Failed reading {}: {}", packages_dir.display(), e))?;
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("package.manifest");
        if !manifest_path.is_file() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("Failed reading {}: {}", manifest_path.display(), e))?;
        let manifest: PackageManifest = toml::from_str(&raw)
            .map_err(|e| format!("Failed parsing {}: {}", manifest_path.display(), e))?;
        let pkg_name = manifest
            .package
            .name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&dir_name)
            .to_string();
        manifests.insert(pkg_name, manifest);
    }
    Ok(manifests)
}

fn collect_deps(
    name: &str,
    manifests: &BTreeMap<String, PackageManifest>,
    visited: &mut BTreeSet<String>,
) {
    if !visited.insert(name.to_string()) {
        return;
    }
    let Some(m) = manifests.get(name) else {
        return;
    };
    for dep in m
        .package
        .dependencies
        .iter()
        .chain(m.build.dependencies.iter())
    {
        if manifests.contains_key(dep) {
            collect_deps(dep, manifests, visited);
        }
    }
}

/// Resolve all packages in `base` and `builder` groups plus their transitive
/// runtime and build dependencies, returned in deterministic topological order
/// matching `fstools.pkg.resolve_dependencies({"base", "builder"}, ...)`.
pub fn resolve_sandbox_packages(packages_dir: &Path) -> Result<Vec<SandboxPackageSpec>, String> {
    let manifests = load_all_manifests(packages_dir)?;
    let mut needed = BTreeSet::new();
    for (name, manifest) in &manifests {
        if manifest
            .package
            .group
            .as_deref()
            .is_some_and(|g| SANDBOX_GROUPS.contains(&g))
        {
            collect_deps(name, &manifests, &mut needed);
        }
    }
    if needed.is_empty() {
        return Err(format!(
            "No packages resolved for 'base' + 'builder' groups under {}",
            packages_dir.display()
        ));
    }

    let mut in_degree: BTreeMap<String, usize> = needed.iter().map(|n| (n.clone(), 0)).collect();
    let mut adj: BTreeMap<String, Vec<String>> =
        needed.iter().map(|n| (n.clone(), Vec::new())).collect();

    for name in &needed {
        let m = &manifests[name];
        let mut unique_deps = BTreeSet::new();
        for dep in m
            .package
            .dependencies
            .iter()
            .chain(m.build.dependencies.iter())
        {
            if needed.contains(dep) {
                unique_deps.insert(dep.clone());
            }
        }
        for dep in unique_deps {
            adj.entry(dep).or_default().push(name.clone());
            *in_degree.entry(name.clone()).or_default() += 1;
        }
    }

    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| (deg == 0).then_some(k.clone()))
        .collect();
    let mut ordered = Vec::with_capacity(needed.len());

    while let Some(node) = queue.pop_front() {
        ordered.push(node.clone());
        if let Some(neighbors) = adj.get_mut(&node) {
            neighbors.sort();
            for next in neighbors.iter() {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }

    if ordered.len() != needed.len() {
        return Err("Dependency cycle detected among base/builder sandbox packages".to_string());
    }

    let specs = ordered
        .into_iter()
        .filter_map(|name| {
            let m = &manifests[&name];
            if m.package.meta {
                None
            } else {
                Some(SandboxPackageSpec {
                    name,
                    version: m.package.version_string(),
                })
            }
        })
        .collect();
    Ok(specs)
}

fn resolve_remote_repo_settings(
    opts: &SandboxOptions,
    repos_toml_override: Option<&Path>,
) -> Result<(String, String, RepoSecurityPolicy), String> {
    if let Some(url) = opts.repo_url.as_deref().filter(|s| !s.trim().is_empty()) {
        let mut policy = RepoSecurityPolicy {
            public_key_hex: opts.public_key.clone(),
            allow_unsigned: opts.allow_unsigned,
            allow_insecure_http: opts.allow_insecure_http,
            ..RepoSecurityPolicy::default()
        };
        if let Some(kd) = &opts.keys_dir {
            policy.keys_dir_replace(kd.clone());
        }
        let branch = opts.branch.clone().unwrap_or_else(|| "main".to_string());
        return Ok((url.to_string(), branch, policy));
    }

    let repos_path = if let Some(p) = repos_toml_override {
        p.to_path_buf()
    } else if Path::new(DEFAULT_REPOS_PATH).is_file() {
        PathBuf::from(DEFAULT_REPOS_PATH)
    } else if Path::new(FALLBACK_REPOS_PATH).is_file() {
        PathBuf::from(FALLBACK_REPOS_PATH)
    } else {
        return Err(
            "Cannot fetch missing sandbox packages: no repo_url configured and /etc/freeside/repos.toml was not found. \
             Set sandbox.repo_url in freeside.toml (or /etc/freeside/straylight.toml) or pass --repo-url."
                .to_string(),
        );
    };

    let cfg: ReposConfig = load_toml(&repos_path)?;
    cfg.validate()?;
    let default_repo = cfg
        .default_repo()
        .ok_or_else(|| format!("No [repos.default] entry found in {}", repos_path.display()))?;
    let bin_url = default_repo
        .bin_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            format!(
                "[repos.default] in {} does not define bin_url",
                repos_path.display()
            )
        })?
        .to_string();

    let mut policy = RepoSecurityPolicy::for_repo("default", default_repo);
    if let Some(pk) = &opts.public_key {
        policy.public_key_hex = Some(pk.clone());
    }
    if let Some(kd) = &opts.keys_dir {
        policy.keys_dir_replace(kd.clone());
    }
    if opts.allow_unsigned {
        policy.allow_unsigned = true;
    }
    if opts.allow_insecure_http {
        policy.allow_insecure_http = true;
    }
    let branch = opts
        .branch
        .clone()
        .unwrap_or_else(|| default_repo.branch.clone());
    Ok((bin_url, branch, policy))
}

trait PolicyExt {
    fn keys_dir_replace(&mut self, dir: PathBuf);
}

impl PolicyExt for RepoSecurityPolicy {
    fn keys_dir_replace(&mut self, dir: PathBuf) {
        self.keys_dirs = vec![dir];
    }
}

fn resolve_cache_dir(opts: &SandboxOptions, builder_root: &Path) -> PathBuf {
    if let Some(dir) = &opts.cache_dir {
        return dir.clone();
    }
    if let Ok(env_dir) = std::env::var("STRAYLIGHT_PKG_CACHE_ROOT")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    builder_root.join("cache").join("packages")
}

/// Resolve concrete `.tar.gz` paths for every required sandbox package.
/// Local tarballs in `output_dir` always take precedence.
pub fn resolve_sandbox_tarballs(
    specs: &[SandboxPackageSpec],
    output_dir: &Path,
    builder_root: &Path,
    opts: &SandboxOptions,
    repos_toml_override: Option<&Path>,
) -> Result<Vec<ResolvedTarball>, String> {
    let mut resolved: Vec<Option<ResolvedTarball>> = vec![None; specs.len()];
    let mut missing_indices = Vec::new();

    for (idx, spec) in specs.iter().enumerate() {
        if let Some(local_tb) =
            find_package_tarball_any_build(output_dir, &spec.name, &spec.version)
        {
            resolved[idx] = Some(ResolvedTarball {
                name: spec.name.clone(),
                path: local_tb,
                source: TarballSource::Local,
            });
        } else {
            missing_indices.push(idx);
        }
    }

    if !missing_indices.is_empty() {
        if !opts.fetch_missing {
            let missing_names: Vec<String> = missing_indices
                .iter()
                .map(|&i| format!("{} ({})", specs[i].name, specs[i].version))
                .collect();
            return Err(format!(
                "Missing local sandbox package tarball(s) in {}: {}.\n\
                 Build the base/builder packages locally, or enable sandbox.fetch_missing = true (or pass --fetch-missing) to pull them from the remote repository.",
                output_dir.display(),
                missing_names.join(", ")
            ));
        }

        let (bin_url, branch, policy) = resolve_remote_repo_settings(opts, repos_toml_override)?;
        let cache_dir = resolve_cache_dir(opts, builder_root);
        fs::create_dir_all(&cache_dir).map_err(|e| {
            format!(
                "Failed creating sandbox package cache dir {}: {}",
                cache_dir.display(),
                e
            )
        })?;

        println!(
            "  Fetching {} missing sandbox package(s) from {} (branch '{}')...",
            missing_indices.len(),
            bin_url,
            branch
        );
        let client = RepoClient::new(&bin_url, policy).map_err(|e| e.to_string())?;
        let head = client.fetch_head(&branch).map_err(|e| e.to_string())?;
        let expected_sha = if head.tree_sha256.is_empty() {
            None
        } else {
            Some(head.tree_sha256.as_str())
        };
        let tree = client
            .fetch_tree(&head.latest_tree, expected_sha)
            .map_err(|e| e.to_string())?;

        for idx in missing_indices {
            let spec = &specs[idx];
            let remote_pkg = tree.packages.get(&spec.name).ok_or_else(|| {
                format!(
                    "Sandbox package '{}' is missing locally and not present in remote tree {} ({})",
                    spec.name, tree.tree, bin_url
                )
            })?;
            if remote_pkg.version != spec.version {
                eprintln!(
                    "  Note: sandbox package '{}' using remote version {} (local manifest is {})",
                    spec.name, remote_pkg.version, spec.version
                );
            }
            let rel_path = remote_pkg
                .tarball
                .clone()
                .unwrap_or_else(|| format!("objects/tgz/{}.tar.gz", remote_pkg.sha256));
            let dest_path = cache_dir.join(format!("{}.tar.gz", remote_pkg.sha256));
            let already_cached = dest_path.is_file()
                && compute_sha256_of_file(&dest_path)
                    .map(|sha| sha == remote_pkg.sha256)
                    .unwrap_or(false)
                && remote_pkg.size.is_none_or(|exp| {
                    fs::metadata(&dest_path)
                        .map(|m| m.len() == exp)
                        .unwrap_or(false)
                });

            let verified_path = client
                .download_verified(&rel_path, &dest_path, &remote_pkg.sha256, remote_pkg.size)
                .map_err(|e| e.to_string())?;

            resolved[idx] = Some(ResolvedTarball {
                name: spec.name.clone(),
                path: verified_path,
                source: if already_cached {
                    TarballSource::Cached
                } else {
                    TarballSource::Downloaded
                },
            });
        }
    }

    Ok(resolved.into_iter().flatten().collect())
}

/// Extract a trusted Freeside package tarball into `sandbox_dir`, skipping `meta/`.
pub fn extract_sandbox_package(tarball: &Path, sandbox_dir: &Path) -> Result<(), String> {
    let file = File::open(tarball).map_err(|e| {
        format!(
            "Failed to open package tarball {}: {}",
            tarball.display(),
            e
        )
    })?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    archive.set_preserve_permissions(true);
    archive.set_preserve_ownerships(is_root());
    archive.set_preserve_mtime(true);
    archive.set_overwrite(true);

    let entries = archive
        .entries()
        .map_err(|e| format!("Failed to read tarball {}: {}", tarball.display(), e))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| format!("Failed reading entry in {}: {}", tarball.display(), e))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("Failed reading entry path in {}: {}", tarball.display(), e))?
            .to_string_lossy()
            .into_owned();
        let rel = sanitize_rel_path(&raw_path)?;
        if rel.is_empty() || rel == "meta" || rel.starts_with("meta/") {
            continue;
        }
        let dst = sandbox_dir.join(&rel);
        if entry.header().entry_type() == EntryType::Directory {
            fs::create_dir_all(&dst).map_err(|e| {
                format!(
                    "Failed creating directory '{}' from {} in {}: {}",
                    rel,
                    tarball.display(),
                    sandbox_dir.display(),
                    e
                )
            })?;
            #[cfg(unix)]
            if let Ok(mode) = entry.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                let effective = if is_root() { mode } else { mode | 0o700 };
                let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(effective));
            }
            continue;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed creating parent directory for '{}' from {}: {}",
                    rel,
                    tarball.display(),
                    e
                )
            })?;
        }
        entry.unpack_in(sandbox_dir).map_err(|e| {
            format!(
                "Failed extracting '{}' from {} into {}: {}",
                rel,
                tarball.display(),
                sandbox_dir.display(),
                e
            )
        })?;
    }
    Ok(())
}

/// Create Freeside UsrMerge compatibility symlinks inside `sandbox_dir`.
pub fn create_usrmerge_symlinks(sandbox_dir: &Path) -> Result<(), String> {
    const LINKS: [(&str, &str); 4] = [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ];
    for (link_name, target) in LINKS {
        let link_path = sandbox_dir.join(link_name);
        if let Ok(meta) = fs::symlink_metadata(&link_path) {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(&link_path).map_err(|e| {
                    format!(
                        "Failed removing directory {} before creating UsrMerge symlink: {}",
                        link_path.display(),
                        e
                    )
                })?;
            } else {
                fs::remove_file(&link_path).map_err(|e| {
                    format!(
                        "Failed removing {} before creating UsrMerge symlink: {}",
                        link_path.display(),
                        e
                    )
                })?;
            }
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, &link_path).map_err(|e| {
            format!(
                "Failed creating UsrMerge symlink {} -> {}: {}",
                link_path.display(),
                target,
                e
            )
        })?;
    }
    Ok(())
}

fn extract_tarballs_parallel(
    tarballs: &[ResolvedTarball],
    sandbox_dir: &Path,
) -> Result<(), String> {
    let mut base_files: Vec<&ResolvedTarball> = Vec::new();
    let mut rest: Vec<(u64, &ResolvedTarball)> = Vec::new();
    for tb in tarballs {
        if tb.name == "base-files" {
            base_files.push(tb);
        } else {
            let size = fs::metadata(&tb.path).map(|m| m.len()).unwrap_or(0);
            rest.push((size, tb));
        }
    }

    // Extract base-files first so base rootfs directories are in place.
    for tb in base_files {
        extract_sandbox_package(&tb.path, sandbox_dir)?;
    }

    if rest.is_empty() {
        return Ok(());
    }

    // Largest-tarball-first (LPT) scheduling maximizes multi-core gzip overlap.
    rest.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(rest.len());

    if workers <= 1 {
        for (_, tb) in rest {
            extract_sandbox_package(&tb.path, sandbox_dir)?;
        }
        return Ok(());
    }

    let next_idx = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if failed.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((_, tb)) = rest.get(idx) else {
                        break;
                    };
                    if let Err(err) = extract_sandbox_package(&tb.path, sandbox_dir) {
                        failed.store(true, Ordering::Relaxed);
                        if let Ok(mut guard) = first_err.lock()
                            && guard.is_none()
                        {
                            *guard = Some(err);
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    Ok(())
}

/// Assemble a clean compiler sandbox directly from `base` + `builder` package tarballs.
pub fn assemble_sandbox_from_packages(
    packages_dir: &Path,
    output_dir: &Path,
    builder_root: &Path,
    sandbox_dir: &Path,
    opts: &SandboxOptions,
    repos_toml_override: Option<&Path>,
) -> Result<AssemblySummary, String> {
    let specs = resolve_sandbox_packages(packages_dir)?;
    let tarballs =
        resolve_sandbox_tarballs(&specs, output_dir, builder_root, opts, repos_toml_override)?;

    let mut summary = AssemblySummary {
        total: tarballs.len(),
        ..Default::default()
    };
    for tb in &tarballs {
        match tb.source {
            TarballSource::Local => summary.local += 1,
            TarballSource::Cached => summary.cached += 1,
            TarballSource::Downloaded => summary.downloaded += 1,
        }
    }

    println!(
        "Assembling sandbox from {} package(s) ({} local, {} cached, {} downloaded)...",
        summary.total, summary.local, summary.cached, summary.downloaded
    );

    fs::create_dir_all(sandbox_dir).map_err(|e| {
        format!(
            "Failed to create sandbox directory {}: {}",
            sandbox_dir.display(),
            e
        )
    })?;

    let unpack_res = (|| -> Result<(), String> {
        extract_tarballs_parallel(&tarballs, sandbox_dir)?;
        create_usrmerge_symlinks(sandbox_dir)?;
        Ok(())
    })();

    if let Err(err) = unpack_res {
        let _ = fs::remove_dir_all(sandbox_dir);
        return Err(err);
    }

    println!(
        "Sandbox assembled successfully at {} ({} packages)",
        sandbox_dir.display(),
        summary.total
    );
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::crypto::encode_hex;
    use crate::repository::client::{DOMAIN_HEAD_V1, DOMAIN_TREE_V1};
    use crate::repository::model::{
        HeadManifest, RepoPackage, RepoTreeManifest, compute_merkle_tree_hash,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::thread;

    fn write_manifest(
        packages_dir: &Path,
        name: &str,
        group: &str,
        version: &str,
        deps: &[&str],
        build_deps: &[&str],
    ) {
        let dir = packages_dir.join(name);
        fs::create_dir_all(&dir).unwrap();
        let deps_str: Vec<String> = deps.iter().map(|d| format!("\"{}\"", d)).collect();
        let bdeps_str: Vec<String> = build_deps.iter().map(|d| format!("\"{}\"", d)).collect();
        let content = format!(
            "[package]\nname = \"{name}\"\nversion = \"{version}\"\ngroup = \"{group}\"\ndependencies = [{}]\n\n[build]\ndependencies = [{}]\n",
            deps_str.join(", "),
            bdeps_str.join(", ")
        );
        fs::write(dir.join("package.manifest"), content).unwrap();
    }

    fn make_pkg_tarball(path: &Path, files: &[(&str, &[u8])]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let f = File::create(path).unwrap();
        let enc = GzEncoder::new(f, Compression::default());
        let mut tar = tar::Builder::new(enc);
        for (rel, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, rel, *data).unwrap();
        }
        let enc = tar.into_inner().unwrap();
        enc.finish().unwrap();
    }

    #[test]
    fn test_sandbox_options_precedence() {
        let file_cfg = SandboxConfig {
            mode: SandboxMode::Packages,
            fetch_missing: true,
            repo_url: Some("https://file.example".to_string()),
            branch: Some("stable".to_string()),
            cache_dir: Some("/file/cache".to_string()),
            public_key: None,
            keys_dir: None,
            allow_unsigned: false,
            allow_insecure_http: false,
        };
        let env = SandboxOverrides {
            mode: Some(SandboxMode::Tarball),
            fetch_missing: Some(false),
            repo_url: Some("https://env.example".to_string()),
            ..Default::default()
        };
        let cli = SandboxOverrides {
            mode: Some(SandboxMode::Packages),
            branch: Some("main".to_string()),
            ..Default::default()
        };

        let resolved = SandboxOptions::resolve(&cli, &env, &file_cfg);
        assert_eq!(resolved.mode, SandboxMode::Packages);
        assert!(!resolved.fetch_missing); // env overrides file_cfg true
        assert_eq!(resolved.repo_url.as_deref(), Some("https://env.example"));
        assert_eq!(resolved.branch.as_deref(), Some("main"));
        assert_eq!(resolved.cache_dir, Some(PathBuf::from("/file/cache")));
    }

    #[test]
    fn test_resolve_sandbox_packages_includes_build_and_runtime_deps() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("packages");
        write_manifest(&pkgs, "musl", "base", "1.2.5", &[], &[]);
        write_manifest(&pkgs, "zlib", "extra", "1.3.1", &["musl"], &[]);
        write_manifest(&pkgs, "clang", "builder", "19.0", &["musl"], &["zlib"]);
        write_manifest(&pkgs, "kitty", "apps", "0.40", &["musl"], &[]);

        let specs = resolve_sandbox_packages(&pkgs).unwrap();
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["musl", "zlib", "clang"]);
    }

    #[test]
    fn test_assemble_from_local_packages_and_fail_on_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("packages");
        let output = tmp.path().join("build/packages");
        let builder_root = tmp.path().join("build");
        let sandbox_dir = builder_root.join("sandbox");

        write_manifest(&pkgs, "base-files", "base", "1.0.0", &[], &[]);
        write_manifest(&pkgs, "make", "builder", "4.4", &["base-files"], &[]);

        make_pkg_tarball(
            &output.join("base-files-1.0.0-1.tar.gz"),
            &[
                ("./usr/bin/sh", b"#!/bin/sh\n"),
                ("./usr/lib/libc.so", b"libc"),
                (
                    "./meta/package.manifest",
                    b"[package]\nname = \"base-files\"\n",
                ),
            ],
        );

        // Missing 'make' with fetch_missing = false must fail cleanly
        let opts_no_fetch = SandboxOptions {
            mode: SandboxMode::Packages,
            fetch_missing: false,
            ..Default::default()
        };
        let err = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts_no_fetch,
            None,
        )
        .unwrap_err();
        assert!(err.contains("make (4.4)"), "unexpected error: {err}");
        assert!(!sandbox_dir.exists());

        // Add 'make' tarball and assemble
        make_pkg_tarball(
            &output.join("make-4.4-1.tar.gz"),
            &[
                ("./usr/bin/make", b"make-bin"),
                ("./meta/files.toml", b"files = []\n"),
            ],
        );
        let summary = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts_no_fetch,
            None,
        )
        .unwrap();
        assert_eq!(
            summary,
            AssemblySummary {
                total: 2,
                local: 2,
                cached: 0,
                downloaded: 0
            }
        );
        assert!(sandbox_dir.join("usr/bin/sh").is_file());
        assert!(sandbox_dir.join("usr/bin/make").is_file());
        assert!(!sandbox_dir.join("meta").exists());
        assert_eq!(
            fs::read_link(sandbox_dir.join("bin")).unwrap(),
            PathBuf::from("usr/bin")
        );
        assert_eq!(
            fs::read_link(sandbox_dir.join("lib")).unwrap(),
            PathBuf::from("usr/lib")
        );
    }

    #[test]
    fn test_fetch_missing_pulls_verified_packages_and_uses_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("packages");
        let output = tmp.path().join("build/packages");
        let builder_root = tmp.path().join("build");
        let cache_dir = builder_root.join("cache/packages");
        let sandbox_dir = builder_root.join("sandbox");
        fs::create_dir_all(&output).unwrap();

        write_manifest(&pkgs, "base-files", "base", "1.0.0", &[], &[]);
        write_manifest(&pkgs, "clang", "builder", "19.0", &["base-files"], &[]);

        // Local base-files only; clang is missing locally and served by mock repo
        make_pkg_tarball(
            &output.join("base-files-1.0.0-1.tar.gz"),
            &[("./usr/bin/sh", b"local-sh")],
        );

        let remote_tb_path = tmp.path().join("remote-clang.tar.gz");
        make_pkg_tarball(
            &remote_tb_path,
            &[
                ("./usr/bin/clang", b"remote-clang"),
                ("./meta/files.toml", b"files = []\n"),
            ],
        );
        let remote_bytes = fs::read(&remote_tb_path).unwrap();
        let remote_sha = compute_sha256_of_file(&remote_tb_path).unwrap();
        let remote_size = remote_bytes.len() as u64;

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = encode_hex(signing_key.verifying_key().as_bytes());

        let mut tree = RepoTreeManifest {
            tree: String::new(),
            profiles: BTreeMap::new(),
            packages: BTreeMap::new(),
        };
        tree.packages.insert(
            "clang".to_string(),
            RepoPackage {
                version: "19.0".to_string(),
                tarball: Some(format!("objects/tgz/{}.tar.gz", remote_sha)),
                sha256: remote_sha.clone(),
                size: Some(remote_size),
                ..Default::default()
            },
        );
        tree.tree = compute_merkle_tree_hash(&tree);
        let tree_toml = toml::to_string(&tree).unwrap();
        let mut tree_msg = Vec::from(DOMAIN_TREE_V1);
        tree_msg.extend_from_slice(tree_toml.as_bytes());
        let tree_sig = encode_hex(&signing_key.sign(&tree_msg).to_bytes());

        let head = HeadManifest {
            branch: "main".to_string(),
            updated_at: "2026-12-30T00:00:00Z".to_string(),
            latest_tree: tree.tree.clone(),
            tree_sha256: String::new(),
        };
        let head_toml = toml::to_string(&head).unwrap();
        let mut head_msg = Vec::from(DOMAIN_HEAD_V1);
        head_msg.extend_from_slice(head_toml.as_bytes());
        let head_sig = encode_hex(&signing_key.sign(&head_msg).to_bytes());

        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let base_url = format!("http://{}", addr);

        let tree_path = format!("/trees/{}.toml", tree.tree);
        let tree_sig_path = format!("/trees/{}.toml.sig", tree.tree);
        let obj_path = format!("/objects/tgz/{}.tar.gz", remote_sha);

        // Serve two runs: first downloads object (5 requests), second hits cache (4 requests)
        let handle = thread::spawn(move || {
            for _ in 0..9 {
                let req = server.recv().unwrap();
                let url = req.url().to_string();
                let resp = if url == "/branches/main/head.toml" {
                    tiny_http::Response::from_string(head_toml.clone())
                } else if url == "/branches/main/head.toml.sig" {
                    tiny_http::Response::from_string(head_sig.clone())
                } else if url == tree_path {
                    tiny_http::Response::from_string(tree_toml.clone())
                } else if url == tree_sig_path {
                    tiny_http::Response::from_string(tree_sig.clone())
                } else if url == obj_path {
                    tiny_http::Response::from_data(remote_bytes.clone())
                } else {
                    tiny_http::Response::from_string("not found").with_status_code(404)
                };
                let _ = req.respond(resp);
            }
        });

        let opts = SandboxOptions {
            mode: SandboxMode::Packages,
            fetch_missing: true,
            repo_url: Some(base_url),
            branch: Some("main".to_string()),
            cache_dir: Some(cache_dir.clone()),
            public_key: Some(pub_hex),
            keys_dir: None,
            allow_unsigned: false,
            allow_insecure_http: true,
        };

        // First assembly downloads clang into cache
        let first = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts,
            None,
        )
        .unwrap();
        assert_eq!(
            first,
            AssemblySummary {
                total: 2,
                local: 1,
                cached: 0,
                downloaded: 1
            }
        );
        assert!(sandbox_dir.join("usr/bin/clang").is_file());
        assert!(cache_dir.join(format!("{}.tar.gz", remote_sha)).is_file());

        // Second assembly reuses cached clang without downloading again
        fs::remove_dir_all(&sandbox_dir).unwrap();
        let second = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts,
            None,
        )
        .unwrap();
        assert_eq!(
            second,
            AssemblySummary {
                total: 2,
                local: 1,
                cached: 1,
                downloaded: 0
            }
        );
        handle.join().unwrap();
    }

    #[test]
    fn test_parallel_extraction_shared_dirs_and_error_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs = tmp.path().join("packages");
        let output = tmp.path().join("build/packages");
        let builder_root = tmp.path().join("build");
        let sandbox_dir = builder_root.join("sandbox");

        write_manifest(&pkgs, "base-files", "base", "1.0.0", &[], &[]);
        make_pkg_tarball(
            &output.join("base-files-1.0.0-1.tar.gz"),
            &[("./usr/bin/sh", b"sh")],
        );

        for i in 0..16 {
            let name = format!("pkg-{i:02}");
            write_manifest(&pkgs, &name, "builder", "1.0.0", &["base-files"], &[]);
            let file_path = format!("./usr/share/shared/deep/file-{i:02}");
            let payload = vec![b'a' + (i as u8); (i + 1) * 512];
            make_pkg_tarball(
                &output.join(format!("{name}-1.0.0-1.tar.gz")),
                &[(&file_path, &payload)],
            );
        }

        let opts = SandboxOptions {
            mode: SandboxMode::Packages,
            fetch_missing: false,
            ..Default::default()
        };
        let summary = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts,
            None,
        )
        .unwrap();
        assert_eq!(summary.total, 17);
        assert_eq!(summary.local, 17);
        for i in 0..16 {
            let p = sandbox_dir.join(format!("usr/share/shared/deep/file-{i:02}"));
            assert!(p.is_file(), "missing extracted file {}", p.display());
            assert_eq!(fs::metadata(&p).unwrap().len(), ((i + 1) * 512) as u64);
        }

        // Corrupt one tarball -> parallel assembly fails cleanly and cleans up sandbox_dir
        fs::remove_dir_all(&sandbox_dir).unwrap();
        fs::write(output.join("pkg-05-1.0.0-1.tar.gz"), b"not-valid-gzip").unwrap();
        let err = assemble_sandbox_from_packages(
            &pkgs,
            &output,
            &builder_root,
            &sandbox_dir,
            &opts,
            None,
        )
        .unwrap_err();
        assert!(!err.is_empty());
        assert!(!sandbox_dir.exists());
    }
}
