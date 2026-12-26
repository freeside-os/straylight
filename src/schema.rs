use crate::install::create_unique_temp_file;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DesiredConfig {
    pub system: SystemConfig,
    #[serde(default)]
    pub packages: DesiredPackages,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemConfig {
    pub profile: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub tree: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            profile: "core".to_string(),
            branch: None,
            tree: None,
            repo: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct DesiredPackages {
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub local: BTreeMap<String, LocalPackageEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LocalPackageEntry {
    pub path: String,
    pub version: String,
    #[serde(default)]
    pub sha256: String,
}

fn default_branch() -> String {
    "main".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct ReposConfig {
    #[serde(default)]
    pub repos: BTreeMap<String, RepoEntry>,
}

impl ReposConfig {
    pub fn default_repo(&self) -> Option<&RepoEntry> {
        self.repos.get("default")
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.repos.is_empty() {
            return Err("No repositories defined under [repos.*] in repos.toml".to_string());
        }
        for (name, entry) in &self.repos {
            entry.validate(name)?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RepoEntry {
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub src_url: Option<String>,
    #[serde(default)]
    pub bin_url: Option<String>,
    #[serde(default)]
    pub binary_only: bool,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub keys_dir: Option<String>,
    #[serde(default)]
    pub allow_unsigned: bool,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl RepoEntry {
    pub fn validate(&self, name: &str) -> Result<(), String> {
        let has_src = self
            .src_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_bin = self
            .bin_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_src && !has_bin {
            return Err(format!(
                "Repository '{}' must define at least one of src_url or bin_url",
                name
            ));
        }
        if !has_src && !self.binary_only {
            return Err(format!(
                "Repository '{}' omits src_url without setting binary_only = true",
                name
            ));
        }
        if self.binary_only && !has_bin {
            return Err(format!(
                "Repository '{}' sets binary_only = true but omits bin_url",
                name
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct InstalledState {
    #[serde(default = "default_branch")]
    pub branch: String,
    pub tree: String,
    pub profile: String,
    pub synced_at: String,
    #[serde(default)]
    pub desired_apps: Vec<String>,
    #[serde(default)]
    pub local_overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub packages: BTreeMap<String, InstalledPackage>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub version: String,
    pub sha256: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HeadManifest {
    pub branch: String,
    pub updated_at: String,
    pub latest_tree: String,
    #[serde(default)]
    pub tree_sha256: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RepoTreeManifest {
    pub tree: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileDef>,
    #[serde(default)]
    pub packages: BTreeMap<String, RepoPackage>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProfileDef {
    pub packages: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct RepoPackage {
    pub version: String,
    #[serde(default)]
    pub tarball: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub caidx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BuildProvenance {
    pub pkg: String,
    pub version: String,
    pub recipe_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_commit: Option<String>,
    #[serde(default)]
    pub built_at: String,
    #[serde(default)]
    pub deps: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PrAttestation {
    pub schema: String,
    pub pr: u64,
    pub commit: String,
    pub base_tree: String,
    #[serde(default)]
    pub packages: BTreeMap<String, AttestedPackage>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AttestedPackage {
    pub version: String,
    pub recipe_sha256: String,
    pub tarball_sha256: String,
    pub size: u64,
    #[serde(default)]
    pub deps: BTreeMap<String, String>,
}

fn default_file_type() -> String {
    "file".to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FileRecord {
    pub path: String,
    #[serde(rename = "type", default = "default_file_type")]
    pub file_type: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct FilesManifest {
    #[serde(default)]
    pub files: Vec<FileRecord>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PackageManifest {
    pub package: PackageMeta,
    #[serde(default)]
    pub sources: Vec<PackageSourceEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PackageMeta {
    #[serde(default)]
    pub name: Option<String>,
    pub version: toml::Value,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub meta: bool,
}

impl PackageMeta {
    pub fn version_string(&self) -> String {
        match &self.version {
            toml::Value::String(s) => s.clone(),
            other => other.to_string().trim_matches('"').to_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PackageSourceEntry {
    #[serde(default)]
    pub file: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SyncStateWal {
    pub state: String, // "staging" | "committing" | "committed"
    pub prev_gen: String,
    #[serde(default)]
    pub target_gen: Option<String>,
    #[serde(default)]
    pub target_entry: Option<String>,
    #[serde(default)]
    pub staged_uki: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct RepoCheckState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_repo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remote_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remote_updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct PinnedGenerations {
    #[serde(default)]
    pub generations: Vec<String>,
}

pub fn load_toml<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    toml::from_str(&raw).map_err(|e| format!("Failed to parse {}: {}", path.display(), e))
}

pub fn load_toml_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    if !path.exists() {
        return Ok(T::default());
    }
    load_toml(path)
}

pub fn write_toml_atomic<T: Serialize>(dest: &Path, value: &T) -> Result<(), String> {
    let body = toml::to_string_pretty(value)
        .map_err(|e| format!("Failed to serialize {}: {}", dest.display(), e))?;

    let (tmp, mut f) = create_unique_temp_file(dest)?;
    if let Err(e) = f
        .write_all(body.as_bytes())
        .and_then(|_| f.flush())
        .and_then(|_| f.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Failed to write temp file {}: {}",
            tmp.display(),
            e
        ));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Failed to rename {} -> {}: {}",
            tmp.display(),
            dest.display(),
            e
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_schema_roundtrip_and_atomic_write() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        let cfg = DesiredConfig {
            system: SystemConfig {
                profile: "dev".to_string(),
                branch: Some("pr-42".to_string()),
                tree: Some("abc123".to_string()),
                repo: Some("http://10.0.2.2:8000".to_string()),
            },
            packages: DesiredPackages {
                apps: vec!["kitty".to_string()],
                local: BTreeMap::new(),
            },
        };
        let path = dir.join("etc/freeside/packages.toml");
        write_toml_atomic(&path, &cfg).unwrap();

        let loaded: DesiredConfig = load_toml(&path).unwrap();
        assert_eq!(loaded.system.profile, "dev");
        assert_eq!(loaded.system.branch.as_deref(), Some("pr-42"));
        assert_eq!(loaded.system.tree.as_deref(), Some("abc123"));
        assert_eq!(loaded.packages.apps, vec!["kitty"]);
    }

    #[test]
    fn test_repos_config_validation_and_multi_repo_roundtrip() {
        let valid: ReposConfig = toml::from_str(
            r#"
[repos.default]
branch = "main"
src_url = "https://github.com/freeside-os/packages.git"
bin_url = "https://repo.freeside.os"

[repos.community]
src_url = "https://example.com/community.git"
"#,
        )
        .unwrap();
        assert!(valid.validate().is_ok());
        assert_eq!(valid.default_repo().unwrap().branch, "main");
        assert_eq!(valid.repos["community"].branch, "main");

        let bin_only_rejected: ReposConfig = toml::from_str(
            r#"
[repos.vendor]
bin_url = "https://vendor.example.com/repo"
"#,
        )
        .unwrap();
        let err = bin_only_rejected.validate().unwrap_err();
        assert!(err.contains("binary_only = true"));

        let bin_only_ok: ReposConfig = toml::from_str(
            r#"
[repos.vendor]
binary_only = true
bin_url = "https://vendor.example.com/repo"
"#,
        )
        .unwrap();
        assert!(bin_only_ok.validate().is_ok());

        let empty = ReposConfig::default();
        assert!(empty.validate().is_err());
    }
}
