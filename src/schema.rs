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
    pub tree: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            profile: "core".to_string(),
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

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ReposConfig {
    pub default: RepoEntry,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RepoEntry {
    pub channel: String,
    pub url: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub keys_dir: Option<String>,
    #[serde(default)]
    pub allow_unsigned: bool,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct InstalledTree {
    pub tree: String,
    pub profile: String,
    pub synced_at: String,
    #[serde(default)]
    pub channel_sequence: u64,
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
pub struct ChannelManifest {
    pub channel: String,
    pub updated_at: String,
    pub latest_tree: String,
    #[serde(default)]
    pub sequence: u64,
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

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct RepoPackage {
    pub version: String,
    #[serde(default)]
    pub tarball: Option<String>,
    pub sha256: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub caidx: Option<String>,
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
        assert_eq!(loaded.system.tree.as_deref(), Some("abc123"));
        assert_eq!(loaded.packages.apps, vec!["kitty"]);
    }
}
