use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

pub const DEFAULT_PRUNE_KEEP: usize = 2;

fn default_prune_keep() -> usize {
    DEFAULT_PRUNE_KEEP
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct PruneConfig {
    #[serde(default = "default_prune_keep")]
    pub keep: usize,
    #[serde(default)]
    pub auto_prune: bool,
    #[serde(default)]
    pub clean_cache: bool,
}

impl Default for PruneConfig {
    fn default() -> Self {
        Self {
            keep: DEFAULT_PRUNE_KEEP,
            auto_prune: false,
            clean_cache: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct StraylightdConfig {
    #[serde(default)]
    pub prune: PruneConfig,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct GenerationNames {
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::atomic_fs::{load_toml, write_toml_atomic};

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
    fn test_straylightd_config_defaults_and_roundtrip() {
        let empty: StraylightdConfig = toml::from_str("").unwrap();
        assert_eq!(empty.prune.keep, DEFAULT_PRUNE_KEEP);
        assert_eq!(empty.prune.keep, 2);
        assert!(!empty.prune.auto_prune);
        assert!(!empty.prune.clean_cache);

        let partial: StraylightdConfig = toml::from_str("[prune]\nauto_prune = true\n").unwrap();
        assert_eq!(partial.prune.keep, 2);
        assert!(partial.prune.auto_prune);
        assert!(!partial.prune.clean_cache);

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("etc/freeside/straylightd.toml");
        let full = StraylightdConfig {
            prune: PruneConfig {
                keep: 4,
                auto_prune: true,
                clean_cache: true,
            },
        };
        write_toml_atomic(&path, &full).unwrap();
        let loaded: StraylightdConfig = load_toml(&path).unwrap();
        assert_eq!(loaded, full);
    }
}
