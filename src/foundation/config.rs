use crate::foundation::atomic_fs::load_toml_or_default;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/freeside/straylight.toml";
pub const DEFAULT_FALLBACK_CONFIG_PATH: &str = "/usr/share/freeside/etc/freeside/straylight.toml";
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

#[derive(Debug, Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    #[default]
    Tarball,
    Packages,
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxMode::Tarball => write!(f, "tarball"),
            SandboxMode::Packages => write!(f, "packages"),
        }
    }
}

impl FromStr for SandboxMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tarball" => Ok(SandboxMode::Tarball),
            "packages" => Ok(SandboxMode::Packages),
            other => Err(format!(
                "Invalid sandbox mode '{}': expected 'tarball' or 'packages'",
                other
            )),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct SandboxConfig {
    #[serde(default)]
    pub mode: SandboxMode,
    #[serde(default)]
    pub fetch_missing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_dir: Option<String>,
    #[serde(default)]
    pub allow_unsigned: bool,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct StraylightConfig {
    #[serde(default)]
    pub prune: PruneConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
}

/// Load a `StraylightConfig` from `path`.
/// If `path` does not exist, returns `StraylightConfig::default()`.
/// If `path` exists but is unreadable or malformed TOML, returns an error.
pub fn load_straylight_config(path: &Path) -> Result<StraylightConfig, String> {
    load_toml_or_default(path)
}

/// Load the host Straylight config, preferring `/etc/freeside/straylight.toml`
/// and falling back to `/usr/share/freeside/etc/freeside/straylight.toml` if present.
pub fn load_host_straylight_config() -> Result<StraylightConfig, String> {
    let etc = Path::new(DEFAULT_CONFIG_PATH);
    if etc.exists() {
        return load_straylight_config(etc);
    }
    let share = Path::new(DEFAULT_FALLBACK_CONFIG_PATH);
    if share.exists() {
        return load_straylight_config(share);
    }
    Ok(StraylightConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::atomic_fs::{load_toml, write_toml_atomic};

    #[test]
    fn test_straylight_config_defaults_and_roundtrip() {
        let empty: StraylightConfig = toml::from_str("").unwrap();
        assert_eq!(empty.prune.keep, DEFAULT_PRUNE_KEEP);
        assert_eq!(empty.prune.keep, 2);
        assert!(!empty.prune.auto_prune);
        assert!(!empty.prune.clean_cache);
        assert_eq!(empty.sandbox.mode, SandboxMode::Tarball);
        assert!(!empty.sandbox.fetch_missing);

        let partial: StraylightConfig = toml::from_str(
            r#"
[prune]
auto_prune = true

[sandbox]
mode = "packages"
fetch_missing = true
"#,
        )
        .unwrap();
        assert_eq!(partial.prune.keep, 2);
        assert!(partial.prune.auto_prune);
        assert!(!partial.prune.clean_cache);
        assert_eq!(partial.sandbox.mode, SandboxMode::Packages);
        assert!(partial.sandbox.fetch_missing);

        let bad_mode: Result<StraylightConfig, _> = toml::from_str("[sandbox]\nmode = \"auto\"\n");
        assert!(bad_mode.is_err());

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("etc/freeside/straylight.toml");
        let full = StraylightConfig {
            prune: PruneConfig {
                keep: 4,
                auto_prune: true,
                clean_cache: true,
            },
            sandbox: SandboxConfig {
                mode: SandboxMode::Packages,
                fetch_missing: true,
                repo_url: Some("https://repo.freeside.os".to_string()),
                branch: Some("main".to_string()),
                cache_dir: Some("/var/cache/straylight/packages".to_string()),
                public_key: None,
                keys_dir: Some("/usr/lib/freeside/keys/default".to_string()),
                allow_unsigned: false,
                allow_insecure_http: false,
            },
        };
        write_toml_atomic(&path, &full).unwrap();
        let loaded: StraylightConfig = load_toml(&path).unwrap();
        assert_eq!(loaded, full);
    }

    #[test]
    fn test_sandbox_mode_from_str() {
        assert_eq!(
            "tarball".parse::<SandboxMode>().unwrap(),
            SandboxMode::Tarball
        );
        assert_eq!(
            "packages".parse::<SandboxMode>().unwrap(),
            SandboxMode::Packages
        );
        assert_eq!(
            "PACKAGES".parse::<SandboxMode>().unwrap(),
            SandboxMode::Packages
        );
        assert!("auto".parse::<SandboxMode>().is_err());
    }
}
