use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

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

pub fn compute_merkle_tree_hash(manifest: &RepoTreeManifest) -> String {
    let mut leaves: Vec<String> = Vec::with_capacity(manifest.packages.len());
    for (pkg_name, rec) in &manifest.packages {
        let leaf_payload = format!("pkg:{}:{}:{}", pkg_name, rec.version, rec.sha256);
        leaves.push(format!("{:x}", Sha256::digest(leaf_payload.as_bytes())));
    }

    let packages_root = if leaves.is_empty() {
        format!("{:x}", Sha256::digest(b""))
    } else {
        let mut level = leaves;
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                level.push(level.last().unwrap().clone());
            }
            let mut next_level = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                let combined = format!("{}:{}", pair[0], pair[1]);
                next_level.push(format!("{:x}", Sha256::digest(combined.as_bytes())));
            }
            level = next_level;
        }
        level.into_iter().next().unwrap()
    };

    let mut profile_hasher = Sha256::new();
    for (profile_name, pdef) in &manifest.profiles {
        let mut sorted_pkgs = pdef.packages.clone();
        sorted_pkgs.sort();
        let line = format!("profile:{}:{}\n", profile_name, sorted_pkgs.join(","));
        profile_hasher.update(line.as_bytes());
    }
    let profiles_hash = format!("{:x}", profile_hasher.finalize());

    let tree_payload = format!("tree:{}:{}", profiles_hash, packages_root);
    format!("{:x}", Sha256::digest(tree_payload.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
