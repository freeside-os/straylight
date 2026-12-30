use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct PackageBuildMeta {
    #[serde(default)]
    pub dependencies: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct PackageManifest {
    pub package: PackageMeta,
    #[serde(default)]
    pub build: PackageBuildMeta,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_files_manifest_parse() {
        let toml_str = r#"
[[files]]
path = "./usr/bin/kitty"
sha256 = "abc123"
size = 1024
mode = "0755"
uid = 0
gid = 0

[[files]]
path = "./usr/lib/libfoo.so"
sha256 = "def456"
size = 2048
mode = "0644"
uid = 0
gid = 0
"#;
        let manifest: FilesManifest = toml::from_str(toml_str).unwrap();
        assert_eq!(manifest.files.len(), 2);
        assert_eq!(manifest.files[0].path, "./usr/bin/kitty");
        assert_eq!(manifest.files[0].mode.as_deref(), Some("0755"));
        assert_eq!(manifest.files[1].path, "./usr/lib/libfoo.so");
        assert_eq!(manifest.files[1].size, Some(2048));
    }

    #[test]
    fn test_files_manifest_parse_empty() {
        let toml_str = "files = []\n";
        let manifest: FilesManifest = toml::from_str(toml_str).unwrap();
        assert!(manifest.files.is_empty());
    }

    #[test]
    fn test_files_manifest_parse_invalid() {
        let toml_str = "this is not valid toml [[[";
        let result: Result<FilesManifest, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }
}
