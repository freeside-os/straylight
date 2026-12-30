use crate::generation::state::InstalledState;
use crate::package::manifest::PackageManifest;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct PoolGenerationMeta {
    pub name: String,
    pub state: Option<InstalledState>,
    pub created_at: Option<u64>,
    pub total_bytes: Option<u64>,
    pub exclusive_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct PoolInspection {
    pub generations: Vec<PoolGenerationMeta>,
    pub has_staging: bool,
}

pub trait SystemBackend {
    fn active_subvolume(&self) -> Result<String, String>;
    fn default_subvolume(&self) -> Result<String, String> {
        self.active_subvolume()
    }
    fn read_generation_state(&self, _gen_name: &str) -> Result<Option<InstalledState>, String> {
        Ok(None)
    }
    fn read_generation_pkg_manifest(
        &self,
        _gen_name: &str,
        _pkg_name: &str,
    ) -> Result<Option<PackageManifest>, String> {
        Ok(None)
    }
    fn read_generation_all_manifests(
        &self,
        _gen_name: &str,
    ) -> Result<BTreeMap<String, PackageManifest>, String> {
        Ok(BTreeMap::new())
    }
    fn read_generation_pkg_files(
        &self,
        _gen_name: &str,
        _pkg_name: &str,
    ) -> Result<Option<(Vec<String>, u64)>, String> {
        Ok(None)
    }
    fn list_generations(&self) -> Result<Vec<String>, String>;
    fn inspect_pool(&self) -> Result<PoolInspection, String> {
        let mut generations = Vec::new();
        for name in self.list_generations()? {
            let state = self.read_generation_state(&name).ok().flatten();
            generations.push(PoolGenerationMeta {
                name,
                state,
                created_at: None,
                total_bytes: None,
                exclusive_bytes: None,
            });
        }
        Ok(PoolInspection {
            generations,
            has_staging: false,
        })
    }
    fn set_default_generation(&mut self, _name: &str) -> Result<(), String> {
        Err("set_default_generation is not supported by this backend".to_string())
    }
    fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String>;
    fn commit_generation(&mut self, next_name: &str) -> Result<(), String>;
    fn cleanup_staging(&mut self) -> Result<Vec<String>, String>;
    fn delete_generation(&mut self, name: &str) -> Result<(), String>;
}
