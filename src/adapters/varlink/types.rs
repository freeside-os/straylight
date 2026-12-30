use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HelloInfo {
    pub server_version: String,
    pub protocol_version: u32,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProgressEvent {
    pub phase: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct PackageChange {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub cached: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct RepoStatusInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_url: Option<String>,
    #[serde(default)]
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<String>,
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
pub struct PendingChanges {
    #[serde(default)]
    pub add_packages: Vec<String>,
    #[serde(default)]
    pub remove_packages: Vec<String>,
    #[serde(default)]
    pub local_add: Vec<String>,
    #[serde(default)]
    pub local_update: Vec<String>,
    #[serde(default)]
    pub local_remove: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_to: Option<String>,
}

impl PendingChanges {
    pub fn is_empty(&self) -> bool {
        self.add_packages.is_empty()
            && self.remove_packages.is_empty()
            && self.local_add.is_empty()
            && self.local_update.is_empty()
            && self.local_remove.is_empty()
            && self.profile_to.is_none()
            && self.branch_to.is_none()
            && self.tree_to.is_none()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SyncResult {
    pub changed: bool,
    pub generation: Option<String>,
    pub tree: String,
    pub installed: Vec<String>,
    pub removed: Vec<String>,
    pub updated: Vec<String>,
    pub uki_updated: bool,
    pub reboot_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_branch: Option<String>,
    #[serde(default)]
    pub installed_details: Vec<PackageChange>,
    #[serde(default)]
    pub updated_details: Vec<PackageChange>,
    #[serde(default)]
    pub removed_details: Vec<PackageChange>,
    #[serde(default)]
    pub download_bytes: u64,
    #[serde(default)]
    pub download_packages: u64,
    #[serde(default)]
    pub cached_packages: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_pruned: Option<PruneResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDrift {
    pub path: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageDrift {
    pub package: String,
    pub version: String,
    pub ledger_version: u32,
    pub drifts: Vec<FileDrift>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub check_only: bool,
    pub checked_packages: u64,
    pub clean: bool,
    pub drifted: Vec<PackageDrift>,
    pub restored: Vec<String>,
    pub warnings: Vec<String>,
    pub generation: Option<String>,
    pub reboot_required: bool,
    #[serde(default)]
    pub cached_check: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StatusResult {
    pub active_subvolume: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_label: Option<String>,
    pub active_tree: String,
    pub active_profile: String,
    pub desired_profile: String,
    pub pinned_tree: Option<String>,
    pub desired_apps: Vec<String>,
    pub drift_detected: bool,
    #[serde(default)]
    pub pending_subvolume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_label: Option<String>,
    #[serde(default)]
    pub pending_tree: Option<String>,
    #[serde(default)]
    pub pending_profile: Option<String>,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub active_branch: String,
    #[serde(default)]
    pub active_synced_at: Option<String>,
    #[serde(default)]
    pub active_package_count: u64,
    #[serde(default)]
    pub pending_branch: Option<String>,
    #[serde(default)]
    pub pending_synced_at: Option<String>,
    #[serde(default)]
    pub pending_package_count: Option<u64>,
    #[serde(default)]
    pub pending_gen_added: Vec<String>,
    #[serde(default)]
    pub pending_gen_updated: Vec<String>,
    #[serde(default)]
    pub pending_gen_removed: Vec<String>,
    #[serde(default)]
    pub repo: Option<RepoStatusInfo>,
    #[serde(default)]
    pub pending_changes: PendingChanges,
    #[serde(default)]
    pub update_available: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct PruneResult {
    pub removed_generations: Vec<String>,
    pub freed_bytes: u64,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub generations_freed_bytes: u64,
    #[serde(default)]
    pub boot_freed_bytes: u64,
    #[serde(default)]
    pub cache_freed_bytes: u64,
    #[serde(default)]
    pub removed_boot_entries: Vec<String>,
    #[serde(default)]
    pub removed_ukis: Vec<String>,
    #[serde(default)]
    pub removed_cache_files: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct GenerationInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub number: u64,
    #[serde(default)]
    pub is_running: bool,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub is_pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(default)]
    pub package_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default)]
    pub has_boot_entry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_bytes: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct OrphanReport {
    #[serde(default)]
    pub staging_subvolume: bool,
    #[serde(default)]
    pub stale_wal: bool,
    #[serde(default)]
    pub orphan_boot_entries: Vec<String>,
    #[serde(default)]
    pub unreferenced_ukis: Vec<String>,
    #[serde(default)]
    pub tmp_files: u64,
}

impl OrphanReport {
    pub fn is_empty(&self) -> bool {
        !self.staging_subvolume
            && !self.stale_wal
            && self.orphan_boot_entries.is_empty()
            && self.unreferenced_ukis.is_empty()
            && self.tmp_files == 0
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GenerationListResult {
    pub generations: Vec<GenerationInfo>,
    #[serde(default)]
    pub total_exclusive_bytes: u64,
    #[serde(default)]
    pub cache_bytes: u64,
    #[serde(default)]
    pub cache_files: u64,
    #[serde(default)]
    pub orphans: OrphanReport,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct GenerationDiffResult {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_tree: Option<String>,
    #[serde(default)]
    pub added: Vec<PackageChange>,
    #[serde(default)]
    pub updated: Vec<PackageChange>,
    #[serde(default)]
    pub removed: Vec<PackageChange>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct RollbackResult {
    pub generation: String,
    pub previous_default: String,
    pub reboot_required: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct PinResult {
    pub generation: String,
    pub pinned: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct NameResult {
    pub generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LocalImportResult {
    pub pkg_name: String,
    pub version: String,
    pub sha256: String,
    pub cached_path: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct SearchPackageHit {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sha256: Option<String>,
    pub repo_sha256: String,
    #[serde(default)]
    pub is_local: bool,
    #[serde(default)]
    pub pending_add: bool,
    #[serde(default)]
    pub pending_remove: bool,
    #[serde(default)]
    pub update_available: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct SearchPackagesResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default)]
    pub results: Vec<SearchPackageHit>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct ListedPackage {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_sha256: Option<String>,
    #[serde(default)]
    pub upgradable: bool,
    #[serde(default)]
    pub rebuilt: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct ListPackagesResult {
    pub generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default)]
    pub packages: Vec<ListedPackage>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct ShowPackageResult {
    pub name: String,
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_sha256: Option<String>,
    #[serde(default)]
    pub update_available: bool,
    #[serde(default)]
    pub rebuilt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default)]
    pub pending_add: bool,
    #[serde(default)]
    pub pending_remove: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub required_by: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_size: Option<u64>,
    #[serde(default)]
    pub cached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u64>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}
