use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub const DEFAULT_SOCKET_PATH: &str = "/run/straylightd.sock";
pub const PROTOCOL_VERSION: u32 = 1;
pub const INTERFACE_NAME: &str = "org.freeside.straylight";
pub const MAX_REQUEST_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_REPLY_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub const INTERFACE_DESCRIPTION: &str = include_str!("../varlink/org.freeside.straylight.varlink");

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VarlinkRequest {
    pub method: String,
    #[serde(default)]
    pub parameters: serde_json::Value,
    #[serde(default)]
    pub more: bool,
    #[serde(default)]
    pub oneway: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VarlinkReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continues: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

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
    pub active_tree: String,
    pub active_profile: String,
    pub desired_profile: String,
    pub pinned_tree: Option<String>,
    pub desired_apps: Vec<String>,
    pub drift_detected: bool,
    #[serde(default)]
    pub pending_subvolume: Option<String>,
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

pub fn send_fd(stream: &UnixStream, fd: BorrowedFd<'_>) -> Result<(), String> {
    let fds = [fd];
    let mut cmsg_space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut anc = SendAncillaryBuffer::new(&mut cmsg_space);
    if !anc.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err("Failed to encode SCM_RIGHTS ancillary buffer".to_string());
    }
    let marker = *b"F";
    let iov = [IoSlice::new(&marker)];
    sendmsg(stream, &iov, &mut anc, SendFlags::empty())
        .map_err(|e| format!("sendmsg(SCM_RIGHTS) failed: {}", e))?;
    Ok(())
}

pub fn recv_fd(stream: &UnixStream) -> Result<OwnedFd, String> {
    let mut marker = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut marker)];
    let mut cmsg_space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut anc = RecvAncillaryBuffer::new(&mut cmsg_space);
    let res = recvmsg(stream, &mut iov, &mut anc, RecvFlags::CMSG_CLOEXEC)
        .map_err(|e| format!("recvmsg(SCM_RIGHTS) failed: {}", e))?;
    if res.bytes == 0 {
        return Err("Peer closed socket before sending file descriptor".to_string());
    }
    for msg in anc.drain() {
        if let RecvAncillaryMessage::ScmRights(mut iter) = msg
            && let Some(fd) = iter.next()
        {
            return Ok(fd);
        }
    }
    Err("No file descriptor received in SCM_RIGHTS ancillary data".to_string())
}

pub fn write_message<T: Serialize>(stream: &mut UnixStream, msg: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(msg)
        .map_err(|e| format!("Failed to serialize Varlink message: {}", e))?;
    bytes.push(0);
    stream
        .write_all(&bytes)
        .map_err(|e| format!("Failed to write Varlink message: {}", e))?;
    stream
        .flush()
        .map_err(|e| format!("Failed to flush Varlink stream: {}", e))?;
    Ok(())
}

pub fn read_message_with_limit<R: BufRead, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(0, &mut buf)
        .map_err(|e| format!("Failed to read Varlink message: {}", e))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(format!(
            "Varlink frame exceeded maximum size of {} bytes",
            max_bytes
        ));
    }
    if buf.last() == Some(&0) {
        buf.pop();
    }
    if buf.is_empty() {
        return Ok(None);
    }
    let parsed =
        serde_json::from_slice(&buf).map_err(|e| format!("Failed to parse Varlink JSON: {}", e))?;
    Ok(Some(parsed))
}

pub fn read_message<R: BufRead, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>, String> {
    read_message_with_limit(reader, MAX_REQUEST_FRAME_BYTES)
}

pub fn error_reply(error_name: &str, message: &str) -> VarlinkReply {
    VarlinkReply {
        parameters: Some(serde_json::json!({ "message": message })),
        continues: None,
        error: Some(error_name.to_string()),
    }
}

pub fn ok_reply(params: serde_json::Value, continues: bool) -> VarlinkReply {
    VarlinkReply {
        parameters: Some(params),
        continues: if continues { Some(true) } else { None },
        error: None,
    }
}

pub struct VarlinkClient {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl VarlinkClient {
    pub fn connect(socket_path: &Path) -> Result<Self, String> {
        let stream = UnixStream::connect(socket_path).map_err(|e| {
            format!(
                "Failed to connect to straylightd at {} ({}). Is straylightd.socket active?",
                socket_path.display(),
                e
            )
        })?;
        let reader_stream = stream
            .try_clone()
            .map_err(|e| format!("Failed to clone Varlink stream: {}", e))?;
        let mut client = Self {
            stream,
            reader: BufReader::new(reader_stream),
        };
        client.hello("straylight", env!("CARGO_PKG_VERSION"))?;
        Ok(client)
    }

    fn call_raw(
        &mut self,
        method: &str,
        parameters: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let req = VarlinkRequest {
            method: method.to_string(),
            parameters,
            more: false,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        let reply: VarlinkReply = read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
            .ok_or_else(|| "Connection closed by straylightd".to_string())?;
        if let Some(err) = reply.error {
            let msg = reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }
        Ok(reply.parameters.unwrap_or(serde_json::Value::Null))
    }

    pub fn hello(&mut self, client_name: &str, client_version: &str) -> Result<HelloInfo, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Hello",
            serde_json::json!({
                "client_name": client_name,
                "client_version": client_version,
                "protocol_version": PROTOCOL_VERSION,
            }),
        )?;
        let info_val = val.get("info").cloned().unwrap_or(val);
        serde_json::from_value(info_val).map_err(|e| format!("Invalid HelloInfo: {}", e))
    }

    pub fn status(&mut self) -> Result<StatusResult, String> {
        self.status_with_refresh(false)
    }

    pub fn status_with_refresh(&mut self, refresh: bool) -> Result<StatusResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Status",
            serde_json::json!({ "refresh": refresh }),
        )?;
        let status_val = val.get("status").cloned().unwrap_or(val);
        serde_json::from_value(status_val).map_err(|e| format!("Invalid StatusResult: {}", e))
    }

    pub fn add_packages(&mut self, packages: &[String]) -> Result<Vec<String>, String> {
        let val = self.call_raw(
            "org.freeside.straylight.AddPackages",
            serde_json::json!({ "packages": packages }),
        )?;
        let apps_val = val.get("apps").cloned().unwrap_or(serde_json::json!([]));
        serde_json::from_value(apps_val).map_err(|e| format!("Invalid apps list: {}", e))
    }

    pub fn remove_packages(&mut self, packages: &[String]) -> Result<Vec<String>, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RemovePackages",
            serde_json::json!({ "packages": packages }),
        )?;
        let apps_val = val.get("apps").cloned().unwrap_or(serde_json::json!([]));
        serde_json::from_value(apps_val).map_err(|e| format!("Invalid apps list: {}", e))
    }

    pub fn sync<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        on_progress: F,
    ) -> Result<SyncResult, String> {
        self.sync_with_changes(dry_run, &[], &[], on_progress)
    }

    pub fn sync_with_changes<F: FnMut(ProgressEvent)>(
        &mut self,
        dry_run: bool,
        add_packages: &[String],
        remove_packages: &[String],
        mut on_progress: F,
    ) -> Result<SyncResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.Sync".to_string(),
            parameters: serde_json::json!({
                "dry_run": dry_run,
                "add_packages": add_packages,
                "remove_packages": remove_packages,
            }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        loop {
            let reply: VarlinkReply =
                read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                    .ok_or_else(|| "Connection closed by straylightd during Sync".to_string())?;
            if let Some(err) = reply.error {
                let msg = reply
                    .parameters
                    .as_ref()
                    .and_then(|p| p.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&err);
                return Err(format!("{}: {}", err, msg));
            }
            let params = reply.parameters.unwrap_or(serde_json::Value::Null);
            if let Some(ev_val) = params.get("event").filter(|v| !v.is_null())
                && let Ok(ev) = serde_json::from_value::<ProgressEvent>(ev_val.clone())
            {
                on_progress(ev);
            }
            if reply.continues != Some(true) {
                let res_val = params.get("result").cloned().unwrap_or(params);
                return serde_json::from_value(res_val)
                    .map_err(|e| format!("Invalid SyncResult: {}", e));
            }
        }
    }

    pub fn restore<F: FnMut(ProgressEvent)>(
        &mut self,
        check: bool,
        mut on_progress: F,
    ) -> Result<RestoreResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.Restore".to_string(),
            parameters: serde_json::json!({
                "check": check,
            }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        loop {
            let reply: VarlinkReply =
                read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                    .ok_or_else(|| "Connection closed by straylightd during Restore".to_string())?;
            if let Some(err) = reply.error {
                let msg = reply
                    .parameters
                    .as_ref()
                    .and_then(|p| p.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(&err);
                return Err(format!("{}: {}", err, msg));
            }
            let params = reply.parameters.unwrap_or(serde_json::Value::Null);
            if let Some(ev_val) = params.get("event").filter(|v| !v.is_null())
                && let Ok(ev) = serde_json::from_value::<ProgressEvent>(ev_val.clone())
            {
                on_progress(ev);
            }
            if reply.continues != Some(true) {
                let res_val = params.get("result").cloned().unwrap_or(params);
                return serde_json::from_value(res_val)
                    .map_err(|e| format!("Invalid RestoreResult: {}", e));
            }
        }
    }

    pub fn prune(&mut self, keep: u64, recover_only: bool) -> Result<PruneResult, String> {
        self.prune_with_options(keep, recover_only, false, None, false)
    }

    pub fn prune_with_options(
        &mut self,
        keep: u64,
        recover_only: bool,
        dry_run: bool,
        older_than_secs: Option<u64>,
        clean_cache: bool,
    ) -> Result<PruneResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.Prune",
            serde_json::json!({
                "keep": keep,
                "recover_only": recover_only,
                "dry_run": dry_run,
                "older_than_secs": older_than_secs,
                "clean_cache": clean_cache,
            }),
        )?;
        serde_json::from_value(val).map_err(|e| format!("Invalid PruneResult: {}", e))
    }

    pub fn list_generations(&mut self) -> Result<GenerationListResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ListGenerations",
            serde_json::json!({}),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid GenerationListResult: {}", e))
    }

    pub fn diff_generations(
        &mut self,
        from: &str,
        to: Option<&str>,
    ) -> Result<GenerationDiffResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.DiffGenerations",
            serde_json::json!({ "from": from, "to": to }),
        )?;
        let diff_val = val.get("diff").cloned().unwrap_or(val);
        serde_json::from_value(diff_val).map_err(|e| format!("Invalid GenerationDiffResult: {}", e))
    }

    pub fn pin_generation(&mut self, generation: &str, pinned: bool) -> Result<PinResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.PinGeneration",
            serde_json::json!({ "generation": generation, "pinned": pinned }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid PinResult: {}", e))
    }

    pub fn remove_generations(
        &mut self,
        generations: &[String],
        dry_run: bool,
    ) -> Result<PruneResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RemoveGenerations",
            serde_json::json!({ "generations": generations, "dry_run": dry_run }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid PruneResult: {}", e))
    }

    pub fn rollback_generation(
        &mut self,
        generation: Option<&str>,
    ) -> Result<RollbackResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.RollbackGeneration",
            serde_json::json!({ "generation": generation }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid RollbackResult: {}", e))
    }

    pub fn import_local_package(
        &mut self,
        filename: &str,
        fd: BorrowedFd<'_>,
    ) -> Result<LocalImportResult, String> {
        let req = VarlinkRequest {
            method: "org.freeside.straylight.ImportLocalPackage".to_string(),
            parameters: serde_json::json!({ "filename": filename }),
            more: true,
            oneway: false,
        };
        write_message(&mut self.stream, &req)?;

        // Wait for daemon authorization + ready-for-fd signal
        let ready_reply: VarlinkReply =
            read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?.ok_or_else(|| {
                "Connection closed by straylightd during ImportLocalPackage".to_string()
            })?;
        if let Some(err) = ready_reply.error {
            let msg = ready_reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }

        send_fd(&self.stream, fd)?;

        let final_reply: VarlinkReply =
            read_message_with_limit(&mut self.reader, MAX_REPLY_FRAME_BYTES)?
                .ok_or_else(|| "Connection closed by straylightd after FD transfer".to_string())?;
        if let Some(err) = final_reply.error {
            let msg = final_reply
                .parameters
                .as_ref()
                .and_then(|p| p.get("message"))
                .and_then(|v| v.as_str())
                .unwrap_or(&err);
            return Err(format!("{}: {}", err, msg));
        }
        let params = final_reply.parameters.unwrap_or(serde_json::Value::Null);
        let imp_val = params.get("imported").cloned().unwrap_or(params);
        serde_json::from_value(imp_val).map_err(|e| format!("Invalid LocalImportResult: {}", e))
    }

    pub fn search_packages(
        &mut self,
        queries: &[String],
        group: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<SearchPackagesResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.SearchPackages",
            serde_json::json!({
                "queries": queries,
                "group": group,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid SearchPackagesResult: {}", e))
    }

    pub fn list_packages(
        &mut self,
        explicit: bool,
        local: bool,
        upgradable: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ListPackagesResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ListPackages",
            serde_json::json!({
                "explicit": explicit,
                "local": local,
                "upgradable": upgradable,
                "generation": generation,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid ListPackagesResult: {}", e))
    }

    pub fn show_package(
        &mut self,
        name: &str,
        files: bool,
        generation: Option<&str>,
        refresh: bool,
        offline: bool,
    ) -> Result<ShowPackageResult, String> {
        let val = self.call_raw(
            "org.freeside.straylight.ShowPackage",
            serde_json::json!({
                "name": name,
                "files": files,
                "generation": generation,
                "refresh": refresh,
                "offline": offline,
            }),
        )?;
        let res_val = val.get("result").cloned().unwrap_or(val);
        serde_json::from_value(res_val).map_err(|e| format!("Invalid ShowPackageResult: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_varlink_framing_roundtrip_over_unix_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("test.sock");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(&reader_stream);
            // Hello
            let req1: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            assert_eq!(req1.method, "org.freeside.straylight.Hello");
            let info = HelloInfo {
                server_version: "0.1.0".to_string(),
                protocol_version: PROTOCOL_VERSION,
                capabilities: vec!["sync".to_string()],
            };
            write_message(
                &mut stream,
                &ok_reply(serde_json::json!({ "info": info }), false),
            )
            .unwrap();

            // Streaming Sync
            let req2: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            assert_eq!(req2.method, "org.freeside.straylight.Sync");
            assert!(req2.more);
            write_message(
                &mut stream,
                &ok_reply(
                    serde_json::json!({
                        "event": ProgressEvent {
                            phase: "fetch".to_string(),
                            message: "checking channel".to_string(),
                            current: Some(1),
                            total: Some(2),
                        }
                    }),
                    true,
                ),
            )
            .unwrap();
            write_message(
                &mut stream,
                &ok_reply(
                    serde_json::json!({
                        "result": SyncResult {
                            changed: true,
                            generation: Some("@rootfs_1_abcd1234".to_string()),
                            tree: "abcd1234".to_string(),
                            installed: vec!["kitty".to_string()],
                            removed: vec![],
                            updated: vec![],
                            uki_updated: false,
                            reboot_required: true,
                            branch: Some("main".to_string()),
                            profile: Some("core".to_string()),
                            previous_tree: None,
                            previous_profile: None,
                            previous_branch: None,
                            installed_details: vec![],
                            updated_details: vec![],
                            removed_details: vec![],
                            download_bytes: 0,
                            download_packages: 0,
                            cached_packages: 0,
                        }
                    }),
                    false,
                ),
            )
            .unwrap();
        });

        let mut client = VarlinkClient::connect(&sock_path).unwrap();
        let mut events = Vec::new();
        let res = client.sync(false, |ev| events.push(ev)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].phase, "fetch");
        assert!(res.changed);
        assert_eq!(res.generation.as_deref(), Some("@rootfs_1_abcd1234"));

        handle.join().unwrap();
    }

    #[test]
    fn test_interface_description_declares_methods_and_errors() {
        assert!(INTERFACE_DESCRIPTION.contains("interface org.freeside.straylight"));
        for method in [
            "method Hello(",
            "method Status(",
            "method AddPackages(",
            "method RemovePackages(",
            "method Sync(",
            "method Restore(",
            "method Prune(",
            "method ListGenerations(",
            "method DiffGenerations(",
            "method PinGeneration(",
            "method RemoveGenerations(",
            "method RollbackGeneration(",
            "method SearchPackages(",
            "method ListPackages(",
            "method ShowPackage(",
        ] {
            assert!(
                INTERFACE_DESCRIPTION.contains(method),
                "missing method {}",
                method
            );
        }
        for err in [
            "error IncompatibleProtocol",
            "error Unauthorized",
            "error SyncInProgress",
            "error NetworkError",
            "error IntegrityError",
            "error TransactionFailed",
        ] {
            assert!(INTERFACE_DESCRIPTION.contains(err), "missing error {}", err);
        }
    }

    #[test]
    fn test_read_message_rejects_oversized_frame() {
        let (mut writer, reader_sock) = UnixStream::pair().unwrap();
        let oversized = vec![b'a'; MAX_REQUEST_FRAME_BYTES + 128];
        writer.write_all(&oversized).unwrap();
        writer.write_all(&[0]).unwrap();
        drop(writer);

        let mut reader = BufReader::new(&reader_sock);
        let err = read_message::<_, VarlinkRequest>(&mut reader).unwrap_err();
        assert!(err.contains("exceeded maximum size"));
    }

    #[test]
    fn test_asymmetric_reply_frame_allows_large_replies() {
        let (mut writer, reader_sock) = UnixStream::pair().unwrap();
        let large_desc = "x".repeat(MAX_REQUEST_FRAME_BYTES + 1024);
        let reply = ok_reply(
            serde_json::json!({
                "result": ShowPackageResult {
                    name: "bigpkg".to_string(),
                    description: Some(large_desc.clone()),
                    ..Default::default()
                }
            }),
            false,
        );
        let mut frame = serde_json::to_vec(&reply).unwrap();
        frame.push(0);
        assert!(frame.len() > MAX_REQUEST_FRAME_BYTES);
        std::thread::spawn(move || {
            writer.write_all(&frame).unwrap();
        });

        let mut reader = BufReader::new(&reader_sock);
        let decoded: VarlinkReply =
            read_message_with_limit(&mut reader, MAX_REPLY_FRAME_BYTES)
                .unwrap()
                .unwrap();
        let res: ShowPackageResult =
            serde_json::from_value(decoded.parameters.unwrap().get("result").unwrap().clone())
                .unwrap();
        assert_eq!(res.name, "bigpkg");
        assert_eq!(res.description.as_deref(), Some(large_desc.as_str()));
    }

    #[test]
    fn test_persistent_bufreader_preserves_coalesced_frames() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("coalesce.sock");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(&reader_stream);

            let _hello: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            let info = HelloInfo {
                server_version: "1.0.0".to_string(),
                protocol_version: PROTOCOL_VERSION,
                capabilities: vec![],
            };
            // Coalesce Hello reply + next Status reply into a single write_all
            let mut frame1 =
                serde_json::to_vec(&ok_reply(serde_json::json!({ "info": info }), false)).unwrap();
            frame1.push(0);
            let mut frame2 = serde_json::to_vec(&ok_reply(
                serde_json::json!({
                    "status": StatusResult {
                        active_subvolume: "@rootfs_gen0".to_string(),
                        active_tree: "t0".to_string(),
                        active_profile: "core".to_string(),
                        desired_profile: "core".to_string(),
                        pinned_tree: None,
                        desired_apps: vec![],
                        drift_detected: false,
                        pending_subvolume: None,
                        pending_tree: None,
                        pending_profile: None,
                        reboot_required: false,
                        active_branch: "main".to_string(),
                        active_synced_at: None,
                        active_package_count: 0,
                        pending_branch: None,
                        pending_synced_at: None,
                        pending_package_count: None,
                        pending_gen_added: vec![],
                        pending_gen_updated: vec![],
                        pending_gen_removed: vec![],
                        repo: None,
                        pending_changes: PendingChanges::default(),
                        update_available: false,
                    }
                }),
                false,
            ))
            .unwrap();
            frame2.push(0);
            use std::io::Write;
            stream.write_all(&frame1).unwrap();
            stream.flush().unwrap();

            let _status_req: VarlinkRequest = read_message(&mut reader).unwrap().unwrap();
            stream.write_all(&frame2).unwrap();
            stream.flush().unwrap();
        });

        let mut client = VarlinkClient::connect(&sock_path).unwrap();
        let st = client.status().unwrap();
        assert_eq!(st.active_subvolume, "@rootfs_gen0");
        handle.join().unwrap();
    }
}
