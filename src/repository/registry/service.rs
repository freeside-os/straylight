use crate::foundation::crypto::{encode_hex, load_ed25519_signing_key, sign_manifest_bytes};
use crate::foundation::error::StraylightError;
use crate::foundation::time::{format_utc_rfc3339_now, now_epoch_secs};
use crate::foundation::validation::validate_branch_name;
use crate::repository::attestation::verify_attestation_bytes;
use crate::repository::client::{DOMAIN_HEAD_V1, DOMAIN_TREE_V1};
use crate::repository::model::{HeadManifest, PrAttestation, RepoPackage, RepoTreeManifest};
use crate::repository::publish::{
    build_overlay_tree_manifest, read_tarball_package_meta_and_provenance_from_reader,
    verify_and_read_tarball_from_reader,
};
use crate::repository::registry::pr_verifier::PrVerifier;
use crate::repository::registry::storage::StorageBackend;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const MAX_ACTIVE_GRANTS: usize = 1024;
const MAX_UPLOAD_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const TOKEN_TTL_SECS: u64 = 900;

fn random_hex_token() -> Result<String, StraylightError> {
    let mut bytes = [0u8; 24];
    let mut f = File::open("/dev/urandom").map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed reading /dev/urandom: {}", e))
    })?;
    f.read_exact(&mut bytes).map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed reading random bytes: {}", e))
    })?;
    Ok(encode_hex(&bytes))
}

fn is_valid_host_header(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-'))
}

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub listen_addr: String,
    pub packages_dir: PathBuf,
    pub profiles_path: PathBuf,
    pub signing_key_path: PathBuf,
    pub static_read: bool,
    pub admin_token: Option<String>,
    pub public_base_url: Option<String>,
}

#[derive(Clone)]
pub struct UploadGrant {
    pub sha256: String,
    pub size: u64,
    pub expires_at: u64,
}

pub struct RegistryState {
    pub storage: Arc<dyn StorageBackend>,
    pub verifier: Arc<dyn PrVerifier>,
    pub config: RegistryConfig,
    grants: Mutex<HashMap<String, UploadGrant>>,
}

impl RegistryState {
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        verifier: Arc<dyn PrVerifier>,
        config: RegistryConfig,
    ) -> Self {
        Self {
            storage,
            verifier,
            config,
            grants: Mutex::new(HashMap::new()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct AttestationEnvelope {
    attestation_toml: String,
    attestation_sig: String,
}

#[derive(Debug, Serialize)]
struct UploadInitResponse {
    uploads: Vec<UploadSlot>,
}

#[derive(Debug, Serialize)]
struct UploadSlot {
    pkg: String,
    sha256: String,
    put_url: String,
    token: String,
}

#[derive(Debug, Deserialize)]
struct PromoteRequest {
    pr: u64,
    head_sha: String,
}

#[derive(Debug, Deserialize, Default)]
struct GcRequest {
    keep_main_trees: Option<usize>,
    grace_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct GcResponse {
    deleted_objects: usize,
    deleted_incoming: usize,
    deleted_trees: usize,
}

fn read_toml_from_storage<T: serde::de::DeserializeOwned>(
    storage: &dyn StorageBackend,
    key: &str,
) -> Result<T, StraylightError> {
    let raw = storage.read_bytes(key)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|e| StraylightError::Integrity(format!("Invalid UTF-8 in {}: {}", key, e)))?;
    toml::from_str(text)
        .map_err(|e| StraylightError::Integrity(format!("Invalid TOML in {}: {}", key, e)))
}

fn publish_overlay_branch_locked(
    storage: &dyn StorageBackend,
    state: &RegistryState,
    branch: &str,
    att: &PrAttestation,
) -> Result<String, StraylightError> {
    validate_branch_name(branch)?;

    let main_head: HeadManifest = read_toml_from_storage(storage, "branches/main/head.toml")?;
    let base_tree_key = format!("trees/{}.toml", main_head.latest_tree);
    let base_tree: RepoTreeManifest = read_toml_from_storage(storage, &base_tree_key)?;

    let mut overlaid: BTreeMap<String, RepoPackage> = BTreeMap::new();
    for (att_name, att_rec) in &att.packages {
        let obj_key = format!("objects/tgz/{}.tar.gz", att_rec.tarball_sha256);
        let reader = storage.open_read(&obj_key)?;
        let (pkg_meta, provenance) =
            read_tarball_package_meta_and_provenance_from_reader(reader, &obj_key)?;
        let version = pkg_meta.version_string();
        let pkg_name = pkg_meta.name.unwrap_or_else(|| att_name.clone());
        let (src_commit, recipe_sha256) = match provenance {
            Some(p) => (p.src_commit, Some(p.recipe_sha256)),
            None => (None, None),
        };
        overlaid.insert(
            pkg_name,
            RepoPackage {
                version,
                tarball: Some(obj_key),
                sha256: att_rec.tarball_sha256.clone(),
                size: Some(att_rec.size),
                caidx: None,
                src_commit,
                recipe_sha256,
                description: (!pkg_meta.description.trim().is_empty())
                    .then_some(pkg_meta.description),
                group: pkg_meta.group,
                dependencies: pkg_meta.dependencies,
            },
        );
    }

    let tree_manifest = build_overlay_tree_manifest(
        &base_tree,
        &state.config.packages_dir,
        &state.config.profiles_path,
        overlaid,
    )?;
    let tree_hash = tree_manifest.tree.clone();
    let tree_toml = toml::to_string_pretty(&tree_manifest)
        .map_err(|e| StraylightError::TransactionFailed(format!("TOML encode error: {}", e)))?;
    let tree_sha256 = encode_hex(&Sha256::digest(tree_toml.as_bytes()));

    let tree_key = format!("trees/{}.toml", tree_hash);
    storage.put_atomic(&tree_key, tree_toml.as_bytes())?;

    let head_manifest = HeadManifest {
        branch: branch.to_string(),
        updated_at: format_utc_rfc3339_now(),
        latest_tree: tree_hash.clone(),
        tree_sha256,
    };
    let head_toml = toml::to_string_pretty(&head_manifest)
        .map_err(|e| StraylightError::TransactionFailed(format!("TOML encode error: {}", e)))?;
    let head_key = format!("branches/{}/head.toml", branch);
    storage.put_atomic(&head_key, head_toml.as_bytes())?;

    if branch == "main" {
        let history_key = "branches/main/history";
        let existing = if storage.exists(history_key)? {
            let bytes = storage.read_bytes(history_key)?;
            String::from_utf8(bytes).unwrap_or_default()
        } else {
            String::new()
        };
        let mut history: Vec<&str> = existing
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != tree_hash)
            .collect();
        history.push(&tree_hash);
        let history_body = format!("{}\n", history.join("\n"));
        storage.put_atomic(history_key, history_body.as_bytes())?;
    }

    let sk = load_ed25519_signing_key(&state.config.signing_key_path)?;
    let tree_sig = sign_manifest_bytes(DOMAIN_TREE_V1, tree_toml.as_bytes(), &sk);
    storage.put_atomic(
        &format!("{}.sig", tree_key),
        format!("{}\n", tree_sig).as_bytes(),
    )?;
    let head_sig = sign_manifest_bytes(DOMAIN_HEAD_V1, head_toml.as_bytes(), &sk);
    storage.put_atomic(
        &format!("{}.sig", head_key),
        format!("{}\n", head_sig).as_bytes(),
    )?;

    Ok(tree_hash)
}

pub fn handle_uploads_init(
    state: &RegistryState,
    host_header: Option<&str>,
    body: &[u8],
    listen_addr: SocketAddr,
) -> Result<(u16, String), StraylightError> {
    let env: AttestationEnvelope = serde_json::from_slice(body)
        .map_err(|e| StraylightError::InvalidInput(format!("Invalid JSON body: {}", e)))?;
    let (att, _principal) = verify_attestation_bytes(
        env.attestation_toml.as_bytes(),
        &env.attestation_sig,
        state.verifier.allowed_signers_path(),
    )?;
    state.verifier.verify_pr_open(att.pr, &att.commit)?;

    let base_url = match &state.config.public_base_url {
        Some(u) => u.clone(),
        None => match host_header {
            Some(h) if is_valid_host_header(h) => format!("http://{}", h),
            Some(_) => {
                return Err(StraylightError::InvalidInput(
                    "Invalid Host header".to_string(),
                ));
            }
            None => format!("http://{}", listen_addr),
        },
    };
    let base_url = base_url.trim_end_matches('/').to_string();

    let mut uploads = Vec::new();
    let mut grants = state
        .grants
        .lock()
        .map_err(|_| StraylightError::TransactionFailed("Grants lock poisoned".to_string()))?;
    let now = now_epoch_secs();
    grants.retain(|_, g| g.expires_at > now);

    for (pkg_name, rec) in &att.packages {
        if rec.size == 0 || rec.size > MAX_UPLOAD_BLOB_BYTES {
            return Err(StraylightError::InvalidInput(format!(
                "Attested size {} for '{}' is out of bounds",
                rec.size, pkg_name
            )));
        }
        let obj_key = format!("objects/tgz/{}.tar.gz", rec.tarball_sha256);
        if state.storage.exists(&obj_key)? {
            continue;
        }
        if grants.len() >= MAX_ACTIVE_GRANTS {
            return Err(StraylightError::SyncInProgress(
                "Too many active upload grants; try again shortly".to_string(),
            ));
        }
        let token = random_hex_token()?;
        grants.insert(
            token.clone(),
            UploadGrant {
                sha256: rec.tarball_sha256.clone(),
                size: rec.size,
                expires_at: now + TOKEN_TTL_SECS,
            },
        );
        uploads.push(UploadSlot {
            pkg: pkg_name.clone(),
            sha256: rec.tarball_sha256.clone(),
            put_url: format!("{}/_incoming/{}.tar.gz", base_url, rec.tarball_sha256),
            token,
        });
    }

    let resp = serde_json::to_string(&UploadInitResponse { uploads })
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
    Ok((200, resp))
}

pub fn verify_put_grant(
    state: &RegistryState,
    sha256_name: &str,
    token: Option<&str>,
    content_len: Option<u64>,
) -> Result<(String, String, u64), StraylightError> {
    let sha256 = sha256_name.strip_suffix(".tar.gz").ok_or_else(|| {
        StraylightError::InvalidInput("Incoming upload path must end with .tar.gz".to_string())
    })?;
    let token =
        token.ok_or_else(|| StraylightError::Unauthorized("Missing X-Upload-Token".to_string()))?;

    let grant = {
        let grants = state
            .grants
            .lock()
            .map_err(|_| StraylightError::TransactionFailed("Grants lock poisoned".to_string()))?;
        grants.get(token).cloned()
    }
    .ok_or_else(|| StraylightError::Unauthorized("Invalid or expired upload token".to_string()))?;

    if grant.expires_at <= now_epoch_secs() || grant.sha256 != sha256 {
        return Err(StraylightError::Unauthorized(
            "Upload token mismatch or expired".to_string(),
        ));
    }

    let content_len = content_len
        .ok_or_else(|| StraylightError::InvalidInput("Missing Content-Length".to_string()))?;
    if content_len != grant.size {
        return Err(StraylightError::Integrity(format!(
            "Upload size mismatch: declared {}, expected {}",
            content_len, grant.size
        )));
    }

    Ok((token.to_string(), grant.sha256, grant.size))
}

pub fn store_put_incoming(
    state: &RegistryState,
    token: &str,
    sha256: &str,
    size: u64,
    reader: &mut dyn Read,
) -> Result<(u16, String), StraylightError> {
    let incoming_key = format!("incoming/{}.tar.gz", sha256);
    state
        .storage
        .put_from_reader(&incoming_key, reader, size, sha256)?;

    if let Ok(mut grants) = state.grants.lock() {
        grants.remove(token);
    }

    Ok((200, serde_json::json!({ "sha256": sha256 }).to_string()))
}

pub fn handle_put_incoming(
    state: &RegistryState,
    sha256_name: &str,
    token: Option<&str>,
    content_len: Option<u64>,
    reader: &mut dyn Read,
) -> Result<(u16, String), StraylightError> {
    let (tok, sha256, size) = verify_put_grant(state, sha256_name, token, content_len)?;
    store_put_incoming(state, &tok, &sha256, size, reader)
}

pub fn handle_uploads_commit(
    state: &RegistryState,
    body: &[u8],
) -> Result<(u16, String), StraylightError> {
    let env: AttestationEnvelope = serde_json::from_slice(body)
        .map_err(|e| StraylightError::InvalidInput(format!("Invalid JSON body: {}", e)))?;
    let (att, _) = verify_attestation_bytes(
        env.attestation_toml.as_bytes(),
        &env.attestation_sig,
        state.verifier.allowed_signers_path(),
    )?;
    state.verifier.verify_pr_open(att.pr, &att.commit)?;

    let committed = att.packages.len();
    state.storage.with_lock(&mut |storage| {
        // Verify all blobs and internal tarball metadata before promoting any (all-or-nothing)
        let mut to_promote: Vec<(String, String)> = Vec::new();
        for (pkg_name, rec) in &att.packages {
            let obj_key = format!("objects/tgz/{}.tar.gz", rec.tarball_sha256);
            let (pkg_meta, tb_prov) = if storage.exists(&obj_key)? {
                let sz = storage.size_bytes(&obj_key)?;
                if sz != rec.size {
                    return Err(StraylightError::Integrity(format!(
                        "Existing object {} size {} != attested {}",
                        obj_key, sz, rec.size
                    )));
                }
                let reader = storage.open_read(&obj_key)?;
                read_tarball_package_meta_and_provenance_from_reader(reader, &obj_key)
                    .map_err(|e| StraylightError::Integrity(e.message().to_string()))?
            } else {
                let inc_key = format!("incoming/{}.tar.gz", rec.tarball_sha256);
                if !storage.exists(&inc_key)? {
                    return Err(StraylightError::Integrity(format!(
                        "Missing uploaded blob for '{}' ({})",
                        pkg_name, inc_key
                    )));
                }
                let sz = storage.size_bytes(&inc_key)?;
                if sz != rec.size {
                    return Err(StraylightError::Integrity(format!(
                        "Incoming blob {} size {} != attested {}",
                        inc_key, sz, rec.size
                    )));
                }
                let reader = storage.open_read(&inc_key)?;
                let (actual_sha, pkg_meta, tb_prov) =
                    verify_and_read_tarball_from_reader(reader, &inc_key)?;
                if actual_sha != rec.tarball_sha256 {
                    return Err(StraylightError::Integrity(format!(
                        "Incoming blob {} SHA-256 {} != attested {}",
                        inc_key, actual_sha, rec.tarball_sha256
                    )));
                }
                to_promote.push((inc_key, obj_key));
                (pkg_meta, tb_prov)
            };

            let tb_ver = pkg_meta.version_string();
            let tb_name = pkg_meta.name.unwrap_or_default();
            if tb_name != *pkg_name || tb_ver != rec.version {
                return Err(StraylightError::Integrity(format!(
                    "Tarball metadata ({} v{}) mismatches attested package ({} v{})",
                    tb_name, tb_ver, pkg_name, rec.version
                )));
            }
            if let Some(prov) = tb_prov
                && prov.recipe_sha256 != rec.recipe_sha256
            {
                return Err(StraylightError::Integrity(format!(
                    "Tarball meta/build.toml recipe_sha256 ({}) mismatches attested ({}) for '{}'",
                    prov.recipe_sha256, rec.recipe_sha256, pkg_name
                )));
            }
        }

        for (inc_key, obj_key) in &to_promote {
            storage.put_if_absent_from_key(inc_key, obj_key)?;
            storage.delete(inc_key)?;
        }

        let att_key = format!("staging/pr-{}/attestation.toml", att.pr);
        let sig_key = format!("staging/pr-{}/attestation.toml.sig", att.pr);
        storage.put_atomic(&att_key, env.attestation_toml.as_bytes())?;
        storage.put_atomic(&sig_key, env.attestation_sig.as_bytes())?;
        Ok(())
    })?;

    Ok((
        200,
        serde_json::json!({ "pr": att.pr, "committed": committed }).to_string(),
    ))
}

pub fn handle_publish_pr(
    state: &RegistryState,
    pr: u64,
    body: &[u8],
) -> Result<(u16, String), StraylightError> {
    let env: AttestationEnvelope = serde_json::from_slice(body)
        .map_err(|e| StraylightError::InvalidInput(format!("Invalid JSON body: {}", e)))?;
    let (att, _) = verify_attestation_bytes(
        env.attestation_toml.as_bytes(),
        &env.attestation_sig,
        state.verifier.allowed_signers_path(),
    )?;
    if att.pr != pr {
        return Err(StraylightError::InvalidInput(format!(
            "URL pr-{} mismatches attestation pr {}",
            pr, att.pr
        )));
    }
    state.verifier.verify_pr_open(att.pr, &att.commit)?;

    let staged_att_raw = state
        .storage
        .read_bytes(&format!("staging/pr-{}/attestation.toml", pr))?;
    let staged_sig_raw = state
        .storage
        .read_bytes(&format!("staging/pr-{}/attestation.toml.sig", pr))?;
    let staged_sig = std::str::from_utf8(&staged_sig_raw)
        .map_err(|_| StraylightError::Integrity("Invalid UTF-8 staged sig".to_string()))?;
    let (staged_att, _) = verify_attestation_bytes(
        &staged_att_raw,
        staged_sig,
        state.verifier.allowed_signers_path(),
    )?;
    if staged_att.commit != att.commit {
        return Err(StraylightError::Integrity(format!(
            "Staged attestation commit '{}' != requested '{}'",
            staged_att.commit, att.commit
        )));
    }

    let branch = format!("pr-{}", pr);
    let mut tree_hash = String::new();
    state.storage.with_lock(&mut |storage| {
        tree_hash = publish_overlay_branch_locked(storage, state, &branch, &staged_att)?;
        Ok(())
    })?;
    Ok((
        200,
        serde_json::json!({ "branch": branch, "tree_hash": tree_hash }).to_string(),
    ))
}

pub fn handle_promote(
    state: &RegistryState,
    body: &[u8],
) -> Result<(u16, String), StraylightError> {
    let req: PromoteRequest = serde_json::from_slice(body)
        .map_err(|e| StraylightError::InvalidInput(format!("Invalid JSON body: {}", e)))?;
    let staged_att_raw = state
        .storage
        .read_bytes(&format!("staging/pr-{}/attestation.toml", req.pr))?;
    let staged_sig_raw = state
        .storage
        .read_bytes(&format!("staging/pr-{}/attestation.toml.sig", req.pr))?;
    let staged_sig = std::str::from_utf8(&staged_sig_raw)
        .map_err(|_| StraylightError::Integrity("Invalid UTF-8 staged sig".to_string()))?;
    let (att, _) = verify_attestation_bytes(
        &staged_att_raw,
        staged_sig,
        state.verifier.allowed_signers_path(),
    )?;
    if att.pr != req.pr {
        return Err(StraylightError::Integrity(format!(
            "Staged attestation PR {} != requested {}",
            att.pr, req.pr
        )));
    }

    state
        .verifier
        .verify_pr_promoted(req.pr, &req.head_sha, &att)?;

    let mut new_main_hash = String::new();
    state.storage.with_lock(&mut |storage| {
        let main_head: HeadManifest = read_toml_from_storage(storage, "branches/main/head.toml")?;
        let main_tree: RepoTreeManifest =
            read_toml_from_storage(storage, &format!("trees/{}.toml", main_head.latest_tree))?;

        // Verify all dependencies match either another package in the PR batch OR current main tree
        for (pkg_name, rec) in &att.packages {
            for (dep_name, dep_sha) in &rec.deps {
                if let Some(in_pr) = att.packages.get(dep_name) {
                    if &in_pr.tarball_sha256 != dep_sha {
                        return Err(StraylightError::Integrity(format!(
                            "Dependency '{}' for '{}' mismatches PR batch ({} != {})",
                            dep_name, pkg_name, dep_sha, in_pr.tarball_sha256
                        )));
                    }
                } else if let Some(in_main) = main_tree.packages.get(dep_name) {
                    if &in_main.sha256 != dep_sha {
                        return Err(StraylightError::Integrity(format!(
                            "Dependency '{}' for '{}' drifted on main ({} != {}); rebuild required",
                            dep_name, pkg_name, dep_sha, in_main.sha256
                        )));
                    }
                } else {
                    return Err(StraylightError::Integrity(format!(
                        "Dependency '{}' for '{}' missing from both PR batch and main tree",
                        dep_name, pkg_name
                    )));
                }
            }
        }

        new_main_hash = publish_overlay_branch_locked(storage, state, "main", &att)?;
        let _ = storage.delete_prefix(&format!("branches/pr-{}", req.pr));
        let _ = storage.delete_prefix(&format!("staging/pr-{}", req.pr));
        Ok(())
    })?;

    Ok((
        200,
        serde_json::json!({ "branch": "main", "tree_hash": new_main_hash }).to_string(),
    ))
}

pub fn handle_delete_pr_branch(
    state: &RegistryState,
    pr: u64,
) -> Result<(u16, String), StraylightError> {
    let b_del = state
        .storage
        .delete_prefix(&format!("branches/pr-{}", pr))?;
    let s_del = state.storage.delete_prefix(&format!("staging/pr-{}", pr))?;
    Ok((
        200,
        serde_json::json!({ "deleted_branch_files": b_del, "deleted_staging_files": s_del })
            .to_string(),
    ))
}

pub fn handle_gc(state: &RegistryState, body: &[u8]) -> Result<(u16, String), StraylightError> {
    let req: GcRequest = if body.is_empty() {
        GcRequest::default()
    } else {
        serde_json::from_slice(body)
            .map_err(|e| StraylightError::InvalidInput(format!("Invalid GC JSON: {}", e)))?
    };
    let keep_main_trees = req.keep_main_trees.unwrap_or(20);
    let grace_secs = req.grace_secs.unwrap_or(86_400);
    let now = now_epoch_secs();

    let mut deleted_objects = 0usize;
    let mut deleted_incoming = 0usize;
    let mut deleted_trees = 0usize;

    state.storage.with_lock(&mut |storage| {
        let mut live_trees: BTreeSet<String> = BTreeSet::new();
        for key in storage.list_prefix("branches")? {
            if key.ends_with("/head.toml")
                && let Ok(head) = read_toml_from_storage::<HeadManifest>(storage, &key)
            {
                live_trees.insert(head.latest_tree);
            }
        }

        let mut all_tree_keys: Vec<(u64, String)> = Vec::new();
        for key in storage.list_prefix("trees")? {
            if key.ends_with(".toml") {
                let mtime = storage.mtime_secs(&key).unwrap_or(0);
                all_tree_keys.push((mtime, key));
            }
        }
        all_tree_keys.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        if storage.exists("branches/main/history")? {
            let raw = storage.read_bytes("branches/main/history")?;
            if let Ok(txt) = std::str::from_utf8(&raw) {
                for tree_hash in txt
                    .lines()
                    .rev()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .take(keep_main_trees)
                {
                    live_trees.insert(tree_hash.to_string());
                }
            }
        } else {
            for (_, key) in all_tree_keys.iter().take(keep_main_trees) {
                if let Some(stem) = key
                    .strip_prefix("trees/")
                    .and_then(|s| s.strip_suffix(".toml"))
                {
                    live_trees.insert(stem.to_string());
                }
            }
        }

        let mut live_objects: BTreeSet<String> = BTreeSet::new();
        for tree_hash in &live_trees {
            let tree_key = format!("trees/{}.toml", tree_hash);
            if storage.exists(&tree_key)?
                && let Ok(manifest) = read_toml_from_storage::<RepoTreeManifest>(storage, &tree_key)
            {
                for pkg in manifest.packages.values() {
                    if let Some(tb) = &pkg.tarball {
                        live_objects.insert(tb.clone());
                    }
                }
            }
        }
        for key in storage.list_prefix("staging")? {
            if key.ends_with("/attestation.toml")
                && let Ok(att) = read_toml_from_storage::<PrAttestation>(storage, &key)
            {
                for rec in att.packages.values() {
                    live_objects.insert(format!("objects/tgz/{}.tar.gz", rec.tarball_sha256));
                }
            }
        }

        for key in storage.list_prefix("objects/tgz")? {
            if !live_objects.contains(&key) {
                let mtime = storage.mtime_secs(&key).unwrap_or(now);
                if now.saturating_sub(mtime) >= grace_secs {
                    storage.delete(&key)?;
                    deleted_objects += 1;
                }
            }
        }

        for key in storage.list_prefix("incoming")? {
            let mtime = storage.mtime_secs(&key).unwrap_or(now);
            if now.saturating_sub(mtime) >= grace_secs {
                storage.delete(&key)?;
                deleted_incoming += 1;
            }
        }

        for (_, key) in &all_tree_keys {
            if let Some(stem) = key
                .strip_prefix("trees/")
                .and_then(|s| s.strip_suffix(".toml"))
                && !live_trees.contains(stem)
            {
                let mtime = storage.mtime_secs(key).unwrap_or(now);
                if now.saturating_sub(mtime) >= grace_secs {
                    storage.delete(key)?;
                    let _ = storage.delete(&format!("{}.sig", key));
                    deleted_trees += 1;
                }
            }
        }
        Ok(())
    })?;

    let resp = serde_json::to_string(&GcResponse {
        deleted_objects,
        deleted_incoming,
        deleted_trees,
    })
    .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
    Ok((200, resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repository::attestation::{ATTESTATION_SCHEMA_V1, sign_attestation_bytes};
    use crate::repository::model::AttestedPackage;
    use crate::repository::publish::compute_recipe_sha256;
    use crate::repository::registry::pr_verifier::LocalGitPrVerifier;
    use crate::repository::registry::storage::{LocalDirStorage, validate_rel_key};
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Stdio};

    fn git(repo: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn make_state(root: &Path, allowed_signers: PathBuf, packages_dir: PathBuf) -> RegistryState {
        let storage = Arc::new(LocalDirStorage::new(root.join("repo")).unwrap());
        let verifier = Arc::new(LocalGitPrVerifier {
            packages_repo: packages_dir.clone(),
            authorized_builders: allowed_signers,
        });
        RegistryState::new(
            storage,
            verifier,
            RegistryConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                packages_dir,
                profiles_path: root.join("profiles.toml"),
                signing_key_path: root.join("signing.key"),
                static_read: true,
                admin_token: None,
                public_base_url: None,
            },
        )
    }

    #[test]
    fn test_validate_rel_key_rejects_traversal_and_bad_chars() {
        assert!(validate_rel_key("objects/tgz/abc.tar.gz").is_ok());
        assert!(validate_rel_key("branches/main/head.toml").is_ok());

        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "objects/../secret",
            "objects\\tgz\\a.tar.gz",
            "objects/a\0b",
            "objects/./a",
            "objects//a",
        ] {
            assert!(
                matches!(validate_rel_key(bad), Err(StraylightError::InvalidInput(_))),
                "expected rejection for {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_verify_put_grant_rejects_expired_mismatched_and_bad_length() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_state(
            tmp.path(),
            tmp.path().join("allowed_signers"),
            tmp.path().join("packages"),
        );
        let now = now_epoch_secs();
        {
            let mut grants = state.grants.lock().unwrap();
            grants.insert(
                "expired".to_string(),
                UploadGrant {
                    sha256: "aaa".to_string(),
                    size: 10,
                    expires_at: now.saturating_sub(1),
                },
            );
            grants.insert(
                "valid".to_string(),
                UploadGrant {
                    sha256: "bbb".to_string(),
                    size: 42,
                    expires_at: now + 300,
                },
            );
        }

        assert!(matches!(
            verify_put_grant(&state, "bbb.tar.gz", None, Some(42)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "bbb.tar.gz", Some("unknown"), Some(42)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "aaa.tar.gz", Some("expired"), Some(10)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "ccc.tar.gz", Some("valid"), Some(42)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "bbb.bin", Some("valid"), Some(42)),
            Err(StraylightError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "bbb.tar.gz", Some("valid"), None),
            Err(StraylightError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_put_grant(&state, "bbb.tar.gz", Some("valid"), Some(99)),
            Err(StraylightError::Integrity(_))
        ));

        let (tok, sha, sz) =
            verify_put_grant(&state, "bbb.tar.gz", Some("valid"), Some(42)).unwrap();
        assert_eq!(tok, "valid");
        assert_eq!(sha, "bbb");
        assert_eq!(sz, 42);
    }

    #[test]
    fn test_handle_uploads_init_enforces_max_active_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pkgs_repo = root.join("packages");
        fs::create_dir_all(pkgs_repo.join("zlib")).unwrap();
        fs::write(
            pkgs_repo.join("zlib/package.manifest"),
            "[package]\nname = \"zlib\"\nversion = \"1.3.1\"\ngroup = \"base\"\ndependencies = []\n",
        )
        .unwrap();
        fs::write(
            pkgs_repo.join("zlib/package.justfile"),
            "build:\n    true\n",
        )
        .unwrap();
        git(&pkgs_repo, &["init", "-b", "main"]);
        git(&pkgs_repo, &["config", "user.name", "Test"]);
        git(&pkgs_repo, &["config", "user.email", "test@freeside.os"]);
        git(&pkgs_repo, &["add", "."]);
        git(&pkgs_repo, &["commit", "--no-gpg-sign", "-m", "init"]);
        let head_sha = String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(&pkgs_repo)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        let ssh_key = root.join("id_ed25519");
        assert!(
            Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", "", "-f"])
                .arg(&ssh_key)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        );
        let ssh_pub = fs::read_to_string(root.join("id_ed25519.pub")).unwrap();
        let allowed_signers = root.join("allowed_signers");
        fs::write(
            &allowed_signers,
            format!("dev@freeside.os {}\n", ssh_pub.trim()),
        )
        .unwrap();

        let state = make_state(root, allowed_signers, pkgs_repo.clone());
        let now = now_epoch_secs();
        {
            let mut grants = state.grants.lock().unwrap();
            for i in 0..MAX_ACTIVE_GRANTS {
                grants.insert(
                    format!("tok-{}", i),
                    UploadGrant {
                        sha256: format!("{:064x}", i),
                        size: 100,
                        expires_at: now + 300,
                    },
                );
            }
        }

        let mut pkgs = BTreeMap::new();
        pkgs.insert(
            "zlib".to_string(),
            AttestedPackage {
                version: "1.3.1".to_string(),
                recipe_sha256: compute_recipe_sha256(&pkgs_repo.join("zlib")).unwrap(),
                tarball_sha256: "f".repeat(64),
                size: 123,
                deps: BTreeMap::new(),
            },
        );
        let att = PrAttestation {
            schema: ATTESTATION_SCHEMA_V1.to_string(),
            pr: 42,
            commit: head_sha,
            base_tree: "deadbeef".to_string(),
            packages: pkgs,
        };
        let att_toml = toml::to_string_pretty(&att).unwrap();
        let att_sig = sign_attestation_bytes(att_toml.as_bytes(), &ssh_key).unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "attestation_toml": att_toml,
            "attestation_sig": att_sig,
        }))
        .unwrap();

        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let err = handle_uploads_init(&state, Some("127.0.0.1:8080"), &body, addr).unwrap_err();
        assert!(matches!(err, StraylightError::SyncInProgress(_)));
    }

    #[test]
    fn test_local_git_pr_verifier_reads_committed_head_ignoring_dirty_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs_repo = tmp.path().join("packages");
        let pkg_dir = pkgs_repo.join("zlib");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("package.manifest"),
            "[package]\nname = \"zlib\"\nversion = \"1.3.1\"\ngroup = \"base\"\ndependencies = []\n",
        )
        .unwrap();
        fs::write(pkg_dir.join("package.justfile"), "build:\n    true\n").unwrap();
        git(&pkgs_repo, &["init", "-b", "main"]);
        git(&pkgs_repo, &["config", "user.name", "Test"]);
        git(&pkgs_repo, &["config", "user.email", "test@freeside.os"]);
        git(&pkgs_repo, &["add", "."]);
        git(&pkgs_repo, &["commit", "--no-gpg-sign", "-m", "init"]);
        let head_sha = String::from_utf8(
            Command::new("git")
                .arg("-C")
                .arg(&pkgs_repo)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();

        let committed_recipe_sha = compute_recipe_sha256(&pkg_dir).unwrap();
        // Dirty uncommitted modification in working tree must NOT affect verification of head_sha
        fs::write(pkg_dir.join("package.justfile"), "build:\n    false\n").unwrap();
        fs::write(pkg_dir.join("untracked.patch"), "dirty\n").unwrap();

        let mut pkgs = BTreeMap::new();
        pkgs.insert(
            "zlib".to_string(),
            AttestedPackage {
                version: "1.3.1".to_string(),
                recipe_sha256: committed_recipe_sha,
                tarball_sha256: "a".repeat(64),
                size: 10,
                deps: BTreeMap::new(),
            },
        );
        let att = PrAttestation {
            schema: ATTESTATION_SCHEMA_V1.to_string(),
            pr: 7,
            commit: head_sha.clone(),
            base_tree: "deadbeef".to_string(),
            packages: pkgs,
        };

        let verifier = LocalGitPrVerifier {
            packages_repo: pkgs_repo,
            authorized_builders: tmp.path().join("allowed_signers"),
        };
        assert!(verifier.verify_pr_promoted(7, &head_sha, &att).is_ok());
    }

    #[test]
    fn test_handle_gc_retains_keep_main_trees_and_prunes_unreferenced() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_state(
            tmp.path(),
            tmp.path().join("allowed_signers"),
            tmp.path().join("packages"),
        );
        let s = state.storage.as_ref();

        for (hash, sha) in [
            ("tree1", "111"),
            ("tree2", "222"),
            ("tree3", "333"),
            ("prtree", "444"),
        ] {
            let tree = RepoTreeManifest {
                tree: hash.to_string(),
                profiles: BTreeMap::new(),
                packages: BTreeMap::from([(
                    "zlib".to_string(),
                    RepoPackage {
                        version: "1.0".to_string(),
                        tarball: Some(format!("objects/tgz/{}.tar.gz", sha)),
                        sha256: sha.to_string(),
                        ..Default::default()
                    },
                )]),
            };
            let body = toml::to_string_pretty(&tree).unwrap();
            s.put_atomic(&format!("trees/{}.toml", hash), body.as_bytes())
                .unwrap();
            s.put_atomic(&format!("trees/{}.toml.sig", hash), b"sig\n")
                .unwrap();
            s.put_atomic(&format!("objects/tgz/{}.tar.gz", sha), b"blob")
                .unwrap();
        }
        s.put_atomic("objects/tgz/orphan.tar.gz", b"orphan")
            .unwrap();
        s.put_atomic("incoming/stale.tar.gz", b"stale").unwrap();
        s.put_atomic("branches/main/history", b"tree1\ntree2\ntree3\n")
            .unwrap();
        let main_head = HeadManifest {
            branch: "main".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
            latest_tree: "tree3".to_string(),
            tree_sha256: "abc".to_string(),
        };
        s.put_atomic(
            "branches/main/head.toml",
            toml::to_string_pretty(&main_head).unwrap().as_bytes(),
        )
        .unwrap();

        let (code, resp_str) =
            handle_gc(&state, br#"{"keep_main_trees": 2, "grace_secs": 0}"#).unwrap();
        assert_eq!(code, 200);
        let resp: serde_json::Value = serde_json::from_str(&resp_str).unwrap();
        assert_eq!(resp["deleted_trees"], 2); // tree1, prtree
        assert_eq!(resp["deleted_incoming"], 1); // stale.tar.gz
        assert_eq!(resp["deleted_objects"], 3); // 111, 444, orphan

        assert!(!s.exists("trees/tree1.toml").unwrap());
        assert!(!s.exists("trees/prtree.toml").unwrap());
        assert!(s.exists("trees/tree2.toml").unwrap());
        assert!(s.exists("trees/tree3.toml").unwrap());
        assert!(s.exists("objects/tgz/222.tar.gz").unwrap());
        assert!(s.exists("objects/tgz/333.tar.gz").unwrap());
        assert!(!s.exists("objects/tgz/111.tar.gz").unwrap());
        assert!(!s.exists("objects/tgz/444.tar.gz").unwrap());
        assert!(!s.exists("objects/tgz/orphan.tar.gz").unwrap());
        assert!(!s.exists("incoming/stale.tar.gz").unwrap());
    }
}
