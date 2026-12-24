use crate::attestation::verify_attestation_bytes;
use crate::error::StraylightError;
use crate::install::{compute_sha256_of_file, create_unique_temp_file};
use crate::repo_publish::{
    GenerateRepoOptions, compute_recipe_sha256, generate_repo, read_tarball_manifest_and_provenance,
};
use crate::schema::{HeadManifest, PrAttestation, RepoTreeManifest, load_toml};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_ACTIVE_HTTP_WORKERS: usize = 32;
const MAX_ACTIVE_GRANTS: usize = 1024;
const MAX_UPLOAD_BLOB_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const TOKEN_TTL_SECS: u64 = 900;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_rel_key(key: &str) -> Result<(), StraylightError> {
    if key.is_empty()
        || key.starts_with('/')
        || key.contains('\\')
        || key.contains('\0')
        || key
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(StraylightError::InvalidInput(format!(
            "Invalid storage key '{}'",
            key
        )));
    }
    Ok(())
}

fn random_hex_token() -> Result<String, StraylightError> {
    let mut bytes = [0u8; 24];
    let mut f = File::open("/dev/urandom").map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed reading /dev/urandom: {}", e))
    })?;
    f.read_exact(&mut bytes).map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed reading random bytes: {}", e))
    })?;
    Ok(bytes.iter().map(|b| format!("{:02x}", b)).collect())
}

// NOTE(FLIP-0003): root_dir() and file_path_for_read() are LocalDir-specific. When adding the
// GCS backend, add an in-memory overlay entry point in repo_publish.rs taking
// (RepoTreeManifest, BTreeMap<String, RepoPackage>) so GCS never re-downloads tarballs to
// compute trees/<hash>.toml.
pub trait StorageBackend: Send + Sync {
    fn root_dir(&self) -> Option<&Path>;
    fn exists(&self, key: &str) -> Result<bool, StraylightError>;
    fn read_bytes(&self, key: &str) -> Result<Vec<u8>, StraylightError>;
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), StraylightError>;
    fn put_if_absent_from_key(&self, src_key: &str, dst_key: &str) -> Result<(), StraylightError>;
    fn delete(&self, key: &str) -> Result<(), StraylightError>;
    fn delete_prefix(&self, prefix: &str) -> Result<usize, StraylightError>;
    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StraylightError>;
    fn mtime_secs(&self, key: &str) -> Result<u64, StraylightError>;
    fn file_path_for_read(&self, key: &str) -> Result<PathBuf, StraylightError>;
    fn with_lock(
        &self,
        f: &mut dyn FnMut(&dyn StorageBackend) -> Result<(), StraylightError>,
    ) -> Result<(), StraylightError>;
}

pub struct LocalDirStorage {
    root: PathBuf,
    in_proc_lock: Mutex<()>,
}

impl LocalDirStorage {
    pub fn new(root: PathBuf) -> Result<Self, StraylightError> {
        fs::create_dir_all(&root).map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed creating storage dir {}: {}",
                root.display(),
                e
            ))
        })?;
        Ok(Self {
            root,
            in_proc_lock: Mutex::new(()),
        })
    }

    fn resolve_key(&self, key: &str) -> Result<PathBuf, StraylightError> {
        validate_rel_key(key)?;
        Ok(self.root.join(key))
    }

    fn collect_keys_recursive(
        base: &Path,
        cur: &Path,
        out: &mut Vec<String>,
    ) -> Result<(), StraylightError> {
        if !cur.is_dir() {
            return Ok(());
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                Self::collect_keys_recursive(base, &p, out)?;
            } else if p.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                out.push(rel.to_string_lossy().to_string());
            }
        }
        Ok(())
    }
}

impl StorageBackend for LocalDirStorage {
    fn root_dir(&self) -> Option<&Path> {
        Some(&self.root)
    }

    fn exists(&self, key: &str) -> Result<bool, StraylightError> {
        Ok(self.resolve_key(key)?.is_file())
    }

    fn read_bytes(&self, key: &str) -> Result<Vec<u8>, StraylightError> {
        let path = self.resolve_key(key)?;
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StraylightError::InvalidInput(format!("Object '{}' not found", key))
            } else {
                StraylightError::TransactionFailed(format!("Failed reading {}: {}", key, e))
            }
        })
    }

    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), StraylightError> {
        let dest = self.resolve_key(key)?;
        let (tmp, mut f) =
            create_unique_temp_file(&dest).map_err(StraylightError::TransactionFailed)?;
        let write_res = f
            .write_all(data)
            .and_then(|_| f.flush())
            .and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(format!(
                "Failed writing {}: {}",
                key, e
            )));
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StraylightError::TransactionFailed(format!("Failed committing {}: {}", key, e))
        })
    }

    fn put_if_absent_from_key(&self, src_key: &str, dst_key: &str) -> Result<(), StraylightError> {
        let src = self.resolve_key(src_key)?;
        let dst = self.resolve_key(dst_key)?;
        if dst.is_file() {
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        }
        if fs::hard_link(&src, &dst).is_ok() {
            return Ok(());
        }
        let (tmp, mut out) =
            create_unique_temp_file(&dst).map_err(StraylightError::TransactionFailed)?;
        let mut inp =
            File::open(&src).map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        let res = std::io::copy(&mut inp, &mut out)
            .and_then(|_| out.flush())
            .and_then(|_| out.sync_all());
        drop(out);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(e.to_string()));
        }
        if dst.is_file() {
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        fs::rename(&tmp, &dst).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            StraylightError::TransactionFailed(e.to_string())
        })
    }

    fn delete(&self, key: &str) -> Result<(), StraylightError> {
        let path = self.resolve_key(key)?;
        if path.exists() {
            fs::remove_file(&path)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        }
        Ok(())
    }

    fn delete_prefix(&self, prefix: &str) -> Result<usize, StraylightError> {
        let trimmed = prefix.trim_end_matches('/');
        validate_rel_key(trimmed)?;
        let dir = self.root.join(trimmed);
        if !dir.exists() {
            return Ok(0);
        }
        let mut count = 0usize;
        let mut keys = Vec::new();
        Self::collect_keys_recursive(&self.root, &dir, &mut keys)?;
        count += keys.len();
        fs::remove_dir_all(&dir).map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        Ok(count)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StraylightError> {
        let trimmed = prefix.trim_end_matches('/');
        validate_rel_key(trimmed)?;
        let dir = self.root.join(trimmed);
        let mut out = Vec::new();
        Self::collect_keys_recursive(&self.root, &dir, &mut out)?;
        Ok(out)
    }

    fn mtime_secs(&self, key: &str) -> Result<u64, StraylightError> {
        let path = self.resolve_key(key)?;
        let m = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        Ok(m.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs())
    }

    fn file_path_for_read(&self, key: &str) -> Result<PathBuf, StraylightError> {
        self.resolve_key(key)
    }

    fn with_lock(
        &self,
        f: &mut dyn FnMut(&dyn StorageBackend) -> Result<(), StraylightError>,
    ) -> Result<(), StraylightError> {
        let _guard = self
            .in_proc_lock
            .lock()
            .map_err(|_| StraylightError::TransactionFailed("Storage lock poisoned".to_string()))?;
        let lock_path = self.root.join(".registry.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        file.lock()
            .map_err(|e| StraylightError::TransactionFailed(format!("flock failed: {}", e)))?;
        f(self)
    }
}

pub trait PrVerifier: Send + Sync {
    fn allowed_signers_path(&self) -> &Path;
    fn verify_pr_open(&self, pr: u64, commit: &str) -> Result<(), StraylightError>;
    fn verify_pr_promoted(
        &self,
        pr: u64,
        head_sha: &str,
        attestation: &PrAttestation,
    ) -> Result<(), StraylightError>;
}

pub struct LocalGitPrVerifier {
    pub packages_repo: PathBuf,
    pub authorized_builders: PathBuf,
}

impl LocalGitPrVerifier {
    fn verify_commit_exists(&self, commit: &str) -> Result<(), StraylightError> {
        let spec = format!("{}^{{commit}}", commit);
        let status = Command::new("git")
            .arg("-C")
            .arg(&self.packages_repo)
            .args(["cat-file", "-e", &spec])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                StraylightError::TransactionFailed(format!("Failed running git cat-file: {}", e))
            })?;
        if !status.success() {
            return Err(StraylightError::InvalidInput(format!(
                "Commit '{}' not found in {}",
                commit,
                self.packages_repo.display()
            )));
        }
        Ok(())
    }
}

impl PrVerifier for LocalGitPrVerifier {
    fn allowed_signers_path(&self) -> &Path {
        &self.authorized_builders
    }

    fn verify_pr_open(&self, pr: u64, commit: &str) -> Result<(), StraylightError> {
        if pr == 0 {
            return Err(StraylightError::InvalidInput("PR must be > 0".to_string()));
        }
        self.verify_commit_exists(commit)
    }

    fn verify_pr_promoted(
        &self,
        _pr: u64,
        head_sha: &str,
        attestation: &PrAttestation,
    ) -> Result<(), StraylightError> {
        if attestation.commit != head_sha {
            return Err(StraylightError::Integrity(format!(
                "Attestation commit '{}' != promoted head_sha '{}'",
                attestation.commit, head_sha
            )));
        }
        self.verify_commit_exists(head_sha)?;
        for (pkg, rec) in &attestation.packages {
            let pkg_dir = self.packages_repo.join(pkg);
            let actual = compute_recipe_sha256(&pkg_dir)?;
            if actual != rec.recipe_sha256 {
                return Err(StraylightError::Integrity(format!(
                    "Recipe mismatch for '{}' on main: attested {}, actual {}",
                    pkg, rec.recipe_sha256, actual
                )));
            }
        }
        Ok(())
    }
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
struct UploadGrant {
    sha256: String,
    size: u64,
    expires_at: u64,
}

pub struct RegistryState {
    pub storage: Arc<dyn StorageBackend>,
    pub verifier: Arc<dyn PrVerifier>,
    pub config: RegistryConfig,
    grants: Mutex<HashMap<String, UploadGrant>>,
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

#[derive(Debug)]
struct HttpRequestHead {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
}

fn send_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

fn send_json_error(stream: &mut TcpStream, status: u16, reason: &str, msg: &str) {
    let payload = serde_json::json!({ "error": msg }).to_string();
    send_http_response(
        stream,
        status,
        reason,
        "application/json",
        payload.as_bytes(),
    );
}

fn map_err_status(err: &StraylightError) -> (u16, &'static str) {
    match err {
        StraylightError::InvalidInput(_) => (400, "Bad Request"),
        StraylightError::Unauthorized(_) => (403, "Forbidden"),
        StraylightError::Integrity(_) => (409, "Conflict"),
        StraylightError::SyncInProgress(_) => (409, "Conflict"),
        StraylightError::Network(_) => (502, "Bad Gateway"),
        StraylightError::TransactionFailed(_) | StraylightError::IncompatibleProtocol(_) => {
            (500, "Internal Server Error")
        }
    }
}

fn read_line_capped<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("Failed reading HTTP header: {}", e))?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(format!("HTTP header line exceeded {} bytes", max_bytes));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(format!("HTTP header line exceeded {} bytes", max_bytes));
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| "Invalid UTF-8 in HTTP header".to_string())
}

fn read_http_head<R: BufRead>(reader: &mut R) -> Result<HttpRequestHead, String> {
    let request_line = read_line_capped(reader, MAX_HTTP_LINE_BYTES)?;
    if request_line.is_empty() {
        return Err("Empty HTTP request".to_string());
    }
    let mut total_bytes = request_line.len();
    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "Missing HTTP method".to_string())?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| "Missing HTTP target".to_string())?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_target.to_string(), None),
    };

    let mut headers = HashMap::new();
    for _ in 0..128 {
        let line = read_line_capped(reader, MAX_HTTP_LINE_BYTES)?;
        if line.is_empty() {
            break;
        }
        total_bytes += line.len();
        if total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(format!(
                "HTTP headers exceeded {} bytes",
                MAX_HTTP_HEADER_BYTES
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Ok(HttpRequestHead {
                method,
                path,
                query,
                headers,
            });
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Err("Too many or unterminated HTTP headers".to_string())
}

fn read_exact_body<R: Read>(reader: &mut R, content_length: usize) -> Result<Vec<u8>, String> {
    if content_length > MAX_JSON_BODY_BYTES {
        return Err(format!("Body exceeds {} bytes", MAX_JSON_BODY_BYTES));
    }
    let mut buf = vec![0u8; content_length];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("Failed reading body: {}", e))?;
    Ok(buf)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authorize_admin(
    state: &RegistryState,
    head: &HttpRequestHead,
    peer_addr: SocketAddr,
) -> Result<(), StraylightError> {
    if let Some(expected) = &state.config.admin_token {
        let auth = head
            .headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        if auth.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())) {
            return Ok(());
        }
        return Err(StraylightError::Unauthorized(
            "Missing or invalid admin bearer token".to_string(),
        ));
    }
    if peer_addr.ip().is_loopback() {
        return Ok(());
    }
    Err(StraylightError::Unauthorized(
        "Admin endpoints require loopback peer or --admin-token".to_string(),
    ))
}

fn is_valid_host_header(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-'))
}

fn publish_overlay_branch_locked(
    state: &RegistryState,
    branch: &str,
    att: &PrAttestation,
) -> Result<String, StraylightError> {
    let root = state.storage.root_dir().ok_or_else(|| {
        StraylightError::TransactionFailed("Storage backend has no local root".to_string())
    })?;

    let main_head_bytes = state.storage.read_bytes("branches/main/head.toml")?;
    let main_head: HeadManifest = toml::from_str(
        std::str::from_utf8(&main_head_bytes)
            .map_err(|e| StraylightError::Integrity(e.to_string()))?,
    )
    .map_err(|e| StraylightError::Integrity(format!("Invalid main head.toml: {}", e)))?;

    let base_tree_rel = format!("trees/{}.toml", main_head.latest_tree);
    let base_tree_path = state.storage.file_path_for_read(&base_tree_rel)?;

    let mut add_tarballs = Vec::with_capacity(att.packages.len());
    for pkg in att.packages.values() {
        let obj_rel = format!("objects/tgz/{}.tar.gz", pkg.tarball_sha256);
        add_tarballs.push(state.storage.file_path_for_read(&obj_rel)?);
    }

    let res = generate_repo(&GenerateRepoOptions {
        packages_dir: state.config.packages_dir.clone(),
        tarballs_dir: None,
        profiles_path: state.config.profiles_path.clone(),
        output_dir: root.to_path_buf(),
        branch: branch.to_string(),
        copy_artifacts: true,
        signing_key: Some(state.config.signing_key_path.clone()),
        base_tree: Some(base_tree_path),
        add_tarballs,
    })?;
    Ok(res.tree_hash)
}

fn handle_uploads_init(
    state: &RegistryState,
    head: &HttpRequestHead,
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
        None => match head.headers.get("host").map(String::as_str) {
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
    let now = now_secs();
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

fn handle_put_incoming<R: BufRead>(
    state: &RegistryState,
    head: &HttpRequestHead,
    reader: &mut R,
    stream: &mut TcpStream,
    sha256_name: &str,
) -> Result<(u16, String), StraylightError> {
    let sha256 = sha256_name.strip_suffix(".tar.gz").ok_or_else(|| {
        StraylightError::InvalidInput("Incoming upload path must end with .tar.gz".to_string())
    })?;
    let token = head
        .headers
        .get("x-upload-token")
        .cloned()
        .or_else(|| {
            head.query.as_deref().and_then(|q| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix("token=").map(str::to_string))
            })
        })
        .ok_or_else(|| StraylightError::Unauthorized("Missing X-Upload-Token".to_string()))?;

    let grant = {
        let grants = state
            .grants
            .lock()
            .map_err(|_| StraylightError::TransactionFailed("Grants lock poisoned".to_string()))?;
        grants.get(&token).cloned()
    }
    .ok_or_else(|| StraylightError::Unauthorized("Invalid or expired upload token".to_string()))?;

    if grant.expires_at <= now_secs() || grant.sha256 != sha256 {
        return Err(StraylightError::Unauthorized(
            "Upload token mismatch or expired".to_string(),
        ));
    }

    let content_len: u64 = head
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| StraylightError::InvalidInput("Missing Content-Length".to_string()))?;
    if content_len != grant.size {
        return Err(StraylightError::Integrity(format!(
            "Upload size mismatch: declared {}, expected {}",
            content_len, grant.size
        )));
    }

    if head
        .headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    let incoming_key = format!("incoming/{}.tar.gz", sha256);
    let dest = state.storage.file_path_for_read(&incoming_key)?;
    let (tmp, mut out) =
        create_unique_temp_file(&dest).map_err(StraylightError::TransactionFailed)?;

    let mut remaining = content_len;
    let mut buf = [0u8; 65536];
    let mut hasher = Sha256::new();
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        if let Err(e) = reader.read_exact(&mut buf[..to_read]) {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::Network(format!(
                "Failed reading upload stream: {}",
                e
            )));
        }
        hasher.update(&buf[..to_read]);
        if let Err(e) = out.write_all(&buf[..to_read]) {
            let _ = fs::remove_file(&tmp);
            return Err(StraylightError::TransactionFailed(e.to_string()));
        }
        remaining -= to_read as u64;
    }
    if let Err(e) = out.flush().and_then(|_| out.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(StraylightError::TransactionFailed(e.to_string()));
    }
    drop(out);

    let actual_sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    if actual_sha != grant.sha256 {
        let _ = fs::remove_file(&tmp);
        return Err(StraylightError::Integrity(format!(
            "Uploaded tarball SHA-256 mismatch: expected {}, got {}",
            grant.sha256, actual_sha
        )));
    }
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        StraylightError::TransactionFailed(e.to_string())
    })?;

    if let Ok(mut grants) = state.grants.lock() {
        grants.remove(&token);
    }

    Ok((200, serde_json::json!({ "sha256": actual_sha }).to_string()))
}

fn handle_uploads_commit(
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

    // Verify all blobs and internal tarball metadata before promoting any (all-or-nothing)
    let mut to_promote: Vec<(String, String)> = Vec::new();
    for (pkg_name, rec) in &att.packages {
        let obj_key = format!("objects/tgz/{}.tar.gz", rec.tarball_sha256);
        let blob_path = if state.storage.exists(&obj_key)? {
            let obj_path = state.storage.file_path_for_read(&obj_key)?;
            let sz = fs::metadata(&obj_path)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
                .len();
            if sz != rec.size {
                return Err(StraylightError::Integrity(format!(
                    "Existing object {} size {} != attested {}",
                    obj_key, sz, rec.size
                )));
            }
            obj_path
        } else {
            let inc_key = format!("incoming/{}.tar.gz", rec.tarball_sha256);
            if !state.storage.exists(&inc_key)? {
                return Err(StraylightError::Integrity(format!(
                    "Missing uploaded blob for '{}' ({})",
                    pkg_name, inc_key
                )));
            }
            let inc_path = state.storage.file_path_for_read(&inc_key)?;
            let sz = fs::metadata(&inc_path)
                .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
                .len();
            if sz != rec.size {
                return Err(StraylightError::Integrity(format!(
                    "Incoming blob {} size {} != attested {}",
                    inc_key, sz, rec.size
                )));
            }
            let actual_sha =
                compute_sha256_of_file(&inc_path).map_err(StraylightError::TransactionFailed)?;
            if actual_sha != rec.tarball_sha256 {
                return Err(StraylightError::Integrity(format!(
                    "Incoming blob {} SHA-256 {} != attested {}",
                    inc_key, actual_sha, rec.tarball_sha256
                )));
            }
            to_promote.push((inc_key, obj_key));
            inc_path
        };

        let (tb_name, tb_ver, tb_prov) = read_tarball_manifest_and_provenance(&blob_path)
            .map_err(|e| StraylightError::Integrity(e.message().to_string()))?;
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
        state.storage.put_if_absent_from_key(inc_key, obj_key)?;
        state.storage.delete(inc_key)?;
    }

    let att_key = format!("staging/pr-{}/attestation.toml", att.pr);
    let sig_key = format!("staging/pr-{}/attestation.toml.sig", att.pr);
    state
        .storage
        .put_atomic(&att_key, env.attestation_toml.as_bytes())?;
    state
        .storage
        .put_atomic(&sig_key, env.attestation_sig.as_bytes())?;

    Ok((
        200,
        serde_json::json!({ "pr": att.pr, "committed": att.packages.len() }).to_string(),
    ))
}

fn handle_publish_pr(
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
    state.storage.with_lock(&mut |_| {
        tree_hash = publish_overlay_branch_locked(state, &branch, &staged_att)?;
        Ok(())
    })?;
    Ok((
        200,
        serde_json::json!({ "branch": branch, "tree_hash": tree_hash }).to_string(),
    ))
}

fn handle_promote(state: &RegistryState, body: &[u8]) -> Result<(u16, String), StraylightError> {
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
        let main_head_bytes = storage.read_bytes("branches/main/head.toml")?;
        let main_head: HeadManifest = toml::from_str(
            std::str::from_utf8(&main_head_bytes)
                .map_err(|e| StraylightError::Integrity(e.to_string()))?,
        )
        .map_err(|e| StraylightError::Integrity(e.to_string()))?;
        let main_tree_path =
            storage.file_path_for_read(&format!("trees/{}.toml", main_head.latest_tree))?;
        let main_tree: RepoTreeManifest =
            load_toml(&main_tree_path).map_err(StraylightError::Integrity)?;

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

        new_main_hash = publish_overlay_branch_locked(state, "main", &att)?;
        let _ = storage.delete_prefix(&format!("branches/pr-{}", req.pr));
        let _ = storage.delete_prefix(&format!("staging/pr-{}", req.pr));
        Ok(())
    })?;

    Ok((
        200,
        serde_json::json!({ "branch": "main", "tree_hash": new_main_hash }).to_string(),
    ))
}

fn handle_delete_pr_branch(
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

fn handle_gc(state: &RegistryState, body: &[u8]) -> Result<(u16, String), StraylightError> {
    let req: GcRequest = if body.is_empty() {
        GcRequest::default()
    } else {
        serde_json::from_slice(body)
            .map_err(|e| StraylightError::InvalidInput(format!("Invalid GC JSON: {}", e)))?
    };
    let keep_main_trees = req.keep_main_trees.unwrap_or(20);
    let grace_secs = req.grace_secs.unwrap_or(86_400);
    let now = now_secs();

    let mut deleted_objects = 0usize;
    let mut deleted_incoming = 0usize;
    let mut deleted_trees = 0usize;

    state.storage.with_lock(&mut |storage| {
        let mut live_trees: BTreeSet<String> = BTreeSet::new();
        for key in storage.list_prefix("branches")? {
            if key.ends_with("/head.toml") {
                let raw = storage.read_bytes(&key)?;
                if let Ok(txt) = std::str::from_utf8(&raw)
                    && let Ok(head) = toml::from_str::<HeadManifest>(txt)
                {
                    live_trees.insert(head.latest_tree);
                }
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
        for (_, key) in all_tree_keys.iter().take(keep_main_trees) {
            if let Some(stem) = key
                .strip_prefix("trees/")
                .and_then(|s| s.strip_suffix(".toml"))
            {
                live_trees.insert(stem.to_string());
            }
        }

        let mut live_objects: BTreeSet<String> = BTreeSet::new();
        for tree_hash in &live_trees {
            let tree_key = format!("trees/{}.toml", tree_hash);
            if storage.exists(&tree_key)? {
                let path = storage.file_path_for_read(&tree_key)?;
                if let Ok(manifest) = load_toml::<RepoTreeManifest>(&path) {
                    for pkg in manifest.packages.values() {
                        if let Some(tb) = &pkg.tarball {
                            live_objects.insert(tb.clone());
                        }
                    }
                }
            }
        }
        for key in storage.list_prefix("staging")? {
            if key.ends_with("/attestation.toml")
                && let Ok(raw) = storage.read_bytes(&key)
                && let Ok(txt) = std::str::from_utf8(&raw)
                && let Ok(att) = toml::from_str::<PrAttestation>(txt)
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

fn handle_static_get(state: &RegistryState, stream: &mut TcpStream, rel_key: &str) {
    if !state.config.static_read {
        send_json_error(stream, 404, "Not Found", "Static read disabled");
        return;
    }
    let path = match state.storage.file_path_for_read(rel_key) {
        Ok(p) if p.is_file() => p,
        _ => {
            send_json_error(stream, 404, "Not Found", "Not found");
            return;
        }
    };
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(_) => {
            send_json_error(stream, 404, "Not Found", "Not found");
            return;
        }
    };
    let mut f = match File::open(&path) {
        Ok(f) => f,
        Err(_) => {
            send_json_error(stream, 500, "Internal Server Error", "Read failed");
            return;
        }
    };
    let content_type = if rel_key.ends_with(".toml") || rel_key.ends_with(".sig") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        content_type,
        meta.len()
    );
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }
    let _ = std::io::copy(&mut f, stream);
}

fn parse_pr_segment(seg: &str) -> Result<u64, StraylightError> {
    seg.strip_prefix("pr-")
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| StraylightError::InvalidInput(format!("Invalid PR branch '{}'", seg)))
}

fn handle_connection(
    state: Arc<RegistryState>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    listen_addr: SocketAddr,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));

    let cloned = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(cloned);
    let head = match read_http_head(&mut reader) {
        Ok(h) => h,
        Err(e) => {
            send_json_error(&mut stream, 400, "Bad Request", &e);
            return;
        }
    };

    if head.method == "GET" {
        let rel = head.path.trim_start_matches('/');
        if rel.starts_with("objects/") || rel.starts_with("trees/") || rel.starts_with("branches/")
        {
            handle_static_get(&state, &mut stream, rel);
        } else {
            send_json_error(&mut stream, 404, "Not Found", "Not found");
        }
        return;
    }

    if head.method == "PUT"
        && let Some(sha_name) = head.path.strip_prefix("/_incoming/")
    {
        match handle_put_incoming(&state, &head, &mut reader, &mut stream, sha_name) {
            Ok((code, body)) => {
                send_http_response(&mut stream, code, "OK", "application/json", body.as_bytes())
            }
            Err(e) => {
                let (code, reason) = map_err_status(&e);
                send_json_error(&mut stream, code, reason, e.message());
            }
        }
        return;
    }

    let content_len = head
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body = match read_exact_body(&mut reader, content_len) {
        Ok(b) => b,
        Err(e) => {
            send_json_error(&mut stream, 400, "Bad Request", &e);
            return;
        }
    };

    let result = match (head.method.as_str(), head.path.as_str()) {
        ("POST", "/uploads/init") => handle_uploads_init(&state, &head, &body, listen_addr),
        ("POST", "/uploads/commit") => handle_uploads_commit(&state, &body),
        ("POST", "/promote") => {
            authorize_admin(&state, &head, peer_addr).and_then(|()| handle_promote(&state, &body))
        }
        ("POST", "/gc") => {
            authorize_admin(&state, &head, peer_addr).and_then(|()| handle_gc(&state, &body))
        }
        ("POST", p) if p.starts_with("/branches/") && p.ends_with("/publish") => {
            let mid = &p["/branches/".len()..p.len() - "/publish".len()];
            parse_pr_segment(mid).and_then(|pr| handle_publish_pr(&state, pr, &body))
        }
        ("DELETE", p) if p.starts_with("/branches/") => {
            let seg = &p["/branches/".len()..];
            authorize_admin(&state, &head, peer_addr)
                .and_then(|()| parse_pr_segment(seg))
                .and_then(|pr| handle_delete_pr_branch(&state, pr))
        }
        _ => {
            send_json_error(&mut stream, 404, "Not Found", "Unknown endpoint");
            return;
        }
    };

    match result {
        Ok((code, json)) => {
            send_http_response(&mut stream, code, "OK", "application/json", json.as_bytes())
        }
        Err(e) => {
            let (code, reason) = map_err_status(&e);
            send_json_error(&mut stream, code, reason, e.message());
        }
    }
}

pub struct RunningRegistry {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RunningRegistry {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct WorkerGuard(Arc<AtomicUsize>);

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn spawn_registry(
    storage: Arc<dyn StorageBackend>,
    verifier: Arc<dyn PrVerifier>,
    config: RegistryConfig,
) -> Result<RunningRegistry, StraylightError> {
    let listener = TcpListener::bind(&config.listen_addr).map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "Failed binding registry on {}: {}",
            config.listen_addr, e
        ))
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;

    let state = Arc::new(RegistryState {
        storage,
        verifier,
        config,
        grants: Mutex::new(HashMap::new()),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let active_workers = Arc::new(AtomicUsize::new(0));

    let handle = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let _ = stream.set_nonblocking(false);
                    if active_workers.load(Ordering::Relaxed) >= MAX_ACTIVE_HTTP_WORKERS {
                        let mut s = stream;
                        send_json_error(&mut s, 503, "Service Unavailable", "Server busy");
                        continue;
                    }
                    active_workers.fetch_add(1, Ordering::Relaxed);
                    let st = state.clone();
                    let guard = WorkerGuard(active_workers.clone());
                    std::thread::spawn(move || {
                        let _guard = guard;
                        handle_connection(st, stream, peer_addr, addr);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok(RunningRegistry {
        addr,
        stop,
        handle: Some(handle),
    })
}

pub fn serve_blocking(
    storage: Arc<dyn StorageBackend>,
    verifier: Arc<dyn PrVerifier>,
    config: RegistryConfig,
) -> Result<(), StraylightError> {
    let running = spawn_registry(storage, verifier, config)?;
    println!("straylight-registry listening on http://{}", running.addr);
    if let Some(h) = running.handle {
        let _ = h.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::compute_sha256_of_file;
    use crate::repo::{RepoClient, RepoSecurityPolicy};
    use crate::repo_publish::{generate_ed25519_keypair, generate_repo};
    use crate::upload::{UploadOptions, upload_packages};
    use flate2::Compression;
    use flate2::write::GzEncoder;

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

    fn write_test_tarball(
        dest: &Path,
        name: &str,
        version: &str,
        recipe_sha: Option<&str>,
        deps: &[(&str, &str)],
        payload: &[u8],
    ) -> String {
        let f = File::create(dest).unwrap();
        let enc = GzEncoder::new(f, Compression::fast());
        let mut tb = tar::Builder::new(enc);

        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\ndependencies = []\n",
            name, version
        );
        let mut h = tar::Header::new_gnu();
        h.set_size(manifest.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tb.append_data(&mut h, "meta/package.manifest", manifest.as_bytes())
            .unwrap();

        if let Some(rsha) = recipe_sha {
            let mut deps_sec = String::from("\n[deps]\n");
            for (dk, dv) in deps {
                deps_sec.push_str(&format!("{} = \"{}\"\n", dk, dv));
            }
            let build_toml = format!(
                "pkg = \"{}\"\nversion = \"{}\"\nrecipe_sha256 = \"{}\"\n{}",
                name, version, rsha, deps_sec
            );
            let mut hb = tar::Header::new_gnu();
            hb.set_size(build_toml.len() as u64);
            hb.set_mode(0o644);
            hb.set_cksum();
            tb.append_data(&mut hb, "meta/build.toml", build_toml.as_bytes())
                .unwrap();
        }

        let mut hp = tar::Header::new_gnu();
        hp.set_size(payload.len() as u64);
        hp.set_mode(0o755);
        hp.set_cksum();
        tb.append_data(&mut hp, format!("usr/bin/{}", name), payload)
            .unwrap();

        let payload_sha = {
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            h.update(payload);
            format!("{:x}", h.finalize())
        };
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\n",
            name,
            payload_sha,
            payload.len()
        );
        let mut hf = tar::Header::new_gnu();
        hf.set_size(files_toml.len() as u64);
        hf.set_mode(0o644);
        hf.set_cksum();
        tb.append_data(&mut hf, "meta/files.toml", files_toml.as_bytes())
            .unwrap();
        tb.finish().unwrap();
        drop(tb);
        compute_sha256_of_file(dest).unwrap()
    }

    #[test]
    fn test_end_to_end_bootstrap_upload_publish_promote_drift_and_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let pkgs_repo = root.join("packages");
        let tarballs_dir = root.join("tarballs");
        let repo_dir = root.join("repo");
        let keys_dir = root.join("keys");
        let profiles_path = root.join("profiles.toml");

        fs::create_dir_all(&tarballs_dir).unwrap();
        fs::write(&profiles_path, "[profiles.core]\ngroups = [\"base\"]\n").unwrap();

        for (name, ver, grp, deps) in [
            ("musl", "1.2.6", "base", ""),
            ("zlib", "1.3.1", "base", "\"musl\""),
            ("curl", "8.10.0", "base", "\"zlib\""),
        ] {
            let d = pkgs_repo.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(
                d.join("package.manifest"),
                format!(
                    "[package]\nname = \"{}\"\nversion = \"{}\"\ngroup = \"{}\"\ndependencies = [{}]\n",
                    name, ver, grp, deps
                ),
            )
            .unwrap();
            fs::write(d.join("package.justfile"), "build:\n    true\n").unwrap();
        }
        git(&pkgs_repo, &["init", "-b", "main"]);
        git(&pkgs_repo, &["config", "user.name", "Test"]);
        git(&pkgs_repo, &["config", "user.email", "test@freeside.os"]);
        git(&pkgs_repo, &["add", "."]);
        git(&pkgs_repo, &["commit", "--no-gpg-sign", "-m", "initial"]);

        // Bootstrap tarballs WITHOUT meta/build.toml
        let musl_sha = write_test_tarball(
            &tarballs_dir.join("musl-1.2.6-1.tar.gz"),
            "musl",
            "1.2.6",
            None,
            &[],
            b"musl-v1",
        );
        let zlib_v1_sha = write_test_tarball(
            &tarballs_dir.join("zlib-1.3.1-1.tar.gz"),
            "zlib",
            "1.3.1",
            None,
            &[],
            b"zlib-v1",
        );
        let _curl_v1_sha = write_test_tarball(
            &tarballs_dir.join("curl-8.10.0-1.tar.gz"),
            "curl",
            "8.10.0",
            None,
            &[],
            b"curl-v1",
        );

        let kp = generate_ed25519_keypair(&keys_dir).unwrap();
        let boot_res = generate_repo(&GenerateRepoOptions {
            packages_dir: pkgs_repo.clone(),
            tarballs_dir: Some(tarballs_dir.clone()),
            profiles_path: profiles_path.clone(),
            output_dir: repo_dir.clone(),
            branch: "main".to_string(),
            copy_artifacts: true,
            signing_key: Some(kp.secret_key_path.clone()),
            base_tree: None,
            add_tarballs: vec![],
        })
        .unwrap();

        // SSH keypair + authorized_builders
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

        let storage = Arc::new(LocalDirStorage::new(repo_dir.clone()).unwrap());
        let verifier = Arc::new(LocalGitPrVerifier {
            packages_repo: pkgs_repo.clone(),
            authorized_builders: allowed_signers,
        });
        let running = spawn_registry(
            storage,
            verifier,
            RegistryConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                packages_dir: pkgs_repo.clone(),
                profiles_path: profiles_path.clone(),
                signing_key_path: kp.secret_key_path,
                static_read: true,
                admin_token: None,
                public_base_url: None,
            },
        )
        .unwrap();
        let base_url = format!("http://{}", running.addr);

        let pub_hex = fs::read_to_string(&kp.public_key_path).unwrap();
        let client = RepoClient::new(
            &base_url,
            RepoSecurityPolicy {
                public_key_hex: Some(pub_hex),
                keys_dirs: vec![],
                allow_unsigned: false,
                allow_insecure_http: true,
            },
        )
        .unwrap();
        let main_head = client.fetch_head("main").unwrap();
        assert_eq!(main_head.latest_tree, boot_res.tree_hash);

        // Update zlib -> 1.3.2 & rebuild curl -> 8.10.1 against new zlib
        fs::write(
            pkgs_repo.join("zlib/package.manifest"),
            "[package]\nname = \"zlib\"\nversion = \"1.3.2\"\ngroup = \"base\"\ndependencies = [\"musl\"]\n",
        )
        .unwrap();
        fs::write(
            pkgs_repo.join("curl/package.manifest"),
            "[package]\nname = \"curl\"\nversion = \"8.10.1\"\ngroup = \"base\"\ndependencies = [\"zlib\"]\n",
        )
        .unwrap();
        git(&pkgs_repo, &["add", "."]);
        git(
            &pkgs_repo,
            &["commit", "--no-gpg-sign", "-m", "bump zlib and curl"],
        );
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

        let zlib_rsha = compute_recipe_sha256(&pkgs_repo.join("zlib")).unwrap();
        let curl_rsha = compute_recipe_sha256(&pkgs_repo.join("curl")).unwrap();
        let zlib_v2_sha = write_test_tarball(
            &tarballs_dir.join("zlib-1.3.2-1.tar.gz"),
            "zlib",
            "1.3.2",
            Some(&zlib_rsha),
            &[("musl", &musl_sha)],
            b"zlib-v2",
        );
        let curl_v2_sha = write_test_tarball(
            &tarballs_dir.join("curl-8.10.1-1.tar.gz"),
            "curl",
            "8.10.1",
            Some(&curl_rsha),
            &[("zlib", &zlib_v2_sha)],
            b"curl-v2",
        );

        let up_res = upload_packages(&UploadOptions {
            packages: vec!["zlib".to_string(), "curl".to_string()],
            pr: 1,
            registry_url: base_url.clone(),
            ssh_key: ssh_key.clone(),
            packages_dir: pkgs_repo.clone(),
            tarballs_dir: tarballs_dir.clone(),
            base_tree: None,
        })
        .unwrap();
        assert_eq!(up_res.uploaded_blobs, 2);

        let pr_head = client.fetch_head("pr-1").unwrap();
        let pr_tree = client
            .fetch_tree(&pr_head.latest_tree, Some(&pr_head.tree_sha256))
            .unwrap();
        assert_eq!(pr_tree.packages["zlib"].version, "1.3.2");
        assert_eq!(pr_tree.packages["curl"].sha256, curl_v2_sha);
        assert_eq!(pr_tree.packages["musl"].sha256, musl_sha);

        // Promote PR 1 -> main (intra-PR dep check passes)
        let agent = ureq::Agent::new();
        let prom_body =
            serde_json::to_vec(&serde_json::json!({ "pr": 1, "head_sha": head_sha })).unwrap();
        let prom_resp = agent
            .post(&format!("{}/promote", base_url))
            .set("Content-Type", "application/json")
            .send_bytes(&prom_body)
            .unwrap();
        assert_eq!(prom_resp.status(), 200);
        assert!(!repo_dir.join("branches/pr-1").exists());
        assert!(!repo_dir.join("staging/pr-1").exists());

        let new_main = client.fetch_head("main").unwrap();
        assert_ne!(new_main.latest_tree, boot_res.tree_hash);

        // Test drifted dep rejection (409 Conflict) on PR 2
        let _bad_curl_sha = write_test_tarball(
            &tarballs_dir.join("curl-8.10.1-1.tar.gz"),
            "curl",
            "8.10.1",
            Some(&curl_rsha),
            &[("zlib", &zlib_v1_sha)], // stale zlib v1 hash!
            b"curl-stale",
        );
        upload_packages(&UploadOptions {
            packages: vec!["curl".to_string()],
            pr: 2,
            registry_url: base_url.clone(),
            ssh_key: ssh_key.clone(),
            packages_dir: pkgs_repo,
            tarballs_dir: tarballs_dir.clone(),
            base_tree: None,
        })
        .unwrap();
        let drift_body =
            serde_json::to_vec(&serde_json::json!({ "pr": 2, "head_sha": head_sha })).unwrap();
        let drift_err = agent
            .post(&format!("{}/promote", base_url))
            .set("Content-Type", "application/json")
            .send_bytes(&drift_body)
            .unwrap_err();
        assert!(matches!(drift_err, ureq::Error::Status(409, _)));

        // Delete pr-2 and run GC with grace_secs = 0, keep_main_trees = 1
        agent
            .delete(&format!("{}/branches/pr-2", base_url))
            .call()
            .unwrap();
        let gc_body =
            serde_json::to_vec(&serde_json::json!({ "keep_main_trees": 1, "grace_secs": 0 }))
                .unwrap();
        let gc_http = agent
            .post(&format!("{}/gc", base_url))
            .set("Content-Type", "application/json")
            .send_bytes(&gc_body)
            .unwrap();
        let gc_resp: serde_json::Value = serde_json::from_reader(gc_http.into_reader()).unwrap();
        assert!(gc_resp["deleted_objects"].as_u64().unwrap() >= 1);
        assert!(
            repo_dir
                .join(format!("objects/tgz/{}.tar.gz", zlib_v2_sha))
                .is_file()
        );

        // Spoofed tarball (meta/package.manifest declares "openssh" while attestation claims "zlib") -> 409
        let spoof_tb = tarballs_dir.join("spoof.tar.gz");
        let spoof_sha = write_test_tarball(
            &spoof_tb,
            "openssh",
            "1.3.2",
            Some(&zlib_rsha),
            &[],
            b"evil-openssh",
        );
        let spoof_sz = fs::metadata(&spoof_tb).unwrap().len();
        let mut spoof_pkgs = std::collections::BTreeMap::new();
        spoof_pkgs.insert(
            "zlib".to_string(),
            crate::schema::AttestedPackage {
                version: "1.3.2".to_string(),
                recipe_sha256: zlib_rsha,
                tarball_sha256: spoof_sha.clone(),
                size: spoof_sz,
                deps: std::collections::BTreeMap::new(),
            },
        );
        let spoof_att = PrAttestation {
            schema: crate::attestation::ATTESTATION_SCHEMA_V1.to_string(),
            pr: 3,
            commit: head_sha,
            base_tree: new_main.latest_tree,
            packages: spoof_pkgs,
        };
        let spoof_toml = toml::to_string_pretty(&spoof_att).unwrap();
        let spoof_sig =
            crate::attestation::sign_attestation_bytes(spoof_toml.as_bytes(), &ssh_key).unwrap();
        let spoof_env = serde_json::to_vec(&serde_json::json!({
            "attestation_toml": spoof_toml,
            "attestation_sig": spoof_sig,
        }))
        .unwrap();
        let spoof_init: serde_json::Value = serde_json::from_reader(
            agent
                .post(&format!("{}/uploads/init", base_url))
                .set("Content-Type", "application/json")
                .send_bytes(&spoof_env)
                .unwrap()
                .into_reader(),
        )
        .unwrap();
        let slot = &spoof_init["uploads"][0];
        agent
            .put(slot["put_url"].as_str().unwrap())
            .set("Content-Length", &spoof_sz.to_string())
            .set("X-Upload-Token", slot["token"].as_str().unwrap())
            .send(File::open(&spoof_tb).unwrap())
            .unwrap();
        let commit_err = agent
            .post(&format!("{}/uploads/commit", base_url))
            .set("Content-Type", "application/json")
            .send_bytes(&spoof_env)
            .unwrap_err();
        assert!(matches!(commit_err, ureq::Error::Status(409, _)));

        running.stop();
    }

    #[test]
    fn test_read_line_capped_rejects_oversized_header() {
        let oversized = format!(
            "GET /{} HTTP/1.1\r\n\r\n",
            "a".repeat(MAX_HTTP_LINE_BYTES + 32)
        );
        let mut reader = BufReader::new(oversized.as_bytes());
        let err = read_http_head(&mut reader).unwrap_err();
        assert!(err.contains("exceeded"));
    }
}
