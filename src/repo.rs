use crate::error::StraylightError;
use crate::install::{compute_sha256_of_file, create_unique_temp_file};
use crate::schema::{HeadManifest, RepoEntry, RepoTreeManifest};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DOMAIN_HEAD_V1: &[u8] = b"freeside-head-v1\n";
pub const DOMAIN_TREE_V1: &[u8] = b"freeside-tree-v1\n";
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;

pub fn validate_branch_name(branch: &str) -> Result<(), StraylightError> {
    if branch.is_empty()
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.contains("..")
        || branch.split('/').any(|seg| seg.is_empty())
        || !branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(StraylightError::InvalidInput(format!(
            "Invalid repository branch name '{}'",
            branch
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RepoSecurityPolicy {
    pub public_key_hex: Option<String>,
    pub keys_dirs: Vec<PathBuf>,
    pub allow_unsigned: bool,
    pub allow_insecure_http: bool,
}

impl Default for RepoSecurityPolicy {
    fn default() -> Self {
        Self {
            public_key_hex: None,
            keys_dirs: vec![
                PathBuf::from("/usr/lib/freeside/keys/default"),
                PathBuf::from("/etc/freeside/keys/default"),
            ],
            allow_unsigned: false,
            allow_insecure_http: false,
        }
    }
}

impl RepoSecurityPolicy {
    pub fn for_repo(repo_name: &str, entry: &RepoEntry) -> Self {
        let keys_dirs = match entry.keys_dir.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(kd) => vec![PathBuf::from(kd)],
            None => vec![
                PathBuf::from(format!("/usr/lib/freeside/keys/{}", repo_name)),
                PathBuf::from(format!("/etc/freeside/keys/{}", repo_name)),
            ],
        };
        Self {
            public_key_hex: entry.public_key.clone(),
            keys_dirs,
            allow_unsigned: entry.allow_unsigned,
            allow_insecure_http: entry.allow_insecure_http,
        }
    }
}

fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_v6) = authority.strip_prefix("[::1]") {
        return after_v6.is_empty()
            || after_v6
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host != "127.0.0.1" && host != "localhost" {
        return false;
    }
    match port {
        Some(p) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()),
        None => true,
    }
}

fn decode_hex_bytes<const N: usize>(hex_str: &str) -> Result<[u8; N], StraylightError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != N * 2 {
        return Err(StraylightError::Integrity(format!(
            "Expected {} hex chars, got {}",
            N * 2,
            trimmed.len()
        )));
    }
    let mut out = [0u8; N];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| StraylightError::Integrity("Invalid UTF-8 in hex string".to_string()))?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| StraylightError::Integrity("Invalid hex digit".to_string()))?;
    }
    Ok(out)
}

pub fn verify_manifest_signature_with_domain(
    domain: &[u8],
    payload: &[u8],
    sig_hex: &str,
    keys: &[VerifyingKey],
) -> Result<(), StraylightError> {
    if keys.is_empty() {
        return Err(StraylightError::Integrity(
            "No trusted Ed25519 public keys available for signature verification".to_string(),
        ));
    }
    let sig_bytes = decode_hex_bytes::<64>(sig_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut message = Vec::with_capacity(domain.len() + payload.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(payload);

    for vk in keys {
        if vk.verify_strict(&message, &sig).is_ok() {
            return Ok(());
        }
    }
    Err(StraylightError::Integrity(
        "Manifest Ed25519 signature verification failed against all trusted keys".to_string(),
    ))
}

pub fn verify_manifest_signature(
    payload: &[u8],
    sig_hex: &str,
    public_key_hex: &str,
) -> Result<(), StraylightError> {
    let pk_bytes = decode_hex_bytes::<32>(public_key_hex)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| StraylightError::Integrity(format!("Invalid Ed25519 public key: {}", e)))?;
    verify_manifest_signature_with_domain(b"", payload, sig_hex, &[vk])
}

fn load_trusted_keys(policy: &RepoSecurityPolicy) -> Result<Vec<VerifyingKey>, StraylightError> {
    let mut keys = Vec::new();
    if let Some(pk_hex) = &policy.public_key_hex
        && !pk_hex.trim().is_empty()
    {
        let pk_bytes = decode_hex_bytes::<32>(pk_hex)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
            StraylightError::Integrity(format!("Invalid Ed25519 public key: {}", e))
        })?;
        keys.push(vk);
    }

    for dir in &policy.keys_dirs {
        if !dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(dir).map_err(|e| {
            StraylightError::Integrity(format!("Failed reading keys dir {}: {}", dir.display(), e))
        })?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("pub") {
                continue;
            }
            let bytes = fs::read(&p).map_err(|e| {
                StraylightError::Integrity(format!("Failed reading key {}: {}", p.display(), e))
            })?;
            let pk_bytes = if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            } else {
                let s = std::str::from_utf8(&bytes).map_err(|_| {
                    StraylightError::Integrity(format!("Invalid UTF-8 key {}", p.display()))
                })?;
                decode_hex_bytes::<32>(s)?
            };
            let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
                StraylightError::Integrity(format!("Invalid Ed25519 key {}: {}", p.display(), e))
            })?;
            keys.push(vk);
        }
    }
    Ok(keys)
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

pub struct RepoClient {
    base_url: String,
    agent: ureq::Agent,
    policy: RepoSecurityPolicy,
}

impl RepoClient {
    pub fn new(base_url: &str, policy: RepoSecurityPolicy) -> Result<Self, StraylightError> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if !trimmed.starts_with("https://")
            && !(trimmed.starts_with("http://")
                && (policy.allow_insecure_http || is_loopback_http(trimmed)))
        {
            return Err(StraylightError::InvalidInput(format!(
                "Refusing insecure non-HTTPS repository URL '{}'",
                trimmed
            )));
        }

        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .build();
        Ok(Self {
            base_url: trimmed.to_string(),
            agent,
            policy,
        })
    }

    fn url_for(&self, rel_path: &str) -> String {
        format!("{}/{}", self.base_url, rel_path.trim_start_matches('/'))
    }

    fn read_capped_text(&self, rel_path: &str, limit: usize) -> Result<String, StraylightError> {
        let url = self.url_for(rel_path);
        let resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| StraylightError::Network(format!("Failed fetching {}: {}", url, e)))?;
        let mut buf = Vec::new();
        resp.into_reader()
            .take((limit + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| StraylightError::Network(format!("Failed reading {}: {}", url, e)))?;
        if buf.len() > limit {
            return Err(StraylightError::Integrity(format!(
                "Response {} exceeded maximum size of {} bytes",
                url, limit
            )));
        }
        String::from_utf8(buf)
            .map_err(|e| StraylightError::Integrity(format!("Invalid UTF-8 in {}: {}", url, e)))
    }

    fn fetch_verified_manifest_text(
        &self,
        rel_path: &str,
        domain: &[u8],
    ) -> Result<String, StraylightError> {
        let body = self.read_capped_text(rel_path, MAX_MANIFEST_BYTES)?;
        let keys = load_trusted_keys(&self.policy)?;

        if !keys.is_empty() {
            let sig_rel = format!("{}.sig", rel_path);
            let sig_hex = self.read_capped_text(&sig_rel, 4096).map_err(|e| match e {
                StraylightError::Network(msg) => StraylightError::Integrity(format!(
                    "Missing or unreachable manifest signature {}: {}",
                    sig_rel, msg
                )),
                other => other,
            })?;
            verify_manifest_signature_with_domain(domain, body.as_bytes(), &sig_hex, &keys)?;
        } else if self.policy.allow_unsigned {
            eprintln!(
                "straylight: WARNING: accepting unsigned repository manifest '{}' (allow_unsigned = true)",
                rel_path
            );
        } else {
            return Err(StraylightError::Integrity(format!(
                "Unsigned repository rejected for '{}': install Ed25519 keys in /usr/lib/freeside/keys/<repo>/ or set allow_unsigned = true",
                rel_path
            )));
        }

        Ok(body)
    }

    pub fn fetch_head(&self, branch: &str) -> Result<HeadManifest, StraylightError> {
        validate_branch_name(branch)?;
        let rel = format!("branches/{}/head.toml", branch);
        let body = self.fetch_verified_manifest_text(&rel, DOMAIN_HEAD_V1)?;
        let head: HeadManifest = toml::from_str(&body)
            .map_err(|e| StraylightError::Integrity(format!("Failed parsing {}: {}", rel, e)))?;
        if head.branch != branch {
            return Err(StraylightError::Integrity(format!(
                "Head manifest {} declared mismatched branch '{}'",
                rel, head.branch
            )));
        }
        Ok(head)
    }

    pub fn fetch_tree(
        &self,
        tree_hash: &str,
        expected_tree_sha256: Option<&str>,
    ) -> Result<RepoTreeManifest, StraylightError> {
        let rel = format!("trees/{}.toml", tree_hash);
        let body = self.fetch_verified_manifest_text(&rel, DOMAIN_TREE_V1)?;
        if let Some(expected_sha) = expected_tree_sha256
            && !expected_sha.is_empty()
        {
            let actual_sha = format!("{:x}", Sha256::digest(body.as_bytes()));
            if actual_sha != expected_sha {
                return Err(StraylightError::Integrity(format!(
                    "IntegrityError for {}: expected tree_sha256 {}, got {}",
                    rel, expected_sha, actual_sha
                )));
            }
        }
        let manifest: RepoTreeManifest = toml::from_str(&body)
            .map_err(|e| StraylightError::Integrity(format!("Failed parsing {}: {}", rel, e)))?;
        if manifest.tree != tree_hash {
            return Err(StraylightError::Integrity(format!(
                "Tree manifest '{}' declared mismatched tree '{}'",
                tree_hash, manifest.tree
            )));
        }
        let computed = compute_merkle_tree_hash(&manifest);
        if computed != tree_hash {
            return Err(StraylightError::Integrity(format!(
                "Merkle root mismatch for {}: expected {}, computed {}",
                rel, tree_hash, computed
            )));
        }
        Ok(manifest)
    }

    pub fn download_verified(
        &self,
        rel_path: &str,
        dest_path: &Path,
        expected_sha256: &str,
        expected_size: Option<u64>,
    ) -> Result<PathBuf, StraylightError> {
        if dest_path.exists()
            && let Ok(existing_sha) = compute_sha256_of_file(dest_path)
            && existing_sha == expected_sha256
        {
            if let Some(exp_sz) = expected_size
                && let Ok(meta) = fs::metadata(dest_path)
                && meta.len() == exp_sz
            {
                return Ok(dest_path.to_path_buf());
            } else if expected_size.is_none() {
                return Ok(dest_path.to_path_buf());
            }
        }

        let (tmp_path, mut out) =
            create_unique_temp_file(dest_path).map_err(StraylightError::TransactionFailed)?;

        let url = self.url_for(rel_path);
        let resp = self.agent.get(&url).call().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            StraylightError::Network(format!("Failed downloading {}: {}", url, e))
        })?;

        let mut reader = resp.into_reader();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut total_bytes: u64 = 0;

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(StraylightError::Network(format!(
                        "Failed reading {}: {}",
                        url, e
                    )));
                }
            };
            total_bytes = total_bytes.saturating_add(n as u64);
            if let Some(exp_sz) = expected_size
                && total_bytes > exp_sz
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(StraylightError::Integrity(format!(
                    "IntegrityError for {}: stream exceeded declared size {} bytes",
                    rel_path, exp_sz
                )));
            }
            hasher.update(&buf[..n]);
            if let Err(e) = out.write_all(&buf[..n]) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StraylightError::TransactionFailed(format!(
                    "Failed writing {}: {}",
                    tmp_path.display(),
                    e
                )));
            }
        }
        if let Some(exp_sz) = expected_size
            && total_bytes != exp_sz
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(StraylightError::Integrity(format!(
                "IntegrityError for {}: expected {} bytes, got {}",
                rel_path, exp_sz, total_bytes
            )));
        }
        if let Err(e) = out.flush().and_then(|_| out.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StraylightError::TransactionFailed(format!(
                "Failed syncing {}: {}",
                tmp_path.display(),
                e
            )));
        }
        drop(out);

        let actual = format!("{:x}", hasher.finalize());
        if actual != expected_sha256 {
            let _ = fs::remove_file(&tmp_path);
            return Err(StraylightError::Integrity(format!(
                "IntegrityError for {}: expected sha256 {}, got {}",
                rel_path, expected_sha256, actual
            )));
        }

        fs::rename(&tmp_path, dest_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            StraylightError::TransactionFailed(format!(
                "Failed to rename {} -> {}: {}",
                tmp_path.display(),
                dest_path.display(),
                e
            ))
        })?;

        Ok(dest_path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn test_ed25519_manifest_signature_verification() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = to_hex(sk.verifying_key().as_bytes());
        let payload = b"channel = \"stable\"\nlatest_tree = \"abcd1234\"\n";
        let sig = sk.sign(payload);
        let sig_hex = to_hex(&sig.to_bytes());

        assert!(verify_manifest_signature(payload, &sig_hex, &pk_hex).is_ok());

        let tampered = b"channel = \"stable\"\nlatest_tree = \"evil9999\"\n";
        assert!(verify_manifest_signature(tampered, &sig_hex, &pk_hex).is_err());
    }

    #[test]
    fn test_repo_client_rejects_insecure_http_by_default() {
        for bad in [
            "http://example.com/repo",
            "http://localhost.evil.tld/repo",
            "http://127.0.0.1.nip.io/repo",
            "http://localhost@evil.tld/repo",
            "http://127.0.0.1:bad/repo",
        ] {
            let err = RepoClient::new(bad, RepoSecurityPolicy::default())
                .err()
                .unwrap_or_else(|| panic!("expected {} to be rejected", bad));
            assert!(matches!(err, StraylightError::InvalidInput(_)));
        }
        assert!(RepoClient::new("http://127.0.0.1:8000", RepoSecurityPolicy::default()).is_ok());
        assert!(RepoClient::new("http://localhost/repo", RepoSecurityPolicy::default()).is_ok());
        assert!(RepoClient::new("http://[::1]:8000", RepoSecurityPolicy::default()).is_ok());
    }

    #[test]
    fn test_domain_separated_signature_and_merkle_hash() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let payload = b"branch = \"main\"\n";
        let mut msg = Vec::from(DOMAIN_HEAD_V1);
        msg.extend_from_slice(payload);
        let sig_hex = to_hex(&sk.sign(&msg).to_bytes());

        assert!(
            verify_manifest_signature_with_domain(DOMAIN_HEAD_V1, payload, &sig_hex, &[vk]).is_ok()
        );
        // Cross-domain signature replay must fail
        assert!(
            verify_manifest_signature_with_domain(DOMAIN_TREE_V1, payload, &sig_hex, &[vk])
                .is_err()
        );
    }

    #[test]
    fn test_validate_branch_name_and_per_repo_policy() {
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("pr-142").is_ok());
        assert!(validate_branch_name("dev/alice").is_ok());
        for bad in ["", "/main", "main/", "pr..1", "a//b", "bad branch"] {
            assert!(
                validate_branch_name(bad).is_err(),
                "expected {} invalid",
                bad
            );
        }

        let entry = RepoEntry {
            branch: "main".to_string(),
            src_url: Some("https://example.com/pkg.git".to_string()),
            bin_url: Some("https://example.com/bin".to_string()),
            binary_only: false,
            public_key: None,
            keys_dir: None,
            allow_unsigned: false,
            allow_insecure_http: false,
        };
        let pol = RepoSecurityPolicy::for_repo("community", &entry);
        assert_eq!(
            pol.keys_dirs,
            vec![
                PathBuf::from("/usr/lib/freeside/keys/community"),
                PathBuf::from("/etc/freeside/keys/community"),
            ]
        );
    }
}
