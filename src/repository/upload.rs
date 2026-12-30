use crate::foundation::crypto::compute_sha256_of_file;
use crate::foundation::error::StraylightError;
use crate::foundation::validation::{is_loopback_http, validate_pkg_name};
use crate::package::manifest::PackageManifest;
use crate::repository::attestation::{ATTESTATION_SCHEMA_V1, sign_attestation_bytes};
use crate::repository::model::{AttestedPackage, HeadManifest, PrAttestation};
use crate::repository::publish::{
    compute_recipe_sha256, find_package_tarball_any_build, read_tarball_manifest_and_provenance,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UploadOptions {
    pub packages: Vec<String>,
    pub pr: u64,
    pub registry_url: String,
    pub ssh_key: PathBuf,
    pub packages_dir: PathBuf,
    pub tarballs_dir: PathBuf,
    pub base_tree: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UploadResult {
    pub pr: u64,
    pub commit: String,
    pub base_tree: String,
    pub uploaded_blobs: usize,
    pub published_tree: String,
}

#[derive(Debug, Serialize)]
struct AttestationEnvelope<'a> {
    attestation_toml: &'a str,
    attestation_sig: &'a str,
}

#[derive(Debug, Deserialize)]
struct UploadInitResponse {
    uploads: Vec<UploadSlot>,
}

#[derive(Debug, Deserialize)]
struct UploadSlot {
    pkg: String,
    #[allow(dead_code)]
    sha256: String,
    put_url: String,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PublishResponse {
    tree_hash: String,
}

fn check_clean_git_and_head(
    packages_dir: &Path,
    packages: &[String],
) -> Result<String, StraylightError> {
    for pkg in packages {
        let out = Command::new("git")
            .arg("-C")
            .arg(packages_dir)
            .args(["status", "--porcelain", "--", pkg])
            .output()
            .map_err(|e| {
                StraylightError::TransactionFailed(format!(
                    "Failed checking git status in {}: {}",
                    packages_dir.display(),
                    e
                ))
            })?;
        if !out.status.success() {
            return Err(StraylightError::InvalidInput(format!(
                "git status failed in {}: {}",
                packages_dir.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        if !String::from_utf8_lossy(&out.stdout).trim().is_empty() {
            return Err(StraylightError::InvalidInput(format!(
                "Package directory 'packages/{}' has uncommitted changes; commit before uploading",
                pkg
            )));
        }
    }

    let head_out = Command::new("git")
        .arg("-C")
        .arg(packages_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed running git rev-parse HEAD in {}: {}",
                packages_dir.display(),
                e
            ))
        })?;
    if !head_out.status.success() {
        return Err(StraylightError::InvalidInput(format!(
            "git rev-parse HEAD failed in {}: {}",
            packages_dir.display(),
            String::from_utf8_lossy(&head_out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&head_out.stdout).trim().to_string())
}

fn read_manifest_version(pkg_dir: &Path) -> Result<String, StraylightError> {
    let raw = fs::read_to_string(pkg_dir.join("package.manifest")).map_err(|e| {
        StraylightError::InvalidInput(format!(
            "Failed reading {}/package.manifest: {}",
            pkg_dir.display(),
            e
        ))
    })?;
    let parsed: PackageManifest = toml::from_str(&raw).map_err(|e| {
        StraylightError::InvalidInput(format!(
            "Failed parsing {}/package.manifest: {}",
            pkg_dir.display(),
            e
        ))
    })?;
    Ok(parsed.package.version_string())
}

fn map_ureq_err(ctx: &str, err: ureq::Error) -> StraylightError {
    match err {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            StraylightError::Network(format!("{} (HTTP {}): {}", ctx, code, body.trim()))
        }
        other => StraylightError::Network(format!("{}: {}", ctx, other)),
    }
}

fn validate_put_url(put_url: &str, registry_url: &str) -> Result<(), StraylightError> {
    if put_url.starts_with("https://") {
        return Ok(());
    }
    if is_loopback_http(put_url) {
        return Ok(());
    }
    if let Some(rest) = put_url.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if let Some(reg_rest) = registry_url.strip_prefix("http://") {
            let reg_auth = reg_rest.split(['/', '?', '#']).next().unwrap_or("");
            if !reg_auth.is_empty() && authority == reg_auth {
                return Ok(());
            }
        }
    }
    Err(StraylightError::InvalidInput(format!(
        "Refusing insecure or untrusted upload PUT URL '{}'",
        put_url
    )))
}

pub fn upload_packages(opts: &UploadOptions) -> Result<UploadResult, StraylightError> {
    if opts.pr == 0 {
        return Err(StraylightError::InvalidInput(
            "PR number must be > 0".to_string(),
        ));
    }
    if opts.packages.is_empty() {
        return Err(StraylightError::InvalidInput(
            "At least one package must be specified for upload".to_string(),
        ));
    }

    let mut seen = BTreeSet::new();
    for pkg in &opts.packages {
        validate_pkg_name(pkg).map_err(StraylightError::InvalidInput)?;
        if !seen.insert(pkg.clone()) {
            return Err(StraylightError::InvalidInput(format!(
                "Duplicate package '{}' in upload batch",
                pkg
            )));
        }
    }

    let commit = check_clean_git_and_head(&opts.packages_dir, &opts.packages)?;
    let base_url = opts.registry_url.trim().trim_end_matches('/');
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(30))
        .timeout_read(Duration::from_secs(300))
        .build();

    let base_tree = match opts.base_tree.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(t) => t.to_string(),
        None => {
            // NOTE(FLIP-0003): branches/main/head.toml is fetched unsigned here (only populates
            // the advisory `base_tree` field); verify head.toml.sig via RepoClient or pass
            // --base-tree explicitly once production signing keys are deployed.
            let url = format!("{}/branches/main/head.toml", base_url);
            let body = agent
                .get(&url)
                .call()
                .map_err(|e| map_ureq_err(&format!("GET {}", url), e))?
                .into_string()
                .map_err(|e| StraylightError::Network(format!("Reading {}: {}", url, e)))?;
            let head: HeadManifest = toml::from_str(&body)
                .map_err(|e| StraylightError::Integrity(format!("Parsing {}: {}", url, e)))?;
            head.latest_tree
        }
    };

    let mut attested_pkgs = BTreeMap::new();
    let mut tarball_paths: BTreeMap<String, PathBuf> = BTreeMap::new();

    for pkg in &opts.packages {
        let pkg_dir = opts.packages_dir.join(pkg);
        let version = read_manifest_version(&pkg_dir)?;
        let tarball_path = find_package_tarball_any_build(&opts.tarballs_dir, pkg, &version)
            .ok_or_else(|| {
                StraylightError::InvalidInput(format!(
                    "No built tarball found for '{}' v{} in {}",
                    pkg,
                    version,
                    opts.tarballs_dir.display()
                ))
            })?;
        let (tb_name, tb_ver, provenance_opt) =
            read_tarball_manifest_and_provenance(&tarball_path)?;
        if tb_name != *pkg || tb_ver != version {
            return Err(StraylightError::Integrity(format!(
                "Tarball {} metadata ({} v{}) mismatches recipe ({} v{})",
                tarball_path.display(),
                tb_name,
                tb_ver,
                pkg,
                version
            )));
        }
        let prov = provenance_opt.ok_or_else(|| {
            StraylightError::InvalidInput(format!(
                "Tarball {} is missing meta/build.toml; rebuild with updated fstools before uploading",
                tarball_path.display()
            ))
        })?;
        let working_recipe_sha = compute_recipe_sha256(&pkg_dir)?;
        if prov.recipe_sha256 != working_recipe_sha {
            return Err(StraylightError::Integrity(format!(
                "Tarball {} is stale: meta/build.toml recipe_sha256 ({}) != working recipe ({})",
                tarball_path.display(),
                prov.recipe_sha256,
                working_recipe_sha
            )));
        }

        let tarball_sha256 =
            compute_sha256_of_file(&tarball_path).map_err(StraylightError::TransactionFailed)?;
        let size = fs::metadata(&tarball_path)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
            .len();

        attested_pkgs.insert(
            pkg.clone(),
            AttestedPackage {
                version,
                recipe_sha256: working_recipe_sha,
                tarball_sha256,
                size,
                deps: prov.deps,
            },
        );
        tarball_paths.insert(pkg.clone(), tarball_path);
    }

    let attestation = PrAttestation {
        schema: ATTESTATION_SCHEMA_V1.to_string(),
        pr: opts.pr,
        commit: commit.clone(),
        base_tree: base_tree.clone(),
        packages: attested_pkgs,
    };
    let attestation_toml = toml::to_string_pretty(&attestation)
        .map_err(|e| StraylightError::TransactionFailed(format!("TOML encode error: {}", e)))?;
    let attestation_sig = sign_attestation_bytes(attestation_toml.as_bytes(), &opts.ssh_key)?;
    let envelope = AttestationEnvelope {
        attestation_toml: &attestation_toml,
        attestation_sig: &attestation_sig,
    };

    let init_url = format!("{}/uploads/init", base_url);
    let envelope_bytes = serde_json::to_vec(&envelope)
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
    let init_http = agent
        .post(&init_url)
        .set("Content-Type", "application/json")
        .send_bytes(&envelope_bytes)
        .map_err(|e| map_ureq_err("POST /uploads/init", e))?;
    let init_resp: UploadInitResponse = serde_json::from_reader(init_http.into_reader())
        .map_err(|e| StraylightError::Network(format!("Invalid JSON from /uploads/init: {}", e)))?;

    let uploaded_blobs = init_resp.uploads.len();
    for slot in &init_resp.uploads {
        validate_put_url(&slot.put_url, base_url)?;
        let tb_path = tarball_paths.get(&slot.pkg).ok_or_else(|| {
            StraylightError::Integrity(format!(
                "Server returned upload slot for unexpected package '{}'",
                slot.pkg
            ))
        })?;
        let file = fs::File::open(tb_path)
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
        let size = file
            .metadata()
            .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?
            .len();
        let mut req = agent
            .put(&slot.put_url)
            .set("Content-Length", &size.to_string());
        if let Some(tok) = &slot.token {
            req = req.set("X-Upload-Token", tok);
        }
        req.send(file)
            .map_err(|e| map_ureq_err(&format!("PUT {}", slot.put_url), e))?;
    }

    let commit_url = format!("{}/uploads/commit", base_url);
    agent
        .post(&commit_url)
        .set("Content-Type", "application/json")
        .send_bytes(&envelope_bytes)
        .map_err(|e| map_ureq_err("POST /uploads/commit", e))?;

    let publish_url = format!("{}/branches/pr-{}/publish", base_url, opts.pr);
    let pub_http = agent
        .post(&publish_url)
        .set("Content-Type", "application/json")
        .send_bytes(&envelope_bytes)
        .map_err(|e| map_ureq_err(&format!("POST /branches/pr-{}/publish", opts.pr), e))?;
    let pub_resp: PublishResponse = serde_json::from_reader(pub_http.into_reader())
        .map_err(|e| StraylightError::Network(format!("Invalid JSON from publish: {}", e)))?;

    Ok(UploadResult {
        pr: opts.pr,
        commit,
        base_tree,
        uploaded_blobs,
        published_tree: pub_resp.tree_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn init_pkg_repo(root: &Path, pkg: &str, version: &str) -> PathBuf {
        let pkgs_dir = root.join("packages");
        let pkg_dir = pkgs_dir.join(pkg);
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("package.manifest"),
            format!(
                "[package]\nname = \"{}\"\nversion = \"{}\"\ngroup = \"base\"\ndependencies = []\n",
                pkg, version
            ),
        )
        .unwrap();
        fs::write(pkg_dir.join("package.justfile"), "build:\n    true\n").unwrap();
        git(&pkgs_dir, &["init", "-b", "main"]);
        git(&pkgs_dir, &["config", "user.name", "Test"]);
        git(&pkgs_dir, &["config", "user.email", "test@freeside.os"]);
        git(&pkgs_dir, &["add", "."]);
        git(&pkgs_dir, &["commit", "--no-gpg-sign", "-m", "init"]);
        pkgs_dir
    }

    fn write_tarball(dest: &Path, name: &str, version: &str, recipe_sha: Option<&str>) {
        let f = fs::File::create(dest).unwrap();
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
            let build_toml = format!(
                "pkg = \"{}\"\nversion = \"{}\"\nrecipe_sha256 = \"{}\"\n\n[deps]\n",
                name, version, rsha
            );
            let mut hb = tar::Header::new_gnu();
            hb.set_size(build_toml.len() as u64);
            hb.set_mode(0o644);
            hb.set_cksum();
            tb.append_data(&mut hb, "meta/build.toml", build_toml.as_bytes())
                .unwrap();
        }
        tb.finish().unwrap();
    }

    fn base_opts(packages_dir: PathBuf, tarballs_dir: PathBuf) -> UploadOptions {
        UploadOptions {
            packages: vec!["zlib".to_string()],
            pr: 1,
            registry_url: "https://registry.freeside.os".to_string(),
            ssh_key: packages_dir.join("missing_key"),
            packages_dir,
            tarballs_dir,
            base_tree: Some("deadbeef".to_string()),
        }
    }

    #[test]
    fn test_validate_put_url_accepts_trusted_and_rejects_spoofed_origins() {
        let reg = "http://registry.internal:8080";
        assert!(validate_put_url("https://storage.example.com/blob.tar.gz", reg).is_ok());
        assert!(validate_put_url("http://127.0.0.1:8080/_incoming/a.tar.gz", reg).is_ok());
        assert!(validate_put_url("http://localhost:9000/_incoming/a.tar.gz", reg).is_ok());
        assert!(validate_put_url("http://[::1]:8080/_incoming/a.tar.gz", reg).is_ok());
        assert!(validate_put_url("http://registry.internal:8080/_incoming/a.tar.gz", reg).is_ok());

        for bad in [
            "http://localhost.evil.tld/_incoming/a.tar.gz",
            "http://127.0.0.1.nip.io/_incoming/a.tar.gz",
            "http://localhost@evil.tld/_incoming/a.tar.gz",
            "http://evil.example.com/_incoming/a.tar.gz",
            "http://registry.internal:9999/_incoming/a.tar.gz",
        ] {
            assert!(
                matches!(
                    validate_put_url(bad, reg),
                    Err(StraylightError::InvalidInput(_))
                ),
                "expected rejection for {}",
                bad
            );
        }
    }

    #[test]
    fn test_upload_packages_rejects_invalid_batch_args() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs_dir = tmp.path().join("packages");
        let tb_dir = tmp.path().join("tarballs");

        let mut opts = base_opts(pkgs_dir.clone(), tb_dir.clone());
        opts.pr = 0;
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::InvalidInput(_))
        ));

        let mut opts = base_opts(pkgs_dir.clone(), tb_dir.clone());
        opts.packages.clear();
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::InvalidInput(_))
        ));

        let mut opts = base_opts(pkgs_dir, tb_dir);
        opts.packages = vec!["zlib".to_string(), "zlib".to_string()];
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::InvalidInput(_))
        ));
    }

    #[test]
    fn test_upload_packages_rejects_dirty_git_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs_dir = init_pkg_repo(tmp.path(), "zlib", "1.3.1");
        let tb_dir = tmp.path().join("tarballs");
        fs::create_dir_all(&tb_dir).unwrap();

        fs::write(
            pkgs_dir.join("zlib/package.justfile"),
            "build:\n    false\n",
        )
        .unwrap();

        let opts = base_opts(pkgs_dir, tb_dir);
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::InvalidInput(msg)) if msg.contains("uncommitted changes")
        ));
    }

    #[test]
    fn test_upload_packages_rejects_missing_build_toml_and_stale_recipe() {
        let tmp = tempfile::tempdir().unwrap();
        let pkgs_dir = init_pkg_repo(tmp.path(), "zlib", "1.3.1");
        let tb_dir = tmp.path().join("tarballs");
        fs::create_dir_all(&tb_dir).unwrap();

        let tb_path = tb_dir.join("zlib-1.3.1-1.tar.gz");
        write_tarball(&tb_path, "zlib", "1.3.1", None);
        let opts = base_opts(pkgs_dir.clone(), tb_dir.clone());
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::InvalidInput(msg)) if msg.contains("missing meta/build.toml")
        ));

        write_tarball(&tb_path, "zlib", "1.3.1", Some("0".repeat(64).as_str()));
        assert!(matches!(
            upload_packages(&opts),
            Err(StraylightError::Integrity(msg)) if msg.contains("stale")
        ));
    }
}
