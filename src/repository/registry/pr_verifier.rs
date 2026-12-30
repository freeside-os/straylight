use crate::foundation::atomic_fs::ScopedTempDir;
use crate::foundation::error::StraylightError;
use crate::repository::model::PrAttestation;
use crate::repository::publish::compute_recipe_sha256;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
            let tmp = ScopedTempDir::new_with_prefix("straylight-git-verify")?;
            let mut child = Command::new("git")
                .arg("-C")
                .arg(&self.packages_repo)
                .args(["archive", "--format=tar", head_sha, "--", pkg])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    StraylightError::TransactionFailed(format!(
                        "Failed running git archive for '{}' at {}: {}",
                        pkg, head_sha, e
                    ))
                })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                StraylightError::TransactionFailed(
                    "Failed capturing git archive stdout".to_string(),
                )
            })?;
            let unpack_res = tar::Archive::new(stdout).unpack(tmp.path());
            let out = child.wait_with_output().map_err(|e| {
                StraylightError::TransactionFailed(format!(
                    "Failed waiting on git archive for '{}': {}",
                    pkg, e
                ))
            })?;
            if !out.status.success() {
                return Err(StraylightError::Integrity(format!(
                    "git archive failed for '{}' at {}: {}",
                    pkg,
                    head_sha,
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            unpack_res.map_err(|e| {
                StraylightError::Integrity(format!(
                    "Failed extracting archived recipe for '{}' at {}: {}",
                    pkg, head_sha, e
                ))
            })?;
            let pkg_dir = tmp.path().join(pkg);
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
