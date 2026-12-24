use crate::error::StraylightError;
use crate::install::validate_pkg_name;
use crate::schema::PrAttestation;
use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub const ATTESTATION_SCHEMA_V1: &str = "freeside-pr-attestation-v1";
pub const SSH_SIG_NAMESPACE: &str = "freeside-pr";

fn is_hex_len(s: &str, expected: usize) -> bool {
    s.len() == expected && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_and_validate_attestation(raw: &[u8]) -> Result<PrAttestation, StraylightError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        StraylightError::InvalidInput("Attestation payload is not valid UTF-8".to_string())
    })?;
    let att: PrAttestation = toml::from_str(text).map_err(|e| {
        StraylightError::InvalidInput(format!("Failed parsing attestation.toml: {}", e))
    })?;
    if att.schema != ATTESTATION_SCHEMA_V1 {
        return Err(StraylightError::InvalidInput(format!(
            "Unsupported attestation schema '{}', expected '{}'",
            att.schema, ATTESTATION_SCHEMA_V1
        )));
    }
    if att.pr == 0 {
        return Err(StraylightError::InvalidInput(
            "Attestation PR number must be > 0".to_string(),
        ));
    }
    if !is_hex_len(&att.commit, 40) {
        return Err(StraylightError::InvalidInput(format!(
            "Attestation commit '{}' must be a 40-char hex SHA",
            att.commit
        )));
    }
    if att.base_tree.trim().is_empty() {
        return Err(StraylightError::InvalidInput(
            "Attestation base_tree must not be empty".to_string(),
        ));
    }
    if att.packages.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Attestation must contain at least one package".to_string(),
        ));
    }
    for (name, pkg) in &att.packages {
        validate_pkg_name(name).map_err(StraylightError::InvalidInput)?;
        if pkg.version.trim().is_empty() {
            return Err(StraylightError::InvalidInput(format!(
                "Attested package '{}' has empty version",
                name
            )));
        }
        if !is_hex_len(&pkg.recipe_sha256, 64) {
            return Err(StraylightError::InvalidInput(format!(
                "Attested package '{}' has invalid recipe_sha256 '{}'",
                name, pkg.recipe_sha256
            )));
        }
        if !is_hex_len(&pkg.tarball_sha256, 64) {
            return Err(StraylightError::InvalidInput(format!(
                "Attested package '{}' has invalid tarball_sha256 '{}'",
                name, pkg.tarball_sha256
            )));
        }
    }
    Ok(att)
}

struct ScopedTempDir(std::path::PathBuf);

impl ScopedTempDir {
    fn new() -> Result<Self, StraylightError> {
        let mut bytes = [0u8; 16];
        let mut rng = fs::File::open("/dev/urandom").map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed opening /dev/urandom: {}", e))
        })?;
        rng.read_exact(&mut bytes).map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed reading /dev/urandom: {}", e))
        })?;
        let mut hex = String::with_capacity(32);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{:02x}", b);
        }
        let dir = std::env::temp_dir().join(format!("straylight-att-{}", hex));
        DirBuilder::new().mode(0o700).create(&dir).map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed creating temp dir: {}", e))
        })?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn sign_attestation_bytes(raw: &[u8], ssh_key_path: &Path) -> Result<String, StraylightError> {
    let tmp = ScopedTempDir::new()?;
    let payload_path = tmp.path().join("attestation.toml");
    fs::write(&payload_path, raw).map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed writing temp attestation: {}", e))
    })?;

    let out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(ssh_key_path)
        .args(["-n", SSH_SIG_NAMESPACE])
        .arg(&payload_path)
        .output()
        .map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed invoking ssh-keygen -Y sign: {}", e))
        })?;
    if !out.status.success() {
        return Err(StraylightError::TransactionFailed(format!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let sig_path = tmp.path().join("attestation.toml.sig");
    fs::read_to_string(&sig_path).map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed reading generated .sig: {}", e))
    })
}

pub fn verify_attestation_bytes(
    raw: &[u8],
    sig: &str,
    allowed_signers: &Path,
) -> Result<(PrAttestation, String), StraylightError> {
    let att = parse_and_validate_attestation(raw)?;
    if !allowed_signers.is_file() {
        return Err(StraylightError::Integrity(format!(
            "allowed_signers file not found: {}",
            allowed_signers.display()
        )));
    }

    let tmp = ScopedTempDir::new()?;
    let sig_path = tmp.path().join("attestation.toml.sig");
    fs::write(&sig_path, sig.as_bytes()).map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed writing temp sig: {}", e))
    })?;

    let find_out = Command::new("ssh-keygen")
        .args(["-Y", "find-principals", "-f"])
        .arg(allowed_signers)
        .arg("-s")
        .arg(&sig_path)
        .output()
        .map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed invoking ssh-keygen -Y find-principals: {}",
                e
            ))
        })?;
    if !find_out.status.success() {
        return Err(StraylightError::Unauthorized(format!(
            "Attestation signer is not in {}: {}",
            allowed_signers.display(),
            String::from_utf8_lossy(&find_out.stderr).trim()
        )));
    }
    let principals_raw = String::from_utf8_lossy(&find_out.stdout);
    let principal = principals_raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| {
            StraylightError::Unauthorized(
                "Attestation signature matched no principal in allowed_signers".to_string(),
            )
        })?
        .to_string();

    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", &principal, "-n", SSH_SIG_NAMESPACE, "-s"])
        .arg(&sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed invoking ssh-keygen -Y verify: {}",
                e
            ))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(raw).map_err(|e| {
            StraylightError::TransactionFailed(format!("Failed piping attestation payload: {}", e))
        })?;
    }
    let verify_out = child.wait_with_output().map_err(|e| {
        StraylightError::TransactionFailed(format!("Failed waiting on ssh-keygen: {}", e))
    })?;
    if !verify_out.status.success() {
        return Err(StraylightError::Integrity(format!(
            "Attestation SSH signature verification failed: {}",
            String::from_utf8_lossy(&verify_out.stderr).trim()
        )));
    }

    Ok((att, principal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::AttestedPackage;
    use std::collections::BTreeMap;

    #[test]
    fn test_ssh_attestation_sign_verify_and_reject_tamper() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("id_ed25519");
        let other_key_path = tmp.path().join("other_ed25519");

        for kp in [&key_path, &other_key_path] {
            let status = Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", "", "-f"])
                .arg(kp)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
        }

        let pub_line = fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();
        let allowed_signers = tmp.path().join("allowed_signers");
        fs::write(
            &allowed_signers,
            format!("alice@freeside.os {}\n", pub_line.trim()),
        )
        .unwrap();

        let mut pkgs = BTreeMap::new();
        pkgs.insert(
            "zlib".to_string(),
            AttestedPackage {
                version: "1.3.2".to_string(),
                recipe_sha256: "a".repeat(64),
                tarball_sha256: "b".repeat(64),
                size: 1234,
                deps: BTreeMap::new(),
            },
        );
        let att = PrAttestation {
            schema: ATTESTATION_SCHEMA_V1.to_string(),
            pr: 142,
            commit: "c".repeat(40),
            base_tree: "d".repeat(64),
            packages: pkgs,
        };
        let raw = toml::to_string_pretty(&att).unwrap();
        let sig = sign_attestation_bytes(raw.as_bytes(), &key_path).unwrap();

        let (verified, principal) =
            verify_attestation_bytes(raw.as_bytes(), &sig, &allowed_signers).unwrap();
        assert_eq!(principal, "alice@freeside.os");
        assert_eq!(verified.pr, 142);

        // Tampering fails verification
        let tampered = raw.replace("1.3.2", "1.3.3");
        assert!(verify_attestation_bytes(tampered.as_bytes(), &sig, &allowed_signers).is_err());

        // Unauthorized key fails verification
        let other_sig = sign_attestation_bytes(raw.as_bytes(), &other_key_path).unwrap();
        assert!(verify_attestation_bytes(raw.as_bytes(), &other_sig, &allowed_signers).is_err());
    }
}
