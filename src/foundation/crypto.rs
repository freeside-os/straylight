use crate::foundation::error::StraylightError;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Debug, Clone)]
pub struct KeypairPaths {
    pub key_id: String,
    pub secret_key_path: PathBuf,
    pub public_key_path: PathBuf,
}

pub fn compute_sha256_of_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("Failed to open file for hashing {:?}: {}", path, e))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)
        .map_err(|e| format!("Failed to compute SHA256 for {:?}: {}", path, e))?;
    Ok(encode_hex(&hasher.finalize()))
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

pub fn decode_hex_bytes<const N: usize>(hex_str: &str) -> Result<[u8; N], StraylightError> {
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

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, StraylightError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(StraylightError::InvalidInput(
            "Invalid base64 length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (idx, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        let a = val(chunk[0])
            .ok_or_else(|| StraylightError::InvalidInput("Invalid base64 character".to_string()))?;
        let b = val(chunk[1])
            .ok_or_else(|| StraylightError::InvalidInput("Invalid base64 character".to_string()))?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 && !pad3) || ((pad2 || pad3) && !is_last) {
            return Err(StraylightError::InvalidInput(
                "Invalid base64 padding".to_string(),
            ));
        }
        let c = if pad2 {
            0
        } else {
            val(chunk[2]).ok_or_else(|| {
                StraylightError::InvalidInput("Invalid base64 character".to_string())
            })?
        };
        let d = if pad3 {
            0
        } else {
            val(chunk[3]).ok_or_else(|| {
                StraylightError::InvalidInput("Invalid base64 character".to_string())
            })?
        };
        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push((b << 4) | (c >> 2));
        }
        if !pad3 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn load_ed25519_signing_key(path: &Path) -> Result<SigningKey, StraylightError> {
    let raw = fs::read(path).map_err(|e| {
        StraylightError::InvalidInput(format!(
            "Failed reading signing key {}: {}",
            path.display(),
            e
        ))
    })?;

    if raw.windows(8).any(|w| w == b"-----BEG") {
        let text = std::str::from_utf8(&raw).map_err(|_| {
            StraylightError::InvalidInput(format!("PEM key {} is not valid UTF-8", path.display()))
        })?;
        let mut body = String::new();
        let mut in_block = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN PRIVATE KEY-----" {
                in_block = true;
                continue;
            }
            if trimmed == "-----END PRIVATE KEY-----" {
                break;
            }
            if trimmed.starts_with("-----BEGIN ") {
                return Err(StraylightError::InvalidInput(format!(
                    "Unsupported PEM block '{}' in {}; expected PKCS#8 PRIVATE KEY",
                    trimmed,
                    path.display()
                )));
            }
            if in_block {
                body.push_str(trimmed);
            }
        }
        if body.is_empty() {
            return Err(StraylightError::InvalidInput(format!(
                "Missing PKCS#8 PRIVATE KEY block in {}",
                path.display()
            )));
        }
        let der = base64_decode(&body)?;
        if der.len() != 48 || !der.starts_with(&ED25519_PKCS8_PREFIX) {
            return Err(StraylightError::InvalidInput(format!(
                "Key {} is not an Ed25519 PKCS#8 private key",
                path.display()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&der[16..48]);
        return Ok(SigningKey::from_bytes(&seed));
    }

    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            let seed = decode_hex_bytes::<32>(trimmed)
                .map_err(|e| StraylightError::InvalidInput(e.message().to_string()))?;
            return Ok(SigningKey::from_bytes(&seed));
        }
    }

    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(SigningKey::from_bytes(&seed));
    }

    Err(StraylightError::InvalidInput(format!(
        "Unsupported Ed25519 private key format in {}",
        path.display()
    )))
}

pub fn sign_manifest_bytes(domain: &[u8], payload: &[u8], signing_key: &SigningKey) -> String {
    let mut message = Vec::with_capacity(domain.len() + payload.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(payload);
    let sig = signing_key.sign(&message);
    encode_hex(&sig.to_bytes())
}

pub fn generate_ed25519_keypair(output_dir: &Path) -> Result<KeypairPaths, StraylightError> {
    fs::create_dir_all(output_dir)
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;
    let mut seed = [0u8; 32];
    let mut rng_file = File::open("/dev/urandom").map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "Failed opening /dev/urandom for key generation: {}",
            e
        ))
    })?;
    rng_file
        .read_exact(&mut seed)
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;

    let sk = SigningKey::from_bytes(&seed);
    let pk_bytes = sk.verifying_key().to_bytes();
    let key_id_full = encode_hex(&Sha256::digest(pk_bytes));
    let key_id = key_id_full[..16].to_string();

    let mut pkcs8_der = Vec::with_capacity(48);
    pkcs8_der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8_der.extend_from_slice(&seed);
    let b64 = base64_encode(&pkcs8_der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");

    let sk_path = output_dir.join(format!("{}.key", key_id));
    let pk_path = output_dir.join(format!("{}.pub", key_id));

    let mut sk_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&sk_path)
        .map_err(|e| {
            StraylightError::TransactionFailed(format!(
                "Failed creating secret key {}: {}",
                sk_path.display(),
                e
            ))
        })?;
    if let Err(e) = sk_file
        .write_all(pem.as_bytes())
        .and_then(|_| sk_file.flush())
        .and_then(|_| sk_file.sync_all())
    {
        drop(sk_file);
        let _ = fs::remove_file(&sk_path);
        return Err(StraylightError::TransactionFailed(e.to_string()));
    }
    drop(sk_file);

    fs::write(&pk_path, format!("{}\n", encode_hex(&pk_bytes)))
        .map_err(|e| StraylightError::TransactionFailed(e.to_string()))?;

    Ok(KeypairPaths {
        key_id,
        secret_key_path: sk_path,
        public_key_path: pk_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_decode_rejects_malformed_padding() {
        assert!(base64_decode("AB=C").is_err());
        assert!(base64_decode("AA==AAAA").is_err());
        assert!(base64_decode("AAA").is_err());
        let encoded = base64_encode(b"freeside-ed25519");
        assert_eq!(base64_decode(&encoded).unwrap(), b"freeside-ed25519");
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }
}
