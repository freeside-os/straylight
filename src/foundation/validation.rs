use crate::foundation::error::StraylightError;
use std::path::{Component, Path};

pub fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

pub fn validate_pkg_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('-')
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'+')
    {
        return Err(format!("Invalid package name '{}'", name));
    }
    Ok(())
}

pub fn validate_pkg_version(ver: &str) -> Result<(), String> {
    if ver.is_empty()
        || ver.starts_with('-')
        || ver.starts_with('.')
        || ver.contains("..")
        || ver.contains('/')
        || ver.contains('\\')
        || !ver
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b'~'))
    {
        return Err(format!("Invalid package version '{}'", ver));
    }
    Ok(())
}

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

pub fn validate_tree_hash(hash: &str) -> Result<(), StraylightError> {
    if !(8..=128).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StraylightError::InvalidInput(format!(
            "Invalid tree hash '{}': expected 8-128 hex characters",
            hash
        )));
    }
    Ok(())
}

pub fn validate_generation_name(raw: &str) -> Result<String, StraylightError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StraylightError::InvalidInput(
            "Generation name cannot be empty".to_string(),
        ));
    }
    if trimmed.len() > 64 {
        return Err(StraylightError::InvalidInput(format!(
            "Generation name '{}' exceeds 64 characters",
            trimmed
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(StraylightError::InvalidInput(
            "Generation name cannot contain control characters".to_string(),
        ));
    }
    if trimmed.starts_with("@rootfs")
        || trimmed.parse::<u64>().is_ok()
        || trimmed
            .strip_prefix("gen")
            .is_some_and(|rest| !rest.is_empty() && rest.parse::<u64>().is_ok())
    {
        return Err(StraylightError::InvalidInput(format!(
            "Generation name '{}' cannot resemble a generation number or subvolume ID",
            trimmed
        )));
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_rel_path(path: &str) -> Result<String, String> {
    if path.chars().any(|c| c.is_control()) {
        return Err(format!("Path contains control character: {:?}", path));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| format!("Non-UTF-8 path component in {:?}", path))?;
                parts.push(s.to_string());
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(format!("Unsafe path traversal component in '{}'", path));
            }
        }
    }
    Ok(parts.join("/"))
}

pub fn is_loopback_http(url: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_pkg_version() {
        for ok in [
            "1.3.2",
            "2026.01.01",
            "1.0.0-rc1",
            "1.0_p2",
            "1.0+git1",
            "1.0~beta",
        ] {
            assert!(validate_pkg_version(ok).is_ok(), "expected valid: {}", ok);
        }
        for bad in [
            "",
            ".1.0",
            "-1.0",
            "1..0",
            "1.0/../../etc",
            "1.0\\foo",
            "1.0 2.0",
            "1.0\n",
            "1.0;rm",
        ] {
            assert!(
                validate_pkg_version(bad).is_err(),
                "expected invalid: {}",
                bad
            );
        }
    }

    #[test]
    fn test_is_loopback_http() {
        assert!(is_loopback_http("http://127.0.0.1:8000"));
        assert!(is_loopback_http("http://localhost/repo"));
        assert!(is_loopback_http("http://[::1]:8080/x"));
        assert!(!is_loopback_http("http://localhost.evil.tld/repo"));
        assert!(!is_loopback_http("http://127.0.0.1.nip.io/repo"));
        assert!(!is_loopback_http("http://localhost@evil.tld/repo"));
        assert!(!is_loopback_http("https://127.0.0.1:8000"));
    }

    #[test]
    fn test_validate_generation_name() {
        assert_eq!(validate_generation_name("  stable  ").unwrap(), "stable");
        assert_eq!(
            validate_generation_name("pre-upgrade-2026").unwrap(),
            "pre-upgrade-2026"
        );
        assert!(validate_generation_name("").is_err());
        assert!(validate_generation_name("   ").is_err());
        assert!(validate_generation_name(&"a".repeat(65)).is_err());
        assert!(validate_generation_name("bad\nname").is_err());
        assert!(validate_generation_name("bad\0name").is_err());
        assert!(validate_generation_name("42").is_err());
        assert!(validate_generation_name("gen3").is_err());
        assert!(validate_generation_name("@rootfs_1_abcd").is_err());
    }
}
