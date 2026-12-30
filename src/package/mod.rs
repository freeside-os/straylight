pub mod applier;
pub mod archive;
pub mod cache;
pub mod ledger;
pub mod manifest;
pub mod triggers;

pub use applier::{
    InstallReport, RemoveReport, apply_package_tarball, apply_package_tarball_with_meta,
    remove_package,
};
pub use archive::verify_tarball_integrity;
pub use cache::{
    import_tarball_stream_to_cache, install_package, install_package_with_root,
    register_local_package_with_sha,
};
pub use ledger::{
    FileDriftRecord, LedgerEntry, LedgerEntryType, ParsedLedger, format_pkg_files_ledger,
    ledger_entries_from_tarball, parse_pkg_files_ledger, verify_ledger_against_root,
};
pub use manifest::*;
pub use triggers::{TriggerDef, TriggerFile, glob_match, load_triggers, run_matching_triggers};

#[cfg(test)]
pub(crate) mod test_helpers {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    pub(crate) fn test_uid_gid() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    /// Create a unique temporary directory under the workspace for test isolation.
    pub(crate) fn make_test_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test_tmp");
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{}_{}_{}", name, std::process::id(), seq));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("cleanup old test dir");
        }
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    /// Build a minimal valid package tarball in memory and write it to `dest`.
    /// Returns the SHA256 hex hash and size of the single payload file.
    pub(crate) fn create_test_tarball(
        dest: &Path,
        pkg_name: &str,
        pkg_version: &str,
        file_content: &[u8],
    ) -> (String, u64) {
        let file_hash = {
            let mut h = Sha256::new();
            h.update(file_content);
            crate::foundation::crypto::encode_hex(&h.finalize())
        };

        let manifest = format!(
            "[package]\nname = \"{}\"\nversion = \"{}\"\n\
             description = \"test package\"\ndependencies = []\n",
            pkg_name, pkg_version
        );
        let (uid, gid) = test_uid_gid();
        let files_toml = format!(
            "[[files]]\npath = \"./usr/bin/hello\"\nsha256 = \"{}\"\n\
             size = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
            file_hash,
            file_content.len(),
            uid,
            gid,
        );

        let out_file = File::create(dest).expect("create tarball");
        let enc = GzEncoder::new(out_file, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let manifest_bytes = manifest.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(manifest_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "meta/package.manifest", manifest_bytes)
            .expect("append manifest");

        let files_bytes = files_toml.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(files_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "meta/files.toml", files_bytes)
            .expect("append files.toml");

        let mut header = tar::Header::new_gnu();
        header.set_size(file_content.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/bin/hello", file_content)
            .expect("append payload");

        builder.finish().expect("finish tarball");
        (file_hash, file_content.len() as u64)
    }
}
