use crate::adapters::btrfs::STAGING_SUBVOL_NAME;
use crate::foundation::atomic_fs::load_toml;
use crate::generation::paths::SyncPaths;
use crate::generation::ports::{PoolGenerationMeta, PoolInspection, SystemBackend};
use crate::generation::query::{
    read_all_manifests_from_db, read_pkg_files_from_root, read_pkg_manifest_from_db,
};
use crate::generation::state::InstalledState;
use crate::package::manifest::PackageManifest;
use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::UNIX_EPOCH;

pub struct MockBackend {
    pub pool_dir: PathBuf,
    pub active: String,
    pub default_subvol: String,
    pub generations: Vec<String>,
}

impl MockBackend {
    pub fn new(pool_dir: PathBuf, active: &str) -> Self {
        fs::create_dir_all(pool_dir.join(active)).unwrap();
        Self {
            pool_dir,
            active: active.to_string(),
            default_subvol: active.to_string(),
            generations: vec![active.to_string()],
        }
    }
}

pub fn make_test_paths(dir: &Path, state_toml: PathBuf) -> SyncPaths {
    SyncPaths {
        packages_toml: dir.join("etc/freeside/packages.toml"),
        repos_toml: dir.join("etc/freeside/repos.toml"),
        state_toml,
        cache_dir: dir.join("var/cache/straylight/packages"),
        sync_state_wal: dir.join("var/lib/freeside/sync-state.toml"),
        repo_state_toml: dir.join("var/lib/freeside/repo-state.toml"),
        pinned_gens_toml: dir.join("var/lib/freeside/pinned-generations.toml"),
        gen_names_toml: dir.join("var/lib/freeside/generation-names.toml"),
        straylightd_toml: dir.join("etc/freeside/straylightd.toml"),
        boot_uki_dir: dir.join("boot/EFI/freeside"),
        boot_entries_dir: dir.join("boot/loader/entries"),
        lock_file: dir.join("run/straylight/sync.lock"),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &to)?;
        } else if ty.is_symlink() {
            let target = fs::read_link(entry.path())?;
            std::os::unix::fs::symlink(target, to)?;
        } else {
            fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}

fn dir_size_recursive(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(ty) = entry.file_type() else {
            continue;
        };
        if ty.is_dir() {
            total += dir_size_recursive(&entry.path());
        } else if let Ok(m) = entry.metadata() {
            total += m.len();
        }
    }
    total
}

impl SystemBackend for MockBackend {
    fn active_subvolume(&self) -> Result<String, String> {
        Ok(self.active.clone())
    }

    fn default_subvolume(&self) -> Result<String, String> {
        Ok(self.default_subvol.clone())
    }

    fn read_generation_state(&self, gen_name: &str) -> Result<Option<InstalledState>, String> {
        let p = self
            .pool_dir
            .join(gen_name)
            .join("usr/lib/freeside/state.toml");
        if !p.exists() {
            return Ok(None);
        }
        load_toml(&p).map(Some)
    }

    fn read_generation_pkg_manifest(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<PackageManifest>, String> {
        let db_dir = self.pool_dir.join(gen_name).join("usr/lib/freeside/db");
        Ok(read_pkg_manifest_from_db(&db_dir, pkg_name))
    }

    fn read_generation_all_manifests(
        &self,
        gen_name: &str,
    ) -> Result<BTreeMap<String, PackageManifest>, String> {
        let db_dir = self.pool_dir.join(gen_name).join("usr/lib/freeside/db");
        Ok(read_all_manifests_from_db(&db_dir))
    }

    fn read_generation_pkg_files(
        &self,
        gen_name: &str,
        pkg_name: &str,
    ) -> Result<Option<(Vec<String>, u64)>, String> {
        let gen_root = self.pool_dir.join(gen_name);
        Ok(read_pkg_files_from_root(&gen_root, pkg_name))
    }

    fn list_generations(&self) -> Result<Vec<String>, String> {
        Ok(self.generations.clone())
    }

    fn inspect_pool(&self) -> Result<PoolInspection, String> {
        let has_staging = self.pool_dir.join(STAGING_SUBVOL_NAME).exists();
        let mut generations = Vec::new();
        for name in &self.generations {
            let p = self.pool_dir.join(name);
            let sz = dir_size_recursive(&p);
            let created_at = fs::metadata(&p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let state = self.read_generation_state(name).ok().flatten();
            generations.push(PoolGenerationMeta {
                name: name.clone(),
                state,
                created_at,
                total_bytes: Some(sz),
                exclusive_bytes: Some(sz),
            });
        }
        Ok(PoolInspection {
            generations,
            has_staging,
        })
    }

    fn set_default_generation(&mut self, name: &str) -> Result<(), String> {
        if !self.generations.iter().any(|g| g == name) {
            return Err(format!("Generation '{}' not found", name));
        }
        self.default_subvol = name.to_string();
        Ok(())
    }

    fn stage_next_generation(&mut self, active_subvol: &str) -> Result<PathBuf, String> {
        let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
        if next.exists() {
            fs::remove_dir_all(&next).unwrap();
        }
        copy_dir_recursive(&self.pool_dir.join(active_subvol), &next)
            .map_err(|e| format!("mock snapshot failed: {}", e))?;
        Ok(next)
    }

    fn commit_generation(&mut self, next_name: &str) -> Result<(), String> {
        let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
        let target = self.pool_dir.join(next_name);
        fs::rename(&next, &target).map_err(|e| format!("mock rename failed: {}", e))?;
        self.generations.push(next_name.to_string());
        self.default_subvol = next_name.to_string();
        Ok(())
    }

    fn cleanup_staging(&mut self) -> Result<Vec<String>, String> {
        let next = self.pool_dir.join(STAGING_SUBVOL_NAME);
        if next.exists() {
            fs::remove_dir_all(&next).unwrap();
            return Ok(vec![STAGING_SUBVOL_NAME.to_string()]);
        }
        Ok(vec![])
    }

    fn delete_generation(&mut self, name: &str) -> Result<(), String> {
        self.generations.retain(|g| g != name);
        let p = self.pool_dir.join(name);
        if p.exists() {
            fs::remove_dir_all(p).unwrap();
        }
        Ok(())
    }
}

pub fn build_pkg_tarball_bytes(
    name: &str,
    version: &str,
    bin_rel: &str,
    content: &[u8],
) -> (Vec<u8>, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let file_hash = format!("{:x}", Sha256::digest(content));
    let manifest = format!(
        "[package]\nname = \"{}\"\nversion = \"{}\"\ndescription = \"{}\"\ndependencies = []\n",
        name, version, name
    );
    let files_toml = format!(
        "[[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0755\"\nuid = {}\ngid = {}\n",
        bin_rel,
        file_hash,
        content.len(),
        uid,
        gid
    );

    let mut buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut buf, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let mut h = tar::Header::new_gnu();
        h.set_size(manifest.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "meta/package.manifest", manifest.as_bytes())
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_size(files_toml.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "meta/files.toml", files_toml.as_bytes())
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_size(content.len() as u64);
        h.set_mode(0o755);
        h.set_uid(uid as u64);
        h.set_gid(gid as u64);
        h.set_cksum();
        builder.append_data(&mut h, bin_rel, content).unwrap();
        builder.finish().unwrap();
    }
    let tarball_sha = format!("{:x}", Sha256::digest(&buf));
    (buf, tarball_sha)
}

pub fn build_dir_and_file_tarball_bytes(
    name: &str,
    version: &str,
    dir_rel: &str,
    dir_mode: u32,
    file_rel: &str,
    content: &[u8],
) -> (Vec<u8>, String) {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let file_hash = format!("{:x}", Sha256::digest(content));
    let manifest = format!(
        "[package]\nname = \"{}\"\nversion = \"{}\"\ndescription = \"{}\"\ndependencies = []\n",
        name, version, name
    );
    let files_toml = format!(
        "[[files]]\npath = \"./{}\"\ntype = \"dir\"\nmode = \"{:04o}\"\nuid = {}\ngid = {}\n\n\
         [[files]]\npath = \"./{}\"\ntype = \"file\"\nsha256 = \"{}\"\nsize = {}\nmode = \"0644\"\nuid = {}\ngid = {}\n",
        dir_rel,
        dir_mode,
        uid,
        gid,
        file_rel,
        file_hash,
        content.len(),
        uid,
        gid
    );

    let mut buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut buf, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let mut h = tar::Header::new_gnu();
        h.set_size(manifest.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "meta/package.manifest", manifest.as_bytes())
            .unwrap();

        let mut h = tar::Header::new_gnu();
        h.set_size(files_toml.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_data(&mut h, "meta/files.toml", files_toml.as_bytes())
            .unwrap();

        let mut dh = tar::Header::new_gnu();
        dh.set_entry_type(tar::EntryType::Directory);
        dh.set_size(0);
        dh.set_mode(dir_mode);
        dh.set_uid(uid as u64);
        dh.set_gid(gid as u64);
        dh.set_cksum();
        builder
            .append_data(&mut dh, dir_rel, std::io::empty())
            .unwrap();

        let mut fh = tar::Header::new_gnu();
        fh.set_size(content.len() as u64);
        fh.set_mode(0o644);
        fh.set_uid(uid as u64);
        fh.set_gid(gid as u64);
        fh.set_cksum();
        builder.append_data(&mut fh, file_rel, content).unwrap();
        builder.finish().unwrap();
    }
    let tarball_sha = format!("{:x}", Sha256::digest(&buf));
    (buf, tarball_sha)
}

pub fn spawn_mock_http(
    routes: HashMap<String, Vec<u8>>,
) -> (String, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();

    let handle = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut req_buf = [0u8; 4096];
                    let _ = stream.set_nonblocking(false);
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req_str
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if let Some(body) = routes.get(path) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(body);
                    } else {
                        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{}", addr), stop, handle)
}
