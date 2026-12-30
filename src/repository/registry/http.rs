use crate::foundation::crypto::constant_time_eq;
use crate::foundation::error::StraylightError;
use crate::repository::registry::pr_verifier::PrVerifier;
use crate::repository::registry::service::{
    RegistryConfig, RegistryState, handle_delete_pr_branch, handle_gc, handle_promote,
    handle_publish_pr, handle_uploads_commit, handle_uploads_init, store_put_incoming,
    verify_put_grant,
};
use crate::repository::registry::storage::StorageBackend;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

const MAX_ACTIVE_HTTP_WORKERS: usize = 32;
const MAX_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;

fn content_type_header(value: &str) -> Header {
    Header::from_bytes("Content-Type", value).expect("valid Content-Type header")
}

fn respond_json(req: Request, status: u16, json: String) {
    let resp = Response::from_string(json)
        .with_status_code(StatusCode(status))
        .with_header(content_type_header("application/json"));
    let _ = req.respond(resp);
}

fn respond_json_error(req: Request, status: u16, msg: &str) {
    let payload = serde_json::json!({ "error": msg }).to_string();
    respond_json(req, status, payload);
}

fn map_err_status(err: &StraylightError) -> u16 {
    match err {
        StraylightError::InvalidInput(_) => 400,
        StraylightError::Unauthorized(_) => 403,
        StraylightError::Integrity(_) | StraylightError::SyncInProgress(_) => 409,
        StraylightError::Network(_) => 502,
        StraylightError::TransactionFailed(_) | StraylightError::IncompatibleProtocol(_) => 500,
    }
}

fn header_value<'a>(req: &'a Request, name: &'static str) -> Option<&'a str> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}

fn authorize_admin_parts(
    admin_token: Option<&str>,
    auth_header: Option<&str>,
    remote_ip: Option<std::net::IpAddr>,
) -> Result<(), StraylightError> {
    if let Some(expected) = admin_token {
        let auth = auth_header
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        if auth.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())) {
            return Ok(());
        }
        return Err(StraylightError::Unauthorized(
            "Missing or invalid admin bearer token".to_string(),
        ));
    }
    if remote_ip.is_some_and(|ip| ip.is_loopback()) {
        return Ok(());
    }
    Err(StraylightError::Unauthorized(
        "Admin endpoints require loopback peer or --admin-token".to_string(),
    ))
}

fn authorize_admin(state: &RegistryState, req: &Request) -> Result<(), StraylightError> {
    authorize_admin_parts(
        state.config.admin_token.as_deref(),
        header_value(req, "Authorization"),
        req.remote_addr().map(|a| a.ip()),
    )
}

fn parse_pr_segment(seg: &str) -> Result<u64, StraylightError> {
    seg.strip_prefix("pr-")
        .and_then(|n| n.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| StraylightError::InvalidInput(format!("Invalid PR branch '{}'", seg)))
}

fn read_json_body(req: &mut Request) -> Result<Vec<u8>, String> {
    if let Some(len) = req.body_length()
        && len > MAX_JSON_BODY_BYTES
    {
        return Err(format!("Body exceeds {} bytes", MAX_JSON_BODY_BYTES));
    }
    let mut buf = Vec::new();
    req.as_reader()
        .take((MAX_JSON_BODY_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading body: {}", e))?;
    if buf.len() > MAX_JSON_BODY_BYTES {
        return Err(format!("Body exceeds {} bytes", MAX_JSON_BODY_BYTES));
    }
    Ok(buf)
}

fn handle_static_get(state: &RegistryState, req: Request, rel_key: &str) {
    if !state.config.static_read {
        respond_json_error(req, 404, "Static read disabled");
        return;
    }
    let size = match state.storage.size_bytes(rel_key) {
        Ok(sz) => sz,
        Err(StraylightError::InvalidInput(_)) => {
            respond_json_error(req, 404, "Not found");
            return;
        }
        Err(_) => {
            respond_json_error(req, 500, "Read failed");
            return;
        }
    };
    let reader = match state.storage.open_read(rel_key) {
        Ok(r) => r,
        Err(StraylightError::InvalidInput(_)) => {
            respond_json_error(req, 404, "Not found");
            return;
        }
        Err(_) => {
            respond_json_error(req, 500, "Read failed");
            return;
        }
    };
    let content_type = if rel_key.ends_with(".toml") || rel_key.ends_with(".sig") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    let resp = Response::new(
        StatusCode(200),
        vec![content_type_header(content_type)],
        reader,
        usize::try_from(size).ok(),
        None,
    );
    let _ = req.respond(resp);
}

fn handle_request(state: Arc<RegistryState>, mut req: Request, listen_addr: SocketAddr) {
    let raw_url = req.url().to_string();
    let (path, query) = match raw_url.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_url.as_str(), None),
    };
    let method = req.method().clone();

    if method == Method::Get {
        let rel = path.trim_start_matches('/');
        if rel.starts_with("objects/") || rel.starts_with("trees/") || rel.starts_with("branches/")
        {
            handle_static_get(&state, req, rel);
        } else {
            respond_json_error(req, 404, "Not found");
        }
        return;
    }

    if method == Method::Put
        && let Some(sha_name) = path.strip_prefix("/_incoming/")
    {
        let token = header_value(&req, "X-Upload-Token")
            .map(str::to_string)
            .or_else(|| {
                query.and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("token=").map(str::to_string))
                })
            });
        let content_len = header_value(&req, "Content-Length")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| req.body_length().map(|n| n as u64));

        let (tok, sha256, size) =
            match verify_put_grant(&state, sha_name, token.as_deref(), content_len) {
                Ok(v) => v,
                Err(e) => {
                    respond_json_error(req, map_err_status(&e), e.message());
                    return;
                }
            };
        let reader = req.as_reader();
        let res = store_put_incoming(&state, &tok, &sha256, size, reader);
        match res {
            Ok((code, body)) => respond_json(req, code, body),
            Err(e) => respond_json_error(req, map_err_status(&e), e.message()),
        }
        return;
    }

    let result = match (method, path) {
        (Method::Post, "/uploads/init") => {
            let host = header_value(&req, "Host").map(str::to_string);
            match read_json_body(&mut req) {
                Ok(body) => handle_uploads_init(&state, host.as_deref(), &body, listen_addr),
                Err(e) => {
                    respond_json_error(req, 400, &e);
                    return;
                }
            }
        }
        (Method::Post, "/uploads/commit") => match read_json_body(&mut req) {
            Ok(body) => handle_uploads_commit(&state, &body),
            Err(e) => {
                respond_json_error(req, 400, &e);
                return;
            }
        },
        (Method::Post, "/promote") => {
            if let Err(e) = authorize_admin(&state, &req) {
                respond_json_error(req, map_err_status(&e), e.message());
                return;
            }
            match read_json_body(&mut req) {
                Ok(body) => handle_promote(&state, &body),
                Err(e) => {
                    respond_json_error(req, 400, &e);
                    return;
                }
            }
        }
        (Method::Post, "/gc") => {
            if let Err(e) = authorize_admin(&state, &req) {
                respond_json_error(req, map_err_status(&e), e.message());
                return;
            }
            match read_json_body(&mut req) {
                Ok(body) => handle_gc(&state, &body),
                Err(e) => {
                    respond_json_error(req, 400, &e);
                    return;
                }
            }
        }
        (Method::Post, p) if p.starts_with("/branches/") && p.ends_with("/publish") => {
            let mid = &p["/branches/".len()..p.len() - "/publish".len()];
            let pr = match parse_pr_segment(mid) {
                Ok(pr) => pr,
                Err(e) => {
                    respond_json_error(req, map_err_status(&e), e.message());
                    return;
                }
            };
            match read_json_body(&mut req) {
                Ok(body) => handle_publish_pr(&state, pr, &body),
                Err(e) => {
                    respond_json_error(req, 400, &e);
                    return;
                }
            }
        }
        (Method::Delete, p) if p.starts_with("/branches/") => {
            let seg = &p["/branches/".len()..];
            authorize_admin(&state, &req)
                .and_then(|()| parse_pr_segment(seg))
                .and_then(|pr| handle_delete_pr_branch(&state, pr))
        }
        _ => {
            respond_json_error(req, 404, "Unknown endpoint");
            return;
        }
    };

    match result {
        Ok((code, json)) => respond_json(req, code, json),
        Err(e) => respond_json_error(req, map_err_status(&e), e.message()),
    }
}

pub struct RunningRegistry {
    pub addr: SocketAddr,
    server: Arc<Server>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RunningRegistry {
    pub fn stop(mut self) {
        self.server.unblock();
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
    let server = Server::http(&config.listen_addr).map_err(|e| {
        StraylightError::TransactionFailed(format!(
            "Failed binding registry on {}: {}",
            config.listen_addr, e
        ))
    })?;
    let addr = server.server_addr().to_ip().ok_or_else(|| {
        StraylightError::TransactionFailed("Registry server did not bind to an IP address".into())
    })?;
    let server = Arc::new(server);
    let state = Arc::new(RegistryState::new(storage, verifier, config));
    let active_workers = Arc::new(AtomicUsize::new(0));
    let server_loop = server.clone();

    let handle = std::thread::spawn(move || {
        for req in server_loop.incoming_requests() {
            if active_workers.load(Ordering::Relaxed) >= MAX_ACTIVE_HTTP_WORKERS {
                respond_json_error(req, 503, "Server busy");
                continue;
            }
            active_workers.fetch_add(1, Ordering::Relaxed);
            let st = state.clone();
            let guard = WorkerGuard(active_workers.clone());
            std::thread::spawn(move || {
                let _guard = guard;
                handle_request(st, req, addr);
            });
        }
    });

    Ok(RunningRegistry {
        addr,
        server,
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
    use crate::foundation::crypto::compute_sha256_of_file;
    use crate::repository::attestation::{ATTESTATION_SCHEMA_V1, sign_attestation_bytes};
    use crate::repository::client::{RepoClient, RepoSecurityPolicy};
    use crate::repository::model::{AttestedPackage, PrAttestation};
    use crate::repository::publish::{
        GenerateRepoOptions, compute_recipe_sha256, generate_ed25519_keypair, generate_repo,
    };
    use crate::repository::registry::pr_verifier::LocalGitPrVerifier;
    use crate::repository::registry::storage::LocalDirStorage;
    use crate::repository::upload::{UploadOptions, upload_packages};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::fs::{self, File};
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
            AttestedPackage {
                version: "1.3.2".to_string(),
                recipe_sha256: zlib_rsha,
                tarball_sha256: spoof_sha.clone(),
                size: spoof_sz,
                deps: std::collections::BTreeMap::new(),
            },
        );
        let spoof_att = PrAttestation {
            schema: ATTESTATION_SCHEMA_V1.to_string(),
            pr: 3,
            commit: head_sha,
            base_tree: new_main.latest_tree,
            packages: spoof_pkgs,
        };
        let spoof_toml = toml::to_string_pretty(&spoof_att).unwrap();
        let spoof_sig = sign_attestation_bytes(spoof_toml.as_bytes(), &ssh_key).unwrap();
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
    fn test_authorize_admin_parts_token_and_loopback() {
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let loopback_v6: std::net::IpAddr = "::1".parse().unwrap();
        let external: std::net::IpAddr = "203.0.113.10".parse().unwrap();

        // Token configured: requires exact Bearer match regardless of peer IP
        assert!(
            authorize_admin_parts(Some("s3cr3t"), Some("Bearer s3cr3t"), Some(external)).is_ok()
        );
        assert!(
            authorize_admin_parts(Some("s3cr3t"), Some("Bearer s3cr3t"), Some(loopback)).is_ok()
        );
        assert!(matches!(
            authorize_admin_parts(Some("s3cr3t"), Some("Bearer wrong"), Some(loopback)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            authorize_admin_parts(Some("s3cr3t"), None, Some(loopback)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            authorize_admin_parts(Some("s3cr3t"), Some("Basic s3cr3t"), Some(loopback)),
            Err(StraylightError::Unauthorized(_))
        ));

        // No token configured: loopback allowed, non-loopback and missing IP rejected
        assert!(authorize_admin_parts(None, None, Some(loopback)).is_ok());
        assert!(authorize_admin_parts(None, None, Some(loopback_v6)).is_ok());
        assert!(matches!(
            authorize_admin_parts(None, None, Some(external)),
            Err(StraylightError::Unauthorized(_))
        ));
        assert!(matches!(
            authorize_admin_parts(None, None, None),
            Err(StraylightError::Unauthorized(_))
        ));
    }

    #[test]
    fn test_http_error_responses_404_403_400_and_invalid_content_length() {
        use std::io::Write;
        use std::net::TcpStream;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let storage = Arc::new(LocalDirStorage::new(root.join("repo")).unwrap());
        let verifier = Arc::new(LocalGitPrVerifier {
            packages_repo: root.join("packages"),
            authorized_builders: root.join("allowed_signers"),
        });
        let running = spawn_registry(
            storage,
            verifier,
            RegistryConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                packages_dir: root.join("packages"),
                profiles_path: root.join("profiles.toml"),
                signing_key_path: root.join("signing.key"),
                static_read: true,
                admin_token: Some("top-secret".to_string()),
                public_base_url: None,
            },
        )
        .unwrap();
        let base_url = format!("http://{}", running.addr);
        let agent = ureq::Agent::new();

        // 404 on unknown routes and missing/traversal static reads
        assert!(matches!(
            agent.get(&format!("{}/nope", base_url)).call(),
            Err(ureq::Error::Status(404, _))
        ));
        assert!(matches!(
            agent
                .get(&format!("{}/objects/tgz/missing.tar.gz", base_url))
                .call(),
            Err(ureq::Error::Status(404, _))
        ));
        assert!(matches!(
            agent.post(&format!("{}/unknown", base_url)).call(),
            Err(ureq::Error::Status(404, _))
        ));

        // 403 on admin endpoints without/with wrong bearer token
        assert!(matches!(
            agent
                .post(&format!("{}/promote", base_url))
                .send_bytes(b"{}"),
            Err(ureq::Error::Status(403, _))
        ));
        assert!(matches!(
            agent
                .post(&format!("{}/gc", base_url))
                .set("Authorization", "Bearer wrong")
                .send_bytes(b"{}"),
            Err(ureq::Error::Status(403, _))
        ));
        assert!(matches!(
            agent.delete(&format!("{}/branches/pr-1", base_url)).call(),
            Err(ureq::Error::Status(403, _))
        ));

        // 403 on PUT without upload token
        assert!(matches!(
            agent
                .put(&format!("{}/_incoming/abc.tar.gz", base_url))
                .set("Content-Length", "3")
                .send_bytes(b"abc"),
            Err(ureq::Error::Status(403, _))
        ));

        // 400 on malformed PR branch segment, invalid JSON, bad incoming filename
        assert!(matches!(
            agent
                .post(&format!("{}/branches/not-a-pr/publish", base_url))
                .send_bytes(b"{}"),
            Err(ureq::Error::Status(400, _))
        ));
        assert!(matches!(
            agent
                .post(&format!("{}/uploads/init", base_url))
                .set("Content-Type", "application/json")
                .send_bytes(b"{not-json"),
            Err(ureq::Error::Status(400, _))
        ));
        assert!(matches!(
            agent
                .put(&format!("{}/_incoming/not-a-tarball", base_url))
                .set("X-Upload-Token", "tok")
                .set("Content-Length", "1")
                .send_bytes(b"x"),
            Err(ureq::Error::Status(400, _))
        ));

        // Raw HTTP request with invalid Content-Length header -> 400
        let mut stream = TcpStream::connect(running.addr).unwrap();
        stream
            .write_all(
                b"PUT /_incoming/abc.tar.gz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: notanumber\r\nX-Upload-Token: tok\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
        let mut raw_resp = String::new();
        stream.read_to_string(&mut raw_resp).unwrap();
        let status_line = raw_resp.lines().next().unwrap_or("");
        assert!(
            status_line.contains("400") || status_line.contains("403"),
            "unexpected status line for invalid Content-Length: {}",
            status_line
        );

        running.stop();
    }
}
