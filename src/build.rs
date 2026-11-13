use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

unsafe extern "C" {
    fn geteuid() -> u32;
}

pub fn is_root() -> bool {
    unsafe { geteuid() == 0 }
}

pub fn build_package(package_name: &str, keep_sandbox: bool) -> Result<(), String> {
    // Phase 0: Check privileges and environments
    if !is_root() {
        return Err("Unauthorized: 'straylight build' requires root/sudo privileges to run systemd-nspawn sandboxes.".to_string());
    }

    let packages_dir = std::env::var("STRAYLIGHT_PACKAGES_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_PACKAGES_ROOT environment variable must be set".to_string())?;

    let builder_root = std::env::var("STRAYLIGHT_BUILDER_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_BUILDER_ROOT environment variable must be set".to_string())?;

    let builder_output_root = std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_BUILDER_OUTPUT_ROOT environment variable must be set".to_string())?;

    // Phase 0.5: Resolve and Initialize Sandbox
    let sandbox_tarball = builder_root.join("sandbox-root.tgz");
    let sandbox_dir = builder_root.join("sandbox");

    if !sandbox_dir.exists() {
        if sandbox_tarball.exists() {
            println!("Sandbox directory not found. Extracting from {:?}...", sandbox_tarball);
            fs::create_dir_all(&sandbox_dir)
                .map_err(|e| format!("Failed to create sandbox directory {:?}: {}", sandbox_dir, e))?;
            let status = Command::new("tar")
                .arg("-xzf")
                .arg(&sandbox_tarball)
                .arg("-C")
                .arg(&sandbox_dir)
                .status()
                .map_err(|e| format!("Failed to extract sandbox tarball: {}", e))?;
            if !status.success() {
                return Err(format!("Failed to extract sandbox tarball (exit code: {:?})", status.code()));
            }
            println!("Sandbox extracted successfully to {:?}", sandbox_dir);
        } else {
            return Err(format!(
                "Builder sandbox not found. Expected sandbox at {:?} or tarball at {:?}.\n\
                 Run 'just build-sandbox' in the bootstrap/ directory first.",
                sandbox_dir, sandbox_tarball
            ));
        }
    }

    // Always inject the current host-built fstools into the sandbox.
    // The sandbox must never contain a stale fstools — it's a host-side tool
    // that gets injected fresh before every nspawn build.
    let host_fstools = builder_root.join("fstools");
    let sandbox_fstools = sandbox_dir.join("usr/bin/fstools");
    if host_fstools.exists() {
        println!("  Injecting host fstools into sandbox...");
        fs::copy(&host_fstools, &sandbox_fstools)
            .map_err(|e| format!("Failed to inject fstools into sandbox: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&sandbox_fstools)
                .map_err(|e| format!("Failed to read fstools metadata: {}", e))?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&sandbox_fstools, perms)
                .map_err(|e| format!("Failed to set fstools permissions: {}", e))?;
        }
    } else {
        return Err(format!(
            "Host fstools binary not found at {:?}. Run 'just fstools::build' first.",
            host_fstools
        ));
    }


    // Ensure dynamic linker and libgcc_s.so.1 are present
    {
        let lib_dir = sandbox_dir.join("lib");
        let ld_musl_src = sandbox_dir.join("usr/lib/ld-musl-x86_64.so.1");
        let ld_musl_dst = lib_dir.join("ld-musl-x86_64.so.1");
        if lib_dir.is_dir() && ld_musl_src.exists() && !ld_musl_dst.exists() {
            #[cfg(unix)]
            std::os::unix::fs::symlink("../usr/lib/ld-musl-x86_64.so.1", &ld_musl_dst)
                .map_err(|e| format!("Failed to create ld-musl symlink inside sandbox: {}", e))?;
        }

        let libgcc_sandbox = sandbox_dir.join("usr/lib/libgcc_s.so.1");
        if !libgcc_sandbox.exists() {
            // Ensure destination dir exists regardless of sandbox state
            if let Some(parent) = libgcc_sandbox.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let local_libgcc = builder_root.join("libgcc_s.so.1");
            if local_libgcc.exists() {
                std::fs::copy(&local_libgcc, &libgcc_sandbox)
                    .map_err(|e| format!("Failed to copy local libgcc_s.so.1 to sandbox: {}", e))?;
            } else {
                let host_paths = [
                    "/usr/lib/libgcc_s.so.1",
                    "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
                    "/lib/libgcc_s.so.1",
                    "/lib/x86_64-linux-gnu/libgcc_s.so.1",
                ];
                let found = host_paths.iter().find(|p| std::path::Path::new(p).exists());
                match found {
                    Some(src) => {
                        std::fs::copy(src, &libgcc_sandbox)
                            .map_err(|e| format!("Failed to copy host libgcc_s.so.1 to sandbox: {}", e))?;
                    }
                    None => {
                        println!("  Note: libgcc_s.so.1 not found on host, skipping (sandbox may already have it)");
                    }
                }
            }
        }

        // Also ensure find is present in the sandbox's usr/bin
        let find_sandbox = sandbox_dir.join("usr/bin/find");
        if !find_sandbox.exists() {
            let local_find = builder_root.join("find");
            if local_find.exists() {
                std::fs::copy(&local_find, &find_sandbox)
                    .map_err(|e| format!("Failed to copy local find to sandbox: {}", e))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = std::fs::metadata(&find_sandbox) {
                        let mut perms = meta.permissions();
                        perms.set_mode(0o755);
                        let _ = std::fs::set_permissions(&find_sandbox, perms);
                    }
                }
            }
        }
    }

    // Enforce UsrMerge symlinks in the sandbox
    let usr_sbin = sandbox_dir.join("usr/sbin");
    if usr_sbin.exists() && !usr_sbin.is_symlink() {
        println!("  Enforcing UsrMerge: Merging sandbox usr/sbin into usr/bin...");
        let usr_bin = sandbox_dir.join("usr/bin");
        for entry in fs::read_dir(&usr_sbin).map_err(|e| format!("Failed to read usr/sbin: {}", e))? {
            let entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
            let dest = usr_bin.join(entry.file_name());
            let _ = fs::remove_file(&dest); // overwrite if exists
            fs::copy(entry.path(), &dest)
                .map_err(|e| format!("Failed to copy file {:?} to {:?}: {}", entry.path(), dest, e))?;
        }
        fs::remove_dir_all(&usr_sbin).map_err(|e| format!("Failed to remove usr/sbin: {}", e))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("bin", &usr_sbin)
            .map_err(|e| format!("Failed to create usr/sbin symlink: {}", e))?;
    }

    // Evict stale PEX cache inside sandbox before build.
    // The nspawn container sets PEX_ROOT=/tmp/pex_build, so that's where
    // PEX stores unzipped venvs and installed wheels at runtime.
    let pex_cache = sandbox_dir.join("tmp/pex_build");
    if pex_cache.exists() {
        println!("  Evicting stale PEX cache at {:?}", pex_cache);
        let _ = fs::remove_dir_all(&pex_cache);
    }

    // Delete any existing tarball for the target package in builder_output_root to force rebuild
    if builder_output_root.exists() {

        let prefix = format!("{}-", package_name);
        if let Ok(entries) = fs::read_dir(&builder_output_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with(&prefix) && name_str.ends_with(".tar.gz") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    let mut cmd = build_nspawn_command(
        &sandbox_dir,
        &packages_dir,
        &builder_root,
        &builder_output_root,
        package_name,
        keep_sandbox,
    );

    println!("Spawning systemd-nspawn build for package '{}'...", package_name);
    let status = cmd.status()
        .map_err(|e| format!("Failed to run systemd-nspawn command: {}", e))?;

    if !keep_sandbox {
        println!("=== [straylight] Cleaning up sandbox directory ===");
        let _ = fs::remove_dir_all(&sandbox_dir);
    }

    if !status.success() {
        return Err(format!(
            "Sandbox package build exited with non-zero status: {:?}",
            status.code()
        ));
    }

    Ok(())

}

pub fn build_group(group_name: &str, keep_sandbox: bool) -> Result<(), String> {
    if !is_root() {
        return Err("Unauthorized: 'straylight build' requires root/sudo privileges to run systemd-nspawn sandboxes.".to_string());
    }

    let packages_dir = std::env::var("STRAYLIGHT_PACKAGES_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_PACKAGES_ROOT environment variable must be set".to_string())?;

    let builder_root = std::env::var("STRAYLIGHT_BUILDER_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_BUILDER_ROOT environment variable must be set".to_string())?;

    let builder_output_root = std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_BUILDER_OUTPUT_ROOT environment variable must be set".to_string())?;

    let sandbox_tarball = builder_root.join("sandbox-root.tgz");
    let sandbox_dir = builder_root.join("sandbox");

    if !sandbox_dir.exists() {
        if sandbox_tarball.exists() {
            println!("Sandbox directory not found. Extracting from {:?}...", sandbox_tarball);
            fs::create_dir_all(&sandbox_dir)
                .map_err(|e| format!("Failed to create sandbox directory {:?}: {}", sandbox_dir, e))?;
            let status = Command::new("tar")
                .arg("-xzf")
                .arg(&sandbox_tarball)
                .arg("-C")
                .arg(&sandbox_dir)
                .status()
                .map_err(|e| format!("Failed to extract sandbox tarball: {}", e))?;
            if !status.success() {
                return Err(format!("Failed to extract sandbox tarball (exit code: {:?})", status.code()));
            }
            println!("Sandbox extracted successfully to {:?}", sandbox_dir);
        } else {
            return Err(format!(
                "Builder sandbox not found. Expected sandbox at {:?} or tarball at {:?}.\n\
                 Run 'just build-sandbox' in the bootstrap/ directory first.",
                sandbox_dir, sandbox_tarball
            ));
        }
    }

    // Evict stale PEX cache inside sandbox before build.
    // The nspawn container sets PEX_ROOT=/tmp/pex_build, so that's where
    // PEX stores unzipped venvs and installed wheels at runtime.
    let pex_cache = sandbox_dir.join("tmp/pex_build");
    if pex_cache.exists() {
        println!("  Evicting stale PEX cache at {:?}", pex_cache);
        let _ = fs::remove_dir_all(&pex_cache);
    }

    // Always inject the current host-built fstools into the sandbox.
    // The sandbox must never contain a stale fstools — it's a host-side tool
    // that gets injected fresh before every nspawn build.
    let host_fstools = builder_root.join("fstools");
    let sandbox_fstools = sandbox_dir.join("usr/bin/fstools");
    if host_fstools.exists() {
        println!("  Injecting host fstools into sandbox...");
        fs::copy(&host_fstools, &sandbox_fstools)
            .map_err(|e| format!("Failed to inject fstools into sandbox: {}", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&sandbox_fstools)
                .map_err(|e| format!("Failed to read fstools metadata: {}", e))?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&sandbox_fstools, perms)
                .map_err(|e| format!("Failed to set fstools permissions: {}", e))?;
        }
    } else {
        return Err(format!(
            "Host fstools binary not found at {:?}. Run 'just fstools::build' first.",
            host_fstools
        ));
    }


    // Ensure dynamic linker and libgcc_s.so.1 are present (same as build_package)
    {
        let lib_dir = sandbox_dir.join("lib");
        let ld_musl_src = sandbox_dir.join("usr/lib/ld-musl-x86_64.so.1");
        let ld_musl_dst = lib_dir.join("ld-musl-x86_64.so.1");
        if lib_dir.is_dir() && ld_musl_src.exists() && !ld_musl_dst.exists() {
            #[cfg(unix)]
            std::os::unix::fs::symlink("../usr/lib/ld-musl-x86_64.so.1", &ld_musl_dst)
                .map_err(|e| format!("Failed to create ld-musl symlink inside sandbox: {}", e))?;
        }

        let libgcc_sandbox = sandbox_dir.join("usr/lib/libgcc_s.so.1");
        if !libgcc_sandbox.exists() {
            // Ensure destination dir exists regardless of sandbox state
            if let Some(parent) = libgcc_sandbox.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let local_libgcc = builder_root.join("libgcc_s.so.1");
            if local_libgcc.exists() {
                std::fs::copy(&local_libgcc, &libgcc_sandbox)
                    .map_err(|e| format!("Failed to copy local libgcc_s.so.1 to sandbox: {}", e))?;
            } else {
                let host_paths = [
                    "/usr/lib/libgcc_s.so.1",
                    "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
                    "/lib/libgcc_s.so.1",
                    "/lib/x86_64-linux-gnu/libgcc_s.so.1",
                ];
                let found = host_paths.iter().find(|p| std::path::Path::new(p).exists());
                match found {
                    Some(src) => {
                        std::fs::copy(src, &libgcc_sandbox)
                            .map_err(|e| format!("Failed to copy host libgcc_s.so.1 to sandbox: {}", e))?;
                    }
                    None => {
                        println!("  Note: libgcc_s.so.1 not found on host, skipping (sandbox may already have it)");
                    }
                }
            }
        }
    }

    let mut cmd = build_group_nspawn_command(
        &sandbox_dir,
        &packages_dir,
        &builder_root,
        &builder_output_root,
        group_name,
        keep_sandbox,
    );

    println!("Spawning systemd-nspawn group build for '{}'...", group_name);
    let status = cmd.status()
        .map_err(|e| format!("Failed to run systemd-nspawn command: {}", e))?;

    if !keep_sandbox {
        println!("=== [straylight] Cleaning up sandbox directory ===");
        let _ = fs::remove_dir_all(&sandbox_dir);
    }

    if !status.success() {
        return Err(format!(
            "Sandbox group build exited with non-zero status: {:?}",
            status.code()
        ));
    }

    Ok(())

}

fn build_nspawn_command(
    sandbox_dir: &Path,
    packages_dir: &Path,
    builder_root: &Path,
    builder_output_root: &Path,
    package_name: &str,
    keep_sandbox: bool,
) -> Command {
    let mut cmd = Command::new("systemd-nspawn");
    cmd.arg("-D").arg(sandbox_dir)
       .arg("--bind").arg(format!("{}:/workspace/packages", packages_dir.to_string_lossy()))
       .arg("--bind").arg(format!("{}:/workspace/build", builder_root.to_string_lossy()))
       .arg("--bind").arg(format!("{}:/workspace/packages_output", builder_output_root.to_string_lossy()))
       .arg("--as-pid2")
       .arg("--register=no");

    // Pass environment variables into the container using --setenv
    cmd.arg("--setenv=STRAYLIGHT_PACKAGES_ROOT=/workspace/packages");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_ROOT=/workspace/build");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_OUTPUT_ROOT=/workspace/packages_output");
    cmd.arg("--setenv=PEX_ROOT=/tmp/pex_build");
    cmd.arg("--setenv=PEX_EMIT_WARNINGS=false");

    // Spawn the fstools build command inside the container
    cmd.arg("/usr/bin/fstools")
       .arg("pkg")
       .arg("build")
       .arg("--pkg")
       .arg(package_name)
       .arg("--with-deps");
    if keep_sandbox {
        cmd.arg("--keep-sandbox");
    }
    cmd
}

fn build_group_nspawn_command(
    sandbox_dir: &Path,
    packages_dir: &Path,
    builder_root: &Path,
    builder_output_root: &Path,
    group_name: &str,
    keep_sandbox: bool,
) -> Command {
    let mut cmd = Command::new("systemd-nspawn");
    cmd.arg("-D").arg(sandbox_dir)
       .arg("--bind").arg(format!("{}:/workspace/packages", packages_dir.to_string_lossy()))
       .arg("--bind").arg(format!("{}:/workspace/build", builder_root.to_string_lossy()))
       .arg("--bind").arg(format!("{}:/workspace/packages_output", builder_output_root.to_string_lossy()))
       .arg("--as-pid2")
       .arg("--register=no");

    // Pass environment variables into the container using --setenv
    cmd.arg("--setenv=STRAYLIGHT_PACKAGES_ROOT=/workspace/packages");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_ROOT=/workspace/build");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_OUTPUT_ROOT=/workspace/packages_output");
    cmd.arg("--setenv=PEX_ROOT=/tmp/pex_build");
    cmd.arg("--setenv=PEX_EMIT_WARNINGS=false");

    // Spawn the fstools build --group command inside the container
    cmd.arg("/usr/bin/fstools")
       .arg("pkg")
       .arg("build")
       .arg("--group")
       .arg(group_name);
    if keep_sandbox {
        cmd.arg("--keep-sandbox");
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_nspawn_command() {
        let sandbox_dir = Path::new("/tmp/sandbox");
        let packages_dir = Path::new("/tmp/packages");
        let builder_root = Path::new("/tmp/build");
        let builder_output_root = Path::new("/tmp/packages_output");
        let package_name = "test-pkg";

        let cmd = build_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            package_name,
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        // Check sandbox dir argument
        assert!(args.contains(&"-D".to_string()));
        let d_idx = args.iter().position(|r| r == "-D").unwrap();
        assert_eq!(args[d_idx + 1], "/tmp/sandbox");

        // Check binds
        assert!(args.contains(&"--bind".to_string()));
        assert!(args.contains(&"/tmp/packages:/workspace/packages".to_string()));
        assert!(args.contains(&"/tmp/build:/workspace/build".to_string()));
        assert!(args.contains(&"/tmp/packages_output:/workspace/packages_output".to_string()));

        assert!(args.contains(&"--register=no".to_string()));

        // Check fstools call
        assert!(args.contains(&"/usr/bin/fstools".to_string()));
        assert!(args.contains(&"pkg".to_string()));
        assert!(args.contains(&"build".to_string()));
        assert!(args.contains(&"--pkg".to_string()));
        assert!(args.contains(&"test-pkg".to_string()));
        assert!(args.contains(&"--with-deps".to_string()));
        assert!(!args.contains(&"--keep-sandbox".to_string()));

        // Test with keep_sandbox = true
        let cmd_keep = build_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            package_name,
            true,
        );
        let args_keep: Vec<String> = cmd_keep.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args_keep.contains(&"--keep-sandbox".to_string()));
    }

    #[test]
    fn test_build_group_nspawn_command() {
        let sandbox_dir = Path::new("/tmp/sandbox");
        let packages_dir = Path::new("/tmp/packages");
        let builder_root = Path::new("/tmp/build");
        let builder_output_root = Path::new("/tmp/packages_output");
        let group_name = "test-group";

        let cmd = build_group_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            group_name,
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        // Check sandbox dir argument
        assert!(args.contains(&"-D".to_string()));
        let d_idx = args.iter().position(|r| r == "-D").unwrap();
        assert_eq!(args[d_idx + 1], "/tmp/sandbox");

        // Check binds
        assert!(args.contains(&"--bind".to_string()));
        assert!(args.contains(&"/tmp/packages:/workspace/packages".to_string()));
        assert!(args.contains(&"/tmp/build:/workspace/build".to_string()));
        assert!(args.contains(&"/tmp/packages_output:/workspace/packages_output".to_string()));

        assert!(args.contains(&"--register=no".to_string()));

        // Check fstools call
        assert!(args.contains(&"/usr/bin/fstools".to_string()));
        assert!(args.contains(&"pkg".to_string()));
        assert!(args.contains(&"build".to_string()));
        assert!(args.contains(&"--group".to_string()));
        assert!(args.contains(&"test-group".to_string()));
        assert!(!args.contains(&"--keep-sandbox".to_string()));

        // Test with keep_sandbox = true
        let cmd_keep = build_group_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            group_name,
            true,
        );
        let args_keep: Vec<String> = cmd_keep.get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args_keep.contains(&"--keep-sandbox".to_string()));
    }
}

