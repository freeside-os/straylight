use crate::builder::sandbox::{SandboxOptions, assemble_sandbox_from_packages};
use crate::foundation::config::SandboxMode;
use crate::foundation::validation::is_root;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn build_package(
    package_name: &str,
    keep_sandbox: bool,
    sandbox_opts: &SandboxOptions,
) -> Result<(), String> {
    let fstools_args = ["--pkg", package_name, "--with-deps"];
    run_sandbox_build(
        &fstools_args,
        &format!("package '{}'", package_name),
        "Sandbox package build",
        Some(package_name),
        keep_sandbox,
        sandbox_opts,
    )
}

pub fn build_group(
    group_name: &str,
    keep_sandbox: bool,
    sandbox_opts: &SandboxOptions,
) -> Result<(), String> {
    let fstools_args = ["--group", group_name];
    run_sandbox_build(
        &fstools_args,
        &format!("group '{}'", group_name),
        "Sandbox group build",
        None,
        keep_sandbox,
        sandbox_opts,
    )
}

pub fn build_dependents(
    package_name: &str,
    keep_sandbox: bool,
    sandbox_opts: &SandboxOptions,
) -> Result<(), String> {
    let fstools_args = ["--dependents", package_name];
    run_sandbox_build(
        &fstools_args,
        &format!("dependents of '{}'", package_name),
        "Sandbox dependents build",
        None,
        keep_sandbox,
        sandbox_opts,
    )
}

pub fn build_stale(keep_sandbox: bool, sandbox_opts: &SandboxOptions) -> Result<(), String> {
    let fstools_args = ["--stale"];
    run_sandbox_build(
        &fstools_args,
        "stale packages",
        "Sandbox stale build",
        None,
        keep_sandbox,
        sandbox_opts,
    )
}

fn run_sandbox_build(
    fstools_args: &[&str],
    target_label: &str,
    error_prefix: &str,
    force_rebuild_pkg: Option<&str>,
    keep_sandbox: bool,
    sandbox_opts: &SandboxOptions,
) -> Result<(), String> {
    // Phase 0: Check privileges and environments
    if !is_root() {
        return Err("Unauthorized: 'straylight pkg build' requires root/sudo privileges to run systemd-nspawn sandboxes.".to_string());
    }

    let packages_dir = std::env::var("STRAYLIGHT_PACKAGES_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_PACKAGES_ROOT environment variable must be set".to_string())?;

    let builder_root = std::env::var("STRAYLIGHT_BUILDER_ROOT")
        .map(PathBuf::from)
        .map_err(|_| "STRAYLIGHT_BUILDER_ROOT environment variable must be set".to_string())?;

    let builder_output_root = std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
        .map(PathBuf::from)
        .map_err(|_| {
            "STRAYLIGHT_BUILDER_OUTPUT_ROOT environment variable must be set".to_string()
        })?;

    // Phase 0.5: Resolve and Initialize Sandbox
    let sandbox_tarball = builder_root.join("sandbox-root.tgz");
    let sandbox_dir = builder_root.join("sandbox");

    if !sandbox_dir.join("usr/bin").is_dir() {
        if sandbox_dir.exists() {
            println!("Detected incomplete sandbox directory; cleaning before re-extraction...");
            fs::remove_dir_all(&sandbox_dir).map_err(|e| {
                format!(
                    "Failed to remove incomplete sandbox directory {:?}: {}",
                    sandbox_dir, e
                )
            })?;
        }
        match sandbox_opts.mode {
            SandboxMode::Tarball => {
                if sandbox_tarball.exists() {
                    println!(
                        "Sandbox directory not found. Extracting from {:?}...",
                        sandbox_tarball
                    );
                    fs::create_dir_all(&sandbox_dir).map_err(|e| {
                        format!(
                            "Failed to create sandbox directory {:?}: {}",
                            sandbox_dir, e
                        )
                    })?;
                    let status = Command::new("tar")
                        .arg("-xzf")
                        .arg(&sandbox_tarball)
                        .arg("-C")
                        .arg(&sandbox_dir)
                        .status()
                        .map_err(|e| format!("Failed to extract sandbox tarball: {}", e))?;
                    if !status.success() {
                        let _ = fs::remove_dir_all(&sandbox_dir);
                        return Err(format!(
                            "Failed to extract sandbox tarball (exit code: {:?})",
                            status.code()
                        ));
                    }
                    println!("Sandbox extracted successfully to {:?}", sandbox_dir);
                } else {
                    return Err(format!(
                        "Builder sandbox tarball not found at {:?} (sandbox mode is 'tarball').\n\
                         Run 'rig build sandbox' first, or switch to 'packages' mode in freeside.toml / /etc/freeside/straylight.toml.",
                        sandbox_tarball
                    ));
                }
            }
            SandboxMode::Packages => {
                assemble_sandbox_from_packages(
                    &packages_dir,
                    &builder_output_root,
                    &builder_root,
                    &sandbox_dir,
                    sandbox_opts,
                    None,
                )?;
            }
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

    // Ensure dynamic linker symlink is present inside sandbox
    {
        let lib_dir = sandbox_dir.join("lib");
        let ld_musl_src = sandbox_dir.join("usr/lib/ld-musl-x86_64.so.1");
        let ld_musl_dst = lib_dir.join("ld-musl-x86_64.so.1");
        if lib_dir.is_dir() && ld_musl_src.exists() && !ld_musl_dst.exists() {
            #[cfg(unix)]
            std::os::unix::fs::symlink("../usr/lib/ld-musl-x86_64.so.1", &ld_musl_dst)
                .map_err(|e| format!("Failed to create ld-musl symlink inside sandbox: {}", e))?;
        }
    }

    // Ensure scoped host build directories exist (never bind-mount top-level builder_root)
    let meta_dir = builder_root.join("meta");
    let logs_dir = builder_root.join("logs");
    let workspace_dir = builder_root.join("workspace");
    fs::create_dir_all(&meta_dir)
        .map_err(|e| format!("Failed to create meta dir {:?}: {}", meta_dir, e))?;
    fs::create_dir_all(&logs_dir)
        .map_err(|e| format!("Failed to create logs dir {:?}: {}", logs_dir, e))?;
    fs::create_dir_all(&workspace_dir)
        .map_err(|e| format!("Failed to create workspace dir {:?}: {}", workspace_dir, e))?;

    // Evict stale PEX cache inside sandbox before build.
    // The nspawn container sets PEX_ROOT=/tmp/pex_build, so that's where
    // PEX stores unzipped venvs and installed wheels at runtime.
    let pex_cache = sandbox_dir.join("tmp/pex_build");
    if pex_cache.exists() {
        println!("  Evicting stale PEX cache at {:?}", pex_cache);
        let _ = fs::remove_dir_all(&pex_cache);
    }

    // Delete any existing tarball for the target package in builder_output_root to force rebuild
    if let Some(package_name) = force_rebuild_pkg
        && builder_output_root.exists()
    {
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

    let mut cmd = build_fstools_nspawn_command(
        &sandbox_dir,
        &packages_dir,
        &builder_root,
        &builder_output_root,
        fstools_args,
        keep_sandbox,
    );

    println!("Spawning systemd-nspawn build for {}...", target_label);
    let status = cmd
        .status()
        .map_err(|e| format!("Failed to run systemd-nspawn command: {}", e))?;

    if !keep_sandbox {
        println!("=== [straylight] Cleaning up sandbox directory ===");
        let _ = fs::remove_dir_all(&sandbox_dir);
        let _ = fs::remove_dir_all(&workspace_dir);
    }

    if !status.success() {
        return Err(format!(
            "{} exited with non-zero status: {:?}",
            error_prefix,
            status.code()
        ));
    }

    Ok(())
}

fn escape_bind_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace(':', "\\:")
}

fn build_fstools_nspawn_command(
    sandbox_dir: &Path,
    packages_dir: &Path,
    builder_root: &Path,
    builder_output_root: &Path,
    fstools_args: &[&str],
    keep_sandbox: bool,
) -> Command {
    let mut cmd = Command::new("systemd-nspawn");
    cmd.env_clear();
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    if let Ok(term) = std::env::var("TERM") {
        cmd.env("TERM", term);
    }

    let meta_dir = builder_root.join("meta");
    let logs_dir = builder_root.join("logs");
    let workspace_dir = builder_root.join("workspace");

    cmd.arg("-D")
        .arg(sandbox_dir)
        .arg("--bind-ro")
        .arg(format!(
            "{}:/workspace/packages",
            escape_bind_path(packages_dir)
        ))
        .arg("--bind")
        .arg(format!(
            "{}:/workspace/build/meta",
            escape_bind_path(&meta_dir)
        ))
        .arg("--bind")
        .arg(format!(
            "{}:/workspace/build/logs",
            escape_bind_path(&logs_dir)
        ));

    cmd.arg("--bind").arg(format!(
        "{}:/workspace/build/workspace",
        escape_bind_path(&workspace_dir)
    ));

    cmd.arg("--bind")
        .arg(format!(
            "{}:/workspace/packages_output",
            escape_bind_path(builder_output_root)
        ))
        .arg("--as-pid2")
        .arg("--register=no");

    // Pass environment variables into the container using --setenv
    cmd.arg("--setenv=STRAYLIGHT_PACKAGES_ROOT=/workspace/packages");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_ROOT=/workspace/build");
    cmd.arg("--setenv=STRAYLIGHT_BUILDER_OUTPUT_ROOT=/workspace/packages_output");
    cmd.arg("--setenv=PEX_ROOT=/tmp/pex_build");
    cmd.arg("--setenv=PEX_EMIT_WARNINGS=false");

    // Spawn the fstools build command inside the container
    cmd.arg("/usr/bin/fstools").arg("pkg").arg("build");
    for arg in fstools_args {
        cmd.arg(arg);
    }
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

        let cmd = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--pkg", package_name, "--with-deps"],
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        // Check sandbox dir argument
        assert!(args.contains(&"-D".to_string()));
        let d_idx = args.iter().position(|r| r == "-D").unwrap();
        assert_eq!(args[d_idx + 1], "/tmp/sandbox");

        // Check binds: recipes read-only, scoped build sub-mounts, disk-backed workspace
        assert!(args.contains(&"--bind-ro".to_string()));
        assert!(args.contains(&"/tmp/packages:/workspace/packages".to_string()));
        assert!(args.contains(&"/tmp/build/meta:/workspace/build/meta".to_string()));
        assert!(args.contains(&"/tmp/build/logs:/workspace/build/logs".to_string()));
        assert!(args.contains(&"/tmp/build/workspace:/workspace/build/workspace".to_string()));
        assert!(!args.contains(&"--tmpfs=/workspace/build/workspace".to_string()));
        assert!(!args.contains(&"/tmp/build:/workspace/build".to_string()));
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
        let cmd_keep = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--pkg", package_name, "--with-deps"],
            true,
        );
        let args_keep: Vec<String> = cmd_keep
            .get_args()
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

        let cmd = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--group", group_name],
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        // Check sandbox dir argument
        assert!(args.contains(&"-D".to_string()));
        let d_idx = args.iter().position(|r| r == "-D").unwrap();
        assert_eq!(args[d_idx + 1], "/tmp/sandbox");

        // Check binds: recipes read-only, scoped build sub-mounts, disk-backed workspace
        assert!(args.contains(&"--bind-ro".to_string()));
        assert!(args.contains(&"/tmp/packages:/workspace/packages".to_string()));
        assert!(args.contains(&"/tmp/build/meta:/workspace/build/meta".to_string()));
        assert!(args.contains(&"/tmp/build/logs:/workspace/build/logs".to_string()));
        assert!(args.contains(&"/tmp/build/workspace:/workspace/build/workspace".to_string()));
        assert!(!args.contains(&"--tmpfs=/workspace/build/workspace".to_string()));
        assert!(!args.contains(&"/tmp/build:/workspace/build".to_string()));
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
        let cmd_keep = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--group", group_name],
            true,
        );
        let args_keep: Vec<String> = cmd_keep
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args_keep.contains(&"--keep-sandbox".to_string()));
    }

    #[test]
    fn test_build_dependents_nspawn_command() {
        let sandbox_dir = Path::new("/tmp/sandbox");
        let packages_dir = Path::new("/tmp/packages");
        let builder_root = Path::new("/tmp/build");
        let builder_output_root = Path::new("/tmp/packages_output");
        let package_name = "openssl";

        let cmd = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--dependents", package_name],
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        assert!(args.contains(&"/usr/bin/fstools".to_string()));
        assert!(args.contains(&"pkg".to_string()));
        assert!(args.contains(&"build".to_string()));
        assert!(args.contains(&"--dependents".to_string()));
        assert!(args.contains(&"openssl".to_string()));
        assert!(!args.contains(&"--keep-sandbox".to_string()));

        let cmd_keep = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--dependents", package_name],
            true,
        );
        let args_keep: Vec<String> = cmd_keep
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args_keep.contains(&"--keep-sandbox".to_string()));
    }

    #[test]
    fn test_escape_bind_path() {
        assert_eq!(escape_bind_path(Path::new("/tmp/plain")), "/tmp/plain");
        assert_eq!(
            escape_bind_path(Path::new("/tmp/with:colon")),
            r"/tmp/with\:colon"
        );
        assert_eq!(
            escape_bind_path(Path::new(r"/tmp/with\backslash")),
            r"/tmp/with\\backslash"
        );
        assert_eq!(
            escape_bind_path(Path::new(r"/tmp/both\:here")),
            r"/tmp/both\\\:here"
        );
    }

    #[test]
    fn test_build_stale_nspawn_command() {
        let sandbox_dir = Path::new("/tmp/sandbox");
        let packages_dir = Path::new("/tmp/packages");
        let builder_root = Path::new("/tmp/build");
        let builder_output_root = Path::new("/tmp/packages_output");

        let cmd = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--stale"],
            false,
        );

        assert_eq!(cmd.get_program(), "systemd-nspawn");

        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        assert!(args.contains(&"/usr/bin/fstools".to_string()));
        assert!(args.contains(&"pkg".to_string()));
        assert!(args.contains(&"build".to_string()));
        assert!(args.contains(&"--stale".to_string()));
        assert!(!args.contains(&"--keep-sandbox".to_string()));

        let cmd_keep = build_fstools_nspawn_command(
            sandbox_dir,
            packages_dir,
            builder_root,
            builder_output_root,
            &["--stale"],
            true,
        );
        let args_keep: Vec<String> = cmd_keep
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(args_keep.contains(&"--stale".to_string()));
        assert!(args_keep.contains(&"--keep-sandbox".to_string()));
    }

    #[test]
    fn test_build_fstools_nspawn_command_clears_env() {
        let cmd = build_fstools_nspawn_command(
            Path::new("/tmp/sandbox"),
            Path::new("/tmp/packages"),
            Path::new("/tmp/build"),
            Path::new("/tmp/packages_output"),
            &["--stale"],
            false,
        );

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();

        // Only PATH (and optionally TERM) should be present on the host nspawn process.
        for (key, val) in &envs {
            assert!(
                key == "PATH" || key == "TERM",
                "unexpected env var passed to systemd-nspawn: {key}={val:?}"
            );
        }
        assert!(
            envs.iter()
                .any(|(k, v)| k == "PATH" && v.as_deref() == Some("/usr/sbin:/usr/bin:/sbin:/bin"))
        );

        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.contains(&"--setenv=STRAYLIGHT_PACKAGES_ROOT=/workspace/packages".to_string())
        );
        assert!(args.contains(&"--setenv=STRAYLIGHT_BUILDER_ROOT=/workspace/build".to_string()));
        assert!(args.contains(
            &"--setenv=STRAYLIGHT_BUILDER_OUTPUT_ROOT=/workspace/packages_output".to_string()
        ));
        assert!(args.contains(&"--setenv=PEX_ROOT=/tmp/pex_build".to_string()));
        assert!(args.contains(&"--setenv=PEX_EMIT_WARNINGS=false".to_string()));
    }

    #[test]
    fn test_run_sandbox_build_non_root_rejected() {
        if !is_root() {
            let err = run_sandbox_build(
                &["--stale"],
                "stale packages",
                "Sandbox stale build",
                None,
                false,
                &SandboxOptions::default(),
            )
            .expect_err("non-root run_sandbox_build should fail");
            assert!(
                err.contains("Unauthorized"),
                "expected Unauthorized error, got: {err}"
            );
        }
    }
}
