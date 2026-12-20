#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand};
use console::{Term, style};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::{Path, PathBuf};
use std::time::Duration;
use straylight::build;
use straylight::install;
use straylight::repo_publish::{
    GenerateRepoOptions, generate_ed25519_keypair, generate_repo, sign_repo_dir,
};
use straylight::varlink::{DEFAULT_SOCKET_PATH, VarlinkClient};

#[derive(Parser, Debug)]
#[command(
    name = "straylight",
    version,
    about = "Freeside OS atomic package & system generation manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show active generation, profile, tree, and pending drift
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Add package(s) to desired state (/etc/freeside/packages.toml)
    Add {
        /// Package name(s) to add
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Remove package(s) from desired state (/etc/freeside/packages.toml)
    Remove {
        /// Package name(s) to remove
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Reconcile system generation with desired state and upstream repo tree
    Sync {
        /// Compute delta without modifying Btrfs or /boot
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
    /// Add package(s) to desired state and immediately sync
    Install {
        /// Package name(s) to install
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Remove package(s) from desired state and immediately sync
    Uninstall {
        /// Package name(s) to uninstall
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Clean interrupted staging artifacts and prune old generations
    Prune {
        /// Number of inactive rollback generations to retain
        #[arg(long, default_value_t = 3)]
        keep: u64,
        /// Only recover interrupted transactions without deleting old generations
        #[arg(long)]
        recover_only: bool,
    },
    /// Local developer package building and staging commands
    Pkg {
        #[command(subcommand)]
        command: PkgCommands,
    },
    /// Release repository publishing, key generation, and signing commands
    Repo {
        #[command(subcommand)]
        command: RepoCommands,
    },
    /// Legacy alias for `straylight pkg install`
    #[command(name = "install-pkg", hide = true)]
    InstallPkg {
        /// Target rootfs directory (or set STRAYLIGHT_RW_SYSTEM_ROOT)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Path to .tar.gz or cached <name>-<version>
        target: String,
    },
}

#[derive(Subcommand, Debug)]
enum PkgCommands {
    /// Build package(s) inside an isolated systemd-nspawn sandbox
    Build(BuildArgs),
    /// Differentially install a local .tar.gz package into an offline rootfs
    Install {
        /// Target rootfs directory (or set STRAYLIGHT_RW_SYSTEM_ROOT)
        #[arg(long)]
        root: Option<PathBuf>,
        /// Path to .tar.gz or cached <name>-<version>
        target: String,
    },
}

#[derive(Subcommand, Debug)]
enum RepoCommands {
    /// Generate an Ed25519 signing keypair for repository manifests
    Keygen {
        /// Directory to write <key_id>.key and <key_id>.pub
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Generate channel.toml and trees/<tree_hash>.toml from built packages
    Generate {
        /// Path to packages/ directory (defaults to STRAYLIGHT_PACKAGES_ROOT or ./packages)
        #[arg(long)]
        packages_dir: Option<PathBuf>,
        /// Path to built tarballs directory (defaults to STRAYLIGHT_BUILDER_OUTPUT_ROOT or ./build/packages)
        #[arg(long)]
        tarballs_dir: Option<PathBuf>,
        /// Path to system/profiles.toml (defaults to ./system/profiles.toml)
        #[arg(long)]
        profiles: Option<PathBuf>,
        /// Output repository directory (defaults to $STRAYLIGHT_BUILDER_ROOT/repo or ./build/repo)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Release channel name
        #[arg(long, default_value = "stable")]
        channel: String,
        /// Path to Ed25519 private key (.key/.pem) for signing
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Explicit monotonic channel sequence number
        #[arg(long)]
        sequence: Option<u64>,
        /// Generate metadata without copying tarballs
        #[arg(long)]
        no_copy: bool,
    },
    /// Sign an existing repository directory (channel.toml and trees/*.toml)
    Sign {
        /// Repository directory containing channel.toml and trees/
        #[arg(long)]
        repo_dir: PathBuf,
        /// Path to Ed25519 private key (.key/.pem)
        #[arg(long)]
        signing_key: PathBuf,
    },
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("target")
        .required(true)
        .args(["pkg", "group", "dependents", "stale"])
))]
struct BuildArgs {
    /// Build a single package
    #[arg(long, value_name = "NAME")]
    pkg: Option<String>,
    /// Build all packages in a group
    #[arg(long, value_name = "GROUP")]
    group: Option<String>,
    /// Build a package and its reverse dependents
    #[arg(long, value_name = "NAME")]
    dependents: Option<String>,
    /// Build all stale packages
    #[arg(long)]
    stale: bool,
    /// Preserve sandbox directory after build
    #[arg(long)]
    keep_sandbox: bool,
}

fn socket_path() -> PathBuf {
    std::env::var("STRAYLIGHTD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn run_pkg_build(args: BuildArgs) -> Result<(), String> {
    if let Some(group) = args.group {
        build::build_group(&group, args.keep_sandbox)?;
        println!(
            "{} Group build completed successfully!",
            style("✓").green().bold()
        );
    } else if let Some(pkg) = args.pkg {
        build::build_package(&pkg, args.keep_sandbox)?;
        println!(
            "{} Build completed successfully!",
            style("✓").green().bold()
        );
    } else if let Some(dep) = args.dependents {
        build::build_dependents(&dep, args.keep_sandbox)?;
        println!(
            "{} Dependents build completed successfully!",
            style("✓").green().bold()
        );
    } else if args.stale {
        build::build_stale(args.keep_sandbox)?;
        println!(
            "{} Stale packages build completed successfully!",
            style("✓").green().bold()
        );
    }
    Ok(())
}

fn run_sync(
    dry_run: bool,
    add_packages: &[String],
    remove_packages: &[String],
) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let is_tty = Term::stderr().is_term();

    let mut pb: Option<ProgressBar> = None;

    let res = client.sync_with_changes(dry_run, add_packages, remove_packages, |ev| {
        if is_tty {
            let bar = pb.get_or_insert_with(|| {
                let bar = ProgressBar::new_spinner();
                bar.set_style(
                    ProgressStyle::with_template("{spinner:.cyan} [{pos}/{len}] {msg}")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                bar.enable_steady_tick(Duration::from_millis(80));
                bar
            });
            if let (Some(c), Some(t)) = (ev.current, ev.total) {
                bar.set_length(t);
                bar.set_position(c);
            } else {
                bar.set_length(0);
            }
            bar.set_message(format!("{}: {}", ev.phase, ev.message));
        } else if let (Some(c), Some(t)) = (ev.current, ev.total) {
            println!("  [{}/{}] {}: {}", c, t, ev.phase, ev.message);
        } else {
            println!("  {}: {}", ev.phase, ev.message);
        }
    });

    if let Some(bar) = pb {
        bar.finish_and_clear();
    }

    let res = res?;

    if !res.changed {
        println!(
            "{} System is already up to date (tree {}).",
            style("✓").green().bold(),
            style(&res.tree).dim()
        );
        return Ok(());
    }

    if dry_run {
        println!(
            "{} Dry-run plan for tree {}:",
            style("→").cyan().bold(),
            style(&res.tree).dim()
        );
    } else if let Some(gen_name) = &res.generation {
        println!(
            "{} Synchronized generation {} (tree {}):",
            style("✓").green().bold(),
            style(gen_name).cyan().bold(),
            style(&res.tree).dim()
        );
    }

    if !res.installed.is_empty() {
        println!(
            "  {} {}",
            style("Installed:").green(),
            res.installed.join(", ")
        );
    }
    if !res.updated.is_empty() {
        println!(
            "  {}   {}",
            style("Updated:").yellow(),
            res.updated.join(", ")
        );
    }
    if !res.removed.is_empty() {
        println!("  {}   {}", style("Removed:").red(), res.removed.join(", "));
    }
    if res.uki_updated {
        println!("  {}       updated on /boot", style("UKI:").cyan());
    }
    if res.reboot_required && !dry_run {
        println!("{}", style("Reboot to activate the new generation.").bold());
    }
    Ok(())
}

fn run_status(as_json: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let st = client.status()?;
    if as_json {
        let out = serde_json::to_string_pretty(&st)
            .map_err(|e| format!("Failed to serialize status: {}", e))?;
        println!("{}", out);
        return Ok(());
    }

    println!(
        "{:<18} {}",
        style("Active Subvolume:").bold(),
        style(&st.active_subvolume).cyan()
    );
    println!(
        "{:<18} {}",
        style("Active Profile:").bold(),
        st.active_profile
    );
    println!(
        "{:<18} {}",
        style("Desired Profile:").bold(),
        st.desired_profile
    );
    println!(
        "{:<18} {}",
        style("Active Tree:").bold(),
        if st.active_tree.is_empty() {
            style("(untracked)".to_string()).dim()
        } else {
            style(st.active_tree.clone()).dim()
        }
    );
    if let Some(pin) = &st.pinned_tree {
        println!(
            "{:<18} {}",
            style("Pinned Tree:").bold(),
            style(pin).yellow()
        );
    }
    println!(
        "{:<18} {}",
        style("Desired Apps:").bold(),
        if st.desired_apps.is_empty() {
            "(none)".to_string()
        } else {
            st.desired_apps.join(", ")
        }
    );
    println!(
        "{:<18} {}",
        style("Drift Detected:").bold(),
        if st.drift_detected {
            style("yes (run 'straylight sync')").yellow().bold()
        } else {
            style("no").green()
        }
    );
    Ok(())
}

fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Status { json } => run_status(json),
        Commands::Add { packages } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let apps = client.add_packages(&packages)?;
            println!(
                "{} Desired apps: {}",
                style("✓").green().bold(),
                apps.join(", ")
            );
            Ok(())
        }
        Commands::Remove { packages } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let apps = client.remove_packages(&packages)?;
            println!(
                "{} Desired apps: {}",
                style("✓").green().bold(),
                if apps.is_empty() {
                    "(none)".to_string()
                } else {
                    apps.join(", ")
                }
            );
            Ok(())
        }
        Commands::Sync { dry_run } => run_sync(dry_run, &[], &[]),
        Commands::Install { packages } => {
            for p in &packages {
                if p.contains('/')
                    || p.ends_with(".tar.gz")
                    || p.ends_with(".tgz")
                    || p.ends_with(".tar.xz")
                    || p.ends_with(".tar.zst")
                    || p.ends_with(".tar")
                {
                    return Err(format!(
                        "Local package tarballs and paths are not supported by 'straylight install': '{}'. Use 'straylight pkg install' instead.",
                        p
                    ));
                }
            }
            run_sync(false, &packages, &[])
        }
        Commands::Uninstall { packages } => run_sync(false, &[], &packages),
        Commands::Prune { keep, recover_only } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let res = client.prune(keep, recover_only)?;
            println!(
                "{} Pruned {} generation(s), freed {} bytes.",
                style("✓").green().bold(),
                res.removed_generations.len(),
                res.freed_bytes
            );
            Ok(())
        }
        Commands::Pkg { command } => match command {
            PkgCommands::Build(args) => run_pkg_build(args),
            PkgCommands::Install { root, target } => {
                install::install_package_with_root(&target, root.as_deref())?;
                println!(
                    "{} Staged {} into rootfs.",
                    style("✓").green().bold(),
                    target
                );
                Ok(())
            }
        },
        Commands::Repo { command } => match command {
            RepoCommands::Keygen { output_dir } => {
                let kp = generate_ed25519_keypair(&output_dir).map_err(|e| e.to_string())?;
                println!(
                    "{} Generated Ed25519 keypair: {} / {}",
                    style("✓").green().bold(),
                    kp.secret_key_path.display(),
                    kp.public_key_path.display()
                );
                Ok(())
            }
            RepoCommands::Generate {
                packages_dir,
                tarballs_dir,
                profiles,
                output,
                channel,
                signing_key,
                sequence,
                no_copy,
            } => {
                let pkg_dir = packages_dir
                    .or_else(|| {
                        std::env::var("STRAYLIGHT_PACKAGES_ROOT")
                            .ok()
                            .map(PathBuf::from)
                    })
                    .unwrap_or_else(|| PathBuf::from("packages"));
                let tar_dir = tarballs_dir
                    .or_else(|| {
                        std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
                            .ok()
                            .map(PathBuf::from)
                    })
                    .unwrap_or_else(|| PathBuf::from("build/packages"));
                let prof_path = profiles.unwrap_or_else(|| {
                    pkg_dir
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join("system/profiles.toml")
                });
                let out_dir = output.unwrap_or_else(|| {
                    std::env::var("STRAYLIGHT_BUILDER_ROOT")
                        .ok()
                        .map(|r| PathBuf::from(r).join("repo"))
                        .unwrap_or_else(|| PathBuf::from("build/repo"))
                });
                let res = generate_repo(&GenerateRepoOptions {
                    packages_dir: pkg_dir,
                    tarballs_dir: tar_dir,
                    profiles_path: prof_path,
                    output_dir: out_dir,
                    channel,
                    copy_artifacts: !no_copy,
                    signing_key,
                    sequence,
                })
                .map_err(|e| e.to_string())?;
                println!("Channel:   {} (seq {})", res.channel, res.sequence);
                println!("Tree Hash: {}", res.tree_hash);
                println!("Packages:  {} indexed", res.packages_count);
                println!("Signed:    {}", res.signed);
                println!("Output:    {}", res.output_dir.display());
                Ok(())
            }
            RepoCommands::Sign {
                repo_dir,
                signing_key,
            } => {
                let res = sign_repo_dir(&repo_dir, &signing_key).map_err(|e| e.to_string())?;
                println!(
                    "{} Signed {} and {} tree manifest(s).",
                    style("✓").green().bold(),
                    res.channel_sig_path.display(),
                    res.tree_sig_paths.len()
                );
                Ok(())
            }
        },
        Commands::InstallPkg { root, target } => {
            install::install_package_with_root(&target, root.as_deref())?;
            println!(
                "{} Staged {} into rootfs.",
                style("✓").green().bold(),
                target
            );
            Ok(())
        }
    }
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = execute(cli) {
        eprintln!("{} {}", style("Error:").red().bold(), e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parses_all_subcommands_and_aliases() {
        assert!(matches!(
            Cli::try_parse_from(["straylight", "status", "--json"])
                .unwrap()
                .command,
            Commands::Status { json: true }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "add", "kitty", "fish"])
                .unwrap()
                .command,
            Commands::Add { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "remove", "kitty"])
                .unwrap()
                .command,
            Commands::Remove { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "sync", "-n"])
                .unwrap()
                .command,
            Commands::Sync { dry_run: true }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "install", "kitty"])
                .unwrap()
                .command,
            Commands::Install { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "uninstall", "kitty"])
                .unwrap()
                .command,
            Commands::Uninstall { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "prune", "--keep", "2", "--recover-only"])
                .unwrap()
                .command,
            Commands::Prune {
                keep: 2,
                recover_only: true
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "pkg",
                "build",
                "--pkg",
                "zlib",
                "--keep-sandbox"
            ])
            .unwrap()
            .command,
            Commands::Pkg {
                command: PkgCommands::Build(_)
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "pkg",
                "install",
                "--root",
                "/mnt/sys",
                "zlib-1.3.2"
            ])
            .unwrap()
            .command,
            Commands::Pkg {
                command: PkgCommands::Install { .. }
            }
        ));
        assert!(Cli::try_parse_from(["straylight", "build", "--stale"]).is_err());
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "install-pkg",
                "--root",
                "/mnt/sys",
                "zlib.tar.gz"
            ])
            .unwrap()
            .command,
            Commands::InstallPkg { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "repo", "keygen", "--output-dir", "/tmp/keys"])
                .unwrap()
                .command,
            Commands::Repo {
                command: RepoCommands::Keygen { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "repo",
                "generate",
                "--channel",
                "nightly",
                "--no-copy"
            ])
            .unwrap()
            .command,
            Commands::Repo {
                command: RepoCommands::Generate { no_copy: true, .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "repo",
                "sign",
                "--repo-dir",
                "/tmp/repo",
                "--signing-key",
                "/tmp/k.key"
            ])
            .unwrap()
            .command,
            Commands::Repo {
                command: RepoCommands::Sign { .. }
            }
        ));
    }

    #[test]
    fn test_install_rejects_tarballs_and_paths() {
        for arg in [
            "zlib.tar.gz",
            "zlib.tgz",
            "zlib.tar.xz",
            "zlib.tar.zst",
            "zlib.tar",
            "./zlib-1.3.2.tar.gz",
            "/tmp/zlib",
        ] {
            let cli = Cli::try_parse_from(["straylight", "install", arg]).unwrap();
            let err = execute(cli).unwrap_err();
            assert!(
                err.contains("not supported by 'straylight install'"),
                "unexpected error for {}: {}",
                arg,
                err
            );
        }
    }
}
