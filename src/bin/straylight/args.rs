use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "straylight",
    version,
    about = "Freeside OS atomic package & system generation manager"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Show active generation, profile, tree, and pending drift
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Refresh repository metadata from upstream before reporting status
        #[arg(long)]
        refresh: bool,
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
        /// Assign a human-readable name to the new generation
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
    },
    /// Verify installed package integrity and restore drifted packages
    Restore {
        /// Check integrity and report drift without modifying the system
        #[arg(long)]
        check: bool,
    },
    /// Search available packages in the repository tree
    Search {
        /// Search term(s) matched against package name, description, and group
        #[arg(required = true)]
        queries: Vec<String>,
        /// Filter results to a specific package group
        #[arg(long)]
        group: Option<String>,
        /// Force refreshing repository metadata from upstream
        #[arg(long, conflicts_with = "offline")]
        refresh: bool,
        /// Use cached repository metadata only (do not contact network)
        #[arg(long, conflicts_with = "refresh")]
        offline: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List installed packages in the running or specified generation
    #[command(visible_alias = "ls")]
    List {
        /// Show only explicitly requested packages (apps + local overrides)
        #[arg(long)]
        explicit: bool,
        /// Show only locally overridden packages
        #[arg(long)]
        local: bool,
        /// Show only packages with updates available in the repository tree
        #[arg(long)]
        upgradable: bool,
        /// Inspect a specific generation (name, number, genN, or hash prefix)
        #[arg(long = "gen", value_name = "GEN")]
        target_gen: Option<String>,
        /// Force refreshing repository metadata from upstream
        #[arg(long, conflicts_with = "offline")]
        refresh: bool,
        /// Use cached repository metadata only (do not contact network)
        #[arg(long, conflicts_with = "refresh")]
        offline: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show detailed metadata for an installed or available package
    #[command(visible_alias = "info")]
    Show {
        /// Package name to inspect
        package: String,
        /// Include owned file paths (when installed)
        #[arg(short = 'f', long)]
        files: bool,
        /// Inspect package as installed in a specific generation
        #[arg(long = "gen", value_name = "GEN")]
        target_gen: Option<String>,
        /// Force refreshing repository metadata from upstream
        #[arg(long, conflicts_with = "offline")]
        refresh: bool,
        /// Use cached repository metadata only (do not contact network)
        #[arg(long, conflicts_with = "refresh")]
        offline: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect, compare, pin, roll back, remove, and prune system generations
    Gen {
        #[command(subcommand)]
        command: GenCommands,
    },
    /// Local developer package building and staging commands
    Pkg {
        #[command(subcommand)]
        command: PkgCommands,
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
pub enum GenCommands {
    /// List installed system generations with sizes, dates, profiles, and orphans
    #[command(visible_alias = "ls")]
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Show package differences between two generations (defaults to comparing against running)
    Diff {
        /// Source generation selector (name, number, genN, or hash prefix)
        from: String,
        /// Target generation selector (defaults to running generation)
        to: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Set the default boot target to an older or specified generation
    #[command(visible_alias = "activate")]
    Rollback {
        /// Generation selector (defaults to the previous generation)
        #[arg(value_name = "GEN")]
        generation: Option<String>,
    },
    /// Pin a generation so `straylight gen prune` will not delete it
    Pin {
        /// Generation selector (name, number, genN, or hash prefix)
        generation: String,
    },
    /// Unpin a previously pinned generation
    Unpin {
        /// Generation selector (name, number, genN, or hash prefix)
        generation: String,
    },
    /// Assign or clear a human-readable name for a generation
    Name {
        /// Generation selector (name, number, genN, or hash prefix)
        generation: String,
        /// Human-readable label for the generation
        #[arg(
            value_name = "NAME",
            required_unless_present = "clear",
            conflicts_with = "clear"
        )]
        name: Option<String>,
        /// Clear the generation's name
        #[arg(long)]
        clear: bool,
    },
    /// Explicitly delete one or more inactive generations (including pinned ones)
    #[command(visible_alias = "rm")]
    Remove {
        /// Generation selector(s) to remove
        #[arg(required = true)]
        generations: Vec<String>,
        /// Preview deletions and freed space without modifying disk
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
    /// Clean interrupted staging artifacts, orphans, old generations, and optionally tarball cache
    Prune {
        /// Number of inactive, unpinned rollback generations to retain (defaults to /etc/freeside/straylight.toml or 2)
        #[arg(long)]
        keep: Option<u64>,
        /// Only prune generations beyond --keep that are also older than this duration (e.g. 14d, 4w)
        #[arg(long, value_name = "DURATION")]
        older_than: Option<String>,
        /// Also remove cached tarballs not referenced in [packages.local]
        #[arg(long)]
        cache: bool,
        /// Only recover interrupted transactions and clean orphans without deleting generations
        #[arg(long)]
        recover_only: bool,
        /// Preview deletions and estimated freed space without modifying disk
        #[arg(short = 'n', long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum PkgCommands {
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
    /// Sign and upload one or more built packages to a PR branch on straylight-registry
    Upload(UploadArgs),
}

#[derive(Args, Debug)]
pub struct UploadArgs {
    /// Package name(s) to upload in one batch
    #[arg(long = "pkg", required = true, value_name = "NAME")]
    pub pkgs: Vec<String>,
    /// Target pull request number
    #[arg(long, value_name = "N")]
    pub pr: u64,
    /// Registry base URL (or set STRAYLIGHT_REGISTRY_URL)
    #[arg(long, value_name = "URL")]
    pub registry: Option<String>,
    /// Path to SSH Ed25519 private key for attestation signing
    #[arg(long, value_name = "PATH")]
    pub ssh_key: PathBuf,
    /// Path to packages/ git checkout (defaults to STRAYLIGHT_PACKAGES_ROOT or ./packages)
    #[arg(long, value_name = "DIR")]
    pub packages_dir: Option<PathBuf>,
    /// Path to built tarballs directory (defaults to STRAYLIGHT_BUILDER_OUTPUT_ROOT or ./build/packages)
    #[arg(long, value_name = "DIR")]
    pub tarballs_dir: Option<PathBuf>,
    /// Optional explicit base tree hash (defaults to branches/main/head.toml latest_tree)
    #[arg(long, value_name = "HASH")]
    pub base_tree: Option<String>,
}

#[derive(Args, Debug)]
#[command(group(
    clap::ArgGroup::new("target")
        .required(true)
        .args(["pkg", "group", "dependents", "stale"])
))]
pub struct BuildArgs {
    /// Build a single package
    #[arg(long, value_name = "NAME")]
    pub pkg: Option<String>,
    /// Build all packages in a group
    #[arg(long, value_name = "GROUP")]
    pub group: Option<String>,
    /// Build a package and its reverse dependents
    #[arg(long, value_name = "NAME")]
    pub dependents: Option<String>,
    /// Build all stale packages
    #[arg(long)]
    pub stale: bool,
    /// Preserve sandbox directory after build
    #[arg(long)]
    pub keep_sandbox: bool,
    /// Sandbox assembly mode: 'tarball' or 'packages' (defaults to /etc/freeside/straylight.toml or 'tarball')
    #[arg(long, value_name = "MODE")]
    pub sandbox_mode: Option<straylight::foundation::config::SandboxMode>,
    /// Pull missing base/builder tarballs from remote repo into cache in 'packages' mode
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub fetch_missing: Option<bool>,
    /// Remote binary repository URL used when --fetch-missing is enabled
    #[arg(long, value_name = "URL")]
    pub repo_url: Option<String>,
    /// Repository branch used when --fetch-missing is enabled
    #[arg(long, value_name = "BRANCH")]
    pub branch: Option<String>,
    /// Cache directory for fetched sandbox package tarballs
    #[arg(long, value_name = "DIR")]
    pub cache_dir: Option<PathBuf>,
    /// Trusted hex Ed25519 public key for verifying remote repository manifests
    #[arg(long, value_name = "HEX")]
    pub public_key: Option<String>,
    /// Directory containing trusted *.pub Ed25519 keys for remote verification
    #[arg(long, value_name = "DIR")]
    pub keys_dir: Option<PathBuf>,
    /// Allow unsigned remote repository manifests (dev/testing only)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub allow_unsigned: Option<bool>,
    /// Allow non-HTTPS remote repository URLs (dev/testing only)
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub allow_insecure_http: Option<bool>,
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
            Commands::Status {
                json: true,
                refresh: false
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "status", "--refresh"])
                .unwrap()
                .command,
            Commands::Status {
                json: false,
                refresh: true
            }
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
            Cli::try_parse_from(["straylight", "sync", "-n", "--name", "stable"])
                .unwrap()
                .command,
            Commands::Sync {
                dry_run: true,
                name: Some(_)
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "restore"])
                .unwrap()
                .command,
            Commands::Restore { check: false }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "restore", "--check"])
                .unwrap()
                .command,
            Commands::Restore { check: true }
        ));
        assert!(Cli::try_parse_from(["straylight", "install", "kitty"]).is_err());
        assert!(Cli::try_parse_from(["straylight", "uninstall", "kitty"]).is_err());
        assert!(Cli::try_parse_from(["straylight", "prune", "--keep", "2"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "list", "--json"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::List { json: true }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "ls"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::List { json: false }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "diff", "1", "2"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Diff { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "search",
                "kitty",
                "--group",
                "apps",
                "--offline"
            ])
            .unwrap()
            .command,
            Commands::Search { offline: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "ls", "--explicit", "--gen", "1"])
                .unwrap()
                .command,
            Commands::List { explicit: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "info", "kitty", "-f"])
                .unwrap()
                .command,
            Commands::Show { files: true, .. }
        ));
        assert!(
            Cli::try_parse_from(["straylight", "search", "kitty", "--refresh", "--offline"])
                .is_err()
        );
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "rollback", "1"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Rollback { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "pin", "2"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Pin { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "unpin", "2"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Unpin { .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "name", "2", "stable"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Name {
                    name: Some(_),
                    clear: false,
                    ..
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "name", "2", "--clear"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Name {
                    name: None,
                    clear: true,
                    ..
                }
            }
        ));
        assert!(Cli::try_parse_from(["straylight", "gen", "name", "2"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "rm", "1", "-n"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Remove { dry_run: true, .. }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight", "gen", "prune"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Prune {
                    keep: None,
                    older_than: None,
                    cache: false,
                    recover_only: false,
                    dry_run: false,
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight",
                "gen",
                "prune",
                "--keep",
                "2",
                "--older-than",
                "14d",
                "--cache",
                "--dry-run",
                "--recover-only",
            ])
            .unwrap()
            .command,
            Commands::Gen {
                command: GenCommands::Prune {
                    keep: Some(2),
                    older_than: Some(_),
                    cache: true,
                    recover_only: true,
                    dry_run: true,
                }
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
            Cli::try_parse_from([
                "straylight",
                "pkg",
                "upload",
                "--pkg",
                "zlib",
                "--pkg",
                "curl",
                "--pr",
                "142",
                "--registry",
                "http://127.0.0.1:8080",
                "--ssh-key",
                "/tmp/id_ed25519"
            ])
            .unwrap()
            .command,
            Commands::Pkg {
                command: PkgCommands::Upload(_)
            }
        ));
        assert!(
            Cli::try_parse_from(["straylight", "repo", "keygen", "--output-dir", "/tmp/k"])
                .is_err()
        );
        let parsed = Cli::try_parse_from([
            "straylight",
            "pkg",
            "build",
            "--pkg",
            "zlib",
            "--sandbox-mode",
            "packages",
            "--fetch-missing",
            "--repo-url",
            "https://repo.freeside.os",
            "--branch",
            "main",
            "--cache-dir",
            "/tmp/cache",
        ])
        .unwrap();
        match parsed.command {
            Commands::Pkg {
                command: PkgCommands::Build(b),
            } => {
                assert_eq!(
                    b.sandbox_mode,
                    Some(straylight::foundation::config::SandboxMode::Packages)
                );
                assert_eq!(b.fetch_missing, Some(true));
                assert_eq!(b.repo_url.as_deref(), Some("https://repo.freeside.os"));
                assert_eq!(b.branch.as_deref(), Some("main"));
                assert_eq!(b.cache_dir, Some(PathBuf::from("/tmp/cache")));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let parsed_false = Cli::try_parse_from([
            "straylight",
            "pkg",
            "build",
            "--pkg",
            "zlib",
            "--sandbox-mode",
            "tarball",
            "--fetch-missing=false",
        ])
        .unwrap();
        match parsed_false.command {
            Commands::Pkg {
                command: PkgCommands::Build(b),
            } => {
                assert_eq!(
                    b.sandbox_mode,
                    Some(straylight::foundation::config::SandboxMode::Tarball)
                );
                assert_eq!(b.fetch_missing, Some(false));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            Cli::try_parse_from([
                "straylight",
                "pkg",
                "build",
                "--pkg",
                "zlib",
                "--sandbox-mode",
                "auto"
            ])
            .is_err()
        );
    }
}
