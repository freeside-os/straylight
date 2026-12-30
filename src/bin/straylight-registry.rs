#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use console::style;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use straylight::repository::attestation::verify_attestation_bytes;
use straylight::repository::publish::{
    GenerateRepoOptions, generate_ed25519_keypair, generate_repo, sign_repo_dir,
};
use straylight::repository::registry::{
    LocalDirStorage, LocalGitPrVerifier, RegistryConfig, serve_blocking,
};

#[derive(Parser, Debug)]
#[command(
    name = "straylight-registry",
    version,
    about = "Freeside OS repository authoring, signing, and registry server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the HTTP repository registry server (LocalDir + LocalGit)
    Serve {
        /// Local repository storage directory
        #[arg(long)]
        storage_dir: PathBuf,
        /// Local packages/ git repository checkout for PR verification
        #[arg(long)]
        packages_repo: PathBuf,
        /// Path to system/profiles.toml (defaults to <packages_repo>/../system/profiles.toml)
        #[arg(long)]
        profiles: Option<PathBuf>,
        /// Address to bind HTTP server on
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Path to Ed25519 private key (.key/.pem) for signing generated manifests
        #[arg(long)]
        signing_key: PathBuf,
        /// Path to OpenSSH allowed_signers file of authorized builders
        #[arg(long)]
        authorized_builders: PathBuf,
        /// Serve GET /objects/*, /trees/*, and /branches/* directly from --storage-dir
        #[arg(long)]
        static_read: bool,
        /// Bearer token required for /promote, DELETE /branches/*, and /gc when non-loopback
        #[arg(long)]
        admin_token: Option<String>,
        /// Public base URL advertised in /uploads/init put_url responses
        #[arg(long)]
        public_base_url: Option<String>,
    },
    /// Generate an Ed25519 signing keypair for repository manifests
    Keygen {
        /// Directory to write <key_id>.key and <key_id>.pub
        #[arg(long)]
        output_dir: PathBuf,
    },
    /// Generate trees/<tree_hash>.toml and branches/<branch>/head.toml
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
        /// Target branch name
        #[arg(long, default_value = "main")]
        branch: String,
        /// Path to Ed25519 private key (.key/.pem) for signing
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Optional existing trees/<hash>.toml to inherit unchanged packages from
        #[arg(long)]
        base_tree: Option<PathBuf>,
        /// Overlay specific built .tar.gz tarball(s) onto --base-tree
        #[arg(long = "add-tarball")]
        add_tarballs: Vec<PathBuf>,
        /// Generate metadata without copying tarballs into objects/tgz/
        #[arg(long)]
        no_copy: bool,
    },
    /// Sign an existing repository directory (trees/*.toml and branches/*/head.toml)
    Sign {
        /// Repository directory containing trees/ and branches/
        #[arg(long)]
        repo_dir: PathBuf,
        /// Path to Ed25519 private key (.key/.pem)
        #[arg(long)]
        signing_key: PathBuf,
    },
    /// Verify a signed PR attestation.toml against an allowed_signers file
    VerifyAttestation {
        /// Path to attestation.toml
        #[arg(long)]
        attestation: PathBuf,
        /// Path to detached SSH signature (defaults to <attestation>.sig)
        #[arg(long)]
        sig: Option<PathBuf>,
        /// Path to OpenSSH allowed_signers file
        #[arg(long)]
        allowed_signers: PathBuf,
    },
}

fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Serve {
            storage_dir,
            packages_repo,
            profiles,
            listen,
            signing_key,
            authorized_builders,
            static_read,
            admin_token,
            public_base_url,
        } => {
            let profiles_path = profiles.unwrap_or_else(|| {
                packages_repo
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join("system/profiles.toml")
            });
            let storage = Arc::new(LocalDirStorage::new(storage_dir).map_err(|e| e.to_string())?);
            let verifier = Arc::new(LocalGitPrVerifier {
                packages_repo: packages_repo.clone(),
                authorized_builders,
            });
            serve_blocking(
                storage,
                verifier,
                RegistryConfig {
                    listen_addr: listen,
                    packages_dir: packages_repo,
                    profiles_path,
                    signing_key_path: signing_key,
                    static_read,
                    admin_token,
                    public_base_url,
                },
            )
            .map_err(|e| e.to_string())
        }
        Commands::Keygen { output_dir } => {
            let kp = generate_ed25519_keypair(&output_dir).map_err(|e| e.to_string())?;
            println!(
                "{} Generated Ed25519 keypair: {} / {}",
                style("✓").green().bold(),
                kp.secret_key_path.display(),
                kp.public_key_path.display()
            );
            Ok(())
        }
        Commands::Generate {
            packages_dir,
            tarballs_dir,
            profiles,
            output,
            branch,
            signing_key,
            base_tree,
            add_tarballs,
            no_copy,
        } => {
            let pkg_dir = packages_dir
                .or_else(|| {
                    std::env::var("STRAYLIGHT_PACKAGES_ROOT")
                        .ok()
                        .map(PathBuf::from)
                })
                .unwrap_or_else(|| PathBuf::from("packages"));
            let tar_dir = if base_tree.is_some() && tarballs_dir.is_none() {
                None
            } else {
                Some(
                    tarballs_dir
                        .or_else(|| {
                            std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
                                .ok()
                                .map(PathBuf::from)
                        })
                        .unwrap_or_else(|| PathBuf::from("build/packages")),
                )
            };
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
                branch,
                copy_artifacts: !no_copy,
                signing_key,
                base_tree,
                add_tarballs,
            })
            .map_err(|e| e.to_string())?;
            println!("Branch:    {}", res.branch);
            println!("Tree Hash: {}", res.tree_hash);
            println!("Packages:  {} indexed", res.packages_count);
            println!("Signed:    {}", res.signed);
            println!("Output:    {}", res.output_dir.display());
            Ok(())
        }
        Commands::Sign {
            repo_dir,
            signing_key,
        } => {
            let res = sign_repo_dir(&repo_dir, &signing_key).map_err(|e| e.to_string())?;
            println!(
                "{} Signed {} head(s) and {} tree manifest(s).",
                style("✓").green().bold(),
                res.head_sig_paths.len(),
                res.tree_sig_paths.len()
            );
            Ok(())
        }
        Commands::VerifyAttestation {
            attestation,
            sig,
            allowed_signers,
        } => {
            let sig_path =
                sig.unwrap_or_else(|| PathBuf::from(format!("{}.sig", attestation.display())));
            let raw = fs::read(&attestation)
                .map_err(|e| format!("Failed reading {}: {}", attestation.display(), e))?;
            let sig_str = fs::read_to_string(&sig_path)
                .map_err(|e| format!("Failed reading {}: {}", sig_path.display(), e))?;
            let (att, principal) = verify_attestation_bytes(&raw, &sig_str, &allowed_signers)
                .map_err(|e| e.to_string())?;
            println!(
                "{} Verified PR #{} ({} pkg(s)) signed by '{}'.",
                style("✓").green().bold(),
                att.pr,
                att.packages.len(),
                principal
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
    fn test_registry_cli_parses_all_subcommands() {
        assert!(matches!(
            Cli::try_parse_from([
                "straylight-registry",
                "serve",
                "--storage-dir",
                "/tmp/repo",
                "--packages-repo",
                "/tmp/pkgs",
                "--signing-key",
                "/tmp/k.key",
                "--authorized-builders",
                "/tmp/allowed_signers",
                "--static-read"
            ])
            .unwrap()
            .command,
            Commands::Serve {
                static_read: true,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["straylight-registry", "keygen", "--output-dir", "/tmp/keys"])
                .unwrap()
                .command,
            Commands::Keygen { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight-registry",
                "generate",
                "--branch",
                "pr-142",
                "--base-tree",
                "/tmp/t.toml",
                "--add-tarball",
                "/tmp/a.tar.gz",
                "--no-copy"
            ])
            .unwrap()
            .command,
            Commands::Generate { no_copy: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight-registry",
                "sign",
                "--repo-dir",
                "/tmp/repo",
                "--signing-key",
                "/tmp/k.key"
            ])
            .unwrap()
            .command,
            Commands::Sign { .. }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "straylight-registry",
                "verify-attestation",
                "--attestation",
                "/tmp/att.toml",
                "--allowed-signers",
                "/tmp/allowed_signers"
            ])
            .unwrap()
            .command,
            Commands::VerifyAttestation { .. }
        ));
    }
}
