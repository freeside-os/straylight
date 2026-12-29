#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand};
use console::{Term, style};
use indicatif::{ProgressBar, ProgressStyle};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use straylight::build;
use straylight::install;
use straylight::sync::parse_duration_secs;
use straylight::upload::{UploadOptions, upload_packages};
use straylight::varlink::{
    DEFAULT_SOCKET_PATH, GenerationDiffResult, GenerationListResult, ListPackagesResult,
    PackageChange, PruneResult, RestoreResult, SearchPackagesResult, ShowPackageResult,
    StatusResult, SyncResult, VarlinkClient,
};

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
enum GenCommands {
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
    /// Pin a generation so `straylight gen prune` and `remove` will not delete it
    Pin {
        /// Generation selector (name, number, genN, or hash prefix)
        generation: String,
    },
    /// Unpin a previously pinned generation
    Unpin {
        /// Generation selector (name, number, genN, or hash prefix)
        generation: String,
    },
    /// Explicitly delete one or more inactive, unpinned generations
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
        /// Number of inactive, unpinned rollback generations to retain
        #[arg(long, default_value_t = 3)]
        keep: u64,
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
    /// Sign and upload one or more built packages to a PR branch on straylight-registry
    Upload(UploadArgs),
}

#[derive(Args, Debug)]
struct UploadArgs {
    /// Package name(s) to upload in one batch
    #[arg(long = "pkg", required = true, value_name = "NAME")]
    pkgs: Vec<String>,
    /// Target pull request number
    #[arg(long, value_name = "N")]
    pr: u64,
    /// Registry base URL (or set STRAYLIGHT_REGISTRY_URL)
    #[arg(long, value_name = "URL")]
    registry: Option<String>,
    /// Path to SSH Ed25519 private key for attestation signing
    #[arg(long, value_name = "PATH")]
    ssh_key: PathBuf,
    /// Path to packages/ git checkout (defaults to STRAYLIGHT_PACKAGES_ROOT or ./packages)
    #[arg(long, value_name = "DIR")]
    packages_dir: Option<PathBuf>,
    /// Path to built tarballs directory (defaults to STRAYLIGHT_BUILDER_OUTPUT_ROOT or ./build/packages)
    #[arg(long, value_name = "DIR")]
    tarballs_dir: Option<PathBuf>,
    /// Optional explicit base tree hash (defaults to branches/main/head.toml latest_tree)
    #[arg(long, value_name = "HASH")]
    base_tree: Option<String>,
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

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn short_hash(hash: &str) -> &str {
    match hash.char_indices().nth(12) {
        Some((idx, _)) => &hash[..idx],
        None => hash,
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{} B", bytes)
    }
}

/// Convert days since 1970-01-01 to (year, month, day) in the proleptic Gregorian calendar.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn format_epoch_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        year, month, day, hours, mins
    )
}

fn format_relative_age(epoch_secs: u64, now_secs: u64) -> String {
    let diff = now_secs.saturating_sub(epoch_secs);
    if diff < 60 {
        "just now".to_string()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86_400)
    }
}

fn format_timestamp(raw: &str, now_secs: u64) -> String {
    if let Ok(epoch) = raw.trim().parse::<u64>() {
        if epoch == 0 {
            return "unknown".to_string();
        }
        format!(
            "{}  ({})",
            format_relative_age(epoch, now_secs),
            format_epoch_utc(epoch)
        )
    } else {
        raw.trim().to_string()
    }
}

fn format_version_change(c: &PackageChange) -> String {
    match (&c.old_version, &c.new_version) {
        (Some(old), Some(new)) if old == new => format!("{} (rebuilt)", new),
        (Some(old), Some(new)) => format!("{} → {}", old, new),
        (None, Some(new)) => new.clone(),
        (Some(old), None) => old.clone(),
        (None, None) => String::new(),
    }
}

fn format_pkg_list_preview(items: &[String], max_items: usize) -> String {
    if items.len() <= max_items {
        items.join(", ")
    } else {
        let head = items[..max_items].join(", ");
        format!("{} (+{} more)", head, items.len() - max_items)
    }
}

fn render_sync_result(res: &SyncResult, dry_run: bool) -> String {
    let mut out = String::new();
    let target_meta = {
        let mut parts = Vec::new();
        if let Some(branch) = &res.branch
            && !branch.is_empty()
        {
            parts.push(branch.clone());
        }
        if !res.tree.is_empty() {
            parts.push(format!("tree {}", short_hash(&res.tree)));
        }
        if let Some(profile) = &res.profile
            && !profile.is_empty()
        {
            parts.push(format!("profile {}", profile));
        }
        parts.join(" · ")
    };

    if !res.changed {
        let _ = writeln!(
            out,
            "{} System is already up to date ({}).",
            style("✓").green().bold(),
            style(target_meta).dim()
        );
        return out;
    }

    if dry_run {
        let _ = writeln!(
            out,
            "{} {}  {}",
            style("→").cyan().bold(),
            style("Sync Plan").bold(),
            style("(dry run)").dim()
        );
    } else if let Some(gen_name) = &res.generation {
        let _ = writeln!(
            out,
            "{} Synchronized {}",
            style("✓").green().bold(),
            style(gen_name).cyan().bold()
        );
    } else {
        let _ = writeln!(out, "{} Synchronized", style("✓").green().bold());
    }

    if !target_meta.is_empty() {
        let _ = writeln!(out, "  {:<11} {}", style("Target").bold(), target_meta);
    }

    let mut transitions = Vec::new();
    if let (Some(prev), Some(next)) = (&res.previous_profile, &res.profile)
        && prev != next
    {
        transitions.push(format!("profile {} → {}", prev, next));
    }
    if let (Some(prev), Some(next)) = (&res.previous_branch, &res.branch)
        && prev != next
    {
        transitions.push(format!("branch {} → {}", prev, next));
    }
    if let Some(prev) = &res.previous_tree
        && prev != &res.tree
    {
        transitions.push(format!(
            "tree {} → {}",
            short_hash(prev),
            short_hash(&res.tree)
        ));
    }
    if !transitions.is_empty() {
        let _ = writeln!(
            out,
            "  {:<11} {}",
            style("Transition").bold(),
            style(transitions.join(" · ")).yellow()
        );
    }

    let installed_rows: Vec<PackageChange> = if !res.installed_details.is_empty() {
        res.installed_details.clone()
    } else {
        res.installed
            .iter()
            .map(|n| PackageChange {
                name: n.clone(),
                ..Default::default()
            })
            .collect()
    };
    let updated_rows: Vec<PackageChange> = if !res.updated_details.is_empty() {
        res.updated_details.clone()
    } else {
        res.updated
            .iter()
            .map(|n| PackageChange {
                name: n.clone(),
                ..Default::default()
            })
            .collect()
    };
    let removed_rows: Vec<PackageChange> = if !res.removed_details.is_empty() {
        res.removed_details.clone()
    } else {
        res.removed
            .iter()
            .map(|n| PackageChange {
                name: n.clone(),
                ..Default::default()
            })
            .collect()
    };

    if !installed_rows.is_empty() {
        let heading = if dry_run { "Install" } else { "Installed" };
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style(heading).green().bold(),
            installed_rows.len()
        );
        for c in &installed_rows {
            let ver = format_version_change(c);
            let mut tags = Vec::new();
            if dry_run && let Some(sz) = c.size {
                tags.push(format_bytes(sz));
            }
            if c.source == "local" {
                tags.push("local".to_string());
            }
            if dry_run && c.cached {
                tags.push("cached".to_string());
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!("  {}", style(format!("({})", tags.join(", "))).dim())
            };
            let _ = writeln!(
                out,
                "    {} {:<20} {}{}",
                style("+").green().bold(),
                c.name,
                style(ver).dim(),
                suffix
            );
        }
    }

    if !updated_rows.is_empty() {
        let heading = if dry_run { "Update" } else { "Updated" };
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style(heading).yellow().bold(),
            updated_rows.len()
        );
        for c in &updated_rows {
            let ver = format_version_change(c);
            let mut tags = Vec::new();
            if dry_run && let Some(sz) = c.size {
                tags.push(format_bytes(sz));
            }
            if c.source == "local" {
                tags.push("local".to_string());
            }
            if dry_run && c.cached {
                tags.push("cached".to_string());
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!("  {}", style(format!("({})", tags.join(", "))).dim())
            };
            let _ = writeln!(
                out,
                "    {} {:<20} {}{}",
                style("~").yellow().bold(),
                c.name,
                style(ver).dim(),
                suffix
            );
        }
    }

    if !removed_rows.is_empty() {
        let heading = if dry_run { "Remove" } else { "Removed" };
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style(heading).red().bold(),
            removed_rows.len()
        );
        for c in &removed_rows {
            let ver = format_version_change(c);
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                style("-").red().bold(),
                c.name,
                style(ver).dim()
            );
        }
    }

    let mut summary_parts = Vec::new();
    if !installed_rows.is_empty() {
        summary_parts.push(format!(
            "+{} {}",
            installed_rows.len(),
            if dry_run { "install" } else { "installed" }
        ));
    }
    if !updated_rows.is_empty() {
        summary_parts.push(format!(
            "~{} {}",
            updated_rows.len(),
            if dry_run { "update" } else { "updated" }
        ));
    }
    if !removed_rows.is_empty() {
        summary_parts.push(format!(
            "-{} {}",
            removed_rows.len(),
            if dry_run { "remove" } else { "removed" }
        ));
    }
    let _ = writeln!(out);
    if res.uki_updated {
        let _ = writeln!(
            out,
            "  {:<11} {}",
            style("UKI").bold(),
            style("updated on /boot").cyan()
        );
    }
    if !summary_parts.is_empty() {
        let _ = writeln!(
            out,
            "  {:<11} {}",
            style("Summary").bold(),
            summary_parts.join(", ")
        );
    }
    if dry_run && (res.download_packages > 0 || res.cached_packages > 0) {
        let dl_str = if res.download_packages > 0 {
            format!(
                "{} across {} package(s)",
                format_bytes(res.download_bytes),
                res.download_packages
            )
        } else {
            "0 B (all cached)".to_string()
        };
        let cached_note = if res.cached_packages > 0 && res.download_packages > 0 {
            format!(" ({} cached)", res.cached_packages)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  {:<11} {}{}",
            style("Download").bold(),
            dl_str,
            style(cached_note).dim()
        );
    }

    if dry_run {
        let _ = writeln!(
            out,
            "\n{}",
            style("No changes made (dry run). Run 'straylight sync' to apply.").dim()
        );
    } else if res.reboot_required {
        let gen_label = res.generation.as_deref().unwrap_or("the new generation");
        let _ = writeln!(
            out,
            "\n{}",
            style(format!("Reboot to activate {}.", gen_label)).bold()
        );
    }

    out
}

fn render_status(st: &StatusResult, now_secs: u64) -> String {
    let mut out = String::new();

    let mut badges = Vec::new();
    if !st.drift_detected && !st.reboot_required && !st.update_available {
        badges.push(style("● Up to date").green().bold().to_string());
    } else {
        if st.drift_detected {
            badges.push(style("▲ Drift detected").yellow().bold().to_string());
        }
        if st.update_available {
            badges.push(style("↑ Update available").cyan().bold().to_string());
        }
        if st.reboot_required {
            badges.push(style("↻ Reboot required").yellow().bold().to_string());
        }
    }
    let _ = writeln!(
        out,
        "{}  {}",
        style("System Status").bold(),
        badges.join("  ·  ")
    );

    // Generation section
    let _ = writeln!(out, "\n{}", style("Generation").bold().underlined());
    let running_meta = if st.active_package_count > 0 {
        format!(
            "({} · {} packages)",
            st.active_profile, st.active_package_count
        )
    } else {
        format!("({})", st.active_profile)
    };
    let _ = writeln!(
        out,
        "  {:<13} {}  {}",
        style("Running").bold(),
        style(&st.active_subvolume).cyan(),
        style(running_meta).dim()
    );
    if !st.active_branch.is_empty() {
        let _ = writeln!(out, "  {:<13} {}", style("Branch").bold(), st.active_branch);
    }
    let _ = writeln!(
        out,
        "  {:<13} {}",
        style("Tree").bold(),
        if st.active_tree.is_empty() {
            style("(untracked)".to_string()).dim()
        } else {
            style(short_hash(&st.active_tree).to_string()).dim()
        }
    );
    if let Some(synced) = &st.active_synced_at
        && synced != "0"
    {
        let _ = writeln!(
            out,
            "  {:<13} {}",
            style("Synced").bold(),
            format_timestamp(synced, now_secs)
        );
    }

    if st.reboot_required
        && let Some(pending_subvol) = &st.pending_subvolume
    {
        let _ = writeln!(out);
        let pending_meta = match st.pending_package_count {
            Some(cnt) if cnt > 0 => format!("(reboot required · {} packages)", cnt),
            _ => "(reboot required)".to_string(),
        };
        let _ = writeln!(
            out,
            "  {:<13} {}  {}",
            style("Pending").bold(),
            style(pending_subvol).yellow().bold(),
            style(pending_meta).yellow()
        );
        if let Some(pending_profile) = &st.pending_profile {
            let prof_note = if pending_profile != &st.active_profile {
                format!("{}  (was {})", pending_profile, st.active_profile)
            } else {
                pending_profile.clone()
            };
            let _ = writeln!(out, "  {:<13} {}", style("Profile").bold(), prof_note);
        }
        if let Some(pending_branch) = &st.pending_branch
            && pending_branch != &st.active_branch
        {
            let _ = writeln!(
                out,
                "  {:<13} {}  (was {})",
                style("Branch").bold(),
                pending_branch,
                st.active_branch
            );
        }
        if let Some(pending_tree) = &st.pending_tree
            && !pending_tree.is_empty()
        {
            let _ = writeln!(
                out,
                "  {:<13} {}",
                style("Tree").bold(),
                style(short_hash(pending_tree)).dim()
            );
        }
        if let Some(pending_synced) = &st.pending_synced_at
            && pending_synced != "0"
        {
            let _ = writeln!(
                out,
                "  {:<13} {}",
                style("Synced").bold(),
                format_timestamp(pending_synced, now_secs)
            );
        }
        let mut diff_parts = Vec::new();
        if !st.pending_gen_added.is_empty() {
            diff_parts.push(format!("+{} added", st.pending_gen_added.len()));
        }
        if !st.pending_gen_updated.is_empty() {
            diff_parts.push(format!("~{} updated", st.pending_gen_updated.len()));
        }
        if !st.pending_gen_removed.is_empty() {
            diff_parts.push(format!("-{} removed", st.pending_gen_removed.len()));
        }
        if !diff_parts.is_empty() {
            let _ = writeln!(
                out,
                "  {:<13} {}",
                style("Diff").bold(),
                diff_parts.join(", ")
            );
            if !st.pending_gen_added.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    style("+").green(),
                    format_pkg_list_preview(&st.pending_gen_added, 6)
                );
            }
            if !st.pending_gen_updated.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    style("~").yellow(),
                    format_pkg_list_preview(&st.pending_gen_updated, 6)
                );
            }
            if !st.pending_gen_removed.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    style("-").red(),
                    format_pkg_list_preview(&st.pending_gen_removed, 6)
                );
            }
        }
    }

    if let Some(pin) = &st.pinned_tree {
        let _ = writeln!(
            out,
            "  {:<13} {}",
            style("Pinned Tree").bold(),
            style(short_hash(pin)).yellow()
        );
    }

    // Repository section
    if let Some(repo) = &st.repo {
        let _ = writeln!(out, "\n{}", style("Repository").bold().underlined());
        let url_disp = repo
            .repo_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(unconfigured)");
        let _ = writeln!(out, "  {:<13} {}", style("URL").bold(), url_disp);
        let _ = writeln!(out, "  {:<13} {}", style("Branch").bold(), repo.branch);
        let check_disp = match &repo.last_checked_at {
            Some(ts) => format_timestamp(ts, now_secs),
            None => style("never").yellow().to_string(),
        };
        let _ = writeln!(out, "  {:<13} {}", style("Last Check").bold(), check_disp);
        if let Some(rt) = &repo.last_remote_tree
            && !rt.is_empty()
        {
            let status_note = if st.update_available {
                style("  (update available)".to_string()).cyan().bold()
            } else {
                style("  (matches local)".to_string()).dim()
            };
            let _ = writeln!(
                out,
                "  {:<13} {}{}",
                style("Remote Tree").bold(),
                style(short_hash(rt)).dim(),
                status_note
            );
        }
        if let Some(err) = &repo.last_error {
            let err_age = repo
                .last_error_at
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .map(|t| format!("{}: ", format_relative_age(t, now_secs)))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "  {:<13} {}",
                style("Last Error").bold(),
                style(format!("{}{}", err_age, err)).red()
            );
        }
    }

    // Pending changes section (what the next sync will do)
    let pc = &st.pending_changes;
    if !pc.is_empty() || st.update_available || st.drift_detected {
        let _ = writeln!(
            out,
            "\n{}",
            style("Pending Changes (next sync)").bold().underlined()
        );
        if let (Some(from), Some(to)) = (&pc.profile_from, &pc.profile_to) {
            let _ = writeln!(
                out,
                "  {} {:<18} {} → {}",
                style("~").yellow().bold(),
                "profile",
                from,
                style(to).bold()
            );
        } else if let Some(to) = &pc.profile_to {
            let _ = writeln!(
                out,
                "  {} {:<18} → {}",
                style("~").yellow().bold(),
                "profile",
                style(to).bold()
            );
        }
        if let (Some(from), Some(to)) = (&pc.branch_from, &pc.branch_to) {
            let _ = writeln!(
                out,
                "  {} {:<18} {} → {}",
                style("~").yellow().bold(),
                "branch",
                from,
                style(to).bold()
            );
        }
        if let Some(to) = &pc.tree_to {
            let from_disp = pc
                .tree_from
                .as_deref()
                .map(short_hash)
                .unwrap_or("(untracked)");
            let _ = writeln!(
                out,
                "  {} {:<18} {} → {}",
                style("~").yellow().bold(),
                "tree pin",
                from_disp,
                style(short_hash(to)).bold()
            );
        }
        for pkg in &pc.add_packages {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                style("+").green().bold(),
                pkg,
                style("(app)").dim()
            );
        }
        for pkg in &pc.local_add {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                style("+").green().bold(),
                pkg,
                style("(local override)").dim()
            );
        }
        for pkg in &pc.local_update {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                style("~").yellow().bold(),
                pkg,
                style("(local override)").dim()
            );
        }
        for pkg in &pc.remove_packages {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                style("-").red().bold(),
                pkg,
                style("(app)").dim()
            );
        }
        for pkg in &pc.local_remove {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                style("-").red().bold(),
                pkg,
                style("(local override)").dim()
            );
        }
        if st.update_available
            && let Some(rt) = st.repo.as_ref().and_then(|r| r.last_remote_tree.as_deref())
        {
            let _ = writeln!(
                out,
                "  {} remote tree {} is newer than local",
                style("↑").cyan().bold(),
                short_hash(rt)
            );
        }
        let _ = writeln!(
            out,
            "\n  {}",
            style("Run 'straylight sync --dry-run' to preview full package versions, or 'straylight sync' to apply.").dim()
        );
    }

    // Desired packages section
    let _ = writeln!(
        out,
        "\n{}",
        style("Desired Configuration").bold().underlined()
    );
    let _ = writeln!(
        out,
        "  {:<13} {}",
        style("Profile").bold(),
        st.desired_profile
    );
    let _ = writeln!(
        out,
        "  {:<13} {}",
        style("Apps").bold(),
        if st.desired_apps.is_empty() {
            style("(none)".to_string()).dim().to_string()
        } else {
            st.desired_apps.join(", ")
        }
    );

    if st.reboot_required
        && !st.drift_detected
        && let Some(pending_subvol) = &st.pending_subvolume
    {
        let _ = writeln!(
            out,
            "\n{}",
            style(format!("Reboot to activate {}.", pending_subvol)).bold()
        );
    }

    out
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
    print!("{}", render_sync_result(&res, dry_run));
    Ok(())
}

fn render_restore_result(res: &RestoreResult) -> String {
    let mut out = String::new();
    for warning in &res.warnings {
        let _ = writeln!(out, "{} {}", style("Warning:").yellow().bold(), warning);
    }

    if !res.drifted.is_empty() {
        let _ = writeln!(
            out,
            "{} Drift detected in {} package(s) ({} checked):",
            style("!").yellow().bold(),
            res.drifted.len(),
            res.checked_packages
        );
        for pkg in &res.drifted {
            let _ = writeln!(
                out,
                "  {} {} {} {}",
                style("~").yellow().bold(),
                style(&pkg.package).bold(),
                style(&pkg.version).dim(),
                style(format!("(ledger v{})", pkg.ledger_version)).dim()
            );
            for drift in &pkg.drifts {
                let _ = writeln!(
                    out,
                    "    {} {} ({}): {}",
                    style("-").red().bold(),
                    drift.path,
                    style(&drift.kind).yellow(),
                    drift.detail
                );
            }
        }
    }

    if res.clean {
        let suffix = if res.cached_check {
            " (cached check)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} All {} installed packages verified clean{}.",
            style("✓").green().bold(),
            res.checked_packages,
            suffix
        );
    } else if !res.check_only
        && let Some(gen_name) = &res.generation
    {
        let suffix = if res.cached_check {
            " (from cached check)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} Restored {} package(s) into generation {}{}",
            style("✓").green().bold(),
            res.restored.len(),
            style(gen_name).cyan().bold(),
            suffix
        );
        if !res.restored.is_empty() {
            let _ = writeln!(out, "  Restored: {}", res.restored.join(", "));
        }
        if res.reboot_required {
            let _ = writeln!(
                out,
                "  {} Reboot required to boot into restored generation {}.",
                style("Notice:").cyan().bold(),
                gen_name
            );
        }
    }

    out
}

fn run_restore(check: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let is_tty = Term::stderr().is_term();

    let mut pb: Option<ProgressBar> = None;

    let res = client.restore(check, |ev| {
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
    print!("{}", render_restore_result(&res));
    if check && !res.clean {
        return Err(format!(
            "Integrity check failed: {} drifted package(s) detected.",
            res.drifted.len()
        ));
    }
    Ok(())
}

fn run_status(as_json: bool, refresh: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let st = client.status_with_refresh(refresh)?;
    if as_json {
        let out = serde_json::to_string_pretty(&st)
            .map_err(|e| format!("Failed to serialize status: {}", e))?;
        println!("{}", out);
        return Ok(());
    }

    print!("{}", render_status(&st, now_epoch_secs()));
    Ok(())
}

fn format_bytes_opt(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => format_bytes(b),
        None => "-".to_string(),
    }
}

fn format_short_timestamp(raw: &str, now_secs: u64) -> String {
    if let Ok(epoch) = raw.trim().parse::<u64>() {
        if epoch == 0 {
            return "-".to_string();
        }
        format!(
            "{} ({})",
            format_relative_age(epoch, now_secs),
            &format_epoch_utc(epoch)[5..16]
        )
    } else {
        raw.trim().to_string()
    }
}

fn render_generation_list(res: &GenerationListResult, now_secs: u64) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {}",
        style("Generations").bold(),
        style(format!(
            "({} total · {} exclusive · {} cache across {} file(s))",
            res.generations.len(),
            format_bytes(res.total_exclusive_bytes),
            format_bytes(res.cache_bytes),
            res.cache_files
        ))
        .dim()
    );

    if res.generations.is_empty() {
        let _ = writeln!(out, "\n  {}", style("(no generations found)").dim());
    } else {
        #[derive(Clone, Copy)]
        enum StateStyle {
            Running,
            Default,
            Pinned,
            NoEntry,
            Normal,
        }

        const HEADERS: [&str; 10] = [
            "GEN", "STATE", "CREATED", "PROFILE", "BRANCH", "TREE", "PKGS", "KERNEL", "TOTAL",
            "EXCL",
        ];
        const RIGHT_ALIGN: [bool; 10] = [
            false, false, false, false, false, false, true, false, true, true,
        ];

        let mut rows: Vec<([String; 10], StateStyle)> = Vec::with_capacity(res.generations.len());
        let mut widths: [usize; 10] = HEADERS.map(|h| h.len());

        for g in &res.generations {
            let marker = if g.is_running { "*" } else { " " };
            let gen_col = format!("{}{}", marker, g.number);
            let mut states = Vec::new();
            if g.is_running {
                states.push("running");
            }
            if g.is_default && !g.is_running {
                states.push("pending");
            }
            if g.is_pinned {
                states.push("pinned");
            }
            if !g.has_boot_entry {
                states.push("no-entry");
            }
            let state_plain = if states.is_empty() {
                "-".to_string()
            } else {
                states.join(",")
            };
            let state_kind = if g.is_running {
                StateStyle::Running
            } else if g.is_default {
                StateStyle::Default
            } else if g.is_pinned {
                StateStyle::Pinned
            } else if !g.has_boot_entry {
                StateStyle::NoEntry
            } else {
                StateStyle::Normal
            };
            let created = g
                .created_at
                .as_deref()
                .map(|s| format_short_timestamp(s, now_secs))
                .unwrap_or_else(|| "-".to_string());
            let profile = g.profile.as_deref().unwrap_or("-").to_string();
            let branch = g.branch.as_deref().unwrap_or("-").to_string();
            let tree = g.tree.as_deref().map(short_hash).unwrap_or("-").to_string();
            let kernel = g.kernel.as_deref().unwrap_or("-").to_string();
            let pkgs = if g.package_count > 0 {
                g.package_count.to_string()
            } else {
                "-".to_string()
            };
            let total = format_bytes_opt(g.total_bytes);
            let excl = format_bytes_opt(g.exclusive_bytes);

            let cells = [
                gen_col,
                state_plain,
                created,
                profile,
                branch,
                tree,
                pkgs,
                kernel,
                total,
                excl,
            ];
            for (i, cell) in cells.iter().enumerate() {
                widths[i] = widths[i].max(cell.len());
            }
            rows.push((cells, state_kind));
        }

        let pad_cell = |val: &str, width: usize, right: bool| -> String {
            if right {
                format!("{:>width$}", val, width = width)
            } else {
                format!("{:<width$}", val, width = width)
            }
        };

        let header_cells: Vec<String> = HEADERS
            .iter()
            .enumerate()
            .map(|(i, h)| {
                style(pad_cell(h, widths[i], RIGHT_ALIGN[i]))
                    .bold()
                    .to_string()
            })
            .collect();
        let _ = writeln!(out, "\n  {}", header_cells.join("  "));

        for (cells, state_kind) in rows {
            let rendered_cells: Vec<String> = cells
                .iter()
                .enumerate()
                .map(|(i, val)| {
                    let padded = pad_cell(val, widths[i], RIGHT_ALIGN[i]);
                    if i == 1 {
                        match state_kind {
                            StateStyle::Running => style(padded).green().bold().to_string(),
                            StateStyle::Default => style(padded).yellow().bold().to_string(),
                            StateStyle::Pinned => style(padded).cyan().to_string(),
                            StateStyle::NoEntry => style(padded).red().to_string(),
                            StateStyle::Normal => style(padded).dim().to_string(),
                        }
                    } else {
                        padded
                    }
                })
                .collect();
            let _ = writeln!(out, "  {}", rendered_cells.join("  "));
        }
    }

    if !res.orphans.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            style("Orphans Detected").yellow().bold().underlined()
        );
        if res.orphans.staging_subvolume {
            let _ = writeln!(
                out,
                "  {} Leftover staging subvolume (@rootfs.next)",
                style("!").yellow().bold()
            );
        }
        if res.orphans.stale_wal {
            let _ = writeln!(
                out,
                "  {} Stale transaction WAL (/var/lib/freeside/sync-state.toml)",
                style("!").yellow().bold()
            );
        }
        if !res.orphans.orphan_boot_entries.is_empty() {
            let _ = writeln!(
                out,
                "  {} Orphan boot entries ({}): {}",
                style("!").yellow().bold(),
                res.orphans.orphan_boot_entries.len(),
                res.orphans.orphan_boot_entries.join(", ")
            );
        }
        if !res.orphans.unreferenced_ukis.is_empty() {
            let _ = writeln!(
                out,
                "  {} Unreferenced UKIs ({}): {}",
                style("!").yellow().bold(),
                res.orphans.unreferenced_ukis.len(),
                res.orphans.unreferenced_ukis.join(", ")
            );
        }
        if res.orphans.tmp_files > 0 {
            let _ = writeln!(
                out,
                "  {} Temporary files (*.straylight_tmp): {}",
                style("!").yellow().bold(),
                res.orphans.tmp_files
            );
        }
        let _ = writeln!(
            out,
            "  {}",
            style("Run 'straylight gen prune --recover-only' to clean orphans.").dim()
        );
    }

    out
}

fn render_generation_diff(diff: &GenerationDiffResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {} → {}",
        style("Generation Diff").bold(),
        style(&diff.from).dim(),
        style(&diff.to).cyan().bold()
    );
    let mut transitions = Vec::new();
    if diff.from_profile != diff.to_profile {
        transitions.push(format!(
            "profile {} → {}",
            diff.from_profile.as_deref().unwrap_or("-"),
            diff.to_profile.as_deref().unwrap_or("-")
        ));
    }
    if diff.from_branch != diff.to_branch {
        transitions.push(format!(
            "branch {} → {}",
            diff.from_branch.as_deref().unwrap_or("-"),
            diff.to_branch.as_deref().unwrap_or("-")
        ));
    }
    if diff.from_tree != diff.to_tree {
        transitions.push(format!(
            "tree {} → {}",
            diff.from_tree.as_deref().map(short_hash).unwrap_or("-"),
            diff.to_tree.as_deref().map(short_hash).unwrap_or("-")
        ));
    }
    if !transitions.is_empty() {
        let _ = writeln!(
            out,
            "  {:<11} {}",
            style("Transition").bold(),
            style(transitions.join(" · ")).yellow()
        );
    }

    if diff.added.is_empty() && diff.updated.is_empty() && diff.removed.is_empty() {
        let _ = writeln!(out, "\n  {}", style("No package differences.").dim());
        return out;
    }

    if !diff.added.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style("Added").green().bold(),
            diff.added.len()
        );
        for c in &diff.added {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                style("+").green().bold(),
                c.name,
                style(format_version_change(c)).dim()
            );
        }
    }
    if !diff.updated.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style("Updated").yellow().bold(),
            diff.updated.len()
        );
        for c in &diff.updated {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                style("~").yellow().bold(),
                c.name,
                style(format_version_change(c)).dim()
            );
        }
    }
    if !diff.removed.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            style("Removed").red().bold(),
            diff.removed.len()
        );
        for c in &diff.removed {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                style("-").red().bold(),
                c.name,
                style(format_version_change(c)).dim()
            );
        }
    }

    let mut summary = Vec::new();
    if !diff.added.is_empty() {
        summary.push(format!("+{} added", diff.added.len()));
    }
    if !diff.updated.is_empty() {
        summary.push(format!("~{} updated", diff.updated.len()));
    }
    if !diff.removed.is_empty() {
        summary.push(format!("-{} removed", diff.removed.len()));
    }
    let _ = writeln!(
        out,
        "\n  {:<11} {}",
        style("Summary").bold(),
        summary.join(", ")
    );
    out
}

fn render_prune_result(res: &PruneResult, action_label: &str) -> String {
    let mut out = String::new();
    let nothing = res.removed_generations.is_empty()
        && res.removed_boot_entries.is_empty()
        && res.removed_ukis.is_empty()
        && res.removed_cache_files == 0
        && res.freed_bytes == 0;
    if nothing {
        let _ = writeln!(out, "{} Nothing to clean up.", style("✓").green().bold());
        return out;
    }

    if res.dry_run {
        let _ = writeln!(
            out,
            "{} {} Plan  {}",
            style("→").cyan().bold(),
            style(action_label).bold(),
            style("(dry run)").dim()
        );
    } else {
        let _ = writeln!(
            out,
            "{} {} completed",
            style("✓").green().bold(),
            style(action_label).bold()
        );
    }

    if !res.removed_generations.is_empty() {
        let _ = writeln!(
            out,
            "  {:<13} {} ({})",
            style("Generations").bold(),
            res.removed_generations.join(", "),
            res.removed_generations.len()
        );
    }
    if !res.removed_boot_entries.is_empty() {
        let _ = writeln!(
            out,
            "  {:<13} {} ({})",
            style("Boot Entries").bold(),
            res.removed_boot_entries.join(", "),
            res.removed_boot_entries.len()
        );
    }
    if !res.removed_ukis.is_empty() {
        let _ = writeln!(
            out,
            "  {:<13} {} ({})",
            style("UKIs").bold(),
            res.removed_ukis.join(", "),
            res.removed_ukis.len()
        );
    }
    if res.removed_cache_files > 0 {
        let _ = writeln!(
            out,
            "  {:<13} {} tarball(s)",
            style("Cache").bold(),
            res.removed_cache_files
        );
    }

    let verb = if res.dry_run { "Reclaimable" } else { "Freed" };
    let mut parts = Vec::new();
    if res.generations_freed_bytes > 0 {
        parts.push(format!(
            "generations {}",
            format_bytes(res.generations_freed_bytes)
        ));
    }
    if res.boot_freed_bytes > 0 {
        parts.push(format!("/boot {}", format_bytes(res.boot_freed_bytes)));
    }
    if res.cache_freed_bytes > 0 {
        parts.push(format!("cache {}", format_bytes(res.cache_freed_bytes)));
    }
    let breakdown = if parts.is_empty() {
        String::new()
    } else {
        format!("  ({})", parts.join(", "))
    };
    let _ = writeln!(
        out,
        "  {:<13} {}{}",
        style(verb).bold(),
        format_bytes(res.freed_bytes),
        style(breakdown).dim()
    );
    if res.dry_run {
        let _ = writeln!(
            out,
            "\n{}",
            style("No changes made (dry run). Re-run without --dry-run to apply.").dim()
        );
    }
    out
}

fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Status { json, refresh } => run_status(json, refresh),
        Commands::Add { packages } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let apps = client.add_packages(&packages)?;
            println!(
                "{} Added {} to desired apps.",
                style("✓").green().bold(),
                packages.join(", ")
            );
            println!("  Desired apps: {}", apps.join(", "));
            println!("  {}", style("Run 'straylight sync' to apply.").dim());
            Ok(())
        }
        Commands::Remove { packages } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let apps = client.remove_packages(&packages)?;
            println!(
                "{} Updated desired apps (removed {}).",
                style("✓").green().bold(),
                packages.join(", ")
            );
            println!(
                "  Desired apps: {}",
                if apps.is_empty() {
                    "(none)".to_string()
                } else {
                    apps.join(", ")
                }
            );
            println!("  {}", style("Run 'straylight sync' to apply.").dim());
            Ok(())
        }
        Commands::Sync { dry_run } => run_sync(dry_run, &[], &[]),
        Commands::Restore { check } => run_restore(check),
        Commands::Gen { command } => match command {
            GenCommands::List { json } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.list_generations()?;
                if json {
                    let out = serde_json::to_string_pretty(&res)
                        .map_err(|e| format!("Failed to serialize generations: {}", e))?;
                    println!("{}", out);
                } else {
                    print!("{}", render_generation_list(&res, now_epoch_secs()));
                }
                Ok(())
            }
            GenCommands::Diff { from, to, json } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let diff = client.diff_generations(&from, to.as_deref())?;
                if json {
                    let out = serde_json::to_string_pretty(&diff)
                        .map_err(|e| format!("Failed to serialize generation diff: {}", e))?;
                    println!("{}", out);
                } else {
                    print!("{}", render_generation_diff(&diff));
                }
                Ok(())
            }
            GenCommands::Rollback { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.rollback_generation(generation.as_deref())?;
                println!(
                    "{} Default boot generation set to {} (was {}).",
                    style("✓").green().bold(),
                    style(&res.generation).cyan().bold(),
                    style(&res.previous_default).dim()
                );
                if res.reboot_required {
                    println!(
                        "{}",
                        style(format!("Reboot to activate {}.", res.generation)).bold()
                    );
                }
                Ok(())
            }
            GenCommands::Pin { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.pin_generation(&generation, true)?;
                println!(
                    "{} Pinned generation {} (protected from prune/remove).",
                    style("✓").green().bold(),
                    style(&res.generation).cyan().bold()
                );
                Ok(())
            }
            GenCommands::Unpin { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.pin_generation(&generation, false)?;
                println!(
                    "{} Unpinned generation {}.",
                    style("✓").green().bold(),
                    style(&res.generation).cyan().bold()
                );
                Ok(())
            }
            GenCommands::Remove {
                generations,
                dry_run,
            } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.remove_generations(&generations, dry_run)?;
                print!("{}", render_prune_result(&res, "Remove"));
                Ok(())
            }
            GenCommands::Prune {
                keep,
                older_than,
                cache,
                recover_only,
                dry_run,
            } => {
                let older_than_secs = match older_than {
                    Some(raw) => Some(parse_duration_secs(&raw).map_err(|e| e.to_string())?),
                    None => None,
                };
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.prune_with_options(
                    keep,
                    recover_only,
                    dry_run,
                    older_than_secs,
                    cache,
                )?;
                print!("{}", render_prune_result(&res, "Prune"));
                Ok(())
            }
        },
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
            PkgCommands::Upload(args) => {
                let registry_url = args
                    .registry
                    .or_else(|| std::env::var("STRAYLIGHT_REGISTRY_URL").ok())
                    .ok_or_else(|| {
                        "Registry URL must be passed via --registry or STRAYLIGHT_REGISTRY_URL"
                            .to_string()
                    })?;
                let packages_dir = args
                    .packages_dir
                    .or_else(|| {
                        std::env::var("STRAYLIGHT_PACKAGES_ROOT")
                            .ok()
                            .map(PathBuf::from)
                    })
                    .unwrap_or_else(|| PathBuf::from("packages"));
                let tarballs_dir = args
                    .tarballs_dir
                    .or_else(|| {
                        std::env::var("STRAYLIGHT_BUILDER_OUTPUT_ROOT")
                            .ok()
                            .map(PathBuf::from)
                    })
                    .unwrap_or_else(|| PathBuf::from("build/packages"));
                let res = upload_packages(&UploadOptions {
                    packages: args.pkgs,
                    pr: args.pr,
                    registry_url,
                    ssh_key: args.ssh_key,
                    packages_dir,
                    tarballs_dir,
                    base_tree: args.base_tree,
                })
                .map_err(|e| e.to_string())?;
                println!(
                    "{} Uploaded {} blob(s) to pr-{} (tree {}).",
                    style("✓").green().bold(),
                    res.uploaded_blobs,
                    res.pr,
                    res.published_tree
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
        Commands::Search {
            queries,
            group,
            refresh,
            offline,
            json,
        } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let res = client.search_packages(&queries, group.as_deref(), refresh, offline)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_search_results(&res));
            }
            Ok(())
        }
        Commands::List {
            explicit,
            local,
            upgradable,
            target_gen,
            refresh,
            offline,
            json,
        } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let res = client.list_packages(
                explicit,
                local,
                upgradable,
                target_gen.as_deref(),
                refresh,
                offline,
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_list_packages(&res));
            }
            Ok(())
        }
        Commands::Show {
            package,
            files,
            target_gen,
            refresh,
            offline,
            json,
        } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let res = client.show_package(
                &package,
                files,
                target_gen.as_deref(),
                refresh,
                offline,
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                print!("{}", render_show_package(&res));
            }
            Ok(())
        }
    }
}

fn render_search_results(res: &SearchPackagesResult) -> String {
    let mut out = String::new();
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "{} {}", style("!").yellow().bold(), style(warn).dim());
    }
    if res.results.is_empty() {
        let _ = writeln!(out, "{}", style("No matching packages found.").dim());
        return out;
    }

    for hit in &res.results {
        let mut badges = Vec::new();
        if let Some(iv) = &hit.installed_version {
            if hit.is_local {
                badges.push(style("[installed, local]".to_string()).yellow().to_string());
            } else if hit.update_available {
                let ver_info = if iv == &hit.version {
                    format!("[installed: {} (rebuilt)]", iv)
                } else {
                    format!("[installed: {} → {}]", iv, hit.version)
                };
                badges.push(style(ver_info).cyan().to_string());
            } else {
                badges.push(style("[installed]".to_string()).green().to_string());
            }
        }
        if hit.pending_add {
            badges.push(style("[pending add]".to_string()).cyan().to_string());
        }
        if hit.pending_remove {
            badges.push(style("[pending remove]".to_string()).red().to_string());
        }
        let group_str = hit
            .group
            .as_deref()
            .map(|g| format!(" {}", style(format!("({})", g)).dim()))
            .unwrap_or_default();
        let badge_str = if badges.is_empty() {
            String::new()
        } else {
            format!("  {}", badges.join(" "))
        };

        let _ = writeln!(
            out,
            "{}  {}{}{}",
            style(&hit.name).bold(),
            style(&hit.version).dim(),
            group_str,
            badge_str
        );
        if let Some(desc) = &hit.description
            && !desc.trim().is_empty()
        {
            let _ = writeln!(out, "    {}", desc.trim());
        }
    }
    out
}

fn render_list_packages(res: &ListPackagesResult) -> String {
    let mut out = String::new();
    let mut meta = Vec::new();
    if let Some(prof) = &res.profile {
        meta.push(format!("profile {}", prof));
    }
    if let Some(br) = &res.branch {
        meta.push(br.clone());
    }
    if let Some(tr) = &res.tree {
        meta.push(format!("tree {}", short_hash(tr)));
    }
    let meta_str = if meta.is_empty() {
        String::new()
    } else {
        format!("  {}", style(format!("({})", meta.join(" · "))).dim())
    };
    let _ = writeln!(
        out,
        "{}  {}{}",
        style("Installed Packages").bold(),
        style(&res.generation).cyan(),
        meta_str
    );
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "  {} {}", style("!").yellow().bold(), style(warn).dim());
    }

    if res.packages.is_empty() {
        let _ = writeln!(out, "\n  {}", style("(no packages matched)").dim());
        return out;
    }

    let has_upgradable = res.packages.iter().any(|p| p.upgradable);
    let mut name_w = "NAME".len();
    let mut ver_w = "VERSION".len();
    let mut orig_w = "ORIGIN".len();
    for p in &res.packages {
        name_w = name_w.max(p.name.len());
        let ver_disp = if p.upgradable {
            if p.rebuilt {
                format!("{} (rebuilt)", p.version)
            } else if let Some(av) = &p.available_version {
                format!("{} → {}", p.version, av)
            } else {
                p.version.clone()
            }
        } else {
            p.version.clone()
        };
        ver_w = ver_w.max(ver_disp.len());
        orig_w = orig_w.max(p.origin.len());
    }

    let fourth_hdr = if has_upgradable {
        "DESCRIPTION / STATUS"
    } else {
        "DESCRIPTION"
    };
    let _ = writeln!(
        out,
        "\n  {:<name_w$}  {:<ver_w$}  {:<orig_w$}  {}",
        style("NAME").bold(),
        style("VERSION").bold(),
        style("ORIGIN").bold(),
        style(fourth_hdr).bold(),
    );

    for p in &res.packages {
        let ver_disp = if p.upgradable {
            if p.rebuilt {
                format!("{} (rebuilt)", p.version)
            } else if let Some(av) = &p.available_version {
                format!("{} → {}", p.version, av)
            } else {
                p.version.clone()
            }
        } else {
            p.version.clone()
        };
        let ver_styled = if p.upgradable {
            style(format!("{:<ver_w$}", ver_disp)).yellow().to_string()
        } else {
            format!("{:<ver_w$}", ver_disp)
        };
        let orig_styled = match p.origin.as_str() {
            "app" => style(format!("{:<orig_w$}", p.origin)).green().to_string(),
            "local" => style(format!("{:<orig_w$}", p.origin)).yellow().to_string(),
            _ => style(format!("{:<orig_w$}", p.origin)).dim().to_string(),
        };
        let desc = p.description.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "  {:<name_w$}  {}  {}  {}",
            p.name,
            ver_styled,
            orig_styled,
            style(desc).dim()
        );
    }
    let _ = writeln!(out, "\n  {} package(s)", style(res.packages.len()).bold());
    out
}

fn render_show_package(res: &ShowPackageResult) -> String {
    let mut out = String::new();
    let mut badges = Vec::new();
    if res.installed {
        if res.origin.as_deref() == Some("local") {
            badges.push(style("Installed (local)").yellow().bold().to_string());
        } else if res.update_available {
            badges.push(style("Update available").cyan().bold().to_string());
        } else {
            badges.push(style("Installed").green().bold().to_string());
        }
    } else if res.available {
        badges.push(style("Available").cyan().to_string());
    }
    if res.pending_add {
        badges.push(style("Pending add").cyan().to_string());
    }
    if res.pending_remove {
        badges.push(style("Pending remove").red().to_string());
    }

    let _ = writeln!(
        out,
        "{}  {}",
        style(&res.name).bold(),
        badges.join("  ·  ")
    );
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "  {} {}", style("!").yellow().bold(), style(warn).dim());
    }
    let _ = writeln!(out);

    if let Some(iv) = &res.installed_version {
        let _ = writeln!(out, "  {:<15} {}", style("Version").bold(), iv);
        if res.update_available
            && let Some(av) = &res.available_version
        {
            let note = if res.rebuilt {
                format!("{} (rebuilt)", av)
            } else {
                av.clone()
            };
            let _ = writeln!(
                out,
                "  {:<15} {}",
                style("Available").bold(),
                style(note).cyan()
            );
        }
    } else if let Some(av) = &res.available_version {
        let _ = writeln!(out, "  {:<15} {}", style("Version").bold(), av);
    }

    if let Some(grp) = &res.group {
        let _ = writeln!(out, "  {:<15} {}", style("Group").bold(), grp);
    }
    if let Some(desc) = &res.description {
        let _ = writeln!(out, "  {:<15} {}", style("Description").bold(), desc);
    }
    if let Some(orig) = &res.origin {
        let _ = writeln!(out, "  {:<15} {}", style("Origin").bold(), orig);
    }
    if let Some(gen_name) = &res.generation {
        let _ = writeln!(out, "  {:<15} {}", style("Generation").bold(), gen_name);
    }
    if !res.profiles.is_empty() {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Profiles").bold(),
            res.profiles.join(", ")
        );
    }
    let deps_str = if res.dependencies.is_empty() {
        style("(none)".to_string()).dim().to_string()
    } else {
        res.dependencies.join(", ")
    };
    let _ = writeln!(out, "  {:<15} {}", style("Depends On").bold(), deps_str);
    let rdeps_str = if res.required_by.is_empty() {
        style("(none)".to_string()).dim().to_string()
    } else {
        res.required_by.join(", ")
    };
    let _ = writeln!(out, "  {:<15} {}", style("Required By").bold(), rdeps_str);

    if let Some(sz) = res.download_size {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Download Size").bold(),
            format_bytes(sz)
        );
    }
    if let Some(sz) = res.installed_size {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Installed Size").bold(),
            format_bytes(sz)
        );
    }
    if res.available {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Cached").bold(),
            if res.cached { "yes" } else { "no" }
        );
    }
    if let Some(sha) = &res.installed_sha256 {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Installed SHA").bold(),
            style(short_hash(sha)).dim()
        );
    }
    if let Some(sha) = &res.available_sha256 {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Repo SHA").bold(),
            style(short_hash(sha)).dim()
        );
    }
    if let Some(commit) = &res.src_commit {
        let _ = writeln!(
            out,
            "  {:<15} {}",
            style("Source Commit").bold(),
            style(short_hash(commit)).dim()
        );
    }
    if let Some(cnt) = res.file_count {
        let hint = if res.files.is_empty() && cnt > 0 {
            " (use --files to list)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "  {:<15} {}{}",
            style("Files").bold(),
            cnt,
            style(hint).dim()
        );
    }
    if !res.files.is_empty() {
        for f in &res.files {
            let _ = writeln!(out, "    {}", f);
        }
    }
    out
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
            Cli::try_parse_from(["straylight", "sync", "-n"])
                .unwrap()
                .command,
            Commands::Sync { dry_run: true }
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
            Cli::try_parse_from(["straylight", "search", "kitty", "--group", "apps", "--offline"])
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
            Cli::try_parse_from(["straylight", "gen", "rm", "1", "-n"])
                .unwrap()
                .command,
            Commands::Gen {
                command: GenCommands::Remove { dry_run: true, .. }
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
                    keep: 2,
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
    }

    #[test]
    fn test_formatting_helpers() {
        assert_eq!(short_hash("0123456789abcdef"), "0123456789ab");
        assert_eq!(short_hash("abc"), "abc");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.0 GiB");
        assert_eq!(format_epoch_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_epoch_utc(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(format_relative_age(1000, 1020), "just now");
        assert_eq!(format_relative_age(1000, 1300), "5m ago");
        assert_eq!(format_relative_age(1000, 8200), "2h ago");
        assert_eq!(format_relative_age(1000, 8500), "2h ago");
        assert_eq!(format_relative_age(1000, 200_000), "2d ago");

        let rebuilt = PackageChange {
            name: "openssl".to_string(),
            old_version: Some("3.4.0".to_string()),
            new_version: Some("3.4.0".to_string()),
            ..Default::default()
        };
        assert_eq!(format_version_change(&rebuilt), "3.4.0 (rebuilt)");
    }

    #[test]
    fn test_render_status_and_sync_result() {
        use straylight::varlink::{PendingChanges, RepoStatusInfo};

        let st = StatusResult {
            active_subvolume: "@rootfs_1_abcd1234".to_string(),
            active_tree: "abcd1234567890".to_string(),
            active_profile: "core".to_string(),
            desired_profile: "server".to_string(),
            pinned_tree: None,
            desired_apps: vec!["kitty".to_string()],
            drift_detected: true,
            pending_subvolume: Some("@rootfs_2_efgh5678".to_string()),
            pending_tree: Some("efgh5678901234".to_string()),
            pending_profile: Some("server".to_string()),
            reboot_required: true,
            active_branch: "main".to_string(),
            active_synced_at: Some("1700000000".to_string()),
            active_package_count: 42,
            pending_branch: Some("main".to_string()),
            pending_synced_at: Some("1700003600".to_string()),
            pending_package_count: Some(43),
            pending_gen_added: vec!["kitty".to_string()],
            pending_gen_updated: vec![],
            pending_gen_removed: vec![],
            repo: Some(RepoStatusInfo {
                repo_url: Some("https://repo.freeside.os".to_string()),
                branch: "main".to_string(),
                last_checked_at: Some("1700003500".to_string()),
                last_remote_tree: Some("9999888877776666".to_string()),
                last_remote_updated_at: None,
                last_error: Some("connection timed out".to_string()),
                last_error_at: Some("1700003550".to_string()),
            }),
            pending_changes: PendingChanges {
                add_packages: vec!["fish".to_string()],
                remove_packages: vec!["nano".to_string()],
                profile_from: Some("core".to_string()),
                profile_to: Some("server".to_string()),
                ..Default::default()
            },
            update_available: true,
        };

        let rendered = render_status(&st, 1_700_003_600);
        assert!(rendered.contains("Drift detected"));
        assert!(rendered.contains("Update available"));
        assert!(rendered.contains("Reboot required"));
        assert!(rendered.contains("@rootfs_1_abcd1234"));
        assert!(rendered.contains("42 packages"));
        assert!(rendered.contains("https://repo.freeside.os"));
        assert!(rendered.contains("1m ago"));
        assert!(rendered.contains("connection timed out"));
        assert!(rendered.contains("+ fish"));
        assert!(rendered.contains("- nano"));
        assert!(rendered.contains("core → server"));

        let plan = SyncResult {
            changed: true,
            generation: None,
            tree: "9999888877776666".to_string(),
            installed: vec!["fish".to_string()],
            removed: vec!["nano".to_string()],
            updated: vec!["openssl".to_string()],
            uki_updated: false,
            reboot_required: true,
            branch: Some("main".to_string()),
            profile: Some("server".to_string()),
            previous_tree: Some("abcd1234567890".to_string()),
            previous_profile: Some("core".to_string()),
            previous_branch: Some("main".to_string()),
            installed_details: vec![PackageChange {
                name: "fish".to_string(),
                old_version: None,
                new_version: Some("3.7.1".to_string()),
                size: Some(2 * 1024 * 1024),
                source: "repo".to_string(),
                cached: false,
            }],
            updated_details: vec![PackageChange {
                name: "openssl".to_string(),
                old_version: Some("3.3.1".to_string()),
                new_version: Some("3.4.0".to_string()),
                size: Some(1024 * 1024),
                source: "repo".to_string(),
                cached: true,
            }],
            removed_details: vec![PackageChange {
                name: "nano".to_string(),
                old_version: Some("8.2".to_string()),
                new_version: None,
                size: None,
                source: "installed".to_string(),
                cached: false,
            }],
            download_bytes: 2 * 1024 * 1024,
            download_packages: 1,
            cached_packages: 1,
        };

        let plan_out = render_sync_result(&plan, true);
        assert!(plan_out.contains("Sync Plan"));
        assert!(plan_out.contains("3.3.1 → 3.4.0"));
        assert!(plan_out.contains("2.0 MiB"));
        assert!(plan_out.contains("1 cached"));
        assert!(plan_out.contains("No changes made (dry run)"));
    }

    #[test]
    fn test_render_generation_commands() {
        use straylight::varlink::{GenerationInfo, OrphanReport};

        let list = GenerationListResult {
            generations: vec![
                GenerationInfo {
                    name: "@rootfs_2_abcd1234".to_string(),
                    number: 2,
                    is_running: true,
                    is_default: true,
                    is_pinned: false,
                    created_at: Some("1700003500".to_string()),
                    profile: Some("server".to_string()),
                    branch: Some("main".to_string()),
                    tree: Some("abcd1234567890".to_string()),
                    package_count: 112,
                    kernel: Some("7.1.3".to_string()),
                    has_boot_entry: true,
                    total_bytes: Some(1024 * 1024 * 1024),
                    exclusive_bytes: Some(128 * 1024 * 1024),
                },
                GenerationInfo {
                    name: "@rootfs_1_deadbeef".to_string(),
                    number: 1,
                    is_running: false,
                    is_default: false,
                    is_pinned: true,
                    created_at: Some("1699900000".to_string()),
                    profile: Some("core".to_string()),
                    branch: Some("main".to_string()),
                    tree: Some("deadbeef1234".to_string()),
                    package_count: 64,
                    kernel: Some("7.1.2".to_string()),
                    has_boot_entry: true,
                    total_bytes: Some(900 * 1024 * 1024),
                    exclusive_bytes: Some(64 * 1024 * 1024),
                },
            ],
            total_exclusive_bytes: 192 * 1024 * 1024,
            cache_bytes: 32 * 1024 * 1024,
            cache_files: 4,
            orphans: OrphanReport {
                staging_subvolume: true,
                stale_wal: false,
                orphan_boot_entries: vec!["freeside-9-stale.conf".to_string()],
                unreferenced_ukis: vec!["uki-6.12.0.efi".to_string()],
                tmp_files: 2,
            },
        };
        let list_out = render_generation_list(&list, 1_700_003_600);
        assert!(list_out.contains("TOTAL"));
        assert!(list_out.contains("EXCL"));
        assert!(list_out.contains("1.0 GiB"));
        assert!(list_out.contains("128.0 MiB"));
        assert!(list_out.contains("running"));
        assert!(list_out.contains("pinned"));
        assert!(list_out.contains("Orphans Detected"));
        assert!(list_out.contains("@rootfs.next"));
        assert!(list_out.contains("freeside-9-stale.conf"));
        assert!(list_out.contains("uki-6.12.0.efi"));

        let stripped = console::strip_ansi_codes(&list_out);
        let table_lines: Vec<&str> = stripped
            .lines()
            .filter(|l| l.contains("GEN") || l.contains("*2") || l.contains(" 1 "))
            .collect();
        assert_eq!(table_lines.len(), 3);
        let hdr_profile_col = table_lines[0].find("PROFILE").unwrap();
        let row1_profile_col = table_lines[1].find("server").unwrap();
        let row2_profile_col = table_lines[2].find("core").unwrap();
        assert_eq!(hdr_profile_col, row1_profile_col);
        assert_eq!(hdr_profile_col, row2_profile_col);
        assert_eq!(
            table_lines[0].find("KERNEL").unwrap(),
            table_lines[1].find("7.1.3").unwrap()
        );
        assert_eq!(
            table_lines[0].find("KERNEL").unwrap(),
            table_lines[2].find("7.1.2").unwrap()
        );

        let diff = GenerationDiffResult {
            from: "@rootfs_1_deadbeef".to_string(),
            to: "@rootfs_2_abcd1234".to_string(),
            from_profile: Some("core".to_string()),
            to_profile: Some("server".to_string()),
            from_branch: Some("main".to_string()),
            to_branch: Some("main".to_string()),
            from_tree: Some("deadbeef".to_string()),
            to_tree: Some("abcd1234".to_string()),
            added: vec![PackageChange {
                name: "kitty".to_string(),
                new_version: Some("0.38.0".to_string()),
                ..Default::default()
            }],
            updated: vec![PackageChange {
                name: "openssl".to_string(),
                old_version: Some("3.3.1".to_string()),
                new_version: Some("3.4.0".to_string()),
                ..Default::default()
            }],
            removed: vec![PackageChange {
                name: "nano".to_string(),
                old_version: Some("8.2".to_string()),
                ..Default::default()
            }],
        };
        let diff_out = render_generation_diff(&diff);
        assert!(diff_out.contains("core → server"));
        assert!(diff_out.contains("+ kitty"));
        assert!(diff_out.contains("3.3.1 → 3.4.0"));
        assert!(diff_out.contains("- nano"));

        let prune = PruneResult {
            removed_generations: vec!["@rootfs_gen0".to_string()],
            freed_bytes: 150 * 1024 * 1024,
            dry_run: true,
            generations_freed_bytes: 100 * 1024 * 1024,
            boot_freed_bytes: 20 * 1024 * 1024,
            cache_freed_bytes: 30 * 1024 * 1024,
            removed_boot_entries: vec!["freeside-gen0.conf".to_string()],
            removed_ukis: vec!["uki-7.1.0.efi".to_string()],
            removed_cache_files: 3,
        };
        let prune_out = render_prune_result(&prune, "Prune");
        assert!(prune_out.contains("Prune Plan"));
        assert!(prune_out.contains("Reclaimable"));
        assert!(prune_out.contains("150.0 MiB"));
        assert!(prune_out.contains("generations 100.0 MiB"));
        assert!(prune_out.contains("/boot 20.0 MiB"));
        assert!(prune_out.contains("cache 30.0 MiB"));
    }

    #[test]
    fn test_render_search_list_show() {
        use straylight::varlink::{ListedPackage, SearchPackageHit};

        let search = SearchPackagesResult {
            branch: Some("main".to_string()),
            tree: Some("abcd1234".to_string()),
            warning: None,
            results: vec![SearchPackageHit {
                name: "kitty".to_string(),
                version: "0.39.1".to_string(),
                description: Some("GPU terminal emulator".to_string()),
                group: Some("apps".to_string()),
                installed_version: Some("0.38.0".to_string()),
                installed_sha256: Some("old".to_string()),
                repo_sha256: "new".to_string(),
                is_local: false,
                pending_add: false,
                pending_remove: false,
                update_available: true,
            }],
        };
        let s_out = render_search_results(&search);
        assert!(s_out.contains("kitty"));
        assert!(s_out.contains("0.38.0 → 0.39.1"));

        let list = ListPackagesResult {
            generation: "@rootfs_1_abcd1234".to_string(),
            profile: Some("dev".to_string()),
            branch: Some("main".to_string()),
            tree: Some("abcd1234".to_string()),
            warning: None,
            packages: vec![ListedPackage {
                name: "kitty".to_string(),
                version: "0.38.0".to_string(),
                sha256: "old".to_string(),
                origin: "app".to_string(),
                group: Some("apps".to_string()),
                description: Some("GPU terminal emulator".to_string()),
                available_version: Some("0.39.1".to_string()),
                available_sha256: Some("new".to_string()),
                upgradable: true,
                rebuilt: false,
            }],
        };
        let l_out = render_list_packages(&list);
        assert!(l_out.contains("Installed Packages"));
        assert!(l_out.contains("0.38.0 → 0.39.1"));
        assert!(l_out.contains("1 package(s)"));

        let show = ShowPackageResult {
            name: "kitty".to_string(),
            installed: true,
            available: true,
            installed_version: Some("0.38.0".to_string()),
            available_version: Some("0.39.1".to_string()),
            update_available: true,
            origin: Some("app".to_string()),
            description: Some("GPU terminal emulator".to_string()),
            dependencies: vec!["musl".to_string()],
            required_by: vec![],
            profiles: vec!["dev".to_string()],
            download_size: Some(2048),
            installed_size: Some(4096),
            file_count: Some(1),
            files: vec!["usr/bin/kitty".to_string()],
            ..Default::default()
        };
        let sh_out = render_show_package(&show);
        assert!(sh_out.contains("Update available"));
        assert!(sh_out.contains("Depends On"));
        assert!(sh_out.contains("usr/bin/kitty"));
    }
}
