use crate::args::{BuildArgs, Cli, Commands, GenCommands, PkgCommands};
use crate::progress::run_with_progress;
use crate::render::{
    render_generation_diff, render_generation_list, render_list_packages, render_prune_result,
    render_restore_result, render_search_results, render_show_package, render_status,
    render_sync_result,
};
use console::style;
use std::path::PathBuf;
use straylight::adapters::varlink::{DEFAULT_SOCKET_PATH, VarlinkClient};
use straylight::builder;
use straylight::foundation::time::{now_epoch_secs, parse_duration_secs};
use straylight::package::cache as install;
use straylight::repository::upload::{UploadOptions, upload_packages};

fn socket_path() -> PathBuf {
    std::env::var("STRAYLIGHTD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn run_pkg_build(args: BuildArgs) -> Result<(), String> {
    if let Some(group) = args.group {
        builder::build_group(&group, args.keep_sandbox)?;
        println!(
            "{} Group build completed successfully!",
            style("✓").green().bold()
        );
    } else if let Some(pkg) = args.pkg {
        builder::build_package(&pkg, args.keep_sandbox)?;
        println!(
            "{} Build completed successfully!",
            style("✓").green().bold()
        );
    } else if let Some(dep) = args.dependents {
        builder::build_dependents(&dep, args.keep_sandbox)?;
        println!(
            "{} Dependents build completed successfully!",
            style("✓").green().bold()
        );
    } else if args.stale {
        builder::build_stale(args.keep_sandbox)?;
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
    let res = run_with_progress(|on_progress| {
        client.sync_with_changes(dry_run, add_packages, remove_packages, on_progress)
    })?;
    print!("{}", render_sync_result(&res, dry_run));
    Ok(())
}

fn run_restore(check: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let res = run_with_progress(|on_progress| client.restore(check, on_progress))?;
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

pub fn execute(cli: Cli) -> Result<(), String> {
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
            let res =
                client.show_package(&package, files, target_gen.as_deref(), refresh, offline)?;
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
