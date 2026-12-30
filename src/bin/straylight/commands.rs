use crate::args::{BuildArgs, Cli, Commands, GenCommands, PkgCommands};
use crate::progress::{run_with_progress, run_with_spinner};
use crate::render::{
    prune_is_noop, render_generation_diff, render_generation_list, render_list_packages,
    render_prune_complete, render_prune_plan, render_restore_complete, render_restore_plan,
    render_restore_result, render_search_results, render_show_package, render_status,
    render_sync_complete, render_sync_plan,
};
use crate::theme;
use serde::Serialize;
use std::io::Write as _;
use std::path::PathBuf;
use straylight::adapters::varlink::{DEFAULT_SOCKET_PATH, PruneResult, VarlinkClient};
use straylight::builder;
use straylight::foundation::time::{now_epoch_secs, parse_duration_secs};
use straylight::package::cache as install;
use straylight::repository::upload::{UploadOptions, upload_packages};

fn socket_path() -> PathBuf {
    std::env::var("STRAYLIGHTD_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn print_json<T: Serialize>(value: &T, label: &str) -> Result<(), String> {
    let out = serde_json::to_string_pretty(value)
        .map_err(|e| format!("Failed to serialize {}: {}", label, e))?;
    println!("{}", out);
    Ok(())
}

fn run_maybe_spinner<T, F>(use_spinner: bool, msg: &str, op: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String>,
{
    if use_spinner {
        run_with_spinner(msg, op)
    } else {
        op()
    }
}

fn run_prune_flow<F>(
    action_label: &str,
    dry_run: bool,
    plan_msg: &str,
    exec_msg: &str,
    mut run: F,
) -> Result<(), String>
where
    F: FnMut(bool) -> Result<PruneResult, String>,
{
    let plan_res = run_with_spinner(plan_msg, || run(true))?;
    if prune_is_noop(&plan_res) || dry_run {
        print!("{}", render_prune_plan(&plan_res, action_label, dry_run));
        return Ok(());
    }
    print!("{}", render_prune_plan(&plan_res, action_label, false));
    println!();
    let _ = std::io::stdout().flush();

    let exec_res = run_with_spinner(exec_msg, || run(false))?;
    print!("{}", render_prune_complete(&exec_res, action_label));
    Ok(())
}

fn run_pkg_build(args: BuildArgs) -> Result<(), String> {
    let overrides = builder::SandboxOverrides {
        mode: args.sandbox_mode,
        fetch_missing: args.fetch_missing,
        repo_url: args.repo_url,
        branch: args.branch,
        cache_dir: args.cache_dir,
        public_key: args.public_key,
        keys_dir: args.keys_dir,
        allow_unsigned: args.allow_unsigned,
        allow_insecure_http: args.allow_insecure_http,
    };
    let sandbox_opts = builder::SandboxOptions::load_with_cli(&overrides)?;

    if let Some(group) = args.group {
        builder::build_group(&group, args.keep_sandbox, &sandbox_opts)?;
        println!(
            "{} Group build completed successfully!",
            theme::green_bold("✓")
        );
    } else if let Some(pkg) = args.pkg {
        builder::build_package(&pkg, args.keep_sandbox, &sandbox_opts)?;
        println!("{} Build completed successfully!", theme::green_bold("✓"));
    } else if let Some(dep) = args.dependents {
        builder::build_dependents(&dep, args.keep_sandbox, &sandbox_opts)?;
        println!(
            "{} Dependents build completed successfully!",
            theme::green_bold("✓")
        );
    } else if args.stale {
        builder::build_stale(args.keep_sandbox, &sandbox_opts)?;
        println!(
            "{} Stale packages build completed successfully!",
            theme::green_bold("✓")
        );
    }
    Ok(())
}

fn run_sync(
    dry_run: bool,
    add_packages: &[String],
    remove_packages: &[String],
    name: Option<&str>,
) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let plan_res = run_with_progress("Resolving sync plan...", true, |on_progress| {
        client.sync_with_options(true, add_packages, remove_packages, name, on_progress)
    })?;
    if !plan_res.changed || dry_run {
        print!("{}", render_sync_plan(&plan_res, dry_run, name));
        return Ok(());
    }

    print!("{}", render_sync_plan(&plan_res, false, name));
    println!();
    let _ = std::io::stdout().flush();

    // Start spinner lazily after Polkit authorization emits the first progress event.
    let exec_res = run_with_progress("Applying sync...", false, |on_progress| {
        client.sync_with_options(false, add_packages, remove_packages, name, on_progress)
    })?;
    print!("{}", render_sync_complete(&exec_res));
    Ok(())
}

fn run_restore(check: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let check_res = run_with_progress("Verifying installed packages...", true, |on_progress| {
        client.restore(true, on_progress)
    })?;
    if check_res.clean || check {
        print!("{}", render_restore_result(&check_res));
        if check && !check_res.clean {
            return Err(format!(
                "Integrity check failed: {} drifted package(s) detected.",
                check_res.drifted.len()
            ));
        }
        return Ok(());
    }

    print!("{}", render_restore_plan(&check_res));
    println!();
    let _ = std::io::stdout().flush();

    // Start spinner lazily after Polkit authorization emits the first progress event.
    let exec_res = run_with_progress("Restoring drifted packages...", false, |on_progress| {
        client.restore(false, on_progress)
    })?;
    print!("{}", render_restore_complete(&exec_res));
    Ok(())
}

fn run_status(as_json: bool, refresh: bool) -> Result<(), String> {
    let mut client = VarlinkClient::connect(&socket_path())?;
    let st = run_maybe_spinner(
        refresh && !as_json,
        "Refreshing repository metadata...",
        || client.status_with_refresh(refresh),
    )?;
    if as_json {
        return print_json(&st, "status");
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
                theme::green_bold("✓"),
                theme::strong(&packages.join(", "))
            );
            println!("{}", theme::kv_row("Desired apps", 13, &apps.join(", ")));
            println!("  {}", theme::muted("Run 'straylight sync' to apply."));
            Ok(())
        }
        Commands::Remove { packages } => {
            let mut client = VarlinkClient::connect(&socket_path())?;
            let apps = client.remove_packages(&packages)?;
            println!(
                "{} Updated desired apps (removed {}).",
                theme::green_bold("✓"),
                theme::strong(&packages.join(", "))
            );
            let apps_disp = if apps.is_empty() {
                theme::muted("(none)")
            } else {
                apps.join(", ")
            };
            println!("{}", theme::kv_row("Desired apps", 13, &apps_disp));
            println!("  {}", theme::muted("Run 'straylight sync' to apply."));
            Ok(())
        }
        Commands::Sync { dry_run, name } => run_sync(dry_run, &[], &[], name.as_deref()),
        Commands::Restore { check } => run_restore(check),
        Commands::Gen { command } => match command {
            GenCommands::List { json } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.list_generations()?;
                if json {
                    print_json(&res, "generations")
                } else {
                    print!("{}", render_generation_list(&res, now_epoch_secs()));
                    Ok(())
                }
            }
            GenCommands::Diff { from, to, json } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let diff = client.diff_generations(&from, to.as_deref())?;
                if json {
                    print_json(&diff, "generation diff")
                } else {
                    print!("{}", render_generation_diff(&diff));
                    Ok(())
                }
            }
            GenCommands::Rollback { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.rollback_generation(generation.as_deref())?;
                println!(
                    "{} Default boot generation set to {} (was {}).",
                    theme::green_bold("✓"),
                    theme::cyan_bold(&res.generation),
                    theme::muted(&res.previous_default)
                );
                if res.reboot_required {
                    println!(
                        "{} {}",
                        theme::yellow_bold("↻"),
                        theme::strong(&format!("Reboot to activate {}.", res.generation))
                    );
                }
                Ok(())
            }
            GenCommands::Pin { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.pin_generation(&generation, true)?;
                println!(
                    "{} Pinned generation {} (protected from prune).",
                    theme::green_bold("✓"),
                    theme::cyan_bold(&res.generation)
                );
                Ok(())
            }
            GenCommands::Unpin { generation } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let res = client.pin_generation(&generation, false)?;
                println!(
                    "{} Unpinned generation {}.",
                    theme::green_bold("✓"),
                    theme::cyan_bold(&res.generation)
                );
                Ok(())
            }
            GenCommands::Name {
                generation,
                name,
                clear,
            } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                let target_name = if clear { None } else { name.as_deref() };
                let res = client.name_generation(&generation, target_name)?;
                match res.label {
                    Some(lbl) => println!(
                        "{} Named generation {} as {}.",
                        theme::green_bold("✓"),
                        theme::cyan_bold(&res.generation),
                        theme::violet_bold(&lbl)
                    ),
                    None => println!(
                        "{} Cleared name on generation {}.",
                        theme::green_bold("✓"),
                        theme::cyan_bold(&res.generation)
                    ),
                }
                Ok(())
            }
            GenCommands::Remove {
                generations,
                dry_run,
            } => {
                let mut client = VarlinkClient::connect(&socket_path())?;
                run_prune_flow(
                    "Remove",
                    dry_run,
                    "Calculating removal plan...",
                    "Removing generations...",
                    |is_dry_run| client.remove_generations(&generations, is_dry_run),
                )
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
                run_prune_flow(
                    "Prune",
                    dry_run,
                    "Calculating prune plan...",
                    "Pruning generations...",
                    |is_dry_run| {
                        client.prune_with_options(
                            keep,
                            recover_only,
                            is_dry_run,
                            older_than_secs,
                            cache,
                        )
                    },
                )
            }
        },
        Commands::Pkg { command } => match command {
            PkgCommands::Build(args) => run_pkg_build(args),
            PkgCommands::Install { root, target } => {
                install::install_package_with_root(&target, root.as_deref())?;
                println!(
                    "{} Staged {} into rootfs.",
                    theme::green_bold("✓"),
                    theme::cyan(&target)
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
                    theme::green_bold("✓"),
                    res.uploaded_blobs,
                    res.pr,
                    theme::cyan(&res.published_tree)
                );
                Ok(())
            }
        },
        Commands::InstallPkg { root, target } => {
            install::install_package_with_root(&target, root.as_deref())?;
            println!(
                "{} Staged {} into rootfs.",
                theme::green_bold("✓"),
                theme::cyan(&target)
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
            let res = run_maybe_spinner(
                refresh && !json,
                "Refreshing repository metadata...",
                || client.search_packages(&queries, group.as_deref(), refresh, offline),
            )?;
            if json {
                print_json(&res, "search results")
            } else {
                print!("{}", render_search_results(&res));
                Ok(())
            }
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
            let res = run_maybe_spinner(
                refresh && !json,
                "Refreshing repository metadata...",
                || {
                    client.list_packages(
                        explicit,
                        local,
                        upgradable,
                        target_gen.as_deref(),
                        refresh,
                        offline,
                    )
                },
            )?;
            if json {
                print_json(&res, "package list")
            } else {
                print!("{}", render_list_packages(&res));
                Ok(())
            }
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
            let res = run_maybe_spinner(
                refresh && !json,
                "Refreshing repository metadata...",
                || client.show_package(&package, files, target_gen.as_deref(), refresh, offline),
            )?;
            if json {
                print_json(&res, "package details")
            } else {
                print!("{}", render_show_package(&res));
                Ok(())
            }
        }
    }
}
