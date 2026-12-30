use crate::theme;
use std::fmt::Write as _;
use straylight::adapters::varlink::{
    GenerationDiffResult, GenerationListResult, ListPackagesResult, PackageChange, PruneResult,
    RestoreResult, SearchPackagesResult, ShowPackageResult, StatusResult, SyncResult,
};
use straylight::foundation::time::format_epoch_utc;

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

fn format_bytes_opt(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => format_bytes(b),
        None => "-".to_string(),
    }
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

fn sync_target_meta(res: &SyncResult) -> String {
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
}

fn collect_sync_change_rows(
    res: &SyncResult,
) -> (Vec<PackageChange>, Vec<PackageChange>, Vec<PackageChange>) {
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
    (installed_rows, updated_rows, removed_rows)
}

fn pad_display(val: &str, width: usize, right: bool) -> String {
    let vis = console::measure_text_width(val);
    let pad = width.saturating_sub(vis);
    if right {
        format!("{}{}", " ".repeat(pad), val)
    } else {
        format!("{}{}", val, " ".repeat(pad))
    }
}

fn write_sync_change_group(
    out: &mut String,
    heading: &str,
    symbol: &str,
    paint_fn: fn(&str) -> String,
    rows: &[PackageChange],
    is_plan: bool,
    show_tags: bool,
) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n  {} ({})", paint_fn(heading), rows.len());
    for c in rows {
        let ver = format_version_change(c);
        let suffix = if show_tags {
            let mut tags = Vec::new();
            if is_plan && let Some(sz) = c.size {
                tags.push(format_bytes(sz));
            }
            if c.source == "local" {
                tags.push("local".to_string());
            }
            if is_plan && c.cached {
                tags.push("cached".to_string());
            }
            if tags.is_empty() {
                String::new()
            } else {
                format!("  {}", theme::muted(&format!("({})", tags.join(", "))))
            }
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "    {} {:<20} {}{}",
            paint_fn(symbol),
            c.name,
            theme::muted(&ver),
            suffix
        );
    }
}

fn write_sync_changes_body(
    out: &mut String,
    res: &SyncResult,
    is_plan: bool,
    target_name: Option<&str>,
) {
    let target_meta = sync_target_meta(res);
    if !target_meta.is_empty() {
        let _ = writeln!(out, "{}", theme::kv_row("Target", 11, &target_meta));
    }
    if let Some(lbl) = target_name.or(res.generation_name.as_deref()) {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Name", 11, &theme::violet_bold(lbl))
        );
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
            "{}",
            theme::kv_row("Transition", 11, &theme::yellow(&transitions.join(" · ")))
        );
    }

    let (installed_rows, updated_rows, removed_rows) = collect_sync_change_rows(res);

    write_sync_change_group(
        out,
        if is_plan { "Install" } else { "Installed" },
        "+",
        theme::green_bold,
        &installed_rows,
        is_plan,
        true,
    );
    write_sync_change_group(
        out,
        if is_plan { "Update" } else { "Updated" },
        "~",
        theme::yellow_bold,
        &updated_rows,
        is_plan,
        true,
    );
    write_sync_change_group(
        out,
        if is_plan { "Remove" } else { "Removed" },
        "-",
        theme::red_bold,
        &removed_rows,
        is_plan,
        false,
    );

    let mut summary_parts = Vec::new();
    if !installed_rows.is_empty() {
        summary_parts.push(format!(
            "+{} {}",
            installed_rows.len(),
            if is_plan { "install" } else { "installed" }
        ));
    }
    if !updated_rows.is_empty() {
        summary_parts.push(format!(
            "~{} {}",
            updated_rows.len(),
            if is_plan { "update" } else { "updated" }
        ));
    }
    if !removed_rows.is_empty() {
        summary_parts.push(format!(
            "-{} {}",
            removed_rows.len(),
            if is_plan { "remove" } else { "removed" }
        ));
    }
    let _ = writeln!(out);
    if !summary_parts.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Summary", 11, &summary_parts.join(", "))
        );
    }
    if is_plan && (res.download_packages > 0 || res.cached_packages > 0) {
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
            "{}",
            theme::kv_row(
                "Download",
                11,
                &format!("{}{}", dl_str, theme::muted(&cached_note))
            )
        );
    }
}

pub fn render_sync_plan(res: &SyncResult, dry_run: bool, target_name: Option<&str>) -> String {
    let mut out = String::new();
    if !res.changed {
        let _ = writeln!(
            out,
            "{} System is already up to date ({}).",
            theme::green_bold("✓"),
            theme::muted(&sync_target_meta(res))
        );
        return out;
    }

    let badge = if dry_run { Some("(dry run)") } else { None };
    let _ = writeln!(
        out,
        "{}",
        theme::brand_header(&theme::cyan_bold("→"), "Sync Plan", badge)
    );
    write_sync_changes_body(&mut out, res, true, target_name);
    if dry_run {
        let _ = writeln!(
            out,
            "\n{}",
            theme::muted("No changes made (dry run). Run 'straylight sync' to apply.")
        );
    }
    out
}

pub fn render_sync_complete(res: &SyncResult) -> String {
    let mut out = String::new();
    if !res.changed {
        let _ = writeln!(
            out,
            "{} System is already up to date ({}).",
            theme::green_bold("✓"),
            theme::muted(&sync_target_meta(res))
        );
        return out;
    }

    let gen_disp = res
        .generation
        .as_deref()
        .map(theme::cyan_bold)
        .unwrap_or_else(|| theme::cyan_bold("new generation"));
    let name_tag = theme::gen_label_tag(res.generation_name.as_deref());
    let _ = writeln!(
        out,
        "{} Synchronized {}{}",
        theme::green_bold("✓"),
        gen_disp,
        name_tag
    );
    if res.uki_updated {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("UKI", 11, &theme::cyan("updated on /boot"))
        );
    }
    if let Some(pr) = &res.auto_pruned {
        let mut parts = Vec::new();
        if !pr.removed_generations.is_empty() {
            parts.push(format!("{} gen(s)", pr.removed_generations.len()));
        }
        if pr.removed_cache_files > 0 {
            parts.push(format!("{} cache file(s)", pr.removed_cache_files));
        }
        if pr.freed_bytes > 0 {
            parts.push(format!("freed {}", format_bytes(pr.freed_bytes)));
        }
        if !parts.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row("Auto-prune", 11, &theme::muted(&parts.join(" · ")))
            );
        }
    }
    if res.reboot_required {
        let gen_label = res.generation.as_deref().unwrap_or("the new generation");
        let _ = writeln!(
            out,
            "\n{} {}",
            theme::yellow_bold("↻"),
            theme::strong(&format!("Reboot to activate {}.", gen_label))
        );
    }
    out
}

pub fn render_status(st: &StatusResult, now_secs: u64) -> String {
    let mut out = String::new();

    let mut badges = Vec::new();
    if !st.drift_detected && !st.reboot_required && !st.update_available {
        badges.push(theme::green_bold("● Up to date"));
    } else {
        if st.drift_detected {
            badges.push(theme::yellow_bold("▲ Drift detected"));
        }
        if st.update_available {
            badges.push(theme::cyan_bold("↑ Update available"));
        }
        if st.reboot_required {
            badges.push(theme::yellow_bold("↻ Reboot required"));
        }
    }
    let _ = writeln!(
        out,
        "{}  {}",
        theme::section_header("System Status"),
        badges.join("  ·  ")
    );

    let _ = writeln!(out, "\n{}", theme::section_header("Generation"));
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
        "{}",
        theme::kv_row(
            "Running",
            13,
            &format!(
                "{}{}  {}",
                theme::cyan(&st.active_subvolume),
                theme::gen_label_tag(st.active_label.as_deref()),
                theme::muted(&running_meta)
            )
        )
    );
    if !st.active_branch.is_empty() {
        let _ = writeln!(out, "{}", theme::kv_row("Branch", 13, &st.active_branch));
    }
    let tree_disp = if st.active_tree.is_empty() {
        theme::muted("(untracked)")
    } else {
        theme::muted(short_hash(&st.active_tree))
    };
    let _ = writeln!(out, "{}", theme::kv_row("Tree", 13, &tree_disp));
    if let Some(synced) = &st.active_synced_at
        && synced != "0"
    {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Synced", 13, &format_timestamp(synced, now_secs))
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
            "{}",
            theme::kv_row(
                "Pending",
                13,
                &format!(
                    "{}{}  {}",
                    theme::yellow_bold(pending_subvol),
                    theme::gen_label_tag(st.pending_label.as_deref()),
                    theme::yellow(&pending_meta)
                )
            )
        );
        if let Some(pending_profile) = &st.pending_profile {
            let prof_note = if pending_profile != &st.active_profile {
                format!("{}  (was {})", pending_profile, st.active_profile)
            } else {
                pending_profile.clone()
            };
            let _ = writeln!(out, "{}", theme::kv_row("Profile", 13, &prof_note));
        }
        if let Some(pending_branch) = &st.pending_branch
            && pending_branch != &st.active_branch
        {
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row(
                    "Branch",
                    13,
                    &format!("{}  (was {})", pending_branch, st.active_branch)
                )
            );
        }
        if let Some(pending_tree) = &st.pending_tree
            && !pending_tree.is_empty()
        {
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row("Tree", 13, &theme::muted(short_hash(pending_tree)))
            );
        }
        if let Some(pending_synced) = &st.pending_synced_at
            && pending_synced != "0"
        {
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row("Synced", 13, &format_timestamp(pending_synced, now_secs))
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
            let _ = writeln!(out, "{}", theme::kv_row("Diff", 13, &diff_parts.join(", ")));
            if !st.pending_gen_added.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    theme::green("+"),
                    format_pkg_list_preview(&st.pending_gen_added, 6)
                );
            }
            if !st.pending_gen_updated.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    theme::yellow("~"),
                    format_pkg_list_preview(&st.pending_gen_updated, 6)
                );
            }
            if !st.pending_gen_removed.is_empty() {
                let _ = writeln!(
                    out,
                    "    {} {}",
                    theme::red("-"),
                    format_pkg_list_preview(&st.pending_gen_removed, 6)
                );
            }
        }
    }

    if let Some(pin) = &st.pinned_tree {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Pinned Tree", 13, &theme::yellow(short_hash(pin)))
        );
    }

    if let Some(repo) = &st.repo {
        let _ = writeln!(out, "\n{}", theme::section_header("Repository"));
        let url_disp = repo
            .repo_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("(unconfigured)");
        let _ = writeln!(out, "{}", theme::kv_row("URL", 13, url_disp));
        let _ = writeln!(out, "{}", theme::kv_row("Branch", 13, &repo.branch));
        let check_disp = match &repo.last_checked_at {
            Some(ts) => format_timestamp(ts, now_secs),
            None => theme::yellow("never"),
        };
        let _ = writeln!(out, "{}", theme::kv_row("Last Check", 13, &check_disp));
        if let Some(rt) = &repo.last_remote_tree
            && !rt.is_empty()
        {
            let status_note = if st.update_available {
                theme::cyan_bold("  (update available)")
            } else {
                theme::muted("  (matches local)")
            };
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row(
                    "Remote Tree",
                    13,
                    &format!("{}{}", theme::muted(short_hash(rt)), status_note)
                )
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
                "{}",
                theme::kv_row(
                    "Last Error",
                    13,
                    &theme::red(&format!("{}{}", err_age, err))
                )
            );
        }
    }

    let pc = &st.pending_changes;
    if !pc.is_empty() || st.update_available || st.drift_detected {
        let _ = writeln!(
            out,
            "\n{}",
            theme::section_header("Pending Changes (next sync)")
        );
        if let (Some(from), Some(to)) = (&pc.profile_from, &pc.profile_to) {
            let _ = writeln!(
                out,
                "  {} {:<18} {} → {}",
                theme::yellow_bold("~"),
                "profile",
                from,
                theme::strong(to)
            );
        } else if let Some(to) = &pc.profile_to {
            let _ = writeln!(
                out,
                "  {} {:<18} → {}",
                theme::yellow_bold("~"),
                "profile",
                theme::strong(to)
            );
        }
        if let (Some(from), Some(to)) = (&pc.branch_from, &pc.branch_to) {
            let _ = writeln!(
                out,
                "  {} {:<18} {} → {}",
                theme::yellow_bold("~"),
                "branch",
                from,
                theme::strong(to)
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
                theme::yellow_bold("~"),
                "tree pin",
                from_disp,
                theme::strong(short_hash(to))
            );
        }
        for pkg in &pc.add_packages {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                theme::green_bold("+"),
                pkg,
                theme::muted("(app)")
            );
        }
        for pkg in &pc.local_add {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                theme::green_bold("+"),
                pkg,
                theme::muted("(local override)")
            );
        }
        for pkg in &pc.local_update {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                theme::yellow_bold("~"),
                pkg,
                theme::muted("(local override)")
            );
        }
        for pkg in &pc.remove_packages {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                theme::red_bold("-"),
                pkg,
                theme::muted("(app)")
            );
        }
        for pkg in &pc.local_remove {
            let _ = writeln!(
                out,
                "  {} {:<18} {}",
                theme::red_bold("-"),
                pkg,
                theme::muted("(local override)")
            );
        }
        if st.update_available
            && let Some(rt) = st.repo.as_ref().and_then(|r| r.last_remote_tree.as_deref())
        {
            let _ = writeln!(
                out,
                "  {} remote tree {} is newer than local",
                theme::cyan_bold("↑"),
                short_hash(rt)
            );
        }
        let _ = writeln!(
            out,
            "\n  {}",
            theme::muted(
                "Run 'straylight sync --dry-run' to preview full package versions, or 'straylight sync' to apply."
            )
        );
    }

    let _ = writeln!(out, "\n{}", theme::section_header("Desired Configuration"));
    let _ = writeln!(out, "{}", theme::kv_row("Profile", 13, &st.desired_profile));
    let apps_disp = if st.desired_apps.is_empty() {
        theme::muted("(none)")
    } else {
        st.desired_apps.join(", ")
    };
    let _ = writeln!(out, "{}", theme::kv_row("Apps", 13, &apps_disp));

    if st.reboot_required
        && !st.drift_detected
        && let Some(pending_subvol) = &st.pending_subvolume
    {
        let _ = writeln!(
            out,
            "\n{} {}",
            theme::yellow_bold("↻"),
            theme::strong(&format!("Reboot to activate {}.", pending_subvol))
        );
    }

    out
}

pub fn render_restore_plan(res: &RestoreResult) -> String {
    let mut out = String::new();
    for warning in &res.warnings {
        let _ = writeln!(out, "{} {}", theme::yellow_bold("Warning:"), warning);
    }
    if res.drifted.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "{}  {}",
        theme::brand_header(&theme::yellow_bold("!"), "Restore Plan", None),
        theme::muted(&format!(
            "({} drifted / {} checked)",
            res.drifted.len(),
            res.checked_packages
        ))
    );
    for pkg in &res.drifted {
        let _ = writeln!(
            out,
            "  {} {} {} {}",
            theme::yellow_bold("~"),
            theme::strong(&pkg.package),
            theme::muted(&pkg.version),
            theme::muted(&format!("(ledger v{})", pkg.ledger_version))
        );
        for drift in &pkg.drifts {
            let _ = writeln!(
                out,
                "    {} {} ({}): {}",
                theme::red_bold("-"),
                drift.path,
                theme::yellow(&drift.kind),
                drift.detail
            );
        }
    }
    out
}

pub fn render_restore_complete(res: &RestoreResult) -> String {
    let mut out = String::new();
    if let Some(gen_name) = &res.generation {
        let suffix = if res.cached_check {
            " (from cached check)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} Restored {} package(s) into generation {}{}",
            theme::green_bold("✓"),
            res.restored.len(),
            theme::cyan_bold(gen_name),
            theme::muted(suffix)
        );
        if !res.restored.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                theme::kv_row("Restored", 11, &res.restored.join(", "))
            );
        }
        if res.reboot_required {
            let _ = writeln!(
                out,
                "\n{} {}",
                theme::yellow_bold("↻"),
                theme::strong(&format!("Reboot to activate {}.", gen_name))
            );
        }
    }
    out
}

pub fn render_restore_result(res: &RestoreResult) -> String {
    let mut out = render_restore_plan(res);

    if res.clean {
        let suffix = if res.cached_check {
            " (cached check)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} All {} installed packages verified clean{}.",
            theme::green_bold("✓"),
            res.checked_packages,
            theme::muted(suffix)
        );
    } else if !res.check_only {
        out.push_str(&render_restore_complete(res));
    }

    out
}

pub fn render_generation_list(res: &GenerationListResult, now_secs: u64) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        theme::brand_header(
            &theme::violet_bold("//"),
            "Generations",
            Some(&format!(
                "({} total · {} exclusive · {} cache across {} file(s))",
                res.generations.len(),
                format_bytes(res.total_exclusive_bytes),
                format_bytes(res.cache_bytes),
                res.cache_files
            ))
        )
    );

    if res.generations.is_empty() {
        let _ = writeln!(out, "\n  {}", theme::muted("(no generations found)"));
    } else {
        #[derive(Clone, Copy)]
        enum StateStyle {
            Running,
            Default,
            Pinned,
            NoEntry,
            Normal,
        }

        const HEADERS: [&str; 11] = [
            "GEN", "NAME", "STATE", "CREATED", "PROFILE", "BRANCH", "TREE", "PKGS", "KERNEL",
            "TOTAL", "EXCL",
        ];
        const RIGHT_ALIGN: [bool; 11] = [
            false, false, false, false, false, false, false, true, false, true, true,
        ];

        let mut rows: Vec<([String; 11], StateStyle, bool)> =
            Vec::with_capacity(res.generations.len());
        let mut widths: [usize; 11] = HEADERS.map(|h| h.len());

        for g in &res.generations {
            let marker = if g.is_running { "*" } else { " " };
            let gen_col = format!("{}{}", marker, g.number);
            let has_label = g.label.as_deref().is_some_and(|l| !l.is_empty());
            let name_col = g.label.as_deref().unwrap_or("-").to_string();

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
                name_col,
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
                widths[i] = widths[i].max(console::measure_text_width(cell));
            }
            rows.push((cells, state_kind, has_label));
        }

        let header_cells: Vec<String> = HEADERS
            .iter()
            .enumerate()
            .map(|(i, h)| theme::strong(&pad_display(h, widths[i], RIGHT_ALIGN[i])))
            .collect();
        let _ = writeln!(out, "\n  {}", header_cells.join("  "));

        for (cells, state_kind, has_label) in rows {
            let rendered_cells: Vec<String> = cells
                .iter()
                .enumerate()
                .map(|(i, val)| {
                    let padded = pad_display(val, widths[i], RIGHT_ALIGN[i]);
                    match i {
                        1 => {
                            if has_label {
                                theme::violet_bold(&padded)
                            } else {
                                theme::muted(&padded)
                            }
                        }
                        2 => match state_kind {
                            StateStyle::Running => theme::green_bold(&padded),
                            StateStyle::Default => theme::yellow_bold(&padded),
                            StateStyle::Pinned => theme::cyan(&padded),
                            StateStyle::NoEntry => theme::red(&padded),
                            StateStyle::Normal => theme::muted(&padded),
                        },
                        _ => padded,
                    }
                })
                .collect();
            let _ = writeln!(out, "  {}", rendered_cells.join("  "));
        }
    }

    if !res.orphans.is_empty() {
        let _ = writeln!(out, "\n{}", theme::section_header("Orphans Detected"));
        if res.orphans.staging_subvolume {
            let _ = writeln!(
                out,
                "  {} Leftover staging subvolume (@rootfs.next)",
                theme::yellow_bold("!")
            );
        }
        if res.orphans.stale_wal {
            let _ = writeln!(
                out,
                "  {} Stale transaction WAL (/var/lib/freeside/sync-state.toml)",
                theme::yellow_bold("!")
            );
        }
        if !res.orphans.orphan_boot_entries.is_empty() {
            let _ = writeln!(
                out,
                "  {} Orphan boot entries ({}): {}",
                theme::yellow_bold("!"),
                res.orphans.orphan_boot_entries.len(),
                res.orphans.orphan_boot_entries.join(", ")
            );
        }
        if !res.orphans.unreferenced_ukis.is_empty() {
            let _ = writeln!(
                out,
                "  {} Unreferenced UKIs ({}): {}",
                theme::yellow_bold("!"),
                res.orphans.unreferenced_ukis.len(),
                res.orphans.unreferenced_ukis.join(", ")
            );
        }
        if res.orphans.tmp_files > 0 {
            let _ = writeln!(
                out,
                "  {} Temporary files (*.straylight_tmp): {}",
                theme::yellow_bold("!"),
                res.orphans.tmp_files
            );
        }
        let _ = writeln!(
            out,
            "  {}",
            theme::muted("Run 'straylight gen prune --recover-only' to clean orphans.")
        );
    }

    out
}

pub fn render_generation_diff(diff: &GenerationDiffResult) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {} → {}",
        theme::section_header("Generation Diff"),
        theme::muted(&diff.from),
        theme::cyan_bold(&diff.to)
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
            "{}",
            theme::kv_row("Transition", 11, &theme::yellow(&transitions.join(" · ")))
        );
    }

    if diff.added.is_empty() && diff.updated.is_empty() && diff.removed.is_empty() {
        let _ = writeln!(out, "\n  {}", theme::muted("No package differences."));
        return out;
    }

    if !diff.added.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            theme::green_bold("Added"),
            diff.added.len()
        );
        for c in &diff.added {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                theme::green_bold("+"),
                c.name,
                theme::muted(&format_version_change(c))
            );
        }
    }
    if !diff.updated.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            theme::yellow_bold("Updated"),
            diff.updated.len()
        );
        for c in &diff.updated {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                theme::yellow_bold("~"),
                c.name,
                theme::muted(&format_version_change(c))
            );
        }
    }
    if !diff.removed.is_empty() {
        let _ = writeln!(
            out,
            "\n  {} ({})",
            theme::red_bold("Removed"),
            diff.removed.len()
        );
        for c in &diff.removed {
            let _ = writeln!(
                out,
                "    {} {:<20} {}",
                theme::red_bold("-"),
                c.name,
                theme::muted(&format_version_change(c))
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
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", theme::kv_row("Summary", 11, &summary.join(", ")));
    out
}

pub fn prune_is_noop(res: &PruneResult) -> bool {
    res.removed_generations.is_empty()
        && res.removed_boot_entries.is_empty()
        && res.removed_ukis.is_empty()
        && res.removed_cache_files == 0
        && res.freed_bytes == 0
}

fn write_prune_details(out: &mut String, res: &PruneResult, verb: &str) {
    if !res.removed_generations.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row(
                "Generations",
                13,
                &format!(
                    "{} ({})",
                    res.removed_generations.join(", "),
                    res.removed_generations.len()
                )
            )
        );
    }
    if !res.removed_boot_entries.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row(
                "Boot Entries",
                13,
                &format!(
                    "{} ({})",
                    res.removed_boot_entries.join(", "),
                    res.removed_boot_entries.len()
                )
            )
        );
    }
    if !res.removed_ukis.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row(
                "UKIs",
                13,
                &format!(
                    "{} ({})",
                    res.removed_ukis.join(", "),
                    res.removed_ukis.len()
                )
            )
        );
    }
    if res.removed_cache_files > 0 {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row(
                "Cache",
                13,
                &format!("{} tarball(s)", res.removed_cache_files)
            )
        );
    }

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
        "{}",
        theme::kv_row(
            verb,
            13,
            &format!(
                "{}{}",
                format_bytes(res.freed_bytes),
                theme::muted(&breakdown)
            )
        )
    );
}

pub fn render_prune_plan(res: &PruneResult, action_label: &str, dry_run: bool) -> String {
    let mut out = String::new();
    if prune_is_noop(res) {
        let _ = writeln!(out, "{} Nothing to clean up.", theme::green_bold("✓"));
        return out;
    }

    let badge = if dry_run { Some("(dry run)") } else { None };
    let _ = writeln!(
        out,
        "{}",
        theme::brand_header(
            &theme::cyan_bold("→"),
            &format!("{} Plan", action_label),
            badge
        )
    );
    write_prune_details(&mut out, res, "Reclaimable");
    if dry_run {
        let _ = writeln!(
            out,
            "\n{}",
            theme::muted("No changes made (dry run). Re-run without --dry-run to apply.")
        );
    }
    out
}

pub fn render_prune_complete(res: &PruneResult, action_label: &str) -> String {
    let mut out = String::new();
    if prune_is_noop(res) {
        let _ = writeln!(out, "{} Nothing to clean up.", theme::green_bold("✓"));
        return out;
    }
    let _ = writeln!(
        out,
        "{} {} completed ({} freed)",
        theme::green_bold("✓"),
        theme::strong(action_label),
        theme::cyan_bold(&format_bytes(res.freed_bytes))
    );
    out
}

pub fn render_search_results(res: &SearchPackagesResult) -> String {
    let mut out = String::new();
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "{} {}", theme::yellow_bold("!"), theme::muted(warn));
    }
    if res.results.is_empty() {
        let _ = writeln!(out, "{}", theme::muted("No matching packages found."));
        return out;
    }

    for hit in &res.results {
        let mut badges = Vec::new();
        if let Some(iv) = &hit.installed_version {
            if hit.is_local {
                badges.push(theme::yellow("[installed, local]"));
            } else if hit.update_available {
                let ver_info = if iv == &hit.version {
                    format!("[installed: {} (rebuilt)]", iv)
                } else {
                    format!("[installed: {} → {}]", iv, hit.version)
                };
                badges.push(theme::cyan(&ver_info));
            } else {
                badges.push(theme::green("[installed]"));
            }
        }
        if hit.pending_add {
            badges.push(theme::cyan("[pending add]"));
        }
        if hit.pending_remove {
            badges.push(theme::red("[pending remove]"));
        }
        let group_str = hit
            .group
            .as_deref()
            .map(|g| format!(" {}", theme::muted(&format!("({})", g))))
            .unwrap_or_default();
        let badge_str = if badges.is_empty() {
            String::new()
        } else {
            format!("  {}", badges.join(" "))
        };

        let _ = writeln!(
            out,
            "{}  {}{}{}",
            theme::strong(&hit.name),
            theme::muted(&hit.version),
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

pub fn render_list_packages(res: &ListPackagesResult) -> String {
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
        format!("  {}", theme::muted(&format!("({})", meta.join(" · "))))
    };
    let _ = writeln!(
        out,
        "{}  {}{}",
        theme::section_header("Installed Packages"),
        theme::cyan(&res.generation),
        meta_str
    );
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "  {} {}", theme::yellow_bold("!"), theme::muted(warn));
    }

    if res.packages.is_empty() {
        let _ = writeln!(out, "\n  {}", theme::muted("(no packages matched)"));
        return out;
    }

    let has_upgradable = res.packages.iter().any(|p| p.upgradable);
    let mut name_w = "NAME".len();
    let mut ver_w = "VERSION".len();
    let mut orig_w = "ORIGIN".len();
    for p in &res.packages {
        name_w = name_w.max(console::measure_text_width(&p.name));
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
        ver_w = ver_w.max(console::measure_text_width(&ver_disp));
        orig_w = orig_w.max(console::measure_text_width(&p.origin));
    }

    let fourth_hdr = if has_upgradable {
        "DESCRIPTION / STATUS"
    } else {
        "DESCRIPTION"
    };
    let _ = writeln!(
        out,
        "\n  {}  {}  {}  {}",
        theme::strong(&pad_display("NAME", name_w, false)),
        theme::strong(&pad_display("VERSION", ver_w, false)),
        theme::strong(&pad_display("ORIGIN", orig_w, false)),
        theme::strong(fourth_hdr),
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
        let ver_padded = pad_display(&ver_disp, ver_w, false);
        let ver_styled = if p.upgradable {
            theme::yellow(&ver_padded)
        } else {
            ver_padded
        };
        let orig_padded = pad_display(&p.origin, orig_w, false);
        let orig_styled = match p.origin.as_str() {
            "app" => theme::green(&orig_padded),
            "local" => theme::yellow(&orig_padded),
            _ => theme::muted(&orig_padded),
        };
        let desc = p.description.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "  {}  {}  {}  {}",
            pad_display(&p.name, name_w, false),
            ver_styled,
            orig_styled,
            theme::muted(desc)
        );
    }
    let _ = writeln!(
        out,
        "\n  {} package(s)",
        theme::strong(&res.packages.len().to_string())
    );
    out
}

pub fn render_show_package(res: &ShowPackageResult) -> String {
    let mut out = String::new();
    let mut badges = Vec::new();
    if res.installed {
        if res.origin.as_deref() == Some("local") {
            badges.push(theme::yellow_bold("Installed (local)"));
        } else if res.update_available {
            badges.push(theme::cyan_bold("Update available"));
        } else {
            badges.push(theme::green_bold("Installed"));
        }
    } else if res.available {
        badges.push(theme::cyan("Available"));
    }
    if res.pending_add {
        badges.push(theme::cyan("Pending add"));
    }
    if res.pending_remove {
        badges.push(theme::red("Pending remove"));
    }

    let _ = writeln!(
        out,
        "{}  {}",
        theme::strong(&res.name),
        badges.join("  ·  ")
    );
    if let Some(warn) = &res.warning {
        let _ = writeln!(out, "  {} {}", theme::yellow_bold("!"), theme::muted(warn));
    }
    let _ = writeln!(out);

    if let Some(iv) = &res.installed_version {
        let _ = writeln!(out, "{}", theme::kv_row("Version", 15, iv));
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
                "{}",
                theme::kv_row("Available", 15, &theme::cyan(&note))
            );
        }
    } else if let Some(av) = &res.available_version {
        let _ = writeln!(out, "{}", theme::kv_row("Version", 15, av));
    }

    if let Some(grp) = &res.group {
        let _ = writeln!(out, "{}", theme::kv_row("Group", 15, grp));
    }
    if let Some(desc) = &res.description {
        let _ = writeln!(out, "{}", theme::kv_row("Description", 15, desc));
    }
    if let Some(orig) = &res.origin {
        let _ = writeln!(out, "{}", theme::kv_row("Origin", 15, orig));
    }
    if let Some(gen_name) = &res.generation {
        let _ = writeln!(out, "{}", theme::kv_row("Generation", 15, gen_name));
    }
    if !res.profiles.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Profiles", 15, &res.profiles.join(", "))
        );
    }
    let deps_str = if res.dependencies.is_empty() {
        theme::muted("(none)")
    } else {
        res.dependencies.join(", ")
    };
    let _ = writeln!(out, "{}", theme::kv_row("Depends On", 15, &deps_str));
    let rdeps_str = if res.required_by.is_empty() {
        theme::muted("(none)")
    } else {
        res.required_by.join(", ")
    };
    let _ = writeln!(out, "{}", theme::kv_row("Required By", 15, &rdeps_str));

    if let Some(sz) = res.download_size {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Download Size", 15, &format_bytes(sz))
        );
    }
    if let Some(sz) = res.installed_size {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Installed Size", 15, &format_bytes(sz))
        );
    }
    if res.available {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Cached", 15, if res.cached { "yes" } else { "no" })
        );
    }
    if let Some(sha) = &res.installed_sha256 {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Installed SHA", 15, &theme::muted(short_hash(sha)))
        );
    }
    if let Some(sha) = &res.available_sha256 {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Repo SHA", 15, &theme::muted(short_hash(sha)))
        );
    }
    if let Some(commit) = &res.src_commit {
        let _ = writeln!(
            out,
            "{}",
            theme::kv_row("Source Commit", 15, &theme::muted(short_hash(commit)))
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
            "{}",
            theme::kv_row("Files", 15, &format!("{}{}", cnt, theme::muted(hint)))
        );
    }
    if !res.files.is_empty() {
        for f in &res.files {
            let _ = writeln!(out, "    {}", f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use straylight::adapters::varlink::{
        GenerationInfo, ListedPackage, OrphanReport, PendingChanges, RepoStatusInfo,
        SearchPackageHit,
    };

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
        let st = StatusResult {
            active_subvolume: "@rootfs_1_abcd1234".to_string(),
            active_label: Some("stable".to_string()),
            active_tree: "abcd1234567890".to_string(),
            active_profile: "core".to_string(),
            desired_profile: "server".to_string(),
            pinned_tree: None,
            desired_apps: vec!["kitty".to_string()],
            drift_detected: true,
            pending_subvolume: Some("@rootfs_2_efgh5678".to_string()),
            pending_label: Some("next".to_string()),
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

        let rendered = console::strip_ansi_codes(&render_status(&st, 1_700_003_600)).to_string();
        assert!(rendered.contains("Drift detected"));
        assert!(rendered.contains("Update available"));
        assert!(rendered.contains("Reboot required"));
        assert!(rendered.contains("@rootfs_1_abcd1234 [stable]"));
        assert!(rendered.contains("@rootfs_2_efgh5678 [next]"));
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
            generation_name: Some("stable".to_string()),
            auto_pruned: None,
        };

        let plan_out =
            console::strip_ansi_codes(&render_sync_plan(&plan, true, Some("stable"))).to_string();
        assert!(plan_out.contains("Sync Plan"));
        assert!(plan_out.contains("stable"));
        assert!(plan_out.contains("3.3.1 → 3.4.0"));
        assert!(plan_out.contains("2.0 MiB"));
        assert!(plan_out.contains("1 cached"));
        assert!(plan_out.contains("No changes made (dry run)"));

        let live_plan =
            console::strip_ansi_codes(&render_sync_plan(&plan, false, Some("stable"))).to_string();
        assert!(live_plan.contains("Sync Plan"));
        assert!(!live_plan.contains("No changes made (dry run)"));

        let mut completed = plan;
        completed.generation = Some("@rootfs_2_99998888".to_string());
        completed.uki_updated = true;
        completed.auto_pruned = Some(PruneResult {
            removed_generations: vec!["@rootfs_gen0".to_string()],
            freed_bytes: 50 * 1024 * 1024,
            ..Default::default()
        });
        let comp_out = console::strip_ansi_codes(&render_sync_complete(&completed)).to_string();
        assert!(comp_out.contains("Synchronized @rootfs_2_99998888 [stable]"));
        assert!(comp_out.contains("updated on /boot"));
        assert!(comp_out.contains("1 gen(s) · freed 50.0 MiB"));
        assert!(comp_out.contains("Reboot to activate @rootfs_2_99998888"));
    }

    #[test]
    fn test_render_generation_commands() {
        let list = GenerationListResult {
            generations: vec![
                GenerationInfo {
                    name: "@rootfs_2_abcd1234".to_string(),
                    label: Some("current".to_string()),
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
                    label: Some("stable".to_string()),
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
        let stripped =
            console::strip_ansi_codes(&render_generation_list(&list, 1_700_003_600)).to_string();
        assert!(stripped.contains("NAME"));
        assert!(stripped.contains("current"));
        assert!(stripped.contains("stable"));
        assert!(stripped.contains("TOTAL"));
        assert!(stripped.contains("EXCL"));
        assert!(stripped.contains("1.0 GiB"));
        assert!(stripped.contains("128.0 MiB"));
        assert!(stripped.contains("running"));
        assert!(stripped.contains("pinned"));
        assert!(stripped.contains("Orphans Detected"));
        assert!(stripped.contains("@rootfs.next"));
        assert!(stripped.contains("freeside-9-stale.conf"));
        assert!(stripped.contains("uki-6.12.0.efi"));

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
        let diff_out = console::strip_ansi_codes(&render_generation_diff(&diff)).to_string();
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
        let prune_out =
            console::strip_ansi_codes(&render_prune_plan(&prune, "Prune", true)).to_string();
        assert!(prune_out.contains("Prune Plan"));
        assert!(prune_out.contains("Reclaimable"));
        assert!(prune_out.contains("150.0 MiB"));
        assert!(prune_out.contains("generations 100.0 MiB"));
        assert!(prune_out.contains("/boot 20.0 MiB"));
        assert!(prune_out.contains("cache 30.0 MiB"));
        assert!(prune_out.contains("No changes made (dry run)"));

        let live_prune =
            console::strip_ansi_codes(&render_prune_plan(&prune, "Prune", false)).to_string();
        assert!(live_prune.contains("Prune Plan"));
        assert!(!live_prune.contains("No changes made (dry run)"));
        let done_prune =
            console::strip_ansi_codes(&render_prune_complete(&prune, "Prune")).to_string();
        assert!(done_prune.contains("Prune completed (150.0 MiB freed)"));
    }

    #[test]
    fn test_render_search_list_show() {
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
        let s_out = console::strip_ansi_codes(&render_search_results(&search)).to_string();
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
        let l_out = console::strip_ansi_codes(&render_list_packages(&list)).to_string();
        assert!(l_out.contains("Installed Packages"));
        assert!(l_out.contains("0.38.0 → 0.39.1"));
        assert!(l_out.contains("1 package(s)"));
        let pkg_lines: Vec<&str> = l_out
            .lines()
            .filter(|l| l.contains("ORIGIN") || l.contains("kitty"))
            .collect();
        assert_eq!(pkg_lines.len(), 2);
        assert_eq!(
            console::measure_text_width(&pkg_lines[0][..pkg_lines[0].find("ORIGIN").unwrap()]),
            console::measure_text_width(&pkg_lines[1][..pkg_lines[1].find("app").unwrap()]),
        );
        assert_eq!(
            console::measure_text_width(&pkg_lines[0][..pkg_lines[0].find("DESCRIPTION").unwrap()]),
            console::measure_text_width(&pkg_lines[1][..pkg_lines[1].find("GPU").unwrap()]),
        );

        let restore = RestoreResult {
            check_only: false,
            checked_packages: 10,
            clean: false,
            drifted: vec![straylight::adapters::varlink::PackageDrift {
                package: "core".to_string(),
                version: "1.0.0".to_string(),
                ledger_version: 2,
                drifts: vec![straylight::adapters::varlink::FileDrift {
                    path: "usr/bin/core".to_string(),
                    kind: "sha256".to_string(),
                    detail: "mismatch".to_string(),
                }],
            }],
            restored: vec!["core".to_string()],
            warnings: vec!["pending app".to_string()],
            generation: Some("@rootfs_3_abcd1234".to_string()),
            reboot_required: true,
            cached_check: true,
        };
        let rp = console::strip_ansi_codes(&render_restore_plan(&restore)).to_string();
        assert!(rp.contains("Restore Plan"));
        assert!(rp.contains("1 drifted / 10 checked"));
        assert!(rp.contains("usr/bin/core"));
        let rc = console::strip_ansi_codes(&render_restore_complete(&restore)).to_string();
        assert!(rc.contains("Restored 1 package(s) into generation @rootfs_3_abcd1234"));
        assert!(rc.contains("Reboot to activate @rootfs_3_abcd1234"));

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
        let sh_out = console::strip_ansi_codes(&render_show_package(&show)).to_string();
        assert!(sh_out.contains("Update available"));
        assert!(sh_out.contains("Depends On"));
        assert!(sh_out.contains("usr/bin/kitty"));
    }
}
