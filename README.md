# Straylight — Freeside OS Package Engine & Generation Daemon

`straylight` is the core package manager and atomic system-generation orchestrator for Freeside OS, written in Rust.

## Architecture

Straylight is split into two binaries sharing a common library (`src/lib.rs`):

1. **User-Space CLI (`straylight`):** Built with `clap`, `console`, and `indicatif`. Handles local developer package workflows (`straylight pkg build`, `straylight pkg install`) and forwards all system-level commands over Varlink to `straylightd`.
2. **Privileged System Daemon (`straylightd`):** Socket-activated on demand via `systemd` (`straylightd.socket` → `/run/straylightd.sock`), exiting cleanly after a configurable idle timeout (`STRAYLIGHTD_IDLE_TIMEOUT_SECS`, default `60`s).
   * **Varlink IPC (`org.freeside.straylight`):** Canonical IDL at [varlink/org.freeside.straylight.varlink](varlink/org.freeside.straylight.varlink) supporting `org.varlink.service.GetInfo` / `GetInterfaceDescription`, `Hello` handshake, and streaming `ProgressEvent` replies.
   * **Authorization:** Inspects peer `(pid, uid, gid)` via `SO_PEERCRED`. Root callers (`uid == 0`) fast-path without D-Bus; non-root callers are authorized per-action via `polkitd` over system D-Bus (`polkit/10-straylight.rules` grants `wheel` group members passwordless access, while non-`wheel` callers fall back to `org.freeside.straylight.policy` `auth_admin` / `auth_admin_keep` via an active Polkit agent).
   * **Atomic Btrfs Generations & Recovery:** Performs 3-way Merkle reconciliation across `/etc/freeside/packages.toml` (desired state), `/usr/lib/freeside/tree.toml` (installed state), and upstream `channel.toml` / `trees/<hash>.toml`. Stages `@rootfs.next` under `subvolid=5` with an RAII `BtrfsPoolGuard`, tracks Pacman-style ownership in `/usr/lib/freeside/db/<pkg>.files`, stages versioned UKIs on `/boot/EFI/Linux/`, and uses `/var/lib/freeside/sync-state.toml` + `straylight-recover.service` for power-loss recovery.

## CLI Command Usage

### System Generation & Package Management (via `straylightd`)
```bash
straylight status [--refresh] [--json]    # Show active/pending generation, repo check, and pending changes
straylight add <pkg...>                  # Add package(s) to /etc/freeside/packages.toml
straylight remove <pkg...>               # Remove package(s) from /etc/freeside/packages.toml
straylight sync [--dry-run]              # Reconcile desired state with upstream repo tree
straylight gen list [--json]             # List generations with total/exclusive sizes, dates, and orphans
straylight gen diff <from> [to]          # Diff packages between two generations (default to running)
straylight gen rollback [gen]            # Flip default boot target to previous or specified generation
straylight gen pin|unpin <gen>           # Protect/unprotect a generation from prune and remove
straylight gen remove <gen...> [-n]      # Explicitly delete inactive, unpinned generation(s)
straylight gen prune [--keep N] [--older-than DUR] [--cache] [--recover-only] [-n]
```

### Local Developer Packaging (`straylight pkg`)
```bash
straylight pkg build --pkg <name>        # Build package in isolated systemd-nspawn sandbox
straylight pkg build --group <group>     # Build all packages in a group
straylight pkg build --stale             # Rebuild stale packages
straylight pkg install <tarball|name-ver> # Single-pass differential install into STRAYLIGHT_RW_SYSTEM_ROOT
```

## Systemd Units & Polkit Policy
* `systemd/straylightd.socket` — Socket activation listener at `/run/straylightd.sock` (`0666`)
* `systemd/straylightd.service` — On-demand daemon (`/usr/libexec/straylightd`)
* `systemd/straylight-recover.service` — Boot-time crash recovery (`ConditionPathExists=/var/lib/freeside/sync-state.toml`)
* `systemd/straylight-check.service` — Oneshot metadata check (`straylight status --refresh --json`)
* `systemd/straylight-check.timer` — Periodic 6-hour timer triggering `straylight-check.service`
* `polkit/org.freeside.straylight.policy` — Polkit actions `org.freeside.straylight.sync`, `org.freeside.straylight.manage-packages`, & `org.freeside.straylight.prune`
* `polkit/10-straylight.rules` — Polkit rule granting `wheel` group passwordless access to `org.freeside.straylight.*` actions
* `repos.toml` — Default upstream repository config (`/etc/freeside/repos.toml`, lowerdir `/usr/share/freeside/etc/freeside/repos.toml`)

## Build & Test

```bash
cd straylight
cargo test -- --test-threads=1
cargo build --release --bins
```
Compiled binaries are located at `target/release/straylight` and `target/release/straylightd`.
