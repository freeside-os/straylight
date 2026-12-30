# Straylight — Freeside OS Package Engine & Generation Daemon

`straylight` is the core package manager, repository registry, and atomic system-generation orchestrator for Freeside OS, written in Rust.

## Architecture

Straylight is split into three binaries sharing a common library ([src/lib.rs](src/lib.rs)):

1. **User-Space CLI (`straylight`):** Built with `clap`, `console`, and `indicatif`. Handles local developer package workflows (`straylight pkg build`, `straylight pkg install`, `straylight pkg upload`) and forwards all system-level commands over Varlink to `straylightd`.
2. **Privileged System Daemon (`straylightd`):** Socket-activated on demand via `systemd` (`straylightd.socket` → `/run/straylightd.sock`), exiting cleanly after a configurable idle timeout (`STRAYLIGHTD_IDLE_TIMEOUT_SECS`, default `60`s).
   * **Varlink IPC (`org.freeside.straylight`):** Canonical IDL at [varlink/org.freeside.straylight.varlink](varlink/org.freeside.straylight.varlink) supporting `org.varlink.service.GetInfo` / `GetInterfaceDescription`, `Hello` handshake, and streaming `ProgressEvent` replies.
   * **Authorization:** Inspects peer `(pid, uid, gid)` via `SO_PEERCRED`. Root callers (`uid == 0`) fast-path without D-Bus; non-root callers are authorized per-action via `polkitd` over system D-Bus (`polkit/10-straylight.rules` grants `wheel` group members passwordless access, while non-`wheel` callers fall back to `org.freeside.straylight.policy` `auth_admin` / `auth_admin_keep` via an active Polkit agent).
   * **Atomic Btrfs Generations & Recovery:** Performs 3-way Merkle reconciliation across `/etc/freeside/packages.toml` (desired state), `/usr/lib/freeside/state.toml` (installed state), and upstream `branches/<branch>/head.toml` / `trees/<hash>.toml`. Stages `@rootfs.next` under `subvolid=5` with an RAII `BtrfsPoolGuard`, tracks Pacman-style ownership in `/usr/lib/freeside/db/<pkg>.files`, installs versioned UKIs to `/boot/EFI/freeside/` and systemd-boot entries to `/boot/loader/entries/`, and uses `/var/lib/freeside/sync-state.toml` + `straylight-recover.service` for power-loss recovery.
3. **Repository Registry Server & Authoring CLI (`straylight-registry`):** Manages Ed25519 signing keys, generates signed `trees/<hash>.toml` and `branches/<branch>/head.toml` manifests, verifies builder SSH attestations, handles staged PR uploads, promotion to `main`, and garbage collection.

### Module Layout (`src/`)

The library uses a domain-first layout:

* `src/foundation/` — Shared primitives: errors, crypto/signing helpers, atomic filesystem utilities, time parsing, and input validation.
* `src/package/` — Package manifest parsing, tarball extraction, local cache/staging, and file-ownership database handling.
* `src/generation/` — Desired/installed state models, pure sync/prune planning, lifecycle operations, queries, and daemon ports.
* `src/repository/` — Signed repository client, manifest models, publishing/attestation, package upload client, and `registry/` HTTP service, storage, and PR verification backends.
* `src/builder/` — Isolated `systemd-nspawn` sandbox package build orchestration.
* `src/adapters/` — Concrete OS and IPC integrations for Btrfs subvolumes, `/boot` UKI & loader entries, `polkitd`, and Varlink (`framing`, `types`, `client`, `router`).

## CLI Command Usage

### System Generation & Package Management (via `straylightd`)
```bash
straylight status [--refresh] [--json]           # Show active/pending generation, repo check, and pending changes
straylight add <pkg...>                          # Add package(s) to /etc/freeside/packages.toml
straylight remove <pkg...>                       # Remove package(s) from /etc/freeside/packages.toml
straylight sync [--dry-run] [--name NAME]        # Reconcile desired state with upstream repo tree
straylight restore [--check]                     # Verify installed package integrity and restore drifted packages
straylight search <queries...> [--group G] [--refresh | --offline] [--json]
straylight list [--explicit] [--local] [--upgradable] [--gen GEN] [--refresh | --offline] [--json]
straylight show <pkg> [-f|--files] [--gen GEN] [--refresh | --offline] [--json]
straylight gen list [--json]                     # List generations with total/exclusive sizes, dates, and orphans
straylight gen diff <from> [to] [--json]         # Diff packages between two generations (default to running)
straylight gen rollback [gen]                    # Flip default boot target to previous or specified generation
straylight gen pin|unpin <gen>                   # Protect/unprotect a generation from prune
straylight gen name <gen> <name|--clear>         # Assign or clear a human-readable generation name
straylight gen remove <gen...> [-n]              # Explicitly delete inactive generation(s), including pinned ones
straylight gen prune [--keep N] [--older-than DUR] [--cache] [--recover-only] [-n]
```

### Local Developer Packaging (`straylight pkg`)
```bash
straylight pkg build --pkg <name> [--sandbox-mode tarball|packages] [--fetch-missing]
straylight pkg build --group <group>             # Build all packages in a group
straylight pkg build --stale                     # Rebuild stale packages
straylight pkg install <tarball|name-ver>        # Single-pass differential install into STRAYLIGHT_RW_SYSTEM_ROOT
straylight pkg upload --pkg <name> --pr <N> --ssh-key <path> [--registry <url>]
```

### Repository Registry (`straylight-registry`)
```bash
straylight-registry keygen --output-dir <dir>    # Generate Ed25519 manifest signing keypair
straylight-registry generate [--branch main]     # Generate trees/<hash>.toml and branches/<branch>/head.toml
straylight-registry serve --storage-dir <dir> --packages-repo <dir> --signing-key <path> --authorized-builders <path>
```

## Systemd Units & Polkit Policy
* [systemd/straylightd.socket](systemd/straylightd.socket) — Socket activation listener at `/run/straylightd.sock` (`0666`)
* [systemd/straylightd.service](systemd/straylightd.service) — On-demand daemon (`/usr/libexec/straylightd`)
* [systemd/straylight-recover.service](systemd/straylight-recover.service) — Boot-time crash recovery (`ConditionPathExists=/var/lib/freeside/sync-state.toml`)
* [systemd/straylight-check.service](systemd/straylight-check.service) — Oneshot metadata check (`straylight status --refresh --json`)
* [systemd/straylight-check.timer](systemd/straylight-check.timer) — Periodic 6-hour timer triggering `straylight-check.service`
* [polkit/org.freeside.straylight.policy](polkit/org.freeside.straylight.policy) — Polkit actions `org.freeside.straylight.sync`, `org.freeside.straylight.manage-packages`, & `org.freeside.straylight.prune`
* [polkit/10-straylight.rules](polkit/10-straylight.rules) — Polkit rule granting `wheel` group passwordless access to `org.freeside.straylight.*` actions
* [repos.toml](repos.toml) — Default upstream repository config (`/etc/freeside/repos.toml`, lowerdir `/usr/share/freeside/etc/freeside/repos.toml`)
* [straylight.toml](straylight.toml) — Default Straylight config (`/etc/freeside/straylight.toml`, lowerdir `/usr/share/freeside/etc/freeside/straylight.toml`) for `[prune]` and `[sandbox]`

## Build & Test

```bash
cd straylight
cargo test -- --test-threads=1
cargo build --release --bins
```
Compiled binaries are located at `target/release/straylight`, `target/release/straylightd`, and `target/release/straylight-registry`.
