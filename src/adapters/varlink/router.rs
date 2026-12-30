use super::framing::{
    INTERFACE_DESCRIPTION, INTERFACE_NAME, PROTOCOL_VERSION, VarlinkReply, VarlinkRequest,
    error_reply, ok_reply, read_message, recv_fd, write_message,
};
use super::types::{HelloInfo, LocalImportResult};
use crate::adapters::polkit::{PeerCredentials, authorize};
use crate::generation::{LiveBtrfsBackend, SyncEngine, SyncLock, SyncPaths};
use crate::package::cache::{import_tarball_stream_to_cache, register_local_package_with_sha};
use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

static MUTATION_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPolicy {
    None,
    Action(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Concurrency {
    ReadOnly,
    Exclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteOutcome {
    Handled,
    CloseConnection,
}

struct RouteContext<'a> {
    req: &'a VarlinkRequest,
    creds: &'a PeerCredentials,
    stream: &'a mut UnixStream,
}

struct Route {
    method: &'static str,
    policy: fn(&serde_json::Value) -> (AuthPolicy, Concurrency),
    details: fn(&serde_json::Value) -> HashMap<&'static str, String>,
    handler: fn(&mut RouteContext<'_>) -> RouteOutcome,
}

const ROUTES: &[Route] = &[
    Route {
        method: "org.varlink.service.GetInfo",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_get_info,
    },
    Route {
        method: "org.varlink.service.GetInterfaceDescription",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_get_interface_description,
    },
    Route {
        method: "org.freeside.straylight.Hello",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_hello,
    },
    Route {
        method: "org.freeside.straylight.Status",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_status,
    },
    Route {
        method: "org.freeside.straylight.AddPackages",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.manage-packages"),
                Concurrency::Exclusive,
            )
        },
        details: packages_details,
        handler: handle_add_packages,
    },
    Route {
        method: "org.freeside.straylight.RemovePackages",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.manage-packages"),
                Concurrency::Exclusive,
            )
        },
        details: packages_details,
        handler: handle_remove_packages,
    },
    Route {
        method: "org.freeside.straylight.Sync",
        policy: |params| {
            if param_bool(params, "dry_run", false) {
                (AuthPolicy::None, Concurrency::ReadOnly)
            } else {
                (
                    AuthPolicy::Action("org.freeside.straylight.sync"),
                    Concurrency::Exclusive,
                )
            }
        },
        details: |params| {
            let mut details = HashMap::new();
            details.insert(
                "add_packages",
                param_strings(params, "add_packages").join(","),
            );
            details.insert(
                "remove_packages",
                param_strings(params, "remove_packages").join(","),
            );
            details
        },
        handler: handle_sync,
    },
    Route {
        method: "org.freeside.straylight.Restore",
        policy: |params| {
            if param_bool(params, "check", false) {
                (AuthPolicy::None, Concurrency::ReadOnly)
            } else {
                (
                    AuthPolicy::Action("org.freeside.straylight.sync"),
                    Concurrency::Exclusive,
                )
            }
        },
        details: empty_details,
        handler: handle_restore,
    },
    Route {
        method: "org.freeside.straylight.Prune",
        policy: |params| {
            if param_bool(params, "dry_run", false) {
                (AuthPolicy::None, Concurrency::ReadOnly)
            } else {
                (
                    AuthPolicy::Action("org.freeside.straylight.prune"),
                    Concurrency::Exclusive,
                )
            }
        },
        details: |params| {
            let keep = params
                .get("keep")
                .and_then(|v| v.as_u64())
                .map(|k| k.to_string())
                .unwrap_or_else(|| "config".to_string());
            let recover_only = param_bool(params, "recover_only", false);
            let clean_cache = param_bool(params, "clean_cache", false);
            let mut details = HashMap::new();
            details.insert("keep", keep);
            details.insert("recover_only", recover_only.to_string());
            details.insert("clean_cache", clean_cache.to_string());
            details
        },
        handler: handle_prune,
    },
    Route {
        method: "org.freeside.straylight.ListGenerations",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_list_generations,
    },
    Route {
        method: "org.freeside.straylight.DiffGenerations",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_diff_generations,
    },
    Route {
        method: "org.freeside.straylight.PinGeneration",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.prune"),
                Concurrency::Exclusive,
            )
        },
        details: |params| {
            let generation = param_str(params, "generation", "");
            let pinned = param_bool(params, "pinned", true);
            let mut details = HashMap::new();
            details.insert("generation", generation.to_string());
            details.insert("pinned", pinned.to_string());
            details
        },
        handler: handle_pin_generation,
    },
    Route {
        method: "org.freeside.straylight.NameGeneration",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.prune"),
                Concurrency::Exclusive,
            )
        },
        details: |params| {
            let generation = param_str(params, "generation", "");
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let mut details = HashMap::new();
            details.insert("generation", generation.to_string());
            details.insert("name", sanitize_log_field(name));
            details
        },
        handler: handle_name_generation,
    },
    Route {
        method: "org.freeside.straylight.RemoveGenerations",
        policy: |params| {
            if param_bool(params, "dry_run", false) {
                (AuthPolicy::None, Concurrency::ReadOnly)
            } else {
                (
                    AuthPolicy::Action("org.freeside.straylight.prune"),
                    Concurrency::Exclusive,
                )
            }
        },
        details: |params| {
            let mut details = HashMap::new();
            details.insert(
                "generations",
                param_strings(params, "generations").join(","),
            );
            details
        },
        handler: handle_remove_generations,
    },
    Route {
        method: "org.freeside.straylight.RollbackGeneration",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.sync"),
                Concurrency::Exclusive,
            )
        },
        details: |params| {
            let mut details = HashMap::new();
            if let Some(g) = params.get("generation").and_then(|v| v.as_str()) {
                details.insert("generation", g.to_string());
            }
            details
        },
        handler: handle_rollback_generation,
    },
    Route {
        method: "org.freeside.straylight.ImportLocalPackage",
        policy: |_| {
            (
                AuthPolicy::Action("org.freeside.straylight.sync"),
                Concurrency::Exclusive,
            )
        },
        details: |params| {
            let filename = sanitize_log_field(param_str(params, "filename", "package.tar.gz"));
            let mut details = HashMap::new();
            details.insert("filename", filename);
            details
        },
        handler: handle_import_local_package,
    },
    Route {
        method: "org.freeside.straylight.SearchPackages",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_search_packages,
    },
    Route {
        method: "org.freeside.straylight.ListPackages",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_list_packages,
    },
    Route {
        method: "org.freeside.straylight.ShowPackage",
        policy: read_only_policy,
        details: empty_details,
        handler: handle_show_package,
    },
];

fn read_only_policy(_: &serde_json::Value) -> (AuthPolicy, Concurrency) {
    (AuthPolicy::None, Concurrency::ReadOnly)
}

fn empty_details(_: &serde_json::Value) -> HashMap<&'static str, String> {
    HashMap::new()
}

fn packages_details(params: &serde_json::Value) -> HashMap<&'static str, String> {
    let mut details = HashMap::new();
    details.insert("packages", param_strings(params, "packages").join(","));
    details
}

fn param_bool(params: &serde_json::Value, key: &str, default: bool) -> bool {
    params.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn param_str<'a>(params: &'a serde_json::Value, key: &str, default: &'a str) -> &'a str {
    params.get(key).and_then(|v| v.as_str()).unwrap_or(default)
}

fn param_strings(params: &serde_json::Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn sanitize_log_field(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(64).collect()
}

fn send_reply(stream: &mut UnixStream, oneway: bool, reply: &VarlinkReply) {
    if !oneway {
        let _ = write_message(stream, reply);
    }
}

fn send_engine_result<T: serde::Serialize>(
    ctx: &mut RouteContext<'_>,
    res: Result<T, crate::foundation::error::StraylightError>,
    wrap: impl FnOnce(T) -> serde_json::Value,
) -> RouteOutcome {
    match res {
        Ok(val) => send_reply(ctx.stream, ctx.req.oneway, &ok_reply(wrap(val), false)),
        Err(e) => send_reply(
            ctx.stream,
            ctx.req.oneway,
            &error_reply(e.varlink_error_code(), e.message()),
        ),
    }
    RouteOutcome::Handled
}

fn system_engine() -> SyncEngine<LiveBtrfsBackend> {
    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new())
}

fn handle_get_info(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    send_reply(
        ctx.stream,
        ctx.req.oneway,
        &ok_reply(
            serde_json::json!({
                "vendor": "Freeside OS",
                "product": "straylightd",
                "version": env!("CARGO_PKG_VERSION"),
                "url": "https://freeside-os.github.io",
                "interfaces": [INTERFACE_NAME]
            }),
            false,
        ),
    );
    RouteOutcome::Handled
}

fn handle_get_interface_description(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let iface = param_str(&ctx.req.parameters, "interface", "");
    if iface == INTERFACE_NAME {
        send_reply(
            ctx.stream,
            ctx.req.oneway,
            &ok_reply(
                serde_json::json!({ "description": INTERFACE_DESCRIPTION }),
                false,
            ),
        );
    } else {
        send_reply(
            ctx.stream,
            ctx.req.oneway,
            &error_reply(
                "org.varlink.service.InterfaceNotFound",
                &format!("Unknown interface: {}", iface),
            ),
        );
    }
    RouteOutcome::Handled
}

fn handle_hello(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let client_proto = ctx
        .req
        .parameters
        .get("protocol_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(1) as u32;
    if client_proto != PROTOCOL_VERSION {
        send_reply(
            ctx.stream,
            ctx.req.oneway,
            &error_reply(
                "org.freeside.straylight.IncompatibleProtocol",
                &format!(
                    "Server protocol {} != client protocol {}",
                    PROTOCOL_VERSION, client_proto
                ),
            ),
        );
        return RouteOutcome::CloseConnection;
    }
    let client_name = sanitize_log_field(param_str(&ctx.req.parameters, "client_name", "unknown"));
    let client_ver = sanitize_log_field(param_str(&ctx.req.parameters, "client_version", "0.0.0"));
    eprintln!(
        "straylightd: Hello from {} v{} (uid={}, pid={})",
        client_name, client_ver, ctx.creds.uid, ctx.creds.pid
    );
    let info = HelloInfo {
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_version: PROTOCOL_VERSION,
        capabilities: vec![
            "status".to_string(),
            "add".to_string(),
            "remove".to_string(),
            "sync".to_string(),
            "restore".to_string(),
            "prune".to_string(),
            "gen-list".to_string(),
            "gen-diff".to_string(),
            "gen-pin".to_string(),
            "gen-name".to_string(),
            "gen-remove".to_string(),
            "gen-rollback".to_string(),
            "import-local".to_string(),
            "search".to_string(),
            "list".to_string(),
            "show".to_string(),
        ],
    };
    send_reply(
        ctx.stream,
        ctx.req.oneway,
        &ok_reply(serde_json::json!({ "info": info }), false),
    );
    RouteOutcome::Handled
}

fn handle_status(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let refresh = param_bool(&ctx.req.parameters, "refresh", false);
    let res = system_engine().status_with_refresh(refresh);
    send_engine_result(ctx, res, |st| serde_json::json!({ "status": st }))
}

fn handle_add_packages(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let pkgs = param_strings(&ctx.req.parameters, "packages");
    let res = system_engine().add_packages(&pkgs);
    send_engine_result(ctx, res, |apps| serde_json::json!({ "apps": apps }))
}

fn handle_remove_packages(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let pkgs = param_strings(&ctx.req.parameters, "packages");
    let res = system_engine().remove_packages(&pkgs);
    send_engine_result(ctx, res, |apps| serde_json::json!({ "apps": apps }))
}

fn handle_sync(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let dry_run = param_bool(&ctx.req.parameters, "dry_run", false);
    let add_pkgs = param_strings(&ctx.req.parameters, "add_packages");
    let remove_pkgs = param_strings(&ctx.req.parameters, "remove_packages");
    let name = ctx.req.parameters.get("name").and_then(|v| v.as_str());
    let stream_events = ctx.req.more && !ctx.req.oneway;
    let mut engine = system_engine();
    let res = engine.sync_with_options(dry_run, &add_pkgs, &remove_pkgs, name, |ev| {
        if stream_events {
            let _ = write_message(
                ctx.stream,
                &ok_reply(serde_json::json!({ "event": ev }), true),
            );
        }
    });
    send_engine_result(
        ctx,
        res,
        |sync_res| serde_json::json!({ "result": sync_res }),
    )
}

fn handle_restore(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let check = param_bool(&ctx.req.parameters, "check", false);
    let stream_events = ctx.req.more && !ctx.req.oneway;
    let mut engine = system_engine();
    let res = engine.restore(check, |ev| {
        if stream_events {
            let _ = write_message(
                ctx.stream,
                &ok_reply(serde_json::json!({ "event": ev }), true),
            );
        }
    });
    send_engine_result(
        ctx,
        res,
        |restore_res| serde_json::json!({ "result": restore_res }),
    )
}

fn handle_prune(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let keep = ctx
        .req
        .parameters
        .get("keep")
        .and_then(|v| v.as_u64())
        .map(|k| k as usize);
    let recover_only = param_bool(&ctx.req.parameters, "recover_only", false);
    let dry_run = param_bool(&ctx.req.parameters, "dry_run", false);
    let older_than_secs = ctx
        .req
        .parameters
        .get("older_than_secs")
        .and_then(|v| v.as_u64());
    let clean_cache = param_bool(&ctx.req.parameters, "clean_cache", false);
    let mut engine = system_engine();
    let res = engine.prune_with_options(keep, recover_only, dry_run, older_than_secs, clean_cache);
    // Preserve Prune's flat top-level parameter reply shape for VarlinkClient::prune_with_options.
    send_engine_result(ctx, res, |prune_res| {
        serde_json::to_value(prune_res).unwrap_or_default()
    })
}

fn handle_list_generations(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let res = system_engine().list_generations();
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_diff_generations(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let from = param_str(&ctx.req.parameters, "from", "");
    let to = ctx.req.parameters.get("to").and_then(|v| v.as_str());
    let res = system_engine().diff_generations(from, to);
    send_engine_result(ctx, res, |diff| serde_json::json!({ "diff": diff }))
}

fn handle_pin_generation(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let generation = param_str(&ctx.req.parameters, "generation", "");
    let pinned = param_bool(&ctx.req.parameters, "pinned", true);
    let res = system_engine().set_generation_pinned(generation, pinned);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_name_generation(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let generation = param_str(&ctx.req.parameters, "generation", "");
    let name = ctx.req.parameters.get("name").and_then(|v| v.as_str());
    let res = system_engine().set_generation_name(generation, name);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_remove_generations(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let generations = param_strings(&ctx.req.parameters, "generations");
    let dry_run = param_bool(&ctx.req.parameters, "dry_run", false);
    let mut engine = system_engine();
    let res = engine.remove_generations(&generations, dry_run);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_rollback_generation(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let generation = ctx
        .req
        .parameters
        .get("generation")
        .and_then(|v| v.as_str());
    let mut engine = system_engine();
    let res = engine.rollback_generation(generation);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_import_local_package(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    if ctx.req.oneway {
        send_reply(
            ctx.stream,
            false,
            &error_reply(
                "org.varlink.service.InvalidParameter",
                "ImportLocalPackage cannot be called with oneway",
            ),
        );
        return RouteOutcome::Handled;
    }

    let filename = sanitize_log_field(param_str(&ctx.req.parameters, "filename", "package.tar.gz"));
    let defaults = SyncPaths::system_defaults();
    let _sync_lock = match SyncLock::acquire(&defaults.lock_file) {
        Ok(lock) => lock,
        Err(e) => {
            let _ = write_message(
                ctx.stream,
                &error_reply(e.varlink_error_code(), e.message()),
            );
            return RouteOutcome::Handled;
        }
    };

    // Signal readiness for SCM_RIGHTS FD transfer
    let _ = write_message(
        ctx.stream,
        &ok_reply(serde_json::json!({ "ready": true }), true),
    );
    let fd = match recv_fd(ctx.stream) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = write_message(
                ctx.stream,
                &error_reply("org.varlink.service.InvalidParameter", &e),
            );
            return RouteOutcome::Handled;
        }
    };
    let src_file = fs::File::from(fd);
    match import_tarball_stream_to_cache(src_file, &filename, &defaults.cache_dir) {
        Ok((pkg_name, version, sha256, cached_path)) => {
            let cached_str = cached_path.to_string_lossy().to_string();
            if let Err(e) = register_local_package_with_sha(
                &defaults.packages_toml,
                &pkg_name,
                &cached_str,
                &version,
                &sha256,
            ) {
                let _ = write_message(
                    ctx.stream,
                    &error_reply("org.freeside.straylight.TransactionFailed", &e),
                );
                return RouteOutcome::Handled;
            }
            let res = LocalImportResult {
                pkg_name,
                version,
                sha256,
                cached_path: cached_str,
            };
            let _ = write_message(
                ctx.stream,
                &ok_reply(serde_json::json!({ "imported": res }), false),
            );
        }
        Err(e) => {
            let _ = write_message(
                ctx.stream,
                &error_reply("org.freeside.straylight.IntegrityError", &e),
            );
        }
    }
    RouteOutcome::Handled
}

fn handle_search_packages(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let queries = param_strings(&ctx.req.parameters, "queries");
    let group = ctx.req.parameters.get("group").and_then(|v| v.as_str());
    let refresh = param_bool(&ctx.req.parameters, "refresh", false);
    let offline = param_bool(&ctx.req.parameters, "offline", false);
    let res = system_engine().search_packages(&queries, group, refresh, offline);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_list_packages(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let explicit = param_bool(&ctx.req.parameters, "explicit", false);
    let local = param_bool(&ctx.req.parameters, "local", false);
    let upgradable = param_bool(&ctx.req.parameters, "upgradable", false);
    let generation = ctx
        .req
        .parameters
        .get("generation")
        .and_then(|v| v.as_str());
    let refresh = param_bool(&ctx.req.parameters, "refresh", false);
    let offline = param_bool(&ctx.req.parameters, "offline", false);
    let res =
        system_engine().list_packages(explicit, local, upgradable, generation, refresh, offline);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

fn handle_show_package(ctx: &mut RouteContext<'_>) -> RouteOutcome {
    let name = param_str(&ctx.req.parameters, "name", "");
    let files = param_bool(&ctx.req.parameters, "files", false);
    let generation = ctx
        .req
        .parameters
        .get("generation")
        .and_then(|v| v.as_str());
    let refresh = param_bool(&ctx.req.parameters, "refresh", false);
    let offline = param_bool(&ctx.req.parameters, "offline", false);
    let res = system_engine().show_package(name, files, generation, refresh, offline);
    send_engine_result(ctx, res, |r| serde_json::json!({ "result": r }))
}

pub fn dispatch_request(
    req: &VarlinkRequest,
    stream: &mut UnixStream,
    creds: &PeerCredentials,
) -> bool {
    if req.oneway && req.more {
        let _ = write_message(
            stream,
            &error_reply(
                "org.varlink.service.InvalidParameter",
                "Cannot combine 'oneway' and 'more' on the same Varlink request",
            ),
        );
        return true;
    }

    let Some(route) = ROUTES.iter().find(|r| r.method == req.method.as_str()) else {
        send_reply(
            stream,
            req.oneway,
            &error_reply(
                "org.varlink.service.MethodNotFound",
                &format!("Unknown method: {}", req.method),
            ),
        );
        return true;
    };

    let (auth, concurrency) = (route.policy)(&req.parameters);
    if let AuthPolicy::Action(action) = auth {
        let details = (route.details)(&req.parameters);
        if let Err(e) = authorize(creds, action, details, Some(stream)) {
            send_reply(
                stream,
                req.oneway,
                &error_reply(e.varlink_error_code(), e.message()),
            );
            return true;
        }
    }

    let _mut_guard = if concurrency == Concurrency::Exclusive {
        match MUTATION_MUTEX.try_lock() {
            Ok(guard) => Some(guard),
            Err(_) => {
                send_reply(
                    stream,
                    req.oneway,
                    &error_reply(
                        "org.freeside.straylight.SyncInProgress",
                        "another straylight transaction is already running",
                    ),
                );
                return true;
            }
        }
    } else {
        None
    };

    let mut ctx = RouteContext { req, creds, stream };
    matches!((route.handler)(&mut ctx), RouteOutcome::Handled)
}

pub fn handle_client(mut stream: UnixStream, creds: PeerCredentials) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("straylightd: clone stream failed: {}", e);
            return;
        }
    };
    let mut reader = BufReader::new(reader_stream);

    loop {
        let req: VarlinkRequest = match read_message(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                let _ = write_message(
                    &mut stream,
                    &error_reply("org.varlink.service.InvalidParameter", &e),
                );
                break;
            }
        };

        if !dispatch_request(&req, &mut stream, &creds) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::framing::{MAX_REPLY_FRAME_BYTES, read_message_with_limit, send_fd};
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsFd;

    fn root_creds() -> PeerCredentials {
        PeerCredentials {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
            start_time: 1,
            pidfd: None,
        }
    }

    fn call_once(req: VarlinkRequest, creds: PeerCredentials) -> (VarlinkReply, bool) {
        let (mut server, client) = UnixStream::pair().unwrap();
        let keep_open = dispatch_request(&req, &mut server, &creds);
        drop(server);
        let mut reader = BufReader::new(client);
        let reply = read_message_with_limit::<_, VarlinkReply>(&mut reader, MAX_REPLY_FRAME_BYTES)
            .unwrap()
            .expect("expected a Varlink reply");
        (reply, keep_open)
    }

    #[test]
    fn test_router_hello_capabilities_and_incompatible_protocol() {
        let (reply, keep_open) = call_once(
            VarlinkRequest {
                method: "org.freeside.straylight.Hello".to_string(),
                parameters: serde_json::json!({
                    "client_name": "test-cli",
                    "client_version": "0.1.0",
                    "protocol_version": PROTOCOL_VERSION,
                }),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(keep_open);
        assert!(reply.error.is_none());
        let info: HelloInfo =
            serde_json::from_value(reply.parameters.unwrap().get("info").unwrap().clone()).unwrap();
        assert_eq!(info.protocol_version, PROTOCOL_VERSION);
        assert!(info.capabilities.iter().any(|c| c == "restore"));
        assert!(info.capabilities.iter().any(|c| c == "gen-name"));

        let (bad_reply, bad_keep_open) = call_once(
            VarlinkRequest {
                method: "org.freeside.straylight.Hello".to_string(),
                parameters: serde_json::json!({
                    "client_name": "test-cli",
                    "client_version": "0.1.0",
                    "protocol_version": PROTOCOL_VERSION + 99,
                }),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(!bad_keep_open);
        assert_eq!(
            bad_reply.error.as_deref(),
            Some("org.freeside.straylight.IncompatibleProtocol")
        );
    }

    #[test]
    fn test_router_varlink_service_introspection() {
        let (info_reply, keep_open) = call_once(
            VarlinkRequest {
                method: "org.varlink.service.GetInfo".to_string(),
                parameters: serde_json::json!({}),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(keep_open);
        assert!(info_reply.error.is_none());
        let params = info_reply.parameters.unwrap();
        assert_eq!(
            params.get("product").and_then(|v| v.as_str()),
            Some("straylightd")
        );
        assert_eq!(
            params.get("interfaces").unwrap(),
            &serde_json::json!([INTERFACE_NAME])
        );

        let (desc_reply, _) = call_once(
            VarlinkRequest {
                method: "org.varlink.service.GetInterfaceDescription".to_string(),
                parameters: serde_json::json!({ "interface": INTERFACE_NAME }),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(desc_reply.error.is_none());
        assert_eq!(
            desc_reply
                .parameters
                .unwrap()
                .get("description")
                .and_then(|v| v.as_str()),
            Some(INTERFACE_DESCRIPTION)
        );

        let (missing_iface, _) = call_once(
            VarlinkRequest {
                method: "org.varlink.service.GetInterfaceDescription".to_string(),
                parameters: serde_json::json!({ "interface": "org.example.nope" }),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert_eq!(
            missing_iface.error.as_deref(),
            Some("org.varlink.service.InterfaceNotFound")
        );
    }

    #[test]
    fn test_router_rejects_oneway_and_more() {
        let (reply, keep_open) = call_once(
            VarlinkRequest {
                method: "org.freeside.straylight.Sync".to_string(),
                parameters: serde_json::json!({}),
                more: true,
                oneway: true,
            },
            root_creds(),
        );
        assert!(keep_open);
        assert_eq!(
            reply.error.as_deref(),
            Some("org.varlink.service.InvalidParameter")
        );
    }

    #[test]
    fn test_router_unknown_method_returns_method_not_found() {
        let (reply, keep_open) = call_once(
            VarlinkRequest {
                method: "org.freeside.straylight.DoesNotExist".to_string(),
                parameters: serde_json::json!({}),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(keep_open);
        assert_eq!(
            reply.error.as_deref(),
            Some("org.varlink.service.MethodNotFound")
        );
    }

    #[test]
    fn test_router_mutation_mutex_contention_returns_sync_in_progress() {
        let _held = MUTATION_MUTEX.lock().unwrap();
        let (reply, keep_open) = call_once(
            VarlinkRequest {
                method: "org.freeside.straylight.AddPackages".to_string(),
                parameters: serde_json::json!({ "packages": ["jq"] }),
                more: false,
                oneway: false,
            },
            root_creds(),
        );
        assert!(keep_open);
        assert_eq!(
            reply.error.as_deref(),
            Some("org.freeside.straylight.SyncInProgress")
        );
    }

    #[test]
    fn test_scm_rights_send_recv_fd_roundtrip() {
        let mut src = tempfile::tempfile().unwrap();
        src.write_all(b"freeside-scm-rights").unwrap();
        src.seek(SeekFrom::Start(0)).unwrap();

        let (tx, rx) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            send_fd(&tx, src.as_fd()).unwrap();
        });

        let received_fd = recv_fd(&rx).unwrap();
        sender.join().unwrap();

        let mut received_file = fs::File::from(received_fd);
        let mut content = String::new();
        received_file.read_to_string(&mut content).unwrap();
        assert_eq!(content, "freeside-scm-rights");
    }
}
