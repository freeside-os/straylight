#![forbid(unsafe_code)]

use listenfd::ListenFd;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::sockopt::socket_acceptconn;
use signal_hook::consts::{SIGINT, SIGTERM};
use std::collections::HashMap;
use std::fs;
use std::io::BufReader;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use straylight::install::{import_tarball_stream_to_cache, register_local_package_with_sha};
use straylight::polkit::{PeerCredentials, authorize, get_peer_credentials};
use straylight::sync::{LiveBtrfsBackend, SyncEngine, SyncLock, SyncPaths};
use straylight::varlink::{
    DEFAULT_SOCKET_PATH, HelloInfo, INTERFACE_DESCRIPTION, INTERFACE_NAME, LocalImportResult,
    PROTOCOL_VERSION, VarlinkReply, VarlinkRequest, error_reply, ok_reply, read_message, recv_fd,
    write_message,
};

const MAX_TOTAL_CONNS: usize = 16;
const ROOT_RESERVED_SLOTS: usize = 2;
const MAX_CONNS_PER_UID: usize = 4;

static ACTIVE_CLIENTS: AtomicUsize = AtomicUsize::new(0);
static MUTATION_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct ConnectionTracker {
    total: usize,
    per_uid: HashMap<u32, usize>,
}

impl ConnectionTracker {
    fn try_acquire(&mut self, uid: u32) -> bool {
        if self.total >= MAX_TOTAL_CONNS {
            return false;
        }
        // Reserve ROOT_RESERVED_SLOTS exclusively for uid == 0
        if uid != 0 && self.total >= (MAX_TOTAL_CONNS - ROOT_RESERVED_SLOTS) {
            return false;
        }
        if uid != 0 {
            let count = self.per_uid.get(&uid).copied().unwrap_or(0);
            if count >= MAX_CONNS_PER_UID {
                return false;
            }
        }
        self.total += 1;
        *self.per_uid.entry(uid).or_insert(0) += 1;
        true
    }

    fn release(&mut self, uid: u32) {
        self.total = self.total.saturating_sub(1);
        if let Some(c) = self.per_uid.get_mut(&uid) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per_uid.remove(&uid);
            }
        }
    }
}

fn tracker() -> &'static Mutex<ConnectionTracker> {
    static TRACKER: OnceLock<Mutex<ConnectionTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(ConnectionTracker::default()))
}

struct ClientSlotGuard {
    uid: u32,
}

impl ClientSlotGuard {
    fn try_acquire(uid: u32) -> Option<Self> {
        let mut guard = tracker().lock().ok()?;
        if guard.try_acquire(uid) {
            ACTIVE_CLIENTS.fetch_add(1, Ordering::SeqCst);
            Some(Self { uid })
        } else {
            None
        }
    }
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = tracker().lock() {
            guard.release(self.uid);
        }
        ACTIVE_CLIENTS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn sanitize_log_field(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(64).collect()
}

fn obtain_listener() -> Result<UnixListener, String> {
    let mut listenfd = ListenFd::from_env();
    if let Ok(Some(listener)) = listenfd.take_unix_listener(0) {
        let is_listening = socket_acceptconn(&listener)
            .map_err(|e| format!("Inherited socket check failed: {}", e))?;
        if !is_listening {
            return Err("Inherited FD is not a listening socket".to_string());
        }
        let flags = fcntl_getfd(&listener)
            .map_err(|e| format!("fcntl_getfd failed on inherited socket: {}", e))?;
        fcntl_setfd(&listener, flags | FdFlags::CLOEXEC)
            .map_err(|e| format!("fcntl_setfd(CLOEXEC) failed on inherited socket: {}", e))?;
        return Ok(listener);
    }

    let sock_path =
        std::env::var("STRAYLIGHTD_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());
    let path = Path::new(&sock_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create socket dir {}: {}", parent.display(), e))?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    UnixListener::bind(path).map_err(|e| format!("Failed to bind socket {}: {}", path.display(), e))
}

fn idle_timeout_secs() -> i64 {
    std::env::var("STRAYLIGHTD_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(60)
}

fn send_reply(stream: &mut UnixStream, oneway: bool, reply: &VarlinkReply) {
    if !oneway {
        let _ = write_message(stream, reply);
    }
}

fn handle_client(mut stream: UnixStream, creds: PeerCredentials) {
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

        if req.oneway && req.more {
            let _ = write_message(
                &mut stream,
                &error_reply(
                    "org.varlink.service.InvalidParameter",
                    "Cannot combine 'oneway' and 'more' on the same Varlink request",
                ),
            );
            continue;
        }
        let oneway = req.oneway;

        match req.method.as_str() {
            "org.varlink.service.GetInfo" => {
                let reply = ok_reply(
                    serde_json::json!({
                        "vendor": "Freeside OS",
                        "product": "straylightd",
                        "version": env!("CARGO_PKG_VERSION"),
                        "url": "https://freeside-os.github.io",
                        "interfaces": [INTERFACE_NAME]
                    }),
                    false,
                );
                send_reply(&mut stream, oneway, &reply);
            }
            "org.varlink.service.GetInterfaceDescription" => {
                let iface = req
                    .parameters
                    .get("interface")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if iface == INTERFACE_NAME {
                    send_reply(
                        &mut stream,
                        oneway,
                        &ok_reply(
                            serde_json::json!({ "description": INTERFACE_DESCRIPTION }),
                            false,
                        ),
                    );
                } else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.varlink.service.InterfaceNotFound",
                            &format!("Unknown interface: {}", iface),
                        ),
                    );
                }
            }
            "org.freeside.straylight.Hello" => {
                let client_proto = req
                    .parameters
                    .get("protocol_version")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as u32;
                if client_proto != PROTOCOL_VERSION {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.IncompatibleProtocol",
                            &format!(
                                "Server protocol {} != client protocol {}",
                                PROTOCOL_VERSION, client_proto
                            ),
                        ),
                    );
                    break;
                }
                let client_name = sanitize_log_field(
                    req.parameters
                        .get("client_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown"),
                );
                let client_ver = sanitize_log_field(
                    req.parameters
                        .get("client_version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0.0.0"),
                );
                eprintln!(
                    "straylightd: Hello from {} v{} (uid={}, pid={})",
                    client_name, client_ver, creds.uid, creds.pid
                );
                let info = HelloInfo {
                    server_version: env!("CARGO_PKG_VERSION").to_string(),
                    protocol_version: PROTOCOL_VERSION,
                    capabilities: vec![
                        "status".to_string(),
                        "add".to_string(),
                        "remove".to_string(),
                        "sync".to_string(),
                        "prune".to_string(),
                        "gen-list".to_string(),
                        "gen-diff".to_string(),
                        "gen-pin".to_string(),
                        "gen-remove".to_string(),
                        "gen-rollback".to_string(),
                        "import-local".to_string(),
                        "search".to_string(),
                        "list".to_string(),
                        "show".to_string(),
                    ],
                };
                send_reply(
                    &mut stream,
                    oneway,
                    &ok_reply(serde_json::json!({ "info": info }), false),
                );
            }
            "org.freeside.straylight.Status" => {
                let refresh = req
                    .parameters
                    .get("refresh")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.status_with_refresh(refresh) {
                    Ok(st) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "status": st }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.AddPackages" => {
                let pkgs: Vec<String> = req
                    .parameters
                    .get("packages")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let mut details = HashMap::new();
                details.insert("packages", pkgs.join(","));
                if let Err(e) = authorize(
                    &creds,
                    "org.freeside.straylight.manage-packages",
                    details,
                    Some(&stream),
                ) {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(e.varlink_error_code(), e.message()),
                    );
                    continue;
                }
                let Ok(_mut_guard) = MUTATION_MUTEX.try_lock() else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "another straylight transaction is already running",
                        ),
                    );
                    continue;
                };
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.add_packages(&pkgs) {
                    Ok(apps) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "apps": apps }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.RemovePackages" => {
                let pkgs: Vec<String> = req
                    .parameters
                    .get("packages")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let mut details = HashMap::new();
                details.insert("packages", pkgs.join(","));
                if let Err(e) = authorize(
                    &creds,
                    "org.freeside.straylight.manage-packages",
                    details,
                    Some(&stream),
                ) {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(e.varlink_error_code(), e.message()),
                    );
                    continue;
                }
                let Ok(_mut_guard) = MUTATION_MUTEX.try_lock() else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "another straylight transaction is already running",
                        ),
                    );
                    continue;
                };
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.remove_packages(&pkgs) {
                    Ok(apps) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "apps": apps }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.Sync" => {
                let dry_run = req
                    .parameters
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let add_pkgs: Vec<String> = req
                    .parameters
                    .get("add_packages")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let remove_pkgs: Vec<String> = req
                    .parameters
                    .get("remove_packages")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();

                // Read-only dry runs do not mutate system state or require admin auth
                let _mut_guard = if !dry_run {
                    let mut details = HashMap::new();
                    details.insert("add_packages", add_pkgs.join(","));
                    details.insert("remove_packages", remove_pkgs.join(","));
                    if let Err(e) = authorize(
                        &creds,
                        "org.freeside.straylight.sync",
                        details,
                        Some(&stream),
                    ) {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                    let Ok(guard) = MUTATION_MUTEX.try_lock() else {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(
                                "org.freeside.straylight.SyncInProgress",
                                "another straylight transaction is already running",
                            ),
                        );
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };

                let mut engine =
                    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                let res = engine.sync_with_changes(dry_run, &add_pkgs, &remove_pkgs, |ev| {
                    if req.more && !oneway {
                        let _ = write_message(
                            &mut stream,
                            &ok_reply(serde_json::json!({ "event": ev }), true),
                        );
                    }
                });
                match res {
                    Ok(sync_res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": sync_res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.Restore" => {
                let check = req
                    .parameters
                    .get("check")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                // Read-only integrity checks do not mutate system state or require admin auth
                let _mut_guard = if !check {
                    let details = HashMap::new();
                    if let Err(e) = authorize(
                        &creds,
                        "org.freeside.straylight.sync",
                        details,
                        Some(&stream),
                    ) {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                    let Ok(guard) = MUTATION_MUTEX.try_lock() else {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(
                                "org.freeside.straylight.SyncInProgress",
                                "another straylight transaction is already running",
                            ),
                        );
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };

                let mut engine =
                    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                let res = engine.restore(check, |ev| {
                    if req.more && !oneway {
                        let _ = write_message(
                            &mut stream,
                            &ok_reply(serde_json::json!({ "event": ev }), true),
                        );
                    }
                });
                match res {
                    Ok(restore_res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": restore_res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.Prune" => {
                let keep = req
                    .parameters
                    .get("keep")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(3) as usize;
                let recover_only = req
                    .parameters
                    .get("recover_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let dry_run = req
                    .parameters
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let older_than_secs = req
                    .parameters
                    .get("older_than_secs")
                    .and_then(|v| v.as_u64());
                let clean_cache = req
                    .parameters
                    .get("clean_cache")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let _mut_guard = if !dry_run {
                    let mut details = HashMap::new();
                    details.insert("keep", keep.to_string());
                    details.insert("recover_only", recover_only.to_string());
                    details.insert("clean_cache", clean_cache.to_string());
                    if let Err(e) = authorize(
                        &creds,
                        "org.freeside.straylight.prune",
                        details,
                        Some(&stream),
                    ) {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                    let Ok(guard) = MUTATION_MUTEX.try_lock() else {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(
                                "org.freeside.straylight.SyncInProgress",
                                "another straylight transaction is already running",
                            ),
                        );
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };
                let mut engine =
                    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.prune_with_options(
                    keep,
                    recover_only,
                    dry_run,
                    older_than_secs,
                    clean_cache,
                ) {
                    Ok(prune_res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::to_value(prune_res).unwrap_or_default(), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.ListGenerations" => {
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.list_generations() {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.DiffGenerations" => {
                let from = req
                    .parameters
                    .get("from")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let to = req.parameters.get("to").and_then(|v| v.as_str());
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.diff_generations(from, to) {
                    Ok(diff) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "diff": diff }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.PinGeneration" => {
                let generation = req
                    .parameters
                    .get("generation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let pinned = req
                    .parameters
                    .get("pinned")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let mut details = HashMap::new();
                details.insert("generation", generation.to_string());
                details.insert("pinned", pinned.to_string());
                if let Err(e) = authorize(
                    &creds,
                    "org.freeside.straylight.prune",
                    details,
                    Some(&stream),
                ) {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(e.varlink_error_code(), e.message()),
                    );
                    continue;
                }
                let Ok(_mut_guard) = MUTATION_MUTEX.try_lock() else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "another straylight transaction is already running",
                        ),
                    );
                    continue;
                };
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.set_generation_pinned(generation, pinned) {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.RemoveGenerations" => {
                let generations: Vec<String> = req
                    .parameters
                    .get("generations")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let dry_run = req
                    .parameters
                    .get("dry_run")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let _mut_guard = if !dry_run {
                    let mut details = HashMap::new();
                    details.insert("generations", generations.join(","));
                    if let Err(e) = authorize(
                        &creds,
                        "org.freeside.straylight.prune",
                        details,
                        Some(&stream),
                    ) {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                    let Ok(guard) = MUTATION_MUTEX.try_lock() else {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(
                                "org.freeside.straylight.SyncInProgress",
                                "another straylight transaction is already running",
                            ),
                        );
                        continue;
                    };
                    Some(guard)
                } else {
                    None
                };
                let mut engine =
                    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.remove_generations(&generations, dry_run) {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.RollbackGeneration" => {
                let generation = req.parameters.get("generation").and_then(|v| v.as_str());
                let mut details = HashMap::new();
                if let Some(g) = generation {
                    details.insert("generation", g.to_string());
                }
                if let Err(e) = authorize(
                    &creds,
                    "org.freeside.straylight.sync",
                    details,
                    Some(&stream),
                ) {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(e.varlink_error_code(), e.message()),
                    );
                    continue;
                }
                let Ok(_mut_guard) = MUTATION_MUTEX.try_lock() else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "another straylight transaction is already running",
                        ),
                    );
                    continue;
                };
                let mut engine =
                    SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.rollback_generation(generation) {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.ImportLocalPackage" => {
                let filename = sanitize_log_field(
                    req.parameters
                        .get("filename")
                        .and_then(|v| v.as_str())
                        .unwrap_or("package.tar.gz"),
                );
                let mut details = HashMap::new();
                details.insert("filename", filename.clone());
                if let Err(e) = authorize(
                    &creds,
                    "org.freeside.straylight.sync",
                    details,
                    Some(&stream),
                ) {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(e.varlink_error_code(), e.message()),
                    );
                    continue;
                }
                let Ok(_mut_guard) = MUTATION_MUTEX.try_lock() else {
                    send_reply(
                        &mut stream,
                        oneway,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "another straylight transaction is already running",
                        ),
                    );
                    continue;
                };
                if oneway {
                    send_reply(
                        &mut stream,
                        false,
                        &error_reply(
                            "org.varlink.service.InvalidParameter",
                            "ImportLocalPackage cannot be called with oneway",
                        ),
                    );
                    continue;
                }
                let defaults = SyncPaths::system_defaults();
                let _sync_lock = match SyncLock::acquire(&defaults.lock_file) {
                    Ok(lock) => lock,
                    Err(e) => {
                        let _ = write_message(
                            &mut stream,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                };
                // Signal readiness for SCM_RIGHTS FD transfer
                let _ = write_message(
                    &mut stream,
                    &ok_reply(serde_json::json!({ "ready": true }), true),
                );
                let fd = match recv_fd(&stream) {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = write_message(
                            &mut stream,
                            &error_reply("org.varlink.service.InvalidParameter", &e),
                        );
                        continue;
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
                                &mut stream,
                                &error_reply("org.freeside.straylight.TransactionFailed", &e),
                            );
                            continue;
                        }
                        let res = LocalImportResult {
                            pkg_name,
                            version,
                            sha256,
                            cached_path: cached_str,
                        };
                        let _ = write_message(
                            &mut stream,
                            &ok_reply(serde_json::json!({ "imported": res }), false),
                        );
                    }
                    Err(e) => {
                        let _ = write_message(
                            &mut stream,
                            &error_reply("org.freeside.straylight.IntegrityError", &e),
                        );
                    }
                }
            }
            "org.freeside.straylight.SearchPackages" => {
                let queries: Vec<String> = req
                    .parameters
                    .get("queries")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let group = req.parameters.get("group").and_then(|v| v.as_str());
                let refresh = req
                    .parameters
                    .get("refresh")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let offline = req
                    .parameters
                    .get("offline")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.search_packages(&queries, group, refresh, offline) {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.ListPackages" => {
                let explicit = req
                    .parameters
                    .get("explicit")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let local = req
                    .parameters
                    .get("local")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let upgradable = req
                    .parameters
                    .get("upgradable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let generation = req.parameters.get("generation").and_then(|v| v.as_str());
                let refresh = req
                    .parameters
                    .get("refresh")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let offline = req
                    .parameters
                    .get("offline")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.list_packages(explicit, local, upgradable, generation, refresh, offline)
                {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            "org.freeside.straylight.ShowPackage" => {
                let name = req
                    .parameters
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let files = req
                    .parameters
                    .get("files")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let generation = req.parameters.get("generation").and_then(|v| v.as_str());
                let refresh = req
                    .parameters
                    .get("refresh")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let offline = req
                    .parameters
                    .get("offline")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
                match engine.show_package(name, files, generation, refresh, offline) {
                    Ok(res) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &ok_reply(serde_json::json!({ "result": res }), false),
                        );
                    }
                    Err(e) => {
                        send_reply(
                            &mut stream,
                            oneway,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                    }
                }
            }
            other => {
                send_reply(
                    &mut stream,
                    oneway,
                    &error_reply(
                        "org.varlink.service.MethodNotFound",
                        &format!("Unknown method: {}", other),
                    ),
                );
            }
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--recover-oneshot") {
        let mut engine = SyncEngine::new(SyncPaths::system_defaults(), LiveBtrfsBackend::new());
        match engine.prune(0, true) {
            Ok(res) => {
                if !res.removed_generations.is_empty() || res.freed_bytes > 0 {
                    eprintln!(
                        "straylightd recover: cleaned {:?}, freed {} bytes",
                        res.removed_generations, res.freed_bytes
                    );
                }
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("straylightd recover failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    let listener = match obtain_listener() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("straylightd fatal: {}", e);
            std::process::exit(1);
        }
    };

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(e) = signal_hook::flag::register(SIGTERM, Arc::clone(&shutdown)) {
        eprintln!(
            "straylightd warning: failed to register SIGTERM handler: {}",
            e
        );
    }
    if let Err(e) = signal_hook::flag::register(SIGINT, Arc::clone(&shutdown)) {
        eprintln!(
            "straylightd warning: failed to register SIGINT handler: {}",
            e
        );
    }

    let idle_secs = idle_timeout_secs().max(1);
    let poll_slice = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let mut last_activity = Instant::now();
    eprintln!("straylightd listening (idle timeout {} s)", idle_secs);

    while !shutdown.load(Ordering::SeqCst) {
        let mut fds = [PollFd::new(&listener, PollFlags::IN)];
        let ready = match poll(&mut fds, Some(&poll_slice)) {
            Ok(n) => n,
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(e) => {
                eprintln!("straylightd poll error: {}", e);
                break;
            }
        };
        if ready == 0 {
            if ACTIVE_CLIENTS.load(Ordering::SeqCst) == 0
                && last_activity.elapsed() >= Duration::from_secs(idle_secs as u64)
            {
                eprintln!("straylightd idle timeout reached; exiting cleanly.");
                break;
            }
            continue;
        }
        last_activity = Instant::now();
        if fds[0]
            .revents()
            .intersects(PollFlags::ERR | PollFlags::NVAL)
        {
            eprintln!(
                "straylightd listener socket error (revents={:?}); exiting.",
                fds[0].revents()
            );
            break;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let creds = match get_peer_credentials(&stream) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = write_message(
                            &mut stream,
                            &error_reply(e.varlink_error_code(), e.message()),
                        );
                        continue;
                    }
                };
                if let Some(guard) = ClientSlotGuard::try_acquire(creds.uid) {
                    std::thread::spawn(move || {
                        let _guard = guard;
                        handle_client(stream, creds);
                    });
                } else {
                    let _ = write_message(
                        &mut stream,
                        &error_reply(
                            "org.freeside.straylight.SyncInProgress",
                            "Too many concurrent client connections",
                        ),
                    );
                }
            }
            Err(e) => eprintln!("straylightd accept error: {}", e),
        }
    }

    if shutdown.load(Ordering::SeqCst) {
        eprintln!("straylightd shutdown signal received; draining active clients...");
        let drain_start = Instant::now();
        while ACTIVE_CLIENTS.load(Ordering::SeqCst) > 0
            && drain_start.elapsed() < Duration::from_secs(30)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_tracker_per_uid_and_root_reserved_slots() {
        let mut t = ConnectionTracker::default();
        // Single non-root UID capped at MAX_CONNS_PER_UID (4)
        for _ in 0..MAX_CONNS_PER_UID {
            assert!(t.try_acquire(1000));
        }
        assert!(!t.try_acquire(1000));

        // Additional non-root UIDs can fill up to MAX_TOTAL_CONNS - ROOT_RESERVED_SLOTS (14)
        for uid in 1001..1005 {
            for _ in 0..2 {
                assert!(t.try_acquire(uid));
            }
        }
        // Now total = 4 + 8 = 12; 2 more non-root slots remain
        assert!(t.try_acquire(1005));
        assert!(t.try_acquire(1005));
        assert!(!t.try_acquire(1006)); // non-root blocked at 14

        // Root (uid == 0) can still acquire the 2 reserved slots
        assert!(t.try_acquire(0));
        assert!(t.try_acquire(0));
        assert!(!t.try_acquire(0)); // full at 16

        t.release(1000);
        t.release(0);
        // total is 14, so non-root is still blocked to preserve the 2 root-reserved slots
        assert!(!t.try_acquire(1000));
        assert!(t.try_acquire(0));
        t.release(0);
        t.release(0);
        // Now total is 13 (< 14), so uid 1000 can acquire again
        assert!(t.try_acquire(1000));
    }
}
