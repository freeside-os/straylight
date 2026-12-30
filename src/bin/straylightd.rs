#![forbid(unsafe_code)]

use listenfd::ListenFd;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::sockopt::socket_acceptconn;
use signal_hook::consts::{SIGINT, SIGTERM};
use std::collections::HashMap;
use std::fs;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use straylight::adapters::polkit::get_peer_credentials;
use straylight::adapters::varlink::router::handle_client;
use straylight::adapters::varlink::{DEFAULT_SOCKET_PATH, error_reply, write_message};
use straylight::generation::{LiveBtrfsBackend, SyncEngine, SyncPaths};

const MAX_TOTAL_CONNS: usize = 16;
const ROOT_RESERVED_SLOTS: usize = 2;
const MAX_CONNS_PER_UID: usize = 4;

static ACTIVE_CLIENTS: AtomicUsize = AtomicUsize::new(0);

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
