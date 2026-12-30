use crate::foundation::error::StraylightError;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt::socket_peercred;
use rustix::process::{PidfdFlags, pidfd_open};
use std::collections::HashMap;
use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use zbus::blocking::Connection;
use zbus::zvariant::{Fd, Value};

static AUTH_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time: u64,
    pub pidfd: Option<OwnedFd>,
}

fn read_proc_start_time(pid: u32) -> Option<u64> {
    let stat_path = format!("/proc/{}/stat", pid);
    let content = fs::read_to_string(stat_path).ok()?;
    let rparen = content.rfind(')')?;
    let after = content[rparen + 1..].trim_start();
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn get_peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, StraylightError> {
    let ucred = socket_peercred(stream).map_err(|e| {
        StraylightError::Unauthorized(format!("getsockopt(SO_PEERCRED) failed: {}", e))
    })?;

    let pid_raw = ucred.pid.as_raw_nonzero().get();
    if pid_raw <= 0 {
        return Err(StraylightError::Unauthorized(
            "Peer PID is unavailable (cross-namespace connection rejected)".to_string(),
        ));
    }
    let pid = pid_raw as u32;
    let uid = ucred.uid.as_raw();
    let gid = ucred.gid.as_raw();

    // Capture start_time before and after pidfd_open to rule out PID reuse
    // (Upgrade to SO_PEERPIDFD directly once rustix exposes socket_peerpidfd.)
    let start_before = read_proc_start_time(pid).unwrap_or(0);
    let pidfd = match pidfd_open(ucred.pid, PidfdFlags::empty()) {
        Ok(fd) => {
            let start_after = read_proc_start_time(pid).unwrap_or(0);
            if start_before != 0 && start_before == start_after {
                Some(fd)
            } else {
                None
            }
        }
        Err(_) => None,
    };

    Ok(PeerCredentials {
        pid,
        uid,
        gid,
        start_time: start_before,
        pidfd,
    })
}

fn build_subject_details<'a>(
    creds: &'a PeerCredentials,
) -> Result<HashMap<&'static str, Value<'a>>, StraylightError> {
    let uid_i32 = i32::try_from(creds.uid).map_err(|_| {
        StraylightError::Unauthorized(format!("Peer UID {} exceeds Polkit i32 range", creds.uid))
    })?;

    let mut subject_details: HashMap<&'static str, Value<'a>> = HashMap::new();
    if let Some(pidfd) = &creds.pidfd {
        subject_details.insert("pidfd", Value::Fd(Fd::from(pidfd.as_fd())));
        subject_details.insert("uid", Value::I32(uid_i32));
    } else {
        if creds.pid == 0 || creds.start_time == 0 {
            return Err(StraylightError::Unauthorized(
                "Unable to verify peer process start time for Polkit".to_string(),
            ));
        }
        let current_start = read_proc_start_time(creds.pid).ok_or_else(|| {
            StraylightError::Unauthorized("Peer process no longer exists".to_string())
        })?;
        if current_start != creds.start_time {
            return Err(StraylightError::Unauthorized(
                "Peer PID reuse detected; authorization rejected".to_string(),
            ));
        }
        subject_details.insert("pid", Value::U32(creds.pid));
        subject_details.insert("start-time", Value::U64(creds.start_time));
        subject_details.insert("uid", Value::I32(uid_i32));
    }
    Ok(subject_details)
}

pub fn authorize(
    creds: &PeerCredentials,
    action_id: &str,
    details: HashMap<&str, String>,
    client_stream: Option<&UnixStream>,
) -> Result<(), StraylightError> {
    // Fast-path for root (e.g. Stage 2 freeside-post-install.service or sudo/run0)
    if creds.uid == 0 {
        return Ok(());
    }

    let conn = Connection::system().map_err(|e| {
        StraylightError::Unauthorized(format!(
            "Failed to connect to system D-Bus for Polkit auth: {}",
            e
        ))
    })?;

    let subject_details = build_subject_details(creds)?;

    let seq = AUTH_SEQ.fetch_add(1, Ordering::Relaxed);
    let cancellation_id = format!("straylight-{}-{}", creds.pid, seq);
    let flags: u32 = 1; // AllowUserInteraction

    let auth_done = Arc::new(AtomicBool::new(false));
    let cancel_handle = client_stream
        .and_then(|s| s.try_clone().ok())
        .map(|watch_stream| {
            let done_flag = Arc::clone(&auth_done);
            let cancel_id = cancellation_id.clone();
            let cancel_conn = conn.clone();
            std::thread::spawn(move || {
                let timeout = Timespec {
                    tv_sec: 0,
                    tv_nsec: 100_000_000, // 100 ms
                };
                while !done_flag.load(Ordering::Acquire) {
                    let mut fds = [PollFd::new(
                        &watch_stream,
                        PollFlags::RDHUP | PollFlags::HUP,
                    )];
                    match poll(&mut fds, Some(&timeout)) {
                        Ok(n)
                            if n > 0
                                && fds[0].revents().intersects(
                                    PollFlags::HUP | PollFlags::RDHUP | PollFlags::ERR,
                                ) =>
                        {
                            let _ = cancel_conn.call_method(
                                Some("org.freedesktop.PolicyKit1"),
                                "/org/freedesktop/PolicyKit1/Authority",
                                Some("org.freedesktop.PolicyKit1.Authority"),
                                "CancelCheckAuthorization",
                                &(cancel_id.as_str(),),
                            );
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e == rustix::io::Errno::INTR => continue,
                        Err(_) => break,
                    }
                }
            })
        });

    let reply = conn
        .call_method(
            Some("org.freedesktop.PolicyKit1"),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(
                ("unix-process", subject_details),
                action_id,
                details,
                flags,
                cancellation_id.as_str(),
            ),
        )
        .map_err(|e| {
            StraylightError::Unauthorized(format!("Polkit CheckAuthorization failed: {}", e))
        });

    auth_done.store(true, Ordering::Release);
    if let Some(h) = cancel_handle {
        let _ = h.join();
    }

    let reply = reply?;

    let (is_authorized, _is_challenge, _out_details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize().map_err(|e| {
            StraylightError::Unauthorized(format!("Failed to decode Polkit response: {}", e))
        })?;

    if is_authorized {
        Ok(())
    } else {
        Err(StraylightError::Unauthorized(format!(
            "Polkit denied action '{}' for uid {} (pid {})",
            action_id, creds.uid, creds.pid
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::process::Pid;

    #[test]
    fn test_subject_details_pidfd_uses_i32_uid() {
        let pid = std::process::id();
        let pidfd = pidfd_open(Pid::from_raw(pid as i32).unwrap(), PidfdFlags::empty()).unwrap();
        let creds = PeerCredentials {
            pid,
            uid: 1000,
            gid: 1000,
            start_time: 1,
            pidfd: Some(pidfd),
        };

        let details = build_subject_details(&creds).unwrap();
        assert!(matches!(details.get("pidfd"), Some(Value::Fd(_))));
        assert!(matches!(details.get("uid"), Some(Value::I32(1000))));
    }

    #[test]
    fn test_subject_details_pid_fallback_uses_i32_uid() {
        let pid = std::process::id();
        let start_time = read_proc_start_time(pid).unwrap();
        let creds = PeerCredentials {
            pid,
            uid: 1000,
            gid: 1000,
            start_time,
            pidfd: None,
        };

        let details = build_subject_details(&creds).unwrap();
        assert!(matches!(details.get("pid"), Some(Value::U32(p)) if *p == pid));
        assert!(matches!(details.get("start-time"), Some(Value::U64(st)) if *st == start_time));
        assert!(matches!(details.get("uid"), Some(Value::I32(1000))));
    }

    #[test]
    fn test_subject_details_rejects_uid_overflow() {
        let pid = std::process::id();
        let start_time = read_proc_start_time(pid).unwrap();
        let creds = PeerCredentials {
            pid,
            uid: u32::MAX,
            gid: 1000,
            start_time,
            pidfd: None,
        };

        let err = build_subject_details(&creds).unwrap_err();
        assert!(matches!(err, StraylightError::Unauthorized(_)));
    }
}
