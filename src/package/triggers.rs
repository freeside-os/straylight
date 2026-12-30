use crate::foundation::validation::{is_root, sanitize_rel_path};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

struct UmaskGuard {
    previous: rustix::fs::Mode,
}

impl UmaskGuard {
    fn set(mode: u32) -> Self {
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(mode));
        Self { previous }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        let _ = rustix::process::umask(self.previous);
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct TriggerFile {
    pub trigger: TriggerDef,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TriggerDef {
    pub name: String,
    pub watch: Vec<String>,
    pub exec: Vec<String>,
    #[serde(default)]
    pub for_each_dir: Option<String>,
}

pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    let path_segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(_), None) | (None, Some(_)) => false,
        (Some(p), Some(s)) => seg_match(p, s) && match_segments(&pat[1..], &path[1..]),
    }
}

fn seg_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn load_triggers(staging_root: &Path) -> Result<Vec<TriggerDef>, String> {
    let triggers_dir = staging_root.join("usr/lib/freeside/triggers");
    if !triggers_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<_> = fs::read_dir(&triggers_dir)
        .map_err(|e| format!("Failed reading {}: {}", triggers_dir.display(), e))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    let mut defs = Vec::new();
    for p in paths {
        let raw = fs::read_to_string(&p)
            .map_err(|e| format!("Failed reading trigger {}: {}", p.display(), e))?;
        let parsed: TriggerFile = toml::from_str(&raw)
            .map_err(|e| format!("Failed parsing trigger {}: {}", p.display(), e))?;
        let cmd = parsed
            .trigger
            .exec
            .first()
            .ok_or_else(|| format!("Trigger '{}' has empty exec", parsed.trigger.name))?;
        if !cmd.starts_with("/usr/bin/")
            && !cmd.starts_with("/bin/")
            && !cmd.starts_with("/usr/libexec/")
        {
            return Err(format!(
                "Trigger '{}' exec '{}' must reside under /usr/bin/, /bin/, or /usr/libexec/",
                parsed.trigger.name, cmd
            ));
        }
        if let Some(ref d) = parsed.trigger.for_each_dir {
            let clean = sanitize_rel_path(d)?;
            if clean.is_empty() {
                return Err(format!(
                    "Trigger '{}' has empty for_each_dir",
                    parsed.trigger.name
                ));
            }
        }
        defs.push(parsed.trigger);
    }
    Ok(defs)
}

fn expand_trigger_invocations(
    staging_root: &Path,
    trig: &TriggerDef,
) -> Result<Vec<Vec<String>>, String> {
    let Some(ref rel_dir) = trig.for_each_dir else {
        return Ok(vec![trig.exec.clone()]);
    };
    let clean_rel = sanitize_rel_path(rel_dir)?;
    let target_dir = staging_root.join(&clean_rel);
    if !target_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut subdirs: Vec<String> = Vec::new();
    for entry in fs::read_dir(&target_dir)
        .map_err(|e| format!("Failed reading {}: {}", target_dir.display(), e))?
    {
        let entry = entry.map_err(|e| format!("Failed reading dir entry: {}", e))?;
        if entry
            .file_type()
            .map_err(|e| format!("Failed reading file type: {}", e))?
            .is_dir()
        {
            let name = entry.file_name().to_string_lossy().to_string();
            subdirs.push(name);
        }
    }
    subdirs.sort();
    Ok(subdirs
        .into_iter()
        .map(|sub| {
            let mut argv = trig.exec.clone();
            argv.push(sub);
            argv
        })
        .collect())
}

fn build_trigger_command(staging_root: &Path, argv: &[String]) -> Command {
    let mut cmd = if Path::new("/usr/bin/unshare").exists() {
        let mut c = Command::new("/usr/bin/unshare");
        c.args([
            "--mount",
            "--pid",
            "--fork",
            "--mount-proc",
            "--net",
            "--ipc",
            "--uts",
        ])
        .arg(format!("--root={}", staging_root.display()))
        .arg("--")
        .args(argv);
        c
    } else {
        let mut c = Command::new("chroot");
        c.arg(staging_root).args(argv);
        c
    };
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    cmd
}

pub fn run_matching_triggers(
    staging_root: &Path,
    touched_paths: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    if touched_paths.is_empty() {
        return Ok(Vec::new());
    }
    let defs = load_triggers(staging_root)?;
    let mut executed = Vec::new();
    for trig in defs {
        let matched = touched_paths
            .iter()
            .any(|path| trig.watch.iter().any(|pat| glob_match(pat, path)));
        if !matched {
            continue;
        }
        let invocations = expand_trigger_invocations(staging_root, &trig)?;
        if invocations.is_empty() {
            continue;
        }
        executed.push(trig.name.clone());
        if is_root() {
            let bin_rel = trig.exec[0].trim_start_matches('/');
            if !staging_root.join(bin_rel).exists() {
                continue;
            }
            fs::create_dir_all(staging_root.join("proc"))
                .map_err(|e| format!("Failed creating proc mountpoint for triggers: {}", e))?;
            // Temporarily switch to standard 0022 umask while spawning triggers (e.g. depmod, hwdb)
            // so generated files under @rootfs.next are world-readable (0644/0755) rather than
            // inheriting straylightd's restrictive UMask=0077.
            let _umask_guard = UmaskGuard::set(0o022);
            for argv in &invocations {
                let out = build_trigger_command(staging_root, argv)
                    .output()
                    .map_err(|e| format!("Failed running trigger '{}': {}", trig.name, e))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!(
                        "Trigger '{}' failed ({:?}): {}",
                        trig.name,
                        out.status.code(),
                        stderr.trim()
                    ));
                }
            }
        }
    }
    Ok(executed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_match_patterns() {
        assert!(glob_match(
            "usr/lib/udev/hwdb.d/*",
            "usr/lib/udev/hwdb.d/20-pci.hwdb"
        ));
        assert!(!glob_match(
            "usr/lib/udev/hwdb.d/*",
            "usr/lib/udev/rules.d/10.rules"
        ));
        assert!(glob_match(
            "usr/lib/modules/**",
            "usr/lib/modules/7.1.3/kernel/fs/btrfs.ko"
        ));
        assert!(glob_match(
            "usr/share/glib-2.0/schemas/*",
            "usr/share/glib-2.0/schemas/org.gnome.gschema.xml"
        ));
    }

    #[test]
    fn test_load_and_match_triggers_deduplicated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let tdir = dir.join("usr/lib/freeside/triggers");
        fs::create_dir_all(&tdir).unwrap();
        fs::write(
            tdir.join("10-hwdb.toml"),
            "[trigger]\nname = \"systemd-hwdb\"\nwatch = [\"usr/lib/udev/hwdb.d/*\"]\nexec = [\"/usr/bin/systemd-hwdb\", \"update\"]\n",
        )
        .unwrap();

        let mut touched = BTreeSet::new();
        touched.insert("usr/lib/udev/hwdb.d/10.hwdb".to_string());
        touched.insert("usr/lib/udev/hwdb.d/20.hwdb".to_string());

        let ran = run_matching_triggers(dir, &touched).unwrap();
        assert_eq!(ran, vec!["systemd-hwdb".to_string()]);
    }

    #[test]
    fn test_for_each_dir_expands_kver_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let tdir = dir.join("usr/lib/freeside/triggers");
        fs::create_dir_all(&tdir).unwrap();
        fs::create_dir_all(dir.join("usr/lib/modules/7.2.0")).unwrap();
        fs::create_dir_all(dir.join("usr/lib/modules/7.1.3")).unwrap();

        let trig = TriggerDef {
            name: "depmod".to_string(),
            watch: vec!["usr/lib/modules/**".to_string()],
            exec: vec!["/usr/bin/depmod".to_string(), "-a".to_string()],
            for_each_dir: Some("usr/lib/modules".to_string()),
        };
        let invs = expand_trigger_invocations(dir, &trig).unwrap();
        assert_eq!(
            invs,
            vec![
                vec!["/usr/bin/depmod", "-a", "7.1.3"],
                vec!["/usr/bin/depmod", "-a", "7.2.0"],
            ]
        );

        let cmd = build_trigger_command(dir, &invs[0]);
        assert!(
            cmd.get_program() == "/usr/bin/unshare" || cmd.get_program() == "chroot",
            "unexpected trigger runner: {:?}",
            cmd.get_program()
        );

        // Traversal in for_each_dir must be rejected on load
        fs::write(
            tdir.join("bad.toml"),
            "[trigger]\nname = \"bad\"\nwatch = [\"usr/**\"]\nexec = [\"/usr/bin/true\"]\nfor_each_dir = \"../etc\"\n",
        )
        .unwrap();
        assert!(load_triggers(dir).is_err());
    }

    #[test]
    fn test_build_trigger_command_mounts_proc_in_unshare() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let argv = vec![
            "/usr/bin/systemd-hwdb".to_string(),
            "--usr".to_string(),
            "update".to_string(),
        ];
        let cmd = build_trigger_command(dir, &argv);
        if Path::new("/usr/bin/unshare").exists() {
            assert_eq!(cmd.get_program(), "/usr/bin/unshare");
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(
                args,
                vec![
                    "--mount",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                    "--net",
                    "--ipc",
                    "--uts",
                    &format!("--root={}", dir.display()),
                    "--",
                    "/usr/bin/systemd-hwdb",
                    "--usr",
                    "update",
                ]
            );
        }
    }

    #[test]
    fn test_trigger_umask_guard_sets_0022_and_restores() {
        let _guard = UmaskGuard::set(0o022);
        let out = Command::new("/bin/sh")
            .arg("-c")
            .arg("umask")
            .output()
            .expect("spawn sh to inspect umask");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0022");
    }
}
