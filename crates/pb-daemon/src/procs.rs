//! Child process groups and leftover helper processes (audit 2026-12, PERF-1).
//!
//! `ollama serve` starts its model runner (`llama-server`) as a child process. Killing only `ollama`
//! (SIGKILL through `tokio::process::Child::start_kill`) left the runner behind, re-parented to launchd,
//! with the model still loaded in unified memory: on a 16 GB Mac six such runners held ~10 GB and the
//! system swapped and froze. Two fixes:
//!
//! - the server is started in its **own process group** and stopped with `killpg` (SIGTERM, then
//!   SIGKILL), so the runner goes with it — also when the daemon drops the handle on an error path;
//! - [`reap_orphans`] stops processes whose executable lives in a folder of ours and whose parent is
//!   launchd (leftovers of an older version, or of a crashed daemon). It runs at daemon start and
//!   whenever the model server starts or stops.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Sends `sig` to the process group `pgid` (no-op for pid 0 / 1 / negative).
pub fn signal_group(pgid: u32, sig: i32) {
    let Ok(p) = i32::try_from(pgid) else { return };
    if p > 1 {
        // SAFETY: killpg(2) on a group we created (the child was spawned with process_group(0)).
        unsafe {
            libc::killpg(p, sig);
        }
    }
}

/// Executable path of a pid (macOS `proc_pidpath`, Linux `/proc/<pid>/exe`).
pub fn pid_executable(pid: i32) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 4096];
        // SAFETY: buffer of PROC_PIDPATHINFO_MAXSIZE bytes, its length passed.
        let n = unsafe {
            libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32)
        };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
}

/// `ps -axo pid=,ppid=` → (pid, ppid).
pub fn parse_ps(out: &str) -> Vec<(i32, i32)> {
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let pid = it.next()?.parse().ok()?;
            let ppid = it.next()?.parse().ok()?;
            Some((pid, ppid))
        })
        .collect()
}

/// Whether `exe` lies under one of `dirs` (each given as is and canonicalised: `current` is a link).
pub fn under(exe: &Path, dirs: &[PathBuf]) -> bool {
    dirs.iter().any(|d| exe.starts_with(d))
}

fn roots(dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![dir.to_path_buf()];
    if let Ok(c) = dir.canonicalize() {
        if c != dir {
            v.push(c);
        }
    }
    v
}

/// Orphans (parent = launchd / init) whose executable is under `dir`.
pub fn find_orphans(dir: &Path) -> Vec<i32> {
    let Ok(out) = std::process::Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid="])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    let dirs = roots(dir);
    // SAFETY: getpid has no preconditions.
    let me = unsafe { libc::getpid() };
    parse_ps(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .filter(|&(pid, ppid)| ppid == 1 && pid > 1 && pid != me)
        .filter(|&(pid, _)| pid_executable(pid).is_some_and(|e| under(&e, &dirs)))
        .map(|(pid, _)| pid)
        .collect()
}

/// Stops the orphans found under `dir` (SIGTERM, 3 s, then SIGKILL). Returns how many were found.
/// The executable is checked again just before each signal, so a recycled pid is never hit.
pub fn reap_orphans(dir: &Path) -> usize {
    let found = find_orphans(dir);
    if found.is_empty() {
        return 0;
    }
    let dirs = roots(dir);
    let ours = |pid: i32| pid_executable(pid).is_some_and(|e| under(&e, &dirs));
    for &pid in &found {
        if ours(pid) {
            // SAFETY: kill(2) on a pid whose executable we just checked is ours.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && found.iter().any(|&p| ours(p)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    for &pid in &found {
        if ours(pid) {
            // SAFETY: as above.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    tracing::warn!(count = found.len(), dir = %dir.display(), "leftover helper processes stopped");
    found.len()
}

/// Memory pressure as macOS reports it (`kern.memorystatus_vm_pressure_level`: 1 normal, 2 warning,
/// 4 critical). `None` elsewhere or when unreadable.
pub fn memory_pressure_level() -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>();
        let name = c"kern.memorystatus_vm_pressure_level";
        // SAFETY: valid NUL-terminated name, output buffer and its length.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                &mut v as *mut _ as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        (rc == 0).then_some(v)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// The local model (several GB) must not be loaded while macOS already reports memory pressure.
pub fn memory_allows_model(level: Option<i32>) -> bool {
    !matches!(level, Some(l) if l >= 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_parsing() {
        assert_eq!(
            parse_ps("    1     0\n 5847     1\n  769     1\njunk\n 12 x\n"),
            vec![(1, 0), (5847, 1), (769, 1)]
        );
    }

    #[test]
    fn under_dirs() {
        let d = vec![PathBuf::from(
            "/Library/Application Support/Parabellum/components/ollama",
        )];
        assert!(under(
            Path::new(
                "/Library/Application Support/Parabellum/components/ollama/current/llama-server"
            ),
            &d
        ));
        // The user's own Ollama.app is never touched.
        assert!(!under(
            Path::new("/Applications/Ollama.app/Contents/Resources/ollama"),
            &d
        ));
        assert!(!under(
            Path::new("/Library/Application Support/Parabellum/components/ollama-models/x"),
            &d
        ));
    }

    #[test]
    fn pressure_gate() {
        assert!(memory_allows_model(None));
        assert!(memory_allows_model(Some(1)));
        assert!(!memory_allows_model(Some(2)));
        assert!(!memory_allows_model(Some(4)));
    }

    #[cfg(unix)]
    #[test]
    fn group_kill_takes_grandchildren() {
        use std::os::unix::process::CommandExt;
        // sh starts a grandchild sleep, prints its pid; killing the group must take both.
        let mut c = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(c.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let grandchild: i32 = line.trim().parse().unwrap();
        signal_group(c.id(), libc::SIGKILL);
        let _ = c.wait();
        let deadline = Instant::now() + Duration::from_secs(3);
        // SAFETY: kill(pid, 0) only probes.
        while Instant::now() < deadline && unsafe { libc::kill(grandchild, 0) } == 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
        // Reaped by init or still a zombie: either way kill(…, 0) no longer finds a live process
        // owned by the group; check /proc where available.
        let alive = std::fs::read_to_string(format!("/proc/{grandchild}/stat"))
            .map(|s| !s.contains(") Z "))
            .unwrap_or(false);
        assert!(!alive, "grandchild survived the group kill");
    }
}
