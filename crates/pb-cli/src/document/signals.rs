//! Ctrl-C and friends during a conversion: the supervisor must stay alive long enough to kill the worker
//! and remove the unfinished copy.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by the first signal received since [`Interrupts::catch`].
pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);

const CAUGHT: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Only an atomic store: safe in a signal handler.
extern "C" fn note(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Handlers in place while this value lives; the previous ones come back on drop. One at a time.
pub struct Interrupts {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl Interrupts {
    pub fn catch() -> io::Result<Self> {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let mut s = Self {
            previous: Vec::new(),
        };
        for signal in CAUGHT {
            s.set(signal, note as extern "C" fn(libc::c_int) as usize)?;
        }
        // Inherited as ignored, SIGCHLD would let the system reap the worker behind our back.
        s.set(libc::SIGCHLD, libc::SIG_DFL)?;
        Ok(s)
    }

    fn set(&mut self, signal: libc::c_int, handler: usize) -> io::Result<()> {
        // SAFETY: sigaction is a plain C struct, all-zero is valid.
        let (mut new, mut old): (libc::sigaction, libc::sigaction) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        new.sa_sigaction = handler;
        new.sa_flags = libc::SA_RESTART;
        // SAFETY: valid structs; the handler is SIG_DFL or `note`, which is async-signal-safe.
        unsafe {
            libc::sigemptyset(&mut new.sa_mask);
            if libc::sigaction(signal, std::ptr::null(), &mut old) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Ignored on purpose by whoever started us (nohup): keep it so.
            if signal != libc::SIGCHLD && old.sa_sigaction == libc::SIG_IGN {
                return Ok(());
            }
            if libc::sigaction(signal, &new, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        self.previous.push((signal, old));
        Ok(())
    }
}

impl Drop for Interrupts {
    fn drop(&mut self) {
        for (signal, old) in &self.previous {
            // SAFETY: `old` was filled by sigaction for this signal.
            unsafe { libc::sigaction(*signal, old, std::ptr::null_mut()) };
        }
    }
}

/// Default action for every signal and nothing blocked, whatever this program inherited. Only
/// async-signal-safe calls: used between fork and exec.
pub(super) fn reset_for_worker() {
    // SAFETY: plain syscalls on a local, initialised set; SIGKILL and SIGSTOP just return an error.
    unsafe {
        for signal in 1..32 {
            libc::signal(signal, libc::SIG_DFL);
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}
