//! Hostile side: reads the document on stdin and writes pixels on stdout. Assume that the document
//! controls everything this process does after [`isolation::enter`].

use super::supervisor::memory;
use super::{isolation, WorkerError, MAGIC, MAX_MEMORY, TAG_ERROR, TAG_ISOLATED, WALL_TIME};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::fd::FromRawFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Above the supervisor's limit, which reports it better; this one holds when the supervisor is suspended.
const OWN_MEMORY: u64 = MAX_MEMORY + MAX_MEMORY / 4;
/// Interval between two looks at the parent.
const WATCH_POLL: Duration = Duration::from_millis(200);
/// Failed memory readings in a row before giving up: no conversion without a memory limit.
const MAX_UNREAD: u32 = 5;

/// Entry point of the worker process.
pub fn main() -> ExitCode {
    // SAFETY: getppid has no preconditions.
    let supervisor = unsafe { libc::getppid() };
    // SAFETY: descriptor 1 is only used through this value, until the process ends.
    let stdout = unsafe { File::from_raw_fd(1) };
    let mut out = BufWriter::with_capacity(256 * 1024, stdout);
    let sent = out
        .write_all(&MAGIC)
        .and_then(|()| match convert(supervisor, &mut out) {
            Ok(()) => Ok(()),
            Err(Failure::Told(e)) => out.write_all(&[TAG_ERROR, e as u8]),
            Err(Failure::Pipe(e)) => Err(e),
        });
    match sent.and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Ends this process soon after `supervisor` dies, after `limit`, above [`OWN_MEMORY`] or when its
/// memory can't be read: normally the supervisor kills the worker, but nothing else would if it is
/// killed or suspended itself. Returns once the thread runs.
pub fn watch_supervisor(supervisor: libc::pid_t, limit: Duration) -> io::Result<()> {
    // Already dead: adopted by launchd.
    if supervisor <= 1 {
        return Err(io::ErrorKind::NotFound.into());
    }
    let start = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("supervisor-watch".into())
        .spawn(move || {
            let _ = tx.send(());
            let mut unread = 0;
            // SAFETY: getppid has no preconditions.
            while unsafe { libc::getppid() } == supervisor && start.elapsed() < limit {
                match memory(std::process::id()) {
                    Some(m) if m > OWN_MEMORY => break,
                    Some(_) => unread = 0,
                    None => unread += 1,
                }
                if unread >= MAX_UNREAD {
                    break;
                }
                std::thread::sleep(WATCH_POLL);
            }
            // SAFETY: _exit has no preconditions; nothing needs cleaning up.
            unsafe { libc::_exit(1) }
        })?;
    rx.recv().map_err(io::Error::other)
}

/// End of the conversion before the last page.
enum Failure {
    Told(WorkerError),
    /// The supervisor is gone.
    Pipe(io::Error),
}

impl From<WorkerError> for Failure {
    fn from(e: WorkerError) -> Self {
        Self::Told(e)
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Pipe(e)
    }
}

fn convert(supervisor: libc::pid_t, out: &mut impl Write) -> Result<(), Failure> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err(WorkerError::AsRoot.into());
    }
    if cfg!(not(target_os = "macos")) {
        return Err(WorkerError::Unavailable.into());
    }
    watch_supervisor(supervisor, WALL_TIME + Duration::from_secs(10))
        .map_err(|_| WorkerError::Isolation)?;
    // Never a fallback without the sandbox.
    isolation::enter().map_err(|_| WorkerError::Isolation)?;
    // Sent before the first byte of the document is read: the supervisor then stops believing any error
    // that says it was not.
    out.write_all(&[TAG_ISOLATED])?;
    out.flush()?;
    render(out)
}

#[cfg(target_os = "macos")]
fn render(out: &mut impl Write) -> Result<(), Failure> {
    super::render_macos::render(&read_document()?, out)?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn render(_: &mut impl Write) -> Result<(), Failure> {
    Err(WorkerError::Unavailable.into())
}

#[cfg(target_os = "macos")]
fn read_document() -> Result<Vec<u8>, WorkerError> {
    use std::io::Read;
    let mut data = Vec::new();
    io::stdin()
        .lock()
        .take(super::MAX_SOURCE + 1)
        .read_to_end(&mut data)
        .map_err(|_| WorkerError::Invalid)?;
    if data.len() as u64 > super::MAX_SOURCE {
        return Err(WorkerError::TooLarge);
    }
    Ok(data)
}

#[cfg(target_os = "macos")]
impl From<super::render_macos::RenderError> for Failure {
    fn from(e: super::render_macos::RenderError) -> Self {
        use super::render_macos::RenderError;
        match e {
            RenderError::Protected => Self::Told(WorkerError::Protected),
            RenderError::Invalid => Self::Told(WorkerError::Invalid),
            RenderError::Pipe(e) => Self::Pipe(e),
        }
    }
}
