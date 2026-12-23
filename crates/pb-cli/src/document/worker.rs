//! Hostile side: reads the document on stdin and writes pixels on stdout. Assume that the document
//! controls everything this process does after [`isolation::enter`].

use super::{isolation, WorkerError, MAGIC, TAG_ERROR};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::os::fd::FromRawFd;
use std::process::ExitCode;

/// Entry point of the worker process.
pub fn main() -> ExitCode {
    // SAFETY: descriptor 1 is only used through this value, until the process ends.
    let stdout = unsafe { File::from_raw_fd(1) };
    let mut out = BufWriter::with_capacity(256 * 1024, stdout);
    let sent = out
        .write_all(&MAGIC)
        .and_then(|()| match convert(&mut out) {
            Ok(()) => Ok(()),
            Err(Failure::Told(e)) => out.write_all(&[TAG_ERROR, e as u8]),
            Err(Failure::Pipe(e)) => Err(e),
        });
    match sent.and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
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

fn convert(out: &mut impl Write) -> Result<(), Failure> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return Err(WorkerError::AsRoot.into());
    }
    if cfg!(not(target_os = "macos")) {
        return Err(WorkerError::Unavailable.into());
    }
    // Never a fallback without the sandbox.
    isolation::enter().map_err(|_| WorkerError::Isolation)?;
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
