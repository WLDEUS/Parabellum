//! Trusted side of a conversion: opens the source, starts the worker, checks every byte it sends,
//! writes the copy. It never looks at the document beyond finding `%PDF-`, and no text from the worker
//! reaches the user.

use super::command::printable;
use super::pdfout::{PageError, PdfWriter};
use super::*;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Interval between two checks of the worker's duration and memory.
const POLL: Duration = Duration::from_millis(100);
/// Time left to a worker that has closed its output to end by itself.
const EXIT_GRACE: Duration = Duration::from_secs(5);
/// Where `%PDF-` must appear, as in other PDF readers.
const HEADER_WINDOW: u64 = 1024;
/// Names tried for the copy.
const MAX_NAMES: u32 = 100;
const MAX_NAME_BYTES: usize = 255;

/// Result of a conversion (`--json` payload).
#[derive(Debug, Serialize)]
pub struct Converted {
    pub source: String,
    pub output: String,
    pub pages: u32,
    /// Pages the document announces.
    pub pages_total: u32,
    pub truncated: bool,
    pub annotations_skipped: bool,
    pub size_bytes: u64,
}

/// Limits enforced from outside the worker.
#[derive(Debug, Clone)]
pub struct Limits {
    pub wall_time: Duration,
    pub memory: u64,
    pub max_pages: u32,
    pub max_output: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            wall_time: WALL_TIME,
            memory: MAX_MEMORY,
            max_pages: MAX_PAGES,
            max_output: MAX_OUTPUT,
        }
    }
}

/// This same program as the worker.
pub fn worker_command() -> Result<Command, DocumentError> {
    let exe = std::env::current_exe().map_err(|_| DocumentError::Isolation)?;
    let mut c = Command::new(exe);
    c.arg(WORKER_ARG);
    Ok(c)
}

/// Converts `source` with `worker` (see [`worker_command`]). On error no file is left behind.
pub fn convert(
    source: &Path,
    output_dir: Option<&Path>,
    worker: Command,
    limits: &Limits,
) -> Result<Converted, DocumentError> {
    let (path, file) = open_source(source)?;
    let dir = match output_dir {
        Some(d) => d.canonicalize().map_err(|_| DocumentError::Output)?,
        None => path.parent().ok_or(DocumentError::Output)?.to_path_buf(),
    };
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let (copy, out) = OutputFile::create(&dir, &stem)?;
    let mut pdf = PdfWriter::new(out, limits.max_output).map_err(|_| DocumentError::Output)?;

    let (worker, pipe) = Worker::start(worker, file, limits)?;
    let mut stream = BufReader::with_capacity(64 * 1024, pipe);
    let received = match receive(&mut stream, &mut pdf, limits.max_pages) {
        Ok(r) if r.output_full => {
            worker.kill();
            Ok(r)
        }
        Ok(r) => worker.check_exit().map(|()| r),
        // The exit status tells a crash from a worker that simply stopped talking.
        Err(Fail::Eof) => Err(worker.check_exit().err().unwrap_or(DocumentError::Protocol)),
        Err(Fail::Stopped) => Err(worker.stop_reason().unwrap_or(DocumentError::Protocol)),
        Err(Fail::Told(e)) => Err(e.into()),
        Err(Fail::Protocol) => Err(DocumentError::Protocol),
        Err(Fail::Output) => Err(DocumentError::Output),
    };
    drop(worker);
    let r = received?;
    if pdf.pages() == 0 {
        return Err(DocumentError::Output);
    }
    let pages = pdf.pages() as u32;
    let size_bytes = pdf.finish().map_err(|_| DocumentError::Output)?;
    Ok(Converted {
        source: path.to_string_lossy().into_owned(),
        output: copy.keep().to_string_lossy().into_owned(),
        pages,
        pages_total: r.total,
        truncated: r.total > pages,
        annotations_skipped: r.annotations,
        size_bytes,
    })
}

/// Canonical path and read-only descriptor of the source, rewound to its start.
fn open_source(source: &Path) -> Result<(PathBuf, File), DocumentError> {
    // The user may give a symbolic link; the file it leads to is opened without following any more.
    let path = source.canonicalize().map_err(|_| DocumentError::NotFound)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(&path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP | libc::ENXIO | libc::EOPNOTSUPP) => DocumentError::NotRegular,
            _ => DocumentError::NotFound,
        })?;
    let meta = file.metadata().map_err(|_| DocumentError::NotFound)?;
    if !meta.is_file() {
        return Err(DocumentError::NotRegular);
    }
    if meta.len() > MAX_SOURCE {
        return Err(DocumentError::TooLarge);
    }
    let mut head = Vec::new();
    (&mut file)
        .take(HEADER_WINDOW)
        .read_to_end(&mut head)
        .map_err(|_| DocumentError::NotFound)?;
    if !head.windows(5).any(|w| w == b"%PDF-") {
        return Err(if looks_like_word(&path, &head) {
            DocumentError::Word
        } else {
            DocumentError::Unsupported
        });
    }
    file.rewind().map_err(|_| DocumentError::NotFound)?;
    Ok((path, file))
}

/// Only chooses the error message.
fn looks_like_word(path: &Path, head: &[u8]) -> bool {
    const MAGIC: [&[u8]; 3] = [
        b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
        b"PK\x03\x04",
        b"{\\rtf",
    ];
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    matches!(
        extension.as_deref(),
        Some("doc" | "docx" | "docm" | "dot" | "dotx" | "dotm" | "rtf")
    ) || MAGIC.iter().any(|m| head.starts_with(m))
}

/// The copy being written, removed unless [`OutputFile::keep`] is called.
struct OutputFile {
    path: PathBuf,
    kept: bool,
}

impl OutputFile {
    /// Creates `<stem> (copie sûre).pdf` or the next free name; never opens an existing file or link.
    fn create(dir: &Path, stem: &str) -> Result<(Self, File), DocumentError> {
        for n in 1..=MAX_NAMES {
            let path = dir.join(output_name(stem, n));
            let r = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path);
            match r {
                Ok(f) => return Ok((Self { path, kept: false }, f)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
        Err(DocumentError::Output)
    }

    fn keep(mut self) -> PathBuf {
        self.kept = true;
        std::mem::take(&mut self.path)
    }
}

impl Drop for OutputFile {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn output_name(stem: &str, n: u32) -> String {
    let suffix = match n {
        1 => " (copie sûre).pdf".to_string(),
        n => format!(" (copie sûre {n}).pdf"),
    };
    let mut stem = printable(stem);
    let mut end = stem.len().min(MAX_NAME_BYTES - suffix.len());
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    stem.truncate(end);
    stem + &suffix
}

/// Why the watchdog killed the worker.
const RUNNING: u8 = 0;
const TOO_LONG: u8 = 1;
const TOO_BIG: u8 = 2;

/// The worker process. Killed and reaped on every path (drop).
struct Worker {
    /// Signals are only sent under this lock, and [`Child`] sends none once it has reaped the process:
    /// a reused pid can never be hit.
    child: Arc<Mutex<Child>>,
    stopped: Arc<AtomicU8>,
    /// Dropped to end the watchdog.
    watched: Option<Sender<()>>,
    watchdog: Option<JoinHandle<()>>,
}

fn lock(child: &Mutex<Child>) -> MutexGuard<'_, Child> {
    child.lock().unwrap_or_else(PoisonError::into_inner)
}

fn kill(child: &mut Child) {
    // Already reaped: neither the pid nor the group is ours any more.
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    // SAFETY: plain syscall. The child leads its own group and is not reaped, so the group id is its.
    unsafe {
        libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = child.kill();
}

impl Worker {
    fn start(
        mut command: Command,
        source: File,
        limits: &Limits,
    ) -> Result<(Self, WorkerPipe), DocumentError> {
        command
            .env_clear()
            .current_dir("/")
            .stdin(source)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(|| {
                // Descriptors this program itself inherited must not reach the worker.
                for fd in 3..4096 {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        let deadline = Instant::now() + limits.wall_time;
        let mut child = command.spawn().map_err(|_| DocumentError::Isolation)?;
        let stdout = child.stdout.take();
        let (tx, rx) = channel::<()>();
        let mut worker = Self {
            child: Arc::new(Mutex::new(child)),
            stopped: Arc::new(AtomicU8::new(RUNNING)),
            watched: Some(tx),
            watchdog: None,
        };
        let (child, stopped) = (worker.child.clone(), worker.stopped.clone());
        let max_memory = limits.memory;
        let watch = move || {
            while rx.recv_timeout(POLL.min(deadline.saturating_duration_since(Instant::now())))
                == Err(RecvTimeoutError::Timeout)
            {
                let mut child = lock(&child);
                let why = if Instant::now() >= deadline {
                    TOO_LONG
                } else if matches!(child.try_wait(), Ok(None))
                    && memory(child.id()).is_some_and(|m| m > max_memory)
                {
                    TOO_BIG
                } else {
                    continue;
                };
                stopped.store(why, Ordering::SeqCst);
                kill(&mut child);
                return;
            }
        };
        worker.watchdog = Some(
            std::thread::Builder::new()
                .name("document-watchdog".into())
                .spawn(watch)
                .map_err(|_| DocumentError::Isolation)?,
        );
        let pipe = WorkerPipe {
            stdout: stdout.ok_or(DocumentError::Isolation)?,
            stopped: worker.stopped.clone(),
        };
        Ok((worker, pipe))
    }

    fn stop_reason(&self) -> Option<DocumentError> {
        match self.stopped.load(Ordering::SeqCst) {
            TOO_LONG => Some(DocumentError::Timeout),
            TOO_BIG => Some(DocumentError::Memory),
            _ => None,
        }
    }

    fn kill(&self) {
        kill(&mut lock(&self.child));
    }

    /// Reaps the worker if it ends within `limit`.
    fn wait(&self, limit: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + limit;
        loop {
            // The lock is released between two looks, for the watchdog.
            if let Ok(Some(s)) = lock(&self.child).try_wait() {
                return Some(s);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The worker has closed its output: it must end by itself, with success.
    fn check_exit(&self) -> Result<(), DocumentError> {
        let status = self.wait(EXIT_GRACE);
        if status.is_some_and(|s| s.success()) {
            return Ok(());
        }
        Err(self.stop_reason().unwrap_or(match status {
            // Its own CPU limit.
            Some(s) if s.signal() == Some(libc::SIGXCPU) => DocumentError::Timeout,
            Some(_) => DocumentError::Crashed,
            None => DocumentError::Timeout,
        }))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.kill();
        self.watched = None;
        if let Some(t) = self.watchdog.take() {
            let _ = t.join();
        }
        // Bounded: a process stuck in the kernel must not hold the user.
        let _ = self.wait(EXIT_GRACE);
    }
}

/// Memory used by process `pid`, in bytes.
#[cfg(target_os = "macos")]
fn memory(pid: u32) -> Option<u64> {
    // SAFETY: rusage_info_v2 is a plain C struct of integers and arrays, all-zero is valid.
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_INFO_V2 fills a `rusage_info_v2`; the C API takes it as `rusage_info_t *`.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V2,
            &mut info as *mut libc::rusage_info_v2 as *mut libc::rusage_info_t,
        )
    };
    (rc == 0).then_some(info.ri_phys_footprint)
}

/// Memory used by process `pid`, in bytes.
#[cfg(not(target_os = "macos"))]
fn memory(pid: u32) -> Option<u64> {
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    Some(pages * u64::try_from(page).ok()?)
}

/// Output of the worker. Reading fails once the watchdog has fired, even if something else keeps the
/// pipe open.
struct WorkerPipe {
    stdout: ChildStdout,
    stopped: Arc<AtomicU8>,
}

impl Read for WorkerPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stopped.load(Ordering::SeqCst) != RUNNING {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut p = libc::pollfd {
                fd: self.stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            match unsafe { libc::poll(&mut p, 1, POLL.as_millis() as libc::c_int) } {
                0 => {}
                n if n < 0 => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                _ => return self.stdout.read(buf),
            }
        }
    }
}

/// What ended the reading of the worker's stream.
#[derive(Debug, PartialEq)]
enum Fail {
    /// End of the stream before the end of the protocol.
    Eof,
    /// Reading was given up (watchdog).
    Stopped,
    /// The worker reported an error.
    Told(WorkerError),
    /// The worker broke the protocol.
    Protocol,
    /// The copy could not be written.
    Output,
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Eof,
            _ => Self::Stopped,
        }
    }
}

#[derive(Debug)]
struct Received {
    total: u32,
    annotations: bool,
    /// The copy reached its size limit: the rest of the stream was not read.
    output_full: bool,
}

fn byte(r: &mut impl Read) -> Result<u8, Fail> {
    let mut b = [0u8];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn number(r: &mut impl Read) -> Result<u32, Fail> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn told(r: &mut impl Read) -> Fail {
    match byte(r) {
        Ok(b) => WorkerError::from_byte(b).map_or(Fail::Protocol, Fail::Told),
        Err(e) => e,
    }
}

/// Copies the pages of the stream `r` to `pdf`. Every size is checked before anything is read or
/// allocated from it.
fn receive(r: &mut impl Read, pdf: &mut PdfWriter, max_pages: u32) -> Result<Received, Fail> {
    let mut magic = [0u8; MAGIC.len()];
    r.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(Fail::Protocol);
    }
    let total = match byte(r)? {
        TAG_HEADER => number(r)?,
        TAG_ERROR => return Err(told(r)),
        _ => return Err(Fail::Protocol),
    };
    if !(1..=MAX_TOTAL_PAGES).contains(&total) {
        return Err(Fail::Protocol);
    }
    let expected = total.min(max_pages);
    let mut received = Received {
        total,
        annotations: false,
        output_full: false,
    };
    let mut pages = 0;
    loop {
        match byte(r)? {
            TAG_PAGE if pages < expected => {}
            TAG_END if pages == expected => break,
            TAG_ERROR => return Err(told(r)),
            _ => return Err(Fail::Protocol),
        }
        let flags = byte(r)?;
        let (width, height) = (number(r)?, number(r)?);
        if flags & !FLAG_ANNOTATIONS != 0
            || !(1..=MAX_SIDE).contains(&width)
            || !(1..=MAX_SIDE).contains(&height)
            || width * height > MAX_PIXELS
        {
            return Err(Fail::Protocol);
        }
        match pdf.add_page(width, height, |row| r.read_exact(row)) {
            Ok(()) => {}
            Err(PageError::Full) => {
                received.output_full = true;
                return Ok(received);
            }
            Err(PageError::Source(e)) => return Err(e.into()),
            Err(PageError::Io(_)) => return Err(Fail::Output),
        }
        received.annotations |= flags & FLAG_ANNOTATIONS != 0;
        pages += 1;
    }
    match byte(r) {
        Err(Fail::Eof) => Ok(received),
        Err(e) => Err(e),
        Ok(_) => Err(Fail::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testpdf;
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    /// Folder with `rapport.pdf` and an empty `out` folder.
    fn setup() -> (TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let source = d.path().join("rapport.pdf");
        std::fs::write(&source, "%PDF-1.4\n").unwrap();
        let out = d.path().join("out");
        std::fs::create_dir(&out).unwrap();
        (d, source, out)
    }

    fn sh(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script]);
        c
    }

    /// Fake worker: sends the content of `stream`, then runs `then`.
    fn sending(dir: &Path, stream: &[u8], then: &str) -> Command {
        let f = dir.join("stream");
        std::fs::write(&f, stream).unwrap();
        let mut c = sh(&format!("/bin/cat \"$0\"; {then}"));
        c.arg(f);
        c
    }

    fn header(total: u32) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        v.push(TAG_HEADER);
        v.extend(total.to_le_bytes());
        v
    }

    fn page(flags: u8, w: u32, h: u32, pixels: &[u8]) -> Vec<u8> {
        let mut v = vec![TAG_PAGE, flags];
        v.extend(w.to_le_bytes());
        v.extend(h.to_le_bytes());
        v.extend(pixels);
        v
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    fn run(
        stream: &[u8],
        then: &str,
        limits: &Limits,
    ) -> (Result<Converted, DocumentError>, TempDir) {
        let (d, source, out) = setup();
        let r = convert(&source, Some(&out), sending(d.path(), stream, then), limits);
        assert_eq!(names(&out).len(), usize::from(r.is_ok()), "{r:?}");
        (r, d)
    }

    #[test]
    fn hostile_worker_leaves_no_output() {
        let px = [7u8; 12];
        let good = page(0, 2, 2, &px);
        let end = vec![TAG_END];
        let cat = |parts: &[&[u8]]| parts.concat();
        let cases: Vec<(&str, Vec<u8>, &str, DocumentError)> = vec![
            ("nothing", vec![], "", DocumentError::Protocol),
            (
                "wrong magic",
                b"PBDOC2\0\0H".to_vec(),
                "",
                DocumentError::Protocol,
            ),
            (
                "text",
                b"%PDF-1.4 hello world".to_vec(),
                "",
                DocumentError::Protocol,
            ),
            (
                "no page announced",
                cat(&[&header(0), &end]),
                "",
                DocumentError::Protocol,
            ),
            (
                "too many pages announced",
                cat(&[&header(MAX_TOTAL_PAGES + 1), &good]),
                "",
                DocumentError::Protocol,
            ),
            (
                "too wide",
                cat(&[&header(1), &page(0, MAX_SIDE + 1, 1, &px)]),
                "",
                DocumentError::Protocol,
            ),
            (
                "too high",
                cat(&[&header(1), &page(0, 1, u32::MAX, &px)]),
                "",
                DocumentError::Protocol,
            ),
            (
                "too many pixels",
                cat(&[&header(1), &page(0, 4000, 3001, &px)]),
                "",
                DocumentError::Protocol,
            ),
            (
                "empty page",
                cat(&[&header(1), &page(0, 0, 2, &[]), &end]),
                "",
                DocumentError::Protocol,
            ),
            (
                "more pages than announced",
                cat(&[&header(1), &good, &good, &end]),
                "",
                DocumentError::Protocol,
            ),
            (
                "fewer pages than announced",
                cat(&[&header(2), &good, &end]),
                "",
                DocumentError::Protocol,
            ),
            (
                "end of stream in a page",
                cat(&[&header(1), &good[..15]]),
                "",
                DocumentError::Protocol,
            ),
            (
                "end of stream before the end",
                cat(&[&header(1), &good]),
                "",
                DocumentError::Protocol,
            ),
            (
                "unknown tag",
                cat(&[&header(1), b"Z"]),
                "",
                DocumentError::Protocol,
            ),
            (
                "second header",
                cat(&[&header(1), &header(1)[8..]]),
                "",
                DocumentError::Protocol,
            ),
            (
                "unknown flags",
                cat(&[&header(1), &page(2, 2, 2, &px), &end]),
                "",
                DocumentError::Protocol,
            ),
            (
                "bytes after the end",
                cat(&[&header(1), &good, &end, b"\0"]),
                "",
                DocumentError::Protocol,
            ),
            (
                "error code",
                cat(&[&MAGIC, b"X\x03"]),
                "",
                DocumentError::Protected,
            ),
            (
                "error code after a page",
                cat(&[&header(2), &good, b"X\x04"]),
                "",
                DocumentError::Invalid,
            ),
            (
                "unknown error code",
                cat(&[&MAGIC, b"X\xFF"]),
                "",
                DocumentError::Protocol,
            ),
            (
                "failure after the end",
                cat(&[&header(1), &good, &end]),
                "exit 3",
                DocumentError::Crashed,
            ),
            (
                "killed after the end",
                cat(&[&header(1), &good, &end]),
                "kill -SEGV $$",
                DocumentError::Crashed,
            ),
            (
                "crash in a page",
                cat(&[&header(1), &good[..15]]),
                "kill -SEGV $$",
                DocumentError::Crashed,
            ),
        ];
        for (name, stream, then, expected) in cases {
            let (r, _d) = run(&stream, then, &Limits::default());
            assert_eq!(r.err(), Some(expected), "{name}");
        }
        // The stream itself is valid: the cases above fail for the reason they name.
        let (r, _d) = run(&cat(&[&header(1), &good, &end]), "", &Limits::default());
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn good_worker_gives_a_valid_pdf() {
        let first: Vec<u8> = (0..60u8).collect();
        let second = vec![200u8; 3 * 3 * 3];
        let stream = [
            header(2),
            page(0, 5, 4, &first),
            page(FLAG_ANNOTATIONS, 3, 3, &second),
            vec![TAG_END],
        ]
        .concat();
        let (r, d) = run(&stream, "", &Limits::default());
        let c = r.unwrap();
        assert_eq!((c.pages, c.pages_total), (2, 2));
        assert!(c.annotations_skipped && !c.truncated);
        let output = d
            .path()
            .canonicalize()
            .unwrap()
            .join("out/rapport (copie sûre).pdf");
        assert_eq!(c.output, output.to_string_lossy());
        let meta = std::fs::metadata(&output).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), c.size_bytes);
        let pages = testpdf::read(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!((pages[0].width, pages[0].height), (5, 4));
        assert_eq!(pages[0].rgb, first);
        assert_eq!(pages[1].rgb, second);
    }

    #[test]
    fn worker_reads_the_whole_document_with_an_empty_environment() {
        let (d, source, out) = setup();
        let seen = d.path().join("seen");
        let mut c = sh("/bin/cat > \"$0\"; /usr/bin/env >> \"$0\"; pwd >> \"$0\"");
        c.arg(&seen).env("SECRET", "1");
        let r = convert(&source, Some(&out), c, &Limits::default());
        assert_eq!(r.err(), Some(DocumentError::Protocol));
        let seen = std::fs::read_to_string(seen).unwrap();
        assert!(
            seen.starts_with("%PDF-1.4\n") && seen.ends_with("\n/\n"),
            "{seen}"
        );
        assert!(
            !seen.contains("SECRET") && !seen.contains("HOME="),
            "{seen}"
        );
    }

    #[test]
    fn stalled_worker_is_stopped_at_the_deadline() {
        let limits = Limits {
            wall_time: Duration::from_millis(400),
            ..Limits::default()
        };
        let part = [header(1), page(0, 2, 2, &[1, 2])].concat();
        // The last one leaves the pipe open in another process; the group is killed with the worker.
        for (stream, then) in [
            (vec![], "exec /bin/sleep 60"),
            (part, "exec /bin/sleep 60"),
            (header(1), "/bin/sleep 60 & exec /bin/sleep 60"),
        ] {
            let start = Instant::now();
            let (r, _d) = run(&stream, then, &limits);
            assert_eq!(r.err(), Some(DocumentError::Timeout), "{then}");
            assert!(start.elapsed() < Duration::from_secs(10), "{then}");
        }
    }

    #[test]
    fn memory_hog_is_stopped() {
        let limits = Limits {
            memory: 40_000_000,
            wall_time: Duration::from_secs(60),
            ..Limits::default()
        };
        // 1 MB more every 10 ms.
        let hog = "x=0123456789abcdef; \
                   while [ ${#x} -lt 1000000 ]; do x=$x$x; done; i=0; \
                   while :; do i=$((i+1)); eval \"v$i=\\$x\"; /bin/sleep 0.01; done";
        let (r, _d) = run(&header(1), hog, &limits);
        assert_eq!(r.err(), Some(DocumentError::Memory));
    }

    #[test]
    fn long_documents_are_truncated() {
        let one = page(0, 2, 2, &[9; 12]);
        let limits = Limits {
            max_pages: 3,
            ..Limits::default()
        };
        let stream = |n: usize| [header(10), one.repeat(n), vec![TAG_END]].concat();
        let (r, _d) = run(&stream(3), "", &limits);
        let c = r.unwrap();
        assert_eq!((c.pages, c.pages_total, c.truncated), (3, 10, true));
        for n in [2, 4] {
            let (r, _d) = run(&stream(n), "", &limits);
            assert_eq!(r.err(), Some(DocumentError::Protocol), "{n} pages");
        }
    }

    #[test]
    fn output_limit_keeps_the_complete_pages() {
        // Noise does not compress: about 30 kB per page.
        let mut seed = 1u32;
        let noise: Vec<u8> = (0..30_000)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (seed >> 16) as u8
            })
            .collect();
        let one = page(0, 100, 100, &noise);
        let stream = [header(4), one.repeat(4), vec![TAG_END]].concat();
        let limits = |max_output| Limits {
            max_output,
            ..Limits::default()
        };
        let (r, d) = run(&stream, "exec /bin/sleep 60", &limits(80_000));
        let c = r.unwrap();
        assert_eq!((c.pages, c.pages_total, c.truncated), (2, 4, true));
        assert!(c.size_bytes <= 80_000);
        let pdf = std::fs::read(d.path().join("out/rapport (copie sûre).pdf")).unwrap();
        assert_eq!(testpdf::read(&pdf).unwrap().len(), 2);
        let (r, _d) = run(&stream, "", &limits(10_000));
        assert_eq!(r.err(), Some(DocumentError::Output));
    }

    #[test]
    fn existing_files_and_links_are_never_touched() {
        let (d, source, out) = setup();
        let stream = [header(1), page(0, 1, 1, &[1, 2, 3]), vec![TAG_END]].concat();
        let victim = d.path().join("victim");
        std::fs::write(out.join("rapport (copie sûre).pdf"), "mine").unwrap();
        symlink(&victim, out.join("rapport (copie sûre 2).pdf")).unwrap();
        let w = sending(d.path(), &stream, "");
        let c = convert(&source, Some(&out), w, &Limits::default()).unwrap();
        assert!(
            c.output.ends_with("/rapport (copie sûre 3).pdf"),
            "{}",
            c.output
        );
        assert!(!victim.exists());
        let kept = std::fs::read_to_string(out.join("rapport (copie sûre).pdf")).unwrap();
        assert_eq!(kept, "mine");
        // Without --output-dir: next to the file a symbolic link leads to.
        let link = out.join("lien.pdf");
        symlink(&source, &link).unwrap();
        let w = sending(d.path(), &stream, "");
        let c = convert(&link, None, w, &Limits::default()).unwrap();
        let expected = d
            .path()
            .canonicalize()
            .unwrap()
            .join("rapport (copie sûre).pdf");
        assert_eq!(c.output, expected.to_string_lossy());
        // Every name taken, or no such folder.
        for n in 1..=MAX_NAMES {
            let _ = File::create(out.join(output_name("rapport", n)));
        }
        for dir in [out, d.path().join("absent")] {
            let r = convert(&source, Some(&dir), sh("exit 0"), &Limits::default());
            assert_eq!(r.err(), Some(DocumentError::Output));
        }
    }

    #[test]
    fn output_names_fit_and_are_safe() {
        assert_eq!(output_name("a", 1), "a (copie sûre).pdf");
        assert_eq!(output_name("a", 12), "a (copie sûre 12).pdf");
        assert_eq!(output_name("a\u{202e}fdp\n", 1), "a_fdp_ (copie sûre).pdf");
        for stem in ["é".repeat(200), "a".repeat(255), "x€".repeat(80)] {
            for n in [1, 100] {
                let name = output_name(&stem, n);
                assert!(name.len() <= 255 && name.len() > 250, "{}", name.len());
            }
        }
    }

    #[test]
    fn unsuitable_sources_are_refused_before_starting_a_worker() {
        let d = tempfile::tempdir().unwrap();
        let path = |n: &str| d.path().join(n);
        let fifo = path("fifo.pdf");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        std::fs::create_dir(path("dir.pdf")).unwrap();
        let big = File::create(path("big.pdf")).unwrap();
        big.set_len(MAX_SOURCE + 1).unwrap();
        for (name, content) in [
            ("empty.pdf", b"".as_slice()),
            ("image.pdf", b"\x89PNG\r\n"),
            ("a.docx", b"PK\x03\x04rest"),
            ("b.DOC", b"anything"),
            ("c.bin", b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1rest"),
            ("d.txt", b"{\\rtf1 x}"),
        ] {
            std::fs::write(path(name), content).unwrap();
        }
        for (name, expected) in [
            ("absent.pdf", DocumentError::NotFound),
            ("fifo.pdf", DocumentError::NotRegular),
            ("dir.pdf", DocumentError::NotRegular),
            ("big.pdf", DocumentError::TooLarge),
            ("empty.pdf", DocumentError::Unsupported),
            ("image.pdf", DocumentError::Unsupported),
            ("a.docx", DocumentError::Word),
            ("b.DOC", DocumentError::Word),
            ("c.bin", DocumentError::Word),
            ("d.txt", DocumentError::Word),
        ] {
            let started = path("started");
            let mut w = sh(": > \"$0\"");
            w.arg(&started);
            let r = convert(&path(name), None, w, &Limits::default());
            assert_eq!(r.err(), Some(expected), "{name}");
            assert!(!started.exists(), "{name}");
        }
        assert_eq!(DocumentError::Word.code(), "unsupported");
        let text = DocumentError::Word.to_string();
        assert!(
            text.contains("Word") && text.contains("demandez un PDF"),
            "{text}"
        );
        // `%PDF-` may come after some junk.
        std::fs::write(
            path("late.pdf"),
            [vec![b' '; 900], b"%PDF-1.7".to_vec()].concat(),
        )
        .unwrap();
        assert!(open_source(&path("late.pdf")).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_do_not_panic() {
        let (d, _, out) = setup();
        let name = std::ffi::OsStr::from_bytes(b"caf\xE9.pdf");
        let source = d.path().join(name);
        std::fs::write(&source, "%PDF-1.4\n").unwrap();
        let stream = [header(1), page(0, 1, 1, &[1, 2, 3]), vec![TAG_END]].concat();
        let w = sending(d.path(), &stream, "");
        let c = convert(&source, Some(&out), w, &Limits::default()).unwrap();
        assert!(
            c.output.ends_with("caf\u{FFFD} (copie sûre).pdf"),
            "{}",
            c.output
        );
    }
}
