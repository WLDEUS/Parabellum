//! The archive inside a transfer: a plain tar stream without metadata of the Mac, and its extractor.
//!
//! Every entry lives under one root folder ([`ROOT`]), so extracting by hand with `tar -x` gives a clean folder.
//! Zero padding after the end of the archive hides the exact size ([`padme`]).
//!
//! [`unpack`] reads HOSTILE input. It parses the tar blocks itself (only the header fields come from the `tar`
//! crate), accepts regular files and folders only, and needs a constant amount of memory per entry.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::Serialize;
use tar::{EntryType, Header};

use crate::{Result, TransferError};

/// Root folder of every archive; removed on extraction.
pub const ROOT: &str = "transfert";
/// Highest number of entries (files and folders) of an archive.
pub const MAX_ENTRIES: u64 = 100_000;
/// Deepest path below [`ROOT`].
const MAX_DEPTH: usize = 32;
const MAX_NAME_LEN: usize = 255;
/// Longest path below [`ROOT`], in bytes: `PATH_MAX` of macOS.
const MAX_PATH_LEN: usize = 1024;

const BLOCK: usize = 512;
const COPY_BUFFER: usize = 64 * 1024;
/// Bytes shown to [`Filter::wants`].
const FILTER_START: usize = 16;

/// What [`pack`] put in the archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Manifest {
    /// Names of the chosen items, as the receiver will see them.
    pub items: Vec<String>,
    pub files: u64,
    pub folders: u64,
    /// Total size of the files.
    pub bytes: u64,
    /// Symbolic links and special files left out (relative paths).
    pub skipped: Vec<String>,
}

/// What [`unpack`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Received {
    pub folder: PathBuf,
    /// Relative to `folder`, in archive order.
    pub files: Vec<String>,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Total size of the extracted files.
    pub max_bytes: u64,
    /// Files and folders.
    pub max_entries: u64,
}

impl Limits {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            max_entries: MAX_ENTRIES,
        }
    }
}

/// Padmé (Nikitin et al., PETS 2019): rounds a size up so that it leaks O(log log size) bits, for at most 12 %
/// more bytes.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let exponent = len.ilog2(); // ≥ 1
    let kept = exponent.ilog2() + 1; // ≤ exponent
    let mask = (1u64 << (exponent - kept)) - 1;
    // Only overflows for sizes no disk can hold.
    len.checked_add(mask).map_or(len, |sum| sum & !mask)
}

/// Why a name cannot travel, if it cannot. Same rule on both sides.
fn check_name(name: &str) -> std::result::Result<(), &'static str> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err("nom de fichier incorrect");
    }
    // macOS path to the hidden resource fork of a file (`a/..namedfork/rsrc`).
    if name.eq_ignore_ascii_case("..namedfork") {
        return Err("nom réservé par macOS");
    }
    if name.len() > MAX_NAME_LEN {
        return Err("nom de fichier trop long");
    }
    if name.chars().any(char::is_control) {
        return Err("caractère de contrôle dans un nom");
    }
    // Direction overrides show "exe.jpg" for "gpj.exe".
    if name
        .chars()
        .any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err("caractère trompeur (sens d'écriture) dans un nom");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------------------------------------------

/// Changes the content of some files on their way into the archive, in memory: the clear content never goes back to
/// the disk. The names are those of the archive, below [`ROOT`].
pub trait Filter {
    /// Whether [`Filter::apply`] should get this file, held in memory as a whole. `start`: its first bytes, 16 at
    /// most.
    fn wants(&mut self, name: &str, start: &[u8], size: u64) -> bool;
    /// The content to send instead.
    fn apply(&mut self, name: &str, content: Vec<u8>) -> Vec<u8>;
}

/// Writes `paths` (files, or folders with their content) as a padded tar stream. Nothing but names, contents and
/// folder structure goes in: no owner, date, mode, extended attribute or parent folder. After an error the output
/// is incomplete and must be thrown away.
pub fn pack(paths: &[PathBuf], out: impl Write) -> Result<Manifest> {
    pack_filtered(paths, out, None)
}

/// [`pack`] with the contents changed by `filter`. Everything else about the archive stays the same; the sizes, in it
/// and in the [`Manifest`], are those of the contents sent.
pub fn pack_filtered(
    paths: &[PathBuf],
    out: impl Write,
    filter: Option<&mut dyn Filter>,
) -> Result<Manifest> {
    let mut packer = Packer {
        tar: tar::Builder::new(Counting {
            inner: out,
            count: 0,
        }),
        manifest: Manifest::default(),
        filter,
    };
    let mut started = false;
    let mut taken = HashSet::new();
    for path in paths {
        let name = path
            .file_name()
            .ok_or_else(|| TransferError::UnsupportedName {
                name: path.display().to_string(),
                reason: "choisissez un fichier ou un dossier précis",
            })?;
        if is_mac_litter(name) {
            continue;
        }
        let name = utf8_name(name, "")?;
        let is_dir = kind(path, name)?.is_dir();
        let name = free_name(name, is_dir, &mut taken);
        if !started {
            packer.header(ROOT, EntryType::Directory, 0, &mut io::empty())?;
            started = true;
        }
        if !packer.add(path, &name, 1)? {
            return Err(TransferError::UnsupportedSource { name });
        }
        packer.manifest.items.push(name);
    }
    if !started {
        return Err(TransferError::NothingToSend);
    }

    let mut out = packer.tar.into_inner()?;
    let padding = padme(out.count) - out.count;
    io::copy(&mut io::repeat(0).take(padding), &mut out)?;
    Ok(packer.manifest)
}

struct Packer<'a, W: Write> {
    tar: tar::Builder<Counting<W>>,
    manifest: Manifest,
    filter: Option<&'a mut dyn Filter>,
}

impl<W: Write> Packer<'_, W> {
    /// Adds a file or a folder as `name` (relative path in the archive). `false`: neither one nor the other.
    fn add(&mut self, path: &Path, name: &str, depth: usize) -> Result<bool> {
        let refused = |reason| {
            Err(TransferError::UnsupportedName {
                name: name.escape_debug().to_string(),
                reason,
            })
        };
        let last = name.rsplit('/').next().unwrap_or(name);
        if let Err(reason) = check_name(last) {
            return refused(reason);
        }
        if depth > MAX_DEPTH {
            return refused("trop de dossiers imbriqués");
        }
        if name.len() > MAX_PATH_LEN {
            return refused("chemin trop long");
        }

        let kind = kind(path, name)?;
        if kind.is_dir() {
            self.entry(name, EntryType::Directory, 0, &mut io::empty())?;
            self.manifest.folders += 1;
            for child in sorted_children(path, name)? {
                if is_mac_litter(&child) {
                    continue;
                }
                let child_name = format!("{name}/{}", utf8_name(&child, name)?);
                if !self.add(&path.join(&child), &child_name, depth + 1)? {
                    self.manifest.skipped.push(child_name);
                }
            }
            return Ok(true);
        }
        if !kind.is_file() {
            return Ok(false);
        }

        // The item may have been replaced since: never follow a link nor block on a FIFO, and trust only fstat.
        let read_error = |source| source_error(name, source);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(read_error)?;
        let meta = file.metadata().map_err(read_error)?;
        if !meta.is_file() {
            return Ok(false);
        }
        let mut content = ExactReader {
            file,
            left: meta.len(),
            name,
            failure: None,
        };
        let written = self.file(name, meta.len(), &mut content);
        if let Some(failure) = content.failure {
            return Err(failure);
        }
        self.manifest.bytes += written?;
        self.manifest.files += 1;
        Ok(true)
    }

    /// Adds a file and gives the size of what was sent.
    fn file(&mut self, name: &str, size: u64, content: &mut dyn Read) -> Result<u64> {
        let Some(filter) = &mut self.filter else {
            self.entry(name, EntryType::Regular, size, content)?;
            return Ok(size);
        };
        let mut start = Vec::with_capacity(FILTER_START);
        (&mut *content)
            .take(FILTER_START as u64)
            .read_to_end(&mut start)?;
        if !filter.wants(name, &start, size) {
            let mut content = io::Cursor::new(start).chain(content);
            self.entry(name, EntryType::Regular, size, &mut content)?;
            return Ok(size);
        }
        let mut whole = start;
        content.read_to_end(&mut whole)?;
        let sent = filter.apply(name, whole);
        let size = sent.len() as u64;
        self.entry(name, EntryType::Regular, size, &mut &sent[..])?;
        Ok(size)
    }

    fn entry(
        &mut self,
        name: &str,
        kind: EntryType,
        size: u64,
        content: &mut dyn Read,
    ) -> Result<()> {
        // The root folder counts too, here and in `unpack`.
        if self.manifest.files + self.manifest.folders + 2 > MAX_ENTRIES {
            return Err(TransferError::TooManyEntries { max: MAX_ENTRIES });
        }
        self.header(&format!("{ROOT}/{name}"), kind, size, content)
    }

    fn header(
        &mut self,
        path: &str,
        kind: EntryType,
        size: u64,
        content: &mut dyn Read,
    ) -> Result<()> {
        // A new GNU header has empty owner names and zero dates.
        let mut header = Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(if kind.is_dir() { 0o700 } else { 0o600 });
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(size);
        // A path over 100 bytes goes to a GNU long name entry.
        self.tar.append_data(&mut header, path, content)?;
        Ok(())
    }
}

fn source_error(name: &str, source: io::Error) -> TransferError {
    TransferError::SourceRead {
        name: name.escape_debug().to_string(),
        source,
    }
}

fn kind(path: &Path, name: &str) -> Result<fs::FileType> {
    fs::symlink_metadata(path)
        .map(|meta| meta.file_type())
        .map_err(|e| source_error(name, e))
}

fn utf8_name<'a>(name: &'a OsStr, parent: &str) -> Result<&'a str> {
    name.to_str().ok_or_else(|| TransferError::UnsupportedName {
        name: Path::new(parent).join(name).display().to_string(),
        reason: "nom de fichier incorrect",
    })
}

/// Finder's own files: folder display settings, AppleDouble metadata, custom icon.
fn is_mac_litter(name: &OsStr) -> bool {
    name == ".DS_Store" || name == "Icon\r" || name.as_encoded_bytes().starts_with(b"._")
}

fn sorted_children(path: &Path, name: &str) -> Result<Vec<std::ffi::OsString>> {
    let mut children = fs::read_dir(path)
        .and_then(|entries| {
            entries
                .map(|entry| Ok(entry?.file_name()))
                .collect::<io::Result<Vec<_>>>()
        })
        .map_err(|e| source_error(name, e))?;
    children.sort();
    Ok(children)
}

/// `name`, or `name (2).ext`… when an item already has it. Case is ignored: the receiver's disk usually does.
fn free_name(name: &str, is_dir: bool, taken: &mut HashSet<String>) -> String {
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, _)) if !is_dir && !stem.is_empty() => name.split_at(stem.len()),
        _ => (name, ""),
    };
    let mut candidate = name.to_owned();
    let mut n = 2;
    while !taken.insert(candidate.to_lowercase()) {
        candidate = format!("{stem} ({n}){extension}");
        n += 1;
    }
    candidate
}

/// Gives exactly the announced number of bytes, or an error: a tar header is written before the content.
struct ExactReader<'a> {
    file: File,
    left: u64,
    name: &'a str,
    /// Set when reading failed, to tell it from an error of the output.
    failure: Option<TransferError>,
}

impl Read for ExactReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // At the end, try one more byte: the file may have grown.
        let want = usize::try_from(self.left.max(1))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let changed = || TransferError::SourceChanged {
            name: self.name.escape_debug().to_string(),
        };
        let failure = match self.file.read(&mut buf[..want]) {
            Ok(0) if self.left == 0 => return Ok(0),
            Ok(n) if n > 0 && self.left > 0 => {
                self.left -= n as u64;
                return Ok(n);
            }
            Ok(_) => changed(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(e) => source_error(self.name, e),
        };
        self.failure = Some(failure);
        Err(io::Error::other("source"))
    }
}

struct Counting<W> {
    inner: W,
    count: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------------------------------------------

/// Extracts a hostile archive into a new folder of `dest_parent` named `folder_name` (or `folder_name 2`…).
///
/// Everything is written to a private hidden folder first, renamed only once `input` was read to its very end:
/// age notices a truncated file there and not before. On any error the hidden folder is deleted; a killed process
/// cannot do that, so callers handle signals. `progress` gets the number of content bytes written so far.
///
/// Callers MUST ask the daemon to scan [`Received::folder`] and tell the user when it cannot.
pub fn unpack(
    input: impl Read,
    dest_parent: &Path,
    folder_name: &str,
    limits: Limits,
    mut progress: impl FnMut(u64),
) -> Result<Received> {
    check_name(folder_name).map_err(TransferError::UnsafeContent)?;
    let mut input = Blocks { input, consumed: 0 };
    let staging = tempfile::Builder::new()
        .prefix(".parabellum-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(dest_parent)?;

    let mut buf = vec![0u8; COPY_BUFFER];
    let mut entries = 0;
    let mut received = Received {
        folder: PathBuf::new(),
        files: Vec::new(),
        bytes: 0,
    };
    while let Some(entry) = input.next_entry()? {
        entries += 1;
        if entries > limits.max_entries {
            return Err(TransferError::TooManyEntries {
                max: limits.max_entries,
            });
        }
        let Some(relative) = checked_path(&entry.path)? else {
            // The root folder itself: it is the staging folder.
            if !entry.is_dir {
                return Err(TransferError::UnsafeContent("dossier racine incorrect"));
            }
            continue;
        };
        // Below, `path` has only plain names, and the staging folder only holds what this loop created (no links):
        // it cannot lead outside. A missing parent folder is an error, never created on the fly.
        let path = staging.path().join(relative);
        if entry.is_dir {
            DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(create_error)?;
            mark_quarantine(&path)?;
            continue;
        }

        if entry.size > limits.max_bytes.saturating_sub(received.bytes) {
            return Err(TransferError::TooLarge {
                max: limits.max_bytes,
            });
        }
        // `create_new` also refuses a name that only differs by case or accents encoding on a Mac disk.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(create_error)?;
        // Before the content: the file never exists unmarked with something in it.
        mark_quarantine(&path)?;
        let mut left = entry.size;
        while left > 0 {
            let n = usize::try_from(left).unwrap_or(usize::MAX).min(buf.len());
            input.read_exact(&mut buf[..n])?;
            file.write_all(&buf[..n])?;
            left -= n as u64;
            received.bytes += n as u64;
            progress(received.bytes);
        }
        input.skip_padding(entry.size)?;
        received.files.push(relative.to_owned());
    }
    if entries == 0 {
        return Err(TransferError::Corrupted);
    }
    input.finish(&mut buf)?;

    mark_quarantine(staging.path())?;
    received.folder = publish(staging, dest_parent, folder_name)?;
    Ok(received)
}

fn create_error(error: io::Error) -> TransferError {
    match error.kind() {
        io::ErrorKind::AlreadyExists => TransferError::NameCollision,
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            TransferError::UnsafeContent("fichier dans un dossier non déclaré")
        }
        _ => error.into(),
    }
}

/// Moves the staging folder to the first free name. `rename` alone could replace an empty folder of the user, so
/// the name is first reserved with `mkdir`, and only this new empty folder is replaced.
fn publish(staging: tempfile::TempDir, dest_parent: &Path, folder_name: &str) -> Result<PathBuf> {
    for n in 1..10_000 {
        let target = match n {
            1 => dest_parent.join(folder_name),
            _ => dest_parent.join(format!("{folder_name} {n}")),
        };
        match DirBuilder::new().mode(0o700).create(&target) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
        if let Err(e) = fs::rename(staging.path(), &target) {
            // Only succeeds on an empty folder.
            let _ = fs::remove_dir(&target);
            return Err(e.into());
        }
        // Moved: nothing left to delete.
        let _ = staging.keep();
        return Ok(target);
    }
    Err(io::Error::from(io::ErrorKind::AlreadyExists).into())
}

/// Checks the path of an entry and gives the part below [`ROOT`]; `None` for the root itself.
fn checked_path(path: &[u8]) -> Result<Option<&str>> {
    let refused = TransferError::UnsafeContent;
    let path = std::str::from_utf8(path).map_err(|_| refused("nom de fichier incorrect"))?;
    let relative = match path.strip_prefix(ROOT) {
        Some("") => return Ok(None),
        Some(rest) => rest.strip_prefix('/'),
        None => None,
    }
    .ok_or(refused("élément hors du dossier transfert"))?;
    if relative.len() > MAX_PATH_LEN {
        return Err(refused("chemin trop long"));
    }
    let mut depth = 0;
    for name in relative.split('/') {
        check_name(name).map_err(refused)?;
        // AppleDouble: on some disks macOS reads `._x` as the attributes of `x`, quarantine included.
        if name.starts_with("._") {
            return Err(refused("métadonnées macOS (._)"));
        }
        depth += 1;
    }
    if depth > MAX_DEPTH {
        return Err(refused("trop de dossiers imbriqués"));
    }
    Ok(Some(relative))
}

struct Entry {
    path: Vec<u8>,
    is_dir: bool,
    size: u64,
}

/// Reads the tar structure. Memory: one block, plus one bounded long name.
struct Blocks<R> {
    input: R,
    consumed: u64,
}

impl<R: Read> Blocks<R> {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        self.input
            .read_exact(buf)
            .map_err(TransferError::from_input)?;
        self.consumed += buf.len() as u64;
        Ok(())
    }

    fn block(&mut self) -> Result<[u8; BLOCK]> {
        let mut block = [0; BLOCK];
        self.read_exact(&mut block)?;
        Ok(block)
    }

    /// Zeros up to the next block after `size` bytes of content.
    fn skip_padding(&mut self, size: u64) -> Result<()> {
        let used = (size % BLOCK as u64) as usize;
        if used == 0 {
            return Ok(());
        }
        let mut padding = [0; BLOCK];
        self.read_exact(&mut padding[used..])?;
        all_zero(&padding)
    }

    /// Next file or folder; `None` at the end-of-archive marker (two zero blocks).
    fn next_entry(&mut self) -> Result<Option<Entry>> {
        let mut long_name = None;
        loop {
            let block = self.block()?;
            if all_zero(&block).is_ok() {
                all_zero(&self.block()?)?;
                return if long_name.is_none() {
                    Ok(None)
                } else {
                    Err(TransferError::Corrupted)
                };
            }
            let header = Header::from_byte_slice(&block);
            let mut expected = header.clone();
            expected.set_cksum();
            if header.cksum().ok() != expected.cksum().ok() {
                return Err(TransferError::Corrupted);
            }
            let size = header.entry_size().map_err(|_| TransferError::Corrupted)?;

            let is_dir = match header.entry_type() {
                EntryType::GNULongName if long_name.is_none() => {
                    long_name = Some(self.long_name(size)?);
                    continue;
                }
                EntryType::Regular => false,
                EntryType::Directory if size == 0 => true,
                // Links, devices, FIFO, sparse files, PAX headers (never written by `pack`)…
                _ => {
                    return Err(TransferError::UnsafeContent(
                        "seuls les fichiers et dossiers sont acceptés",
                    ))
                }
            };
            let path = long_name.unwrap_or_else(|| header.path_bytes().into_owned());
            return Ok(Some(Entry { path, is_dir, size }));
        }
    }

    /// Content of a GNU long name entry: the path and one NUL.
    fn long_name(&mut self, size: u64) -> Result<Vec<u8>> {
        if size > (ROOT.len() + 1 + MAX_PATH_LEN + 1) as u64 {
            return Err(TransferError::UnsafeContent("chemin trop long"));
        }
        let mut name = vec![0; size as usize];
        self.read_exact(&mut name)?;
        self.skip_padding(size)?;
        // Another NUL inside is refused with the other control characters.
        match name.pop() {
            Some(0) => Ok(name),
            _ => Err(TransferError::Corrupted),
        }
    }

    /// Reads to the end of the input, which must hold nothing but a reasonable amount of zeros.
    fn finish(&mut self, buf: &mut [u8]) -> Result<()> {
        // Padmé padding, or the 10 KiB records of an ordinary tar.
        let max = padme(self.consumed).max(self.consumed + 10_240);
        loop {
            let n = match self.input.read(buf) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(TransferError::from_input(e)),
            };
            all_zero(&buf[..n])?;
            self.consumed += n as u64;
            if self.consumed > max {
                return Err(TransferError::Corrupted);
            }
        }
    }
}

fn all_zero(bytes: &[u8]) -> Result<()> {
    if bytes.iter().all(|b| *b == 0) {
        Ok(())
    } else {
        Err(TransferError::Corrupted)
    }
}

/// Marks a received file or folder like a browser download, so that Gatekeeper looks at it.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn mark_quarantine(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let value = format!("0083;{seconds:08x};Parabellum;");
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::from)?;
    // SAFETY: `path` and the name are NUL-terminated, `value` is valid for `value.len()` bytes, and all three
    // outlive the call, which keeps no pointer.
    let status = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"com.apple.quarantine".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error().into())
    }
}

#[cfg(not(target_os = "macos"))]
fn mark_quarantine(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, MetadataExt};

    use tempfile::TempDir;

    use super::*;

    fn write(path: PathBuf, content: impl AsRef<[u8]>) -> PathBuf {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }

    /// Every path below `dir`, relative and sorted (links not followed), folders with a trailing `/`.
    fn tree(dir: &Path) -> Vec<String> {
        fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
                if entry.file_type().unwrap().is_dir() {
                    out.push(format!("{name}/"));
                    walk(&entry.path(), &format!("{name}/"), out);
                } else {
                    out.push(name);
                }
            }
        }
        let mut out = Vec::new();
        walk(dir, "", &mut out);
        out.sort();
        out
    }

    fn packed(paths: &[PathBuf]) -> (Vec<u8>, Manifest) {
        let mut out = Vec::new();
        let manifest = pack(paths, &mut out).unwrap();
        (out, manifest)
    }

    fn extract(archive: &[u8], inbox: &Path) -> Result<Received> {
        unpack(archive, inbox, "Reçu", Limits::new(1 << 30), |_| {})
    }

    fn mkfifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn padme_known_values() {
        // From the definition: E = floor(log2 L), S = floor(log2 E) + 1, the last E - S bits are zero.
        for (len, padded) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, 3),
            (8, 8),
            (9, 10),
            (100, 104),
            (512, 512),
            (513, 544),
            (1000, 1024),
            (1025, 1088),
            (4096, 4096),
            (1_000_000, 1_015_808),
            (1 << 30, 1 << 30),
            ((1 << 30) + 1, (1 << 30) + (1 << 25)),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(padme(len), padded, "{len}");
        }
        for len in (1..5_000_000u64).step_by(997) {
            let padded = padme(len);
            assert!(padded >= len && (padded - len) * 100 <= len * 12, "{len}");
            assert_eq!(padme(padded), padded, "{len}");
        }
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("Dossier été");
        let long = format!("{}.txt", "é".repeat(120));
        let deep = format!("{}/{}/fin", "a".repeat(90), "b".repeat(90));
        let exact = "c".repeat(100 - "transfert/Dossier été/".len());
        let big: Vec<u8> = (0..5_000_000u32).map(|i| (i % 253) as u8).collect();
        write(src.join("vide"), "");
        write(src.join("gros.bin"), &big);
        write(src.join("sous/naïve café.txt"), "contenu");
        write(src.join(&long), "long");
        write(src.join(&deep), "deep");
        write(src.join(&exact), "exact");
        write(src.join("anti\\slash"), "x");
        fs::create_dir(src.join("dossier vide")).unwrap();
        // An executable, a read-only file: neither mode travels.
        fs::set_permissions(src.join("vide"), Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(src.join("gros.bin"), Permissions::from_mode(0o444)).unwrap();
        let single = write(dir.path().join("seul.txt"), "seul");

        let (archive, manifest) = packed(&[src.clone(), single]);
        assert_eq!(archive.len() as u64, padme(archive.len() as u64));
        assert_eq!(archive.len() % 512, 0);
        assert_eq!(manifest.items, ["Dossier été", "seul.txt"]);
        assert_eq!((manifest.files, manifest.folders), (8, 5));
        assert!(manifest.skipped.is_empty());
        assert_eq!(
            packed(std::slice::from_ref(&src)).0,
            packed(std::slice::from_ref(&src)).0,
            "stable order"
        );

        let inbox = dir.path().join("inbox");
        fs::create_dir(&inbox).unwrap();
        let mut last = 0;
        let received = unpack(&archive[..], &inbox, "Reçu", Limits::new(1 << 30), |n| {
            assert!(n > last);
            last = n;
        })
        .unwrap();
        assert_eq!((received.bytes, last), (manifest.bytes, manifest.bytes));
        assert_eq!(received.files.len(), 8);
        assert_eq!(received.folder, inbox.join("Reçu"));
        assert_eq!(tree(&inbox.join("Reçu/Dossier été")), tree(&src));
        assert_eq!(
            fs::read(inbox.join("Reçu/Dossier été/gros.bin")).unwrap(),
            big
        );
        for file in &received.files {
            let original = dir.path().join(file);
            let copy = received.folder.join(file);
            assert_eq!(
                fs::read(&copy).unwrap(),
                fs::read(original).unwrap(),
                "{file}"
            );
            assert_eq!(
                fs::metadata(&copy).unwrap().mode() & 0o7777,
                0o600,
                "{file}"
            );
        }
        for folder in ["Reçu", "Reçu/Dossier été", "Reçu/Dossier été/dossier vide"] {
            assert_eq!(
                fs::metadata(inbox.join(folder)).unwrap().mode() & 0o7777,
                0o700
            );
        }
    }

    /// The documented way out without Parabellum: `age -d | tar -x`.
    #[test]
    fn system_tar_extracts_a_clean_folder() {
        let dir = tempfile::tempdir().unwrap();
        let long = "n".repeat(150);
        write(dir.path().join("src").join(&long), "x");
        let (archive, _) = packed(&[dir.path().join("src")]);
        let file = write(dir.path().join("a.tar"), archive);
        let out = dir.path().join("out");
        fs::create_dir(&out).unwrap();
        let run = std::process::Command::new("tar")
            .args(["-x", "-f"])
            .arg(&file)
            .arg("-C")
            .arg(&out)
            .output()
            .unwrap();
        assert!(run.status.success() && run.stderr.is_empty(), "{run:?}");
        assert_eq!(
            tree(&out),
            [
                "transfert/".to_owned(),
                "transfert/src/".into(),
                format!("transfert/src/{long}")
            ]
        );
    }

    #[test]
    fn no_metadata_in_the_clear_archive() {
        let dir = tempfile::Builder::new()
            .prefix("parent-secret-")
            .tempdir()
            .unwrap();
        let doc = write(dir.path().join("deus-home/docs/note.txt"), "hello");
        let (archive, _) = packed(&[dir.path().join("deus-home/docs"), doc]);
        let contains = |needle: &str| {
            archive
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        };
        assert!(contains("transfert/docs/note.txt"));
        assert!(!contains("parent-secret") && !contains("deus-home") && !contains("/tmp"));
        for user in ["USER", "LOGNAME"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
        {
            assert!(user.is_empty() || !contains(&user), "user name {user}");
        }
        let mut headers = 0;
        for entry in tar::Archive::new(&archive[..]).entries().unwrap() {
            let entry = entry.unwrap();
            let header = entry.header();
            assert_eq!((header.uid().unwrap(), header.gid().unwrap()), (0, 0));
            assert_eq!(header.mtime().unwrap(), 0);
            assert_eq!(header.username().unwrap(), Some(""));
            assert_eq!(header.groupname().unwrap(), Some(""));
            let mode = if header.entry_type().is_dir() {
                0o700
            } else {
                0o600
            };
            assert_eq!(header.mode().unwrap(), mode);
            headers += 1;
        }
        assert_eq!(headers, 4);
    }

    #[test]
    fn links_special_files_and_finder_files_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let secret = write(dir.path().join("secret"), "s3cret-content");
        write(src.join("ok"), "ok");
        write(src.join(".DS_Store"), "finder");
        write(src.join("._ok"), "finder");
        write(src.join("Icon\r"), "finder");
        write(src.join(".cache"), "kept");
        symlink(&secret, src.join("lien")).unwrap();
        symlink(dir.path(), src.join("lien-dossier")).unwrap();
        mkfifo(&src.join("tube"));
        let (archive, manifest) = packed(std::slice::from_ref(&src));
        assert_eq!(
            manifest.skipped,
            ["src/lien", "src/lien-dossier", "src/tube"]
        );
        assert_eq!(manifest.files, 2);
        assert!(!archive
            .windows(6)
            .any(|w| w == b"s3cret" || w == b"finder" || w == b"/lien\0"));

        for chosen in ["lien", "lien-dossier", "tube"] {
            let error = pack(&[src.join(chosen)], io::sink()).unwrap_err();
            assert_eq!(error.code(), "unsupported_source", "{chosen}");
        }
        for (paths, code) in [
            (vec![], "nothing_to_send"),
            (vec![src.join(".DS_Store")], "nothing_to_send"),
            (vec![PathBuf::from("/")], "unsupported_name"),
            (vec![src.join("..")], "unsupported_name"),
            (vec![src.join("absent")], "source_read"),
            (vec![write(dir.path().join("a\nb"), "")], "unsupported_name"),
            (
                vec![write(dir.path().join("a\u{202e}gpj.exe"), "")],
                "unsupported_name",
            ),
        ] {
            assert_eq!(
                pack(&paths, io::sink()).unwrap_err().code(),
                code,
                "{paths:?}"
            );
        }
    }

    #[test]
    fn same_names_are_numbered() {
        let dir = tempfile::tempdir().unwrap();
        let paths = [
            write(dir.path().join("1/photo.jpg"), "1"),
            write(dir.path().join("2/photo.jpg"), "2"),
            write(dir.path().join("3/Photo.JPG"), "3"),
            write(dir.path().join("4/.env"), "4"),
            write(dir.path().join("5/.env"), "5"),
            write(dir.path().join("6/v1.2/x"), "6")
                .parent()
                .unwrap()
                .to_owned(),
            write(dir.path().join("7/v1.2/x"), "7")
                .parent()
                .unwrap()
                .to_owned(),
        ];
        let (archive, manifest) = packed(&paths);
        assert_eq!(
            manifest.items,
            [
                "photo.jpg",
                "photo (2).jpg",
                "Photo (3).JPG",
                ".env",
                ".env (2)",
                "v1.2",
                "v1.2 (2)"
            ]
        );
        let inbox = tempfile::tempdir().unwrap();
        let received = extract(&archive, inbox.path()).unwrap();
        assert_eq!(
            fs::read(received.folder.join("photo (2).jpg")).unwrap(),
            b"2"
        );
        assert_eq!(fs::read(received.folder.join("v1.2 (2)/x")).unwrap(), b"7");
    }

    #[test]
    fn source_changing_size_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path().join("f"), [7u8; 1000]);
        for (announced, ok) in [(1000, true), (999, false), (1001, false), (0, false)] {
            let mut reader = ExactReader {
                file: File::open(&path).unwrap(),
                left: announced,
                name: "f",
                failure: None,
            };
            let copied = io::copy(&mut reader, &mut io::sink());
            assert_eq!(copied.is_ok(), ok, "{announced}");
            assert_eq!(
                reader.failure.map(|f| f.code()),
                (!ok).then_some("source_changed")
            );
        }

        // For real: the output grows the source while it is being read.
        struct Grow(PathBuf);
        impl Write for Grow {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let mut file = OpenOptions::new().append(true).open(&self.0)?;
                file.write_all(b"x")?;
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let error = pack(std::slice::from_ref(&path), Grow(path.clone())).unwrap_err();
        assert_eq!(error.code(), "source_changed");
    }

    /// Shouts the files that start with "min".
    #[derive(Default)]
    struct Upper(Vec<(String, Vec<u8>, u64)>);

    impl Filter for Upper {
        fn wants(&mut self, name: &str, start: &[u8], size: u64) -> bool {
            self.0.push((name.to_owned(), start.to_vec(), size));
            start.starts_with(b"min")
        }

        fn apply(&mut self, _name: &str, mut content: Vec<u8>) -> Vec<u8> {
            content.make_ascii_uppercase();
            content.extend_from_slice(b"!!");
            content
        }
    }

    #[test]
    fn filter_changes_contents_only() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let long = "x".repeat(200_000);
        write(src.join("a"), format!("min{long}"));
        write(src.join("b"), format!("maj{long}"));
        write(src.join("c"), "min");
        write(src.join("vide"), "");
        symlink("/etc/passwd", src.join("lien")).unwrap();
        let mut filter = Upper::default();
        let mut out = Vec::new();
        let paths = std::slice::from_ref(&src);
        let manifest = pack_filtered(paths, &mut out, Some(&mut filter)).unwrap();
        assert_eq!(manifest.skipped, ["src/lien"]);
        assert_eq!((manifest.files, manifest.bytes), (4, 2 * 200_003 + 2 + 5));
        assert_eq!(out.len() as u64, padme(out.len() as u64));
        assert_eq!(
            filter.0[0],
            ("src/a".into(), b"minxxxxxxxxxxxxx".to_vec(), 200_003)
        );
        assert_eq!(filter.0[3], ("src/vide".into(), vec![], 0));
        for entry in tar::Archive::new(&out[..]).entries().unwrap() {
            let header = entry.unwrap().header().clone();
            assert_eq!((header.uid().unwrap(), header.mtime().unwrap()), (0, 0));
        }
        let received = extract(&out, dir.path()).unwrap();
        assert_eq!(received.bytes, manifest.bytes);
        let read = |name: &str| fs::read_to_string(received.folder.join("src").join(name)).unwrap();
        assert_eq!(read("a"), format!("MIN{}!!", long.to_uppercase()));
        assert_eq!(read("b"), format!("maj{long}"));
        assert_eq!((read("c"), read("vide")), ("MIN!!".into(), String::new()));

        // A source that changes while it is read is still an error.
        for (start, announced) in [("min", 1000), ("min", 5), ("maj", 1000), ("maj", 5)] {
            let path = write(dir.path().join("f"), format!("{start}{}", "x".repeat(97)));
            let mut packer = Packer {
                tar: tar::Builder::new(Counting {
                    inner: io::sink(),
                    count: 0,
                }),
                manifest: Manifest::default(),
                filter: Some(&mut filter),
            };
            let mut content = ExactReader {
                file: File::open(&path).unwrap(),
                left: announced,
                name: "f",
                failure: None,
            };
            assert!(packer.file("f", announced, &mut content).is_err());
            assert_eq!(content.failure.unwrap().code(), "source_changed");
        }
    }

    #[test]
    fn too_deep_or_too_long_is_refused_when_sending() {
        let dir = tempfile::tempdir().unwrap();
        let nested = |n: usize| (0..n).fold(PathBuf::new(), |p, _| p.join("d"));
        fs::create_dir_all(dir.path().join("ok").join(nested(31))).unwrap();
        fs::create_dir_all(dir.path().join("ko").join(nested(32))).unwrap();
        let (archive, _) = packed(&[dir.path().join("ok")]);
        extract(&archive, dir.path()).unwrap();
        let error = pack(&[dir.path().join("ko")], io::sink()).unwrap_err();
        assert_eq!(error.code(), "unsupported_name");
    }

    // --- hostile archives ---

    fn raw_header(name: &[u8], kind: u8, size: u64) -> Header {
        let mut header = Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name);
        header.set_entry_type(EntryType::new(kind));
        header.set_mode(0o777);
        header.set_uid(0);
        header.set_gid(0);
        header.set_size(size);
        header.set_cksum();
        header
    }

    /// One entry written byte by byte: nothing is checked, unlike `tar::Builder`.
    fn raw(name: impl AsRef<[u8]>, kind: u8, content: &[u8]) -> Vec<u8> {
        let mut out = raw_header(name.as_ref(), kind, content.len() as u64)
            .as_bytes()
            .to_vec();
        out.extend_from_slice(content);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
        out
    }

    fn link(name: &str, kind: u8, target: &str) -> Vec<u8> {
        let mut header = raw_header(name.as_bytes(), kind, 0);
        header.as_old_mut().linkname[..target.len()].copy_from_slice(target.as_bytes());
        header.set_cksum();
        header.as_bytes().to_vec()
    }

    fn long(name: &str, kind: u8, content: &[u8]) -> Vec<u8> {
        [
            raw("././@LongLink", b'L', &[name.as_bytes(), b"\0"].concat()),
            raw("transfert/x", kind, content),
        ]
        .concat()
    }

    fn file(name: impl AsRef<[u8]>) -> Vec<u8> {
        raw(name, b'0', b"pwned")
    }

    fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = raw("transfert", b'5', b"");
        out.extend(entries.concat());
        out.extend([0; 2 * BLOCK]);
        out
    }

    #[test]
    fn hostile_archive_never_escapes() {
        let world = tempfile::tempdir().unwrap();
        let inbox = world.path().join("home/inbox");
        write(world.path().join("home/victim"), "intact");
        fs::create_dir(&inbox).unwrap();
        // Also a folder that already has the wanted name.
        write(inbox.join("Reçu/mine"), "intact");
        let before = tree(world.path());

        let absolute = world
            .path()
            .join("home/absolute")
            .to_str()
            .unwrap()
            .to_owned();
        let victim = world
            .path()
            .join("home/victim")
            .to_str()
            .unwrap()
            .to_owned();
        let dir = |name: &str| raw(name, b'5', b"");
        let mut huge_name = raw_header(b"././@LongLink", b'L', 1 << 40)
            .as_bytes()
            .to_vec();
        huge_name.extend([b'a'; 4096]);
        let mut huge_pax = raw_header(b"pax", b'x', u64::MAX).as_bytes().to_vec();
        huge_pax.extend([b'a'; 4096]);
        let mut bad_checksum = file("transfert/a");
        bad_checksum[0] = b'T';
        let mut dirty_padding = file("transfert/a");
        dirty_padding[BLOCK + 100] = 1;
        let mut with_prefix = Header::new_ustar();
        with_prefix.as_old_mut().name[..6].copy_from_slice(b"escape");
        with_prefix.as_ustar_mut().unwrap().prefix[..12].copy_from_slice(b"transfert/..");
        with_prefix.set_size(0);
        with_prefix.set_cksum();
        let path_32 = format!("transfert{}", "/d".repeat(33));

        let unsafe_content = "unsafe_content";
        let cases: Vec<(&str, Vec<Vec<u8>>, &str)> = vec![
            ("parent", vec![file("transfert/../escape")], unsafe_content),
            (
                "parent twice",
                vec![file("transfert/../../escape")],
                unsafe_content,
            ),
            ("parent only", vec![dir("transfert/..")], unsafe_content),
            (
                "parent in the middle",
                vec![dir("transfert/a"), file("transfert/a/../../../escape")],
                unsafe_content,
            ),
            (
                "parent in a long name",
                vec![long(
                    &format!("transfert/{}/../../escape", "a".repeat(120)),
                    b'0',
                    b"",
                )],
                unsafe_content,
            ),
            (
                "ustar prefix",
                vec![with_prefix.as_bytes().to_vec()],
                unsafe_content,
            ),
            ("absolute", vec![file(&absolute)], unsafe_content),
            (
                "absolute long name",
                vec![long(&absolute, b'0', b"")],
                unsafe_content,
            ),
            (
                "absolute after the root",
                vec![file(format!("transfert/{absolute}"))],
                unsafe_content,
            ),
            ("outside the root", vec![file("escape")], unsafe_content),
            (
                "root as a prefix",
                vec![file("transfertx/escape")],
                unsafe_content,
            ),
            ("root glued", vec![file("transfertescape")], unsafe_content),
            ("root is a file", vec![file("transfert")], unsafe_content),
            ("dot", vec![file("transfert/./a")], unsafe_content),
            (
                "empty component",
                vec![file("transfert//a")],
                unsafe_content,
            ),
            (
                "file with a final slash",
                vec![file("transfert/a/")],
                unsafe_content,
            ),
            ("empty name", vec![file("")], unsafe_content),
            (
                "symlink, then through it",
                vec![link("transfert/l", b'2', ".."), file("transfert/l/escape")],
                unsafe_content,
            ),
            (
                "symlink alone",
                vec![link("transfert/l", b'2', &victim)],
                unsafe_content,
            ),
            (
                "hard link",
                vec![link("transfert/l", b'1', &victim)],
                unsafe_content,
            ),
            ("fifo", vec![raw("transfert/f", b'6', b"")], unsafe_content),
            (
                "character device",
                vec![raw("transfert/c", b'3', b"")],
                unsafe_content,
            ),
            (
                "block device",
                vec![raw("transfert/b", b'4', b"")],
                unsafe_content,
            ),
            (
                "contiguous",
                vec![raw("transfert/c", b'7', b"x")],
                unsafe_content,
            ),
            (
                "unknown type",
                vec![raw("transfert/c", b'Z', b"x")],
                unsafe_content,
            ),
            (
                "sparse",
                vec![raw("transfert/s", b'S', b"x")],
                unsafe_content,
            ),
            (
                "PAX path",
                vec![
                    raw("pax", b'x', b"20 path=../../escape\n"),
                    file("transfert/a"),
                ],
                unsafe_content,
            ),
            (
                "PAX global",
                vec![raw("pax", b'g', b"20 path=../../escape\n")],
                unsafe_content,
            ),
            (
                "long link name",
                vec![
                    raw("././@LongLink", b'K', b"../../victim\0"),
                    file("transfert/a"),
                ],
                unsafe_content,
            ),
            ("huge long name", vec![huge_name], unsafe_content),
            ("huge PAX", vec![huge_pax], unsafe_content),
            (
                "two long names",
                vec![
                    raw("L", b'L', b"transfert/a\0"),
                    long("transfert/b", b'0', b""),
                ],
                unsafe_content,
            ),
            (
                "long name alone",
                vec![raw("L", b'L', b"transfert/a\0")],
                "corrupted",
            ),
            (
                "long name without NUL",
                vec![raw("L", b'L', b"transfert/a")],
                "corrupted",
            ),
            ("empty long name", vec![raw("L", b'L', b"")], "corrupted"),
            (
                "NUL in a long name",
                vec![long("transfert/a\0b", b'0', b"")],
                unsafe_content,
            ),
            (
                "component too long",
                vec![long(&format!("transfert/{}", "a".repeat(256)), b'0', b"")],
                unsafe_content,
            ),
            ("too deep", vec![dir(&path_32)], unsafe_content),
            (
                "control character",
                vec![file("transfert/a\x1b[2J")],
                unsafe_content,
            ),
            ("newline", vec![file("transfert/a\nb")], unsafe_content),
            ("not UTF-8", vec![file(b"transfert/a\xff")], unsafe_content),
            (
                "direction override",
                vec![file("transfert/a\u{202e}gpj.exe")],
                unsafe_content,
            ),
            (
                "direction isolate",
                vec![file("transfert/a\u{2066}b")],
                unsafe_content,
            ),
            ("AppleDouble", vec![file("transfert/._a")], unsafe_content),
            (
                "folder with content",
                vec![raw("transfert/d", b'5', b"x")],
                unsafe_content,
            ),
            (
                "parent not declared",
                vec![file("transfert/a/b")],
                unsafe_content,
            ),
            (
                "file used as a folder",
                vec![file("transfert/a"), file("transfert/a/b")],
                unsafe_content,
            ),
            (
                "resource fork",
                vec![file("transfert/a"), file("transfert/a/..NamedFork/rsrc")],
                unsafe_content,
            ),
            (
                "same file twice",
                vec![file("transfert/a"), file("transfert/a")],
                "name_collision",
            ),
            (
                "folder over a file",
                vec![file("transfert/a"), dir("transfert/a")],
                "name_collision",
            ),
            (
                "file over a folder",
                vec![dir("transfert/a"), file("transfert/a")],
                "name_collision",
            ),
            ("bad checksum", vec![bad_checksum], "corrupted"),
            ("data in the padding", vec![dirty_padding], "corrupted"),
            (
                "size over the limit",
                vec![raw_header(b"transfert/a", b'0', 1 << 40)
                    .as_bytes()
                    .to_vec()],
                "too_large",
            ),
            (
                "size overflow",
                vec![
                    file("transfert/a"),
                    raw_header(b"transfert/b", b'0', u64::MAX)
                        .as_bytes()
                        .to_vec(),
                ],
                "too_large",
            ),
        ];
        for (what, entries, code) in cases {
            // A valid file first: it must disappear with the rest.
            let entries = [vec![file("transfert/first")], entries].concat();
            let error = extract(&archive(&entries), &inbox).expect_err(what);
            assert_eq!(error.code(), code, "{what}: {error}");
            assert_eq!(tree(world.path()), before, "{what}: something was written");
        }
        assert_eq!(
            fs::read(world.path().join("home/victim")).unwrap(),
            b"intact"
        );
        assert_eq!(fs::read(inbox.join("Reçu/mine")).unwrap(), b"intact");

        // Control: the same hand-made format is accepted without an attack, never executable.
        let good = archive(&[
            file("transfert/first"),
            dir("transfert/d"),
            long(&format!("transfert/d/{}", "a".repeat(200)), b'0', b"ok"),
        ]);
        let received = extract(&good, &inbox).unwrap();
        assert_eq!(received.folder, inbox.join("Reçu 2"));
        assert_eq!(received.files.len(), 2);
        let mode = fs::metadata(received.folder.join("first")).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o600);
    }

    #[test]
    fn end_of_archive_is_strict() {
        let inbox = tempfile::tempdir().unwrap();
        let refused = |bytes: &[u8]| {
            let code = extract(bytes, inbox.path()).unwrap_err().code();
            assert!(tree(inbox.path()).is_empty());
            code
        };
        let good = archive(&[file("transfert/a")]);
        for cut in [0, 1, 511, 512, 1024, 1030, 1536, 2048, good.len() - 1] {
            assert_eq!(refused(&good[..cut]), "truncated", "{cut}");
        }
        assert_eq!(refused(&[0; 4096]), "corrupted");
        assert_eq!(
            refused(&[good.clone(), vec![0, 0, 1]].concat()),
            "corrupted"
        );
        // A second archive after the end.
        assert_eq!(refused(&[good.clone(), good.clone()].concat()), "corrupted");
        // Only one zero block.
        let one = [&good[..good.len() - 512], &file("transfert/b")].concat();
        assert_eq!(refused(&one), "corrupted");
        let endless = (&good[..]).chain(io::repeat(0));
        let error = unpack(endless, inbox.path(), "x", Limits::new(1000), |_| {}).unwrap_err();
        assert_eq!(error.code(), "corrupted");
        extract(&good, inbox.path()).unwrap();
    }

    #[test]
    fn limits_apply_to_the_total() {
        let inbox = tempfile::tempdir().unwrap();
        let bytes = archive(&[
            file("transfert/a"),
            file("transfert/b"),
            raw("transfert/d", b'5', b""),
        ]);
        let run = |max_bytes, max_entries| {
            let limits = Limits {
                max_bytes,
                max_entries,
            };
            unpack(&bytes[..], inbox.path(), "x", limits, |_| {}).map_err(|e| e.code())
        };
        assert_eq!(run(9, 100).unwrap_err(), "too_large");
        assert_eq!(run(10, 3).unwrap_err(), "too_many_entries");
        assert!(tree(inbox.path()).is_empty());
        assert_eq!(run(10, 4).unwrap().bytes, 10);
        assert_eq!(Limits::new(1).max_entries, 100_000);
    }

    #[test]
    fn existing_folders_are_never_replaced() {
        let inbox: TempDir = tempfile::tempdir().unwrap();
        let bytes = archive(&[file("transfert/a")]);
        fs::create_dir(inbox.path().join("Reçu")).unwrap();
        fs::write(inbox.path().join("Reçu 2"), "").unwrap();
        symlink("/nonexistent", inbox.path().join("Reçu 3")).unwrap();
        let received = extract(&bytes, inbox.path()).unwrap();
        assert_eq!(received.folder, inbox.path().join("Reçu 4"));
        assert_eq!(
            tree(inbox.path()),
            ["Reçu 2", "Reçu 3", "Reçu 4/", "Reçu 4/a", "Reçu/"]
        );
        for bad in ["", ".", "..", "a/b", "/tmp/x", "a\0"] {
            let result = unpack(&bytes[..], inbox.path(), bad, Limits::new(1000), |_| {});
            assert_eq!(result.unwrap_err().code(), "unsafe_content", "{bad:?}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn received_items_are_quarantined() {
        let inbox = tempfile::tempdir().unwrap();
        let received = extract(&archive(&[file("transfert/a")]), inbox.path()).unwrap();
        for path in [received.folder.clone(), received.folder.join("a")] {
            let out = std::process::Command::new("/usr/bin/xattr")
                .args(["-p", "com.apple.quarantine"])
                .arg(&path)
                .output()
                .unwrap();
            let value = String::from_utf8(out.stdout).unwrap();
            assert!(
                value.starts_with("0083;") && value.contains(";Parabellum;"),
                "{value}"
            );
        }
    }
}
