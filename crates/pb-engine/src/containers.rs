//! Container expansion: ZIP, tar, gzip (in memory, streaming, with zip-bomb limits) everywhere;
//! DMG (`hdiutil attach -readonly -nobrowse`) and PKG (`pkgutil --expand-full`) on macOS.
//!
//! Limits (shared by all nesting levels of one top-level container, see [`Budget`]):
//! entry count, total uncompressed bytes, nesting depth; a member whose uncompressed size exceeds
//! 100× its compressed size (and 1 MiB) is a suspected zip bomb: only the part read before the
//! ratio is crossed is analysed. The ZIP central directory's declared entry count is checked
//! *before* parsing it, so a crafted directory cannot make the parser allocate millions of entries.
//!
//! An archive is Clean only if all of its members were analysed (audit AN-6). A faulty ZIP member
//! (suspected bomb, bad CRC, encrypted, unreadable entry) is skipped or analysed as far as it could
//! be read, and the next members are still analysed. Any content left unanalysed marks the
//! container Suspicious, never quarantined and never cached:
//! - `Parabellum.Evasion.ArchiveIncomplete`: a limit (entries, size, bomb ratio, member larger than
//!   what is held in memory), an encrypted / unsupported member, an archive that cannot be expanded;
//! - `Parabellum.Evasion.ArchiveInterrupted`: corrupt data (bad CRC, broken tar / gzip stream,
//!   unreadable ZIP structure), the rest of the archive is out of reach.
//!
//! Only cancellation and platform restrictions (DMG / PKG off macOS) are plain notes.

use crate::hashdb::Digest;
use crate::{
    filetype, Analysis, Budget, ContentInfo, Ctx, Detection, DetectionEngine, Engine, Rollup,
    Severity, IN_MEMORY_LIMIT,
};
use pb_core::model::{FileKind, ScanReport};
use sha2::{Digest as _, Sha256};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Uncompressed/compressed ratio above which a member is a suspected bomb.
const BOMB_RATIO: u64 = 100;
/// Members smaller than this are never considered bombs (tiny files compress extremely well).
const BOMB_MIN_BYTES: u64 = 1024 * 1024;
const READ_CHUNK: usize = 256 * 1024;

fn is_bomb(uncompressed: u64, compressed: u64) -> bool {
    uncompressed > BOMB_MIN_BYTES && uncompressed / compressed.max(1) > BOMB_RATIO
}

/// A member as far as it could be read.
struct Member {
    /// First `keep` bytes.
    data: Vec<u8>,
    /// SHA-256 of the whole member, only when it was read to its end without error.
    digest: Option<Digest>,
    /// Bytes read.
    total: u64,
    /// Stopped at `max_total` (archive size budget).
    cut: bool,
    /// Stopped by the streaming bomb check.
    bomb: Option<String>,
    /// Stopped by a read error (bad CRC, corrupt data, truncated stream).
    error: Option<String>,
    /// Last [`filetype::TAIL_LEN`] bytes read (DMG trailer of a member larger than `data`).
    tail: Vec<u8>,
}

impl Member {
    /// Trailer to type the member by, when `data` does not reach its end.
    fn tail(&self) -> Option<&[u8]> {
        ((self.data.len() as u64) < self.total).then_some(self.tail.as_slice())
    }
}

/// Keeps the last [`filetype::TAIL_LEN`] bytes of a stream in `tail`.
fn push_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    let max = filetype::TAIL_LEN;
    if chunk.len() >= max {
        tail.clear();
        tail.extend_from_slice(&chunk[chunk.len() - max..]);
    } else {
        tail.extend_from_slice(chunk);
        if tail.len() > max {
            tail.drain(..tail.len() - max);
        }
    }
}

/// Reads a member: keeps the first `keep` bytes, hashes everything, stops after `max_total` bytes,
/// on a bomb ratio against `compressed`, or on a read error; what was read is always returned.
fn read_member_partial<R: Read>(
    r: &mut R,
    keep: u64,
    max_total: u64,
    compressed: Option<u64>,
) -> Member {
    let mut h = Sha256::new();
    let mut m = Member {
        data: Vec::new(),
        digest: None,
        total: 0,
        cut: false,
        bomb: None,
        error: None,
        tail: Vec::new(),
    };
    let mut buf = vec![0u8; READ_CHUNK];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let msg = e.to_string();
                if msg.starts_with("zip bomb") {
                    m.bomb = Some(msg); // gzip stream guard ([`BombGuard`])
                } else {
                    m.error = Some(msg);
                }
                return m;
            }
        };
        let room = keep.saturating_sub(m.data.len() as u64) as usize;
        if m.total + n as u64 > max_total {
            let allowed = (max_total - m.total) as usize;
            m.data.extend_from_slice(&buf[..allowed.min(room)]);
            push_tail(&mut m.tail, &buf[..allowed]);
            m.total = max_total;
            m.cut = true;
            return m;
        }
        m.total += n as u64;
        h.update(&buf[..n]);
        m.data.extend_from_slice(&buf[..n.min(room)]);
        push_tail(&mut m.tail, &buf[..n]);
        if let Some(c) = compressed {
            if is_bomb(m.total, c) {
                m.bomb = Some(format!(
                    "zip bomb suspected: more than {} bytes from {c} compressed (ratio > {BOMB_RATIO})",
                    m.total
                ));
                return m;
            }
        }
    }
    m.digest = Some(h.finalize().into());
    m
}

/// [`read_member_partial`] as a result: bomb or read error = `Err`; stopped at `max_total` =
/// digest `None`.
#[cfg(test)]
fn read_member<R: Read>(
    r: &mut R,
    keep: u64,
    max_total: u64,
    compressed: Option<u64>,
) -> Result<(Vec<u8>, Option<Digest>, u64), String> {
    let m = read_member_partial(r, keep, max_total, compressed);
    match (m.bomb, m.error) {
        (Some(e), _) | (None, Some(e)) => Err(e),
        (None, None) => Ok((m.data, m.digest, m.total)),
    }
}

/// Reader counting decompressed bytes, failing on a bomb ratio against `compressed`.
struct BombGuard<R: Read> {
    inner: R,
    count: u64,
    compressed: u64,
}

impl<R: Read> Read for BombGuard<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        if is_bomb(self.count, self.compressed) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "zip bomb suspected: {} bytes from {} compressed (ratio > {BOMB_RATIO})",
                    self.count, self.compressed
                ),
            ));
        }
        Ok(n)
    }
}

/// Entry count declared by the ZIP end-of-central-directory record (ZIP64 aware), without parsing
/// the central directory. `None` when no EOCD is found.
pub(crate) fn zip_declared_entries<R: Read + Seek>(r: &mut R) -> Option<u64> {
    let len = r.seek(SeekFrom::End(0)).ok()?;
    let tail_len = len.min(65_557);
    r.seek(SeekFrom::Start(len - tail_len)).ok()?;
    let mut tail = vec![0u8; tail_len as usize];
    r.read_exact(&mut tail).ok()?;
    let _ = r.seek(SeekFrom::Start(0));
    let pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let total = u16::from_le_bytes([*tail.get(pos + 10)?, *tail.get(pos + 11)?]);
    if total != 0xffff {
        return Some(u64::from(total));
    }
    let loc = pos.checked_sub(20)?;
    if tail.get(loc..loc + 4)? != b"PK\x06\x07" {
        return Some(u64::from(total));
    }
    let mut off = [0u8; 8];
    off.copy_from_slice(tail.get(loc + 8..loc + 16)?);
    let off = u64::from_le_bytes(off);
    r.seek(SeekFrom::Start(off)).ok()?;
    let mut rec = [0u8; 56];
    let ok = r.read_exact(&mut rec).is_ok();
    let _ = r.seek(SeekFrom::Start(0));
    if !ok || &rec[0..4] != b"PK\x06\x06" {
        return None;
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&rec[32..40]);
    Some(u64::from_le_bytes(n))
}

/// What a container left unanalysed (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gap {
    /// Cancellation, platform restriction: verdict unchanged.
    Note,
    /// A limit or an unreadable (encrypted, unsupported) member: some content was not analysed.
    Incomplete,
    /// Corrupt data: the rest of the member or of the archive is out of reach.
    Interrupted,
}

/// Gaps of one container: bounded notes, and which detections they call for.
#[derive(Default)]
pub(crate) struct Gaps {
    notes: Vec<String>,
    more: usize,
    incomplete: bool,
    interrupted: bool,
}

impl Gaps {
    const MAX_NOTES: usize = 4;

    fn add(&mut self, gap: Gap, msg: impl Into<String>) {
        match gap {
            Gap::Note => {}
            Gap::Incomplete => self.incomplete = true,
            Gap::Interrupted => self.interrupted = true,
        }
        if self.notes.len() < Self::MAX_NOTES {
            self.notes.push(msg.into());
        } else {
            self.more += 1;
        }
    }

    /// Records what a member read left out; `true` when the stream broke (nothing after it can be
    /// reached in a tar / gzip stream).
    fn member(&mut self, name: &str, m: &Member, max_file_size: u64) -> bool {
        if let Some(e) = &m.bomb {
            self.add(
                Gap::Incomplete,
                format!(
                    "{name}: {e}: only the first {} bytes analysed",
                    m.data.len()
                ),
            );
        }
        if let Some(e) = &m.error {
            self.add(
                Gap::Interrupted,
                format!(
                    "{name}: {e}: only the first {} bytes analysed",
                    m.data.len()
                ),
            );
        }
        if m.cut {
            self.add(
                Gap::Incomplete,
                format!("archive size limit reached at {name}: rest not analysed"),
            );
        } else if m.bomb.is_none() && m.error.is_none() {
            if m.total > max_file_size {
                self.add(
                    Gap::Incomplete,
                    format!("{name}: larger than max_file_size, not fully analysed"),
                );
            } else if (m.data.len() as u64) < m.total {
                // Same treatment as a large file on disk: full SHA-256, rules on the first
                // IN_MEMORY_LIMIT bytes, a plain note. A nested container, though, cannot be
                // expanded from a prefix: its content stays unanalysed.
                let head = &m.data[..m.data.len().min(filetype::HEAD_LEN)];
                let mib = IN_MEMORY_LIMIT / (1024 * 1024);
                if is_expandable(filetype::detect(head, m.tail(), Path::new(name)), head) {
                    self.add(
                        Gap::Incomplete,
                        format!("{name}: nested archive larger than {mib} MiB, not expanded"),
                    );
                } else {
                    self.add(
                        Gap::Note,
                        format!("{name}: larger than {mib} MiB, rules on the first {mib} MiB only"),
                    );
                }
            }
        }
        m.error.is_some() || m.bomb.is_some()
    }

    fn apply(self, a: &mut Analysis) {
        if self.notes.is_empty() {
            return;
        }
        let mut msg = self.notes.join("; ");
        if self.more > 0 {
            msg.push_str(&format!("; {} more", self.more));
        }
        // The note also keeps the verdict out of the caches.
        a.note(msg);
        // Content left unanalysed is a known way to hide a payload (audit AN-6). Suspicious, never
        // quarantined.
        if self.incomplete {
            a.own.push(gap_detection(
                "Parabellum.Evasion.ArchiveIncomplete",
                "archive analysée en partie (limite, membre chiffré ou trop gros), une partie du contenu n'a pas été analysée",
            ));
        }
        if self.interrupted {
            a.own.push(gap_detection(
                "Parabellum.Evasion.ArchiveInterrupted",
                "archive illisible jusqu'au bout, une partie du contenu n'a pas été analysée",
            ));
        }
    }
}

/// Whether a member of this kind and head would be expanded (see `scan_container`).
fn is_expandable(kind: FileKind, head: &[u8]) -> bool {
    match kind {
        FileKind::Zip | FileKind::Dmg | FileKind::Pkg => true,
        FileKind::Archive => {
            head.starts_with(&[0x1f, 0x8b]) || head.get(257..262) == Some(b"ustar")
        }
        _ => false,
    }
}

fn gap_detection(name: &str, details: &str) -> Detection {
    Detection {
        engine: DetectionEngine::Heuristic,
        name: name.into(),
        severity: Severity::Medium,
        confidence: 0.5,
        details: Some(details.into()),
    }
}

/// Whether the engine fingerprinted the on-disk file at `path` (`size` bytes) only in part (start,
/// end, size: see `partial_hash` in the crate root), so its digest is not a SHA-256 of the content.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn fingerprint_is_partial(path: &Path, size: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) => crate::partial_hash(size, m.blocks().saturating_mul(512)),
        Err(_) => true,
    }
}

/// Bytes of a member held in memory and analysed (the rest is only hashed).
fn member_keep() -> u64 {
    IN_MEMORY_LIMIT
}

fn clean_member_name(raw: &str) -> String {
    let s = raw.trim_start_matches("./").trim_start_matches('/');
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Parsed `hdiutil attach -plist` output: (device entries, mount points).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_hdiutil_attach(stdout: &[u8]) -> Option<(Vec<String>, Vec<PathBuf>)> {
    // The plist may be preceded by other text (e.g. a license agreement).
    let start = stdout
        .windows(5)
        .position(|w| w == b"<?xml")
        .or_else(|| stdout.windows(6).position(|w| w == b"<plist"))?;
    let end = stdout.windows(8).rposition(|w| w == b"</plist>")? + 8;
    let v = plist::Value::from_reader_xml(Cursor::new(stdout.get(start..end)?)).ok()?;
    let entities = v.as_dictionary()?.get("system-entities")?.as_array()?;
    let mut devs = Vec::new();
    let mut mounts = Vec::new();
    for e in entities {
        let Some(d) = e.as_dictionary() else { continue };
        if let Some(dev) = d.get("dev-entry").and_then(|x| x.as_string()) {
            devs.push(dev.to_owned());
        }
        if let Some(m) = d.get("mount-point").and_then(|x| x.as_string()) {
            mounts.push(PathBuf::from(m));
        }
    }
    Some((devs, mounts))
}

impl Engine {
    /// Expands `data` (or the on-disk file) if it is a container, scanning every member.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_container<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        a: &mut Analysis,
        kind: FileKind,
        data: &[u8],
        info: &ContentInfo<'_>,
        depth: u32,
        budget: &mut Budget,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        let container = a.report.path.clone();
        let mut rollup = Rollup::default();
        let mut gaps = Gaps::default();
        let g = &mut gaps;
        match kind {
            FileKind::Zip => {
                if !info.truncated {
                    self.zip_members(
                        ctx,
                        Cursor::new(data),
                        &container,
                        depth,
                        budget,
                        &mut rollup,
                        g,
                        sink,
                    )
                } else if let Some(p) = info.disk_path {
                    match std::fs::File::open(p) {
                        Ok(f) => self.zip_members(
                            ctx,
                            io::BufReader::new(f),
                            &container,
                            depth,
                            budget,
                            &mut rollup,
                            g,
                            sink,
                        ),
                        Err(e) => g.add(Gap::Incomplete, format!("cannot reopen archive: {e}")),
                    }
                } else {
                    g.add(Gap::Incomplete, "archive too large to expand in memory");
                }
            }
            FileKind::Archive => {
                let head = &data[..data.len().min(filetype::HEAD_LEN)];
                let is_gzip = head.starts_with(&[0x1f, 0x8b]);
                let is_tar = head.get(257..262) == Some(b"ustar");
                if !(is_gzip || is_tar) {
                    // bzip2 / xz / 7z / rar: left to ClamAV
                } else if !info.truncated {
                    self.tar_gz_members(
                        ctx,
                        Cursor::new(data),
                        is_gzip,
                        info.size,
                        &container,
                        depth,
                        budget,
                        &mut rollup,
                        g,
                        sink,
                    )
                } else if let Some(p) = info.disk_path {
                    match std::fs::File::open(p) {
                        Ok(f) => self.tar_gz_members(
                            ctx,
                            io::BufReader::new(f),
                            is_gzip,
                            info.size,
                            &container,
                            depth,
                            budget,
                            &mut rollup,
                            g,
                            sink,
                        ),
                        Err(e) => g.add(Gap::Incomplete, format!("cannot reopen archive: {e}")),
                    }
                } else {
                    g.add(Gap::Incomplete, "archive too large to expand in memory");
                }
            }
            FileKind::Dmg | FileKind::Pkg
                if (kind == FileKind::Dmg && ctx.opts.mount_dmg)
                    || (kind == FileKind::Pkg && ctx.opts.expand_pkg) =>
            {
                let res = self.disk_image(
                    ctx,
                    data,
                    info,
                    kind == FileKind::Dmg,
                    &container,
                    depth,
                    budget,
                    &mut rollup,
                    g,
                    sink,
                );
                if let Err(e) = res {
                    // Off macOS the image is only scanned as a raw file (platform restriction).
                    let gap = if cfg!(target_os = "macos") {
                        Gap::Incomplete
                    } else {
                        Gap::Note
                    };
                    g.add(gap, e);
                }
            }
            _ => {}
        }
        gaps.apply(a);
        a.members = rollup;
    }

    #[allow(clippy::too_many_arguments)]
    fn zip_members<'e, R: Read + Seek>(
        &'e self,
        ctx: &mut Ctx<'e>,
        mut reader: R,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        if let Some(n) = zip_declared_entries(&mut reader) {
            if n > u64::from(budget.entries) {
                gaps.add(
                    Gap::Incomplete,
                    format!(
                        "archive declares {n} entries (limit {}): not expanded",
                        budget.entries
                    ),
                );
                return;
            }
        }
        let mut zip = match zip::ZipArchive::new(reader) {
            Ok(z) => z,
            Err(e) => {
                gaps.add(Gap::Interrupted, format!("zip: {e}"));
                return;
            }
        };
        for i in 0..zip.len() {
            if ctx.cancelled() {
                return;
            }
            if budget.bytes == 0 {
                gaps.add(Gap::Incomplete, "archive size limit reached");
                return;
            }
            // ZIP members are addressed through the central directory: a faulty one is skipped and
            // the next ones are still read (audit AN-6).
            let mut f = match zip.by_index(i) {
                Ok(f) => f,
                Err(zip::result::ZipError::UnsupportedArchive(m)) => {
                    // Encrypted or unsupported method: content we cannot read.
                    gaps.add(Gap::Incomplete, format!("entry {i}: {m}: not analysed"));
                    continue;
                }
                Err(e) => {
                    gaps.add(
                        Gap::Interrupted,
                        format!("zip entry {i}: {e}: not analysed"),
                    );
                    continue;
                }
            };
            if f.is_dir() || f.is_symlink() {
                continue;
            }
            if !budget.take_entry() {
                gaps.add(Gap::Incomplete, "archive entry limit reached");
                return;
            }
            // A name that does not decode must not let the member skip the scan.
            let raw_name = match f.name() {
                Ok(n) => n.into_owned(),
                Err(_) => String::from_utf8_lossy(f.name_raw()).into_owned(),
            };
            let name = clean_member_name(&raw_name);
            let (declared, compressed) = (f.size(), f.compressed_size());
            if is_bomb(declared, compressed) {
                // The streaming check below stops at the ratio; the head read so far is analysed.
                gaps.add(Gap::Incomplete, format!("zip bomb suspected: {name} declares {declared} bytes from {compressed} compressed (ratio > {BOMB_RATIO})"));
            }
            let m = read_member_partial(&mut f, member_keep(), budget.bytes, Some(compressed));
            drop(f);
            gaps.member(&name, &m, ctx.opts.max_file_size);
            self.emit_member(ctx, container, &name, m, depth, budget, rollup, sink);
        }
    }

    /// Analyses what was read of a member and rolls it up into `container`.
    #[allow(clippy::too_many_arguments)]
    fn emit_member<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        container: &str,
        name: &str,
        m: Member,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        budget.take_bytes(m.total);
        let report = self.analyze_member(
            ctx,
            format!("{container}!/{name}"),
            &m.data,
            m.total,
            m.digest,
            m.tail().map(<[u8]>::to_vec),
            depth + 1,
            budget,
            sink,
        );
        rollup.add(&report, container);
        sink(report);
    }

    #[allow(clippy::too_many_arguments)]
    fn tar_gz_members<'e, R: Read>(
        &'e self,
        ctx: &mut Ctx<'e>,
        reader: R,
        is_gzip: bool,
        compressed_size: u64,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        if !is_gzip {
            return self.tar_members(ctx, reader, container, depth, budget, rollup, gaps, sink);
        }
        let mut dec = BombGuard {
            inner: flate2::read::MultiGzDecoder::new(reader),
            count: 0,
            compressed: compressed_size,
        };
        let mut first = vec![0u8; filetype::HEAD_LEN];
        let n = match filetype::read_up_to(&mut dec, &mut first) {
            Ok(n) => n,
            Err(e) => {
                gaps.add(Gap::Interrupted, format!("gzip: {e}"));
                return;
            }
        };
        first.truncate(n);
        let chained = Cursor::new(first.clone()).chain(dec);
        if first.get(257..262) == Some(b"ustar") {
            return self.tar_members(ctx, chained, container, depth, budget, rollup, gaps, sink);
        }
        // Single gzip member: `name.gz` -> `name`.
        if !budget.take_entry() {
            gaps.add(Gap::Incomplete, "archive entry limit reached");
            return;
        }
        let base = Path::new(container.rsplit("!/").next().unwrap_or(container))
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let inner = base
            .strip_suffix(".gz")
            .or_else(|| base.strip_suffix(".gzip"))
            .filter(|s| !s.is_empty())
            .unwrap_or("data")
            .to_owned();
        let mut chained = chained;
        let m = read_member_partial(&mut chained, member_keep(), budget.bytes, None);
        gaps.member(&inner, &m, ctx.opts.max_file_size);
        self.emit_member(ctx, container, &inner, m, depth, budget, rollup, sink);
    }

    #[allow(clippy::too_many_arguments)]
    fn tar_members<'e, R: Read>(
        &'e self,
        ctx: &mut Ctx<'e>,
        reader: R,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        // A tar stream has no index: once an entry fails to read, the following ones cannot be
        // reached, so a read error ends the archive (what was read is still analysed).
        let mut ar = tar::Archive::new(reader);
        let entries = match ar.entries() {
            Ok(e) => e,
            Err(e) => {
                gaps.add(Gap::Interrupted, format!("tar: {e}"));
                return;
            }
        };
        for entry in entries {
            if ctx.cancelled() {
                return;
            }
            let mut entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    gaps.add(Gap::Interrupted, format!("tar: {e}"));
                    return;
                }
            };
            if !tar_entry_has_content(entry.header().entry_type()) {
                continue;
            }
            if budget.bytes == 0 {
                gaps.add(Gap::Incomplete, "archive size limit reached");
                return;
            }
            if !budget.take_entry() {
                gaps.add(Gap::Incomplete, "archive entry limit reached");
                return;
            }
            let name = entry
                .path()
                .map(|p| clean_member_name(&p.to_string_lossy()))
                .unwrap_or_else(|_| "?".into());
            let m = read_member_partial(&mut entry, member_keep(), budget.bytes, None);
            let broken = gaps.member(&name, &m, ctx.opts.max_file_size);
            self.emit_member(ctx, container, &name, m, depth, budget, rollup, sink);
            if broken {
                return;
            }
        }
    }

    /// Scans every regular file under `root` (mounted DMG volume, expanded PKG) as members of
    /// `container`, without following symlinks. A walk error (corrupt catalogue, path longer than
    /// `PATH_MAX`, unreadable directory) or a member that could not be read leaves content
    /// unanalysed: recorded in `gaps` (Suspicious), like the size / entry limits.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn disk_tree_members<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        root: &Path,
        container: &str,
        prefix: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) {
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            if ctx.cancelled() {
                return;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    let at = e
                        .path()
                        .and_then(|p| p.strip_prefix(root).ok())
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let msg = e
                        .io_error()
                        .map(|io| io.to_string())
                        .unwrap_or_else(|| e.to_string());
                    gaps.add(
                        Gap::Interrupted,
                        format!("cannot walk {at:?}: {msg}: not analysed"),
                    );
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if budget.bytes == 0 {
                gaps.add(Gap::Incomplete, "archive size limit reached");
                return;
            }
            if !budget.take_entry() {
                gaps.add(Gap::Incomplete, "archive entry limit reached");
                return;
            }
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .into_owned();
            let display = if prefix.is_empty() {
                format!("{container}!/{rel}")
            } else {
                format!("{container}!/{prefix}/{rel}")
            };
            let mut a = self.analyze_disk(ctx, entry.path(), display, depth + 1, budget, sink);
            budget.take_bytes(a.report.size);
            a.finalize();
            if a.report.sha256.is_none() {
                // Not even hashed (cannot open / stat / read): nothing of it was analysed.
                gaps.add(
                    Gap::Incomplete,
                    format!(
                        "{rel}: {}: not analysed",
                        a.report.error.as_deref().unwrap_or("unreadable")
                    ),
                );
            } else if a.report.size > ctx.opts.max_file_size {
                gaps.add(
                    Gap::Incomplete,
                    format!("{rel}: larger than max_file_size, not fully analysed"),
                );
            }
            rollup.add(&a.report, container);
            sink(a.report);
        }
    }

    /// DMG (`dmg = true`) or PKG expansion; needs an on-disk file (members are copied to a temp file).
    #[allow(clippy::too_many_arguments)]
    #[cfg(target_os = "macos")]
    fn disk_image<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        data: &[u8],
        info: &ContentInfo<'_>,
        dmg: bool,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) -> Result<(), String> {
        use std::io::Write;
        let tmp_dir = self.paths.tmp_dir();
        std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("tmp dir: {e}"))?;
        // Members of an archive are copied to a temp file (removed on drop) for hdiutil / pkgutil.
        let copy = match info.disk_path {
            Some(_) => None,
            None => {
                if info.truncated {
                    return Err("disk image too large to copy out of the archive".into());
                }
                let mut f = tempfile::Builder::new()
                    .prefix("member-")
                    .tempfile_in(&tmp_dir)
                    .map_err(|e| format!("temp file: {e}"))?;
                f.write_all(data)
                    .and_then(|_| f.flush())
                    .map_err(|e| format!("temp file: {e}"))?;
                Some(f)
            }
        };
        let path: &Path = match (info.disk_path, copy.as_ref()) {
            (Some(p), _) => p,
            (None, Some(f)) => f.path(),
            (None, None) => return Err("no file to expand".into()),
        };
        if dmg {
            self.dmg_members(ctx, path, container, depth, budget, rollup, gaps, sink)
        } else {
            if info
                .disk_path
                .is_some_and(|p| fingerprint_is_partial(p, info.size))
            {
                // `info.digest` is then a partial fingerprint, not the SHA-256 of the content:
                // there is no way to tie the copy to what was analysed.
                return Err(
                    "partial fingerprint (very large or sparse package): not expanded".into(),
                );
            }
            self.pkg_members(
                ctx,
                path,
                info.size,
                info.digest,
                container,
                depth,
                budget,
                rollup,
                gaps,
                sink,
            )
        }
    }

    /// Non-macOS: DMG/PKG are only hashed and YARA-scanned as raw files.
    #[allow(clippy::too_many_arguments)]
    #[cfg(not(target_os = "macos"))]
    fn disk_image<'e>(
        &'e self,
        _ctx: &mut Ctx<'e>,
        _data: &[u8],
        _info: &ContentInfo<'_>,
        dmg: bool,
        _container: &str,
        _depth: u32,
        _budget: &mut Budget,
        _rollup: &mut Rollup,
        _gaps: &mut Gaps,
        _sink: &mut dyn FnMut(ScanReport),
    ) -> Result<(), String> {
        Err(format!(
            "{} expansion is macOS-only (scanned as a raw file)",
            if dmg { "DMG" } else { "PKG" }
        ))
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(target_os = "macos")]
    fn dmg_members<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        dmg: &Path,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) -> Result<(), String> {
        /// Always detaches what was attached, even on error or panic.
        struct Detach<'m>(&'m dyn crate::diskimage::DiskMounter, Vec<String>);
        impl Drop for Detach<'_> {
            fn drop(&mut self) {
                for target in &self.1 {
                    if self.0.detach(target) {
                        return;
                    }
                }
            }
        }

        let mount_root = self.work_dir();
        let local = crate::diskimage::LocalMounter;
        let mounter: &dyn crate::diskimage::DiskMounter = match &self.mounter {
            Some(m) => m.as_ref(),
            None => &local,
        };
        if ctx.cancelled() {
            return Ok(());
        }
        let attached = mounter.attach(dmg, &mount_root)?;
        let _guard = Detach(mounter, attached.detach_targets());
        let mounts = attached.mounts;
        if mounts.is_empty() {
            return Err("disk image has no mountable volume".into());
        }
        let multi = mounts.len() > 1;
        for m in &mounts {
            if !m.starts_with(&mount_root) {
                tracing::warn!(mount = %m.display(), "unexpected DMG mount point, not scanned");
                continue;
            }
            let prefix = if multi {
                m.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            self.disk_tree_members(
                ctx, m, container, &prefix, depth, budget, rollup, gaps, sink,
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(target_os = "macos")]
    fn pkg_members<'e>(
        &'e self,
        ctx: &mut Ctx<'e>,
        pkg: &Path,
        size: u64,
        digest: Option<Digest>,
        container: &str,
        depth: u32,
        budget: &mut Budget,
        rollup: &mut Rollup,
        gaps: &mut Gaps,
        sink: &mut dyn FnMut(ScanReport),
    ) -> Result<(), String> {
        use std::time::Duration;
        if size > ctx.opts.archive_max_total {
            return Err("package larger than the archive size limit: not expanded".into());
        }
        // Defense in depth: the untrusted package is expanded by `nobody` (when we are root), in
        // a fresh workspace, from a private copy it can read. The copy is created (O_EXCL |
        // O_NOFOLLOW) and fchown'd while the workspace is still root-only 0700; only then is the
        // workspace handed to `nobody`, so no link planted by `nobody` can redirect a root write
        // (audit AN-8). The workspace lives in the system temp dir because the daemon's own tmp/
        // is root-only (0700).
        let ids = crate::proc::unprivileged_ids();
        // The copy is bounded and must be the content that was analysed (`digest`).
        let input = crate::proc::CopyIn {
            name: "in.pkg",
            src: pkg,
            max_bytes: ctx.opts.archive_max_total,
            expected: digest,
        };
        let tmp = crate::proc::unprivileged_workspace_with(&std::env::temp_dir(), ids, &[input])
            .map_err(|e| format!("cannot prepare package copy: {e}"))?;
        let input = tmp.path().join("in.pkg");
        let dest = tmp.path().join("x");
        let mut cmd = crate::proc::background_command(Path::new("/usr/sbin/pkgutil"), true);
        crate::proc::drop_privileges(&mut cmd, ids);
        cmd.arg("--expand-full").arg(&input).arg(&dest);
        let out = crate::proc::run(
            cmd,
            None,
            Duration::from_secs(600),
            Some(ctx.cancel),
            256 * 1024,
        )
        .map_err(|e| format!("cannot run pkgutil: {e}"))?;
        if !out.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "pkgutil --expand-full failed: {}",
                err.lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("")
                    .trim()
            ));
        }
        self.disk_tree_members(ctx, &dest, container, "", depth, budget, rollup, gaps, sink);
        Ok(())
        // `tmp` is removed on drop.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdiutil_plist() {
        let out = br#"Software License Agreement blah
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>system-entities</key>
	<array>
		<dict>
			<key>content-hint</key><string>GUID_partition_scheme</string>
			<key>dev-entry</key><string>/dev/disk4</string>
			<key>potentially-mountable</key><false/>
		</dict>
		<dict>
			<key>content-hint</key><string>Apple_HFS</string>
			<key>dev-entry</key><string>/dev/disk4s1</string>
			<key>mount-point</key><string>/Library/Application Support/Parabellum/tmp/dmg.Ab12Cd</string>
			<key>potentially-mountable</key><true/>
		</dict>
	</array>
</dict>
</plist>
"#;
        let (devs, mounts) = parse_hdiutil_attach(out).unwrap();
        assert_eq!(devs, vec!["/dev/disk4", "/dev/disk4s1"]);
        assert_eq!(
            mounts,
            vec![PathBuf::from(
                "/Library/Application Support/Parabellum/tmp/dmg.Ab12Cd"
            )]
        );
        assert!(parse_hdiutil_attach(b"hdiutil: attach failed").is_none());
    }

    #[test]
    fn member_reader_limits() {
        let data = vec![7u8; 3 * 1024 * 1024];
        let (kept, digest, total) =
            read_member(&mut Cursor::new(&data), 1000, u64::MAX, None).unwrap();
        assert_eq!((kept.len(), total), (1000, data.len() as u64));
        assert_eq!(digest.unwrap(), <[u8; 32]>::from(Sha256::digest(&data)));
        let (_, digest, total) = read_member(&mut Cursor::new(&data), 10, 4096, None).unwrap();
        assert!(digest.is_none());
        assert_eq!(total, 4096);
        assert!(
            read_member(&mut Cursor::new(&data), 10, u64::MAX, Some(1000))
                .unwrap_err()
                .contains("zip bomb")
        );
        assert!(!is_bomb(500_000, 10));
        assert!(is_bomb(2 * 1024 * 1024, 10_000));
    }

    fn engine() -> (tempfile::TempDir, Engine) {
        let dir = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(dir.path().join("root"));
        for d in paths.all_dirs() {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(
            paths.signatures_dir().join("builtin.yar"),
            include_bytes!("../../../signatures/builtin.yar"),
        )
        .unwrap();
        let e = Engine::load(&paths, &pb_core::config::Config::default()).unwrap();
        (dir, e)
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            w.start_file(*name, o).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn bad_member_does_not_hide_the_rest() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        let eicar = crate::tests::EICAR;
        let decoy: &[u8] = b"decoy member whose stored bytes no longer match the CRC";
        let mut z = zip_of(&[("bad.txt", decoy), ("eicar.com", eicar)]);
        let at = z.windows(decoy.len()).position(|w| w == decoy).unwrap();
        z[at] ^= 0x20; // CRC in the headers is now wrong
        let p = dir.path().join("x.zip");
        std::fs::write(&p, &z).unwrap();
        let mut reports = Vec::new();
        e.scan_paths(
            std::slice::from_ref(&p),
            &crate::ScanOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            &mut |r| reports.push(r.clone()),
        );
        let ps = p.to_string_lossy();
        let member = reports
            .iter()
            .find(|r| r.path == format!("{ps}!/eicar.com"))
            .unwrap_or_else(|| panic!("member after the bad one not analysed: {reports:?}"));
        assert_eq!(member.verdict, Verdict::Malicious);
        // What was read of the bad member is still analysed.
        assert!(reports.iter().any(|r| r.path.ends_with("!/bad.txt")));
        let top = reports.iter().find(|r| r.path == ps).unwrap();
        assert_ne!(top.verdict, Verdict::Clean, "{top:?}");
        assert!(
            top.error.as_deref().is_some_and(|x| x.contains("bad.txt")),
            "{top:?}"
        );

        // Bad CRC alone: the archive is still not Clean (a member could not be verified).
        let mut z = zip_of(&[("bad.txt", decoy), ("ok.txt", b"fine")]);
        let at = z.windows(decoy.len()).position(|w| w == decoy).unwrap();
        z[at] ^= 0x20;
        std::fs::write(&p, &z).unwrap();
        let r = e.scan_file(&p, &crate::ScanOptions::default());
        assert_eq!(r.verdict, Verdict::Suspicious, "{r:?}");

        // A truncated tar stream (interrupted archive) is Suspicious, not Clean.
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(4096);
        h.set_mode(0o644);
        h.set_cksum();
        t.append_data(&mut h, "a.bin", &[b'a'; 4096][..]).unwrap();
        let mut tarball = t.into_inner().unwrap();
        tarball.truncate(512 + 1000);
        let tp = dir.path().join("x.tar");
        std::fs::write(&tp, &tarball).unwrap();
        let r = e.scan_file(&tp, &crate::ScanOptions::default());
        assert_eq!(r.verdict, Verdict::Suspicious, "{r:?}");
    }

    fn scan(e: &Engine, p: &Path, o: &crate::ScanOptions) -> Vec<ScanReport> {
        let mut reports = Vec::new();
        e.scan_paths(
            &[p.to_path_buf()],
            o,
            &std::sync::atomic::AtomicBool::new(false),
            &mut |r| reports.push(r.clone()),
        );
        reports
    }

    fn top(reports: &[ScanReport], p: &Path) -> ScanReport {
        let ps = p.to_string_lossy();
        reports.iter().find(|r| r.path == ps).unwrap().clone()
    }

    fn has(r: &ScanReport, name: &str) -> bool {
        r.detections.iter().any(|d| d.name == name)
    }

    const INCOMPLETE: &str = "Parabellum.Evasion.ArchiveIncomplete";

    fn tar_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            t.append_data(&mut h, name, *data).unwrap();
        }
        t.into_inner().unwrap()
    }

    #[test]
    fn bomb_member_head_is_analysed_and_archive_is_suspicious() {
        use pb_core::model::Verdict;
        use std::io::Write;
        let (dir, e) = engine();
        let zeros = vec![0u8; 20 * 1024 * 1024];
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file("zeros.bin", o).unwrap();
        w.write_all(&zeros).unwrap();
        w.start_file("ok.txt", o).unwrap();
        w.write_all(b"fine").unwrap();
        let p = dir.path().join("bomb.zip");
        std::fs::write(&p, w.finish().unwrap().into_inner()).unwrap();
        let reports = scan(&e, &p, &crate::ScanOptions::default());
        let head = reports
            .iter()
            .find(|r| r.path.ends_with("!/zeros.bin"))
            .expect("head of the bomb member analysed");
        assert!(head.size > 0 && head.size < zeros.len() as u64, "{head:?}");
        assert!(reports.iter().any(|r| r.path.ends_with("!/ok.txt")));
        let t = top(&reports, &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(has(&t, INCOMPLETE), "{t:?}");
    }

    #[test]
    fn declared_entry_limit_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        let names: Vec<String> = (0..5).map(|i| format!("f{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"a"[..])).collect();
        let p = dir.path().join("many.zip");
        std::fs::write(&p, zip_of(&entries)).unwrap();
        let o = crate::ScanOptions {
            archive_max_entries: 2,
            ..Default::default()
        };
        let t = top(&scan(&e, &p, &o), &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(has(&t, INCOMPLETE));
        assert!(t.error.as_deref().is_some_and(|x| x.contains("declares 5")));
    }

    #[test]
    fn entry_limit_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        // A tar has no declared count: the limit is hit while reading.
        let p = dir.path().join("many.tar");
        std::fs::write(&p, tar_of(&[("a", b"1"), ("b", b"2"), ("c", b"3")])).unwrap();
        let o = crate::ScanOptions {
            archive_max_entries: 2,
            ..Default::default()
        };
        let t = top(&scan(&e, &p, &o), &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(t
            .error
            .as_deref()
            .is_some_and(|x| x.contains("entry limit")));
    }

    #[test]
    fn size_limit_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        let big = vec![b'x'; 3000];
        for (name, bytes) in [
            ("big.zip", zip_of(&[("a", &big[..]), ("b", &big[..])])),
            ("big.tar", tar_of(&[("a", &big[..]), ("b", &big[..])])),
        ] {
            let p = dir.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            let o = crate::ScanOptions {
                archive_max_total: 4000,
                ..Default::default()
            };
            let t = top(&scan(&e, &p, &o), &p);
            assert_eq!(t.verdict, Verdict::Suspicious, "{name}: {t:?}");
            assert!(has(&t, INCOMPLETE), "{name}");
            assert!(
                t.error.as_deref().is_some_and(|x| x.contains("size limit")),
                "{name}: {t:?}"
            );
        }
    }

    #[test]
    fn nested_archive_larger_than_memory_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        // Stored (no bomb ratio), just over what is held in memory: the inner archive cannot be
        // expanded and the member is only analysed in part.
        let len = IN_MEMORY_LIMIT as usize + 4096;
        let mut filler = vec![0u8; len];
        let mut x = 0x2545_f491_u32;
        for b in filler.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        let inner = zip_of(&[("filler.bin", &filler[..])]);
        // A plain large member (not a container): full fingerprint, rules on the head, a note.
        let plain = dir.path().join("plain.zip");
        std::fs::write(&plain, zip_of(&[("filler.bin", &filler[..])])).unwrap();
        drop(filler);
        let reports = scan(&e, &plain, &crate::ScanOptions::default());
        let t = top(&reports, &plain);
        assert_eq!(t.verdict, Verdict::Clean, "{t:?}");
        assert!(t
            .error
            .as_deref()
            .is_some_and(|x| x.contains("rules on the first")));
        let member = reports
            .iter()
            .find(|r| r.path.ends_with("!/filler.bin"))
            .unwrap();
        assert!(member.sha256.is_some(), "{member:?}");
        std::fs::remove_file(&plain).unwrap();

        let p = dir.path().join("outer.zip");
        std::fs::write(&p, zip_of(&[("inner.zip", &inner[..])])).unwrap();
        drop(inner);
        let reports = scan(&e, &p, &crate::ScanOptions::default());
        let inner = reports
            .iter()
            .find(|r| r.path.ends_with("!/inner.zip"))
            .unwrap();
        assert_eq!(inner.verdict, Verdict::Suspicious, "{inner:?}");
        assert!(inner
            .error
            .as_deref()
            .is_some_and(|x| x.contains("too large to expand")));
        let t = top(&reports, &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(has(&t, INCOMPLETE));
        assert!(t
            .error
            .as_deref()
            .is_some_and(|x| x.contains("nested archive larger")));
    }

    #[test]
    fn unreadable_disk_tree_entry_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        let walk = |root: &Path| {
            let opts = crate::ScanOptions::default();
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let mut ctx = e.new_ctx(&opts, &cancel);
            let mut budget = crate::Budget::for_opts(&opts);
            let (mut rollup, mut gaps) = (Rollup::default(), Gaps::default());
            let mut reports = Vec::new();
            e.disk_tree_members(
                &mut ctx,
                root,
                "x.pkg",
                "",
                0,
                &mut budget,
                &mut rollup,
                &mut gaps,
                &mut |r| reports.push(r),
            );
            let mut a = crate::Analysis::new("x.pkg".into());
            gaps.apply(&mut a);
            a.members = rollup;
            a.finalize();
            (a.report, reports)
        };
        // Clean tree: Clean, no note.
        let root = dir.path().join("tree");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(root.join("a/ok.txt"), b"fine").unwrap();
        let (r, members) = walk(&root);
        assert_eq!((r.verdict, members.len()), (Verdict::Clean, 1), "{r:?}");
        assert!(r.error.is_none());

        // An entry deeper than PATH_MAX (an expanded PKG can hold one): unreachable even as root.
        let deep_root = dir.path().join("deep");
        std::fs::create_dir(&deep_root).unwrap();
        let comp = std::ffi::CString::new("d".repeat(200)).unwrap();
        let c = std::ffi::CString::new(deep_root.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: plain *at syscalls on descriptors we own, closed below.
        unsafe {
            let mut fd = libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
            assert!(fd >= 0);
            for _ in 0..25 {
                assert_eq!(libc::mkdirat(fd, comp.as_ptr(), 0o755), 0);
                let next = libc::openat(fd, comp.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                libc::close(fd);
                assert!(next >= 0);
                fd = next;
            }
            let name = std::ffi::CString::new("payload").unwrap();
            let f = libc::openat(fd, name.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o644);
            assert!(f >= 0);
            libc::close(f);
            libc::close(fd);
        }
        let (r, _) = walk(&deep_root);
        assert_eq!(r.verdict, Verdict::Suspicious, "{r:?}");
        assert!(r
            .detections
            .iter()
            .any(|d| d.name.starts_with("Parabellum.Evasion.Archive")));

        // A member that cannot be read (only testable without root: root reads anything).
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let f = root.join("a/locked.bin");
            std::fs::write(&f, b"secret").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
            let (r, _) = walk(&root);
            assert_eq!(r.verdict, Verdict::Suspicious, "{r:?}");
            assert!(has(&r, INCOMPLETE));
        }
    }

    #[test]
    fn large_dmg_member_is_typed_by_its_trailer() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        // Tar written to disk from a generated stream (zeros, then a UDIF « koly » trailer): no
        // 64 MiB buffer in memory, no compression, so no bomb ratio.
        let mut koly = vec![0u8; filetype::TAIL_LEN];
        koly[..4].copy_from_slice(b"koly");
        let len = IN_MEMORY_LIMIT + 4096 + koly.len() as u64;
        let p = dir.path().join("images.tar");
        {
            let mut t = tar::Builder::new(std::fs::File::create(&p).unwrap());
            let mut h = tar::Header::new_gnu();
            h.set_size(len);
            h.set_mode(0o644);
            h.set_cksum();
            let data = io::repeat(0).take(len - koly.len() as u64).chain(&koly[..]);
            t.append_data(&mut h, "big.dmg.bin", data).unwrap();
            t.finish().unwrap();
        }
        let reports = scan(&e, &p, &crate::ScanOptions::default());
        let member = reports
            .iter()
            .find(|r| r.path.ends_with("!/big.dmg.bin"))
            .unwrap();
        assert_eq!(member.kind, FileKind::Dmg, "{member:?}");
        let t = top(&reports, &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(has(&t, INCOMPLETE), "{t:?}");

        // The rolling tail keeps exactly the last bytes, whatever the chunk sizes.
        let mut tail = Vec::new();
        for chunk in [&[1u8; 300][..], &[2u8; 300][..], &[3u8; 10][..]] {
            push_tail(&mut tail, chunk);
        }
        assert_eq!(tail.len(), filetype::TAIL_LEN);
        assert_eq!(&tail[tail.len() - 10..], &[3u8; 10]);
        assert_eq!(tail[0], 1);
    }

    #[test]
    fn partial_fingerprint_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("small.pkg");
        std::fs::write(&small, b"xar!").unwrap();
        assert!(!fingerprint_is_partial(&small, 4));
        // Sparse file past IN_MEMORY_LIMIT: hashed as start + end + size only.
        let sparse = dir.path().join("sparse.pkg");
        let f = std::fs::File::create(&sparse).unwrap();
        f.set_len(IN_MEMORY_LIMIT * 2).unwrap();
        assert!(fingerprint_is_partial(&sparse, IN_MEMORY_LIMIT * 2));
        assert!(fingerprint_is_partial(&dir.path().join("missing"), 1));
    }

    #[test]
    fn encrypted_member_is_suspicious() {
        use pb_core::model::Verdict;
        let (dir, e) = engine();
        let mut z = zip_of(&[("secret.bin", b"ciphertext"), ("ok.txt", b"fine")]);
        // Set the « encrypted » flag of the first entry (local and central headers).
        let local = z.windows(4).position(|w| w == b"PK\x03\x04").unwrap();
        z[local + 6] |= 1;
        let central = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[central + 8] |= 1;
        let p = dir.path().join("enc.zip");
        std::fs::write(&p, &z).unwrap();
        let reports = scan(&e, &p, &crate::ScanOptions::default());
        assert!(reports.iter().any(|r| r.path.ends_with("!/ok.txt")));
        let t = top(&reports, &p);
        assert_eq!(t.verdict, Verdict::Suspicious, "{t:?}");
        assert!(has(&t, INCOMPLETE), "{t:?}");
    }
}

/// Tar entries whose data is a file to scan: regular, contiguous (`'7'`), GNU sparse and unknown types.
/// Extractors (libarchive / Archive Utility, Python) write `'7'` and unknown types as regular files, so
/// skipping them hid a payload from the scanner (audit FILE-7). Only structural entries are skipped.
fn tar_entry_has_content(t: tar::EntryType) -> bool {
    use tar::EntryType as E;
    !matches!(
        t,
        E::Directory
            | E::Symlink
            | E::Link
            | E::Char
            | E::Block
            | E::Fifo
            | E::GNULongName
            | E::GNULongLink
            | E::XGlobalHeader
            | E::XHeader
    )
}

#[cfg(test)]
mod tar_type_tests {
    #[test]
    fn contiguous_sparse_and_unknown_entries_are_scanned() {
        use tar::EntryType as E;
        for t in [E::Regular, E::Continuous, E::GNUSparse, E::new(b'Z')] {
            assert!(super::tar_entry_has_content(t), "{t:?}");
        }
        for t in [E::Directory, E::Symlink, E::Link, E::XHeader, E::Fifo] {
            assert!(!super::tar_entry_has_content(t), "{t:?}");
        }
    }
}
