//! Embedded code-signature parsing (`LC_CODE_SIGNATURE` → `SuperBlob`), bounds-checked.
//!
//! This is *not* signature verification (only `codesign --verify` does that); it reads what the
//! signature claims: ad-hoc or not, CMS (certificate) signature present, hardened runtime, team id,
//! identifier, entitlements. `pb-engine` uses it as a cheap pre-filter (an unsigned or ad-hoc binary
//! cannot be a trusted signer, so `codesign` need not be spawned for it).

use crate::macho::{self, read_cstr, read_u32_be};
use goblin::mach::load_command::CommandVariant;
use goblin::mach::MachO;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_REQUIREMENTS: u32 = 2;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
const CSSLOT_SIGNATURESLOT: u32 = 0x10000;
const CS_ADHOC: u32 = 0x2;
const CS_RUNTIME: u32 = 0x1_0000;
const CS_LINKER_SIGNED: u32 = 0x2_0000;
/// Max blobs inspected in a SuperBlob.
const MAX_BLOBS: u32 = 64;
/// Max entitlements XML kept (bytes).
const MAX_ENTITLEMENTS: usize = 256 * 1024;

/// What an embedded code signature claims about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignatureSummary {
    /// `LC_CODE_SIGNATURE` present and its SuperBlob parsed.
    pub present: bool,
    /// Size of the signature data in bytes.
    pub size: u32,
    /// CodeDirectory has `CS_ADHOC`.
    pub adhoc: bool,
    /// CodeDirectory has `CS_LINKER_SIGNED` (ad-hoc signature added by the linker).
    pub linker_signed: bool,
    /// CodeDirectory has `CS_RUNTIME` (hardened runtime).
    pub runtime: bool,
    /// A non-empty CMS (certificate) signature blob is present.
    pub has_cms: bool,
    /// An internal requirements blob is present.
    pub has_requirements: bool,
    /// Team identifier recorded in the CodeDirectory (unverified!).
    pub team_id: Option<String>,
    /// Signing identifier recorded in the CodeDirectory (unverified!).
    pub identifier: Option<String>,
    /// XML entitlements blob (bounded), when present.
    pub entitlements: Option<String>,
    /// DER entitlements blob present.
    pub der_entitlements: bool,
    /// Raw CodeDirectory flags (`CS_*`).
    pub flags: u32,
    /// Hash type of the primary CodeDirectory (1 = SHA-1, 2 = SHA-256, …; 0 = none).
    pub hash_type: u8,
    /// Number of CodeDirectories (primary + alternates).
    pub code_directories: u32,
    /// The CMS blob carries a secure timestamp (`id-aa-timeStampToken` attribute).
    pub cms_timestamp: bool,
    /// The CMS certificates mention `Developer ID Application` (distribution outside the App Store).
    pub cms_developer_id: bool,
    /// The CMS certificates mention `Apple Development` / `Mac Developer` (development-only identity).
    pub cms_apple_development: bool,
    /// The CMS certificates mention `Apple Mac OS Application Signing` (Mac App Store).
    pub cms_app_store: bool,
    /// The CMS certificates mention `Software Signing` (Apple's own platform binaries).
    pub cms_apple_software: bool,
}

/// DER encoding of the OID 1.2.840.113549.1.9.16.2.14 (`id-aa-timeStampToken`).
const OID_TIMESTAMP_TOKEN: &[u8] = &[
    0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
];
/// Max CMS bytes inspected for certificate hints.
const MAX_CMS_SCAN: usize = 64 * 1024;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Parses the embedded signature of a Mach-O (for universal binaries: the arm64 slice, else the
/// first parsable one). `None` when `bytes` is not a parsable Mach-O. A Mach-O without signature
/// yields `Some` with `present == false`.
/// CDHashes (lowercase hex, 20 bytes) of the SHA-256 CodeDirectories of **every** slice of `bytes` (at
/// most `MAX_FAT_ARCHES`) **whose page hashes match these very bytes**. Every slice counts: the CDHash
/// Endpoint Security or `codesign` reports is the one of the slice that runs (arm64, arm64e, x86_64
/// under Rosetta or `arch -x86_64`, Intel Macs), not necessarily arm64. Each one is still checked
/// against its own slice's pages, so the union never vouches for bytes that were not scanned.
///
/// Empty as soon as **one** slice has no SHA-256 CodeDirectory matching its own pages: a universal binary
/// pairing a slice copied from a genuine signed binary with a malicious unsigned or altered one must not
/// yield the genuine CDHash, or a thin genuine file swapped in before `codesign` would lend its trust to
/// the malicious bytes (FILE-4). Also empty for slices that overlap or repeat, and when the SHA-256 work
/// would exceed twice the size of `bytes` (CodeDirectories are deduplicated by position before any
/// hashing), or when a slice has more than one `LC_CODE_SIGNATURE`.
///
/// `codesign` evaluates a *path*; the engine read the bytes earlier. Requiring the CDHash `codesign`
/// vouched for to be one of these binds its verdict to what was scanned: a file swapped between the read
/// and `codesign` (genuine signed binary renamed over a malicious one carrying a copied signature) no
/// longer lends its trust (audit FILE-4). Empty when unsigned, truncated or not matching.
pub fn verified_cdhashes(bytes: &[u8]) -> Vec<String> {
    if !crate::looks_like_macho(bytes) {
        return Vec::new();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let slices = match macho::parse_fat(bytes) {
            Ok(Some(s)) => s,
            Ok(None) => vec![macho::FatSlice {
                cputype: 0,
                offset: 0,
                size: bytes.len(),
            }],
            Err(_) => return Vec::new(),
        };
        if !slices_are_disjoint(&slices) {
            return Vec::new();
        }
        let mut budget = bytes.len().saturating_mul(2);
        let mut out: Vec<String> = Vec::new();
        for s in &slices {
            let Some(slice) = s.bytes(bytes) else {
                return Vec::new();
            };
            let Ok(m) = MachO::parse_lossy(slice, 0) else {
                return Vec::new();
            };
            // The kernel accepts a single LC_CODE_SIGNATURE: more is malformed (and could point
            // hundreds of thousands of times at the same CodeDirectory).
            let mut sigs = m.load_commands.iter().filter_map(|lc| match &lc.command {
                CommandVariant::CodeSignature(cmd) => Some(cmd),
                _ => None,
            });
            let (Some(cmd), None) = (sigs.next(), sigs.next()) else {
                return Vec::new();
            };
            // CodeDirectories (at most `MAX_BLOBS`) deduplicated by position in the slice, not by
            // content: no byte comparison, and the same blob listed twice is verified once.
            let mut cds: Vec<&[u8]> = Vec::new();
            let mut seen: Vec<(usize, usize)> = Vec::new();
            if let Some(blob) = macho::sub(slice, u64::from(cmd.dataoff), u64::from(cmd.datasize)) {
                for cd in code_directories(blob) {
                    let at = (cd.as_ptr() as usize - slice.as_ptr() as usize, cd.len());
                    if !seen.contains(&at) {
                        seen.push(at);
                        cds.push(cd);
                    }
                }
            }
            let mut slice_verified = false;
            for cd in cds {
                match verify_code_directory(slice, cd, &mut budget) {
                    Err(BudgetExceeded) => return Vec::new(),
                    Ok(Some(h)) => {
                        slice_verified = true;
                        if !out.contains(&h) {
                            out.push(h);
                        }
                    }
                    Ok(None) => {}
                }
            }
            if !slice_verified {
                return Vec::new();
            }
        }
        out
    }))
    .unwrap_or_default()
}

/// Slices of a universal binary that neither overlap nor repeat (the same bytes listed 32 times would
/// otherwise be verified 32 times).
fn slices_are_disjoint(slices: &[macho::FatSlice]) -> bool {
    let mut spans: Vec<(usize, usize)> = slices
        .iter()
        .map(|s| (s.offset, s.offset.saturating_add(s.size)))
        .collect();
    spans.sort_unstable();
    spans.windows(2).all(|w| w[0].1 <= w[1].0)
}

/// The SHA-256 work allowed to [`verified_cdhashes`] is spent.
#[derive(Debug, PartialEq, Eq)]
struct BudgetExceeded;

/// Every CodeDirectory blob of a SuperBlob (primary and alternates).
fn code_directories(blob: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    if read_u32_be(blob, 0) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return v;
    }
    let len = read_u32_be(blob, 4).unwrap_or(0) as usize;
    let blob = &blob[..blob.len().min(len)];
    let count = read_u32_be(blob, 8).unwrap_or(0);
    for i in 0..count.min(MAX_BLOBS) as usize {
        let (Some(slot), Some(off)) =
            (read_u32_be(blob, 12 + i * 8), read_u32_be(blob, 16 + i * 8))
        else {
            break;
        };
        if slot != CSSLOT_CODEDIRECTORY && !(0x1000..=0x1004).contains(&slot) {
            continue;
        }
        let off = off as usize;
        if read_u32_be(blob, off) != Some(CSMAGIC_CODEDIRECTORY) {
            continue;
        }
        let cd_len = read_u32_be(blob, off + 4).unwrap_or(0) as usize;
        if let Some(cd) = blob.get(off..off.saturating_add(cd_len)) {
            v.push(cd);
        }
    }
    v
}

/// CDHash of `cd` when it is SHA-256 and every code page of `slice` matches its slot. The bytes to hash
/// (code limit + the CodeDirectory itself) are taken from `budget` before any hashing.
fn verify_code_directory(
    slice: &[u8],
    cd: &[u8],
    budget: &mut usize,
) -> Result<Option<String>, BudgetExceeded> {
    use sha2::{Digest, Sha256};
    const CS_HASHTYPE_SHA256: u8 = 2;
    let parsed = (|| {
        let version = read_u32_be(cd, 8)?;
        let hash_offset = read_u32_be(cd, 16)? as usize;
        let n_code_slots = read_u32_be(cd, 28)? as usize;
        let mut code_limit = u64::from(read_u32_be(cd, 32)?);
        let hash_size = *cd.get(36)? as usize;
        let hash_type = *cd.get(37)?;
        let page_shift = *cd.get(39)?;
        if version >= 0x20300 && code_limit == 0 {
            let hi = u64::from(read_u32_be(cd, 56)?);
            let lo = u64::from(read_u32_be(cd, 60)?);
            code_limit = (hi << 32) | lo;
        }
        if hash_type != CS_HASHTYPE_SHA256 || hash_size != 32 || !(12..=16).contains(&page_shift) {
            return None;
        }
        let code_limit = usize::try_from(code_limit).ok()?;
        if code_limit > slice.len() || code_limit == 0 {
            return None;
        }
        let page = 1usize << page_shift;
        if n_code_slots != code_limit.div_ceil(page) {
            return None;
        }
        let slots = cd.get(hash_offset..hash_offset.checked_add(n_code_slots.checked_mul(32)?)?)?;
        Some((code_limit, page, slots))
    })();
    let Some((code_limit, page, slots)) = parsed else {
        return Ok(None);
    };
    let cost = code_limit.saturating_add(cd.len());
    if cost > *budget {
        return Err(BudgetExceeded);
    }
    *budget -= cost;
    let (slots, _) = slots.as_chunks::<32>();
    for (i, expected) in slots.iter().enumerate() {
        let start = i * page;
        let end = (start + page).min(code_limit);
        if Sha256::digest(&slice[start..end]).as_slice() != expected {
            return Ok(None);
        }
    }
    Ok(Some(hex::encode(&Sha256::digest(cd)[..20])))
}

pub fn code_signature_summary(bytes: &[u8]) -> Option<CodeSignatureSummary> {
    if !crate::looks_like_macho(bytes) {
        return None;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let slices = match macho::parse_fat(bytes) {
            Ok(Some(s)) => s,
            Ok(None) => vec![macho::FatSlice {
                cputype: 0,
                offset: 0,
                size: bytes.len(),
            }],
            Err(_) => return None,
        };
        let (_, data, m) = macho::select_slice(bytes, &slices).ok()?;
        Some(summary_for(data, &m))
    }));
    result.ok().flatten()
}

/// Signature summary for an already-parsed slice.
pub(crate) fn summary_for(slice: &[u8], m: &MachO<'_>) -> CodeSignatureSummary {
    for lc in &m.load_commands {
        if let CommandVariant::CodeSignature(cmd) = &lc.command {
            if let Some(blob) = macho::sub(slice, u64::from(cmd.dataoff), u64::from(cmd.datasize)) {
                let mut s = parse_superblob(blob);
                s.size = cmd.datasize;
                return s;
            }
            return CodeSignatureSummary {
                size: cmd.datasize,
                ..Default::default()
            };
        }
    }
    CodeSignatureSummary::default()
}

fn parse_superblob(blob: &[u8]) -> CodeSignatureSummary {
    let mut s = CodeSignatureSummary::default();
    if read_u32_be(blob, 0) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return s;
    }
    let Some(length) = read_u32_be(blob, 4) else {
        return s;
    };
    let blob = &blob[..blob.len().min(length as usize)];
    let Some(count) = read_u32_be(blob, 8) else {
        return s;
    };
    s.present = true;
    let mut best_cd: Option<(u32, usize)> = None; // (slot, offset) — prefer the primary CodeDirectory
    for i in 0..count.min(MAX_BLOBS) as usize {
        let (Some(slot), Some(off)) =
            (read_u32_be(blob, 12 + i * 8), read_u32_be(blob, 16 + i * 8))
        else {
            break;
        };
        let off = off as usize;
        let magic = read_u32_be(blob, off);
        let blen = read_u32_be(blob, off + 4).unwrap_or(0) as usize;
        if magic == Some(CSMAGIC_CODEDIRECTORY) {
            s.code_directories += 1;
        }
        match slot {
            CSSLOT_CODEDIRECTORY => best_cd = Some((slot, off)),
            0x1000..=0x1004 if best_cd.is_none() => best_cd = Some((slot, off)),
            CSSLOT_REQUIREMENTS => s.has_requirements = true,
            CSSLOT_ENTITLEMENTS if magic == Some(CSMAGIC_EMBEDDED_ENTITLEMENTS) => {
                let end = off.saturating_add(blen).min(blob.len());
                if let Some(xml) = blob.get(off + 8..end) {
                    let xml = &xml[..xml.len().min(MAX_ENTITLEMENTS)];
                    s.entitlements = Some(String::from_utf8_lossy(xml).into_owned());
                }
            }
            CSSLOT_DER_ENTITLEMENTS => s.der_entitlements = true,
            CSSLOT_SIGNATURESLOT if magic == Some(CSMAGIC_BLOBWRAPPER) => {
                s.has_cms = blen > 8;
                let end = off.saturating_add(blen).min(blob.len());
                if let Some(cms) = blob.get(off + 8..end) {
                    let cms = &cms[..cms.len().min(MAX_CMS_SCAN)];
                    s.cms_timestamp = contains(cms, OID_TIMESTAMP_TOKEN);
                    s.cms_developer_id = contains(cms, b"Developer ID Application");
                    s.cms_apple_development =
                        contains(cms, b"Apple Development") || contains(cms, b"Mac Developer");
                    s.cms_app_store = contains(cms, b"Apple Mac OS Application Signing");
                    s.cms_apple_software = contains(cms, b"Software Signing");
                }
            }
            _ => {}
        }
    }
    if let Some((_, off)) = best_cd {
        if read_u32_be(blob, off) == Some(CSMAGIC_CODEDIRECTORY) {
            let cd_len = read_u32_be(blob, off + 4).unwrap_or(0) as usize;
            let cd = blob
                .get(off..off.saturating_add(cd_len).min(blob.len()))
                .unwrap_or(&[]);
            let version = read_u32_be(cd, 8).unwrap_or(0);
            let flags = read_u32_be(cd, 12).unwrap_or(0);
            s.flags = flags;
            s.hash_type = cd.get(37).copied().unwrap_or(0);
            s.adhoc = flags & CS_ADHOC != 0;
            s.runtime = flags & CS_RUNTIME != 0;
            s.linker_signed = flags & CS_LINKER_SIGNED != 0;
            if let Some(ident_off) = read_u32_be(cd, 20) {
                s.identifier = cstring(cd, ident_off as usize);
            }
            if version >= 0x20200 {
                if let Some(team_off) = read_u32_be(cd, 48).filter(|&t| t != 0) {
                    s.team_id = cstring(cd, team_off as usize);
                }
            }
        }
    }
    s
}

fn cstring(b: &[u8], off: usize) -> Option<String> {
    let raw = read_cstr(b, off, 1024)?;
    if raw.is_empty() {
        return None;
    }
    std::str::from_utf8(raw).ok().map(str::to_owned)
}

#[cfg(test)]
mod tests {

    /// A SHA-256 CodeDirectory over `code` (page 2^12), hand-built: version 0x20400, slots after the
    /// 88-byte header.
    fn cd_for(code: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let pages: Vec<_> = code
            .chunks(4096)
            .map(|p| Sha256::digest(p).to_vec())
            .collect();
        let header = 88usize;
        let mut cd = Vec::new();
        let be = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        be(&mut cd, CSMAGIC_CODEDIRECTORY);
        be(&mut cd, (header + pages.len() * 32) as u32);
        be(&mut cd, 0x20400); // version
        be(&mut cd, 0); // flags
        be(&mut cd, header as u32); // hashOffset
        be(&mut cd, 0); // identOffset
        be(&mut cd, 0); // nSpecialSlots
        be(&mut cd, pages.len() as u32); // nCodeSlots
        be(&mut cd, code.len() as u32); // codeLimit
        cd.extend_from_slice(&[32, 2, 0, 12]);
        cd.resize(header, 0);
        for p in pages {
            cd.extend_from_slice(&p);
        }
        cd
    }

    #[test]
    fn cdhash_only_when_every_page_matches_the_scanned_bytes() {
        let code: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let cd = cd_for(&code);
        let h = verify_code_directory(&code, &cd, &mut { usize::MAX })
            .unwrap()
            .expect("matching pages");
        assert_eq!(h.len(), 40);
        // One byte changed in the last (partial) page: the copied signature no longer vouches.
        let mut evil = code.clone();
        evil[9_999] ^= 1;
        assert!(verify_code_directory(&evil, &cd, &mut { usize::MAX }) == Ok(None));
        // Truncated read (code limit beyond what was scanned).
        assert!(verify_code_directory(&code[..8_000], &cd, &mut { usize::MAX }) == Ok(None));
        // Slot count inconsistent with the code limit.
        let mut bad = cd.clone();
        bad[28..32].copy_from_slice(&1u32.to_be_bytes());
        assert!(verify_code_directory(&code, &bad, &mut { usize::MAX }) == Ok(None));
    }

    use super::*;
    use crate::testutil::MachOBuilder;

    /// Re-sign a builder Mach-O (64-bit, little endian, with `LC_CODE_SIGNATURE`) with a real SHA-256
    /// CodeDirectory over its pages, as `ld` / `codesign` do.
    fn sign_pages(bin: Vec<u8>) -> Vec<u8> {
        sign_pages_n(bin, 1)
    }

    /// [`sign_pages`] with the CodeDirectory listed `copies` times in the SuperBlob.
    fn sign_pages_n(mut bin: Vec<u8>, copies: usize) -> Vec<u8> {
        let le = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let ncmds = le(&bin, 16) as usize;
        let mut off = 32;
        let mut lcs = Vec::new();
        for _ in 0..ncmds {
            if le(&bin, off) == 0x1d {
                lcs.push(off);
            }
            off += le(&bin, off + 4) as usize;
        }
        let lc = *lcs.first().expect("LC_CODE_SIGNATURE");
        let dataoff = le(&bin, lc + 8) as usize;
        let pages = dataoff.div_ceil(4096);
        let header = 12 + 8 * copies;
        let sig_len = header + 88 + pages * 32;
        for lc in lcs {
            bin[lc + 12..lc + 16].copy_from_slice(&(sig_len as u32).to_le_bytes());
        }
        bin.truncate(dataoff);
        let cd = cd_for(&bin);
        let mut sb = Vec::new();
        sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        sb.extend_from_slice(&(sig_len as u32).to_be_bytes());
        sb.extend_from_slice(&(copies as u32).to_be_bytes());
        for _ in 0..copies {
            sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
            sb.extend_from_slice(&(header as u32).to_be_bytes());
        }
        sb.extend_from_slice(&cd);
        assert_eq!(sb.len(), sig_len);
        bin.extend_from_slice(&sb);
        bin
    }

    /// A universal binary yields the verified CDHash of every slice, not only the arm64 one (an x86_64
    /// image under Rosetta reports its own CDHash), and still none for tampered bytes.
    #[test]
    fn verified_cdhashes_cover_every_slice_of_a_universal_binary() {
        const CPU_X86_64: u32 = 0x0100_0007;
        const CPU_ARM64: u32 = 0x0100_000c;
        let arm = sign_pages(
            MachOBuilder::new_arm64_execute()
                .code_signature(true, None, None)
                .build(),
        );
        let x86 = sign_pages(
            MachOBuilder::new_arm64_execute()
                .cputype(CPU_X86_64)
                .cstrings(&["x86_64 slice"])
                .code_signature(true, None, None)
                .build(),
        );
        let [cd_arm] = verified_cdhashes(&arm).try_into().unwrap();
        let [cd_x86] = verified_cdhashes(&x86).try_into().unwrap();
        assert_ne!(cd_arm, cd_x86);
        // x86_64 first in the fat header, arm64 second: both CDHashes, whatever the order.
        for fat in [
            crate::testutil::fat(&[(CPU_X86_64, x86.clone()), (CPU_ARM64, arm.clone())]),
            crate::testutil::fat(&[(CPU_ARM64, arm.clone()), (CPU_X86_64, x86.clone())]),
        ] {
            let got = verified_cdhashes(&fat);
            assert_eq!(got.len(), 2, "{got:?}");
            assert!(got.contains(&cd_arm) && got.contains(&cd_x86));
        }
        // One byte changed in the x86_64 slice: only its CDHash stops vouching.
        let mut fat = crate::testutil::fat(&[(CPU_ARM64, arm.clone()), (CPU_X86_64, x86.clone())]);
        let x86_at = u32::from_be_bytes(fat[8 + 20 + 8..8 + 20 + 12].try_into().unwrap()) as usize;
        fat[x86_at + 40] ^= 1;
        assert!(verified_cdhashes(&fat).is_empty());
    }

    /// FILE-4: a genuine signed slice next to an unsigned or altered one gives no CDHash at all, or the
    /// genuine CDHash would vouch for the malicious slice once a thin genuine file is swapped in.
    #[test]
    fn verified_cdhashes_need_every_slice_verified() {
        const CPU_X86_64: u32 = 0x0100_0007;
        const CPU_ARM64: u32 = 0x0100_000c;
        let genuine = sign_pages(
            MachOBuilder::new_arm64_execute()
                .cputype(CPU_X86_64)
                .code_signature(true, None, None)
                .build(),
        );
        assert_eq!(verified_cdhashes(&genuine).len(), 1);
        let unsigned = MachOBuilder::new_arm64_execute()
            .cstrings(&["payload"])
            .build();
        let fake_sig = MachOBuilder::new_arm64_execute()
            .code_signature(true, None, None)
            .build(); // CodeDirectory without page hashes
        let mut altered = sign_pages(
            MachOBuilder::new_arm64_execute()
                .code_signature(true, None, None)
                .build(),
        );
        altered[40] ^= 1;
        for bad in [unsigned, fake_sig, altered] {
            let fat =
                crate::testutil::fat(&[(CPU_X86_64, genuine.clone()), (CPU_ARM64, bad.clone())]);
            assert!(verified_cdhashes(&fat).is_empty());
            let fat = crate::testutil::fat(&[(CPU_ARM64, bad), (CPU_X86_64, genuine.clone())]);
            assert!(verified_cdhashes(&fat).is_empty());
        }
    }

    /// More than one LC_CODE_SIGNATURE (the kernel accepts one) gives nothing, without comparing them.
    #[test]
    fn verified_cdhashes_refuse_several_code_signature_commands() {
        let le = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let raw = MachOBuilder::new_arm64_execute()
            .code_signature(true, None, None)
            .build();
        assert_eq!(verified_cdhashes(&sign_pages(raw.clone())).len(), 1);
        // Turn other load commands (not the segments) into copies of the LC_CODE_SIGNATURE, size
        // kept, then sign the pages: a well-formed signature that several commands point at.
        let ncmds = le(&raw, 16) as usize;
        let mut off = 32;
        let mut sig = None;
        let mut others = Vec::new();
        for _ in 0..ncmds {
            let (cmd, size) = (le(&raw, off), le(&raw, off + 4) as usize);
            if cmd == 0x1d {
                sig = Some(raw[off + 8..off + 16].to_vec());
            } else if size >= 16 && cmd != 0x19 {
                others.push(off);
            }
            off += size;
        }
        let sig = sig.unwrap();
        assert!(!others.is_empty());
        for n in [1, others.len()] {
            let mut many = raw.clone();
            for &at in &others[..n] {
                many[at..at + 4].copy_from_slice(&0x1du32.to_le_bytes());
                many[at + 8..at + 16].copy_from_slice(&sig);
            }
            let many = sign_pages(many);
            assert!(verified_cdhashes(&many).is_empty(), "{n} extra");
        }
    }

    /// Overlapping or repeated slices are refused, and the hashing work stays within twice the input.
    #[test]
    fn verified_cdhashes_refuse_overlaps_and_bound_the_work() {
        const CPU_ARM64: u32 = 0x0100_000c;
        let arm = sign_pages(
            MachOBuilder::new_arm64_execute()
                .code_signature(true, None, None)
                .build(),
        );
        let fat = crate::testutil::fat(&[(CPU_ARM64, arm.clone())]);
        assert_eq!(verified_cdhashes(&fat).len(), 1);
        // The same slice listed twice (repeat), then a second entry starting inside the first (overlap).
        let entry = |fat: &[u8]| fat[8..28].to_vec();
        for shift in [0u32, 16] {
            let mut twice = fat.clone();
            twice[4..8].copy_from_slice(&2u32.to_be_bytes());
            let mut e = entry(&fat);
            let off = u32::from_be_bytes(e[8..12].try_into().unwrap()) + shift;
            e[8..12].copy_from_slice(&off.to_be_bytes());
            let size = u32::from_be_bytes(e[12..16].try_into().unwrap()) - shift;
            e[12..16].copy_from_slice(&size.to_be_bytes());
            twice.splice(28..28, e);
            assert!(verified_cdhashes(&twice).is_empty(), "shift {shift}");
        }
        assert!(!slices_are_disjoint(&[
            macho::FatSlice {
                cputype: 0,
                offset: 0x4000,
                size: 100
            },
            macho::FatSlice {
                cputype: 0,
                offset: 0x4000,
                size: 100
            },
        ]));
        assert!(slices_are_disjoint(&[
            macho::FatSlice {
                cputype: 0,
                offset: 0x8000,
                size: 100
            },
            macho::FatSlice {
                cputype: 0,
                offset: 0x4000,
                size: 0x4000
            },
        ]));
        // Budget: the work is charged before hashing, and refused past the limit.
        let code: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let cd = cd_for(&code);
        let mut budget = code.len() + cd.len() - 1;
        assert_eq!(
            verify_code_directory(&code, &cd, &mut budget),
            Err(BudgetExceeded)
        );
        assert_eq!(budget, code.len() + cd.len() - 1);
        let mut budget = 2 * code.len() + 2 * cd.len();
        assert!(verify_code_directory(&code, &cd, &mut budget)
            .unwrap()
            .is_some());
        assert_eq!(budget, code.len() + cd.len());
        // The same CodeDirectory listed 64 times is hashed once: without deduplication the work
        // (64 × the code) would exceed the budget and give nothing.
        let many = sign_pages_n(
            MachOBuilder::new_arm64_execute()
                .code_signature(true, None, None)
                .build(),
            64,
        );
        assert_eq!(verified_cdhashes(&many).len(), 1);
        let distinct: Vec<Vec<u8>> = {
            let cd = cd_for(&code);
            (0..3u8)
                .map(|k| {
                    let mut c = cd.clone();
                    c.push(k); // same pages, distinct blobs (trailing byte outside the header)
                    c
                })
                .collect()
        };
        let mut budget = 2 * code.len() + 3 * (cd.len() + 1);
        for c in &distinct[..2] {
            assert!(verify_code_directory(&code, c, &mut budget)
                .unwrap()
                .is_some());
        }
        assert_eq!(
            verify_code_directory(&code, &distinct[2], &mut budget),
            Err(BudgetExceeded)
        );
    }

    #[test]
    fn parses_adhoc_signature_with_entitlements() {
        let bin = MachOBuilder::new_arm64_execute()
            .code_signature(true, Some("TEAM123456"), Some("<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>"))
            .build();
        let s = code_signature_summary(&bin).unwrap();
        assert!(s.present);
        assert!(s.adhoc);
        assert!(!s.has_cms);
        assert_eq!(s.team_id.as_deref(), Some("TEAM123456"));
        assert_eq!(s.identifier.as_deref(), Some("com.example.test"));
        assert!(s.entitlements.unwrap().contains("get-task-allow"));
    }

    #[test]
    fn unsigned_binary() {
        let bin = MachOBuilder::new_arm64_execute().build();
        let s = code_signature_summary(&bin).unwrap();
        assert!(!s.present);
        assert!(code_signature_summary(b"not a macho").is_none());
    }
}
