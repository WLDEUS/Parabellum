//! Encryption: archive → [age password layer] → age post-quantum layer. Nothing home-made: both layers are plain
//! age files, so `age -d -i key.txt file.age | tar -x` opens a transfer without Parabellum.

use std::cell::Cell;
use std::io::{self, BufReader, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use age::secrecy::{ExposeSecret, SecretString};
use age::{DecryptError, Decryptor, Encryptor};

use crate::archive::{self, Filter, Limits, Manifest, Received};
use crate::{Result, TransferError, TransferKey};

/// First bytes of every age file. The archive always starts with `transfert/`, so they tell whether there is a
/// password layer.
const AGE_MAGIC: &[u8] = b"age-encryption.org/";
/// scrypt cost (2^n) when writing: the value of the reference implementation (256 MiB). The `age` crate would
/// measure this Mac instead, and can then pick more than `MAX_SCRYPT_LOG_N` on a fast one (a file its receiver
/// refuses) or a weak value on a busy one.
#[cfg(not(test))]
const SCRYPT_LOG_N: u8 = 18;
#[cfg(test)]
const SCRYPT_LOG_N: u8 = 10;
/// Highest cost accepted when reading (1 GiB, a few seconds).
const MAX_SCRYPT_LOG_N: u8 = 20;
/// The `age` crate keeps a whole header in memory and sets no limit; ours is about 2 KiB.
const MAX_HEADER_LEN: u64 = 64 * 1024;

/// Encrypts `paths` to `out` with a key made for this transfer. After an error `out` holds a truncated file that
/// nobody can open: delete it.
pub fn seal(
    paths: &[PathBuf],
    password: Option<SecretString>,
    out: impl Write,
) -> Result<(TransferKey, Manifest)> {
    seal_filtered(paths, password, out, None)
}

/// [`seal`] with the contents changed by `filter` on their way, see [`archive::pack_filtered`].
pub fn seal_filtered(
    paths: &[PathBuf],
    password: Option<SecretString>,
    mut out: impl Write,
    filter: Option<&mut dyn Filter>,
) -> Result<(TransferKey, Manifest)> {
    let key = TransferKey::generate();
    let mut outer = encryptor(&key.identity().to_public())?.wrap_output(&mut out)?;
    let manifest = match password {
        None => archive::pack_filtered(paths, &mut outer, filter)?,
        Some(password) => {
            if password.expose_secret().is_empty() {
                return Err(TransferError::EmptyPassword);
            }
            let mut recipient = age::scrypt::Recipient::new(password);
            recipient.set_work_factor(SCRYPT_LOG_N);
            let mut inner = encryptor(&recipient)?.wrap_output(&mut outer)?;
            let manifest = archive::pack_filtered(paths, &mut inner, filter)?;
            inner.finish()?;
            manifest
        }
    };
    outer.finish()?;
    out.flush()?;
    Ok((key, manifest))
}

/// Decrypts and extracts `input` (hostile) into a new folder of `dest_parent`: see [`archive::unpack`].
pub fn open(
    input: impl Read,
    key: &TransferKey,
    password: Option<SecretString>,
    dest_parent: &Path,
    folder_name: &str,
    limits: Limits,
    progress: impl FnMut(u64),
) -> Result<Received> {
    let mut outer = decrypt(input, key.identity(), TransferError::WrongKey)?;

    let mut start = Vec::with_capacity(AGE_MAGIC.len());
    (&mut outer)
        .take(AGE_MAGIC.len() as u64)
        .read_to_end(&mut start)
        .map_err(TransferError::from_input)?;
    let has_password = start == AGE_MAGIC;
    let content = io::Cursor::new(start).chain(outer);

    match (has_password, password) {
        (true, None) => Err(TransferError::PasswordRequired),
        // The sender announced a password and the file has none: maybe not the sender's file.
        (false, Some(_)) => Err(TransferError::PasswordUnexpected),
        (false, None) => archive::unpack(content, dest_parent, folder_name, limits, progress),
        (true, Some(password)) => {
            let mut identity = age::scrypt::Identity::new(password);
            identity.set_max_work_factor(MAX_SCRYPT_LOG_N);
            let inner = decrypt(content, &identity, TransferError::WrongPassword)?;
            archive::unpack(inner, dest_parent, folder_name, limits, progress)
        }
    }
}

fn encryptor(recipient: &dyn age::Recipient) -> Result<Encryptor> {
    // Cannot fail with a single native recipient.
    Encryptor::with_recipients(iter::once(recipient))
        .map_err(|e| TransferError::Io(io::Error::other(e.to_string())))
}

/// Opens one age layer. `refused` is the error when `identity` does not open it.
fn decrypt(
    input: impl Read,
    identity: &dyn age::Identity,
    refused: TransferError,
) -> Result<impl Read> {
    let budget = Rc::new(Cell::new(MAX_HEADER_LEN));
    let input = Budgeted {
        // Outside the budget: the header is read a few bytes at a time.
        inner: BufReader::new(input),
        budget: budget.clone(),
    };
    let map = |error| match error {
        DecryptError::NoMatchingKeys
        | DecryptError::DecryptionFailed
        | DecryptError::KeyDecryptionFailed => refused,
        DecryptError::ExcessiveWork { .. } => TransferError::ExcessiveWork,
        DecryptError::InvalidHeader | DecryptError::UnknownFormat => TransferError::NotATransfer,
        DecryptError::Io(e) => TransferError::from_input(e),
        // `InvalidMac`, and what a later version of the crate may add.
        _ => TransferError::Corrupted,
    };
    let decryptor = match Decryptor::new(input) {
        Ok(decryptor) => decryptor,
        Err(error) => return Err(map(error)),
    };
    budget.set(u64::MAX);
    decryptor.decrypt(iter::once(identity)).map_err(map)
}

/// Fails once `budget` bytes were read; the budget is lifted (`u64::MAX`) after the header.
struct Budgeted<R> {
    inner: R,
    budget: Rc<Cell<u64>>,
}

impl<R: Read> Read for Budgeted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.budget.get() != u64::MAX {
            let left = self.budget.get().checked_sub(n as u64);
            self.budget.set(left.ok_or(io::ErrorKind::InvalidData)?);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    /// Size of an encrypted age chunk (64 KiB and a tag).
    const CHUNK: usize = 64 * 1024 + 16;

    fn password(text: &str) -> Option<SecretString> {
        Some(SecretString::from(text.to_owned()))
    }

    /// `src/doc.bin` with `size` bytes, and an empty `inbox/`.
    fn setup(size: usize) -> (TempDir, Vec<PathBuf>, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("doc.bin");
        fs::write(
            &file,
            (0..size).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
        )
        .unwrap();
        let inbox = dir.path().join("inbox");
        fs::create_dir(&inbox).unwrap();
        (dir, vec![file], inbox)
    }

    fn open_in(
        sealed: &[u8],
        key: &TransferKey,
        pw: Option<SecretString>,
        inbox: &Path,
    ) -> Result<Received> {
        open(sealed, key, pw, inbox, "Reçu", Limits::new(1 << 30), |_| {})
    }

    #[track_caller]
    fn assert_refused(result: Result<Received>, inbox: &Path, codes: &[&str]) {
        let code = result.unwrap_err().code();
        assert!(codes.contains(&code), "{code}");
        assert_eq!(
            fs::read_dir(inbox).unwrap().count(),
            0,
            "something was left behind"
        );
    }

    fn header_len(sealed: &[u8]) -> usize {
        let mac = sealed.windows(5).position(|w| w == b"\n--- ").unwrap() + 5;
        mac + sealed[mac..].iter().position(|b| *b == b'\n').unwrap() + 1
    }

    /// Encrypts raw bytes for `key`, to build files `seal` never writes.
    fn seal_raw(key: &TransferKey, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = encryptor(&key.identity().to_public())
            .unwrap()
            .wrap_output(&mut out)
            .unwrap();
        w.write_all(content).unwrap();
        w.finish().unwrap();
        out
    }

    fn password_layer(text: &str, content: &[u8]) -> Vec<u8> {
        let mut recipient = age::scrypt::Recipient::new(password(text).unwrap());
        recipient.set_work_factor(SCRYPT_LOG_N);
        let mut out = Vec::new();
        let mut w = encryptor(&recipient)
            .unwrap()
            .wrap_output(&mut out)
            .unwrap();
        w.write_all(content).unwrap();
        w.finish().unwrap();
        out
    }

    #[test]
    fn round_trip() {
        let (_dir, paths, inbox) = setup(3_000_000);
        let mut sealed = Vec::new();
        let (key, manifest) = seal(&paths, None, &mut sealed).unwrap();
        assert_eq!((manifest.files, manifest.bytes), (1, 3_000_000));
        // The name is not visible, and a new key is made every time.
        assert!(!sealed.windows(7).any(|w| w == b"doc.bin"));
        let (other, _) = seal(&paths, None, io::sink()).unwrap();
        assert_ne!(
            key.to_secret_string().expose_secret(),
            other.to_secret_string().expose_secret()
        );

        let received = open_in(&sealed, &key, None, &inbox).unwrap();
        assert_eq!(received.folder, inbox.join("Reçu"));
        assert_eq!(
            fs::read(inbox.join("Reçu/doc.bin")).unwrap(),
            fs::read(&paths[0]).unwrap()
        );
    }

    #[test]
    fn password_layer_is_required_and_checked() {
        let (_dir, paths, inbox) = setup(200_000);
        let mut sealed = Vec::new();
        let (key, _) = seal(&paths, password("café ☕"), &mut sealed).unwrap();
        assert_refused(
            open_in(&sealed, &key, None, &inbox),
            &inbox,
            &["password_required"],
        );
        for wrong in ["", "cafe", "café ☕ "] {
            assert_refused(
                open_in(&sealed, &key, password(wrong), &inbox),
                &inbox,
                &["wrong_password"],
            );
        }
        open_in(&sealed, &key, password("café ☕"), &inbox).unwrap();
        assert_eq!(
            fs::read(inbox.join("Reçu/doc.bin")).unwrap(),
            fs::read(&paths[0]).unwrap()
        );
    }

    #[test]
    fn password_edge_cases() {
        let (_dir, paths, inbox) = setup(10);
        assert_eq!(
            seal(&paths, password(""), io::sink()).unwrap_err().code(),
            "empty_password"
        );
        let mut sealed = Vec::new();
        let (key, _) = seal(&paths, None, &mut sealed).unwrap();
        assert_refused(
            open_in(&sealed, &key, password("x"), &inbox),
            &inbox,
            &["password_unexpected"],
        );
    }

    #[test]
    fn scrypt_cost_is_capped() {
        let (_dir, _, inbox) = setup(0);
        let key = TransferKey::generate();
        let layer = password_layer("x", b"");
        let header = String::from_utf8_lossy(&layer[..header_len(&layer)]).into_owned();
        let end = header.find(" 10\n").unwrap();
        for cost in [&b" 21\n"[..], b" 40\n", b" 63\n"] {
            let mut hostile = layer.clone();
            hostile.splice(end..end + 4, cost.iter().copied());
            let sealed = seal_raw(&key, &hostile);
            assert_refused(
                open_in(&sealed, &key, password("x"), &inbox),
                &inbox,
                &["excessive_work"],
            );
        }
    }

    #[test]
    fn wrong_key_and_foreign_files() {
        let (_dir, paths, inbox) = setup(1000);
        let mut sealed = Vec::new();
        let (key, _) = seal(&paths, None, &mut sealed).unwrap();
        assert_refused(
            open_in(&sealed, &TransferKey::generate(), None, &inbox),
            &inbox,
            &["wrong_key"],
        );
        assert_refused(
            open_in(b"<html>404 not found</html>", &key, None, &inbox),
            &inbox,
            &["not_a_transfer"],
        );
        // Encrypted for the right key, but not one of our archives.
        assert_refused(
            open_in(&seal_raw(&key, &[b'x'; 2048]), &key, None, &inbox),
            &inbox,
            &["corrupted"],
        );
        assert_refused(
            open_in(&seal_raw(&key, b""), &key, None, &inbox),
            &inbox,
            &["truncated"],
        );
    }

    #[test]
    fn endless_header_is_refused() {
        let (_dir, _, inbox) = setup(0);
        // A stanza that never ends: 64-character body lines, for ever.
        let line = [&[b'A'; 64][..], b"\n"].concat();
        let endless = io::Cursor::new(b"age-encryption.org/v1\n-> x y\n".to_vec())
            .chain(Repeat { line, at: 0 });
        let result = open(
            endless,
            &TransferKey::generate(),
            None,
            &inbox,
            "Reçu",
            Limits::new(1000),
            |_| {},
        );
        assert_refused(result, &inbox, &["corrupted"]);
    }

    struct Repeat {
        line: Vec<u8>,
        at: usize,
    }

    impl Read for Repeat {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            for byte in buf.iter_mut() {
                *byte = self.line[self.at];
                self.at = (self.at + 1) % self.line.len();
            }
            Ok(buf.len())
        }
    }

    #[test]
    fn altered_byte_is_detected_everywhere() {
        let (_dir, paths, inbox) = setup(200_000);
        for pw in [None, password("x")] {
            let mut sealed = Vec::new();
            let (key, _) = seal(&paths, pw.clone(), &mut sealed).unwrap();
            let body = header_len(&sealed);
            for at in [
                0,
                25,
                body - 3,
                body,
                body + 16,
                body + 16 + CHUNK,
                sealed.len() - 1,
            ] {
                let mut altered = sealed.clone();
                altered[at] ^= 1;
                assert_refused(
                    open_in(&altered, &key, pw.clone(), &inbox),
                    &inbox,
                    &["corrupted", "not_a_transfer", "wrong_key"],
                );
            }
            let mut longer = sealed.clone();
            longer.push(0);
            assert_refused(open_in(&longer, &key, pw, &inbox), &inbox, &["corrupted"]);
        }
    }

    #[test]
    fn truncation_leaves_nothing() {
        let (_dir, paths, inbox) = setup(200_000);
        for pw in [None, password("x")] {
            let mut sealed = Vec::new();
            let (key, _) = seal(&paths, pw.clone(), &mut sealed).unwrap();
            let body = header_len(&sealed) + 16;
            let mut cuts = vec![0, 10, body - 20, body - 16, body - 1, body, body + 1];
            cuts.extend(
                (1..)
                    .map(|n| body + n * CHUNK)
                    .take_while(|c| *c < sealed.len()),
            );
            cuts.extend([
                body + CHUNK - 1,
                body + CHUNK + 1,
                sealed.len() - 16,
                sealed.len() - 1,
            ]);
            assert!(cuts.len() >= 14);
            for cut in cuts {
                assert_refused(
                    open_in(&sealed[..cut], &key, pw.clone(), &inbox),
                    &inbox,
                    &["truncated", "corrupted", "not_a_transfer"],
                );
            }
        }
    }

    /// Every file is complete and only zero padding is missing: the cut must still be noticed.
    #[test]
    fn truncation_inside_the_padding_is_detected() {
        let (_dir, paths, inbox) = setup(5_300_000);
        let mut sealed = Vec::new();
        let (key, _) = seal(&paths, None, &mut sealed).unwrap();
        let body = header_len(&sealed) + 16;
        let cut = body + (sealed.len() - body - 1) / CHUNK * CHUNK;
        // tar: folder header, file header, content, end of archive.
        let archive_len = 512 + 512 + 5_300_000usize.next_multiple_of(512) + 1024;
        assert!(
            (cut - body) / CHUNK * (CHUNK - 16) > archive_len,
            "padding too short"
        );
        assert_refused(
            open_in(&sealed[..cut], &key, None, &inbox),
            &inbox,
            &["truncated"],
        );
        open_in(&sealed, &key, None, &inbox).unwrap();
    }
}
