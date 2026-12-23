//! `keys.json`: VPN keys known to this Mac (public halves only) and the one chosen as exit.

use super::create::{is_fingerprint, parse_public_key};
use crate::fsutil;
use pb_core::model::{VpnKeyInfo, VpnKeyKind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const KEYS_FILE: &str = "keys.json";
pub const DEFAULT_LISTEN_PORT: u16 = 8822;
pub const MAX_KEYS: usize = 8;
/// Local SOCKS ports, one per key.
pub const SOCKS_PORTS: std::ops::Range<u16> = 17080..17088;
const MAX_LABEL: usize = 32;
/// Prefix of the markers of the one-time keys never used ([`arm`]).
const MARKER_PREFIX: &str = "key-once-";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredKey {
    pub id: String,
    pub label: String,
    /// `ssh-ed25519 <base64>`.
    pub public_key: String,
    /// `SHA256:<base64>`, as logged by sshd.
    pub fingerprint: String,
    /// 0 for a guest key, which opens no port here.
    pub socks_port: u16,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub last_seen: Option<i64>,
    #[serde(default)]
    pub kind: VpnKeyKind,
    /// One-time key: the first successful login uses it up. Always true for a guest key.
    #[serde(default)]
    pub once: bool,
    /// First login of a one-time key: refused from then on, its session goes on until `expires_at`.
    #[serde(default)]
    pub used_at: Option<i64>,
}

impl StoredKey {
    pub fn expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }

    pub fn is_guest(&self) -> bool {
        self.kind == VpnKeyKind::Guest
    }

    /// May log in at `now` (a guest key: as soon as its proxy is ready).
    pub fn accepted(&self, now: i64) -> bool {
        self.used_at.is_none() && !self.expired(now)
    }

    /// One-time key still waiting for its only login.
    pub fn waiting(&self, now: i64) -> bool {
        self.once && self.accepted(now)
    }

    /// These fields end up in sshd's configuration and `authorized_keys`: never trust the file blindly.
    fn is_valid(&self) -> bool {
        is_key_id(&self.id)
            && clean_label(&self.label).as_deref() == Some(self.label.as_str())
            && parse_public_key(&self.public_key).as_deref() == Some(self.public_key.as_str())
            && is_fingerprint(&self.fingerprint)
            && (self.is_guest() || SOCKS_PORTS.contains(&self.socks_port))
            // Until the year 9999: written with 4 digits in `authorized_keys`.
            && (0..253_402_300_800).contains(&self.expires_at)
    }

    pub fn info(&self, in_use: bool) -> VpnKeyInfo {
        VpnKeyInfo {
            id: self.id.clone(),
            label: self.label.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            connected: false,
            peer_ip: None,
            last_seen: self.last_seen,
            socks_port: self.socks_port,
            in_use,
            kind: self.kind,
            once: self.once,
            used_at: self.used_at,
        }
    }
}

fn is_key_id(id: &str) -> bool {
    id.len() == 8
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Trimmed label, `None` when it is not acceptable.
pub fn clean_label(label: &str) -> Option<String> {
    let l = label.trim();
    let n = l.chars().take(MAX_LABEL + 1).count();
    ((1..=MAX_LABEL).contains(&n)
        && l.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_')))
    .then(|| l.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStore {
    pub listen_port: u16,
    pub in_use: Option<String>,
    pub keys: Vec<StoredKey>,
}

/// `keys.json`. One-time keys are apart: an older version, which would accept them again and again, does not
/// see them.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct StoreFile {
    listen_port: u16,
    in_use: Option<String>,
    keys: Vec<StoredKey>,
    once_keys: Vec<StoredKey>,
}

fn marker(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{MARKER_PREFIX}{id}"))
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Marker of a new one-time key: without it, the key counts as used. Removing it needs no disk space, unlike
/// saving `keys.json`.
pub fn arm(dir: &Path, id: &str) -> std::io::Result<()> {
    fsutil::write_private(&marker(dir, id), b"")?;
    sync_dir(dir)
}

/// The key was used (or is forgotten).
pub fn disarm(dir: &Path, id: &str) -> std::io::Result<()> {
    fsutil::remove(&marker(dir, id))?;
    sync_dir(dir)
}

pub fn is_armed(dir: &Path, id: &str) -> bool {
    std::fs::symlink_metadata(marker(dir, id)).is_ok_and(|m| m.is_file())
}

impl Default for KeyStore {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_LISTEN_PORT,
            in_use: None,
            keys: vec![],
        }
    }
}

impl KeyStore {
    /// Load (an unreadable file starts empty: no key is accepted). Invalid entries are dropped.
    pub fn load(dir: &Path) -> Self {
        let mut file = match fsutil::read_json::<StoreFile>(&dir.join(KEYS_FILE)) {
            Ok(Some(s)) => s,
            Ok(None) => StoreFile::default(),
            Err(e) => {
                tracing::warn!(error = %e, "keys.json unreadable, no VPN key accepted");
                StoreFile::default()
            }
        };
        for k in &mut file.once_keys {
            k.once = true;
        }
        let mut kept: Vec<StoredKey> = Vec::new();
        for mut k in file.keys.into_iter().chain(file.once_keys) {
            if k.is_guest() {
                k.once = true;
                k.socks_port = 0;
            }
            let duplicate = kept
                .iter()
                .any(|o| o.id == k.id || (!k.is_guest() && o.socks_port == k.socks_port));
            if k.is_valid() && !duplicate {
                kept.push(k);
            } else {
                tracing::warn!("invalid entry dropped from keys.json");
            }
        }
        kept.sort_by_key(|k| k.created_at);
        let mut s = Self {
            listen_port: file.listen_port,
            in_use: file.in_use,
            keys: kept,
        };
        if s.listen_port == 0 {
            s.listen_port = DEFAULT_LISTEN_PORT;
        }
        let exit = s.in_use.as_deref().and_then(|id| s.get(id));
        if !exit.is_some_and(|k| !k.is_guest()) {
            s.in_use = None;
        }
        s
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let (once_keys, keys) = self.keys.iter().cloned().partition(|k| k.once);
        let file = StoreFile {
            listen_port: self.listen_port,
            in_use: self.in_use.clone(),
            keys,
            once_keys,
        };
        fsutil::write_json(&dir.join(KEYS_FILE), &file)
    }

    pub fn get(&self, id: &str) -> Option<&StoredKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Keys accepted at `now`.
    pub fn active(&self, now: i64) -> impl Iterator<Item = &StoredKey> {
        self.keys.iter().filter(move |k| k.accepted(now))
    }

    pub fn free_port(&self) -> Option<u16> {
        SOCKS_PORTS
            .into_iter()
            .find(|p| self.keys.iter().all(|k| k.socks_port != *p))
    }

    /// Forget a key; it stops being the chosen exit.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.keys.len();
        self.keys.retain(|k| k.id != id);
        if self.in_use.as_deref() == Some(id) {
            self.in_use = None;
        }
        self.keys.len() != before
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testutil::{FAKE_FINGERPRINT, FAKE_PUBLIC_KEY};

    pub(crate) fn key(id: &str, port: u16, expires_at: i64) -> StoredKey {
        StoredKey {
            id: id.into(),
            label: "Chez Léa".into(),
            public_key: FAKE_PUBLIC_KEY.into(),
            fingerprint: FAKE_FINGERPRINT.into(),
            socks_port: port,
            created_at: 1,
            expires_at,
            last_seen: None,
            kind: VpnKeyKind::Exit,
            once: false,
            used_at: None,
        }
    }

    #[test]
    fn markers() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        assert!(!is_armed(d.path(), "0000000a"));
        arm(d.path(), "0000000a").unwrap();
        assert!(is_armed(d.path(), "0000000a"));
        let md = std::fs::metadata(marker(d.path(), "0000000a")).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        disarm(d.path(), "0000000a").unwrap();
        disarm(d.path(), "0000000a").unwrap();
        assert!(!is_armed(d.path(), "0000000a"));
    }

    #[test]
    fn older_file_is_read_and_used_keys_are_not_active() {
        let d = tempfile::tempdir().unwrap();
        // As written before one-time keys existed.
        let old = format!(
            r#"{{"listen_port":8822,"in_use":"0000000a","keys":[{{"id":"0000000a","label":"Chez Léa",
            "public_key":"{FAKE_PUBLIC_KEY}","fingerprint":"{FAKE_FINGERPRINT}","socks_port":17080,
            "created_at":1,"expires_at":9,"last_seen":null}}]}}"#
        );
        std::fs::write(d.path().join(KEYS_FILE), old).unwrap();
        let mut s = KeyStore::load(d.path());
        assert_eq!(s.keys, vec![key("0000000a", 17080, 9)]);
        assert_eq!(s.in_use.as_deref(), Some("0000000a"));
        assert_eq!(s.active(8).count(), 1);
        assert!(!s.keys[0].waiting(8));

        s.keys[0].once = true;
        assert!(s.keys[0].waiting(8) && !s.keys[0].waiting(9));
        s.keys[0].used_at = Some(5);
        s.save(d.path()).unwrap();
        assert_eq!(KeyStore::load(d.path()), s);
        s.keys[0].used_at = None;
        s.keys.push(key("0000000b", 17081, 9));
        s.save(d.path()).unwrap();
        assert_eq!(KeyStore::load(d.path()).keys.len(), 2);

        // As read by a version without one-time keys.
        #[derive(Deserialize)]
        struct OldKey {
            id: String,
        }
        #[derive(Deserialize)]
        struct OldStore {
            keys: Vec<OldKey>,
        }
        let old: OldStore = fsutil::read_json(&d.path().join(KEYS_FILE))
            .unwrap()
            .unwrap();
        let ids: Vec<&str> = old.keys.iter().map(|k| k.id.as_str()).collect();
        assert_eq!(ids, ["0000000b"]);
        s.keys.pop();
        s.keys[0].used_at = Some(5);
        assert_eq!(s.active(8).count(), 0);

        // A guest key is always a one-time key, has no local port and is never the exit.
        s.keys[0] = key("0000000a", 17080, 9);
        s.keys[0].kind = VpnKeyKind::Guest;
        s.save(d.path()).unwrap();
        let back = KeyStore::load(d.path());
        assert!(back.keys[0].once);
        assert_eq!((back.keys[0].socks_port, back.in_use.clone()), (0, None));
        assert_eq!(back.active(8).count(), 1);
        assert_eq!(back.free_port(), Some(17080));
        s.keys.push(StoredKey {
            id: "0000000b".into(),
            ..s.keys[0].clone()
        });
        s.save(d.path()).unwrap();
        assert_eq!(KeyStore::load(d.path()).keys.len(), 2);
    }

    #[test]
    fn labels() {
        assert_eq!(
            clean_label("  Été chez-Léa_2 ").as_deref(),
            Some("Été chez-Léa_2")
        );
        assert!(clean_label(&"é".repeat(32)).is_some());
        for bad in ["", "   ", "a\nb", "a\"b", "a/b", &"é".repeat(33)] {
            assert_eq!(clean_label(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn load_drops_invalid_entries_and_keeps_ports_unique() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(KeyStore::load(d.path()), KeyStore::default());
        let mut evil = key("0000000b", 17082, 9);
        evil.public_key.push_str("\nssh-ed25519 AAAA");
        let s = KeyStore {
            listen_port: 0,
            in_use: Some("0000000b".into()),
            keys: vec![
                key("0000000a", 17080, 9),
                evil,
                key("0000000c", 17080, 9),
                key("../../ab", 17083, 9),
                key("0000000d", 22, 9),
            ],
        };
        s.save(d.path()).unwrap();
        let mut back = KeyStore::load(d.path());
        assert_eq!(back.keys, vec![key("0000000a", 17080, 9)]);
        assert_eq!(back.in_use, None);
        assert_eq!(back.listen_port, DEFAULT_LISTEN_PORT);
        assert_eq!(back.free_port(), Some(17081));
        assert_eq!(back.active(8).count(), 1);
        assert_eq!(back.active(9).count(), 0);
        back.in_use = Some("0000000a".into());
        assert!(back.remove("0000000a"));
        assert_eq!(back.in_use, None);
        assert!(!back.remove("0000000a"));
        std::fs::write(d.path().join(KEYS_FILE), "{").unwrap();
        assert_eq!(KeyStore::load(d.path()), KeyStore::default());
    }
}
