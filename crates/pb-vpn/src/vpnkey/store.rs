//! `keys.json`: VPN keys known to this Mac (public halves only) and the one chosen as exit.

use super::create::{is_fingerprint, parse_public_key};
use crate::fsutil;
use pb_core::model::VpnKeyInfo;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const KEYS_FILE: &str = "keys.json";
pub const DEFAULT_LISTEN_PORT: u16 = 8822;
pub const MAX_KEYS: usize = 8;
/// Local SOCKS ports, one per key.
pub const SOCKS_PORTS: std::ops::Range<u16> = 17080..17088;
const MAX_LABEL: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredKey {
    pub id: String,
    pub label: String,
    /// `ssh-ed25519 <base64>`.
    pub public_key: String,
    /// `SHA256:<base64>`, as logged by sshd.
    pub fingerprint: String,
    pub socks_port: u16,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub last_seen: Option<i64>,
}

impl StoredKey {
    pub fn expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }

    /// These fields end up in sshd's configuration and `authorized_keys`: never trust the file blindly.
    fn is_valid(&self) -> bool {
        is_key_id(&self.id)
            && clean_label(&self.label).as_deref() == Some(self.label.as_str())
            && parse_public_key(&self.public_key).as_deref() == Some(self.public_key.as_str())
            && is_fingerprint(&self.fingerprint)
            && SOCKS_PORTS.contains(&self.socks_port)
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyStore {
    pub listen_port: u16,
    pub in_use: Option<String>,
    pub keys: Vec<StoredKey>,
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
        let mut s = match fsutil::read_json::<KeyStore>(&dir.join(KEYS_FILE)) {
            Ok(Some(s)) => s,
            Ok(None) => Self::default(),
            Err(e) => {
                tracing::warn!(error = %e, "keys.json unreadable, no VPN key accepted");
                Self::default()
            }
        };
        let mut kept: Vec<StoredKey> = Vec::new();
        for k in std::mem::take(&mut s.keys) {
            let duplicate = kept
                .iter()
                .any(|o| o.id == k.id || o.socks_port == k.socks_port);
            if k.is_valid() && !duplicate {
                kept.push(k);
            } else {
                tracing::warn!("invalid entry dropped from keys.json");
            }
        }
        s.keys = kept;
        if s.listen_port == 0 {
            s.listen_port = DEFAULT_LISTEN_PORT;
        }
        if !s.in_use.as_deref().is_some_and(|id| s.get(id).is_some()) {
            s.in_use = None;
        }
        s
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        fsutil::write_json(&dir.join(KEYS_FILE), self)
    }

    pub fn get(&self, id: &str) -> Option<&StoredKey> {
        self.keys.iter().find(|k| k.id == id)
    }

    /// Keys accepted at `now`.
    pub fn active(&self, now: i64) -> impl Iterator<Item = &StoredKey> {
        self.keys.iter().filter(move |k| !k.expired(now))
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
        }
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
