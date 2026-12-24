use super::store::tests::key;
use super::store::KEYS_FILE;
use super::*;
use crate::sys::PS;
use crate::testutil::{FakeProcess, FakeSystem, FAKE_FINGERPRINT, FAKE_SSH_UID};
use pb_core::now_ts;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

struct Fixture {
    root: tempfile::TempDir,
    sys: Arc<FakeSystem>,
    keys: KeyService,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        sys.respond(PS, &[], 0, "", "");
        let keys = KeyService::new(
            sys.clone(),
            &root.path().join("vpn"),
            &root.path().join("k"),
        );
        Self { root, sys, keys }
    }

    fn with_store(keys: Vec<StoredKey>, in_use: Option<&str>) -> Self {
        let f = Self::new();
        let s = KeyStore {
            keys,
            in_use: in_use.map(str::to_string),
            ..Default::default()
        };
        let dir = f.root.path().join("vpn");
        s.save(&dir).unwrap();
        for k in s.keys.iter().filter(|k| k.once) {
            store::arm(&dir, &k.id).unwrap();
        }
        f
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.root.path().join(name)).unwrap_or_default()
    }

    fn log(&self, line: &str) {
        std::fs::OpenOptions::new()
            .append(true)
            .open(self.root.path().join("vpn/key-sshd.log"))
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
    }

    fn listeners(&self) -> Vec<Arc<FakeProcess>> {
        self.sys.spawned.lock().unwrap().clone()
    }

    fn signals(&self) -> Vec<(i32, i32)> {
        self.sys.signals.lock().unwrap().clone()
    }
}

fn accepted() -> String {
    format!(
        "Accepted publickey for _sshd from 192.0.2.9 port 5555 ssh2: ED25519 {FAKE_FINGERPRINT}\r\n"
    )
}

#[tokio::test(start_paused = true)]
async fn create_starts_a_restricted_listener_and_stores_no_secret() {
    let f = Fixture::new();
    f.keys.tick().await;
    assert!(f.listeners().is_empty(), "no key, no listener");
    assert!(!f.root.path().join("k").exists());

    let b = f
        .keys
        .create(" Chez Léa ", &["192.0.2.1".into()], None)
        .await
        .unwrap();
    assert_eq!(b.key.label, "Chez Léa");
    assert_eq!(b.key.socks_port, 17080);
    assert_eq!(b.key.expires_at - b.key.created_at, 90 * 86_400);
    assert_eq!(b.addresses, ["192.0.2.1:8822"]);
    assert!(b
        .files
        .iter()
        .all(|x| !x.content.contains("Léa") && !x.content.contains(&b.passphrase)));

    let l = f.listeners();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].program, Path::new(SSHD));
    assert_eq!(&l[0].args[..3], ["-D", "-e", "-f"]);
    assert!(f
        .file("k/sshd_config")
        .contains("PermitListen 127.0.0.1:17080 "));
    let access = f.file("k/authorized_keys");
    assert_eq!(access.lines().count(), 1);
    assert!(access.contains("permitlisten=\"127.0.0.1:17080\","));
    let mode = |n: &str| {
        let md = std::fs::metadata(f.root.path().join(n)).unwrap();
        md.permissions().mode() & 0o777
    };
    assert_eq!(mode("k"), 0o711);
    assert_eq!(mode("k/hote"), 0o400);
    assert_eq!(mode("k/authorized_keys"), 0o400);
    assert_eq!(mode("k/sshd_config"), 0o444);
    assert_eq!(mode("vpn/keys.json"), 0o600);
    let stored = f.file("vpn/keys.json");
    assert!(!stored.contains(&b.passphrase) && !stored.contains("PRIVATE"));

    let s = f.keys.status().await;
    assert!(s.listening && s.message.is_none());
    assert_eq!(s.keys, vec![b.key]);
}

#[tokio::test(start_paused = true)]
async fn create_checks_its_input() {
    let f = Fixture::with_store(
        (0..8)
            .map(|i| key(&format!("0000000{i}"), 17080 + i, 1))
            .collect(),
        None,
    );
    let a = ["192.0.2.1".to_string()];
    for (label, addrs, days) in [
        ("", &a[..], None),
        ("a\nb", &a[..], None),
        ("ok", &[][..], None),
        ("ok", &["-x".to_string()][..], None),
        ("ok", &a[..], Some(0)),
        ("ok", &a[..], Some(366)),
        // Expired keys count until they are revoked.
        ("ok", &a[..], None),
    ] {
        let r = f.keys.create(label, addrs, days).await;
        assert!(matches!(r, Err(VpnError::Invalid(_))), "{label:?} {days:?}");
    }
    f.keys.revoke("00000003").await.unwrap();
    let b = f.keys.create("ok", &a, Some(1)).await.unwrap();
    assert_eq!(b.key.socks_port, 17083);
}

#[tokio::test(start_paused = true)]
async fn connection_needs_the_sshd_account_on_the_port() {
    let now = now_ts();
    let f = Fixture::with_store(vec![key("0000000a", 17080, now + 999)], Some("0000000a"));
    f.keys.tick().await;
    // A local program squats the port.
    f.sys.listeners.lock().unwrap().insert(17080, 501);
    let s = f.keys.status().await;
    assert!(!s.keys[0].connected);
    let m = s.message.unwrap();
    assert!(m.contains("port local 17080 est occupé"), "{m}");
    assert!(!f.keys.selected().await.unwrap().connected);
    f.log("Invalid user ");
    f.log(&accepted());
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    let mut s = f.keys.status().await;
    assert_eq!(s.message, None);
    let k = s.keys.remove(0);
    assert!(k.connected && k.in_use);
    assert_eq!((k.peer_ip, k.last_seen.is_some()), (None, true));
    f.sys
        .peers
        .lock()
        .unwrap()
        .insert(17080, "192.0.2.9".parse().unwrap());
    // A second login with the same key, from elsewhere, does not hold the port.
    f.log(&accepted().replace("192.0.2.9", "203.0.113.66"));
    let k = f.keys.status().await.keys.remove(0);
    assert_eq!(k.peer_ip.as_deref(), Some("192.0.2.9"));
    assert!(k.last_seen.is_some());
    let s = f.keys.selected().await.unwrap();
    assert!(s.connected);
    assert_eq!(
        (s.id.as_str(), s.label.as_str(), s.socks_port, s.peer_ip),
        ("0000000a", "Chez Léa", 17080, "192.0.2.9".parse().ok())
    );
    f.sys.listeners.lock().unwrap().clear();
    let s = f.keys.selected().await.unwrap();
    assert!(!s.connected && s.peer_ip.is_none());
}

#[tokio::test(start_paused = true)]
async fn revoke_clears_the_exit_and_reports_surviving_sessions() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            key("0000000a", 17080, now + 999),
            key("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.sys.dedicated.store(true, Ordering::SeqCst);
    f.keys.select(Some("0000000a")).await.unwrap();
    assert!(f.keys.select(Some("0000000c")).await.is_err());
    f.keys.tick().await;
    assert!(matches!(
        f.keys.revoke("0000000c").await,
        Err(VpnError::NotFound(_))
    ));
    // A session that nothing kills.
    let ps = format!(" 77 1 {FAKE_SSH_UID} sshd: _sshd@notty\n");
    f.sys.respond(PS, &["-U"], 0, &ps, "");
    let e = f.keys.revoke("0000000a").await.unwrap_err().to_string();
    assert!(e.contains("n'a pas pu être coupée"), "{e}");
    assert_eq!(f.signals()[0], (77, libc::SIGTERM));
    assert!(f.signals().contains(&(77, libc::SIGKILL)));
    assert_eq!(f.keys.selected().await, None);
    let s = f.keys.status().await;
    assert_eq!(s.keys.len(), 1);
    assert!(s.listening && s.message.is_some());
    assert_eq!(f.file("k/authorized_keys").lines().count(), 1);
    assert!(!f.file("vpn/keys.json").contains("0000000a"));

    // Retried by the loop until the session is gone.
    f.sys.respond(PS, &["-U"], 1, "", "");
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert_eq!(f.keys.status().await.message, None);

    f.keys.revoke("0000000b").await.unwrap();
    let l = f.listeners();
    assert!(l.iter().all(|p| p.terminated.load(Ordering::SeqCst)));
    assert!(!f.root.path().join("k/authorized_keys").exists());
    assert!(!f.keys.status().await.listening);
}

#[tokio::test(start_paused = true)]
async fn unsaved_revocation_is_retried() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            key("0000000a", 17080, now + 999),
            key("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.sys.dedicated.store(true, Ordering::SeqCst);
    f.sys.respond(PS, &["-U"], 1, "", "");
    f.keys.tick().await;
    // Something in the way of the temporary file: saving fails, even for root.
    let obstacle = f.root.path().join("vpn/keys.json.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    let e = f.keys.revoke("0000000a").await.unwrap_err().to_string();
    assert!(e.contains("n'a pas pu être enregistrée"), "{e}");
    assert!(!e.contains("n'a pas pu être coupée"), "{e}");
    assert_eq!(f.file("k/authorized_keys").lines().count(), 1, "cut anyway");

    // The cut fails too: both are reported.
    let ps = format!(" 77 1 {FAKE_SSH_UID} sshd: _sshd@notty\n");
    f.sys.respond(PS, &["-U"], 0, &ps, "");
    let e = f.keys.revoke("0000000b").await.unwrap_err().to_string();
    assert!(e.contains("n'a pas pu être enregistrée"), "{e}");
    assert!(e.contains("n'a pas pu être coupée"), "{e}");
    f.sys.respond(PS, &["-U"], 1, "", "");

    f.keys.tick().await;
    let m = f.keys.status().await.message.unwrap();
    assert!(m.contains("serait de nouveau acceptée"), "{m}");
    assert!(f.file("vpn/keys.json").contains("0000000a"));
    std::fs::remove_dir(&obstacle).unwrap();
    f.keys.tick().await;
    let stored = f.file("vpn/keys.json");
    assert!(!stored.contains("0000000a") && !stored.contains("0000000b"));
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert_eq!(f.keys.status().await.message, None);
}

#[tokio::test(start_paused = true)]
async fn expiry_stops_the_listener() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            key("0000000a", 17080, now + 100),
            key("0000000b", 17081, now + 200),
        ],
        None,
    );
    f.keys.tick_at(now).await;
    f.keys.tick_at(now + 50).await;
    assert_eq!(f.listeners().len(), 1);
    f.keys.tick_at(now + 100).await;
    assert_eq!(f.listeners().len(), 2);
    assert!(f.listeners()[0].terminated.load(Ordering::SeqCst));
    let access = f.file("k/authorized_keys");
    assert_eq!(access.lines().count(), 1);
    assert!(access.contains("permitlisten=\"127.0.0.1:17081\","));
    f.keys.tick_at(now + 200).await;
    assert_eq!(f.listeners().len(), 2);
    assert!(f.listeners()[1].terminated.load(Ordering::SeqCst));
    assert!(!f.root.path().join("k/authorized_keys").exists());
    assert_eq!(f.keys.status().await.keys.len(), 2, "listed until revoked");
}

#[tokio::test(start_paused = true)]
async fn listener_restarts_with_backoff_and_says_why_it_stopped() {
    let now = now_ts();
    let f = Fixture::with_store(vec![key("0000000a", 17080, now + 999)], None);
    f.keys.tick().await;
    f.log("error: Bind to port 8822 on :: failed: Address already in use.\r\nfatal: Cannot bind any address.\r\n");
    f.listeners()[0].exited.store(true, Ordering::SeqCst);
    let s = f.keys.status().await;
    assert!(!s.listening);
    let m = s.message.unwrap();
    assert!(m.contains("port 8822 est déjà utilisé"), "{m}");
    f.keys.tick().await;
    assert_eq!(f.listeners().len(), 1, "waits before retrying");
    tokio::time::sleep(BACKOFF_MIN).await;
    f.keys.tick().await;
    assert_eq!(f.listeners().len(), 2);
    let s = f.keys.status().await;
    assert!(s.listening && s.message.is_none());
}

#[tokio::test(start_paused = true)]
async fn recover_and_shutdown_leave_nothing_running() {
    let now = now_ts();
    let f = Fixture::with_store(vec![key("0000000a", 17080, now + 999)], None);
    f.keys.recover().await;
    assert_eq!(f.sys.count(PS, &[]), 0, "never used: nothing to look for");
    sshd::ensure_dir(&f.root.path().join("k")).unwrap();
    std::fs::write(f.root.path().join("k/authorized_keys"), "old").unwrap();
    f.sys.dedicated.store(true, Ordering::SeqCst);
    let ps = format!(" 77 1 {FAKE_SSH_UID} sshd: _sshd@notty\n");
    f.sys.respond(PS, &["-U"], 0, &ps, "");
    f.keys.recover().await;
    assert!(f.signals().contains(&(77, libc::SIGTERM)));
    assert!(!f.root.path().join("k/authorized_keys").exists());

    f.sys.respond(PS, &["-U"], 1, "", "");
    f.keys.tick().await;
    assert_eq!(f.listeners().len(), 1);
    f.keys.shutdown().await;
    assert!(f.listeners()[0].terminated.load(Ordering::SeqCst));
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    let a = ["192.0.2.1".to_string()];
    assert!(f.keys.create("ok", &a, None).await.is_err());
    assert_eq!(f.listeners().len(), 1);
    assert!(f.root.path().join("vpn").join(KEYS_FILE).exists());
}

// ---------------------------------------------------------------------------------------------
// One-time keys
// ---------------------------------------------------------------------------------------------

fn once(id: &str, port: u16, expires_at: i64) -> StoredKey {
    StoredKey {
        once: true,
        ..key(id, port, expires_at)
    }
}

/// Another key than the one of [`accepted`].
fn other(id: &str, port: u16, expires_at: i64) -> StoredKey {
    StoredKey {
        fingerprint: FAKE_FINGERPRINT.replace("AAA", "BBB"),
        ..key(id, port, expires_at)
    }
}

impl Fixture {
    async fn stored(&self, id: &str) -> StoredKey {
        self.keys.lock().await.store.get(id).unwrap().clone()
    }

    /// The daemon dies and starts again; `sshd` and its files are left as they are.
    fn crash(self) -> Self {
        let keys = KeyService::new(
            self.sys.clone(),
            &self.root.path().join("vpn"),
            &self.root.path().join("k"),
        );
        Self { keys, ..self }
    }

    fn cuts(&self) -> usize {
        let l = self.listeners();
        l.iter()
            .filter(|p| p.terminated.load(Ordering::SeqCst))
            .count()
    }
}

#[tokio::test(start_paused = true)]
async fn one_time_key_is_withdrawn_and_its_session_goes_on() {
    let now = now_ts();
    let f = Fixture::with_store(vec![other("0000000b", 17081, now + 9999)], None);
    f.keys.tick().await;
    let a = ["192.0.2.1".to_string()];
    let options = KeyOptions {
        once: true,
        ..Default::default()
    };
    let k = f.keys.create_with("ok", &a, options).await.unwrap().key;
    assert!(k.once && k.used_at.is_none());
    assert_eq!(k.expires_at - k.created_at, 86_400);
    assert_eq!(f.listeners().len(), 1, "the new key needs no restart");
    assert_eq!(f.file("k/authorized_keys").lines().count(), 2);
    assert_eq!(f.keys.period().await, WAITING_PERIOD);

    f.sys
        .listeners
        .lock()
        .unwrap()
        .insert(k.socks_port, FAKE_SSH_UID);
    f.log(&accepted());
    f.keys.tick().await;
    let access = f.file("k/authorized_keys");
    assert!(access.contains(":17081\"") && !access.contains(":17080\""));
    let stored = KeyStore::load(&f.root.path().join("vpn"));
    assert!(stored.get(&k.id).unwrap().used_at.is_some());
    assert_eq!(f.keys.period().await, ACTIVE_PERIOD);
    let info = |s: VpnKeyStatus| s.keys.into_iter().find(|i| i.id == k.id).unwrap();
    let i = info(f.keys.status().await);
    assert!(i.connected && i.once && i.used_at.is_some());
    f.keys.select(Some(&k.id)).await.unwrap();
    assert!(f.keys.selected().await.unwrap().connected);
    f.keys.select(None).await.unwrap();

    f.keys.create("autre", &a, None).await.unwrap();
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 0));

    // The session ends: still listed, cannot be chosen, and its expiry cuts nobody.
    f.log("Disconnected from user _sshd 192.0.2.9 port 5555\r\n");
    f.sys.listeners.lock().unwrap().clear();
    f.keys.tick().await;
    let s = f.keys.status().await;
    assert_eq!(s.message, None);
    assert!(!info(s).connected);
    assert!(f.keys.select(Some(&k.id)).await.is_err());
    assert_eq!(f.keys.status().await.keys.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn used_key_leaves_the_list_once_expired() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 100),
            other("0000000b", 17081, now + 9999),
        ],
        None,
    );
    f.keys.tick_at(now).await;
    f.log(&accepted());
    f.keys.tick_at(now + 1).await;
    f.log("Disconnected from user _sshd 192.0.2.9 port 5555\r\n");
    f.keys.tick_at(now + 99).await;
    assert_eq!(f.keys.lock().await.store.keys.len(), 2);
    f.keys.tick_at(now + 100).await;
    let stored = KeyStore::load(&f.root.path().join("vpn"));
    assert_eq!(stored.keys.len(), 1);
    assert_eq!((f.listeners().len(), f.cuts()), (1, 0), "nobody is cut");
}

#[tokio::test(start_paused = true)]
async fn expiry_cuts_a_used_key_still_open() {
    let now = now_ts();
    let f = Fixture::with_store(vec![once("0000000a", 17080, now + 100)], None);
    f.keys.tick_at(now).await;
    f.log(&accepted());
    f.keys.tick_at(now + 1).await;
    // No key accepted any more, but the listener and the session stay. The port is not even open.
    assert_eq!(f.file("k/authorized_keys"), "");
    f.keys.tick_at(now + 99).await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 0));
    f.keys.tick_at(now + 100).await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 1));
    assert!(f.keys.lock().await.store.keys.is_empty());
}

#[tokio::test(start_paused = true)]
async fn lost_connection_is_noticed_without_a_log_line() {
    let now = now_ts();
    let f = Fixture::with_store(vec![once("0000000a", 17080, now + 100)], None);
    f.sys.dedicated.store(true, Ordering::SeqCst);
    f.sys.respond(PS, &["-U"], 1, "", "");
    f.keys.tick_at(now).await;
    let pid = f.listeners()[0].pid;
    let sshd = format!(" {pid} 1 {FAKE_SSH_UID} sshd: /usr/sbin/sshd -D\n");
    let session = format!(" 77 {pid} {FAKE_SSH_UID} sshd: _sshd\n");
    f.sys
        .respond(PS, &["-U"], 0, &(sshd.clone() + &session), "");
    f.log(&accepted());
    f.keys.tick_at(now + 1).await;
    assert_eq!(f.keys.lock().await.open.len(), 1);
    f.sys.respond(PS, &["-U"], 0, &sshd, "");
    f.keys.tick_at(now + 2).await;
    assert!(f.keys.lock().await.open.is_empty());
}

#[tokio::test(start_paused = true)]
async fn second_login_with_a_one_time_key_cuts_everything() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    let second = accepted().replace("192.0.2.9", "203.0.113.66");
    f.log(&(accepted() + &second));
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (2, 1));
    assert!(f.stored("0000000a").await.used_at.is_some());
    let access = f.file("k/authorized_keys");
    assert!(access.contains(":17081\"") && !access.contains(":17080\""));
    let s = f.keys.status().await;
    assert!(s.listening);
    let m = s.message.unwrap();
    assert!(m.contains("a servi deux fois"), "{m}");

    // Also when the second one comes later, read by a status request.
    f.log(&second);
    f.keys.status().await;
    assert_eq!((f.listeners().len(), f.cuts()), (3, 2));
    f.keys.revoke("0000000a").await.unwrap();
    assert_eq!(f.keys.status().await.message, None);
}

#[tokio::test(start_paused = true)]
async fn login_just_before_a_crash_uses_the_key_up() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    f.log(&accepted());
    assert!(!f
        .file("vpn/keys.json")
        .contains(&format!("\"used_at\": {now}")));
    let f = f.crash();
    f.keys.recover().await;
    f.keys.tick().await;
    let used = f.stored("0000000a").await.used_at;
    assert!(used.is_some());
    let stored = KeyStore::load(&f.root.path().join("vpn"));
    assert_eq!(stored.get("0000000a").unwrap().used_at, used);
    assert!(!f.file("k/authorized_keys").contains(":17080\""));
    assert_eq!(f.keys.status().await.message, None);

    // The same line, read at the next start, is not a second login.
    let f = f.crash();
    f.keys.recover().await;
    f.keys.tick().await;
    assert_eq!(f.keys.status().await.message, None);
    assert_eq!(f.stored("0000000a").await.used_at, used);
}

#[tokio::test(start_paused = true)]
async fn unsaved_use_never_makes_the_key_usable_again() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    let obstacle = f.root.path().join("vpn/keys.json.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    f.log(&accepted());
    // More than what the log may hold when nothing has to be kept.
    f.log(&"noise noise\n".repeat(100_000));
    f.keys.tick().await;
    assert!(!f.file("k/authorized_keys").contains(":17080\""));
    let m = f.keys.status().await.message.unwrap();
    assert!(m.contains("reste refusée"), "{m}");
    f.keys.shutdown().await;

    // Several starts without being able to save: the missing marker tells, even without the log.
    std::fs::remove_file(f.root.path().join("vpn/key-sshd.log")).unwrap();
    let mut f = f;
    for _ in 0..2 {
        f = f.crash();
        f.keys.recover().await;
        f.keys.tick().await;
        assert!(f.stored("0000000a").await.used_at.is_some());
        assert!(!f.file("k/authorized_keys").contains(":17080\""));
        assert!(f.keys.status().await.listening);
    }
    std::fs::remove_dir(&obstacle).unwrap();
    f.keys.tick().await;
    assert_eq!(f.keys.status().await.message, None);
    let stored = KeyStore::load(&f.root.path().join("vpn"));
    assert!(stored.get("0000000a").unwrap().used_at.is_some());
}

#[tokio::test(start_paused = true)]
async fn key_that_cannot_be_withdrawn_closes_everything() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    let obstacle = f.root.path().join("k/authorized_keys.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    f.log(&accepted());
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 1));
    assert!(!f.root.path().join("k/authorized_keys").exists());
    let s = f.keys.status().await;
    assert!(!s.listening && s.message.is_some());
    std::fs::remove_dir(&obstacle).unwrap();
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert!(f.keys.status().await.listening);
    assert!(!f.file("k/authorized_keys").contains(":17080\""));
}

#[tokio::test(start_paused = true)]
async fn login_missing_from_the_log_uses_the_key_up() {
    let now = now_ts();
    let f = Fixture::with_store(vec![once("0000000a", 17080, now + 999)], None);
    f.keys.tick().await;
    tokio::time::sleep(ACTIVE_PERIOD).await;
    // The log could not be written, but the port of the key is open.
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    f.keys.tick().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    assert_eq!(f.file("k/authorized_keys"), "");
    assert_eq!(f.cuts(), 0);

    // No log at all: nothing would tell, so nobody gets in.
    let f = Fixture::with_store(vec![once("0000000a", 17080, now + 999)], None);
    f.keys.tick().await;
    std::fs::remove_file(f.root.path().join("vpn/key-sshd.log")).unwrap();
    f.keys.tick().await;
    assert_eq!(f.cuts(), 1);
    assert!(!f.root.path().join("k/authorized_keys").exists());
}

#[tokio::test(start_paused = true)]
async fn guest_key_needs_sing_box() {
    let now = now_ts();
    let mut g = once("0000000a", 17080, now + 999);
    g.kind = VpnKeyKind::Guest;
    let f = Fixture::with_store(vec![g], None);
    let options = KeyOptions {
        kind: VpnKeyKind::Guest,
        ..Default::default()
    };
    let r = f
        .keys
        .create_with("ok", &["192.0.2.1".into()], options)
        .await;
    assert!(matches!(r, Err(VpnError::Unavailable(_))));
    let r = f.keys.select(Some("0000000a")).await;
    assert!(matches!(r, Err(VpnError::Invalid(_))));
    f.keys.tick().await;
    assert!(f.listeners().is_empty());
}

#[tokio::test(start_paused = true)]
async fn login_seen_by_its_port_only_survives_a_full_disk_and_a_crash() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    let obstacle = f.root.path().join("vpn/keys.json.tmp");
    std::fs::create_dir(&obstacle).unwrap();
    tokio::time::sleep(ACTIVE_PERIOD).await;
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    f.keys.tick().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    assert_eq!(f.cuts(), 0, "the marker is enough");
    assert_eq!(f.file("vpn/key-sshd.log"), "");
    assert!(!KeyStore::load(&f.root.path().join("vpn")).keys[0]
        .used_at
        .is_some());

    let f = f.crash();
    std::fs::remove_dir(&obstacle).unwrap();
    f.sys.listeners.lock().unwrap().clear();
    f.keys.recover().await;
    f.keys.tick().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    let access = f.file("k/authorized_keys");
    assert!(access.contains(":17081\"") && !access.contains(":17080\""));
}

#[tokio::test(start_paused = true)]
async fn use_that_nothing_can_record_closes_everything() {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.keys.tick().await;
    let vpn = f.root.path().join("vpn");
    std::fs::create_dir(vpn.join("keys.json.tmp")).unwrap();
    // Not removable as a file.
    let marker = vpn.join("key-once-0000000a");
    std::fs::remove_file(&marker).unwrap();
    std::fs::create_dir(&marker).unwrap();
    f.log(&accepted());
    f.keys.tick().await;
    for _ in 0..2 {
        let s = f.keys.status().await;
        let m = s.message.unwrap();
        assert!(!s.listening && m.contains("notée nulle part"), "{m}");
        assert!(!f.root.path().join("k/authorized_keys").exists());
        tokio::time::sleep(BACKOFF_MAX).await;
        f.keys.tick().await;
    }
    assert_eq!((f.listeners().len(), f.cuts()), (1, 1));

    // Removing the marker is enough to open again.
    std::fs::remove_dir(&marker).unwrap();
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert!(f.keys.status().await.listening);
    let access = f.file("k/authorized_keys");
    assert!(access.contains(":17081\"") && !access.contains(":17080\""));
}

/// `sshd` runs again although a session of a revoked key could not be cut.
async fn after_a_failed_cut() -> Fixture {
    let now = now_ts();
    let f = Fixture::with_store(
        vec![
            once("0000000a", 17080, now + 999),
            other("0000000b", 17081, now + 999),
        ],
        None,
    );
    f.sys.dedicated.store(true, Ordering::SeqCst);
    f.sys.respond(PS, &["-U"], 1, "", "");
    f.keys.tick().await;
    let ps = format!(" 77 1 {FAKE_SSH_UID} sshd: _sshd@notty\n");
    f.sys.respond(PS, &["-U"], 0, &ps, "");
    f.keys.revoke("0000000b").await.unwrap_err();
    assert!(f.keys.lock().await.applied.is_none());
    assert!(f.keys.status().await.listening);
    assert!(f.file("k/authorized_keys").contains(":17080\""));
    assert_eq!(f.keys.period().await, WAITING_PERIOD);
    f
}

#[tokio::test(start_paused = true)]
async fn one_time_key_is_withdrawn_after_a_failed_cut_too() {
    let f = after_a_failed_cut().await;
    let n = f.listeners().len();
    f.log(&accepted());
    f.keys.status().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    assert_eq!(f.file("k/authorized_keys"), "");
    assert_eq!(f.listeners().len(), n);

    // Noticed by its port only.
    let f = after_a_failed_cut().await;
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    f.keys.lock().await.ports_checked = None;
    f.keys.tick().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    assert!(!f.file("k/authorized_keys").contains(":17080\""));

    // Cannot be withdrawn: closed.
    let f = after_a_failed_cut().await;
    std::fs::create_dir(f.root.path().join("k/authorized_keys.tmp")).unwrap();
    f.log(&accepted());
    let s = f.keys.status().await;
    assert!(!s.listening);
    assert!(!f.root.path().join("k/authorized_keys").exists());
}

#[tokio::test(start_paused = true)]
async fn filling_the_log_cuts_no_session() {
    let now = now_ts();
    let mut waiting = other("0000000b", 17081, now + 999);
    waiting.once = true;
    let f = Fixture::with_store(vec![once("0000000a", 17080, now + 999), waiting], None);
    f.keys.tick().await;
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    f.log(&accepted());
    f.keys.tick().await;
    let log = f.root.path().join("vpn/key-sshd.log");
    let size = || std::fs::metadata(&log).unwrap().len();

    // A key still waits: it is refused for the time needed to empty the log safely.
    f.log(&"noise noise\n".repeat(800_000));
    f.keys.tick().await;
    assert!(size() > sshd::MAX_KEPT_LOG);
    assert_eq!(f.file("k/authorized_keys"), "");
    // A login accepted just before is still noticed.
    tokio::time::sleep(DRAIN_TIME / 2).await;
    f.keys.tick().await;
    assert!(size() > sshd::MAX_KEPT_LOG);
    tokio::time::sleep(DRAIN_TIME).await;
    f.keys.tick().await;
    assert_eq!(size(), 0);
    assert!(f.file("k/authorized_keys").contains(":17081\""));
    assert!(f.stored("0000000b").await.used_at.is_none());

    // No key waits any more, one session is open.
    f.log(&accepted().replace("AAA", "BBB"));
    f.keys.tick().await;
    assert!(f.stored("0000000b").await.used_at.is_some());
    f.log(&"noise noise\n".repeat(100_000));
    f.keys.tick().await;
    assert_eq!(size(), 0);
    assert_eq!((f.listeners().len(), f.cuts()), (1, 0));
    assert!(f.keys.status().await.keys[0].connected);
}

// ---------------------------------------------------------------------------------------------
// Guest keys
// ---------------------------------------------------------------------------------------------

const ENGINE: &str = "/pb/sing-box";

impl Fixture {
    fn with_engine(self) -> Self {
        self.keys.set_engine(ENGINE.into());
        self
    }

    /// Process holding the port of the proxy, if not the proxy itself.
    fn guest_port(&self, other: Option<u32>) {
        let mut l = self.sys.listener_pids.lock().unwrap();
        l.remove(&guest::GUEST_PORT);
        l.extend(other.map(|pid| (guest::GUEST_PORT, pid)));
    }

    fn proxies(&self) -> Vec<Arc<FakeProcess>> {
        let mut l = self.listeners();
        l.retain(|p| p.program == Path::new(crate::sys::SANDBOX_EXEC));
        l
    }

    fn sshds(&self) -> Vec<Arc<FakeProcess>> {
        let mut l = self.listeners();
        l.retain(|p| p.program == Path::new(SSHD));
        l
    }

    async fn create_guest(&self) -> Result<VpnKeyBundle, VpnError> {
        let options = KeyOptions {
            kind: VpnKeyKind::Guest,
            ..Default::default()
        };
        let a = ["192.0.2.1".to_string()];
        self.keys.create_with("Invité", &a, options).await
    }

    fn accepts_guests(&self) -> bool {
        let access = self.file("k/authorized_keys");
        let key = access.contains("permitopen=\"127.0.0.1:17090\"");
        let config = self.file("k/sshd_config");
        assert_eq!(key, config.contains("AllowTcpForwarding yes"), "{config}");
        assert_eq!(key, config.contains("PermitOpen 127.0.0.1:17090"));
        key
    }
}

fn running(l: &[Arc<FakeProcess>]) -> usize {
    l.iter()
        .filter(|p| !p.exited.load(Ordering::SeqCst))
        .count()
}

#[tokio::test(start_paused = true)]
async fn guest_key_opens_the_proxy_only_and_cuts_nobody() {
    let now = now_ts();
    let f = Fixture::with_store(vec![other("0000000b", 17081, now + 9999)], None).with_engine();
    f.keys.tick().await;
    assert!(f.proxies().is_empty() && !f.accepts_guests());
    assert!(f.keys.guest_access().await.is_none());

    let k = f.create_guest().await.unwrap().key;
    assert!(k.once && k.kind == VpnKeyKind::Guest && k.socks_port == 0);
    assert_eq!(k.expires_at - k.created_at, 86_400);
    assert!(f.accepts_guests());
    let access = f.file("k/authorized_keys");
    for l in access.lines() {
        // Whatever `sshd_config` permits, each key has one thing to open.
        assert!(
            l.contains("permitlisten=") && l.contains("permitopen="),
            "{l}"
        );
        assert_ne!(l.contains(":17081\""), l.contains(":17090\""), "{l}");
    }
    let sshd = f.sshds()[0].pid as i32;
    assert_eq!(f.signals(), [(sshd, libc::SIGHUP)]);
    let args = f.proxies()[0].args.join(" ");
    assert!(args.ends_with("/k/invite"), "{args}");
    assert!(args.contains(&format!(" {ENGINE} --disable-color run -c ")));
    assert!(args.starts_with("-p ") && args.contains("(deny default)"));
    assert!(args.contains(&format!(" -D ENGINE={ENGINE} -D DIR=/")));
    let files: Vec<_> = std::fs::read_dir(f.root.path().join("k/invite"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(files, ["sing-box.json"]);
    let rules = f.keys.guest_access().await.unwrap();
    assert_eq!((rules.uid, rules.peers.len()), (FAKE_SSH_UID, 0));
    assert!(f.keys.select(Some(&k.id)).await.is_err());

    // Used up: refused, the way is closed to newcomers, the session and its proxy go on.
    f.log(&accepted());
    f.keys.tick().await;
    assert!(!f.accepts_guests());
    let info = f.keys.status().await.keys.pop().unwrap();
    assert!(info.connected && info.used_at.is_some());
    assert_eq!(info.peer_ip.as_deref(), Some("192.0.2.9"));
    let rules = f.keys.guest_access().await.unwrap();
    assert_eq!(rules.peers, ["192.0.2.9".parse::<IpAddr>().unwrap()]);
    assert_eq!(running(&f.proxies()), 1);

    // A lost connection leaves no line.
    *f.sys.peer_ports.lock().unwrap() = Some(vec![5555, 6]);
    f.keys.tick().await;
    assert_eq!(running(&f.proxies()), 1);
    *f.sys.peer_ports.lock().unwrap() = Some(vec![6]);
    f.keys.tick().await;
    assert_eq!((f.proxies().len(), running(&f.proxies())), (1, 0));
    assert_eq!((f.sshds().len(), running(&f.sshds())), (1, 1));
    assert!(f.keys.guest_access().await.is_none());
    assert_eq!(f.keys.status().await.message, None);
}

#[tokio::test(start_paused = true)]
async fn guest_key_is_refused_without_its_proxy() {
    let now = now_ts();
    let f = Fixture::with_store(vec![other("0000000b", 17081, now + 9999)], None).with_engine();
    f.keys.tick().await;
    // Somebody else's program on the port before ours, whatever its account (`nobody` is shared).
    f.sys
        .listeners
        .lock()
        .unwrap()
        .insert(guest::GUEST_PORT, crate::testutil::FAKE_GUEST_UID);
    f.guest_port(Some(9));
    f.create_guest().await.unwrap();
    assert!(f.proxies().is_empty() && !f.accepts_guests());
    let s = f.keys.status().await;
    let m = s.message.unwrap();
    assert!(m.contains("17090 est occupé"), "{m}");
    assert!(s.listening, "the other keys work");

    f.guest_port(None);
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert!(f.accepts_guests());
    assert_eq!(f.keys.status().await.message, None);

    // The proxy dies: refused until it runs again. Nobody is cut.
    f.proxies()[0].exited.store(true, Ordering::SeqCst);
    f.keys.tick().await;
    assert!(!f.accepts_guests());
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick().await;
    assert!(f.accepts_guests());
    assert_eq!((f.proxies().len(), f.sshds().len()), (2, 1));

    // During a session, another program takes the port: cut.
    f.log(&accepted());
    f.keys.tick().await;
    f.guest_port(Some(9));
    tokio::time::sleep(ACTIVE_PERIOD).await;
    f.keys.tick().await;
    assert_eq!((f.sshds().len(), running(&f.sshds())), (2, 1));
    f.keys.tick().await;
    assert_eq!(running(&f.proxies()), 0);
}

#[tokio::test(start_paused = true)]
async fn guest_key_is_withdrawn_when_its_use_could_go_unnoticed() {
    let f = Fixture::new().with_engine();
    f.sys.disk_full.store(true, Ordering::SeqCst);
    let e = f.create_guest().await.unwrap_err().to_string();
    assert!(e.contains("disque presque plein"), "{e}");
    f.sys.disk_full.store(false, Ordering::SeqCst);
    let k = f.create_guest().await.unwrap().key;
    assert!(f.accepts_guests());

    f.sys.disk_full.store(true, Ordering::SeqCst);
    f.keys.tick().await;
    assert!(!f.accepts_guests());
    assert!(f.stored(&k.id).await.used_at.is_some());
    assert!(!store::is_armed(&f.root.path().join("vpn"), &k.id));
    let m = f.keys.status().await.message.unwrap();
    assert!(m.contains("a été retirée"), "{m}");
    f.sys.disk_full.store(false, Ordering::SeqCst);
    f.keys.tick().await;
    assert!(!f.accepts_guests());
    f.keys.revoke(&k.id).await.unwrap();
    assert_eq!(f.keys.status().await.message, None);
    assert_eq!(running(&f.listeners()), 0);
}

#[tokio::test(start_paused = true)]
async fn guest_keys_after_a_crash_and_a_second_login() {
    let f = Fixture::new().with_engine();
    let k = f.create_guest().await.unwrap().key;
    let pid = f.proxies()[0].pid as i32;
    let vpn = f.root.path().join("vpn");
    let record = std::fs::read_to_string(vpn.join("guest-proxy.pid")).unwrap();
    assert!(record.contains(&pid.to_string()));
    f.log(&accepted());

    // The proxy left behind is stopped, and the login noticed.
    let f = f.crash().with_engine();
    let config = f.root.path().join("k/invite/sing-box.json");
    let ps = format!(
        "{} {ENGINE} run -c {} -D x\n",
        crate::testutil::FAKE_GUEST_UID,
        config.display()
    );
    let pid_text = pid.to_string();
    f.sys.respond(PS, &["-p", &pid_text], 0, &ps, "");
    f.keys.recover().await;
    assert!(f.signals().contains(&(pid, libc::SIGKILL)));
    f.sys.respond(PS, &["-p", &pid_text], 1, "", "");
    f.keys.tick().await;
    assert!(f.stored(&k.id).await.used_at.is_some());
    assert!(!f.file("k/authorized_keys").contains("ssh-ed25519"));

    // Two logins with the same guest key: everything is cut, the proxy stops.
    let f = Fixture::new().with_engine();
    f.create_guest().await.unwrap();
    f.log(&(accepted() + &accepted().replace("192.0.2.9", "203.0.113.66")));
    f.keys.tick().await;
    assert_eq!(running(&f.listeners()), 0);
    let m = f.keys.status().await.message.unwrap();
    assert!(m.contains("a servi deux fois"), "{m}");
}

#[tokio::test(start_paused = true)]
async fn new_address_of_the_mac_restarts_the_guest_proxy() {
    let f = Fixture::new().with_engine();
    f.create_guest().await.unwrap();
    f.sys
        .networks
        .lock()
        .unwrap()
        .push(("9.9.8.0".parse().unwrap(), 23));
    tokio::time::sleep(ACTIVE_PERIOD).await;
    f.keys.tick().await;
    assert_eq!((f.proxies().len(), running(&f.proxies())), (2, 1));
    assert!(f.file("k/invite/sing-box.json").contains("9.9.8.0/23"));
    assert!(f.accepts_guests());
}

#[tokio::test(start_paused = true)]
async fn unlogged_guest_is_cut_at_expiry_while_another_one_browses() {
    let now = now_ts();
    let guest = |mut k: StoredKey| {
        (k.kind, k.once, k.socks_port) = (VpnKeyKind::Guest, true, 0);
        k
    };
    let a = guest(key("0000000a", 0, now + 999));
    let b = guest(other("0000000b", 0, now + 100));
    let f = Fixture::with_store(vec![a, b], None).with_engine();
    f.keys.tick_at(now).await;
    f.log(&accepted());
    *f.sys.peer_ports.lock().unwrap() = Some(vec![5555, 6]);
    f.keys.tick_at(now + 1).await;
    f.sys.disk_full.store(true, Ordering::SeqCst);
    f.keys.tick_at(now + 2).await;
    f.sys.disk_full.store(false, Ordering::SeqCst);
    f.keys.tick_at(now + 99).await;
    assert!(f.stored("0000000b").await.used_at.is_some());
    assert_eq!(f.keys.lock().await.open.len(), 2);
    assert_eq!(running(&f.sshds()), 1);
    f.keys.tick_at(now + 100).await;
    assert_eq!(running(&f.sshds()), 0, "both sessions are cut");
    assert!(f.keys.lock().await.open.is_empty());
}

/// A restart, an update or a revocation that was not saved may leave a valid key next to the Tor mode.
#[tokio::test(start_paused = true)]
async fn keys_are_paused_by_the_tor_mode() {
    let now = now_ts();
    let f = Fixture::with_store(vec![key("0000000a", 17080, now + 9999)], None);
    let guard = f.root.path().join("vpn/tor-guard.json");
    std::fs::write(&guard, r#"{"since":1,"proven":true}"#).unwrap();
    f.keys.recover().await;
    f.keys.tick().await;
    assert!(f.listeners().is_empty(), "nothing starts");
    let s = f.keys.status().await;
    assert!(!s.listening && s.message.unwrap().contains("en pause"));
    assert_eq!(f.keys.period().await, ACTIVE_PERIOD);

    std::fs::remove_file(&guard).unwrap();
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 0));
    assert!(f.keys.status().await.listening);

    // The rules come while a key is in service.
    std::fs::write(&guard, "unreadable").unwrap();
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 1));
    assert_eq!(f.file("k/authorized_keys"), "");
    f.keys.tick().await;
    assert_eq!(f.listeners().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_used_key_is_paused_with_its_session() {
    let now = now_ts();
    let once = StoredKey {
        once: true,
        ..key("0000000a", 17080, now + 9999)
    };
    let f = Fixture::with_store(vec![once], None);
    f.keys.tick().await;
    f.sys.listeners.lock().unwrap().insert(17080, FAKE_SSH_UID);
    f.log(&accepted());
    f.keys.tick().await;
    assert!(f.stored("0000000a").await.used_at.is_some());
    assert!(f.keys.in_service().await && f.cuts() == 0);
    let guard = f.root.path().join("vpn/tor-guard.json");
    std::fs::write(&guard, r#"{"since":1,"proven":true}"#).unwrap();
    f.keys.tick().await;
    assert_eq!((f.listeners().len(), f.cuts()), (1, 1));
    assert!(!f.keys.in_service().await);
}

/// A session that nothing kills outlives its key.
#[tokio::test(start_paused = true)]
async fn a_surviving_session_is_still_in_service() {
    let now = now_ts();
    let f = Fixture::with_store(vec![key("0000000a", 17080, now + 999)], None);
    f.sys.dedicated.store(true, Ordering::SeqCst);
    f.keys.tick().await;
    let ps = format!(" 77 1 {FAKE_SSH_UID} sshd: _sshd@notty\n");
    f.sys.respond(PS, &["-U"], 0, &ps, "");
    f.keys.revoke("0000000a").await.unwrap_err();
    assert!(f.keys.in_service().await);
    f.sys.respond(PS, &["-U"], 0, "", "");
    f.keys.tick_at(now + 1).await;
    tokio::time::sleep(BACKOFF_MAX).await;
    f.keys.tick_at(now + 2).await;
    assert!(!f.keys.in_service().await);
}
