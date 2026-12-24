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
        s.save(&f.root.path().join("vpn")).unwrap();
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
        .contains("PermitListen 127.0.0.1:17080\n"));
    assert_eq!(f.file("k/authorized_keys").lines().count(), 1);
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
    assert!(f
        .file("k/sshd_config")
        .contains("PermitListen 127.0.0.1:17081\n"));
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
