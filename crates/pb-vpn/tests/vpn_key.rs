//! VPN key end to end with the real OpenSSH: the launcher written on the USB key, the dedicated `sshd` and the
//! local proxy. Skipped (with a message) without `/usr/sbin/sshd` or python3, unless `PB_REQUIRE_SSHD=1`.
//!
//! sing-box is replaced by [`fake_engine`], unless `PB_TEST_SING_BOX` gives the path of a real one.
//!
//! As root, `sshd` runs as the `sshd` / `_sshd` account and every process of that account is stopped by the
//! service: the tests take turns ([`ONE_AT_A_TIME`]).

use async_trait::async_trait;
use pb_core::config::Config;
use pb_core::model::{VpnKeyBundle, VpnKeyInfo, VpnKeyKind, VpnStatus};
use pb_core::paths::Paths;
use pb_vpn::vpnkey::guest::GUEST_PORT;
use pb_vpn::vpnkey::KeyOptions;
use pb_vpn::{NetAlert, VpnError, VpnHooks, VpnService};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SSHD: &str = "/usr/sbin/sshd";

/// The local ports are fixed, and as root a service stops the `sshd` of the others.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Runs the launcher on a pseudo terminal, consents, types the passphrase, copies its output, exits with it.
const PTY: &str = r#"
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv('/bin/sh', ['sh', sys.argv[1]])
buf, steps = b'', [(b'type yes to start', b'yes\n'),
                   (b'Enter passphrase', os.environ['PB_TEST_PASS'].encode() + b'\n')]
while True:
    try:
        d = os.read(fd, 4096)
    except OSError:
        break
    if not d:
        break
    os.write(1, d)
    buf += d
    if steps and steps[0][0] in buf:
        os.write(fd, steps.pop(0)[1])
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255)
"#;

struct NoHooks;

/// sing-box is installed there.
struct EngineHooks(PathBuf);

#[async_trait]
impl VpnHooks for EngineHooks {
    fn status_changed(&self, _: &VpnStatus) {}
    fn alert(&self, _: NetAlert) {}
    async fn ensure_singbox(&self) -> Result<PathBuf, VpnError> {
        Ok(self.0.clone())
    }
    async fn save_trusted_networks(&self, _: Vec<String>) -> Result<(), VpnError> {
        Ok(())
    }
}

#[async_trait]
impl VpnHooks for NoHooks {
    fn status_changed(&self, _: &VpnStatus) {}
    fn alert(&self, _: NetAlert) {}
    async fn ensure_singbox(&self) -> Result<PathBuf, VpnError> {
        Err(VpnError::Unavailable("test".into()))
    }
    async fn save_trusted_networks(&self, _: Vec<String>) -> Result<(), VpnError> {
        Ok(())
    }
}

fn is_root() -> bool {
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Where the daemon's files go. `StrictModes` refuses keys below a directory others can write in (`/tmp`), and
/// as root the `sshd` account must be able to traverse every parent.
fn root_dir() -> tempfile::TempDir {
    let base = if !is_root() {
        env!("CARGO_TARGET_TMPDIR")
    } else if cfg!(target_os = "macos") {
        "/private/var/db"
    } else {
        "/var/lib"
    };
    // Same space as in "Application Support".
    let d = tempfile::Builder::new()
        .prefix("pb vpn-key ")
        .tempdir_in(base)
        .unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    d
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_usb(dir: &Path, bundle: &VpnKeyBundle) -> PathBuf {
    for f in &bundle.files {
        let p = dir.join(&f.path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &f.content).unwrap();
        let mode = if f.executable { 0o700 } else { 0o600 };
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    dir.join("Cle-VPN")
}

struct Launcher {
    child: Child,
    lines: Receiver<String>,
    output: String,
}

impl Launcher {
    fn start(usb: &Path, tmp: &Path, pass: &str) -> Self {
        let mut child = Command::new("python3")
            .args(["-I", "-c", PTY])
            .arg(usb.join("Demarrer-Mac.command"))
            .env("PB_TEST_PASS", pass)
            .env("TMPDIR", tmp)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for l in out.split(b'\n').map_while(Result::ok) {
                if tx.send(String::from_utf8_lossy(&l).into_owned()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            output: String::new(),
        }
    }

    fn wait_for(&mut self, text: &str) {
        let end = Instant::now() + Duration::from_secs(20);
        while let Ok(l) = self
            .lines
            .recv_timeout(end.saturating_duration_since(Instant::now()))
        {
            self.output.push_str(&l);
            self.output.push('\n');
            if l.contains(text) {
                return;
            }
        }
        panic!("{text:?} not shown by the launcher:\n{}", self.output);
    }

    fn wait_end(&mut self) {
        let end = Instant::now() + Duration::from_secs(15);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "the launcher still runs");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Launcher {
    /// Closing the pseudo terminal ends the launcher (SIGHUP).
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Local TCP server answering `hello`.
fn hello_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(b"hello");
        }
    });
    port
}

/// Read `hello` from 127.0.0.1:`target` through the SOCKS5 proxy.
fn through_proxy(proxy: u16, target: u16) -> std::io::Result<String> {
    let mut s = TcpStream::connect(("127.0.0.1", proxy))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[5, 1, 0])?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello)?;
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend(target.to_be_bytes());
    s.write_all(&req)?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    if reply[1] != 0 {
        return Err(std::io::Error::other(format!("SOCKS error {}", reply[1])));
    }
    let mut body = [0u8; 5];
    s.read_exact(&mut body)?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// The launcher announces the sharing once logged in, just before the remote port opens. It retries when the
/// port is refused: for 30 s after a run under another account (the CI runs this test as a user, then as
/// root), macOS does not let `sshd` take over a port whose last connections are in TIME_WAIT.
fn assert_shared(proxy: u16, target: u16) {
    let end = Instant::now() + Duration::from_secs(45);
    loop {
        match through_proxy(proxy, target) {
            Ok(body) => return assert_eq!(body, "hello"),
            Err(e) => assert!(Instant::now() < end, "proxy {proxy}: {e}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Direct `ssh` with the key of the USB stick: what a modified launcher could try.
struct Ssh<'a> {
    usb: &'a Path,
    ask: &'a Path,
    pass: &'a str,
    account: String,
    port: u16,
}

impl Ssh<'_> {
    fn run(&self, extra: &[&str], command: &[&str]) -> Output {
        let known = self.usb.join("donnees/hote");
        let mut child = Command::new("ssh")
            .args(["-T", "-F", "/dev/null", "-o", "IdentitiesOnly=yes"])
            .args(["-o", "IdentityAgent=none", "-o", "HostKeyAlias=parabellum"])
            .args(["-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5"])
            .args(["-o", "ExitOnForwardFailure=yes"])
            .arg("-o")
            .arg(format!("UserKnownHostsFile=\"{}\"", known.display()))
            .arg("-i")
            .arg(self.usb.join("donnees/cle"))
            .args(["-p", &self.port.to_string(), "-l", &self.account])
            .args(extra)
            .arg("127.0.0.1")
            .args(command)
            .env("SSH_ASKPASS", self.ask)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "x")
            .env("PB_TEST_PASS", self.pass)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A forward that is wrongly accepted would run for ever.
        let end = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > end {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!("ssh {extra:?} was not refused: {out:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        child.wait_with_output().unwrap()
    }

    fn assert_refused(&self, extra: &[&str], command: &[&str], message: &str) {
        let out = self.run(extra, command);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{extra:?} {command:?}");
        assert!(out.stdout.is_empty(), "{extra:?} {command:?}: {out:?}");
        assert!(err.contains(message), "{extra:?} {command:?}: {err}");
    }
}

fn sshd_processes(config: &Path) -> Vec<String> {
    let out = Command::new("ps")
        .args(["-ax", "-ww", "-o", "pid=,command="])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains("sshd") && l.contains(&*config.to_string_lossy()))
        .map(str::to_string)
        .collect()
}

async fn key_info(vpn: &VpnService, id: &str) -> VpnKeyInfo {
    let s = vpn.key_status().await;
    assert!(s.listening, "{:?}", s.message);
    s.keys.into_iter().find(|k| k.id == id).unwrap()
}

/// The dedicated `sshd` accepts connections; otherwise say why (its log is not kept by the CI).
async fn wait_listening(vpn: &VpnService, port: u16, paths: &Paths) {
    let end = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            Instant::now() < end,
            "sshd does not listen: {:?}\n{}",
            vpn.key_status().await.message,
            std::fs::read_to_string(paths.vpn_dir().join("key-sshd.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn have_tools() -> bool {
    let have = |p: &str, a: &str| Command::new(p).arg(a).output().is_ok();
    if Path::new(SSHD).exists() && have("python3", "-V") {
        return true;
    }
    assert!(
        std::env::var_os("PB_REQUIRE_SSHD").is_none_or(|v| v != "1"),
        "{SSHD} and python3 are required"
    );
    eprintln!("skipped: {SSHD} or python3 is missing");
    false
}

fn write_askpass(dir: &Path) -> PathBuf {
    let ask = dir.join("ask");
    std::fs::write(&ask, "#!/bin/sh\necho \"$PB_TEST_PASS\"\n").unwrap();
    std::fs::set_permissions(&ask, std::fs::Permissions::from_mode(0o700)).unwrap();
    ask
}

/// Account the launcher logs in as.
fn login_account(usb: &Path) -> String {
    let sh = std::fs::read_to_string(usb.join("Demarrer-Mac.command")).unwrap();
    let after = sh.split(" -l ").nth(1).unwrap();
    after.split(' ').next().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn usb_key_shares_the_connection_until_removed_or_revoked() {
    if !have_tools() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;

    let root = root_dir();
    let paths = Paths::with_root(root.path());
    let config = paths.vpn_key_dir().join("sshd_config");
    let port = free_port();
    std::fs::create_dir_all(paths.vpn_dir()).unwrap();
    std::fs::write(
        paths.vpn_dir().join("keys.json"),
        format!("{{\"listen_port\":{port}}}"),
    )
    .unwrap();
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    vpn.recover_on_startup().await;
    assert!(!vpn.key_status().await.listening);

    let here = ["127.0.0.1".to_string()];
    let a = vpn.key_create("Clé A", &here, None).await.unwrap();
    let b = vpn.key_create("Clé B", &here, Some(1)).await.unwrap();
    assert!(a
        .files
        .iter()
        .any(|f| f.content.contains(" OPENSSH PRIVATE KEY---")));
    let left: Vec<_> = std::fs::read_dir(paths.vpn_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("key-tmp"))
        .collect();
    assert!(left.is_empty());

    // The remote computer: short paths (agent socket), private.
    let remote = tempfile::Builder::new()
        .prefix("pbk")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = remote.path().join("t");
    std::fs::create_dir(&tmp).unwrap();
    let usb_a = write_usb(&remote.path().join("a"), &a);
    let usb_b = write_usb(&remote.path().join("b"), &b);
    let ask = write_askpass(remote.path());
    let account = login_account(&usb_a);

    wait_listening(&vpn, port, &paths).await;
    assert_files(&paths.vpn_key_dir());
    assert_unprivileged(&config);

    // 1. Both keys connect; requests leave through the remote computer.
    let target = hello_server();
    let mut run_a = Launcher::start(&usb_a, &tmp, &a.passphrase);
    let mut run_b = Launcher::start(&usb_b, &tmp, &b.passphrase);
    run_a.wait_for("Sharing is on");
    run_b.wait_for("Sharing is on");
    assert_shared(a.key.socks_port, target);
    assert_shared(b.key.socks_port, target);
    let k = key_info(&vpn, &a.key.id).await;
    assert!(k.connected && k.last_seen.is_some());
    let peer = k.peer_ip;
    assert_eq!(peer.as_deref(), Some("127.0.0.1"));

    // 2. Removing the key ends the launcher and leaves nothing behind.
    let secret = usb_b.join("donnees/cle");
    std::fs::rename(&secret, usb_b.join("moved")).unwrap();
    run_b.wait_end();
    std::fs::rename(usb_b.join("moved"), &secret).unwrap();
    // Only the other launcher's directory remains.
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 1);

    // 3. A key does nothing but open its own port.
    let ssh = |usb, pass| Ssh {
        usb,
        ask: &ask,
        pass,
        account: account.clone(),
        port,
    };
    let ssh_b = ssh(&usb_b, &b.passphrase);
    let other = format!("127.0.0.1:{}", free_port());
    // A second computer with the same key gets no port and does not pass for the exit.
    #[cfg(target_os = "linux")]
    {
        let of_a = format!("127.0.0.1:{}", a.key.socks_port);
        let extra = ["-b", "127.0.0.2", "-N", "-R", &of_a];
        ssh(&usb_a, &a.passphrase).assert_refused(&extra, &[], "remote port forwarding failed");
        let k = key_info(&vpn, &a.key.id).await;
        assert!(k.connected);
        assert_eq!(k.peer_ip, peer);
    }
    let wide = format!("0.0.0.0:{}", b.key.socks_port);
    let of_a = format!("127.0.0.1:{}", a.key.socks_port);
    for r in [&other, &wide, &of_a] {
        ssh_b.assert_refused(&["-N", "-R", r], &[], "remote port forwarding failed");
    }
    let to = format!("127.0.0.1:{target}");
    ssh_b.assert_refused(&["-W", &to], &[], "administratively prohibited");
    ssh_b.assert_refused(&[], &["echo", "shell"], "");

    // 4. Revocation cuts the open session, refuses the key, and leaves the other key alone.
    let begin = Instant::now();
    vpn.key_revoke(&a.key.id).await.unwrap();
    assert!(begin.elapsed() < Duration::from_secs(6));
    assert!(through_proxy(a.key.socks_port, target).is_err());
    ssh(&usb_a, &a.passphrase).assert_refused(&["-N"], &[], "Permission denied");
    drop(run_a);
    let mut run_b = Launcher::start(&usb_b, &tmp, &b.passphrase);
    run_b.wait_for("Sharing is on");
    assert_shared(b.key.socks_port, target);

    // 5. The daemon stops: no session, no listener.
    vpn.shutdown().await;
    assert!(through_proxy(b.key.socks_port, target).is_err());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    assert_eq!(sshd_processes(&config), Vec::<String>::new());
    drop(run_b);

    // 6. A crash kills the listener but not its sessions: the next start cuts them (they are only
    // recognised by their account, so not when the tests run as an ordinary user).
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    vpn.recover_on_startup().await;
    let c = vpn.key_create("Clé C", &here, None).await.unwrap();
    let mut run_b = Launcher::start(&usb_b, &tmp, &b.passphrase);
    run_b.wait_for("Sharing is on");
    assert_shared(b.key.socks_port, target);
    drop(vpn);
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    if is_root() {
        assert_shared(b.key.socks_port, target);
        vpn.recover_on_startup().await;
        assert!(through_proxy(b.key.socks_port, target).is_err());
    }
    drop(run_b);

    // 7. Without any key left, the port is closed.
    vpn.key_revoke(&c.key.id).await.unwrap();
    assert!(vpn.key_status().await.listening);
    vpn.key_revoke(&b.key.id).await.unwrap();
    assert!(!vpn.key_status().await.listening);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

/// `keys.json` whose expired entries take the first `taken` local ports.
fn write_store(paths: &Paths, listen_port: u16, taken: u16) {
    let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    let keys: Vec<String> = (0..taken)
        .map(|i| {
            format!(
                r#"{{"id":"0000000{i}","label":"x","public_key":"ssh-ed25519 {blob}",
                "fingerprint":"SHA256:{}","socks_port":{},"created_at":1,"expires_at":2}}"#,
                "A".repeat(43),
                17080 + i
            )
        })
        .collect();
    std::fs::create_dir_all(paths.vpn_dir()).unwrap();
    std::fs::write(
        paths.vpn_dir().join("keys.json"),
        format!(
            "{{\"listen_port\":{listen_port},\"keys\":[{}]}}",
            keys.join(",")
        ),
    )
    .unwrap();
}

/// A one-time key has no second chance when its port is refused (see [`assert_shared`]): as root this test
/// takes ports that no run as an ordinary user has used.
#[tokio::test(flavor = "multi_thread")]
async fn one_time_key_works_once() {
    if !have_tools() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;

    let root = root_dir();
    let paths = Paths::with_root(root.path());
    let config = paths.vpn_key_dir().join("sshd_config");
    let port = free_port();
    let taken = if is_root() { 4 } else { 0 };
    write_store(&paths, port, taken);
    // As an ordinary user, the last session of the other test takes a few seconds to end.
    let end = Instant::now() + Duration::from_secs(15);
    while (17080 + taken..17084 + taken).any(|p| TcpStream::connect(("127.0.0.1", p)).is_ok()) {
        assert!(Instant::now() < end, "local ports still in use");
        std::thread::sleep(Duration::from_millis(100));
    }
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    vpn.recover_on_startup().await;

    let here = ["127.0.0.1".to_string()];
    let once = KeyOptions {
        once: true,
        ..Default::default()
    };
    let remote = tempfile::Builder::new()
        .prefix("pbk")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = remote.path().join("t");
    std::fs::create_dir(&tmp).unwrap();
    let ask = write_askpass(remote.path());
    let accepts = |b: &VpnKeyBundle| {
        let listed = std::fs::read_to_string(paths.vpn_key_dir().join("authorized_keys")).unwrap();
        let public = b.files.iter().find(|f| f.path.ends_with("cle.pub"));
        listed.contains(public.unwrap().content.trim())
    };

    // 1. The first connection works and withdraws the key.
    let a = vpn.key_create_with("Une fois", &here, once).await.unwrap();
    assert!(a.key.once && a.key.used_at.is_none());
    let usb_a = write_usb(&remote.path().join("a"), &a);
    let account = login_account(&usb_a);
    let refused = |usb: &Path, b: &VpnKeyBundle| {
        let ssh = Ssh {
            usb,
            ask: &ask,
            pass: &b.passphrase,
            account: account.clone(),
            port,
        };
        ssh.assert_refused(&["-N"], &[], "Permission denied");
    };
    wait_listening(&vpn, port, &paths).await;
    assert!(accepts(&a));
    let target = hello_server();
    let mut run_a = Launcher::start(&usb_a, &tmp, &a.passphrase);
    run_a.wait_for("Sharing is on");
    assert_shared(a.key.socks_port, target);
    let k = key_info(&vpn, &a.key.id).await;
    assert!(k.connected && k.used_at.is_some());
    assert_eq!(k.peer_ip.as_deref(), Some("127.0.0.1"));
    assert!(!accepts(&a));

    // 2. Its session goes on while another key is created and connects; a second connection is refused.
    let mut held = TcpStream::connect(("127.0.0.1", a.key.socks_port)).unwrap();
    let b = vpn.key_create("Autre", &here, None).await.unwrap();
    assert!(accepts(&b) && !accepts(&a));
    let usb_b = write_usb(&remote.path().join("b"), &b);
    let mut run_b = Launcher::start(&usb_b, &tmp, &b.passphrase);
    run_b.wait_for("Sharing is on");
    assert_shared(b.key.socks_port, target);
    refused(&usb_a, &a);
    let s = vpn.key_status().await;
    assert_eq!(s.message, None);
    assert_eq!(s.keys.iter().filter(|k| k.connected).count(), 2);
    // The very same connection, opened before all that.
    held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    held.write_all(&[5, 1, 0]).unwrap();
    let mut hello = [0u8; 2];
    held.read_exact(&mut hello).unwrap();
    assert_eq!(hello, [5, 0]);
    drop(held);

    // 3. Once cut, the launcher does not try again.
    vpn.shutdown().await;
    run_a.wait_for("One-time key: it has been used");
    run_a.wait_end();
    drop(run_b);
    assert_eq!(sshd_processes(&config), Vec::<String>::new());

    // 4. The daemon crashes before it notices the login: the next start does.
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    vpn.recover_on_startup().await;
    let c = vpn.key_create_with("Plantage", &here, once).await.unwrap();
    let usb_c = write_usb(&remote.path().join("c"), &c);
    wait_listening(&vpn, port, &paths).await;
    let mut run_c = Launcher::start(&usb_c, &tmp, &c.passphrase);
    run_c.wait_for("Sharing is on");
    assert_shared(c.key.socks_port, target);
    drop(vpn);
    let stored = std::fs::read_to_string(paths.vpn_dir().join("keys.json")).unwrap();
    let stored: serde_json::Value = serde_json::from_str(&stored).unwrap();
    let of_c = |k: &&serde_json::Value| k["id"] == c.key.id.as_str();
    let entry = stored["once_keys"].as_array().unwrap().iter().find(of_c);
    assert!(entry.unwrap()["used_at"].is_null(), "not recorded yet");
    let vpn = VpnService::new(paths.clone(), Arc::new(NoHooks));
    vpn.recover_on_startup().await;
    drop(run_c);
    // Starts the listener again, as the main loop would.
    let d = vpn.key_create("Encore", &here, None).await.unwrap();
    wait_listening(&vpn, port, &paths).await;
    for (usb, k) in [(&usb_a, &a), (&usb_c, &c)] {
        assert!(key_info(&vpn, &k.key.id).await.used_at.is_some());
        assert!(!accepts(k));
        refused(usb, k);
    }
    assert!(accepts(&b) && accepts(&d));
    vpn.shutdown().await;
    assert_eq!(sshd_processes(&config), Vec::<String>::new());
}

/// What [`install_engine`] installs instead of sing-box is this very program: started with the arguments of sing-box,
/// it becomes [`fake_engine`] before the test harness reads them. (One executable only: on macOS the sandbox of the
/// proxy lets it start no other.)
#[used]
#[cfg_attr(target_os = "macos", link_section = "__DATA,__mod_init_func")]
#[cfg_attr(target_os = "linux", link_section = ".init_array")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn start() {
        let args: Vec<_> = std::env::args_os().collect();
        if args.get(1).is_some_and(|a| a == "--disable-color") {
            fake_engine(Path::new(&args[4]));
        }
    }
    start
};

/// A SOCKS5 server on the port of the configuration that refuses every destination.
fn fake_engine(config: &Path) -> ! {
    use std::os::unix::fs::MetadataExt;
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    let dir = config.parent().unwrap();
    // The host key belongs to `sshd`.
    let host_key = dir.parent().unwrap().join("hote");
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    let me = unsafe { libc::geteuid() };
    let own = std::fs::metadata(&host_key).unwrap().uid() == me;
    let sandboxed = cfg!(target_os = "macos");
    assert!((own && !sandboxed) || std::fs::File::open(&host_key).is_err());
    if sandboxed {
        assert!(std::fs::File::create(dir.join("x")).is_err());
        assert!(Command::new("/usr/bin/true").status().is_err());
        let e = TcpStream::connect("127.0.0.1:1").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    }
    let inbound = &json["inbounds"][0];
    let port = inbound["listen_port"].as_u64().unwrap() as u16;
    let l = TcpListener::bind((inbound["listen"].as_str().unwrap(), port)).unwrap();
    loop {
        let Ok((mut s, _)) = l.accept() else {
            continue;
        };
        std::thread::spawn(move || -> std::io::Result<()> {
            s.read_exact(&mut [0u8; 3])?;
            s.write_all(&[5, 0])?;
            s.read_exact(&mut [0u8; 10])?;
            s.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
        });
    }
}

/// Where the component manager puts sing-box, readable by every account.
fn install_engine(paths: &Paths) -> PathBuf {
    let engine = pb_vpn::singbox_binary(paths);
    let dir = engine.parent().unwrap();
    std::fs::create_dir_all(dir).unwrap();
    let source = std::env::var_os("PB_TEST_SING_BOX")
        .map_or_else(|| std::env::current_exe().unwrap(), PathBuf::from);
    std::fs::copy(source, &engine).unwrap();
    for p in [dir.parent().unwrap(), dir, &engine] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    engine
}

/// The launcher only finds this browser, which notes its arguments, uses its profile and ends once `close` exists.
fn install_browser(usb: &Path, dir: &Path) -> (PathBuf, PathBuf) {
    let (args, close) = (dir.join("browser-args"), dir.join("browser-close"));
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do case $a in --user-data-dir=*) echo visited >\"${{a#*=}}/History\";; esac; \
         done\nprintf '%s\\n' \"$@\" >\"{}\"\nwhile [ ! -e \"{}\" ]; do sleep 0.2; done\n",
        args.display(),
        close.display()
    );
    let browser = bin.join("google-chrome");
    std::fs::write(&browser, script).unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
    let launcher = usb.join("Demarrer-Mac.command");
    let sh = std::fs::read_to_string(&launcher).unwrap();
    let mine = sh
        .replace(
            "PATH=/usr/bin:",
            &format!("PATH={}:/usr/bin:", bin.display()),
        )
        .replace("\"/Applications\"", &format!("\"{}\"", dir.display()))
        .replace("${HOME:-/nonexistent}", &dir.to_string_lossy());
    assert_ne!(sh, mine);
    std::fs::write(&launcher, mine).unwrap();
    (args, close)
}

fn wait_until(what: &str, seconds: u64, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// uid of the proxy of the guests.
fn proxy_uids(paths: &Paths) -> Vec<u32> {
    let config = paths.vpn_key_dir().join("invite/sing-box.json");
    let out = Command::new("ps")
        .args(["-ax", "-ww", "-o", "uid=,command="])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(&*config.to_string_lossy()))
        .map(|l| l.split_whitespace().next().unwrap().parse::<i64>().unwrap() as u32)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_key_reaches_only_the_filtered_proxy() {
    if !have_tools() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;

    let root = root_dir();
    let paths = Paths::with_root(root.path());
    let config = paths.vpn_key_dir().join("sshd_config");
    let port = free_port();
    write_store(&paths, port, 0);
    let engine = install_engine(&paths);
    let vpn = VpnService::new(paths.clone(), Arc::new(EngineHooks(engine)));
    vpn.recover_on_startup().await;
    let mut cfg = Config::default();
    cfg.network.enabled = false;
    let (_cfg, cfg) = tokio::sync::watch::channel(Arc::new(cfg));
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let service = tokio::spawn(vpn.clone().run(cfg, stopped));

    let remote = tempfile::Builder::new()
        .prefix("pbk")
        .tempdir_in("/tmp")
        .unwrap();
    let tmp = remote.path().join("t");
    std::fs::create_dir(&tmp).unwrap();
    let ask = write_askpass(remote.path());
    let access = paths.vpn_key_dir().join("authorized_keys");
    let accepts = |b: &VpnKeyBundle| {
        let listed = std::fs::read_to_string(&access).unwrap_or_default();
        let public = b.files.iter().find(|f| f.path.ends_with("cle.pub"));
        listed.contains(public.unwrap().content.trim())
    };
    let here = ["127.0.0.1".to_string()];
    let target = hello_server();

    // 1. A key used as exit is connected.
    let exit = vpn.key_create("Sortie", &here, None).await.unwrap();
    let usb_exit = write_usb(&remote.path().join("x"), &exit);
    let account = login_account(&usb_exit);
    let ssh = |usb: &Path, b: &VpnKeyBundle, extra: &[&str], command: &[&str], message: &str| {
        let ssh = Ssh {
            usb,
            ask: &ask,
            pass: &b.passphrase,
            account: account.clone(),
            port,
        };
        ssh.assert_refused(extra, command, message);
    };
    wait_listening(&vpn, port, &paths).await;
    let mut run_exit = Launcher::start(&usb_exit, &tmp, &exit.passphrase);
    run_exit.wait_for("Sharing is on");
    assert_shared(exit.key.socks_port, target);

    // 2. Guest keys. The exit key cannot open their proxy.
    let options = KeyOptions {
        kind: VpnKeyKind::Guest,
        ..Default::default()
    };
    let mut guests = Vec::new();
    for i in 0..4 {
        let b = vpn.key_create_with("Invité", &here, options).await.unwrap();
        assert!(b.key.once && b.key.kind == VpnKeyKind::Guest);
        let usb = write_usb(&remote.path().join(format!("g{i}")), &b);
        guests.push((usb, b));
    }
    // The port may be held for a while by the connections of a run under another account.
    wait_until("guest keys not accepted", 90, || {
        guests.iter().all(|(_, b)| accepts(b))
    });
    let uids = proxy_uids(&paths);
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    let me = unsafe { libc::geteuid() };
    assert!(!uids.is_empty() && uids.iter().all(|u| (*u == me) != is_root()));
    let proxy = format!("127.0.0.1:{GUEST_PORT}");
    let to = format!("127.0.0.1:{target}");
    let prohibited = "administratively prohibited";
    ssh(&usb_exit, &exit, &["-W", &proxy], &[], prohibited);
    ssh(&usb_exit, &exit, &["-W", &to], &[], prohibited);

    // 3. A guest cannot open another port of the Mac, listen on it, nor run a command. Each try uses a key up.
    let own = format!("127.0.0.1:{}", exit.key.socks_port + 1);
    let tries: [(&[&str], &[&str], &str); 3] = [
        (&["-W", &to], &[], prohibited),
        (&["-N", "-R", &own], &[], "remote port forwarding failed"),
        (&[], &["echo", "shell"], ""),
    ];
    for ((extra, command, message), (usb, b)) in tries.into_iter().zip(&guests) {
        ssh(usb, b, extra, command, message);
        wait_until("key still accepted", 10, || !accepts(b));
        ssh(usb, b, &["-N"], &[], "Permission denied");
    }

    // 4. The launcher opens a browser of its own that goes through the filtered proxy.
    let (usb, guest) = &guests[3];
    assert!(accepts(guest));
    let (args, close) = install_browser(usb, remote.path());
    let mut run = Launcher::start(usb, &tmp, &guest.passphrase);
    run.wait_for("Browser opened");
    let args = std::fs::read_to_string(&args).unwrap();
    let value = |name: &str| {
        let l = args.lines().find_map(|l| l.strip_prefix(name));
        l.unwrap_or_else(|| panic!("{name}: {args}")).to_string()
    };
    let profile = PathBuf::from(value("--user-data-dir="));
    assert!(profile.starts_with(&tmp) && profile.join("History").exists());
    let local = value("--proxy-server=socks5://127.0.0.1:");
    let e = through_proxy(local.parse().unwrap(), target).unwrap_err();
    assert!(e.to_string().starts_with("SOCKS error"), "{e}");
    let k = key_info(&vpn, &guest.key.id).await;
    assert!(k.connected && k.used_at.is_some() && !k.in_use);
    assert_eq!(k.peer_ip.as_deref(), Some("127.0.0.1"));

    // 5. No second connection, and the way to the proxy is closed again for everybody.
    wait_until("key still accepted", 10, || !accepts(guest));
    ssh(usb, guest, &["-N"], &[], "Permission denied");
    let sshd_config = std::fs::read_to_string(&config).unwrap();
    assert!(sshd_config.contains("AllowTcpForwarding remote\n"));
    assert!(sshd_config.contains("PermitOpen none\n"));
    assert!(through_proxy(local.parse().unwrap(), target).is_err());
    assert!(
        run.child.try_wait().unwrap().is_none(),
        "the session goes on"
    );

    // 6. The browser is closed: the launcher ends and erases the profile, then the proxy stops.
    std::fs::write(&close, "").unwrap();
    run.wait_for("Key used");
    run.wait_end();
    assert!(!profile.exists());
    assert_eq!(
        std::fs::read_dir(&tmp).unwrap().count(),
        1,
        "the exit key's"
    );
    assert!(TcpStream::connect(("127.0.0.1", local.parse().unwrap())).is_err());
    wait_until("the guest proxy still runs", 20, || {
        proxy_uids(&paths).is_empty()
    });
    assert!(TcpStream::connect(("127.0.0.1", GUEST_PORT)).is_err());

    // Nothing of all that cut the exit key.
    assert!(run_exit.child.try_wait().unwrap().is_none());
    assert_eq!(through_proxy(exit.key.socks_port, target).unwrap(), "hello");
    assert_eq!(vpn.key_status().await.message, None);
    stop.send(true).unwrap();
    service.await.unwrap();
    drop(run_exit);
    assert_eq!(sshd_processes(&config), Vec::<String>::new());
}

/// The generated configuration in a real sing-box: `PB_TEST_SING_BOX=<path>`. `PB_TEST_PUBLIC=<IPv4>:<port>`: a
/// server that must be reached (any address outside the refused ranges, e.g. on `lo` in a network namespace).
#[test]
fn real_sing_box_refuses_what_is_not_public() {
    let Some(engine) = std::env::var_os("PB_TEST_SING_BOX") else {
        eprintln!("skipped: PB_TEST_SING_BOX is not set");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.json");
    let port = free_port();
    let config = pb_vpn::singbox::build_guest_config(port, &["9.9.9.99/32".into()]);
    println!("{config}");
    std::fs::write(&file, config.to_string()).unwrap();
    let check = Command::new(&engine)
        .args(["check", "-c"])
        .arg(&file)
        .status();
    assert!(check.unwrap().success());
    let mut run = Command::new(&engine)
        .args(["run", "-c"])
        .arg(&file)
        .spawn()
        .unwrap();
    wait_until("sing-box does not listen", 10, || {
        TcpStream::connect(("127.0.0.1", port)).is_ok()
    });
    // Answers on every local address: only the filter refuses.
    let target = hello_server();
    // SOCKS5 reply code for an address given as (type, bytes); 0 = connected.
    let reply = |kind: u8, address: &[u8], port_to: u16| -> u8 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        s.read_exact(&mut [0u8; 2]).unwrap();
        let mut req = vec![5, 1, 0, kind];
        req.extend(address);
        req.extend(port_to.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).unwrap();
        r[1]
    };
    let to = |host: &str, port: u16| match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => reply(1, &ip.octets(), port),
        Ok(std::net::IpAddr::V6(ip)) => reply(4, &ip.octets(), port),
        Err(_) => reply(3, &[&[host.len() as u8], host.as_bytes()].concat(), port),
    };
    for host in [
        "127.0.0.1",
        "127.8.8.8",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "198.18.0.2",
        "224.0.0.1",
        "9.9.9.99",
        "::1",
        "::",
        "::ffff:127.0.0.1",
        "::ffff:192.168.0.1",
        "64:ff9b::7f00:1",
        "fe80::1",
        "fd00::1",
        "2001:4860:4860::8888",
        "localhost",
    ] {
        assert_ne!(to(host, target), 0, "{host}");
    }
    if let Ok(public) = std::env::var("PB_TEST_PUBLIC") {
        let (host, port) = public.split_once(':').unwrap();
        assert_eq!(to(host, port.parse().unwrap()), 0, "{public}");
    }
    let _ = run.kill();
    let _ = run.wait();
}

/// As root, a compromised `sshd` must not be able to change its own files.
fn assert_files(dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    let me = unsafe { libc::geteuid() };
    for name in ["hote", "authorized_keys"] {
        let md = std::fs::symlink_metadata(dir.join(name)).unwrap();
        assert_eq!(md.uid(), me, "{name}");
        let mode = if is_root() { 0o440 } else { 0o400 };
        assert_eq!(md.mode() & 0o7777, mode, "{name}");
        assert!(!is_root() || md.gid() != 0, "{name}");
    }
}

/// Same on macOS, where a careless drop leaves the effective group at wheel (gid 0).
#[cfg(target_os = "macos")]
fn assert_unprivileged(config: &Path) {
    if !is_root() {
        return;
    }
    // The oldest one: the others serve connections and may end meanwhile.
    let pid = sshd_processes(config)
        .iter()
        .map(|l| l.split_whitespace().next().unwrap().parse::<u32>().unwrap())
        .min()
        .unwrap();
    let out = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "uid=,ruid=,gid=,rgid="])
        .output()
        .unwrap();
    let ids: Vec<u32> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(|i| i.parse().unwrap())
        .collect();
    assert!(ids.len() == 4 && !ids.contains(&0), "{ids:?} {out:?}");
}

/// As root, `sshd` must have dropped its uid, its gid and every privileged group.
#[cfg(target_os = "linux")]
fn assert_unprivileged(config: &Path) {
    let ps = sshd_processes(config);
    // The oldest one: the others serve connections (`wait_listening` just made one).
    let pid = ps
        .iter()
        .map(|l| l.split_whitespace().next().unwrap().parse::<u32>().unwrap())
        .min()
        .unwrap();
    if !is_root() {
        return;
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let ids = |name: &str| -> Vec<u32> {
        let l = status.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        l.split_whitespace().map(|v| v.parse().unwrap()).collect()
    };
    assert!(ids("Uid:").iter().all(|u| *u != 0));
    assert!(ids("Gid:").iter().all(|g| *g != 0));
    assert!(ids("Groups:").iter().all(|g| *g != 0));
}
