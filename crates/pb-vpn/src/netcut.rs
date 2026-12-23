//! Panic button: cut the whole network with pf, loopback excepted.
//!
//! The rules live in their own anchor, `com.apple/000.ParabellumPanic`. The stock `/etc/pf.conf` evaluates
//! `com.apple/*` in alphabetical order, so they win over the VPN kill switch and Apple's own anchors
//! whatever those allow. The kill switch anchor is never touched from here, nor this one from there.
//!
//! Life of a cut, recorded in `netcut.json` (pf token, date, boot session):
//! - a normal stop of the daemon does NOT lift it (update, relaunch), nor does a crash: the next start keeps
//!   it, and completes it if it was interrupted halfway ([`NetCut::recover`]);
//! - a restart of the Mac always lifts it: pf starts empty, and a record from another boot session (or an
//!   unreadable one) is discarded with whatever it left;
//! - otherwise an administrator lifts it ([`NetCut::restore`]), or the uninstaller.
//!
//! `cut` only succeeds once pf itself said so. Anything still missing after a second try undoes a new cut; a
//! cut already in place stays when it cannot be checked (a hiccup of pfctl must not open the network), with an
//! error. Another root tool may undo it (`pfctl -d`, rules reloaded without the hook): the daemon runs
//! [`NetCut::check`] from time to time.

use crate::fsutil;
use crate::killswitch::{main_has_apple_anchor, parse_token, PF_CONF};
use crate::sys::{CmdOutput, System, CMD_TIMEOUT, PFCTL};
use crate::VpnError;
use pb_core::model::PanicStatus;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// pf anchor holding the rules (sorted before every other `com.apple/*` anchor).
pub const ANCHOR: &str = "com.apple/000.ParabellumPanic";
const RULES: &str = "pass quick on lo0 all\nblock return out quick all\nblock drop in quick all\n";
const RULES_FILE: &str = "netcut.pf";
const STATE_FILE: &str = "netcut.json";
const SYSCTL: &str = "/usr/sbin/sysctl";

/// Written before the rules are loaded: a cut interrupted halfway can always be undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NetCutRecord {
    /// `pfctl -E` reference token.
    #[serde(default)]
    token: Option<String>,
    since: i64,
    /// `kern.bootsessionuuid` when the network was cut.
    #[serde(default)]
    boot: Option<String>,
}

/// Cuts the network and gives it back.
pub struct NetCut {
    sys: Arc<dyn System>,
    dir: PathBuf,
    /// One operation at a time.
    lock: tokio::sync::Mutex<()>,
    /// The rules were removed on purpose: [`NetCut::check`] must not cut again, even if the record could not
    /// be erased.
    lifted: AtomicBool,
}

impl NetCut {
    pub fn new(sys: Arc<dyn System>, dir: &Path) -> Self {
        Self {
            sys,
            dir: dir.to_path_buf(),
            lock: tokio::sync::Mutex::new(()),
            lifted: AtomicBool::new(false),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    fn save(&self, rec: &NetCutRecord) -> Result<(), VpnError> {
        fsutil::write_json(&self.state_path(), rec)
            .map_err(|e| failed(format!("état de la coupure : {e}")))
    }

    /// From the record alone: starts no process and never waits, untrusted clients may ask. An unreadable
    /// record counts as cut: one only exists between a cut and its removal.
    pub fn status(&self) -> PanicStatus {
        let rec = fsutil::read_json::<NetCutRecord>(&self.state_path());
        PanicStatus {
            network_cut: !matches!(rec, Ok(None)),
            since: rec.ok().flatten().map(|r| r.since),
        }
    }

    /// Cut everything but loopback. Idempotent: called again, it checks and repairs the cut in place.
    pub async fn cut(&self, now: i64) -> Result<PanicStatus, VpnError> {
        if !self.sys.is_macos() {
            return Err(VpnError::Unavailable(
                "coupure du réseau indisponible (macOS uniquement)".into(),
            ));
        }
        let _guard = self.lock.lock().await;
        let boot = self.boot_session().await;
        let existing = fsutil::read_json::<NetCutRecord>(&self.state_path())
            .ok()
            .flatten()
            // Left by another boot session: its token means nothing any more.
            .filter(|r| boot.is_none() || r.boot == boot);
        let resumed = existing.is_some();
        let mut rec = existing.unwrap_or(NetCutRecord {
            token: None,
            since: now,
            boot,
        });
        if !resumed {
            self.save(&rec)?;
        }
        self.lifted.store(false, Ordering::Relaxed);
        self.engage_or_undo(&mut rec, resumed).await?;
        Ok(self.status())
    }

    /// Give the network back. Idempotent; on failure the record stays, so it can be tried again.
    pub async fn restore(&self) -> Result<PanicStatus, VpnError> {
        let _guard = self.lock.lock().await;
        if self.sys.is_macos() {
            let rec = fsutil::read_json::<NetCutRecord>(&self.state_path());
            self.release(rec.ok().flatten().and_then(|r| r.token))
                .await?;
        }
        Ok(self.status())
    }

    /// Daemon startup: keep a cut made since the Mac started, remove anything else.
    pub async fn recover(&self) {
        if !self.sys.is_macos() {
            return;
        }
        let _guard = self.lock.lock().await;
        let res = match fsutil::read_json::<NetCutRecord>(&self.state_path()) {
            Ok(Some(mut rec)) => {
                let boot = self.boot_session().await;
                if boot.is_some() && rec.boot == boot {
                    tracing::warn!("network cut by the panic button: kept");
                    self.engage_or_undo(&mut rec, true).await
                } else {
                    tracing::warn!("network cut before the Mac restarted: removing it");
                    self.release(rec.token).await
                }
            }
            // Flushed even without a record, to be safe.
            Ok(None) => self.release(None).await,
            Err(e) => {
                tracing::warn!(error = %e, "unreadable network cut record: removing the cut");
                self.release(None).await
            }
        };
        if let Err(e) = res {
            tracing::error!(error = %e, "network cut recovery");
        }
    }

    /// Repair the cut if another tool undid part of it, and say what was missing. Without a readable record of
    /// this boot session nothing is changed. Only reads when all is in place: the repair drops the pf states.
    pub async fn check(&self) -> Result<Option<&'static str>, VpnError> {
        if !self.sys.is_macos() {
            return Ok(None);
        }
        let _guard = self.lock.lock().await;
        // Read under the lock: a restore that just finished must not be undone.
        let rec = fsutil::read_json::<NetCutRecord>(&self.state_path());
        let (Ok(Some(mut rec)), false) = (rec, self.lifted.load(Ordering::Relaxed)) else {
            return Ok(None);
        };
        let missing = if !self.pf_enabled().await? {
            "pf disabled"
        } else if !self.hooked().await? {
            "anchor hook missing"
        } else if !self.rules_loaded().await? {
            "rules missing"
        } else {
            return Ok(None);
        };
        // A cut from before a restart, that `recover` could not remove, is not to be put back.
        let boot = self.boot_session().await;
        if boot.is_none() || rec.boot != boot {
            return Ok(None);
        }
        self.engage(&mut rec, true).await?;
        Ok(Some(missing))
    }

    async fn engage_or_undo(&self, rec: &mut NetCutRecord, resumed: bool) -> Result<(), VpnError> {
        let mut res = self.engage(rec, resumed).await;
        if res.is_err() && !resumed {
            // Once more before giving up. Saved first: the token may be what could not be written.
            res = match self.save(rec) {
                Ok(()) => self.engage(rec, true).await,
                Err(e) => Err(e),
            };
        }
        let Err(e) = res else {
            return Ok(());
        };
        if resumed {
            return Err(failed(format!(
                "La coupure du réseau n'a pas pu être vérifiée : {e}"
            )));
        }
        Err(failed(match self.release(rec.token.take()).await {
            Ok(()) => format!("Le réseau n'est PAS coupé : {e}"),
            Err(undo) => format!("Coupure du réseau non vérifiée : {e}. {undo}"),
        }))
    }

    /// Load the rules, enable pf, drop the open connections, then check. `resumed`: part of it may already
    /// be in place.
    async fn engage(&self, rec: &mut NetCutRecord, resumed: bool) -> Result<(), VpnError> {
        if !(resumed && self.rules_loaded().await?) {
            let path = self.dir.join(RULES_FILE);
            fsutil::write_private(&path, RULES.as_bytes())
                .map_err(|e| failed(format!("règles pf : {e}")))?;
            self.pfctl_ok(&["-a", ANCHOR, "-f", &path.to_string_lossy()])
                .await?;
        }
        if rec.token.is_some() && !self.pf_enabled().await? {
            // Someone forced pf off (`pfctl -d`), which voids the references: release ours (it may well be
            // unknown by now), take another.
            if let Some(token) = rec.token.take() {
                let _ = self.pfctl(&["-X", &token]).await;
            }
        }
        if rec.token.is_none() {
            let out = self.pfctl(&["-E"]).await?;
            rec.token = parse_token(&out.combined());
            // At once: a token that is not written down cannot be released.
            self.save(rec)?;
            if rec.token.is_none() {
                tracing::warn!(output = %out.combined(), "pfctl -E returned no token");
            }
        }
        // The anchor is only evaluated if the main ruleset hooks com.apple/*.
        if !self.hooked().await? {
            tracing::debug!(
                "pf main ruleset lacks the com.apple anchor hook: loading /etc/pf.conf"
            );
            self.pfctl_ok(&["-f", PF_CONF]).await?;
            if !self.hooked().await? {
                return Err(failed(
                    "pf n'évalue pas l'ancre com.apple (configuration /etc/pf.conf modifiée ?)",
                ));
            }
        }
        // Established connections match their state before any rule: without this they would survive.
        self.pfctl_ok(&["-F", "states"]).await?;
        if !self.rules_loaded().await? {
            return Err(failed("les règles pf ne sont pas en place"));
        }
        if !self.pf_enabled().await? {
            return Err(failed("le pare-feu pf n'est pas actif"));
        }
        Ok(())
    }

    /// Flush the anchor, release pf, then forget the cut: the record only goes once the rules are gone.
    async fn release(&self, token: Option<String>) -> Result<(), VpnError> {
        // Only rules were loaded (`-F all` would also look for tables, absent here). Also run on an anchor
        // that does not exist (after a restart): pfctl accepts it, checked on the macOS CI.
        self.pfctl_ok(&["-a", ANCHOR, "-F", "rules"])
            .await
            .map_err(|e| {
                failed(format!(
                    "Rétablissement du réseau impossible : {e}. Réessayez, ou redémarrez le Mac : \
                     cela rend toujours le réseau"
                ))
            })?;
        self.lifted.store(true, Ordering::Relaxed);
        self.release_token(token).await;
        let _ = fsutil::remove(&self.dir.join(RULES_FILE));
        fsutil::remove(&self.state_path()).map_err(|e| {
            // Still there: without a boot session, the next daemon discards it instead of cutting again.
            let _ = self.save(&NetCutRecord {
                token: None,
                since: 0,
                boot: None,
            });
            failed(format!(
                "Réseau rétabli, mais l'état de la coupure n'a pas pu être effacé : {e}"
            ))
        })
    }

    /// An unknown token (restart, `pfctl -d`) is not an error, and a leaked one only keeps pf enabled.
    async fn release_token(&self, token: Option<String>) {
        let Some(token) = token else { return };
        if let Err(e) = self.pfctl_ok(&["-X", &token]).await {
            tracing::warn!(error = %e, "pf reference not released");
        }
    }

    async fn rules_loaded(&self) -> Result<bool, VpnError> {
        let out = self.pfctl(&["-a", ANCHOR, "-s", "rules"]).await?;
        let blocks = |dir: &str| {
            out.stdout.lines().any(|l| {
                let mut words = l.split_whitespace();
                words.next() == Some("block") && words.any(|w| w == dir)
            })
        };
        Ok(out.success() && blocks("out") && blocks("in"))
    }

    async fn pf_enabled(&self) -> Result<bool, VpnError> {
        let out = self.pfctl_read(&["-s", "info"]).await?;
        Ok(out
            .stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Status: Enabled")))
    }

    async fn hooked(&self) -> Result<bool, VpnError> {
        let out = self.pfctl_read(&["-s", "rules"]).await?;
        Ok(main_has_apple_anchor(&out.stdout))
    }

    /// Identifies the current run of the Mac; `None` when unreadable.
    async fn boot_session(&self) -> Option<String> {
        let out = self
            .sys
            .run(SYSCTL, &["-n", "kern.bootsessionuuid"], CMD_TIMEOUT)
            .await
            .ok()?;
        let id = out.stdout.trim();
        (out.success() && !id.is_empty()).then(|| id.to_string())
    }

    async fn pfctl(&self, args: &[&str]) -> Result<CmdOutput, VpnError> {
        self.sys
            .run(PFCTL, args, CMD_TIMEOUT)
            .await
            .map_err(VpnError::Failed)
    }

    async fn pfctl_ok(&self, args: &[&str]) -> Result<(), VpnError> {
        self.pfctl_read(args).await.map(drop)
    }

    /// Output of a successful pfctl: one that failed says nothing about the state of pf.
    async fn pfctl_read(&self, args: &[&str]) -> Result<CmdOutput, VpnError> {
        let out = self.pfctl(args).await?;
        if out.success() {
            return Ok(out);
        }
        let text = out.combined();
        let why = text
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty() && !l.contains("ALTQ"))
            .unwrap_or("erreur inconnue");
        Err(failed(format!(
            "pfctl a échoué ({})",
            why.chars().take(300).collect::<String>()
        )))
    }
}

fn failed(msg: impl Into<String>) -> VpnError {
    VpnError::Failed(msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::ProcessHandle;
    use crate::testutil::FakeSystem;
    use async_trait::async_trait;
    use std::net::IpAddr;
    use std::time::Duration;

    const HOOK: &str = "anchor \"com.apple/*\" all\n";
    const LOAD: &[&str] = &["-a", ANCHOR, "-f"];
    const FLUSH: &[&str] = &["-a", ANCHOR, "-F", "rules"];
    const SHOW: &[&str] = &["-a", ANCHOR, "-s", "rules"];

    /// [`FakeSystem`] whose pf remembers the anchor rules and whether it is enabled. The second field: a
    /// command that times out, once.
    struct FakePf(
        Arc<FakeSystem>,
        std::sync::Mutex<Option<&'static [&'static str]>>,
    );

    #[async_trait]
    impl System for FakePf {
        fn is_macos(&self) -> bool {
            self.0.is_macos()
        }
        async fn run(&self, p: &str, args: &[&str], t: Duration) -> Result<CmdOutput, String> {
            let out = self.0.run(p, args, t).await?;
            if self.1.lock().unwrap().take_if(|h| args == *h).is_some() {
                return Err("délai dépassé".into());
            }
            if p == PFCTL && out.success() {
                if args.starts_with(LOAD) {
                    let rules = std::fs::read_to_string(args[3]).unwrap();
                    self.0.respond(PFCTL, SHOW, 0, &rules, "");
                } else if args == FLUSH {
                    self.0.respond(PFCTL, SHOW, 0, "", "");
                } else if args == ["-E"] {
                    pf_status(&self.0, "Enabled");
                }
            }
            Ok(out)
        }
        async fn run_as_console_user(
            &self,
            _: &str,
            _: &[&str],
            _: Duration,
        ) -> Result<CmdOutput, String> {
            unreachable!()
        }
        async fn http_get(&self, _: &str, _: Duration) -> Result<String, String> {
            unreachable!()
        }
        async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            unreachable!()
        }
        async fn spawn(
            &self,
            _: &Path,
            _: &[String],
            _: &Path,
        ) -> Result<Box<dyn ProcessHandle>, String> {
            unreachable!()
        }
        fn process_runs(&self, _: i32, _: &Path) -> bool {
            unreachable!()
        }
        fn signal(&self, _: i32, _: i32) {
            unreachable!()
        }
        async fn run_with_env(
            &self,
            _: &str,
            _: &[&str],
            _: &[(&str, &str)],
            _: Duration,
        ) -> Result<CmdOutput, String> {
            unreachable!()
        }
        async fn spawn_as(
            &self,
            _: &Path,
            _: &[String],
            _: &Path,
            _: &crate::sys::SshAccount,
        ) -> Result<Box<dyn ProcessHandle>, String> {
            unreachable!()
        }
        fn ssh_account(&self) -> Result<crate::sys::SshAccount, String> {
            unreachable!()
        }
        async fn tcp_listener_uid(&self, _: u16) -> Option<u32> {
            unreachable!()
        }
        async fn tcp_listener_peer(&self, _: u16, _: u16) -> Option<IpAddr> {
            unreachable!()
        }
    }

    fn pf_status(sys: &FakeSystem, status: &str) {
        let info = format!("Status: {status} for 0 days 00:00:01      Debug: Urgent\n");
        sys.respond(PFCTL, &["-s", "info"], 0, &info, "");
    }

    fn boot(sys: &FakeSystem, id: &str) {
        sys.respond(SYSCTL, &["-n", "kern.bootsessionuuid"], 0, id, "");
    }

    /// A Mac with pf disabled and no rules.
    fn mac() -> Arc<FakeSystem> {
        let sys = FakeSystem::macos();
        boot(&sys, "BOOT-1\n");
        pf_status(&sys, "Disabled");
        sys.respond(PFCTL, SHOW, 0, "", "");
        sys.respond(PFCTL, LOAD, 0, "", "No ALTQ support in kernel\n");
        sys.respond(PFCTL, FLUSH, 0, "", "rules cleared\n");
        sys.respond(PFCTL, &["-E"], 0, "", "pf enabled\nToken : 42\n");
        sys.respond(PFCTL, &["-X"], 0, "", "");
        sys.respond(PFCTL, &["-s", "rules"], 0, HOOK, "");
        sys.respond(PFCTL, &["-F", "states"], 0, "", "");
        sys
    }

    fn netcut(sys: &Arc<FakeSystem>, dir: &Path) -> NetCut {
        NetCut::new(Arc::new(FakePf(sys.clone(), Default::default())), dir)
    }

    fn record(dir: &Path) -> Option<NetCutRecord> {
        fsutil::read_json(&dir.join(STATE_FILE)).unwrap()
    }

    #[test]
    fn rules_text() {
        assert_eq!(
            RULES.lines().collect::<Vec<_>>(),
            [
                "pass quick on lo0 all",
                "block return out quick all",
                "block drop in quick all"
            ]
        );
        // Evaluated before the VPN kill switch and Apple's own anchors.
        assert!(ANCHOR < crate::killswitch::ANCHOR && ANCHOR < "com.apple/200.AirDrop");
    }

    /// The real `pfctl` reads the rules (`-n`: parsed, never loaded). It needs root to open `/dev/pf`,
    /// hence `sudo -n`, on the macOS CI runners only.
    #[cfg(target_os = "macos")]
    #[test]
    fn pfctl_accepts_the_rules() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("rules.pf");
        std::fs::write(&f, RULES).unwrap();
        let out = std::process::Command::new("/usr/bin/sudo")
            .args(["-n", PFCTL, "-n", "-a", ANCHOR, "-f"])
            .arg(&f)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}\n{RULES}");
    }

    /// The real pf, through `sudo -n`.
    #[cfg(target_os = "macos")]
    struct Sudo(crate::sys::RealSystem);

    #[cfg(target_os = "macos")]
    #[async_trait]
    impl System for Sudo {
        fn is_macos(&self) -> bool {
            true
        }
        async fn run(&self, p: &str, args: &[&str], t: Duration) -> Result<CmdOutput, String> {
            let mut all = vec!["-n", p];
            all.extend(args);
            self.0.run("/usr/bin/sudo", &all, t).await
        }
        async fn run_as_console_user(
            &self,
            _: &str,
            _: &[&str],
            _: Duration,
        ) -> Result<CmdOutput, String> {
            unreachable!()
        }
        async fn http_get(&self, _: &str, _: Duration) -> Result<String, String> {
            unreachable!()
        }
        async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>, String> {
            unreachable!()
        }
        async fn spawn(
            &self,
            _: &Path,
            _: &[String],
            _: &Path,
        ) -> Result<Box<dyn ProcessHandle>, String> {
            unreachable!()
        }
        fn process_runs(&self, _: i32, _: &Path) -> bool {
            unreachable!()
        }
        fn signal(&self, _: i32, _: i32) {
            unreachable!()
        }
    }

    /// Does URLSession (Network.framework, whose sockets are not the BSD ones) reach the web? Ended after
    /// `limit`, which counts as no. The query keeps an answer cached before the cut from being used.
    #[cfg(target_os = "macos")]
    fn nscurl(query: &str, limit: Duration) -> std::io::Result<bool> {
        let mut child = std::process::Command::new(NSCURL)
            .arg(format!("https://www.apple.com/?{query}"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status.success());
            }
            if start.elapsed() >= limit {
                child.kill()?;
                child.wait()?;
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[cfg(target_os = "macos")]
    const NSCURL: &str = "/usr/bin/nscurl";

    /// Cuts the CI runner's network for a moment: new and open connections, then everything is back. Never
    /// on a developer's Mac. A detached root process lifts the cut after 30 s whatever happens here.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn real_pf_cuts_and_gives_back_the_network() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream, ToSocketAddrs};
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let has_nscurl = Path::new(NSCURL).exists();
        if has_nscurl {
            let before = nscurl("before", Duration::from_secs(30)).unwrap();
            assert!(before, "nscurl works before the cut");
        } else {
            eprintln!("{NSCURL} missing: URLSession not checked");
        }
        let limit = Duration::from_secs(4);
        let site = "github.com:80".to_socket_addrs().unwrap().next().unwrap();
        let mut open = TcpStream::connect_timeout(&site, limit).unwrap();
        open.set_read_timeout(Some(limit)).unwrap();

        let d = tempfile::tempdir().unwrap();
        let nc = NetCut::new(Arc::new(Sudo(crate::sys::RealSystem::new())), d.path());
        // Nothing to lift, in an anchor that never existed.
        nc.restore().await.unwrap();

        // From here to `restore`: at most 4 + 4 + 8 s of waiting, and nothing may panic.
        let guard = format!("sleep 30; {PFCTL} -a {ANCHOR} -F rules");
        let mut guard = std::process::Command::new("/usr/bin/sudo")
            .args(["-n", "/bin/sh", "-c", &guard])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::spawn(move || guard.wait());
        let cut = nc.cut(1).await;
        let fresh = TcpStream::connect_timeout(&site, limit).is_ok();
        let _ = open.write_all(b"GET / HTTP/1.0\r\nHost: github.com\r\n\r\n");
        let answered = matches!(open.read(&mut [0u8; 64]), Ok(n) if n > 0);
        let url_session = has_nscurl.then(|| nscurl("during", Duration::from_secs(8)));
        let loopback = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| TcpStream::connect_timeout(&l.local_addr()?, limit))
            .is_ok();
        // Another daemon: kept, without a second token.
        let next = NetCut::new(Arc::new(Sudo(crate::sys::RealSystem::new())), d.path());
        let token = record(d.path()).and_then(|r| r.token);
        next.recover().await;
        let kept = next.status().network_cut && record(d.path()).and_then(|r| r.token) == token;
        let restored = next.restore().await;

        assert!(cut.unwrap().network_cut);
        assert!(!restored.unwrap().network_cut);
        assert!(token.is_some(), "pfctl -E gave a token");
        assert!(!fresh, "new connection while cut");
        assert!(!answered, "open connection still alive while cut");
        if let Some(reached) = url_session {
            assert!(!reached.unwrap(), "URLSession still works while cut");
        }
        assert!(loopback, "loopback stays");
        assert!(kept, "kept by the next daemon");
        let back = (0..10).any(|_| TcpStream::connect_timeout(&site, limit).is_ok());
        assert!(back, "network back");
    }

    #[tokio::test]
    async fn cut_runs_everything_in_order() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        assert_eq!(nc.status(), PanicStatus::default());
        let st = nc.cut(10).await.unwrap();
        assert_eq!((st.network_cut, st.since), (true, Some(10)));
        let file = d.path().join(RULES_FILE).to_string_lossy().to_string();
        let calls: Vec<String> = sys.calls().iter().map(|(_, a)| a.join(" ")).collect();
        assert_eq!(
            calls,
            [
                "-n kern.bootsessionuuid".to_string(),
                format!("-a {ANCHOR} -f {file}"),
                "-E".into(),
                "-s rules".into(),
                "-F states".into(),
                format!("-a {ANCHOR} -s rules"),
                "-s info".into(),
            ]
        );
        assert_eq!(
            record(d.path()),
            Some(NetCutRecord {
                token: Some("42".into()),
                since: 10,
                boot: Some("BOOT-1".into())
            })
        );
        // Reading the status starts nothing.
        let n = sys.calls().len();
        assert!(nc.status().network_cut);
        assert_eq!(sys.calls().len(), n);
    }

    #[tokio::test]
    async fn state_is_written_before_the_rules() {
        let d = tempfile::tempdir().unwrap();
        // The folder cannot hold the record: nothing may be loaded.
        let file = d.path().join("vpn");
        std::fs::write(&file, "").unwrap();
        let sys = mac();
        assert!(netcut(&sys, &file).cut(1).await.is_err());
        assert_eq!(sys.count(PFCTL, &[]), 0);
    }

    #[tokio::test]
    async fn anything_missing_undoes_the_cut() {
        type Break = fn(&FakeSystem);
        let cases: [(&str, &[&str], Break); 6] = [
            ("pfctl a échoué (syntax error)", LOAD, |s| {
                s.respond(PFCTL, LOAD, 1, "", "syntax error\n")
            }),
            ("pf n'évalue pas", &["-f", PF_CONF], |s| {
                s.respond(PFCTL, &["-s", "rules"], 0, "", "");
                s.respond(PFCTL, &["-f", PF_CONF], 0, "", "");
            }),
            ("pfctl a échoué", &["-F", "states"], |s| {
                s.respond(PFCTL, &["-F", "states"], 1, "", "nope\n")
            }),
            ("règles pf ne sont pas en place", LOAD, |s| {
                // Accepted, yet nothing in the anchor.
                s.respond(PFCTL, &["-a", ANCHOR, "-f"], 0, "", "");
                s.respond(PFCTL, &["-a", ANCHOR, "-s"], 1, "", "");
            }),
            ("pf n'est pas actif", &["-E"], |s| {
                s.respond(PFCTL, &["-E"], 1, "", "Token : 42\n")
            }),
            ("délai dépassé", &["-s", "info"], |s| {
                s.respond(PFCTL, SHOW, 0, RULES, "");
                s.fail(PFCTL, &["-s", "info"], "délai dépassé")
            }),
        ];
        for (i, (msg, step, break_it)) in cases.into_iter().enumerate() {
            let d = tempfile::tempdir().unwrap();
            let sys = mac();
            break_it(&sys);
            // Without FakePf where the scripted answer must not be replaced by a successful load / enable.
            let nc = match i {
                3 | 5 => NetCut::new(sys.clone(), d.path()),
                _ => netcut(&sys, d.path()),
            };
            let err = nc.cut(1).await.unwrap_err().to_string();
            assert!(err.starts_with("Le réseau n'est PAS coupé"), "{err}");
            assert!(err.contains(msg), "{err}");
            assert_eq!(sys.count(PFCTL, FLUSH), 1, "{msg}");
            // Tried twice before giving up.
            assert_eq!(sys.count(PFCTL, step), 2, "{msg}");
            assert_eq!(
                sys.count(PFCTL, &["-X", "42"]),
                sys.count(PFCTL, &["-E"]),
                "{msg}"
            );
            assert_eq!(record(d.path()), None, "{msg}");
            assert!(!nc.status().network_cut);
        }
    }

    #[tokio::test]
    async fn a_new_cut_survives_a_passing_failure() {
        let hiccups: [&'static [&'static str]; 5] = [
            &["-E"],
            &["-s", "rules"],
            &["-F", "states"],
            SHOW,
            &["-s", "info"],
        ];
        for hiccup in hiccups {
            let d = tempfile::tempdir().unwrap();
            let sys = mac();
            let pf = FakePf(sys.clone(), std::sync::Mutex::new(Some(hiccup)));
            let nc = NetCut::new(Arc::new(pf), d.path());
            assert!(nc.cut(1).await.unwrap().network_cut, "{hiccup:?}");
            assert_eq!(sys.count(PFCTL, FLUSH), 0, "{hiccup:?}");
            let token = record(d.path()).unwrap().token;
            assert_eq!(token.as_deref(), Some("42"), "{hiccup:?}");
            // Everything ends up in place.
            let n = sys.calls().len();
            assert_eq!(nc.check().await.unwrap(), None);
            assert_eq!(sys.calls().len(), n + 3);
        }
    }

    #[tokio::test]
    async fn check_repairs_only_what_is_missing() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        nc.cut(1).await.unwrap();
        // All in place: three reads, nothing else.
        let n = sys.calls().len();
        assert_eq!(nc.check().await.unwrap(), None);
        let calls: Vec<String> = sys.calls()[n..].iter().map(|c| c.1.join(" ")).collect();
        let show = SHOW.join(" ");
        assert_eq!(calls, ["-s info", "-s rules", show.as_str()]);
        // A pfctl that fails is no reason to touch anything.
        sys.respond(PFCTL, &["-s", "rules"], 1, "", "pfctl: busy\n");
        assert!(nc.check().await.is_err());
        sys.respond(PFCTL, &["-s", "rules"], 0, HOOK, "");
        assert_eq!(sys.count(PFCTL, &["-F", "states"]), 1);
        // The rules vanished.
        sys.respond(PFCTL, SHOW, 0, "", "");
        assert_eq!(nc.check().await.unwrap(), Some("rules missing"));
        assert_eq!(sys.count(PFCTL, LOAD), 2);
        assert_eq!(sys.count(PFCTL, &["-F", "states"]), 2);
        // `pfctl -d`.
        pf_status(&sys, "Disabled");
        assert_eq!(nc.check().await.unwrap(), Some("pf disabled"));
        assert_eq!(sys.count(PFCTL, &["-E"]), 2);
        // Main rules replaced, and /etc/pf.conf does not help: said, and the cut stays recorded.
        sys.respond(PFCTL, &["-s", "rules"], 0, "", "");
        sys.respond(PFCTL, &["-f", PF_CONF], 0, "", "");
        assert!(nc.check().await.is_err());
        assert_eq!(sys.count(PFCTL, &["-f", PF_CONF]), 1);
        assert_eq!(nc.status().since, Some(1));
        assert_eq!(sys.count(PFCTL, FLUSH), 0);
    }

    #[tokio::test]
    async fn check_never_cuts_by_itself() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        // Never cut, then an unreadable record.
        assert_eq!(nc.check().await.unwrap(), None);
        std::fs::write(d.path().join(STATE_FILE), "{oops").unwrap();
        assert_eq!(nc.check().await.unwrap(), None);
        assert!(sys.calls().is_empty());
        std::fs::remove_file(d.path().join(STATE_FILE)).unwrap();
        // Restored while the check was waiting for its turn.
        nc.cut(1).await.unwrap();
        let rec = record(d.path()).unwrap();
        let guard = nc.lock.lock().await;
        let mut check = Box::pin(nc.check());
        let wait = Duration::from_millis(20);
        assert!(tokio::time::timeout(wait, &mut check).await.is_err());
        fsutil::remove(&d.path().join(STATE_FILE)).unwrap();
        let n = sys.calls().len();
        drop(guard);
        assert_eq!(check.await.unwrap(), None);
        assert_eq!(sys.calls().len(), n);
        // Restored, but the record could not be erased.
        nc.cut(1).await.unwrap();
        nc.restore().await.unwrap();
        let n = sys.calls().len();
        assert_eq!(nc.check().await.unwrap(), None);
        fsutil::write_json(&d.path().join(STATE_FILE), &rec).unwrap();
        assert_eq!(nc.check().await.unwrap(), None);
        assert_eq!(sys.calls().len(), n);
        // A new cut is watched again.
        nc.cut(2).await.unwrap();
        sys.respond(PFCTL, SHOW, 0, "", "");
        assert_eq!(nc.check().await.unwrap(), Some("rules missing"));
        // Left from before a restart: nothing is put back.
        boot(&sys, "BOOT-2\n");
        sys.respond(PFCTL, SHOW, 0, "", "");
        let loads = sys.count(PFCTL, LOAD);
        assert_eq!(nc.check().await.unwrap(), None);
        assert_eq!(sys.count(PFCTL, LOAD), loads);
    }

    #[tokio::test]
    async fn cut_twice_takes_one_token_and_repairs() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        nc.cut(1).await.unwrap();
        let st = nc.cut(2).await.unwrap();
        assert_eq!(st.since, Some(1));
        assert_eq!(sys.count(PFCTL, LOAD), 1);
        assert_eq!(sys.count(PFCTL, &["-E"]), 1);
        // The rules vanished: loaded again, same token.
        sys.respond(PFCTL, SHOW, 0, "", "");
        nc.cut(3).await.unwrap();
        assert_eq!(sys.count(PFCTL, LOAD), 2);
        assert_eq!(sys.count(PFCTL, &["-E"]), 1);
        // pf forced off: the void token is replaced, not added to.
        pf_status(&sys, "Disabled");
        sys.respond(PFCTL, &["-E"], 0, "", "Token : 43\n");
        nc.cut(4).await.unwrap();
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
        assert_eq!(record(d.path()).unwrap().token.as_deref(), Some("43"));
    }

    #[tokio::test]
    async fn a_cut_in_place_survives_a_failed_check() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        nc.cut(1).await.unwrap();
        sys.fail(PFCTL, &["-F", "states"], "délai dépassé");
        let err = nc.cut(2).await.unwrap_err().to_string();
        assert!(err.contains("n'a pas pu être vérifiée"), "{err}");
        nc.recover().await;
        assert_eq!(sys.count(PFCTL, FLUSH), 0);
        assert_eq!(nc.status().since, Some(1));
        assert!(!nc.restore().await.unwrap().network_cut);
    }

    #[tokio::test]
    async fn restore_is_idempotent_and_ignores_an_unknown_token() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        nc.cut(1).await.unwrap();
        sys.respond(PFCTL, &["-X"], 1, "", "pfctl: bad token\n");
        assert_eq!(nc.restore().await.unwrap(), PanicStatus::default());
        assert_eq!(record(d.path()), None);
        assert_eq!(nc.restore().await.unwrap(), PanicStatus::default());
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
        // The VPN kill switch is left alone.
        assert_eq!(sys.count(PFCTL, &["-a", crate::killswitch::ANCHOR]), 0);
    }

    #[tokio::test]
    async fn failed_restore_keeps_the_record() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        nc.cut(1).await.unwrap();
        let before = record(d.path());
        sys.respond(PFCTL, FLUSH, 1, "", "pfctl: busy\n");
        let err = nc.restore().await.unwrap_err().to_string();
        assert!(err.contains("busy") && err.contains("redémarrez le Mac"));
        assert_eq!(record(d.path()), before);
        assert!(nc.status().network_cut);
        assert_eq!(sys.count(PFCTL, &["-X"]), 0);
        // Next try.
        sys.respond(PFCTL, FLUSH, 0, "", "");
        assert!(!nc.restore().await.unwrap().network_cut);
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
    }

    #[tokio::test]
    async fn kept_after_a_crash_removed_after_a_reboot() {
        let d = tempfile::tempdir().unwrap();
        let sys = mac();
        netcut(&sys, d.path()).cut(1).await.unwrap();
        // Another daemon, same boot: kept as it is.
        let nc = netcut(&sys, d.path());
        nc.recover().await;
        assert_eq!(nc.status().since, Some(1));
        assert_eq!(sys.count(PFCTL, LOAD), 1);
        assert_eq!(sys.count(PFCTL, FLUSH), 0);
        // Crashed halfway, before the rules and the token: completed.
        let mut rec = record(d.path()).unwrap();
        rec.token = None;
        fsutil::write_json(&d.path().join(STATE_FILE), &rec).unwrap();
        sys.respond(PFCTL, SHOW, 0, "", "");
        nc.recover().await;
        assert_eq!(sys.count(PFCTL, LOAD), 2);
        assert_eq!(record(d.path()).unwrap().token.as_deref(), Some("42"));
        // The Mac restarted.
        boot(&sys, "BOOT-2\n");
        nc.recover().await;
        assert_eq!(nc.status(), PanicStatus::default());
        assert_eq!(sys.count(PFCTL, FLUSH), 1);
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
        assert_eq!(sys.count(PFCTL, LOAD), 2);
    }

    #[tokio::test]
    async fn doubtful_state_gives_the_network_back() {
        // Unreadable boot session, now or when the network was cut.
        for boot_then in [Some("BOOT-1".to_string()), None] {
            let d = tempfile::tempdir().unwrap();
            let sys = mac();
            sys.respond(SYSCTL, &[], 1, "", "unknown oid\n");
            let rec = NetCutRecord {
                token: Some("9".into()),
                since: 1,
                boot: boot_then,
            };
            fsutil::write_json(&d.path().join(STATE_FILE), &rec).unwrap();
            let nc = netcut(&sys, d.path());
            nc.recover().await;
            assert!(!nc.status().network_cut);
            assert_eq!(sys.count(PFCTL, FLUSH), 1);
            assert_eq!(sys.count(PFCTL, &["-X", "9"]), 1);
        }
        // Corrupt record.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(STATE_FILE), "{oops").unwrap();
        let sys = mac();
        let nc = netcut(&sys, d.path());
        assert!(nc.status().network_cut);
        nc.recover().await;
        assert_eq!(nc.status(), PanicStatus::default());
        assert_eq!(sys.count(PFCTL, FLUSH), 1);
        // No record: flushed to be safe.
        nc.recover().await;
        assert_eq!(sys.count(PFCTL, FLUSH), 2);
        assert_eq!(sys.count(PFCTL, LOAD), 0);
    }

    #[tokio::test]
    async fn unavailable_off_macos() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::linux();
        let nc = NetCut::new(sys.clone(), d.path());
        assert!(matches!(nc.cut(1).await, Err(VpnError::Unavailable(_))));
        nc.recover().await;
        assert_eq!(nc.check().await.unwrap(), None);
        assert!(!nc.restore().await.unwrap().network_cut);
        assert!(sys.calls().is_empty());
    }
}
