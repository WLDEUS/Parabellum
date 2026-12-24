//! pf rules of the Tor mode, in the `com.apple/240.ParabellumTor` anchor: only root goes out, so the traffic of the
//! chosen applications has no way around sing-box.
//!
//! `tor-guard.json` is written before the rules and erased after them: while it exists the mode is armed, and the
//! rules are put back first thing by every daemon start, after a restart of the Mac too. An unreadable record
//! counts as armed, whatever the configuration says. Nothing here opens the network but [`Guard::release`], which
//! first notes in the record that it was asked for: a record that could not be erased does not close anything again.

use crate::fsutil;
use crate::killswitch::{
    last_line, main_has_apple_anchor, parse_token, valid_ifname, LAN_RULES, LINK_RULES, PF_CONF,
};
use crate::sys::{CmdOutput, System, CMD_TIMEOUT, PFCTL};
use crate::VpnError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const ANCHOR: &str = "com.apple/240.ParabellumTor";
pub(super) const STATE_FILE: &str = "tor-guard.json";
const RULES_FILE: &str = "tor-guard.pf";
const SYSCTL: &str = "/usr/sbin/sysctl";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct GuardRecord {
    /// `pfctl -E` reference token.
    #[serde(default)]
    pub token: Option<String>,
    /// `kern.bootsessionuuid` the token belongs to.
    #[serde(default)]
    pub boot: Option<String>,
    pub since: i64,
    /// The tunnel opened at least once: from then on only « Désactiver » releases the rules.
    pub proven: bool,
    /// Last range of fake addresses used.
    #[serde(default)]
    pub fake_range: u8,
    /// Where the chosen applications were moved while they ran, by path.
    #[serde(default, deserialize_with = "or_default")]
    pub places: Places,
    /// The removal of the rules was asked for: the record only remains because it could not be erased.
    #[serde(default)]
    pub released: bool,
}

pub(super) type Places = BTreeMap<String, Vec<String>>;

/// A bad value must not make the record unreadable.
fn or_default<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Places, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

/// Same answer as [`Guard::armed`] after [`Guard::load`].
pub(crate) fn armed_on_disk(dir: &Path) -> bool {
    match fsutil::read_json::<GuardRecord>(&dir.join(STATE_FILE)) {
        Ok(r) => r.is_some_and(|r| !r.released),
        Err(_) => true,
    }
}

/// Anchor rules (pure). `interface`: the TUN of our running sing-box.
pub fn render(interface: Option<&str>) -> String {
    let mut out = String::from("pass quick on lo0 all\n");
    if let Some(i) = interface.filter(|i| valid_ifname(i) && i.starts_with("utun")) {
        out.push_str(&format!("pass quick on {i} all\n"));
    }
    out.push_str(LINK_RULES);
    out.push_str(
        "pass out quick proto { tcp udp } all user root\n\
         block return out quick proto { tcp udp } to any port { 53 853 }\n",
    );
    out.push_str(LAN_RULES);
    out.push_str("block return out quick all\n");
    out
}

/// Rules known to be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Loaded {
    Unknown,
    /// With the TUN they let through.
    Yes(Option<String>),
}

pub(super) struct Guard {
    sys: Arc<dyn System>,
    dir: PathBuf,
    record: Option<GuardRecord>,
    loaded: Loaded,
    /// The record on disk is older than ours.
    unsaved: bool,
}

fn failed(msg: impl Into<String>) -> VpnError {
    VpnError::Failed(msg.into())
}

impl Guard {
    pub fn new(sys: Arc<dyn System>, dir: &Path) -> Self {
        Self {
            sys,
            dir: dir.to_path_buf(),
            record: None,
            loaded: Loaded::Unknown,
            unsaved: false,
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    /// Read the record left on disk; true when there is one.
    pub fn load(&mut self) -> bool {
        self.record = match fsutil::read_json(&self.state_path()) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "unreadable Tor guard record: staying closed");
                Some(GuardRecord {
                    token: None,
                    boot: None,
                    since: pb_core::now_ts(),
                    proven: true,
                    fake_range: 0,
                    places: Places::new(),
                    released: false,
                })
            }
        };
        self.loaded = Loaded::Unknown;
        self.unsaved = false;
        self.record.is_some()
    }

    pub fn armed(&self) -> bool {
        self.record.as_ref().is_some_and(|r| !r.released)
    }

    pub fn proven(&self) -> bool {
        self.record
            .as_ref()
            .is_some_and(|r| r.proven && !r.released)
    }

    fn save(&self) -> Result<(), VpnError> {
        let Some(rec) = &self.record else {
            return Ok(());
        };
        fsutil::write_json(&self.state_path(), rec)
            .map_err(|e| failed(format!("état du coupe-circuit Tor : {e}")))
    }

    /// The rules in force must survive a full disk: [`Self::sync`] tries again.
    fn save_later(&mut self) {
        let res = self.save();
        if let Err(e) = &res {
            tracing::error!(error = %e, "Tor guard record not saved");
        }
        self.unsaved = res.is_err();
    }

    /// Write the record if that failed before.
    pub fn sync(&mut self) {
        if self.unsaved {
            self.save_later();
        }
    }

    /// Write the record, before any rule is loaded.
    pub fn arm(&mut self) -> Result<(), VpnError> {
        if self.armed() {
            return Ok(());
        }
        self.record = Some(GuardRecord {
            token: None,
            boot: None,
            since: pb_core::now_ts(),
            proven: false,
            fake_range: 0,
            places: Places::new(),
            released: false,
        });
        self.save().inspect_err(|_| self.record = None)
    }

    pub fn mark_proven(&mut self) {
        if let Some(rec) = self.record.as_mut().filter(|r| !r.proven) {
            rec.proven = true;
            self.save_later();
        }
    }

    pub fn places(&self) -> Places {
        let rec = self.record.as_ref();
        rec.map(|r| r.places.clone()).unwrap_or_default()
    }

    pub fn set_places(&mut self, places: Places) {
        if let Some(rec) = self.record.as_mut().filter(|r| r.places != places) {
            rec.places = places;
            self.save_later();
        }
    }

    /// Range of fake addresses for the next sing-box: never the previous one, across restarts too.
    pub fn next_fake_range(&mut self) -> u8 {
        let Some(rec) = &mut self.record else {
            return 0;
        };
        rec.fake_range =
            (rec.fake_range % super::config::FAKE_RANGES + 1) % super::config::FAKE_RANGES;
        let range = rec.fake_range;
        self.save_later();
        range
    }

    pub fn is_loaded(&self, interface: Option<&str>) -> bool {
        matches!(&self.loaded, Loaded::Yes(i) if i.as_deref() == interface)
    }

    /// Load the rules, letting through the TUN `interface` (`None`: sing-box is not running) and make sure pf
    /// evaluates them. Without an interface, or when the rules were gone, the open connections are dropped too: they
    /// would otherwise go on, a state being matched before any rule.
    pub async fn apply(&mut self, interface: Option<&str>) -> Result<(), VpnError> {
        self.loaded = Loaded::Unknown;
        let drop_states = interface.is_none() || !self.in_place(None).await.unwrap_or(false);
        let path = self.dir.join(RULES_FILE);
        fsutil::write_private(&path, render(interface).as_bytes())
            .map_err(|e| failed(format!("règles pf : {e}")))?;
        self.pfctl_ok(&["-a", ANCHOR, "-f", &path.to_string_lossy()])
            .await?;
        self.enable_pf().await?;
        if !self.hooked().await? {
            tracing::warn!("pf main ruleset lacks the com.apple anchor hook: loading /etc/pf.conf");
            self.pfctl_ok(&["-f", PF_CONF]).await?;
            if !self.hooked().await? {
                return Err(failed(
                    "pf n'évalue pas l'ancre com.apple (configuration /etc/pf.conf modifiée ?)",
                ));
            }
        }
        if drop_states {
            self.pfctl_ok(&["-F", "states"]).await?;
        }
        if !self.in_place(interface).await? {
            return Err(failed("les règles pf ne sont pas en place"));
        }
        self.loaded = Loaded::Yes(interface.map(str::to_string));
        Ok(())
    }

    /// Check with pf that the rules are still there; if not, the next [`Self::is_loaded`] says no.
    pub async fn check(&mut self) {
        let Loaded::Yes(interface) = self.loaded.clone() else {
            return;
        };
        match self.in_place(interface.as_deref()).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!("Tor guard rules removed by another program: loading them again");
                self.loaded = Loaded::Unknown;
            }
            Err(e) => {
                tracing::warn!(error = %e, "Tor guard check");
                self.loaded = Loaded::Unknown;
            }
        }
    }

    /// Hold a pf reference of this boot session.
    async fn enable_pf(&mut self) -> Result<(), VpnError> {
        let boot = self.boot_session().await;
        let enabled = self.pf_enabled().await?;
        let Some(rec) = &mut self.record else {
            return Err(failed("coupe-circuit Tor non armé"));
        };
        if boot.is_some() && rec.boot != boot {
            // From before a restart: means nothing any more.
            rec.token = None;
        }
        let stale = if enabled { None } else { rec.token.take() };
        let needed = rec.token.is_none();
        if let Some(token) = stale {
            // `pfctl -d` by someone else voids the references.
            let _ = self.pfctl(&["-X", &token]).await;
        }
        if needed {
            let out = self.pfctl(&["-E"]).await?;
            let token = parse_token(&out.combined());
            if token.is_none() {
                tracing::warn!(output = %out.combined(), "pfctl -E returned no token");
            }
            if let Some(rec) = &mut self.record {
                rec.token = token;
                rec.boot = boot;
            }
            self.save_later();
        }
        Ok(())
    }

    fn mark_released(&mut self, released: bool) {
        if let Some(rec) = &mut self.record {
            rec.released = released;
            self.save_later();
        }
    }

    /// Flush the rules, release pf, then forget the record. On failure everything stays armed.
    pub async fn release(&mut self) -> Result<(), VpnError> {
        self.loaded = Loaded::Unknown;
        self.mark_released(true);
        if let Err(e) = self.pfctl_ok(&["-a", ANCHOR, "-F", "rules"]).await {
            self.mark_released(false);
            return Err(failed(format!(
                "Retrait du coupe-circuit Tor impossible : {e}. Réessayez."
            )));
        }
        if let Some(token) = self.record.take().and_then(|r| r.token) {
            // An unknown token (restart, `pfctl -d`) is not an error.
            if let Err(e) = self.pfctl_ok(&["-X", &token]).await {
                tracing::debug!(error = %e, "pf reference not released");
            }
        }
        self.unsaved = false;
        let _ = fsutil::remove(&self.dir.join(RULES_FILE));
        if let Err(e) = fsutil::remove(&self.state_path()) {
            // Marked: the next start releases it again.
            tracing::error!(error = %e, "Tor guard record not erased");
        }
        Ok(())
    }

    async fn in_place(&self, interface: Option<&str>) -> Result<bool, VpnError> {
        let out = self.pfctl_ok(&["-a", ANCHOR, "-s", "rules"]).await?;
        let has = |start: &str, word: &str| {
            out.stdout
                .lines()
                .map(str::trim_start)
                .any(|l| l.starts_with(start) && l.split_whitespace().any(|w| w == word))
        };
        let ours = interface.is_none_or(|i| has("pass quick on ", i));
        Ok(ours && has("block ", "out") && self.pf_enabled().await? && self.hooked().await?)
    }

    async fn pf_enabled(&self) -> Result<bool, VpnError> {
        let out = self.pfctl_ok(&["-s", "info"]).await?;
        Ok(out
            .stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Status: Enabled")))
    }

    async fn hooked(&self) -> Result<bool, VpnError> {
        let out = self.pfctl_ok(&["-s", "rules"]).await?;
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

    async fn pfctl_ok(&self, args: &[&str]) -> Result<CmdOutput, VpnError> {
        let out = self.pfctl(args).await?;
        if out.success() {
            return Ok(out);
        }
        Err(failed(format!(
            "pfctl a échoué ({})",
            last_line(&out.combined())
        )))
    }
}
