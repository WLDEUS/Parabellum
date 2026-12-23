//! Traces that identify the Mac on the local network (docs/IDENTITY.md): neutral names ("Mac") instead of
//! "MacBook de <first name>", optional end of the Bonjour announcements, and what the Wi-Fi / wired
//! addresses give away.
//!
//! Masking saves the value of every field it changes in `state/identity.json` (root-only, written before
//! anything changes); restoring puts them back, keeps a name changed by hand meanwhile, and keeps the entry
//! of a field that could not be put back. The previous names never leave this module: not in the status, the
//! messages or the logs, since showing them would undo the masking.
//!
//! The state machine ([`Identity`]) only talks to an [`IdentityBackend`]: `scutil`, `defaults`,
//! `networksetup`, `ifconfig` ([`SystemBackend`]) or a fake in tests.

use crate::ctx::Ctx;
use crate::system::{run_command, CmdOutput};
use async_trait::async_trait;
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::{IdentityStatus, WifiAddressState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Saved values, in the state directory.
pub const STATE_FILE: &str = "identity.json";
const SCUTIL: &str = "/usr/sbin/scutil";
const DEFAULTS: &str = "/usr/bin/defaults";
const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const IFCONFIG: &str = "/sbin/ifconfig";
const SYSCTL: &str = "/usr/sbin/sysctl";
const MDNS_PLIST: &str = "/Library/Preferences/com.apple.mDNSResponder.plist";
const MDNS_KEY: &str = "NoMulticastAdvertisements";
/// Written by `configd` from the local name, unless set by hand or taken from reverse DNS.
const SMB_PLIST: &str = "/Library/Preferences/SystemConfiguration/com.apple.smb.server";
const NETBIOS_KEY: &str = "NetBIOSName";
const CMD_TIMEOUT: Duration = Duration::from_secs(5);
const NEUTRAL: &str = "Mac";
/// The names are read back from the dynamic store, updated a moment after `scutil --set`.
const READ_BACK_TRIES: u32 = 10;
/// `configd` writes the Windows name 5 s after the last name change (`SMB_DEBOUNCE_DELAY`; up to a minute
/// just after the start, not waited for): about 8 s.
const NETBIOS_TRIES: u32 = 27;
/// …unless masking already took that long: the CLI waits 25 s for the answer.
const MASK_BUDGET: Duration = Duration::from_secs(15);
/// Hardware ports looked at.
const MAX_PORTS: usize = 32;

const WARN_CORRUPT_CLEARED: &str = "Les valeurs d'avant étaient illisibles, leur enregistrement a été effacé : remettez les noms d'origine à la main dans Réglages Système › Général.";
const WARN_NOT_SAVED: &str =
    "L'enregistrement des valeurs d'avant n'a pas pu être mis à jour sur le disque.";
const WARN_KEY_FILE: &str = "Bonjour est réglé sur « coupé », mais le service de macOS ne peut pas lire ce réglage : les annonces sont peut-être encore actives. Relancez le masquage en coupant Bonjour, puis redémarrez le Mac.";
const WARN_NETBIOS: &str = "Le nom Windows (NetBIOS) identifie encore ce Mac sur le réseau local. macOS peut mettre quelques secondes à le changer : actualisez. S'il ne change pas, modifiez-le dans Réglages Système › Réseau › Détails › WINS.";
const WARN_WIRED_INCOMPLETE: &str = "D'autres ports filaires n'ont pas pu être vérifiés : considérez que leur adresse d'usine est visible aussi.";
const WARN_NETBIOS_UNREADABLE: &str =
    "Nom Windows (NetBIOS) impossible à lire : considérez qu'il identifie encore ce Mac.";

/// Full path of the installed CLI: a bare `sudo parabellum` could run a planted one (see `auth.rs`).
fn restore_command() -> String {
    format!(
        "sudo \"{}/bin/parabellum\" identity off",
        pb_core::paths::DEFAULT_ROOT
    )
}

fn warn_corrupt() -> String {
    format!("Les valeurs d'avant enregistrées sont illisibles : les noms d'origine ne peuvent plus être rétablis automatiquement. « Rétablir » ({}) efface cet enregistrement ; remettez ensuite les noms à la main dans Réglages Système › Général.", restore_command())
}

fn err_corrupt() -> String {
    format!("Les valeurs d'avant enregistrées sont illisibles : rien n'a été changé. Lancez d'abord « Rétablir » ({}).", restore_command())
}

fn warn_corrupt_bonjour() -> String {
    format!("Les annonces Bonjour restent réglées sur « coupées » ; pour les remettre : sudo {DEFAULTS} delete {MDNS_PLIST} {MDNS_KEY}, puis redémarrez.")
}

// ---------------------------------------------------------------------------------------------
// Fields and values
// ---------------------------------------------------------------------------------------------

/// One setting that identifies the Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    ComputerName,
    LocalHostName,
    HostName,
    /// `NoMulticastAdvertisements`, as `"1"` / `"0"`.
    Bonjour,
}

impl Field {
    const NAMES: [Field; 3] = [Field::ComputerName, Field::LocalHostName, Field::HostName];

    /// French name, used instead of the value everywhere.
    fn label(self) -> &'static str {
        match self {
            Field::ComputerName => "nom de l'ordinateur",
            Field::LocalHostName => "nom local (Bonjour)",
            Field::HostName => "nom d'hôte",
            Field::Bonjour => "annonces Bonjour",
        }
    }

    /// `scutil` preference name.
    fn scutil_key(self) -> Option<&'static str> {
        match self {
            Field::ComputerName => Some("ComputerName"),
            Field::LocalHostName => Some("LocalHostName"),
            Field::HostName => Some("HostName"),
            Field::Bonjour => None,
        }
    }

    fn masked_value(self) -> &'static str {
        match self {
            Field::Bonjour => "1",
            _ => NEUTRAL,
        }
    }

    fn is_masked(self, r: &Reading) -> bool {
        match (self, r) {
            (Field::Bonjour, Reading::Value(v)) => v == "1",
            (_, Reading::Value(v)) => is_neutral(v),
            _ => false,
        }
    }
}

/// A value as read from the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    Value(String),
    /// Read, and not set.
    Absent,
    /// Not known: the field must not be touched.
    Unreadable,
}

impl Reading {
    fn is(&self, before: &Option<String>) -> bool {
        match (self, before) {
            (Reading::Value(v), Some(b)) => v == b,
            (Reading::Absent, None) => true,
            _ => false,
        }
    }

    fn value(self) -> Option<String> {
        match self {
            Reading::Value(v) => Some(v),
            _ => None,
        }
    }
}

/// Why a write failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// The tool said no: nothing changed.
    Refused,
    /// Unknown outcome (timeout…): the change may still take effect.
    Uncertain,
}

/// "Mac", or what macOS makes of it when the name is taken on the network: `Mac-2`, `Mac (2)`, `Mac 2`.
/// At most three digits: a longer number is more likely an inventory number.
pub fn is_neutral(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(NEUTRAL) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let digits = rest
        .strip_prefix(" (")
        .and_then(|r| r.strip_suffix(')'))
        .or_else(|| rest.strip_prefix('-'))
        .or_else(|| rest.strip_prefix(' '));
    digits.is_some_and(|d| {
        (1..=3).contains(&d.len())
            && d.bytes().all(|b| b.is_ascii_digit())
            && !d.starts_with('0')
            && d != "1"
    })
}

/// NetBIOS names have no case: `MAC`, `MAC-2`.
fn is_neutral_netbios(name: &str) -> bool {
    name.get(..NEUTRAL.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(NEUTRAL))
        && is_neutral(&format!("{NEUTRAL}{}", &name[NEUTRAL.len()..]))
}

/// Preference file holding the Bonjour key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFile {
    /// Regular file that mDNSResponder (not root) can read.
    pub readable: bool,
    /// Last change of the content or of the permissions, in seconds. A file made readable after the start
    /// was not read by mDNSResponder either.
    pub changed: i64,
}

/// Addresses in use.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Links {
    pub wifi: WifiAddressState,
    /// Names of the active wired ports; empty only when every one was read as inactive, `None` when none was
    /// seen active but some could not be checked.
    pub wired: Option<Vec<String>>,
    /// Some wired ports could not be checked.
    pub wired_incomplete: bool,
}

/// Side effects.
#[async_trait]
pub trait IdentityBackend: Send + Sync {
    async fn read(&self, f: Field) -> Reading;
    /// `None` clears the value.
    async fn write(&self, f: Field, value: Option<&str>) -> Result<(), WriteError>;
    async fn links(&self) -> Links;
    /// Identifier of the current boot.
    async fn boot_id(&self) -> Option<String>;
    /// When the Mac started, in seconds.
    async fn boot_time(&self) -> Option<i64>;
    /// `None` when it cannot be looked at.
    async fn key_file(&self) -> Option<KeyFile>;
    /// Let mDNSResponder read the Bonjour key.
    async fn share_key_file(&self) -> Result<(), WriteError>;
    /// Windows name in effect.
    async fn netbios(&self) -> Reading;
    /// Delay between two reads of a value just written.
    fn read_back_delay(&self) -> Duration {
        Duration::from_millis(300)
    }
}

// ---------------------------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------------------------

/// Value from before; absent when the field was not set. No `null`: `plutil` (uninstall.sh) refuses it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before: Option<String>,
}

/// mDNSResponder reads its key only when it starts: what it has been running with since this boot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BonjourAtBoot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot: Option<String>,
    quiet: bool,
}

/// `state/identity.json`. No `Debug`: it holds the previous names.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<i64>,
    #[serde(default)]
    entries: BTreeMap<Field, Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bonjour_at_boot: Option<BonjourAtBoot>,
}

#[derive(Default)]
struct Inner {
    saved: Saved,
    corrupt: bool,
    /// Outcome of the last operation, shown until the next one.
    warnings: Vec<String>,
    message: Option<String>,
    /// The last restore only erased an unreadable record.
    record_lost: bool,
}

/// Identity traces state, owned by [`Ctx`].
pub struct Identity {
    file: PathBuf,
    /// Serializes mask / restore.
    op: tokio::sync::Mutex<()>,
    inner: Mutex<Inner>,
}

impl Identity {
    /// Load `state_dir/identity.json` (the names stay masked when the daemon restarts).
    pub fn new(state_dir: &Path) -> Self {
        let file = state_dir.join(STATE_FILE);
        let (saved, corrupt) = match pb_vpn::fsutil::read_json::<Saved>(&file) {
            Ok(s) => (s.unwrap_or_default(), false),
            Err(_) => {
                // The parse error may quote the content: not logged.
                tracing::warn!("identity state unreadable, previous names lost");
                (Saved::default(), true)
            }
        };
        Self {
            file,
            op: tokio::sync::Mutex::new(()),
            inner: Mutex::new(Inner {
                saved,
                corrupt,
                ..Default::default()
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write `s` to disk, then make it the current state (unchanged when the write fails).
    fn save(&self, s: &Saved) -> std::io::Result<()> {
        if s.entries.is_empty() && s.bonjour_at_boot.is_none() {
            pb_vpn::fsutil::remove(&self.file)?;
        } else {
            pb_vpn::fsutil::write_json(&self.file, s)?;
        }
        self.lock().saved = s.clone();
        Ok(())
    }

    /// [`Identity::save`] once the system was changed: the state follows the system even if the disk does not.
    fn save_after(&self, s: &Saved, warnings: &mut Vec<String>) {
        if let Err(e) = self.save(s) {
            tracing::warn!(error = %e, "identity state not updated");
            self.lock().saved = s.clone();
            if !warnings.iter().any(|w| w == WARN_NOT_SAVED) {
                warnings.push(WARN_NOT_SAVED.into());
            }
        }
    }

    fn finish(&self, warnings: Vec<String>, message: Option<String>) {
        let mut g = self.lock();
        g.warnings = warnings;
        g.message = message;
        g.record_lost = false;
    }

    /// Values in force now.
    pub async fn status(&self, b: &dyn IdentityBackend) -> IdentityStatus {
        let (computer, local, host, bonjour, links, boot, boot_time, key_file, netbios) = tokio::join!(
            b.read(Field::ComputerName),
            b.read(Field::LocalHostName),
            b.read(Field::HostName),
            b.read(Field::Bonjour),
            b.links(),
            b.boot_id(),
            b.boot_time(),
            b.key_file(),
            b.netbios()
        );
        let names_masked = Field::ComputerName.is_masked(&computer)
            && Field::LocalHostName.is_masked(&local)
            && (host == Reading::Absent || Field::HostName.is_masked(&host));
        let netbios_neutral = match &netbios {
            Reading::Value(v) => is_neutral_netbios(v),
            Reading::Absent => true,
            Reading::Unreadable => false,
        };
        let mut bonjour_quiet = quiet(&bonjour);
        let mut warnings = Vec::new();
        let g = self.lock();
        if g.corrupt {
            warnings.push(warn_corrupt());
        }
        warnings.extend(g.warnings.iter().cloned());
        // mDNSResponder started with the file as it is now.
        let older_than_boot = matches!((key_file, boot_time), (Some(f), Some(b)) if f.changed < b);
        // An unknown boot or value counts as "restart needed": never claim that a setting is in force.
        let mut restart_needed = g.saved.bonjour_at_boot.as_ref().is_some_and(|m| {
            let since_change = match (&m.boot, &boot) {
                (Some(m), Some(b)) => m == b,
                (Some(_), None) => true,
                (None, _) => !older_than_boot,
            };
            since_change && bonjour_quiet.is_none_or(|q| q != m.quiet)
        });
        if bonjour_quiet == Some(true) {
            // Whoever set the key: only a file older than the start was read by mDNSResponder.
            restart_needed |= !older_than_boot;
            if !key_file.is_some_and(|f| f.readable) {
                bonjour_quiet = None;
                warnings.push(WARN_KEY_FILE.into());
            }
        }
        // Follows the other names: only worth a warning once they are neutral.
        if names_masked && !netbios_neutral {
            warnings.push(
                match netbios {
                    Reading::Unreadable => WARN_NETBIOS_UNREADABLE,
                    _ => WARN_NETBIOS,
                }
                .into(),
            );
        }
        // Without any active port, `wired: None` says it.
        if links.wired_incomplete && links.wired.is_some() {
            warnings.push(WARN_WIRED_INCOMPLETE.into());
        }
        IdentityStatus {
            // A lost record too: the app must then offer "restore", the only way to clear it.
            active: g.corrupt || !g.saved.entries.is_empty(),
            since: g.saved.since,
            computer_name: computer.value(),
            local_host_name: local.value(),
            host_name: host.value(),
            names_neutral: names_masked && netbios_neutral,
            bonjour_quiet,
            restart_needed,
            wifi: links.wifi,
            wired: links.wired,
            warnings,
            message: g.message.clone(),
            record_lost: g.record_lost,
        }
    }

    /// Replace the names by "Mac" and, with `quiet_bonjour`, stop the Bonjour announcements. Can be called
    /// again: masks only what is not masked. Nothing changes when the previous values cannot be saved.
    pub async fn mask(
        &self,
        b: &dyn IdentityBackend,
        quiet_bonjour: bool,
        now: i64,
    ) -> Result<(), String> {
        let _op = self.op.lock().await;
        let started = std::time::Instant::now();
        let mut saved = {
            let g = self.lock();
            if g.corrupt {
                return Err(err_corrupt());
            }
            g.saved.clone()
        };
        let mut warnings = Vec::new();
        let mut plan = Vec::new();
        let wanted = Field::NAMES
            .into_iter()
            .chain(quiet_bonjour.then_some(Field::Bonjour));
        for f in wanted {
            let current = b.read(f).await;
            if f == Field::Bonjour && f.is_masked(&current) {
                // Set by someone else, or left unreadable: useless if mDNSResponder cannot read it.
                if b.share_key_file().await.is_err() {
                    warnings.push(WARN_KEY_FILE.into());
                }
                continue;
            }
            if f.is_masked(&current) || (f == Field::HostName && current == Reading::Absent) {
                continue;
            }
            if current == Reading::Unreadable {
                warnings.push(format!("Valeur illisible, non modifiée : {}.", f.label()));
                continue;
            }
            // Replaces an older entry: this value was set by the user since.
            let before = current.value();
            if f == Field::Bonjour {
                note_bonjour(&mut saved, before.as_deref() == Some("1"), b).await;
            }
            saved.entries.insert(f, Entry { before });
            plan.push(f);
        }
        if !plan.is_empty() {
            saved.since = saved.since.or(Some(now));
            self.save(&saved).map_err(|e| {
                tracing::warn!(error = %e, "identity state not saved, nothing changed");
                "Enregistrement des valeurs d'avant impossible : rien n'a été changé.".to_string()
            })?;
        }
        for f in &plan {
            let f = *f;
            let before = saved.entries.get(&f).and_then(|e| e.before.clone());
            let written = b.write(f, Some(f.masked_value())).await;
            let after = read_back(b, f, |r| f.is_masked(r)).await;
            if f == Field::Bonjour {
                settle_bonjour(&mut saved, written, &after);
            }
            if written.is_err() || !f.is_masked(&after) {
                warnings.push(format!("Changement non confirmé : {}.", f.label()));
                // Kept when the change may still arrive (accepted, or outcome unknown): the previous value
                // would be lost otherwise.
                if written == Err(WriteError::Refused) && after.is(&before) {
                    saved.entries.remove(&f);
                    if saved.entries.is_empty() {
                        saved.since = None;
                    }
                }
            }
            self.save_after(&saved, &mut warnings);
        }
        // `configd` derives the Windows name a moment later.
        if plan.iter().any(|f| *f != Field::Bonjour) {
            for _ in 0..NETBIOS_TRIES {
                match b.netbios().await {
                    Reading::Value(v)
                        if !is_neutral_netbios(&v) && started.elapsed() < MASK_BUDGET =>
                    {
                        tokio::time::sleep(b.read_back_delay()).await
                    }
                    _ => break,
                }
            }
        }
        tracing::info!(changed = ?plan, warnings = warnings.len(), "identity traces masked");
        self.finish(warnings, None);
        Ok(())
    }

    /// Put back what [`Identity::mask`] changed (no-op when nothing is saved).
    pub async fn restore(&self, b: &dyn IdentityBackend) {
        let _op = self.op.lock().await;
        let (mut saved, corrupt) = {
            let g = self.lock();
            (g.saved.clone(), g.corrupt)
        };
        let mut warnings = Vec::new();
        if corrupt {
            match pb_vpn::fsutil::remove(&self.file) {
                Ok(()) => {
                    self.lock().corrupt = false;
                    warnings.push(WARN_CORRUPT_CLEARED.to_string());
                    if quiet(&b.read(Field::Bonjour).await) == Some(true) {
                        warnings.push(warn_corrupt_bonjour());
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "corrupt identity state not removed");
                    warnings.push("Enregistrement illisible impossible à effacer.".into());
                }
            }
            self.finish(warnings, None);
            self.lock().record_lost = true;
            return;
        }
        let mut kept = Vec::new();
        for (f, Entry { before }) in saved.entries.clone() {
            let current = b.read(f).await;
            let done = if current.is(&before) {
                true
            } else if f.is_masked(&current) {
                if f == Field::Bonjour {
                    note_bonjour(&mut saved, true, b).await;
                    self.save_after(&saved, &mut warnings);
                }
                // The outcome is what is read back, whatever the tool said.
                let written = b.write(f, before.as_deref()).await;
                let after = read_back(b, f, |r| r.is(&before)).await;
                if f == Field::Bonjour {
                    settle_bonjour(&mut saved, written, &after);
                }
                let ok = after.is(&before);
                if !ok {
                    warnings.push(format!(
                        "Pas encore rétabli, réessayez « Rétablir » : {}.",
                        f.label()
                    ));
                }
                ok
            } else if current == Reading::Unreadable {
                warnings.push(format!("Valeur illisible, non rétablie : {}.", f.label()));
                false
            } else {
                kept.push(f);
                true
            };
            if done {
                saved.entries.remove(&f);
            }
            if saved.entries.is_empty() {
                saved.since = None;
            }
            self.save_after(&saved, &mut warnings);
        }
        tracing::info!(kept = ?kept, left = saved.entries.len(), "identity traces restored");
        let message = (!kept.is_empty()).then(|| {
            let names: Vec<&str> = kept.iter().map(|f| f.label()).collect();
            format!(
                "Modifié entre-temps, conservé tel quel : {}.",
                names.join(", ")
            )
        });
        self.finish(warnings, message);
    }
}

/// Announcements switched off in the settings; not set means on.
fn quiet(r: &Reading) -> Option<bool> {
    match r {
        Reading::Value(v) => Some(v == "1"),
        Reading::Absent => Some(false),
        Reading::Unreadable => None,
    }
}

/// Read a value just written until `ok`, or the last reading after about 3 s.
async fn read_back(b: &dyn IdentityBackend, f: Field, ok: impl Fn(&Reading) -> bool) -> Reading {
    let mut r = b.read(f).await;
    for _ in 0..READ_BACK_TRIES {
        if ok(&r) {
            break;
        }
        tokio::time::sleep(b.read_back_delay()).await;
        r = b.read(f).await;
    }
    r
}

/// Before a change of the Bonjour key: remember what mDNSResponder started with in this boot (`now` = value
/// before the change, right for the first change of a boot). Saved before the change: a stop in between must
/// not leave a key that looks in force.
async fn note_bonjour(saved: &mut Saved, now: bool, b: &dyn IdentityBackend) {
    let boot = b.boot_id().await;
    // Two unknown boots are not known to be the same one.
    if !matches!(&saved.bonjour_at_boot, Some(m) if m.boot.is_some() && m.boot == boot) {
        saved.bonjour_at_boot = Some(BonjourAtBoot { boot, quiet: now });
    }
}

/// After the change: forget it once the key is back to what mDNSResponder started with (kept when the
/// outcome is unknown: the change may still arrive).
fn settle_bonjour(saved: &mut Saved, written: Result<(), WriteError>, after: &Reading) {
    let back = saved
        .bonjour_at_boot
        .as_ref()
        .is_some_and(|m| quiet(after) == Some(m.quiet));
    if back && written != Err(WriteError::Uncertain) {
        saved.bonjour_at_boot = None;
    }
}

// ---------------------------------------------------------------------------------------------
// System tools
// ---------------------------------------------------------------------------------------------

/// Output of `scutil --get` / `defaults read`. Only the final newline is not part of the value: a name may
/// start or end with spaces.
fn parse_value(o: &CmdOutput) -> Reading {
    let said = |t: &str| o.stdout.contains(t) || o.stderr.contains(t);
    if !o.success() {
        return if said("not set") || said("does not exist") {
            Reading::Absent
        } else {
            Reading::Unreadable
        };
    }
    match o.stdout.strip_suffix('\n') {
        Some("") => Reading::Absent,
        // Not UTF-8: could not be put back as it was.
        Some(v) if !v.contains('\u{fffd}') && !v.contains('\0') => Reading::Value(v.into()),
        _ => Reading::Unreadable,
    }
}

/// `defaults read` of a boolean.
fn parse_flag(r: Reading) -> Reading {
    match r {
        Reading::Value(v) if v != "1" && v != "0" => Reading::Unreadable,
        r => r,
    }
}

/// `defaults read-type`, looked at before the value: `defaults read` prints `1` for a string or a number
/// too, which mDNSResponder ignores. `Ok(())`: a boolean, read its value. `Err`: the answer.
///
/// Another type counts as "not set", and so does the entry saved by masking: restoring deletes the key
/// instead of writing the odd value again, which is the same thing for mDNSResponder.
fn parse_flag_type(r: Reading) -> Result<(), Reading> {
    const OTHERS: [&str; 7] = [
        "string",
        "integer",
        "float",
        "data",
        "date",
        "array",
        "dictionary",
    ];
    let Reading::Value(v) = r else {
        return Err(r);
    };
    match v.trim_end().strip_prefix("Type is ") {
        Some("boolean") => Ok(()),
        Some(t) if OTHERS.contains(&t) => Err(Reading::Absent),
        _ => Err(Reading::Unreadable),
    }
}

fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric())
        && name.as_bytes()[0].is_ascii_alphabetic()
}

/// `networksetup -listallhardwareports`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Ports {
    /// (port name, interface).
    list: Vec<(String, String)>,
    /// Some ports could not be used: whether they are active is not known.
    incomplete: bool,
}

/// The name of a USB adapter comes from the adapter: control characters removed, length limited.
fn parse_hardware_ports(out: &str) -> Ports {
    let mut ports = Ports::default();
    let mut port: Option<String> = None;
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("Hardware Port:") {
            // The previous one had no interface.
            ports.incomplete |= port.is_some();
            let clean: String = p
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            port = Some(clean.trim().to_string());
        } else if let Some(d) = line.strip_prefix("Device:") {
            let d = d.trim();
            match port.take() {
                Some(p) if !p.is_empty() && valid_interface(d) && ports.list.len() < MAX_PORTS => {
                    ports.list.push((p, d.to_string()))
                }
                _ => ports.incomplete = true,
            }
        }
    }
    ports.incomplete |= port.is_some();
    ports
}

/// `ifconfig <interface>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Link {
    ether: Option<[u8; 6]>,
    /// `None`: no `status:` line.
    active: Option<bool>,
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.split(':');
    for b in &mut mac {
        let p = parts.next()?;
        if !(1..=2).contains(&p.len()) || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// `None`: not the output for this interface.
fn parse_ifconfig(interface: &str, out: &str) -> Option<Link> {
    let mut lines = out.lines();
    let ours = lines
        .next()
        .and_then(|l| l.strip_prefix(interface))
        .is_some_and(|l| l.starts_with(':'));
    let mut link = Link::default();
    if !ours {
        return None;
    }
    for line in lines {
        let line = line.trim();
        if let Some(m) = line.strip_prefix("ether ") {
            link.ether = link.ether.or(parse_mac(m.trim()));
        } else if let Some(s) = line.strip_prefix("status: ") {
            link.active = match s {
                "active" => Some(true),
                "inactive" => Some(false),
                _ => None,
            };
        }
    }
    Some(link)
}

/// Seconds of `sysctl -n kern.boottime`: `{ sec = 1766480000, usec = 123456 } Tue Dec 23 …`.
fn parse_boot_time(out: &str) -> Option<i64> {
    let rest = out.trim_start().strip_prefix("{ sec = ")?;
    let secs: i64 = rest.split_once(',')?.0.parse().ok()?;
    (secs > 0).then_some(secs)
}

/// What the ports say; `links[i]` belongs to `ports.list[i]`, `None` when it could not be read. On a normal
/// Mac every port without a cable, virtual ones included, says `inactive`.
fn summarize(ports: &Ports, links: &[Option<Link>]) -> Links {
    let mut out = Links {
        wired_incomplete: ports.incomplete || ports.list.is_empty(),
        ..Default::default()
    };
    let mut wired: Vec<String> = Vec::new();
    for ((port, dev), link) in ports.list.iter().zip(links) {
        if is_wifi(port) {
            out.wifi = link.as_ref().map_or(WifiAddressState::Unknown, wifi_state);
        } else if is_wired(port, dev) {
            match link.and_then(|l| l.active) {
                None => out.wired_incomplete = true,
                Some(true) if !wired.contains(port) => wired.push(port.clone()),
                Some(_) => {}
            }
        }
    }
    out.wired = (!out.wired_incomplete || !wired.is_empty()).then_some(wired);
    out
}

/// Same test as Apple's `if_link_address_is_private`: locally administered bit of the first byte.
fn wifi_state(l: &Link) -> WifiAddressState {
    match (l.active, l.ether) {
        (Some(false), _) => WifiAddressState::NotConnected,
        // `02:00:00:00:00:00` is what Apple systems answer instead of an address they hide; a zero or
        // multicast one is no station address either.
        (Some(true), Some([2, 0, 0, 0, 0, 0] | [0, 0, 0, 0, 0, 0])) => WifiAddressState::Unknown,
        (Some(true), Some(m)) if m[0] & 0x01 != 0 => WifiAddressState::Unknown,
        (Some(true), Some(m)) if m[0] & 0x02 != 0 => WifiAddressState::Private,
        (Some(true), Some(_)) => WifiAddressState::Hardware,
        _ => WifiAddressState::Unknown,
    }
}

fn is_wifi(port: &str) -> bool {
    matches!(port, "Wi-Fi" | "AirPort")
}

/// Ports whose cable shows the factory address (when active).
fn is_wired(port: &str, interface: &str) -> bool {
    !is_wifi(port) && port != "Thunderbolt Bridge" && !interface.starts_with("bridge")
}

/// Run a tool; `None` outside macOS, on a timeout or when it cannot start.
async fn tool(program: &str, args: &[&str]) -> Option<CmdOutput> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    match run_command(program, args, CMD_TIMEOUT).await {
        Ok(o) => Some(o),
        Err(e) => {
            // Holds the program and the cause, never the arguments.
            tracing::warn!(error = %e, "identity: command failed");
            None
        }
    }
}

async fn read_tool(program: &str, args: &[&str]) -> Reading {
    tool(program, args)
        .await
        .as_ref()
        .map_or(Reading::Unreadable, parse_value)
}

/// `scutil --set` arguments. An empty value clears the name; a name starting with `-` is not an option.
fn scutil_set_args<'a>(key: &'a str, value: &'a str) -> Vec<&'a str> {
    let mut args = vec!["--set", key];
    if value.starts_with('-') {
        args.push("--");
    }
    args.push(value);
    args
}

fn look_at_key_file() -> std::io::Result<(std::fs::Metadata, KeyFile)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(MDNS_PLIST)?;
    let file = KeyFile {
        readable: m.is_file() && m.mode() & 0o004 != 0,
        changed: m.mtime().max(m.ctime()),
    };
    Ok((m, file))
}

/// Production backend.
pub struct SystemBackend;

#[async_trait]
impl IdentityBackend for SystemBackend {
    async fn read(&self, f: Field) -> Reading {
        if let Some(key) = f.scutil_key() {
            return read_tool(SCUTIL, &["--get", key]).await;
        }
        match parse_flag_type(read_tool(DEFAULTS, &["read-type", MDNS_PLIST, MDNS_KEY]).await) {
            Ok(()) => parse_flag(read_tool(DEFAULTS, &["read", MDNS_PLIST, MDNS_KEY]).await),
            Err(r) => r,
        }
    }

    async fn write(&self, f: Field, value: Option<&str>) -> Result<(), WriteError> {
        let out = match (f.scutil_key(), value) {
            (Some(key), v) => tool(SCUTIL, &scutil_set_args(key, v.unwrap_or_default())).await,
            (None, None) => tool(DEFAULTS, &["delete", MDNS_PLIST, MDNS_KEY]).await,
            (None, Some(v)) => {
                let flag = match v {
                    "1" => "true",
                    "0" => "false",
                    _ => return Err(WriteError::Refused),
                };
                tool(DEFAULTS, &["write", MDNS_PLIST, MDNS_KEY, "-bool", flag]).await
            }
        };
        match out {
            None => Err(WriteError::Uncertain),
            Some(o) if !o.success() => {
                tracing::warn!(field = ?f, status = ?o.status, "identity: change refused");
                Err(WriteError::Refused)
            }
            Some(_) if f == Field::Bonjour && value.is_some() => self.share_key_file().await,
            Some(_) => Ok(()),
        }
    }

    async fn links(&self) -> Links {
        let ports = match tool(NETWORKSETUP, &["-listallhardwareports"]).await {
            Some(o) if o.success() => parse_hardware_ports(&o.stdout),
            _ => Ports::default(),
        };
        let links = futures::future::join_all(ports.list.iter().map(|(_, dev)| async move {
            let o = tool(IFCONFIG, &[dev]).await.filter(|o| o.success())?;
            parse_ifconfig(dev, &o.stdout)
        }))
        .await;
        summarize(&ports, &links)
    }

    async fn boot_time(&self) -> Option<i64> {
        let o = tool(SYSCTL, &["-n", "kern.boottime"]).await?;
        o.success().then(|| parse_boot_time(&o.stdout)).flatten()
    }

    async fn key_file(&self) -> Option<KeyFile> {
        look_at_key_file().ok().map(|(_, f)| f)
    }

    /// The daemon's umask (077) can leave the file unreadable for mDNSResponder, which does not run as root:
    /// it would go on announcing while the setting says it does not.
    async fn share_key_file(&self) -> Result<(), WriteError> {
        use std::os::unix::fs::PermissionsExt;
        for _ in 0..10 {
            match look_at_key_file() {
                Ok((m, _)) if !m.is_file() => break,
                // Left as it is when already right: a change would count as "after the start".
                Ok((_, f)) if f.readable => return Ok(()),
                Ok(_) => {
                    let mode = std::fs::Permissions::from_mode(0o644);
                    return std::fs::set_permissions(MDNS_PLIST, mode)
                        .map_err(|_| WriteError::Uncertain);
                }
                // Written by cfprefsd, maybe a moment later.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        Err(WriteError::Uncertain)
    }

    async fn netbios(&self) -> Reading {
        read_tool(DEFAULTS, &["read", SMB_PLIST, NETBIOS_KEY]).await
    }

    async fn boot_id(&self) -> Option<String> {
        let o = tool(SYSCTL, &["-n", "kern.bootsessionuuid"]).await?;
        let id = o.stdout.trim();
        let valid = o.success()
            && (1..=64).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
        valid.then(|| id.to_string())
    }
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

/// `identity_status`.
pub async fn status(ctx: &Ctx) -> IdentityStatus {
    ctx.identity.status(&SystemBackend).await
}

/// `identity_mask`.
pub async fn mask(ctx: &Ctx, quiet_bonjour: bool) -> Result<IdentityStatus, IpcError> {
    ctx.identity
        .mask(&SystemBackend, quiet_bonjour, pb_core::now_ts())
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e))?;
    Ok(status(ctx).await)
}

/// `identity_restore`.
pub async fn restore(ctx: &Ctx) -> IdentityStatus {
    ctx.identity.restore(&SystemBackend).await;
    status(ctx).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const COMPUTER: &str = "  Mac d’Élodie  test ";
    const LOCAL: &str = "Mac-d-Elodie";

    /// In-memory Mac.
    struct Fake {
        values: Mutex<HashMap<Field, String>>,
        unreadable: Mutex<Vec<Field>>,
        /// Outcome of the next writes to a field, without effect on the value.
        broken: Mutex<HashMap<Field, Result<(), WriteError>>>,
        /// Reads that still answer the old value after a write.
        lag: Mutex<HashMap<Field, (u32, Option<String>)>>,
        lag_reads: u32,
        boot: Mutex<Option<String>>,
        boot_time: Mutex<Option<i64>>,
        key_file: Mutex<Option<KeyFile>>,
        netbios: Mutex<Reading>,
        /// Checked at every write: the previous value must already be on disk.
        state: PathBuf,
        writes: Mutex<Vec<Field>>,
    }

    impl Fake {
        fn new(dir: &Path) -> Self {
            Self {
                values: Mutex::new(HashMap::from([
                    (Field::ComputerName, COMPUTER.to_string()),
                    (Field::LocalHostName, LOCAL.to_string()),
                ])),
                unreadable: Mutex::default(),
                broken: Mutex::default(),
                lag: Mutex::default(),
                lag_reads: 0,
                boot: Mutex::new(Some("AAAA-1".into())),
                boot_time: Mutex::new(Some(1000)),
                key_file: Mutex::default(),
                netbios: Mutex::new(Reading::Absent),
                state: dir.join(STATE_FILE),
                writes: Mutex::default(),
            }
        }
        fn get(&self, f: Field) -> Option<String> {
            self.values.lock().unwrap().get(&f).cloned()
        }
        fn set(&self, f: Field, v: Option<&str>) {
            let mut g = self.values.lock().unwrap();
            match v {
                Some(v) => g.insert(f, v.into()),
                None => g.remove(&f),
            };
        }
        fn break_writes(&self, f: Field, r: Result<(), WriteError>) {
            self.broken.lock().unwrap().insert(f, r);
        }
        /// The key is written (always by a fake clock 10 s after the start).
        fn touch_key_file(&self) {
            *self.key_file.lock().unwrap() = Some(KeyFile {
                readable: true,
                changed: self.boot_time.lock().unwrap().unwrap_or(1000) + 10,
            });
        }
        fn reboot(&self, id: &str) {
            *self.boot.lock().unwrap() = Some(id.into());
            let mut t = self.boot_time.lock().unwrap();
            *t = Some(t.unwrap_or(1000) + 1000);
        }
        fn repair(&self) {
            self.broken.lock().unwrap().clear();
            self.unreadable.lock().unwrap().clear();
        }
        fn writes(&self) -> Vec<Field> {
            self.writes.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl IdentityBackend for Fake {
        async fn read(&self, f: Field) -> Reading {
            if self.unreadable.lock().unwrap().contains(&f) {
                return Reading::Unreadable;
            }
            if let Some((left, old)) = self.lag.lock().unwrap().get_mut(&f) {
                if *left > 0 {
                    *left -= 1;
                    return old.clone().map_or(Reading::Absent, Reading::Value);
                }
            }
            self.get(f).map_or(Reading::Absent, Reading::Value)
        }
        async fn write(&self, f: Field, value: Option<&str>) -> Result<(), WriteError> {
            assert!(self.state.exists(), "saved before the change");
            self.writes.lock().unwrap().push(f);
            if let Some(r) = self.broken.lock().unwrap().get(&f) {
                return *r;
            }
            self.lag
                .lock()
                .unwrap()
                .insert(f, (self.lag_reads, self.get(f)));
            self.set(f, value);
            if f == Field::Bonjour {
                self.touch_key_file();
            }
            Ok(())
        }
        async fn links(&self) -> Links {
            Links {
                wifi: WifiAddressState::Private,
                wired: Some(vec!["USB LAN".into()]),
                wired_incomplete: false,
            }
        }
        async fn boot_time(&self) -> Option<i64> {
            *self.boot_time.lock().unwrap()
        }
        async fn key_file(&self) -> Option<KeyFile> {
            *self.key_file.lock().unwrap()
        }
        async fn share_key_file(&self) -> Result<(), WriteError> {
            match self.key_file.lock().unwrap().as_mut() {
                Some(f) if f.readable => Ok(()),
                Some(f) => {
                    f.readable = true;
                    f.changed = self.boot_time.lock().unwrap().unwrap_or(1000) + 20;
                    Ok(())
                }
                None => Err(WriteError::Uncertain),
            }
        }
        async fn netbios(&self) -> Reading {
            self.netbios.lock().unwrap().clone()
        }
        async fn boot_id(&self) -> Option<String> {
            self.boot.lock().unwrap().clone()
        }
        fn read_back_delay(&self) -> Duration {
            Duration::ZERO
        }
    }

    fn setup() -> (tempfile::TempDir, Fake, Identity) {
        let d = tempfile::tempdir().unwrap();
        let b = Fake::new(d.path());
        let i = Identity::new(d.path());
        (d, b, i)
    }

    #[tokio::test]
    async fn mask_then_restore_puts_names_back() {
        let (d, mut b, i) = setup();
        // The dynamic store follows with a delay.
        b.lag_reads = 4;
        b.set(Field::HostName, Some("elodie.example"));
        i.mask(&b, true, 100).await.unwrap();
        for f in Field::NAMES {
            assert_eq!(b.get(f).as_deref(), Some("Mac"));
        }
        assert_eq!(b.get(Field::Bonjour).as_deref(), Some("1"));
        let s = i.status(&b).await;
        assert!(s.active && s.names_neutral && s.restart_needed);
        assert_eq!((s.since, s.bonjour_quiet), (Some(100), Some(true)));
        assert_eq!(s.wifi, WifiAddressState::Private);
        assert!(s.warnings.is_empty(), "{:?}", s.warnings);
        // The previous names are on disk (root only), never in the answer.
        let json = serde_json::to_string(&s).unwrap().to_lowercase();
        assert!(!json.contains("lodie"));
        let file = d.path().join(STATE_FILE);
        assert!(std::fs::read_to_string(&file).unwrap().contains(COMPUTER));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some(COMPUTER));
        assert_eq!(b.get(Field::LocalHostName).as_deref(), Some(LOCAL));
        assert_eq!(b.get(Field::HostName).as_deref(), Some("elodie.example"));
        assert_eq!(b.get(Field::Bonjour), None);
        let s = i.status(&b).await;
        assert!(!s.active && !s.restart_needed && s.since.is_none());
        assert!(s.warnings.is_empty() && s.message.is_none());
        assert!(!file.exists());
    }

    #[tokio::test]
    async fn mask_again_changes_nothing_and_can_add_bonjour() {
        let (_d, b, i) = setup();
        i.mask(&b, false, 100).await.unwrap();
        assert_eq!(b.writes(), [Field::ComputerName, Field::LocalHostName]);
        // No host name set: left alone.
        assert_eq!(b.get(Field::HostName), None);
        assert_eq!(b.get(Field::Bonjour), None);
        i.mask(&b, false, 200).await.unwrap();
        assert_eq!(b.writes().len(), 2);
        i.mask(&b, true, 300).await.unwrap();
        assert_eq!(b.writes()[2..], [Field::Bonjour]);
        // Masking without the option does not switch Bonjour back on.
        i.mask(&b, false, 400).await.unwrap();
        assert_eq!(b.get(Field::Bonjour).as_deref(), Some("1"));
        assert_eq!(i.status(&b).await.since, Some(100));
        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some(COMPUTER));
        assert_eq!(b.get(Field::Bonjour), None);
    }

    #[tokio::test]
    async fn name_changed_meanwhile_is_kept() {
        let (_d, b, i) = setup();
        i.mask(&b, false, 1).await.unwrap();
        b.set(Field::ComputerName, Some("Bureau"));
        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some("Bureau"));
        assert_eq!(b.get(Field::LocalHostName).as_deref(), Some(LOCAL));
        let s = i.status(&b).await;
        assert!(!s.active);
        let m = s.message.unwrap();
        assert!(m.contains("nom de l'ordinateur") && !m.contains("Bureau"));

        // Masked again after a rename: the new name is the one to put back.
        i.mask(&b, false, 2).await.unwrap();
        b.set(Field::ComputerName, Some("Salon"));
        i.mask(&b, false, 3).await.unwrap();
        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some("Salon"));
    }

    #[tokio::test]
    async fn collision_names_are_restored() {
        let (_d, b, i) = setup();
        i.mask(&b, false, 1).await.unwrap();
        b.set(Field::ComputerName, Some("Mac (2)"));
        b.set(Field::LocalHostName, Some("Mac-2"));
        assert!(i.status(&b).await.names_neutral);
        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some(COMPUTER));
        assert_eq!(b.get(Field::LocalHostName).as_deref(), Some(LOCAL));
    }

    #[tokio::test]
    async fn failed_restore_keeps_the_entry_and_can_be_retried() {
        let (d, b, i) = setup();
        i.mask(&b, false, 1).await.unwrap();
        b.break_writes(Field::ComputerName, Err(WriteError::Refused));
        b.unreadable.lock().unwrap().push(Field::LocalHostName);
        i.restore(&b).await;
        let s = i.status(&b).await;
        assert!(s.active);
        assert_eq!(s.warnings.len(), 2, "{:?}", s.warnings);
        b.repair();
        // The daemon restarts in between.
        let i = Identity::new(d.path());
        assert!(i.status(&b).await.active);
        i.restore(&b).await;
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some(COMPUTER));
        assert_eq!(b.get(Field::LocalHostName).as_deref(), Some(LOCAL));
        assert!(!i.status(&b).await.active);
    }

    #[tokio::test]
    async fn failed_mask_forgets_only_what_certainly_did_not_change() {
        let (_d, b, i) = setup();
        b.break_writes(Field::ComputerName, Err(WriteError::Refused));
        b.break_writes(Field::LocalHostName, Err(WriteError::Uncertain));
        i.mask(&b, false, 1).await.unwrap();
        let s = i.status(&b).await;
        assert!(!s.names_neutral);
        assert_eq!(s.warnings.len(), 2);
        let kept: Vec<Field> = i.lock().saved.entries.keys().copied().collect();
        assert_eq!(kept, [Field::LocalHostName]);
        b.break_writes(Field::Bonjour, Err(WriteError::Uncertain));
        i.mask(&b, true, 1).await.unwrap();
        b.set(Field::Bonjour, Some("1"));
        assert!(i.status(&b).await.restart_needed);
        // The change arrives after all: still known how to undo it.
        b.repair();
        b.set(Field::LocalHostName, Some("Mac"));
        i.restore(&b).await;
        assert_eq!(b.get(Field::LocalHostName).as_deref(), Some(LOCAL));
    }

    #[tokio::test]
    async fn unreadable_value_is_not_touched() {
        let (_d, b, i) = setup();
        b.unreadable.lock().unwrap().push(Field::ComputerName);
        i.mask(&b, false, 1).await.unwrap();
        assert_eq!(b.writes(), [Field::LocalHostName]);
        let s = i.status(&b).await;
        assert!(!s.names_neutral && s.computer_name.is_none());
        assert_eq!(s.warnings.len(), 1);
    }

    #[tokio::test]
    async fn nothing_changes_when_the_state_cannot_be_saved() {
        let d = tempfile::tempdir().unwrap();
        let b = Fake::new(d.path());
        // The state directory is a file.
        let dir = d.path().join("state");
        std::fs::write(&dir, b"").unwrap();
        let i = Identity {
            file: dir.join(STATE_FILE),
            op: Default::default(),
            inner: Default::default(),
        };
        assert!(i.mask(&b, true, 1).await.is_err());
        assert!(b.writes().is_empty());
        assert_eq!(b.get(Field::ComputerName).as_deref(), Some(COMPUTER));
        assert!(!i.status(&b).await.active);
    }

    #[tokio::test]
    async fn corrupt_state_blocks_masking_until_cleared() {
        let d = tempfile::tempdir().unwrap();
        let b = Fake::new(d.path());
        let file = d.path().join(STATE_FILE);
        std::fs::write(&file, b"{\"entries\":3").unwrap();
        b.set(Field::Bonjour, Some("1"));
        b.touch_key_file();
        let i = Identity::new(d.path());
        // The record of the change is lost with the rest: the date of the file still tells.
        assert!(i.status(&b).await.restart_needed);
        let s = i.status(&b).await;
        assert!(s.active);
        assert_eq!(s.warnings, [warn_corrupt()]);
        assert_eq!(i.mask(&b, false, 1).await.unwrap_err(), err_corrupt());
        assert!(b.writes().is_empty() && file.exists());
        i.restore(&b).await;
        assert!(!file.exists());
        assert_eq!(
            i.status(&b).await.warnings,
            [WARN_CORRUPT_CLEARED.to_string(), warn_corrupt_bonjour()]
        );
        assert!(i.status(&b).await.record_lost);
        i.mask(&b, false, 2).await.unwrap();
        let s = i.status(&b).await;
        assert!(s.active && !s.record_lost);
    }

    #[tokio::test]
    async fn restart_needed_follows_the_boot() {
        let (d, b, i) = setup();
        b.set(Field::Bonjour, Some("0"));
        assert!(!i.status(&b).await.restart_needed);
        i.mask(&b, true, 1).await.unwrap();
        assert!(i.status(&b).await.restart_needed);
        // Daemon restart: same boot.
        let i = Identity::new(d.path());
        assert!(i.status(&b).await.restart_needed);
        // Boot unknown: not claimed to be in force.
        *b.boot.lock().unwrap() = None;
        assert!(i.status(&b).await.restart_needed);
        *b.boot.lock().unwrap() = Some("AAAA-1".into());
        b.reboot("AAAA-2");
        assert!(!i.status(&b).await.restart_needed);
        // Restored in the new boot: nothing left to restore, but a restart is needed.
        i.restore(&b).await;
        assert_eq!(b.get(Field::Bonjour).as_deref(), Some("0"));
        let i = Identity::new(d.path());
        let s = i.status(&b).await;
        assert!(!s.active && s.restart_needed);
        // Back to what mDNSResponder runs with, but the file is more recent than the start: no proof.
        i.mask(&b, true, 2).await.unwrap();
        assert!(i.status(&b).await.restart_needed);
        // A change undone in the same boot needs no restart when the key ends up off.
        b.reboot("AAAA-3");
        b.set(Field::Bonjour, None);
        i.mask(&b, true, 3).await.unwrap();
        i.restore(&b).await;
        assert!(!i.status(&b).await.restart_needed);
    }

    #[tokio::test]
    async fn stop_during_masking_still_needs_a_restart() {
        // The daemon stops right after the write: what is on disk is what was saved before it.
        struct Stops(Fake);
        #[async_trait]
        impl IdentityBackend for Stops {
            async fn read(&self, f: Field) -> Reading {
                self.0.read(f).await
            }
            async fn write(&self, f: Field, v: Option<&str>) -> Result<(), WriteError> {
                let r = self.0.write(f, v).await;
                if f == Field::Bonjour {
                    std::future::pending::<()>().await;
                }
                r
            }
            async fn links(&self) -> Links {
                self.0.links().await
            }
            async fn boot_id(&self) -> Option<String> {
                self.0.boot_id().await
            }
            async fn boot_time(&self) -> Option<i64> {
                self.0.boot_time().await
            }
            async fn key_file(&self) -> Option<KeyFile> {
                self.0.key_file().await
            }
            async fn share_key_file(&self) -> Result<(), WriteError> {
                self.0.share_key_file().await
            }
            async fn netbios(&self) -> Reading {
                self.0.netbios().await
            }
            fn read_back_delay(&self) -> Duration {
                Duration::ZERO
            }
        }
        let (d, b, i) = setup();
        let b = Stops(b);
        let stopped = tokio::time::timeout(Duration::from_millis(50), i.mask(&b, true, 1)).await;
        assert!(stopped.is_err());
        // The file date alone would say "in force": the saved record must be enough.
        b.0.key_file.lock().unwrap().as_mut().unwrap().changed = 1;
        let i = Identity::new(d.path());
        let s = i.status(&b).await;
        assert!(s.active && s.restart_needed);
        assert_eq!(s.bonjour_quiet, Some(true));

        // Same thing while restoring, in the next boot.
        b.0.reboot("AAAA-2");
        assert!(!i.status(&b).await.restart_needed);
        let stopped = tokio::time::timeout(Duration::from_millis(50), i.restore(&b)).await;
        assert!(stopped.is_err());
        let s = Identity::new(d.path()).status(&b).await;
        assert_eq!((s.bonjour_quiet, s.restart_needed), (Some(false), true));
    }

    #[tokio::test]
    async fn boot_unknown_while_masking_needs_a_restart() {
        let (d, b, i) = setup();
        *b.boot.lock().unwrap() = None;
        i.mask(&b, true, 1).await.unwrap();
        assert!(i.status(&b).await.restart_needed);
        *b.boot.lock().unwrap() = Some("AAAA-1".into());
        let i = Identity::new(d.path());
        assert!(i.status(&b).await.restart_needed);
        // Not for ever: after a restart, the date of the file is enough, in both directions.
        b.reboot("AAAA-2");
        assert!(!i.status(&b).await.restart_needed);
        *b.boot.lock().unwrap() = None;
        i.restore(&b).await;
        assert!(i.status(&b).await.restart_needed);
        b.reboot("AAAA-3");
        let s = i.status(&b).await;
        assert_eq!((s.bonjour_quiet, s.restart_needed), (Some(false), false));
    }

    #[tokio::test]
    async fn key_set_by_someone_else_is_in_force_only_if_older_than_the_start() {
        let (_d, b, i) = setup();
        b.set(Field::Bonjour, Some("1"));
        b.touch_key_file();
        assert!(i.status(&b).await.restart_needed);
        b.key_file.lock().unwrap().as_mut().unwrap().changed = 1000;
        assert!(i.status(&b).await.restart_needed, "same second: not proven");
        b.key_file.lock().unwrap().as_mut().unwrap().changed = 999;
        let s = i.status(&b).await;
        assert_eq!((s.bonjour_quiet, s.restart_needed), (Some(true), false));
        *b.boot_time.lock().unwrap() = None;
        assert!(i.status(&b).await.restart_needed);
        *b.boot_time.lock().unwrap() = Some(1000);
        *b.key_file.lock().unwrap() = None;
        let s = i.status(&b).await;
        assert_eq!((s.bonjour_quiet, s.restart_needed), (None, true));
    }

    #[tokio::test]
    async fn key_that_mdnsresponder_cannot_read_is_not_quiet() {
        let (_d, b, i) = setup();
        b.set(Field::Bonjour, Some("1"));
        *b.key_file.lock().unwrap() = Some(KeyFile {
            readable: false,
            changed: 1,
        });
        let s = i.status(&b).await;
        assert_eq!(s.bonjour_quiet, None);
        assert_eq!(s.warnings, [WARN_KEY_FILE]);
        // Masking repairs it, but mDNSResponder started without it.
        i.mask(&b, true, 1).await.unwrap();
        assert!(!b.writes().contains(&Field::Bonjour));
        let s = i.status(&b).await;
        assert_eq!((s.bonjour_quiet, s.restart_needed), (Some(true), true));
        assert!(s.warnings.is_empty());
    }

    #[tokio::test]
    async fn windows_name_counts() {
        let (_d, b, i) = setup();
        let set = |r: Reading| *b.netbios.lock().unwrap() = r;
        set(Reading::Value("ELODIE-PC".into()));
        // Not masked yet: the other names say it already.
        assert!(i.status(&b).await.warnings.is_empty());
        i.mask(&b, false, 1).await.unwrap();
        let s = i.status(&b).await;
        assert!(!s.names_neutral);
        assert_eq!(s.warnings, [WARN_NETBIOS]);
        assert!(!serde_json::to_string(&s).unwrap().contains("ELODIE"));
        set(Reading::Unreadable);
        let s = i.status(&b).await;
        assert!(!s.names_neutral);
        assert_eq!(s.warnings, [WARN_NETBIOS_UNREADABLE]);
        for r in [Reading::Absent, Reading::Value("MAC-2".into())] {
            set(r);
            let s = i.status(&b).await;
            assert!(s.names_neutral && s.warnings.is_empty());
        }
        for n in ["mac", "MAC", "Mac-12", "MAC (2)"] {
            assert!(is_neutral_netbios(n), "{n}");
        }
        for n in ["", "MA", "MACBOOK", "MAC-0142", "é"] {
            assert!(!is_neutral_netbios(n), "{n}");
        }
    }

    #[test]
    fn boot_times() {
        let out = "{ sec = 1766480000, usec = 123456 } Tue Dec 23 08:53:20 2026\n";
        assert_eq!(parse_boot_time(out), Some(1_766_480_000));
        for bad in [
            "",
            "1766480000",
            "{ sec = x, usec = 1 }",
            "{ sec = 0, usec = 0 }",
            "{ sec = 12",
        ] {
            assert_eq!(parse_boot_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn unreadable_wired_ports_are_not_no_cable() {
        let ports = parse_hardware_ports(PORTS);
        let link = |active| {
            Some(Link {
                ether: None,
                active,
            })
        };
        let off = link(Some(false));
        let on = link(Some(true));
        let s = summarize(&ports, &[off, off, on, on]);
        assert_eq!(
            s.wired.as_deref(),
            Some(&["USB 10/100/1000 LAN".to_string()][..])
        );
        assert_eq!(s.wifi, WifiAddressState::NotConnected);
        assert_eq!(summarize(&ports, &[off; 4]).wired, Some(vec![]));
        // The Wi-Fi or bridge ones do not matter here.
        assert_eq!(
            summarize(&ports, &[off, None, off, None]).wired,
            Some(vec![])
        );
        // A wired port unreadable, or without a `status:` line, is not "no cable"…
        for unknown in [None, link(None)] {
            let s = summarize(&ports, &[unknown, off, off, off]);
            assert_eq!((s.wired, s.wired_incomplete), (None, true));
            // …and does not hide the active ones.
            let s = summarize(&ports, &[unknown, off, on, off]);
            assert_eq!(s.wired.map(|w| w.len()), Some(1));
            assert!(s.wired_incomplete);
        }
        // Nor is a port that was left out.
        let dropped = Ports {
            incomplete: true,
            ..parse_hardware_ports(PORTS)
        };
        assert_eq!(summarize(&dropped, &[off; 4]).wired, None);
        assert_eq!(summarize(&Ports::default(), &[]).wired, None);
    }

    #[test]
    fn neutral_names() {
        for n in ["Mac", "Mac-2", "Mac (2)", "Mac 2", "Mac-10", "Mac (999)"] {
            assert!(is_neutral(n), "{n}");
        }
        for n in [
            "",
            "mac",
            "Mac ",
            " Mac",
            "Mac-",
            "Mac ()",
            "Mac (2",
            "Mac-mini",
            "Mac-0142",
            "Mac-1234",
            "Mac2",
            "Mac--2",
            "Mac (2) ",
            "MacBook",
            "Mac d’Élodie",
            "Mac-２",
        ] {
            assert!(!is_neutral(n), "{n}");
        }
    }

    fn output(status: i32, stdout: &str, stderr: &str) -> CmdOutput {
        CmdOutput {
            status: Some(status),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn tool_values() {
        let v = |s: &str| Reading::Value(s.into());
        assert_eq!(
            parse_value(&output(0, " Mac d’Élodie \n", "")),
            v(" Mac d’Élodie ")
        );
        assert_eq!(parse_value(&output(0, "a\n\n", "")), v("a\n"));
        assert_eq!(
            parse_value(&output(1, "", "HostName: not set\n")),
            Reading::Absent
        );
        assert_eq!(
            parse_value(&output(
                1,
                "",
                "2026-12-23 10:00:00.000 defaults[1:2] \nThe domain/default pair of (/Library/Preferences/com.apple.mDNSResponder.plist, NoMulticastAdvertisements) does not exist\n"
            )),
            Reading::Absent
        );
        for o in [
            output(1, "", ""),
            output(1, "Mac\n", "SCDynamicStoreCopyComputerName() failed"),
            output(0, "", ""),
            output(0, "caf\u{fffd}\n", ""),
        ] {
            assert_eq!(parse_value(&o), Reading::Unreadable);
        }
        assert_eq!(parse_flag(v("1")), v("1"));
        assert_eq!(parse_flag(v("YES")), Reading::Unreadable);
        assert_eq!(parse_flag(Reading::Absent), Reading::Absent);
        let kind = |t: &str| parse_flag_type(parse_value(&output(0, t, "")));
        assert_eq!(kind("Type is boolean\n"), Ok(()));
        // `defaults read` prints 1 for these as well.
        for t in ["string", "integer", "float", "dictionary"] {
            assert_eq!(kind(&format!("Type is {t}\n")), Err(Reading::Absent), "{t}");
        }
        for t in ["", "1\n", "Type is \n", "Type is something\n"] {
            assert_eq!(kind(t), Err(Reading::Unreadable), "{t:?}");
        }
        assert_eq!(parse_flag_type(Reading::Absent), Err(Reading::Absent));
        assert_eq!(
            parse_flag_type(Reading::Unreadable),
            Err(Reading::Unreadable)
        );
        assert_eq!(
            scutil_set_args("ComputerName", "-n"),
            ["--set", "ComputerName", "--", "-n"]
        );
        assert_eq!(
            scutil_set_args("HostName", "Mac"),
            ["--set", "HostName", "Mac"]
        );
    }

    const PORTS: &str = "\nHardware Port: Ethernet Adapter (en4)\nDevice: en4\nEthernet Address: 3e:5b:aa:00:00:01\n\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: bc:d0:74:00:00:01\n\nHardware Port: USB 10/100/1000 LAN\nDevice: en7\nEthernet Address: 00:e0:4c:00:00:01\n\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\nEthernet Address: 36:00:00:00:00:01\n\nVLAN Configurations\n===================\n";

    #[test]
    fn hardware_ports() {
        let p = parse_hardware_ports(PORTS);
        assert!(!p.incomplete);
        let p = p.list;
        let devs: Vec<&str> = p.iter().map(|(_, d)| d.as_str()).collect();
        assert_eq!(devs, ["en4", "en0", "en7", "bridge0"]);
        assert_eq!(p[2].0, "USB 10/100/1000 LAN");
        assert!(is_wifi(&p[1].0) && is_wired(&p[2].0, &p[2].1));
        assert!(!is_wired(&p[1].0, &p[1].1) && !is_wired(&p[3].0, &p[3].1));
        assert!(!is_wired("Anything", "bridge1"));

        assert_eq!(parse_hardware_ports(""), Ports::default());
        let nothing = Ports {
            list: vec![],
            incomplete: true,
        };
        for dev in [
            "",
            "-a",
            "en0 down",
            "en0;id",
            "../en0",
            "0en",
            "abcdefghijklmnop",
            "é0",
        ] {
            let out = format!("Hardware Port: X\nDevice: {dev}\n");
            assert_eq!(parse_hardware_ports(&out), nothing, "{dev}");
        }
        // A device without a port name, a name with terminal escapes, too many ports.
        for out in [
            "Device: en0\n",
            "Hardware Port: \nDevice: en0\n",
            "Hardware Port: \u{1b}\nDevice: en0\n",
            "Hardware Port: X\n",
        ] {
            assert_eq!(parse_hardware_ports(out), nothing, "{out:?}");
        }
        let p = parse_hardware_ports(&format!(
            "Hardware Port: \u{1b}[31mLAN{}\nDevice: en9\n",
            "x".repeat(500)
        ))
        .list;
        assert!(p[0].0.starts_with("[31mLAN") && p[0].0.len() == 64);
        let many = |n| parse_hardware_ports(&"Hardware Port: X\nDevice: en1\n".repeat(n));
        assert!(!many(MAX_PORTS).incomplete);
        assert!(many(500).incomplete && many(500).list.len() == MAX_PORTS);
    }

    #[test]
    fn wifi_address() {
        let out = |mac: &str, status: &str| {
            format!(
                "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\toptions=6460<TSO4,TSO6,CHANNEL_IO>\n\tether {mac}\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n\tnd6 options=201<PERFORMNUD,DAD>\n\tmedia: autoselect\n\tstatus: {status}\n"
            )
        };
        let state = |mac: &str, status: &str| {
            wifi_state(&parse_ifconfig("en0", &out(mac, status)).unwrap())
        };
        use WifiAddressState::*;
        assert_eq!(state("bc:d0:74:00:00:01", "active"), Hardware);
        assert_eq!(state("3e:5b:aa:00:00:01", "active"), Private);
        assert_eq!(state("a2:0:0:0:0:1", "active"), Private);
        assert_eq!(state("3e:5b:aa:00:00:01", "inactive"), NotConnected);
        for mac in [
            "02:00:00:00:00:00",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "",
            "3e:5b:aa",
            "3e:5b:aa:00:00:01:02",
            "+3:5b:aa:00:00:01",
        ] {
            assert_eq!(state(mac, "active"), Unknown, "{mac}");
        }
        assert_eq!(state("3e:5b:aa:00:00:01", "maybe"), Unknown);
        for other in [
            "",
            "garbage",
            "ifconfig: interface en0 does not exist\n",
            "en01: flags=1\n\tether 3e:5b:aa:00:00:01\n\tstatus: active\n",
        ] {
            assert_eq!(parse_ifconfig("en0", other), None);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn everything_unknown_outside_macos() {
        let d = tempfile::tempdir().unwrap();
        let i = Identity::new(d.path());
        assert_eq!(i.status(&SystemBackend).await, IdentityStatus::default());
        i.mask(&SystemBackend, true, 1).await.unwrap();
        i.restore(&SystemBackend).await;
        assert!(!i.status(&SystemBackend).await.active);
    }

    /// The real tools, on a CI machine only: changes the names of the Mac (as root), then puts them back.
    #[cfg(target_os = "macos")]
    #[ignore = "changes the names of this Mac: CI only, as root, with PB_REAL_IDENTITY_TEST=1"]
    #[tokio::test]
    async fn real_macos_names_roundtrip() {
        const ALL: [Field; 4] = [
            Field::ComputerName,
            Field::LocalHostName,
            Field::HostName,
            Field::Bonjour,
        ];
        async fn put(f: Field, v: Option<String>) {
            let b = SystemBackend;
            if b.read(f).await.is(&v) {
                return;
            }
            let written = b.write(f, v.as_deref()).await;
            let after = read_back(&b, f, |r| r.is(&v)).await;
            assert!(after.is(&v), "{f:?} not set ({written:?})");
        }
        async fn roundtrip() {
            let b = SystemBackend;
            let personal = [
                (Field::ComputerName, Some("Mac d’Élodie test".to_string())),
                (Field::LocalHostName, Some("Mac-d-Elodie-test".to_string())),
                (Field::HostName, Some("elodie-test.example".to_string())),
                (Field::Bonjour, None),
            ];
            for (f, v) in &personal {
                put(*f, v.clone()).await;
            }
            let d = tempfile::tempdir().unwrap();
            let i = Identity::new(d.path());
            i.mask(&b, true, 1).await.unwrap();
            let s = i.status(&b).await;
            // Outcome of the change; the status may add the state of this machine (Windows name, ports).
            assert!(i.lock().warnings.is_empty(), "{:?}", i.lock().warnings);
            for f in Field::NAMES {
                assert!(f.is_masked(&b.read(f).await), "{f:?} not neutral");
            }
            assert!(s.active && s.restart_needed);
            assert_eq!(s.bonjour_quiet, Some(true));
            assert!(!serde_json::to_string(&s).unwrap().contains("lodie"));
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(MDNS_PLIST).unwrap().permissions().mode();
            assert_eq!(mode & 0o044, 0o044, "readable by mDNSResponder");
            println!(
                "Wi-Fi: {:?}, wired ports: {:?}, warnings: {}",
                s.wifi,
                s.wired.as_ref().map(Vec::len),
                s.warnings.len()
            );
            println!(
                "Windows name after masking: {}",
                match b.netbios().await {
                    Reading::Value(v) if is_neutral_netbios(&v) => "neutral",
                    Reading::Value(_) => "NOT neutral",
                    Reading::Absent => "not set",
                    Reading::Unreadable => "unreadable",
                }
            );
            println!("Boot time readable: {}", b.boot_time().await.is_some());

            i.restore(&b).await;
            for (f, v) in &personal {
                assert!(b.read(*f).await.is(v), "{f:?} not put back exactly");
            }
            let s = i.status(&b).await;
            assert!(!s.active && !s.restart_needed && i.lock().warnings.is_empty());
        }

        assert_eq!(
            std::env::var("PB_REAL_IDENTITY_TEST").as_deref(),
            Ok("1"),
            "this test renames the Mac: set PB_REAL_IDENTITY_TEST=1, on a CI machine only"
        );
        // Same as the daemon.
        // SAFETY: umask has no preconditions; this test runs alone in its process.
        unsafe {
            libc::umask(0o077);
        }
        let mut original = Vec::new();
        for f in ALL {
            let r = SystemBackend.read(f).await;
            assert_ne!(r, Reading::Unreadable, "{f:?}");
            original.push((f, r.value()));
        }
        // In tasks of their own: a failed check neither skips the clean-up nor stops it half-way.
        let result = tokio::spawn(roundtrip()).await;
        let mut cleaned = true;
        for (f, v) in original {
            cleaned &= tokio::spawn(put(f, v)).await.is_ok();
        }
        assert!(result.is_ok() && cleaned, "see the panic above");
    }
}
