//! Travel mode ("Mode Voyage"): one-click hardening for public Wi-Fi, and one click back.
//!
//! Enabling records the current state of every setting it touches ([`Settings`]) in
//! `state/travel.json` (root-only, written before anything changes, so a crash or a reboot never loses it),
//! then sets: VPN mode `always` + kill switch (only when a VPN is configured, otherwise the kill switch would
//! cut the Mac off), DNS blocking, macOS application firewall on + stealth mode (+ block all incoming when
//! `travel.block_all_incoming`). Disabling puts back only what travel mode changed: a setting you modified
//! meanwhile keeps your value ([`plan_restore`]).
//!
//! High-risk mode ("Mode Haut risque", docs/HIGH-RISK.md) is a stricter level of the same mode, with the same
//! snapshot: it also refuses every incoming connection and turns on the strict device protections. Going from
//! travel to high risk keeps the values from before travel mode ([`plan_upgrade`]).
//!
//! AirDrop and Bluetooth are per-user / hardware settings: the app applies them as the user when it sees
//! `StatusInfo::travel_active` change (see `TravelStore.swift`).
//!
//! The state machine ([`Travel`]) only talks to a [`TravelBackend`]: the daemon's ([`DaemonBackend`]: config,
//! DNS supervisor, pb-vpn, `socketfilterfw`) or fakes in tests.

use crate::ctx::Ctx;
use crate::devices::ConnectedKeyboards;
use async_trait::async_trait;
use pb_core::config::{Config, DevicesConfig, TravelConfig, VpnBackend, VpnMode};
use pb_core::ipc::{ErrorCode, IpcError};
use pb_core::model::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Snapshot file in the state directory.
pub const STATE_FILE: &str = "travel.json";
/// `socketfilterfw` (application firewall control, root).
pub const SOCKETFILTERFW: &str = crate::posture::SOCKETFILTERFW;
const FW_TIMEOUT: Duration = Duration::from_secs(10);
/// A suggestion alert is raised at most once per network in this window.
pub const SUGGEST_DEDUPE_SECS: i64 = 86_400;

// ---------------------------------------------------------------------------------------------
// Settings & pure planning
// ---------------------------------------------------------------------------------------------

/// The settings travel mode touches. `None` = not known: firewall values that could not be read, or device
/// settings in a `travel.json` written before high-risk mode existed. An unknown value is never recorded as a
/// change and never written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Settings {
    pub vpn_mode: VpnMode,
    pub kill_switch: bool,
    pub dns: bool,
    pub firewall: Option<bool>,
    pub stealth: Option<bool>,
    pub block_all: Option<bool>,
    // `[devices]`, only changed by high-risk mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_new_hid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_new_volumes: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_volumes: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_new_hid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_other_usb: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_thunderbolt: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_network_interfaces: Option<bool>,
}

/// One setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    VpnMode,
    KillSwitch,
    Dns,
    Firewall,
    Stealth,
    BlockAll,
    BlockNewHid,
    BlockNewVolumes,
    ScanVolumes,
    AlertNewHid,
    AlertOtherUsb,
    AlertThunderbolt,
    AlertNetworkInterfaces,
}

/// Value of one setting (for generic comparisons).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Mode(VpnMode),
    Flag(Option<bool>),
}

impl Field {
    /// Device settings, only touched by high-risk mode.
    pub const DEVICES: [Field; 7] = [
        Field::BlockNewHid,
        Field::BlockNewVolumes,
        Field::ScanVolumes,
        Field::AlertNewHid,
        Field::AlertOtherUsb,
        Field::AlertThunderbolt,
        Field::AlertNetworkInterfaces,
    ];

    pub const ALL: [Field; 13] = [
        Field::VpnMode,
        Field::KillSwitch,
        Field::Dns,
        Field::Firewall,
        Field::Stealth,
        Field::BlockAll,
        Field::BlockNewHid,
        Field::BlockNewVolumes,
        Field::ScanVolumes,
        Field::AlertNewHid,
        Field::AlertOtherUsb,
        Field::AlertThunderbolt,
        Field::AlertNetworkInterfaces,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Field::VpnMode => "vpn_mode",
            Field::KillSwitch => "kill_switch",
            Field::Dns => "dns",
            Field::Firewall => "firewall",
            Field::Stealth => "stealth",
            Field::BlockAll => "block_all",
            Field::BlockNewHid => "block_new_hid",
            Field::BlockNewVolumes => "block_new_volumes",
            Field::ScanVolumes => "scan_volumes",
            Field::AlertNewHid => "alert_new_hid",
            Field::AlertOtherUsb => "alert_other_usb",
            Field::AlertThunderbolt => "alert_thunderbolt",
            Field::AlertNetworkInterfaces => "alert_network_interfaces",
        }
    }

    /// French label of the travel value.
    pub fn label(self) -> &'static str {
        match self {
            Field::VpnMode => "VPN toujours actif",
            Field::KillSwitch => "Coupe-circuit VPN",
            Field::Dns => "Blocage DNS (pubs, pistage, sites malveillants)",
            Field::Firewall => "Coupe-feu de macOS activé",
            Field::Stealth => "Mode furtif du coupe-feu",
            Field::BlockAll => "Toutes les connexions entrantes bloquées",
            Field::BlockNewHid => "Nouveaux claviers bloqués jusqu'à votre accord",
            Field::BlockNewVolumes => "Nouveaux volumes externes démontés jusqu'à votre accord",
            Field::ScanVolumes => "Analyse des volumes branchés",
            Field::AlertNewHid => "Alerte pour chaque nouveau clavier ou périphérique de saisie",
            Field::AlertOtherUsb => "Alerte pour chaque nouveau périphérique USB",
            Field::AlertThunderbolt => "Alerte pour chaque nouveau périphérique Thunderbolt",
            Field::AlertNetworkInterfaces => "Alerte pour chaque nouvelle interface réseau",
        }
    }
}

/// The `[devices]` option behind a field, if it is one.
fn device_flag(c: &mut DevicesConfig, f: Field) -> Option<&mut bool> {
    match f {
        Field::BlockNewHid => Some(&mut c.block_new_hid),
        Field::BlockNewVolumes => Some(&mut c.block_new_volumes),
        Field::ScanVolumes => Some(&mut c.scan_volumes),
        Field::AlertNewHid => Some(&mut c.alert_new_hid),
        Field::AlertOtherUsb => Some(&mut c.alert_other_usb),
        Field::AlertThunderbolt => Some(&mut c.alert_thunderbolt),
        Field::AlertNetworkInterfaces => Some(&mut c.alert_network_interfaces),
        Field::VpnMode
        | Field::KillSwitch
        | Field::Dns
        | Field::Firewall
        | Field::Stealth
        | Field::BlockAll => None,
    }
}

impl Settings {
    /// Settings held by the configuration; the firewall ones are unknown.
    pub fn from_config(cfg: &Config) -> Self {
        let d = &cfg.devices;
        Settings {
            vpn_mode: cfg.vpn.mode,
            kill_switch: cfg.vpn.kill_switch,
            dns: cfg.dns.enabled,
            firewall: None,
            stealth: None,
            block_all: None,
            block_new_hid: Some(d.block_new_hid),
            block_new_volumes: Some(d.block_new_volumes),
            scan_volumes: Some(d.scan_volumes),
            alert_new_hid: Some(d.alert_new_hid),
            alert_other_usb: Some(d.alert_other_usb),
            alert_thunderbolt: Some(d.alert_thunderbolt),
            alert_network_interfaces: Some(d.alert_network_interfaces),
        }
    }

    /// Turn an option on, unless its current value is unknown.
    fn turn_on(&mut self, f: Field) {
        let flag = match f {
            Field::Firewall => &mut self.firewall,
            Field::Stealth => &mut self.stealth,
            Field::BlockAll => &mut self.block_all,
            Field::BlockNewHid => &mut self.block_new_hid,
            Field::BlockNewVolumes => &mut self.block_new_volumes,
            Field::ScanVolumes => &mut self.scan_volumes,
            Field::AlertNewHid => &mut self.alert_new_hid,
            Field::AlertOtherUsb => &mut self.alert_other_usb,
            Field::AlertThunderbolt => &mut self.alert_thunderbolt,
            Field::AlertNetworkInterfaces => &mut self.alert_network_interfaces,
            Field::KillSwitch => return self.kill_switch = true,
            Field::Dns => return self.dns = true,
            Field::VpnMode => return self.vpn_mode = VpnMode::Always,
        };
        *flag = flag.map(|_| true);
    }

    pub fn get(&self, f: Field) -> Value {
        match f {
            Field::VpnMode => Value::Mode(self.vpn_mode),
            Field::KillSwitch => Value::Flag(Some(self.kill_switch)),
            Field::Dns => Value::Flag(Some(self.dns)),
            Field::Firewall => Value::Flag(self.firewall),
            Field::Stealth => Value::Flag(self.stealth),
            Field::BlockAll => Value::Flag(self.block_all),
            Field::BlockNewHid => Value::Flag(self.block_new_hid),
            Field::BlockNewVolumes => Value::Flag(self.block_new_volumes),
            Field::ScanVolumes => Value::Flag(self.scan_volumes),
            Field::AlertNewHid => Value::Flag(self.alert_new_hid),
            Field::AlertOtherUsb => Value::Flag(self.alert_other_usb),
            Field::AlertThunderbolt => Value::Flag(self.alert_thunderbolt),
            Field::AlertNetworkInterfaces => Value::Flag(self.alert_network_interfaces),
        }
    }

    /// Copy one setting from `other`.
    pub fn take(&mut self, f: Field, other: &Settings) {
        match f {
            Field::VpnMode => self.vpn_mode = other.vpn_mode,
            Field::KillSwitch => self.kill_switch = other.kill_switch,
            Field::Dns => self.dns = other.dns,
            Field::Firewall => self.firewall = other.firewall,
            Field::Stealth => self.stealth = other.stealth,
            Field::BlockAll => self.block_all = other.block_all,
            Field::BlockNewHid => self.block_new_hid = other.block_new_hid,
            Field::BlockNewVolumes => self.block_new_volumes = other.block_new_volumes,
            Field::ScanVolumes => self.scan_volumes = other.scan_volumes,
            Field::AlertNewHid => self.alert_new_hid = other.alert_new_hid,
            Field::AlertOtherUsb => self.alert_other_usb = other.alert_other_usb,
            Field::AlertThunderbolt => self.alert_thunderbolt = other.alert_thunderbolt,
            Field::AlertNetworkInterfaces => {
                self.alert_network_interfaces = other.alert_network_interfaces
            }
        }
    }

    /// Settings that must change to become `other`; what `other` does not know is not a difference.
    pub fn diff(&self, other: &Settings) -> Vec<Field> {
        Field::ALL
            .into_iter()
            .filter(|f| self.get(*f) != other.get(*f) && other.get(*f) != Value::Flag(None))
            .collect()
    }
}

/// What high-risk mode must know before cutting something the user relies on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HighRiskInputs {
    /// A VPN key (docs/VPN-KEY.md) is the VPN exit: it connects *to* this Mac.
    pub vpn_key_exit: bool,
    /// `None` = the device list could not be read.
    pub keyboards: Option<ConnectedKeyboards>,
    /// Unapproved external volumes mounted now: left alone, only named. `None` = could not be read.
    pub mounted_volumes: Option<Vec<String>>,
}

/// Inputs of [`plan_enable`] that do not come from the current settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnableOptions {
    /// A VPN is configured (profile imported, or a macOS VPN chosen for the external backend).
    pub vpn_usable: bool,
    /// `travel.block_all_incoming`.
    pub block_all: bool,
    /// Automatic enable (v2-new review #8): leave the kill switch and DNS blocking as they are; they are
    /// armed later ([`Travel::arm`]) — DNS once Internet answers (after a captive portal login), the kill
    /// switch once the VPN has connected — so a portal page never becomes unreachable.
    pub defer_blocking: bool,
    /// `Some` = high-risk mode.
    pub high_risk: Option<HighRiskInputs>,
    /// The Tor mode is on: it excludes the VPN and needs DNS blocking, neither is touched.
    pub tor: bool,
}

pub const WARN_NO_VPN: &str = "VPN non configuré : importez un profil (ou choisissez un VPN de macOS) pour chiffrer le trafic. Le coupe-circuit n'a pas été activé pour ne pas couper Internet.";
pub const WARN_TOR: &str = "VPN non activé : le mode Tor était actif et les deux s'excluent. Si vous arrêtez le mode Tor, désactivez puis réactivez ce mode pour activer le VPN.";
pub const WARN_FIREWALL_UNKNOWN: &str =
    "État du coupe-feu de macOS illisible : il n'a pas été modifié.";
pub const WARN_DEFERRED: &str = "Blocage DNS activé dès qu'Internet répond (après l'éventuel portail de connexion du Wi-Fi), coupe-circuit dès que le VPN est connecté.";
pub const WARN_BLOCK_ALL_UNKNOWN: &str = "Blocage de toutes les connexions entrantes non activé : son état est illisible dans le coupe-feu de macOS.";
pub const WARN_VPN_KEY: &str = "Les connexions entrantes restent permises : la clé VPN choisie comme sortie doit pouvoir joindre ce Mac. Le coupe-feu et le mode furtif restent actifs.";
pub const WARN_VPN_KEY_BLOCKED: &str = "Toutes les connexions entrantes étaient déjà bloquées et le restent : la clé VPN choisie comme sortie ne peut pas joindre ce Mac. Pour l'utiliser, désactivez ce mode (et « bloquer toutes les connexions entrantes »), puis réactivez-le.";
pub const WARN_KEYBOARDS_UNKNOWN: &str = "Blocage des nouveaux claviers non activé : la liste des claviers branchés est illisible, vous risqueriez de ne plus pouvoir taper votre mot de passe.";
pub const WARN_KEYBOARDS_UNKNOWN_ON: &str = "Blocage des nouveaux claviers déjà actif, il le reste, mais la liste des claviers branchés est illisible : vérifiez dans « Périphériques » que votre clavier est approuvé.";
pub const WARN_NO_KEYBOARD: &str = "Blocage des nouveaux claviers non activé : ce Mac n'a pas de clavier intégré et aucun clavier approuvé n'est connecté. Connectez votre clavier (allumez-le s'il est sans fil), approuvez-le dans « Périphériques », puis activez de nouveau le mode Haut risque.";
pub const WARN_NO_KEYBOARD_ON: &str = "Blocage des nouveaux claviers déjà actif, il le reste, mais aucun clavier approuvé n'est connecté : connectez le vôtre et approuvez-le dans « Périphériques ».";
/// The last attempt to block these keyboards failed (names follow).
const WARN_KEYBOARD_NOT_BLOCKED: &str =
    "Clavier non approuvé que Parabellum n'a pas pu bloquer, il reste utilisable :";
pub const WARN_VOLUMES_UNKNOWN: &str =
    "Liste des volumes branchés illisible : un volume non approuvé déjà monté reste accessible.";

/// Device names quoted in a warning at most: they come from the devices.
const MAX_NAMED: usize = 3;

fn quoted_names(names: &[String]) -> String {
    let mut s = names
        .iter()
        .take(MAX_NAMED)
        .map(|n| format!("« {n} »"))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > MAX_NAMED {
        s.push_str(&format!(" et {} autre(s)", names.len() - MAX_NAMED));
    }
    s
}

/// The strict part of high-risk mode. An option already on is never turned off here: enabling needs no
/// administrator approval, so it must not lower anything; the warning then says what it implies.
fn plan_high_risk(t: &mut Settings, warnings: &mut Vec<String>, inputs: &HighRiskInputs) {
    if t.firewall.is_some() {
        let already = t.block_all == Some(true);
        match (inputs.vpn_key_exit, already) {
            (true, true) => warnings.push(WARN_VPN_KEY_BLOCKED.to_string()),
            (true, false) => warnings.push(WARN_VPN_KEY.to_string()),
            (false, _) if t.block_all.is_none() => {
                warnings.push(WARN_BLOCK_ALL_UNKNOWN.to_string())
            }
            (false, _) => t.turn_on(Field::BlockAll),
        }
    }
    // The Mac must not end up without a keyboard that types: after a restart, the only one of a desktop Mac
    // would be blocked before the password is entered.
    let hid_on = t.block_new_hid == Some(true);
    let block_hid = match &inputs.keyboards {
        None => {
            let w = if hid_on {
                WARN_KEYBOARDS_UNKNOWN_ON
            } else {
                WARN_KEYBOARDS_UNKNOWN
            };
            warnings.push(w.to_string());
            false
        }
        Some(k) if k.unapproved.is_empty() => {
            if !k.built_in && !k.approved_names.is_empty() {
                warnings.push(format!(
                    "Ce Mac n'a pas de clavier intégré : pour taper, vous dépendez de {}, déjà approuvé. Vérifiez que c'est bien votre clavier (certaines souris se présentent aussi comme un clavier) : tant qu'il est connecté, les nouveaux claviers sont bloqués.",
                    quoted_names(&k.approved_names)
                ));
            }
            // "Nothing unapproved" may only mean that the user's keyboard is asleep.
            if !k.can_type() {
                let w = if hid_on {
                    WARN_NO_KEYBOARD_ON
                } else {
                    WARN_NO_KEYBOARD
                };
                warnings.push(w.to_string());
            }
            k.can_type()
        }
        Some(k) => {
            let names = quoted_names(&k.unapproved);
            warnings.push(if k.built_in {
                format!("Clavier non approuvé : {names}. Sans votre accord dans « Périphériques », il sera bloqué à sa prochaine connexion ou au redémarrage du Mac.")
            } else if hid_on {
                format!("Blocage des nouveaux claviers déjà actif, il le reste : {names} n'est pas approuvé et peut être bloqué à sa prochaine connexion si un autre clavier est connecté. Approuvez votre clavier dans « Périphériques ».")
            } else {
                format!("Blocage des nouveaux claviers non activé : ce Mac n'a pas de clavier intégré et {names} n'est pas approuvé, vous ne pourriez plus taper votre mot de passe après un redémarrage. Approuvez votre clavier dans « Périphériques », puis activez de nouveau le mode Haut risque.")
            });
            k.built_in
        }
    };
    for f in Field::DEVICES {
        if f != Field::BlockNewHid || block_hid {
            t.turn_on(f);
        }
    }
    match &inputs.mounted_volumes {
        None => warnings.push(WARN_VOLUMES_UNKNOWN.to_string()),
        Some(v) if v.is_empty() => {}
        Some(v) => warnings.push(format!(
            "Déjà monté et non approuvé, resté accessible : {}. Éjectez ce que vous ne connaissez pas.",
            quoted_names(v)
        )),
    }
}

/// Target settings of travel mode, with French warnings for what is left out.
pub fn plan_enable(current: &Settings, opts: &EnableOptions) -> (Settings, Vec<String>) {
    let mut t = *current;
    let mut warnings = Vec::new();
    let vpn = opts.vpn_usable && !opts.tor;
    if opts.tor {
        warnings.push(WARN_TOR.to_string());
    } else if vpn {
        t.vpn_mode = VpnMode::Always;
        t.kill_switch = !opts.defer_blocking || current.kill_switch;
    } else {
        warnings.push(WARN_NO_VPN.to_string());
    }
    t.dns = !opts.defer_blocking || current.dns;
    if opts.defer_blocking && (!t.dns || (vpn && !t.kill_switch)) {
        warnings.push(WARN_DEFERRED.to_string());
    }
    if current.firewall.is_some() {
        t.turn_on(Field::Firewall);
        t.turn_on(Field::Stealth);
        // High-risk mode decides by itself (it has an exception).
        if opts.block_all && opts.high_risk.is_none() {
            t.turn_on(Field::BlockAll);
        }
    } else {
        warnings.push(WARN_FIREWALL_UNKNOWN.to_string());
    }
    if let Some(inputs) = &opts.high_risk {
        plan_high_risk(&mut t, &mut warnings, inputs);
    }
    (t, warnings)
}

/// `before` / `applied` to record when enabling over a mode that is already on (`old_before`, `old_applied`),
/// so that disabling restores what the user had before the *first* one. A setting still as the mode left it
/// keeps its original value; one the mode had not changed, or that was changed by hand since, starts again from
/// its current value. An unreadable current value counts as unchanged, as in [`plan_restore`].
///
/// Saved before anything is applied, the result is right at any point if the daemon dies: a field is then
/// either already at `applied` (goes back to `before`) or still at its current value, which is either `before`
/// (nothing to do) or the previous `applied`, equal to `target` because a target never lowers what is on.
pub fn plan_upgrade(
    old_before: &Settings,
    old_applied: &Settings,
    current: &Settings,
    target: &Settings,
) -> (Settings, Settings) {
    let (mut before, mut applied) = (*current, *target);
    for f in old_before.diff(old_applied) {
        let c = current.get(f);
        if c == Value::Flag(None) {
            before.take(f, old_before);
            applied.take(f, old_applied);
        } else if c == old_applied.get(f) {
            before.take(f, old_before);
        }
    }
    (before, applied)
}

/// What disabling must set: for every setting travel mode changed, the value from before, unless it was
/// changed by hand since (then it is kept and listed). An unreadable current value counts as unchanged.
/// `tor`: the Tor mode is on, the VPN and DNS blocking stay as they are (listed too).
pub fn plan_restore(
    before: &Settings,
    applied: &Settings,
    current: &Settings,
    tor: bool,
) -> (Settings, Vec<Field>) {
    let mut target = *current;
    let mut kept = Vec::new();
    for f in Field::ALL {
        let (b, a, c) = (before.get(f), applied.get(f), current.get(f));
        let unknown = Value::Flag(None);
        if b == a || c == b || b == unknown || a == unknown {
            // Not changed by travel mode, already back to its previous value, or never known.
            continue;
        }
        let for_tor = tor && matches!(f, Field::VpnMode | Field::KillSwitch | Field::Dns);
        if !for_tor && (c == a || c == Value::Flag(None)) {
            target.take(f, before);
        } else {
            kept.push(f);
        }
    }
    (target, kept)
}

/// What the system shows, read by the status task while travel mode is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    /// The DNS blocking proxy answers.
    pub dns_running: bool,
    pub firewall: Option<bool>,
    pub stealth: Option<bool>,
    pub block_all: Option<bool>,
}

/// Settings travel mode changed that are no longer as it set them. Unknown values are not differences.
pub fn not_in_force(before: &Settings, applied: &Settings, now: &Settings) -> Vec<Field> {
    before
        .diff(applied)
        .into_iter()
        .filter(|f| now.get(*f) != applied.get(*f) && now.get(*f) != Value::Flag(None))
        .collect()
}

impl Settings {
    /// The setting is as high-risk mode wants it.
    fn is_strict(&self, f: Field) -> bool {
        matches!(
            self.get(f),
            Value::Mode(VpnMode::Always) | Value::Flag(Some(true))
        )
    }
}

/// What high-risk mode deliberately leaves out, each time with a warning. A setting that could not be read is
/// not one: once readable, it is expected to be on.
fn announced_exceptions(opts: &EnableOptions, target: &Settings) -> Vec<Field> {
    let Some(inputs) = &opts.high_risk else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if !opts.vpn_usable || opts.tor {
        v.extend([Field::VpnMode, Field::KillSwitch]);
    }
    if inputs.vpn_key_exit {
        v.push(Field::BlockAll);
    }
    if !target.is_strict(Field::BlockNewHid) {
        v.push(Field::BlockNewHid);
    }
    v
}

/// Difference between what a mode promises and what is in force.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gaps {
    /// Off, or changed.
    pub off: Vec<Field>,
    /// Cannot be read: neither on nor off is known.
    pub unknown: Vec<Field>,
}

/// Travel mode answers for what it changed; high-risk mode for its whole strict target, even what was already
/// on before, except what it announced it leaves out. `observed`: the system has been read since the last
/// change; until then, an unknown value means nothing.
pub fn gaps(snap: &Snapshot, now: &Settings, observed: bool) -> Gaps {
    let changed = not_in_force(&snap.before, &snap.applied, now);
    if !snap.high_risk {
        return Gaps {
            off: changed,
            unknown: Vec::new(),
        };
    }
    let mut g = Gaps::default();
    for f in Field::ALL {
        if snap.is_exception(f) {
            if changed.contains(&f) {
                g.off.push(f);
            }
        } else if now.get(f) == Value::Flag(None) {
            if observed {
                g.unknown.push(f);
            }
        } else if !now.is_strict(f) {
            g.off.push(f);
        }
    }
    g
}

/// What to do when the current network changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetAction {
    None,
    /// Raise an alert offering travel mode.
    Suggest,
    AutoEnable,
    /// Travel mode was enabled automatically and the Mac is back on a trusted network: tell the user,
    /// never lower protection by itself (a trusted network id is a gateway MAC, which an evil twin can
    /// copy) — disabling stays an explicit, administrator-approved action.
    OfferDisable,
}

/// Decision for a new current network (`trusted` = in `vpn.trusted_networks`).
pub fn network_action(
    cfg: &TravelConfig,
    active: bool,
    automatic: bool,
    trusted: Option<bool>,
) -> NetAction {
    match trusted {
        None => NetAction::None,
        Some(false) if active => NetAction::None,
        Some(false) if cfg.auto_enable => NetAction::AutoEnable,
        Some(false) if cfg.suggest_on_untrusted => NetAction::Suggest,
        Some(false) => NetAction::None,
        Some(true) if active && automatic => NetAction::OfferDisable,
        Some(true) => NetAction::None,
    }
}

// ---------------------------------------------------------------------------------------------
// State machine
// ---------------------------------------------------------------------------------------------

/// Saved while travel mode is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub since: i64,
    #[serde(default)]
    pub automatic: bool,
    /// The stricter level is on.
    #[serde(default)]
    pub high_risk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    pub before: Settings,
    /// What travel mode actually set (updated once applied).
    pub applied: Settings,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Deferred by an automatic enable, armed by [`Travel::arm`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_dns: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending_kill_switch: bool,
    /// Ids of the settings that high-risk mode left out on purpose (see [`announced_exceptions`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exceptions: Option<Vec<String>>,
}

impl Snapshot {
    /// High-risk mode said it does not (yet) turn this one on.
    fn is_exception(&self, f: Field) -> bool {
        match f {
            Field::Dns if self.pending_dns => return true,
            Field::KillSwitch if self.pending_kill_switch => return true,
            _ => {}
        }
        match &self.exceptions {
            Some(ids) => ids.iter().any(|id| id == f.id()),
            // Written before exceptions were recorded.
            None => !self.applied.is_strict(f),
        }
    }
}

/// A network as seen in the VPN status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenNetwork {
    pub id: String,
    pub name: String,
    pub trusted: bool,
}

/// Side effects of travel mode.
#[async_trait]
pub trait TravelBackend: Send + Sync {
    /// Current settings (configuration + firewall).
    async fn read(&self) -> Settings;
    /// A VPN is configured.
    async fn vpn_usable(&self) -> bool;
    /// What high-risk mode must know (read when enabling it).
    async fn high_risk_inputs(&self) -> HighRiskInputs;
    /// The Tor mode is on.
    async fn tor_active(&self) -> bool {
        false
    }
    /// Change the settings that differ between `current` and `target`; returns warnings (French).
    async fn apply(&self, current: &Settings, target: &Settings) -> Vec<String>;
    /// Bring the tunnel up (after enabling).
    async fn connect_vpn(&self);
}

/// Travel mode state, owned by [`Ctx`].
pub struct Travel {
    file: PathBuf,
    /// Serializes enable / disable.
    op: tokio::sync::Mutex<()>,
    snapshot: Mutex<Option<Snapshot>>,
    network: Mutex<Option<SeenNetwork>>,
    message: Mutex<Option<String>>,
    observation: Mutex<Observation>,
    /// Unapproved keyboards that could not be blocked: id, name.
    unblocked_keyboards: Mutex<BTreeMap<String, String>>,
    /// State at the last status push.
    pushed: Mutex<TravelStatus>,
}

/// Last [`Observed`] and when the firewall was read. `generation` changes with every enable / arm /
/// disable: a reading started before one of them says nothing about the settings after it.
#[derive(Default)]
struct Observation {
    generation: u64,
    last: Option<(Observed, std::time::Instant)>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Travel {
    /// Load `state_dir/travel.json` (a snapshot left by a previous run means travel mode is still on).
    pub fn new(state_dir: &Path) -> Self {
        let file = state_dir.join(STATE_FILE);
        let snapshot = match pb_vpn::fsutil::read_json::<Snapshot>(&file) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "travel snapshot unreadable, travel mode considered off");
                None
            }
        };
        Self {
            file,
            op: tokio::sync::Mutex::new(()),
            snapshot: Mutex::new(snapshot),
            network: Mutex::new(None),
            message: Mutex::new(None),
            observation: Mutex::default(),
            unblocked_keyboards: Mutex::default(),
            pushed: Mutex::default(),
        }
    }

    fn forget_observation(&self) {
        let mut o = lock(&self.observation);
        o.generation += 1;
        o.last = None;
    }

    /// Record a reading started at `generation`; dropped when the settings changed since.
    fn note_observed(&self, generation: u64, seen: Observed, at: std::time::Instant) {
        let mut o = lock(&self.observation);
        if o.generation == generation {
            o.last = Some((seen, at));
        }
    }

    /// Outcome of the last attempt to block a keyboard: `failed` = its name, `None` = blocked, approved or gone.
    /// Returns whether that is news.
    pub fn note_keyboard_block(&self, id: &str, failed: Option<String>) -> bool {
        let mut m = lock(&self.unblocked_keyboards);
        match failed {
            Some(name) => m.insert(id.to_string(), name.clone()) != Some(name),
            None => m.remove(id).is_some(),
        }
    }

    /// [`Travel::status`] corrected with the settings in force now (`observed`: see [`gaps`]): what is no longer
    /// applied, or cannot be checked, leaves `changes` and becomes a warning. The snapshot (what disabling
    /// restores) is not touched.
    pub fn status_now(&self, now: &Settings, observed: bool) -> TravelStatus {
        let mut st = self.status();
        // Being changed right now: `now` is neither the old state nor the new one.
        if self.op.try_lock().is_err() {
            return st;
        }
        let Some(g) = lock(&self.snapshot)
            .as_ref()
            .map(|s| gaps(s, now, observed))
        else {
            return st;
        };
        for (fields, what) in [(g.off, "Plus en vigueur"), (g.unknown, "Non vérifiable")] {
            for f in fields {
                st.changes.retain(|c| c.id != f.id());
                st.warnings.push(format!("{what} : {}", f.label()));
            }
        }
        st
    }

    /// The stricter level is on.
    pub fn is_high_risk(&self) -> bool {
        lock(&self.snapshot).as_ref().is_some_and(|s| s.high_risk)
    }

    pub fn is_active(&self) -> bool {
        lock(&self.snapshot).is_some()
    }

    pub fn is_automatic(&self) -> bool {
        lock(&self.snapshot).as_ref().is_some_and(|s| s.automatic)
    }

    pub fn status(&self) -> TravelStatus {
        let untrusted_network = lock(&self.network).as_ref().is_some_and(|n| !n.trusted);
        let message = lock(&self.message).clone();
        let unblocked: Vec<String> = lock(&self.unblocked_keyboards).values().cloned().collect();
        match lock(&self.snapshot).as_ref() {
            Some(s) => TravelStatus {
                active: true,
                high_risk: s.high_risk,
                since: Some(s.since),
                automatic: s.automatic,
                network: s.network.clone(),
                changes: s
                    .before
                    .diff(&s.applied)
                    .into_iter()
                    .map(|f| TravelItem {
                        id: f.id().into(),
                        label: f.label().into(),
                    })
                    .collect(),
                warnings: {
                    let mut w = s.warnings.clone();
                    if s.high_risk && !unblocked.is_empty() {
                        w.push(format!(
                            "{WARN_KEYBOARD_NOT_BLOCKED} {}. Débranchez-le s'il n'est pas à vous.",
                            quoted_names(&unblocked)
                        ));
                    }
                    w
                },
                message,
                untrusted_network,
            },
            None => TravelStatus {
                message,
                untrusted_network,
                ..Default::default()
            },
        }
    }

    /// Record the current network; true when it changed (id or trust).
    pub fn note_network(&self, n: Option<SeenNetwork>) -> bool {
        let mut g = lock(&self.network);
        if *g == n {
            return false;
        }
        *g = n;
        true
    }

    pub fn current_network(&self) -> Option<SeenNetwork> {
        lock(&self.network).clone()
    }

    fn save(&self, s: Option<&Snapshot>) -> std::io::Result<()> {
        match s {
            Some(s) => pb_vpn::fsutil::write_json(&self.file, s),
            None => pb_vpn::fsutil::remove(&self.file),
        }
    }

    /// Enable travel mode with the default options.
    pub async fn enable(
        &self,
        b: &dyn TravelBackend,
        automatic: bool,
        network: Option<SeenNetwork>,
        now: i64,
    ) -> Result<TravelStatus, String> {
        self.enable_opts(b, false, automatic, network, now).await
    }

    /// Enable travel mode (no-op when already on, in particular at the high-risk level: never lowered here).
    pub async fn enable_opts(
        &self,
        b: &dyn TravelBackend,
        block_all: bool,
        automatic: bool,
        network: Option<SeenNetwork>,
        now: i64,
    ) -> Result<TravelStatus, String> {
        let _op = self.op.lock().await;
        if self.is_active() {
            return Ok(self.status());
        }
        let opts = EnableOptions {
            vpn_usable: b.vpn_usable().await,
            block_all,
            defer_blocking: automatic,
            tor: b.tor_active().await,
            high_risk: None,
        };
        self.enable_with(b, opts, automatic, network, now).await
    }

    /// Enable high-risk mode, always by hand: from nothing, over travel mode (upgraded in place), or again
    /// (repairs what is no longer in force, takes into account a keyboard approved since). The boolean says
    /// whether the level has just changed.
    pub async fn enable_high_risk(
        &self,
        b: &dyn TravelBackend,
        network: Option<SeenNetwork>,
        now: i64,
    ) -> Result<(TravelStatus, bool), String> {
        let _op = self.op.lock().await;
        let was_on = self.is_high_risk();
        let tor = b.tor_active().await;
        let mut inputs = b.high_risk_inputs().await;
        // The keys are paused by the Tor mode: nothing to leave open for one.
        inputs.vpn_key_exit &= !tor;
        let opts = EnableOptions {
            vpn_usable: b.vpn_usable().await,
            tor,
            high_risk: Some(inputs),
            ..Default::default()
        };
        let status = self.enable_with(b, opts, false, network, now).await?;
        Ok((status, !was_on))
    }

    /// Plan, save, apply, record. `op` is held by the caller.
    async fn enable_with(
        &self,
        b: &dyn TravelBackend,
        opts: EnableOptions,
        automatic: bool,
        network: Option<SeenNetwork>,
        now: i64,
    ) -> Result<TravelStatus, String> {
        let current = b.read().await;
        let (target, mut warnings) = plan_enable(&current, &opts);
        let mut snap = Snapshot {
            since: now,
            automatic,
            high_risk: opts.high_risk.is_some(),
            network_id: network.as_ref().map(|n| n.id.clone()),
            network: network.map(|n| n.name),
            before: current,
            applied: target,
            warnings: warnings.clone(),
            pending_dns: opts.defer_blocking && !target.dns,
            pending_kill_switch: opts.defer_blocking
                && opts.vpn_usable
                && !opts.tor
                && !target.kill_switch,
            exceptions: opts.high_risk.is_some().then(|| {
                announced_exceptions(&opts, &target)
                    .into_iter()
                    .map(|f| f.id().to_string())
                    .collect()
            }),
        };
        let previous = lock(&self.snapshot).clone();
        if let Some(old) = previous {
            (snap.before, snap.applied) =
                plan_upgrade(&old.before, &old.applied, &current, &target);
            // Still the same episode for the user.
            snap.since = old.since;
            if old.network_id.is_some() {
                (snap.network_id, snap.network) = (old.network_id, old.network);
            }
            // Armed now, but still pending until it is known to have worked: `arm` tries again.
            snap.pending_dns |= old.pending_dns;
            snap.pending_kill_switch |= old.pending_kill_switch && opts.vpn_usable && !opts.tor;
        }
        // Saved first: whatever happens next, disabling knows what to put back.
        self.save(Some(&snap))
            .map_err(|e| format!("enregistrement de l'état du mode Voyage impossible : {e}"))?;
        *lock(&self.snapshot) = Some(snap.clone());
        warnings.extend(b.apply(&current, &target).await);
        // Record what really changed (a failed step must not be "restored" later). A value that cannot be
        // read back is not a failure: it stays recorded, to be restored.
        let achieved = b.read().await;
        for f in target.diff(&achieved) {
            if current.get(f) != target.get(f) {
                snap.applied.take(f, &achieved);
            }
        }
        snap.pending_dns &= !achieved.dns;
        snap.pending_kill_switch &= !achieved.kill_switch;
        if snap.pending_dns || snap.pending_kill_switch {
            let deferred = WARN_DEFERRED.to_string();
            if !warnings.contains(&deferred) {
                warnings.push(deferred);
            }
        }
        snap.warnings = warnings;
        if let Err(e) = self.save(Some(&snap)) {
            tracing::warn!(error = %e, "travel snapshot not updated");
        }
        *lock(&self.snapshot) = Some(snap.clone());
        *lock(&self.message) = None;
        self.forget_observation();
        if snap.applied.vpn_mode == VpnMode::Always && opts.vpn_usable && !opts.tor {
            b.connect_vpn().await;
        }
        tracing::info!(automatic, high_risk = snap.high_risk, changes = ?snap.before.diff(&snap.applied), "travel mode enabled");
        Ok(self.status())
    }

    /// Something deferred by an automatic enable is still to be armed.
    pub fn arm_pending(&self) -> bool {
        lock(&self.snapshot)
            .as_ref()
            .is_some_and(|s| s.pending_dns || s.pending_kill_switch)
    }

    /// Arm what an automatic enable deferred: DNS blocking once Internet answers (`internet_ok`, or the
    /// VPN connected), the kill switch once the VPN connected. Returns whether something is still pending.
    pub async fn arm(
        &self,
        b: &dyn TravelBackend,
        vpn_connected: bool,
        internet_ok: bool,
    ) -> Result<bool, String> {
        let _op = self.op.lock().await;
        let Some(mut snap) = lock(&self.snapshot).clone() else {
            return Ok(false);
        };
        let current = b.read().await;
        let mut target = current;
        let arm_dns = snap.pending_dns && (internet_ok || vpn_connected);
        let arm_ks = snap.pending_kill_switch && vpn_connected;
        if arm_dns {
            target.dns = true;
        }
        if arm_ks {
            target.kill_switch = true;
        }
        if !arm_dns && !arm_ks {
            return Ok(snap.pending_dns || snap.pending_kill_switch);
        }
        let warnings = b.apply(&current, &target).await;
        let achieved = b.read().await;
        // Only what really took effect is recorded (and restored later); a failure stays pending.
        if arm_dns && achieved.dns {
            snap.applied.dns = true;
            snap.pending_dns = false;
        }
        if arm_ks && achieved.kill_switch {
            snap.applied.kill_switch = true;
            snap.pending_kill_switch = false;
        }
        if !snap.pending_dns && !snap.pending_kill_switch {
            snap.warnings.retain(|w| w != WARN_DEFERRED);
        }
        snap.warnings.extend(warnings);
        snap.warnings.dedup();
        if let Err(e) = self.save(Some(&snap)) {
            tracing::warn!(error = %e, "travel snapshot not updated");
        }
        *lock(&self.snapshot) = Some(snap.clone());
        self.forget_observation();
        tracing::info!(arm_dns, arm_ks, "travel mode: deferred protection armed");
        Ok(snap.pending_dns || snap.pending_kill_switch)
    }

    /// Disable: put back what travel mode changed (no-op when off).
    pub async fn disable(&self, b: &dyn TravelBackend) -> Result<TravelStatus, String> {
        let _op = self.op.lock().await;
        let Some(snap) = lock(&self.snapshot).clone() else {
            return Ok(self.status());
        };
        let current = b.read().await;
        let tor = b.tor_active().await;
        let (target, kept) = plan_restore(&snap.before, &snap.applied, &current, tor);
        let mut warnings = b.apply(&current, &target).await;
        let after = b.read().await;
        for f in current.diff(&target) {
            if after.get(f) != target.get(f) {
                warnings.push(format!("« {} » n'a pas pu être rétabli", f.label()));
            }
        }
        self.save(None)
            .map_err(|e| format!("suppression de l'état du mode Voyage impossible : {e}"))?;
        *lock(&self.snapshot) = None;
        self.forget_observation();
        let mut parts = Vec::new();
        if !kept.is_empty() {
            let names: Vec<&str> = kept.iter().map(|f| f.label()).collect();
            parts.push(format!(
                "{}, conservés tels quels : {}.",
                if tor {
                    "Modifiés entre-temps ou nécessaires au mode Tor"
                } else {
                    "Modifiés entre-temps"
                },
                names.join(", ")
            ));
        }
        if !warnings.is_empty() {
            parts.push(warnings.join(" ; "));
        }
        *lock(&self.message) = (!parts.is_empty()).then(|| parts.join(" "));
        tracing::info!(kept = ?kept, "travel mode disabled");
        Ok(self.status())
    }
}

// ---------------------------------------------------------------------------------------------
// Firewall (`socketfilterfw`)
// ---------------------------------------------------------------------------------------------

/// `--getstealthmode` / `--getblockall` output → on/off. Seen: `Firewall stealth mode is on`,
/// `Stealth mode enabled`, `Firewall has block all state set to disabled.`, `Block all DISABLED!`.
/// Errors (`… cannot be modified …`) → `None`.
pub fn parse_fw_flag(out: &str) -> Option<bool> {
    let l = out.to_ascii_lowercase();
    if l.contains("cannot") || l.contains("error") || l.contains("usage") {
        return None;
    }
    let words: Vec<&str> = l
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if words.iter().any(|w| matches!(*w, "disabled" | "off")) {
        Some(false)
    } else if words.iter().any(|w| matches!(*w, "enabled" | "on")) {
        Some(true)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FwSetting {
    Global,
    Stealth,
    BlockAll,
}

impl FwSetting {
    fn get_arg(self) -> &'static str {
        match self {
            FwSetting::Global => "--getglobalstate",
            FwSetting::Stealth => "--getstealthmode",
            FwSetting::BlockAll => "--getblockall",
        }
    }
    fn set_arg(self) -> &'static str {
        match self {
            FwSetting::Global => "--setglobalstate",
            FwSetting::Stealth => "--setstealthmode",
            FwSetting::BlockAll => "--setblockall",
        }
    }
    fn parse(self, out: &str) -> Option<bool> {
        match self {
            FwSetting::Global => crate::posture::parse_firewall(out),
            _ => parse_fw_flag(out),
        }
    }
}

async fn fw_get(s: FwSetting) -> Option<bool> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    match crate::system::run_command(SOCKETFILTERFW, &[s.get_arg()], FW_TIMEOUT).await {
        Ok(o) => s.parse(&o.stdout),
        Err(e) => {
            tracing::debug!(error = %e, "socketfilterfw read failed");
            None
        }
    }
}

async fn fw_set(s: FwSetting, on: bool) -> Result<(), String> {
    if !cfg!(target_os = "macos") {
        return Err("coupe-feu de macOS indisponible".into());
    }
    let v = if on { "on" } else { "off" };
    let o = crate::system::run_command(SOCKETFILTERFW, &[s.set_arg(), v], FW_TIMEOUT).await?;
    match fw_get(s).await {
        Some(x) if x == on => Ok(()),
        _ => Err(format!(
            "socketfilterfw {} {v} sans effet : {}",
            s.set_arg(),
            o.stdout.trim().chars().take(200).collect::<String>()
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// Daemon backend
// ---------------------------------------------------------------------------------------------

/// Read-modify-save of the configuration fields travel mode owns, under `ctx.config_write` so a
/// concurrent settings save never loses (or overwrites) these changes.
/// Travel applies DNS itself, hence the variant without side effects.
async fn update_config(ctx: &Arc<Ctx>, f: impl FnOnce(&mut Config)) -> Result<Config, String> {
    crate::router::update_config_saved_only(ctx, f)
        .await
        .map_err(|e| e.message)
}

/// The VPN exit is this key, and it can still connect: one that expired or was used up stays chosen.
fn is_live_exit(k: &VpnKeyInfo, now: i64) -> bool {
    k.in_use && (k.connected || (k.used_at.is_none() && k.expires_at > now))
}

/// Production backend.
pub struct DaemonBackend {
    ctx: Weak<Ctx>,
}

impl DaemonBackend {
    pub fn new(ctx: &Arc<Ctx>) -> Self {
        Self {
            ctx: Arc::downgrade(ctx),
        }
    }
}

#[async_trait]
impl TravelBackend for DaemonBackend {
    async fn read(&self) -> Settings {
        let Some(ctx) = self.ctx.upgrade() else {
            return Settings::default();
        };
        let cfg = ctx.config();
        let (firewall, stealth, block_all) = tokio::join!(
            fw_get(FwSetting::Global),
            fw_get(FwSetting::Stealth),
            fw_get(FwSetting::BlockAll)
        );
        Settings {
            firewall,
            stealth,
            block_all,
            ..Settings::from_config(&cfg)
        }
    }

    async fn vpn_usable(&self) -> bool {
        let Some(ctx) = self.ctx.upgrade() else {
            return false;
        };
        let cfg = ctx.config();
        match cfg.vpn.backend {
            VpnBackend::External => cfg.vpn.external_service.is_some(),
            VpnBackend::SingBox => match crate::vpn::service(&ctx) {
                Ok(v) => v.status().await.profile.is_some(),
                Err(_) => false,
            },
        }
    }

    async fn high_risk_inputs(&self) -> HighRiskInputs {
        let Some(ctx) = self.ctx.upgrade() else {
            return HighRiskInputs::default();
        };
        let vpn_key_exit = ctx.config().vpn.backend == VpnBackend::SingBox
            && match crate::vpn::service(&ctx) {
                Ok(v) => {
                    let now = pb_core::now_ts();
                    let keys = v.key_status().await.keys;
                    keys.iter().any(|k| is_live_exit(k, now))
                }
                Err(_) => false,
            };
        HighRiskInputs {
            vpn_key_exit,
            keyboards: crate::devices::connected_keyboards(&ctx).await,
            mounted_volumes: crate::devices::unapproved_volumes(&ctx).await,
        }
    }

    async fn tor_active(&self) -> bool {
        let ctx = self.ctx.upgrade();
        ctx.is_some_and(|ctx| crate::tor::excludes_vpn(&ctx))
    }

    async fn apply(&self, current: &Settings, target: &Settings) -> Vec<String> {
        let Some(ctx) = self.ctx.upgrade() else {
            return vec!["arrêt en cours".into()];
        };
        let mut warnings = Vec::new();
        let mut dns = current.dns;
        // The Tor mode may have been turned on since the plan was made: not while DNS and VPN change.
        let exclusion = ctx.tor.exclusion.lock().await;
        let mut target = *target;
        if crate::tor::excludes_vpn(&ctx)
            && (target.dns, target.vpn_mode, target.kill_switch)
                != (current.dns, current.vpn_mode, current.kill_switch)
        {
            target.dns = current.dns;
            target.vpn_mode = current.vpn_mode;
            target.kill_switch = current.kill_switch;
            warnings.push("Mode Tor actif : VPN et blocage DNS non modifiés".into());
        }
        if target.dns != current.dns {
            let mut cfg = (*ctx.config()).clone();
            cfg.dns.enabled = target.dns;
            let r = if target.dns {
                ctx.backends.dns.enable(&cfg).await.map(|_| ())
            } else {
                ctx.backends.dns.disable().await.map(|_| ())
            };
            match r {
                Ok(()) => dns = target.dns,
                Err(e) => warnings.push(format!("Blocage DNS non modifié : {e}")),
            }
        }
        // Only the fields that differ: the others may be edited by the user right now.
        let devices: Vec<(Field, bool)> = current
            .diff(&target)
            .into_iter()
            .filter_map(|f| match target.get(f) {
                Value::Flag(Some(on)) if Field::DEVICES.contains(&f) => Some((f, on)),
                _ => None,
            })
            .collect();
        let mode = (target.vpn_mode != current.vpn_mode).then_some(target.vpn_mode);
        let kill_switch = (target.kill_switch != current.kill_switch).then_some(target.kill_switch);
        let dns = (dns != current.dns).then_some(dns);
        if mode.is_some() || kill_switch.is_some() || dns.is_some() || !devices.is_empty() {
            if let Err(e) = update_config(&ctx, |c| {
                if let Some(m) = mode {
                    c.vpn.mode = m;
                }
                if let Some(ks) = kill_switch {
                    c.vpn.kill_switch = ks;
                }
                if let Some(on) = dns {
                    c.dns.enabled = on;
                }
                for (f, on) in devices {
                    if let Some(flag) = device_flag(&mut c.devices, f) {
                        *flag = on;
                    }
                }
            })
            .await
            {
                warnings.push(format!("Configuration non enregistrée : {e}"));
            }
        }
        drop(exclusion);
        // Firewall: switched on first / off last, so the Mac is never more exposed than before.
        let order = if target.firewall == Some(true) {
            [FwSetting::Global, FwSetting::Stealth, FwSetting::BlockAll]
        } else {
            [FwSetting::BlockAll, FwSetting::Stealth, FwSetting::Global]
        };
        for s in order {
            let (cur, want) = match s {
                FwSetting::Global => (current.firewall, target.firewall),
                FwSetting::Stealth => (current.stealth, target.stealth),
                FwSetting::BlockAll => (current.block_all, target.block_all),
            };
            if let Some(on) = want {
                if cur != want {
                    if let Err(e) = fw_set(s, on).await {
                        tracing::warn!(error = %e, "firewall setting not applied");
                        warnings.push(format!("Coupe-feu : {e}"));
                    }
                }
            }
        }
        ctx.status_dirty.notify_one();
        warnings
    }

    async fn connect_vpn(&self) {
        let Some(ctx) = self.ctx.upgrade() else {
            return;
        };
        // In the background: the tunnel may take up to 25 s; its progress is pushed as `vpn` events.
        tokio::spawn(async move {
            if let Err(e) = crate::vpn::connect(&ctx).await {
                tracing::warn!(error = %e.message, "travel mode: VPN connection failed");
            }
        });
    }
}

fn internal(e: String) -> IpcError {
    IpcError::new(ErrorCode::Internal, e)
}

/// `travel_status`.
pub fn status(ctx: &Ctx) -> TravelStatus {
    let cfg = ctx.config();
    let seen = lock(&ctx.travel.observation).last.map(|(o, _)| o);
    // Stealth and "block all" do nothing while the firewall itself is off.
    let fw_off = seen.is_some_and(|o| o.firewall == Some(false));
    let fw = |v: Option<bool>| if fw_off { Some(false) } else { v };
    let now = Settings {
        dns: cfg.dns.enabled && ctx.dns_paused().is_none() && seen.is_none_or(|o| o.dns_running),
        firewall: seen.and_then(|o| o.firewall),
        stealth: fw(seen.and_then(|o| o.stealth)),
        block_all: fw(seen.and_then(|o| o.block_all)),
        ..Settings::from_config(&cfg)
    };
    ctx.travel.status_now(&now, seen.is_some())
}

/// The state to show changed since the last call, for example a protection found off. `StatusInfo` does not hold
/// it: the app reads it again when a status is pushed.
pub fn has_news(ctx: &Ctx) -> bool {
    let now = status(ctx);
    let mut last = lock(&ctx.travel.pushed);
    let news = *last != now;
    *last = now;
    news
}

/// The firewall is read again at most this often while travel mode is on.
const FW_OBSERVE_EVERY: Duration = Duration::from_secs(60);

/// Called by the status task: remember what [`status`] cannot read by itself (nothing when off).
pub async fn observe(ctx: &Ctx, dns_running: bool) {
    if !ctx.travel.is_active() {
        return;
    }
    let (generation, last) = {
        let o = lock(&ctx.travel.observation);
        (o.generation, o.last)
    };
    let (seen, at) = match last {
        Some((o, at)) if at.elapsed() < FW_OBSERVE_EVERY => (Observed { dns_running, ..o }, at),
        _ => {
            let (firewall, stealth, block_all) = tokio::join!(
                fw_get(FwSetting::Global),
                fw_get(FwSetting::Stealth),
                fw_get(FwSetting::BlockAll)
            );
            let seen = Observed {
                dns_running,
                firewall,
                stealth,
                block_all,
            };
            (seen, std::time::Instant::now())
        }
    };
    ctx.travel.note_observed(generation, seen, at);
}

/// `travel_enable` (and the alert action).
pub async fn enable(ctx: &Arc<Ctx>, automatic: bool) -> Result<TravelStatus, IpcError> {
    let b = DaemonBackend::new(ctx);
    let block_all = ctx.config().travel.block_all_incoming;
    let net = ctx.travel.current_network();
    let r = ctx
        .travel
        .enable_opts(&b, block_all, automatic, net, pb_core::now_ts())
        .await
        .map_err(internal);
    ctx.status_dirty.notify_one();
    r.map(|_| status(ctx))
}

/// `high_risk_enable`.
pub async fn enable_high_risk(ctx: &Arc<Ctx>) -> Result<TravelStatus, IpcError> {
    let b = DaemonBackend::new(ctx);
    let net = ctx.travel.current_network();
    let r = ctx
        .travel
        .enable_high_risk(&b, net, pb_core::now_ts())
        .await
        .map_err(internal);
    ctx.status_dirty.notify_one();
    let (_, raised) = r?;
    if raised {
        // The app needs no password for it: the user must know if another program asked.
        let a = crate::actions::alert(
            AlertKind::Network,
            Severity::Medium,
            "Mode Haut risque activé",
            "Les connexions entrantes et les nouveaux appareils USB sont restreints. Si ce n'est pas vous qui \
             l'avez activé, ou pour revenir à vos réglages d'avant, désactivez-le depuis Parabellum (écran VPN) \
             ou avec « parabellum high-risk off » (mot de passe administrateur demandé).",
        );
        crate::actions::raise_alert(ctx, a, None).await;
    }
    Ok(status(ctx))
}

/// `travel_disable`.
pub async fn disable(ctx: &Arc<Ctx>) -> Result<TravelStatus, IpcError> {
    let b = DaemonBackend::new(ctx);
    let r = ctx.travel.disable(&b).await.map_err(internal);
    ctx.status_dirty.notify_one();
    r.map(|_| status(ctx))
}

/// Called on every VPN status push: on a network change, suggest / enable / restore travel mode.
pub fn on_vpn_status(ctx: &Arc<Ctx>, status: &VpnStatus) {
    // Automatic travel mode: the VPN carrying traffic proves Internet works (portal passed): arm the
    // kill switch and DNS blocking it deferred.
    if status.state == VpnState::Connected && ctx.travel.arm_pending() {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let b = DaemonBackend::new(&ctx);
            if let Err(e) = ctx.travel.arm(&b, true, true).await {
                tracing::warn!(error = %e, "travel mode: arming failed");
            }
            ctx.status_dirty.notify_one();
        });
    }
    let seen = status.network.as_ref().map(|n| SeenNetwork {
        id: n.id.clone(),
        name: n.name.clone(),
        trusted: n.trusted,
    });
    if !ctx.travel.note_network(seen.clone()) {
        return;
    }
    ctx.status_dirty.notify_one();
    let action = network_action(
        &ctx.config().travel,
        ctx.travel.is_active(),
        ctx.travel.is_automatic(),
        seen.as_ref().map(|n| n.trusted),
    );
    let Some(net) = seen else { return };
    let ctx = ctx.clone();
    match action {
        NetAction::None => {}
        NetAction::Suggest => {
            tokio::spawn(async move { suggest(&ctx, &net).await });
        }
        NetAction::AutoEnable => {
            tokio::spawn(async move {
                match enable(&ctx, true).await {
                    Ok(_) => {
                        let text = if crate::tor::excludes_vpn(&ctx) {
                            format!(
                                "Le réseau « {} » n'est pas approuvé : le coupe-feu furtif est actif. Le VPN reste \
                                 coupé, car le mode Tor est activé. Désactivez le mode Voyage depuis Parabellum à \
                                 votre retour.",
                                net.name
                            )
                        } else {
                            format!(
                                "Le réseau « {} » n'est pas approuvé : VPN et coupe-feu furtif sont actifs ; le blocage \
                                 DNS suit dès qu'Internet répond (après l'éventuel portail de connexion du Wi-Fi) et le \
                                 coupe-circuit dès que le VPN est connecté. Désactivez le mode Voyage depuis Parabellum \
                                 à votre retour.",
                                net.name
                            )
                        };
                        let a = crate::actions::alert(
                            AlertKind::Network,
                            Severity::Low,
                            "Mode Voyage activé automatiquement",
                            text,
                        );
                        crate::actions::raise_alert(
                            &ctx,
                            a,
                            Some(format!("travel-auto:{}", net.id)),
                        )
                        .await;
                        arm_when_online(ctx).await;
                    }
                    Err(e) => tracing::warn!(error = %e.message, "automatic travel mode failed"),
                }
            });
        }
        NetAction::OfferDisable => {
            tokio::spawn(async move { offer_disable(&ctx, &net).await });
        }
    }
}

/// Captive-portal probe interval / attempts while DNS blocking waits for Internet (30 min).
const ARM_PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(20);
const ARM_PROBE_ATTEMPTS: u32 = 90;

/// After an automatic enable: arm DNS blocking once Apple's captive probe answers (the VPN status push
/// arms everything when the tunnel connects).
async fn arm_when_online(ctx: Arc<Ctx>) {
    use crate::lan::probe::{LanSystem, RealLanSystem};
    let sys = RealLanSystem::default();
    for _ in 0..ARM_PROBE_ATTEMPTS {
        if !ctx.travel.arm_pending() || !ctx.travel.is_active() {
            return;
        }
        if !sys.captive().await {
            let b = DaemonBackend::new(&ctx);
            match ctx.travel.arm(&b, false, true).await {
                Ok(_) => ctx.status_dirty.notify_one(),
                Err(e) => tracing::warn!(error = %e, "travel mode: arming DNS failed"),
            }
            return;
        }
        tokio::time::sleep(ARM_PROBE_EVERY).await;
    }
}

/// Back on a trusted network after an automatic enable: inform, never disable by itself.
async fn offer_disable(ctx: &Arc<Ctx>, net: &SeenNetwork) {
    let mut a = crate::actions::alert(
        AlertKind::Network,
        Severity::Low,
        format!("Réseau approuvé « {} » : mode Voyage toujours actif", net.name),
        "Le mode Voyage, activé automatiquement, reste actif : un réseau piégé peut imiter le vôtre (même nom, \
         même routeur). Si vous êtes bien sur votre réseau, désactivez-le depuis Parabellum (Mode Voyage).",
    );
    a.network_id = Some(net.id.clone());
    a.actions = vec![AlertAction::Acknowledge];
    crate::actions::raise_alert(ctx, a, Some(format!("travel-home:{}", net.id))).await;
}

/// Alert offering travel mode on an untrusted network (once per network per day).
async fn suggest(ctx: &Arc<Ctx>, net: &SeenNetwork) {
    let key = format!("travel-suggest:{}", net.id);
    let since = pb_core::now_ts() - SUGGEST_DEDUPE_SECS;
    let k2 = key.clone();
    let recent = ctx
        .store
        .run(move |s| {
            s.find_recent_alert_by(
                AlertKind::Network,
                crate::store::AlertKey::Title(&k2),
                since,
            )
        })
        .await
        .ok()
        .flatten();
    if recent.is_some() {
        return;
    }
    let mut a = crate::actions::alert(
        AlertKind::Network,
        Severity::Medium,
        format!("Réseau non approuvé : « {} »", net.name),
        "Sur un Wi-Fi public (gare, hôtel, café), activez le mode Voyage : VPN permanent avec coupe-circuit, \
         blocage DNS et coupe-feu furtif. Un clic le désactive et rétablit vos réglages.",
    );
    a.network_id = Some(net.id.clone());
    a.actions = vec![
        AlertAction::EnableTravelMode,
        AlertAction::TrustNetwork,
        AlertAction::Acknowledge,
    ];
    crate::actions::raise_alert(ctx, a, Some(key)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    fn home() -> Settings {
        Settings {
            vpn_mode: VpnMode::Off,
            kill_switch: false,
            dns: false,
            firewall: Some(false),
            stealth: Some(false),
            block_all: Some(false),
            ..Settings::from_config(&Config::default())
        }
    }

    /// Fake system: settings in memory, optional failures, call counters.
    struct Fake {
        s: Mutex<Settings>,
        vpn: bool,
        inputs: HighRiskInputs,
        fail_dns: bool,
        tor: AtomicBool,
        connects: AtomicU32,
    }

    impl Fake {
        fn new(s: Settings, vpn: bool) -> Self {
            Self {
                s: Mutex::new(s),
                vpn,
                inputs: HighRiskInputs {
                    vpn_key_exit: false,
                    keyboards: keyboards(true, &[]),
                    mounted_volumes: Some(vec![]),
                },
                fail_dns: false,
                tor: AtomicBool::new(false),
                connects: AtomicU32::new(0),
            }
        }
        fn get(&self) -> Settings {
            *lock(&self.s)
        }
        fn set(&self, f: impl FnOnce(&mut Settings)) {
            f(&mut lock(&self.s));
        }
    }

    #[async_trait]
    impl TravelBackend for Fake {
        async fn read(&self) -> Settings {
            self.get()
        }
        async fn vpn_usable(&self) -> bool {
            self.vpn
        }
        async fn high_risk_inputs(&self) -> HighRiskInputs {
            self.inputs.clone()
        }
        async fn tor_active(&self) -> bool {
            self.tor.load(Ordering::SeqCst)
        }
        async fn apply(&self, current: &Settings, target: &Settings) -> Vec<String> {
            let mut w = vec![];
            let mut s = lock(&self.s);
            for f in current.diff(target) {
                if f == Field::Dns && self.fail_dns {
                    w.push("dns indisponible".into());
                    continue;
                }
                s.take(f, target);
            }
            w
        }
        async fn connect_vpn(&self) {
            self.connects.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn net() -> Option<SeenNetwork> {
        Some(SeenNetwork {
            id: "gw:00:11:22:33:44:55".into(),
            name: "Gare-WiFi".into(),
            trusted: false,
        })
    }

    #[test]
    fn plan_enable_with_and_without_vpn() {
        let (t, w) = plan_enable(
            &home(),
            &EnableOptions {
                vpn_usable: true,
                block_all: false,
                ..Default::default()
            },
        );
        assert_eq!(t.vpn_mode, VpnMode::Always);
        assert!(t.kill_switch && t.dns);
        assert_eq!(
            (t.firewall, t.stealth, t.block_all),
            (Some(true), Some(true), Some(false))
        );
        assert!(w.is_empty());
        let (t, w) = plan_enable(
            &home(),
            &EnableOptions {
                vpn_usable: false,
                block_all: true,
                ..Default::default()
            },
        );
        assert_eq!(t.vpn_mode, VpnMode::Off);
        assert!(!t.kill_switch && t.dns);
        assert_eq!(t.block_all, Some(true));
        assert_eq!(w, vec![WARN_NO_VPN.to_string()]);
        // Unreadable firewall: left alone.
        let mut cur = home();
        cur.firewall = None;
        let (t, w) = plan_enable(&cur, &EnableOptions::default());
        assert_eq!((t.firewall, t.stealth), (None, Some(false)));
        assert!(w.contains(&WARN_FIREWALL_UNKNOWN.to_string()));
    }

    #[test]
    fn plan_restore_keeps_manual_changes() {
        let before = home();
        let (applied, _) = plan_enable(
            &before,
            &EnableOptions {
                vpn_usable: true,
                block_all: false,
                ..Default::default()
            },
        );
        // Nothing touched since: everything goes back.
        let (t, kept) = plan_restore(&before, &applied, &applied, false);
        assert_eq!(t, before);
        assert!(kept.is_empty());
        // The user switched the VPN mode to "untrusted networks" and DNS off meanwhile.
        let mut cur = applied;
        cur.vpn_mode = VpnMode::UntrustedNetworks;
        cur.dns = false;
        let (t, kept) = plan_restore(&before, &applied, &cur, false);
        assert_eq!(kept, vec![Field::VpnMode]);
        assert_eq!(t.vpn_mode, VpnMode::UntrustedNetworks);
        assert!(!t.kill_switch && !t.dns);
        assert_eq!(t.firewall, Some(false));
        // Settings travel mode did not change are never touched.
        let mut b2 = home();
        b2.dns = true;
        let (a2, _) = plan_enable(&b2, &EnableOptions::default());
        let mut cur = a2;
        cur.dns = false;
        let (t, kept) = plan_restore(&b2, &a2, &cur, false);
        assert!(!t.dns && kept.is_empty());
        // Unreadable now: restored.
        let mut cur = applied;
        cur.stealth = None;
        let (t, _) = plan_restore(&before, &applied, &cur, false);
        assert_eq!(t.stealth, Some(false));
    }

    #[test]
    fn tor_mode_keeps_dns_and_excludes_the_vpn() {
        let opts = |automatic| EnableOptions {
            vpn_usable: true,
            defer_blocking: automatic,
            tor: true,
            ..Default::default()
        };
        let mut with_tor = home();
        with_tor.dns = true;
        for automatic in [false, true] {
            let (t, w) = plan_enable(&with_tor, &opts(automatic));
            assert_eq!(
                (t.vpn_mode, t.kill_switch, t.dns),
                (VpnMode::Off, false, true)
            );
            assert_eq!((t.firewall, t.stealth), (Some(true), Some(true)));
            assert_eq!(w, vec![WARN_TOR.to_string()]);
        }
        // Travel mode had turned DNS blocking on, the Tor mode came afterwards.
        let before = home();
        let mut applied = before;
        applied.dns = true;
        applied.firewall = Some(true);
        let (t, kept) = plan_restore(&before, &applied, &applied, true);
        assert_eq!((t.dns, t.firewall), (true, Some(false)));
        assert_eq!(kept, vec![Field::Dns]);
        // Never back to a VPN mode either.
        let mut before = home();
        before.vpn_mode = VpnMode::Always;
        let (t, kept) = plan_restore(&before, &home(), &home(), true);
        assert_eq!(t.vpn_mode, VpnMode::Off);
        assert_eq!(kept, vec![Field::VpnMode]);
    }

    #[test]
    fn network_decisions() {
        let mut c = TravelConfig::default();
        assert_eq!(network_action(&c, false, false, None), NetAction::None);
        assert_eq!(
            network_action(&c, false, false, Some(false)),
            NetAction::Suggest
        );
        assert_eq!(
            network_action(&c, true, false, Some(false)),
            NetAction::None
        );
        assert_eq!(network_action(&c, true, false, Some(true)), NetAction::None);
        assert_eq!(
            network_action(&c, true, true, Some(true)),
            NetAction::OfferDisable
        );
        c.auto_enable = true;
        assert_eq!(
            network_action(&c, false, false, Some(false)),
            NetAction::AutoEnable
        );
        c.auto_enable = false;
        c.suggest_on_untrusted = false;
        assert_eq!(
            network_action(&c, false, false, Some(false)),
            NetAction::None
        );
    }

    #[tokio::test]
    async fn enable_then_disable_restores_exactly() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        assert!(!t.is_active());
        t.note_network(net());
        let st = t.enable(&fake, false, net(), 100).await.unwrap();
        assert!(st.active && st.untrusted_network);
        assert_eq!(st.network.as_deref(), Some("Gare-WiFi"));
        assert_eq!(st.changes.len(), 5);
        assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
        assert_eq!(fake.get().vpn_mode, VpnMode::Always);
        assert!(d.path().join(STATE_FILE).is_file());
        // Idempotent.
        let again = t.enable(&fake, false, net(), 200).await.unwrap();
        assert_eq!(again.since, Some(100));
        assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
        // The user turns stealth mode off by hand: it stays off, the rest goes back.
        fake.set(|s| s.stealth = Some(false));
        fake.set(|s| s.kill_switch = false);
        let st = t.disable(&fake).await.unwrap();
        assert!(!st.active);
        assert_eq!(fake.get(), home());
        assert!(st.message.is_none(), "{:?}", st.message);
        assert!(!d.path().join(STATE_FILE).exists());
        // Disabling twice is harmless.
        assert!(!t.disable(&fake).await.unwrap().active);
    }

    #[tokio::test]
    async fn manual_change_is_kept_and_reported() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        t.enable(&fake, false, None, 1).await.unwrap();
        fake.set(|s| s.vpn_mode = VpnMode::UntrustedNetworks);
        let st = t.disable(&fake).await.unwrap();
        assert_eq!(fake.get().vpn_mode, VpnMode::UntrustedNetworks);
        assert!(!fake.get().kill_switch && !fake.get().dns);
        let msg = st.message.unwrap();
        assert!(msg.contains("VPN toujours actif"), "{msg}");
    }

    #[tokio::test]
    async fn failed_step_is_not_restored_and_snapshot_survives_restart() {
        let d = tempfile::tempdir().unwrap();
        let mut b = home();
        b.vpn_mode = VpnMode::UntrustedNetworks;
        let mut fake = Fake::new(b, false);
        fake.fail_dns = true;
        {
            let t = Travel::new(d.path());
            let st = t.enable(&fake, true, net(), 5).await.unwrap();
            assert!(st.automatic);
            // No VPN configured: VPN mode / kill switch untouched, no connection attempt.
            assert_eq!(fake.get().vpn_mode, VpnMode::UntrustedNetworks);
            assert_eq!(fake.connects.load(Ordering::SeqCst), 0);
            assert!(!st.changes.iter().any(|c| c.id == "dns"));
            // Automatic: DNS deferred until Internet answers; then the failure is reported.
            assert!(st.warnings.contains(&WARN_DEFERRED.to_string()));
            assert!(t.arm(&fake, false, true).await.unwrap(), "still pending");
            assert!(t
                .status()
                .warnings
                .iter()
                .any(|w| w.contains("dns indisponible")));
            assert!(st.warnings.contains(&WARN_NO_VPN.to_string()));
        }
        // "Reboot": the snapshot is reloaded, travel mode is still on.
        let t = Travel::new(d.path());
        assert!(t.is_active() && t.is_automatic());
        fake.fail_dns = false;
        // DNS turned on by hand meanwhile: travel mode did not change it, so it stays on.
        fake.set(|s| s.dns = true);
        t.disable(&fake).await.unwrap();
        let after = fake.get();
        assert!(after.dns);
        assert_eq!(after.firewall, Some(false));
        assert_eq!(after.vpn_mode, VpnMode::UntrustedNetworks);
    }

    /// v2-new review #8: an automatic enable (maybe behind a captive portal) arms DNS blocking only once
    /// Internet answers and the kill switch only once the VPN connected; everything is restored after.
    #[tokio::test]
    async fn automatic_enable_defers_blocking_until_online() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        let st = t.enable(&fake, true, net(), 10).await.unwrap();
        assert!(st.automatic && t.arm_pending());
        let s = fake.get();
        assert_eq!(s.vpn_mode, VpnMode::Always);
        assert!(
            !s.kill_switch && !s.dns,
            "nothing blocking before the portal login"
        );
        assert_eq!(s.stealth, Some(true));
        assert!(st.warnings.contains(&WARN_DEFERRED.to_string()));
        // Still behind the portal: nothing armed.
        assert!(t.arm(&fake, false, false).await.unwrap());
        assert!(!fake.get().dns);
        // Captive probe passes: DNS armed, kill switch waits for the VPN.
        assert!(t.arm(&fake, false, true).await.unwrap());
        assert!(fake.get().dns && !fake.get().kill_switch);
        // VPN connected: kill switch armed, nothing pending, persisted.
        assert!(!t.arm(&fake, true, true).await.unwrap());
        assert!(fake.get().kill_switch && !t.arm_pending());
        assert!(!t.status().warnings.contains(&WARN_DEFERRED.to_string()));
        assert!(!Travel::new(d.path()).arm_pending());
        assert_eq!(t.status().changes.len(), 5);
        t.disable(&fake).await.unwrap();
        assert_eq!(fake.get(), home());
        // A manual enable arms everything at once.
        t.enable(&fake, false, net(), 20).await.unwrap();
        assert!(fake.get().kill_switch && fake.get().dns && !t.arm_pending());
    }

    #[tokio::test]
    async fn status_drops_what_is_no_longer_in_force() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        t.enable(&fake, false, net(), 1).await.unwrap();
        assert_eq!(t.status_now(&fake.get(), true), t.status());
        let saved = std::fs::read(d.path().join(STATE_FILE)).unwrap();
        // DNS switched off, firewall unreadable, "block all" (never changed by travel mode) different.
        let mut now = fake.get();
        now.dns = false;
        now.firewall = None;
        now.block_all = Some(true);
        let st = t.status_now(&now, true);
        assert!(st.active);
        assert!(!st.changes.iter().any(|c| c.id == "dns"));
        assert_eq!(st.changes.len(), 4);
        assert_eq!(st.warnings.len(), 1, "{:?}", st.warnings);
        assert!(st.warnings[0].contains(Field::Dns.label()));
        // Display only.
        assert_eq!(std::fs::read(d.path().join(STATE_FILE)).unwrap(), saved);
        // Half-way through a change: the snapshot as it is.
        let _op = t.op.lock().await;
        assert_eq!(t.status_now(&now, true), t.status());
    }

    #[tokio::test]
    async fn high_risk_answers_for_its_whole_target() {
        let warnings = |st: &TravelStatus, what: &str| {
            st.warnings.iter().filter(|w| w.starts_with(what)).count()
        };
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        // Already strict before: nothing is "changed", all is expected.
        let mut start = home();
        start.scan_volumes = Some(true);
        start.firewall = Some(true);
        let fake = Fake::new(start, true);
        t.enable_high_risk(&fake, None, 1).await.unwrap();
        assert!(t.is_high_risk());
        assert_eq!(t.status_now(&fake.get(), true), t.status());
        let mut now = fake.get();
        now.scan_volumes = Some(false);
        now.firewall = Some(false);
        let st = t.status_now(&now, true);
        assert_eq!(warnings(&st, "Plus en vigueur : "), 2, "{:?}", st.warnings);
        // Unreadable: said and not ticked, but not before the first reading.
        let mut now = fake.get();
        (now.firewall, now.stealth, now.block_all) = (None, None, None);
        assert_eq!(t.status_now(&now, false), t.status());
        let st = t.status_now(&now, true);
        assert_eq!(warnings(&st, "Non vérifiable : "), 3, "{:?}", st.warnings);
        assert!(!st.changes.iter().any(|c| c.id == "block_all"));

        // Announced exceptions are not repeated; the rest still is.
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut fake = Fake::new(home(), false);
        fake.inputs.vpn_key_exit = true;
        fake.inputs.keyboards = keyboards(false, &[]);
        t.enable_high_risk(&fake, None, 1).await.unwrap();
        let t = Travel::new(d.path());
        assert_eq!(t.status_now(&fake.get(), true), t.status());
        fake.set(|s| s.block_new_volumes = Some(false));
        let st = t.status_now(&fake.get(), true);
        assert_eq!(warnings(&st, "Plus en vigueur : "), 1);
        // Unreadable when enabling, off once readable: not an exception.
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut blind = home();
        (blind.firewall, blind.stealth, blind.block_all) = (None, None, None);
        let fake = Fake::new(blind, true);
        t.enable_high_risk(&fake, None, 1).await.unwrap();
        fake.set(|s| s.firewall = Some(false));
        let st = t.status_now(&fake.get(), true);
        assert_eq!(warnings(&st, "Plus en vigueur : "), 1);
        assert_eq!(warnings(&st, "Non vérifiable : "), 2);
    }

    #[tokio::test]
    async fn keyboard_that_could_not_be_blocked_is_said() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        assert!(t.note_keyboard_block("hid:1", Some("Clé".into())));
        assert!(!t.note_keyboard_block("hid:1", Some("Clé".into())));
        t.enable(&fake, false, None, 1).await.unwrap();
        assert!(t.status().warnings.is_empty(), "travel mode blocks none");
        t.enable_high_risk(&fake, None, 2).await.unwrap();
        let w = t.status().warnings;
        assert!(w.len() == 1 && w[0].contains("« Clé »") && w[0].contains("utilisable"));
        assert!(t.note_keyboard_block("hid:1", None));
        assert!(t.status().warnings.is_empty());
    }

    #[tokio::test]
    async fn observation_older_than_a_change_is_dropped() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let seen = Observed {
            dns_running: false,
            firewall: Some(false),
            stealth: None,
            block_all: None,
        };
        let started = lock(&t.observation).generation;
        t.enable(&Fake::new(home(), true), false, None, 1)
            .await
            .unwrap();
        t.note_observed(started, seen, std::time::Instant::now());
        assert!(lock(&t.observation).last.is_none());
        let current = lock(&t.observation).generation;
        t.note_observed(current, seen, std::time::Instant::now());
        assert_eq!(lock(&t.observation).last.unwrap().0, seen);
    }

    /// The strict options once high-risk mode is on, everything else as `plan_enable` sets it.
    fn assert_strict(s: &Settings) {
        assert_eq!(s.vpn_mode, VpnMode::Always);
        assert!(s.kill_switch && s.dns);
        for f in [Field::Firewall, Field::Stealth, Field::BlockAll] {
            assert_eq!(s.get(f), Value::Flag(Some(true)), "{f:?}");
        }
        for f in Field::DEVICES {
            assert_eq!(s.get(f), Value::Flag(Some(true)), "{f:?}");
        }
    }

    fn keyboards(built_in: bool, unapproved: &[&str]) -> Option<ConnectedKeyboards> {
        Some(ConnectedKeyboards {
            built_in,
            approved: false,
            approved_names: vec![],
            unapproved: unapproved.iter().map(|n| n.to_string()).collect(),
        })
    }

    #[tokio::test]
    async fn high_risk_then_disable_restores_exactly() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut start = home();
        start.alert_other_usb = Some(false);
        let fake = Fake::new(start, true);
        let (st, raised) = t.enable_high_risk(&fake, net(), 7).await.unwrap();
        assert!(raised);
        assert!(st.active && st.high_risk && !st.automatic);
        assert_eq!(st.network.as_deref(), Some("Gare-WiFi"));
        assert!(st.warnings.is_empty(), "{:?}", st.warnings);
        assert_strict(&fake.get());
        assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
        // What was already on is not listed as a change.
        assert!(st.changes.iter().any(|c| c.id == "alert_other_usb"));
        assert!(!st.changes.iter().any(|c| c.id == "scan_volumes"));
        // Travel mode never lowers it, by hand or automatically.
        for automatic in [false, true] {
            let same = t.enable(&fake, automatic, None, 8).await.unwrap();
            assert!(same.high_risk && !same.automatic);
        }
        assert_strict(&fake.get());
        assert_eq!(fake.connects.load(Ordering::SeqCst), 1);
        // Still on after a restart; disabling puts everything back.
        let t = Travel::new(d.path());
        assert!(t.status().high_risk);
        let st = t.disable(&fake).await.unwrap();
        assert!(!st.active && !st.high_risk && st.message.is_none());
        assert_eq!(fake.get(), start);
    }

    #[tokio::test]
    async fn high_risk_upgrade_keeps_the_original_settings() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let fake = Fake::new(home(), true);
        // Automatic travel mode, DNS and kill switch still deferred.
        t.enable(&fake, true, net(), 100).await.unwrap();
        assert!(t.arm_pending());
        assert_eq!(
            fake.get().block_new_volumes,
            Some(false),
            "travel mode never touches it"
        );
        let (st, raised) = t.enable_high_risk(&fake, None, 200).await.unwrap();
        assert!(raised);
        assert!(st.high_risk && !st.automatic && !t.arm_pending());
        assert_eq!(st.since, Some(100));
        assert_eq!(st.network.as_deref(), Some("Gare-WiFi"));
        assert!(!st.warnings.contains(&WARN_DEFERRED.to_string()));
        assert_strict(&fake.get());
        // Again: nothing lost either, and a drift is repaired.
        fake.set(|s| s.block_all = Some(false));
        let (_, raised) = t.enable_high_risk(&fake, None, 300).await.unwrap();
        assert!(!raised, "re-applied, not raised");
        assert_strict(&fake.get());
        t.disable(&fake).await.unwrap();
        assert_eq!(fake.get(), home());
    }

    #[tokio::test]
    async fn no_kill_switch_promised_with_the_tor_mode() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut b = Fake::new(home(), true);
        t.enable(&b, true, None, 1).await.unwrap();
        assert!(t.arm_pending());
        // VPN turned off by hand, then the Tor mode on.
        b.set(|s| (s.vpn_mode, s.dns) = (VpnMode::Off, true));
        *b.tor.get_mut() = true;
        let (st, _) = t.enable_high_risk(&b, None, 2).await.unwrap();
        assert!(!t.arm_pending());
        assert!(!st.warnings.iter().any(|w| w == WARN_DEFERRED));
    }

    #[test]
    fn only_a_live_key_keeps_incoming_connections() {
        let key = VpnKeyInfo {
            id: "00c0ffee".into(),
            label: "Bureau".into(),
            created_at: 0,
            expires_at: 100,
            connected: false,
            peer_ip: None,
            last_seen: None,
            socks_port: 17100,
            in_use: true,
            kind: Default::default(),
            once: false,
            used_at: None,
        };
        assert!(is_live_exit(&key, 99) && !is_live_exit(&key, 100));
        let used = VpnKeyInfo {
            used_at: Some(1),
            ..key.clone()
        };
        assert!(!is_live_exit(&used, 50));
        // The connection in progress goes on.
        let connected = VpnKeyInfo {
            connected: true,
            ..used
        };
        assert!(is_live_exit(&connected, 50));
        let other = VpnKeyInfo {
            in_use: false,
            ..key
        };
        assert!(!is_live_exit(&other, 50));
    }

    #[tokio::test]
    async fn high_risk_with_the_tor_mode() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let start = Settings {
            dns: true,
            ..home()
        };
        let mut b = Fake::new(start, true);
        // A key is still chosen as exit, but the Tor mode pauses it.
        b.inputs.vpn_key_exit = true;
        b.tor.store(true, Ordering::SeqCst);
        let (st, _) = t.enable_high_risk(&b, None, 1).await.unwrap();
        let now = b.get();
        assert_eq!((now.vpn_mode, now.kill_switch), (start.vpn_mode, false));
        assert_eq!(now.block_all, Some(true));
        assert_eq!(b.connects.load(Ordering::SeqCst), 0);
        assert!(st.warnings.contains(&WARN_TOR.to_string()));
        assert!(!st.warnings.iter().any(|w| w == WARN_VPN_KEY));
        // The VPN is an announced exception, the rest is in force.
        assert_eq!(t.status_now(&now, true).warnings, st.warnings);

        // Tor mode off: enabling again adds the VPN, and disabling still goes back to the start.
        b.tor.store(false, Ordering::SeqCst);
        b.inputs.vpn_key_exit = false;
        let (st, _) = t.enable_high_risk(&b, None, 2).await.unwrap();
        assert_eq!(b.get().vpn_mode, VpnMode::Always);
        assert!(b.get().kill_switch && !st.warnings.contains(&WARN_TOR.to_string()));
        assert_eq!(b.connects.load(Ordering::SeqCst), 1);
        t.disable(&b).await.unwrap();
        assert_eq!(b.get(), start);
    }

    #[tokio::test]
    async fn high_risk_upgrade_takes_manual_changes_as_new_baseline() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut start = home();
        start.dns = true;
        let fake = Fake::new(start, true);
        t.enable(&fake, false, None, 1).await.unwrap();
        // Under travel mode, the user picks another VPN mode and turns DNS blocking and an alert off.
        fake.set(|s| {
            s.vpn_mode = VpnMode::UntrustedNetworks;
            s.dns = false;
            s.alert_thunderbolt = Some(false);
        });
        t.enable_high_risk(&fake, None, 2).await.unwrap();
        assert_strict(&fake.get());
        t.disable(&fake).await.unwrap();
        let expected = Settings {
            vpn_mode: VpnMode::UntrustedNetworks,
            dns: false,
            alert_thunderbolt: Some(false),
            ..start
        };
        assert_eq!(fake.get(), expected);
    }

    /// The snapshot saved before anything is applied restores correctly, whatever part was applied.
    #[test]
    fn interrupted_upgrade_restores_the_original_settings() {
        let before = home();
        let (travel, _) = plan_enable(
            &before,
            &EnableOptions {
                vpn_usable: true,
                ..Default::default()
            },
        );
        let opts = EnableOptions {
            vpn_usable: true,
            high_risk: Some(HighRiskInputs {
                vpn_key_exit: false,
                keyboards: keyboards(true, &[]),
                mounted_volumes: Some(vec![]),
            }),
            ..Default::default()
        };
        let (target, _) = plan_enable(&travel, &opts);
        let (b, a) = plan_upgrade(&before, &travel, &travel, &target);
        let changed = travel.diff(&target);
        for applied in 0..=changed.len() {
            let mut now = travel;
            for f in &changed[..applied] {
                now.take(*f, &target);
            }
            let (t, kept) = plan_restore(&b, &a, &now, false);
            assert_eq!(t, before, "after {applied} steps");
            assert!(kept.is_empty());
        }
        // Firewall unreadable at the moment of the upgrade: its original values are not lost.
        let mut blind = travel;
        (blind.firewall, blind.stealth, blind.block_all) = (None, None, None);
        let (target, w) = plan_enable(&blind, &opts);
        assert_eq!(target.block_all, None);
        assert!(w.contains(&WARN_FIREWALL_UNKNOWN.to_string()));
        let (b, a) = plan_upgrade(&before, &travel, &blind, &target);
        let (t, _) = plan_restore(&b, &a, &travel, false);
        assert_eq!((t.firewall, t.stealth), (Some(false), Some(false)));
    }

    #[test]
    fn high_risk_exceptions() {
        let plan = |current: &Settings, vpn_key_exit, keyboards| {
            plan_enable(
                current,
                &EnableOptions {
                    vpn_usable: true,
                    block_all: true,
                    high_risk: Some(HighRiskInputs {
                        vpn_key_exit,
                        keyboards,
                        mounted_volumes: Some(vec![]),
                    }),
                    ..Default::default()
                },
            )
        };
        // A VPN key connects to this Mac.
        let (t, w) = plan(&home(), true, keyboards(true, &[]));
        assert_eq!(
            (t.firewall, t.stealth, t.block_all),
            (Some(true), Some(true), Some(false))
        );
        assert_eq!(w, vec![WARN_VPN_KEY.to_string()]);
        // Already refused before: never lowered, but said.
        let mut strict = home();
        strict.block_all = Some(true);
        let (t, w) = plan(&strict, true, keyboards(true, &[]));
        assert_eq!(t.block_all, Some(true));
        assert_eq!(w, vec![WARN_VPN_KEY_BLOCKED.to_string()]);
        // "Block all" unreadable: said, not claimed.
        let mut unreadable = home();
        unreadable.block_all = None;
        let (t, w) = plan(&unreadable, false, keyboards(true, &[]));
        assert_eq!(t.block_all, None);
        assert_eq!(w, vec![WARN_BLOCK_ALL_UNKNOWN.to_string()]);

        // Unapproved keyboard, no built-in one: blocking it would lock the user out.
        let (t, w) = plan(&home(), false, keyboards(false, &["Keychron K2"]));
        assert_eq!(t.block_new_hid, Some(false));
        assert_eq!(t.block_new_volumes, Some(true), "the rest is applied");
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("non activé") && w[0].contains("« Keychron K2 »"));
        // With a built-in one: blocked, and announced.
        let (t, w) = plan(&home(), false, keyboards(true, &["Keychron K2"]));
        assert_eq!(t.block_new_hid, Some(true));
        assert!(w.len() == 1 && w[0].contains("sera bloqué") && w[0].contains("« Keychron K2 »"));
        // No built-in one, an approved one connected: named, the user relies on it.
        let approved = |unapproved: &[&str]| {
            keyboards(false, unapproved).map(|k| ConnectedKeyboards {
                approved: true,
                approved_names: vec!["Magic Keyboard".into()],
                ..k
            })
        };
        let (t, w) = plan(&home(), false, approved(&[]));
        assert_eq!(t.block_new_hid, Some(true));
        assert!(w.len() == 1 && w[0].contains("vous dépendez de « Magic Keyboard »"));
        // ... with an unapproved one beside it: which one the user types on is not known.
        let (t, w) = plan(&home(), false, approved(&["Keychron K2"]));
        assert!(t.block_new_hid == Some(false) && w[0].contains("« Keychron K2 »"));
        // None connected (asleep): not "every keyboard approved".
        let (t, w) = plan(&home(), false, keyboards(false, &[]));
        assert_eq!(t.block_new_hid, Some(false));
        assert_eq!(w, vec![WARN_NO_KEYBOARD.to_string()]);
        // Already on: never lowered.
        let mut on = home();
        on.block_new_hid = Some(true);
        let (t, w) = plan(&on, false, keyboards(false, &[]));
        assert_eq!(t.block_new_hid, Some(true));
        assert_eq!(w, vec![WARN_NO_KEYBOARD_ON.to_string()]);
        // List unreadable: the unsafe case.
        let (t, w) = plan(&home(), false, None);
        assert_eq!(t.block_new_hid, Some(false));
        assert_eq!(w, vec![WARN_KEYBOARDS_UNKNOWN.to_string()]);
        // Many devices: the message stays short.
        let (_, w) = plan(&home(), false, keyboards(true, &["a", "b", "c", "d", "e"]));
        assert!(w[0].contains("« c » et 2 autre(s)") && !w[0].contains("« d »"));
    }

    #[test]
    fn mounted_volumes_are_named() {
        let warnings = |mounted_volumes| {
            let mut w = vec![];
            let inputs = HighRiskInputs {
                vpn_key_exit: false,
                keyboards: keyboards(true, &[]),
                mounted_volumes,
            };
            plan_high_risk(&mut home(), &mut w, &inputs);
            w
        };
        assert!(warnings(Some(vec![])).is_empty());
        let names = ["A", "B", "C", "D"].map(String::from).to_vec();
        let w = warnings(Some(names));
        assert!(w.len() == 1 && w[0].contains("« A », « B », « C » et 1 autre(s)"));
        assert_eq!(warnings(None), vec![WARN_VOLUMES_UNKNOWN.to_string()]);
    }

    /// Arming fails during the upgrade of an automatic travel mode: `arm` still tries again later.
    #[tokio::test]
    async fn upgrade_keeps_pending_what_could_not_be_armed() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        let mut fake = Fake::new(home(), true);
        t.enable(&fake, true, net(), 1).await.unwrap();
        fake.fail_dns = true;
        let (st, _) = t.enable_high_risk(&fake, None, 2).await.unwrap();
        assert!(!fake.get().dns && fake.get().kill_switch);
        assert!(!st.changes.iter().any(|c| c.id == "dns"));
        assert!(st.warnings.contains(&WARN_DEFERRED.to_string()));
        assert!(t.arm_pending() && Travel::new(d.path()).arm_pending());
        fake.fail_dns = false;
        assert!(!t.arm(&fake, false, true).await.unwrap());
        assert_strict(&fake.get());
        assert!(!t.status().warnings.contains(&WARN_DEFERRED.to_string()));
        t.disable(&fake).await.unwrap();
        assert_eq!(fake.get(), home());
    }

    #[tokio::test]
    async fn high_risk_is_announced_once() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        let st = enable_high_risk(&ctx).await.unwrap();
        assert!(st.high_risk);
        // No keyboard is connected in this test.
        assert!(!ctx.config().devices.block_new_hid && ctx.config().devices.block_new_volumes);
        enable_high_risk(&ctx).await.unwrap();
        let alerts = ctx.store.list_alerts(10, true).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(
            (alerts[0].kind, alerts[0].severity),
            (AlertKind::Network, Severity::Medium)
        );
        assert!(alerts[0].message.contains("high-risk off"));
    }

    /// `travel.json` as written before high-risk mode existed: still on, and still restored.
    #[tokio::test]
    async fn snapshot_without_usb_fields_still_loads() {
        let old = r#"{"since":42,"automatic":false,
            "before":{"vpn_mode":"off","kill_switch":false,"dns":false,"firewall":false,"stealth":false,"block_all":false},
            "applied":{"vpn_mode":"always","kill_switch":true,"dns":true,"firewall":true,"stealth":true,"block_all":false},
            "warnings":[]}"#;
        let travel = Settings {
            vpn_mode: VpnMode::Always,
            kill_switch: true,
            dns: true,
            firewall: Some(true),
            stealth: Some(true),
            ..home()
        };
        for upgrade in [false, true] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join(STATE_FILE), old).unwrap();
            let t = Travel::new(d.path());
            assert!(t.is_active() && !t.status().high_risk);
            let fake = Fake::new(travel, true);
            // Unknown is not a difference.
            let st = t.status_now(&fake.get(), true);
            assert_eq!(st.changes.len(), 5);
            assert!(st.warnings.is_empty(), "{:?}", st.warnings);
            if upgrade {
                t.enable_high_risk(&fake, None, 50).await.unwrap();
                assert_strict(&fake.get());
            }
            let st = t.disable(&fake).await.unwrap();
            assert!(st.message.is_none(), "{:?}", st.message);
            assert_eq!(fake.get(), home());
        }
    }

    #[tokio::test]
    async fn a_protection_found_off_is_pushed_once() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        assert!(!has_news(&ctx));
        enable_high_risk(&ctx).await.unwrap();
        assert!(has_news(&ctx) && !has_news(&ctx));
        update_config(&ctx, |c| c.devices.block_new_volumes = false)
            .await
            .unwrap();
        assert!(has_news(&ctx) && !has_news(&ctx));
    }

    /// Real backend: device options go to the saved configuration, one by one.
    #[tokio::test]
    async fn daemon_backend_writes_only_changed_device_options() {
        let d = tempfile::tempdir().unwrap();
        let paths = pb_core::paths::Paths::with_root(d.path());
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let ctx = Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            Config::default(),
        ));
        let b = DaemonBackend::new(&ctx);
        let current = b.read().await;
        assert_eq!(current.block_new_volumes, Some(false));
        let mut target = current;
        target.turn_on(Field::BlockNewVolumes);
        target.turn_on(Field::BlockNewHid);
        // Edited by the user between the reading and the writing.
        update_config(&ctx, |c| {
            c.vpn.kill_switch = !current.kill_switch;
            c.devices.scan_volumes = false;
        })
        .await
        .unwrap();
        assert!(b.apply(&current, &target).await.is_empty());
        let saved = Config::load(&ctx.paths.config_file()).unwrap();
        assert!(saved.devices.block_new_volumes && saved.devices.block_new_hid);
        assert!(!saved.devices.scan_volumes);
        assert_eq!(saved.vpn.kill_switch, !current.kill_switch);
        // Unknown target: nothing written.
        let none = Settings {
            vpn_mode: ctx.config().vpn.mode,
            kill_switch: ctx.config().vpn.kill_switch,
            dns: ctx.config().dns.enabled,
            ..Settings::default()
        };
        assert!(b.apply(&b.read().await, &none).await.is_empty());
        assert!(ctx.config().devices.block_new_volumes);
    }

    #[test]
    fn corrupt_snapshot_means_off() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(STATE_FILE), b"{not json").unwrap();
        assert!(!Travel::new(d.path()).is_active());
    }

    #[test]
    fn network_changes_are_detected_once() {
        let d = tempfile::tempdir().unwrap();
        let t = Travel::new(d.path());
        assert!(t.note_network(net()));
        assert!(!t.note_network(net()));
        let mut n = net().unwrap();
        n.trusted = true;
        assert!(t.note_network(Some(n)));
        assert!(!t.status().untrusted_network);
        assert!(t.note_network(None));
    }

    #[test]
    fn firewall_outputs() {
        assert_eq!(parse_fw_flag("Firewall stealth mode is on\n"), Some(true));
        assert_eq!(parse_fw_flag("Firewall stealth mode is off\n"), Some(false));
        assert_eq!(parse_fw_flag("Stealth mode enabled \n"), Some(true));
        assert_eq!(parse_fw_flag("Stealth mode disabled \n"), Some(false));
        assert_eq!(
            parse_fw_flag("Firewall has block all state set to disabled.\n"),
            Some(false)
        );
        assert_eq!(
            parse_fw_flag("Firewall has block all state set to enabled.\n"),
            Some(true)
        );
        assert_eq!(parse_fw_flag("Block all DISABLED! \n"), Some(false));
        assert_eq!(parse_fw_flag("Block all ENABLED! \n"), Some(true));
        assert_eq!(
            parse_fw_flag(
                "Firewall settings cannot be modified from command line on managed Mac computers.\n"
            ),
            None
        );
        assert_eq!(parse_fw_flag(""), None);
        assert_eq!(
            FwSetting::Global.parse("Firewall is enabled. (State = 1)\n"),
            Some(true)
        );
        assert_eq!(
            FwSetting::Global.parse("Firewall is disabled. (State = 0)\n"),
            Some(false)
        );
    }
}
