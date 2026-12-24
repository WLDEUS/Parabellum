//! Devices: first-run baseline, alerts on new devices (BadUSB keyboards first), opt-in HID blocking,
//! volume auto-scan, trust decisions (trust / block / forget).

use crate::actions;
use crate::backends::ScanOpts;
use crate::baseline;
use crate::ctx::Ctx;
use crate::jobs::{self, JobSpec};
use crate::store::{AlertKey, StatField};
use pb_core::config::Config;
use pb_core::ipc::{DaemonEvent, ErrorCode, IpcError};
use pb_core::model::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Ordered worker for device events.
pub async fn run_worker(ctx: Arc<Ctx>, mut rx: mpsc::Receiver<DeviceEvent>) {
    forget_connections(&ctx).await;
    while let Some(ev) = rx.recv().await {
        handle_event(&ctx, ev).await;
    }
}

/// At startup, what the previous run saw connected may be gone: every device is disconnected until the watcher
/// reports it (it reports all present ones). The lock-out checks rely on this.
async fn forget_connections(ctx: &Ctx) {
    let r = ctx
        .store
        .run(|s| {
            for mut d in s.list_devices(None)?.into_iter().filter(|d| d.connected) {
                d.connected = false;
                s.upsert_device(&d)?;
            }
            Ok(())
        })
        .await;
    if let Err(e) = r {
        tracing::error!(error = %e, "cannot reset connected devices");
    }
}

fn detail<'a>(d: &'a DeviceInfo, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| d.details.get(*k))
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

fn truthy(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("true" | "yes" | "1")
    )
}

/// Mount point of a volume device.
pub fn mount_point(d: &DeviceInfo) -> Option<String> {
    detail(d, &["mount_point", "mountpoint", "mount", "path"])
        .filter(|m| m.starts_with('/'))
        .map(str::to_string)
}

/// HID device exposing a keyboard interface (pb-monitor sets `details["is_keyboard"]`; name heuristics
/// only when the key is absent).
pub fn is_keyboard(d: &DeviceInfo) -> bool {
    if d.kind != DeviceKind::Hid {
        return false;
    }
    if let Some(v) = detail(d, &["is_keyboard", "keyboard"]) {
        return truthy(Some(v));
    }
    let name = d.name.to_ascii_lowercase();
    name.contains("keyboard") || name.contains("clavier")
}

/// Built-in device (internal keyboard / trackpad): `details["built_in"]`, else SPI transport.
pub fn is_builtin(d: &DeviceInfo) -> bool {
    if let Some(v) = detail(d, &["built_in", "builtin"]) {
        return truthy(Some(v));
    }
    matches!(
        d.transport
            .as_deref()
            .map(str::to_ascii_uppercase)
            .as_deref(),
        Some("SPI" | "BUILT-IN")
    )
}

/// External keyboard that nobody approved: what `devices.block_new_hid` blocks when it connects.
fn is_unapproved_keyboard(d: &DeviceInfo) -> bool {
    is_keyboard(d) && !is_builtin(d) && d.trust == DeviceTrust::Unknown && !d.baseline
}

/// External keyboard that the user approved (or that was there at the first run).
fn is_approved_keyboard(d: &DeviceInfo) -> bool {
    is_keyboard(d)
        && !is_builtin(d)
        && (d.trust == DeviceTrust::Trusted || (d.baseline && d.trust == DeviceTrust::Unknown))
}

/// Keyboards connected now: could the user still type if the unapproved ones were blocked?
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectedKeyboards {
    /// A built-in keyboard, never blocked.
    pub built_in: bool,
    /// At least one approved external keyboard.
    pub approved: bool,
    /// Names of the external ones that nobody approved.
    pub unapproved: Vec<String>,
}

impl ConnectedKeyboards {
    /// A keyboard that is never blocked by `devices.block_new_hid` is there.
    pub fn can_type(&self) -> bool {
        self.built_in || self.approved
    }
}

/// Name of a device for a message. It comes from the device: control characters removed, length limited.
fn display_name(d: &DeviceInfo, unnamed: &str) -> String {
    let name: String = d
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    match name.trim() {
        "" => unnamed.to_string(),
        n => n.to_string(),
    }
}

/// Pure part of [`connected_keyboards`].
pub fn classify_keyboards(devices: &[DeviceInfo]) -> ConnectedKeyboards {
    let mut k = ConnectedKeyboards::default();
    for d in devices.iter().filter(|d| d.connected && is_keyboard(d)) {
        if is_builtin(d) {
            k.built_in = true;
        } else if is_approved_keyboard(d) {
            k.approved = true;
        } else if is_unapproved_keyboard(d) {
            let name = display_name(d, "clavier sans nom");
            if !k.unapproved.contains(&name) {
                k.unapproved.push(name);
            }
        }
    }
    k
}

/// Names of the mounted volumes that `devices.block_new_volumes` leaves alone although nobody approved them
/// (they were there first), `None` when the device list cannot be read.
pub async fn unapproved_volumes(ctx: &Ctx) -> Option<Vec<String>> {
    let devices = ctx
        .store
        .run(|s| s.list_devices(Some(DeviceKind::Volume)))
        .await;
    match devices {
        Ok(devices) => Some(
            devices
                .iter()
                .filter(|d| d.connected && d.trust == DeviceTrust::Unknown && !d.baseline)
                .filter(|d| is_physical_external(d) || is_unidentified_disk(d))
                .map(|d| display_name(d, "volume sans nom"))
                .collect(),
        ),
        Err(e) => {
            tracing::warn!(error = %e, "cannot list volumes");
            None
        }
    }
}

/// Keyboards connected now, `None` when the device list cannot be read.
pub async fn connected_keyboards(ctx: &Ctx) -> Option<ConnectedKeyboards> {
    match ctx
        .store
        .run(|s| s.list_devices(Some(DeviceKind::Hid)))
        .await
    {
        Ok(devices) => Some(classify_keyboards(&devices)),
        Err(e) => {
            tracing::warn!(error = %e, "cannot list keyboards");
            None
        }
    }
}

/// Physical external volume (USB key, external disk, SD card): the only kind `devices.block_new_volumes`
/// unmounts. Disk images (DMG, Parabellum's own encrypted folders), network and other virtual file systems,
/// and internal fixed disks are not. Needs a positive description by `diskutil` (`internal` is set): unmounting
/// by force a volume of unknown kind could cut an approved disk or an open encrypted folder.
pub fn is_physical_external(d: &DeviceInfo) -> bool {
    let is = |key: &str| truthy(detail(d, &[key]));
    let virtual_or_network = matches!(d.transport.as_deref(), Some("Virtual" | "Network"))
        || d.id.starts_with("vol:net:");
    if d.kind != DeviceKind::Volume
        || is("disk_image")
        || virtual_or_network
        || detail(d, &["internal"]).is_none()
    {
        return false;
    }
    let on_a_disk = detail(d, &["device_identifier"]).is_some() || is_mounted_from_a_disk(d);
    on_a_disk && (!is("internal") || is("removable"))
}

fn is_mounted_from_a_disk(d: &DeviceInfo) -> bool {
    detail(d, &["mount_from"]).is_some_and(|m| m.starts_with("/dev/"))
}

/// Volume on a disk that `diskutil` could not describe: it may be external, internal or a disk image.
fn is_unidentified_disk(d: &DeviceInfo) -> bool {
    d.kind == DeviceKind::Volume
        && detail(d, &["described"]) == Some("false")
        && is_mounted_from_a_disk(d)
}

/// Alert severity for a new device, `None` when alerts are off for its kind.
pub fn new_device_severity(cfg: &Config, d: &DeviceInfo) -> Option<Severity> {
    let c = &cfg.devices;
    match d.kind {
        DeviceKind::Hid if c.alert_new_hid => Some(if is_keyboard(d) {
            Severity::High
        } else {
            Severity::Medium
        }),
        // HID and storage functions get their own (HID / volume) events.
        DeviceKind::Usb
            if c.alert_other_usb
                && !truthy(detail(d, &["has_hid"]))
                && !truthy(detail(d, &["has_storage"])) =>
        {
            Some(Severity::Medium)
        }
        DeviceKind::Thunderbolt if c.alert_thunderbolt => Some(Severity::Medium),
        DeviceKind::NetworkInterface if c.alert_network_interfaces => Some(Severity::Medium),
        DeviceKind::Bluetooth if c.alert_bluetooth => Some(Severity::Medium),
        DeviceKind::WifiNetwork if c.alert_wifi_networks => Some(Severity::Low),
        DeviceKind::Volume => Some(Severity::Info),
        _ => None,
    }
}

fn kind_label(k: DeviceKind) -> &'static str {
    match k {
        DeviceKind::Volume => "Volume",
        DeviceKind::Hid => "Périphérique HID",
        DeviceKind::Usb => "Périphérique USB",
        DeviceKind::Bluetooth => "Appareil Bluetooth",
        DeviceKind::NetworkInterface => "Interface réseau",
        DeviceKind::Thunderbolt => "Périphérique Thunderbolt",
        DeviceKind::WifiNetwork => "Réseau Wi-Fi",
    }
}

fn describe(d: &DeviceInfo) -> String {
    let mut s = format!(
        "{} « {} »",
        if is_keyboard(d) {
            "Clavier"
        } else {
            kind_label(d.kind)
        },
        d.name
    );
    if let Some(v) = &d.vendor {
        s.push_str(&format!(" ({v})"));
    }
    if let (Some(v), Some(p)) = (d.vendor_id, d.product_id) {
        s.push_str(&format!(" [{v:04x}:{p:04x}]"));
    }
    if let Some(t) = &d.transport {
        s.push_str(&format!(" via {t}"));
    }
    s
}

fn publish(ctx: &Ctx, device: &DeviceInfo, change: DeviceChange) {
    ctx.bus.publish(DaemonEvent::Device(DeviceEvent {
        device: device.clone(),
        change,
        initial: false,
    }));
}

async fn save(ctx: &Arc<Ctx>, d: &DeviceInfo) {
    let d2 = d.clone();
    if let Err(e) = ctx.store.run(move |s| s.upsert_device(&d2)).await {
        tracing::error!(error = %e, "cannot store device");
    }
}

/// What `devices.block_new_volumes` did with a volume that has just been reported.
#[derive(Debug, PartialEq, Eq)]
enum VolumeHold {
    /// Not a volume to hold (or the option is off): scanned as usual.
    NotHeld,
    Unmounted,
    Failed(String),
    /// Mounted before Parabellum started watching: its files may be in use.
    AlreadyMounted,
    /// `diskutil` could not tell what it is.
    Unidentified,
}

impl VolumeHold {
    /// Sentence for the alert (French), empty when the volume is not held.
    fn note(&self, scanned: bool) -> String {
        let scan = if scanned {
            ", son analyse est lancée"
        } else {
            ""
        };
        match self {
            VolumeHold::NotHeld => String::new(),
            VolumeHold::Unmounted => {
                " Volume démonté jusqu'à votre accord : approuvez-le puis rebranchez-le.".into()
            }
            VolumeHold::Failed(e) => {
                format!(" Démontage impossible ({e}) : le volume reste accessible{scan}.")
            }
            VolumeHold::AlreadyMounted => format!(
                " Il était déjà monté au démarrage de Parabellum : il n'a pas été démonté et reste accessible{scan}. Éjectez-le si vous ne le connaissez pas."
            ),
            VolumeHold::Unidentified => format!(
                " Volume non identifié, resté accessible : macOS n'a pas dit s'il s'agit d'un support externe{scan}. Éjectez-le si vous ne le connaissez pas."
            ),
        }
    }

    /// Dedupe key of its alert. `None`: always reported (a volume that should have been unmounted was not).
    fn alert_key(&self, id: &str) -> Option<String> {
        let what = match self {
            VolumeHold::NotHeld | VolumeHold::Failed(_) => return None,
            VolumeHold::Unmounted => "unmounted",
            VolumeHold::AlreadyMounted => "already-mounted",
            VolumeHold::Unidentified => "unidentified",
        };
        Some(format!("volume-{what}:{id}"))
    }
}

/// Unmount an unapproved external volume, unless it was there before monitoring started (`initial`). macOS has
/// already mounted it when the watcher reports it: it stays readable for a short moment before this takes
/// effect.
async fn hold_volume(
    ctx: &Arc<Ctx>,
    cfg: &Config,
    dev: &mut DeviceInfo,
    initial: bool,
) -> VolumeHold {
    if !cfg.devices.block_new_volumes || dev.trust != DeviceTrust::Unknown || dev.baseline {
        return VolumeHold::NotHeld;
    }
    if is_unidentified_disk(dev) {
        return VolumeHold::Unidentified;
    }
    if !is_physical_external(dev) {
        return VolumeHold::NotHeld;
    }
    if initial {
        return VolumeHold::AlreadyMounted;
    }
    let result = match mount_point(dev) {
        Some(mp) => crate::system::diskutil_unmount_force(&mp).await,
        None => Err("point de montage inconnu".into()),
    };
    match result {
        Ok(()) => {
            tracing::warn!(device = %dev.id, "unapproved external volume unmounted");
            // The watcher only notices at its next snapshot.
            dev.connected = false;
            save(ctx, dev).await;
            VolumeHold::Unmounted
        }
        Err(e) => {
            tracing::warn!(device = %dev.id, error = %e, "cannot unmount external volume");
            VolumeHold::Failed(e)
        }
    }
}

/// What `devices.block_new_hid` did with an unapproved keyboard.
#[derive(Debug, PartialEq, Eq)]
enum KeyboardBlock {
    Blocked,
    Failed(String),
    /// No other keyboard to type with (or the list could not be read): left usable.
    OnlyKeyboard,
}

const ONLY_KEYBOARD_NOTE: &str = " Il reste utilisable : aucun clavier intégré ou approuvé n'est connecté, le bloquer vous empêcherait de taper votre mot de passe. Approuvez-le dans « Périphériques » s'il est à vous, sinon débranchez-le.";

/// While the daemon starts, keyboards are reported in any order: the built-in one may come last.
const STARTUP: Duration = Duration::from_secs(60);
/// How long to wait for the other keyboards before telling the user that one was left usable at startup.
const KEYBOARD_SETTLE: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(15)
};

fn starting(ctx: &Ctx) -> bool {
    ctx.started.elapsed() < STARTUP
}

/// Block an unapproved keyboard (`devices.block_new_hid`), never the last one that types: the user could not
/// enter the password, not even to turn the option off.
async fn block_new_keyboard(ctx: &Arc<Ctx>, dev: &DeviceInfo) -> KeyboardBlock {
    if !connected_keyboards(ctx).await.is_some_and(|k| k.can_type()) {
        tracing::warn!(device = %dev.id, "unapproved keyboard left usable: no other keyboard");
        return KeyboardBlock::OnlyKeyboard;
    }
    if let Err(e) = block_hid(ctx, dev).await {
        tracing::warn!(device = %dev.id, error = %e.message, "cannot block keyboard");
        return KeyboardBlock::Failed(e.message);
    }
    KeyboardBlock::Blocked
}

/// Alert, once an hour, that an unapproved keyboard was left usable.
async fn alert_only_keyboard(ctx: &Arc<Ctx>, dev: &DeviceInfo) {
    let key = format!("keyboard-usable:{}", dev.id);
    if alerted_with_key(ctx, &key).await {
        return;
    }
    let a = decision_alert(
        dev,
        Severity::High,
        "Clavier non approuvé laissé utilisable",
        format!("{} est connecté.{ONLY_KEYBOARD_NOTE}", describe(dev)),
    );
    actions::raise_alert(ctx, a, Some(key)).await;
}

/// Apply `devices.block_new_hid` again to the connected unapproved keyboards; `report`: alert about those left
/// usable. Used at startup, whatever the order in which keyboards were reported.
async fn review_keyboards(ctx: &Arc<Ctx>, report: bool) {
    if !ctx.config().devices.block_new_hid {
        return;
    }
    let Ok(devices) = ctx
        .store
        .run(|s| s.list_devices(Some(DeviceKind::Hid)))
        .await
    else {
        return;
    };
    for d in devices
        .iter()
        .filter(|d| d.connected && is_unapproved_keyboard(d))
    {
        match block_new_keyboard(ctx, d).await {
            KeyboardBlock::OnlyKeyboard if report => alert_only_keyboard(ctx, d).await,
            KeyboardBlock::Blocked => release_if_approved(ctx, &d.id).await,
            _ => {}
        }
    }
}

/// The user may have approved the keyboard while it was being blocked from another task.
async fn release_if_approved(ctx: &Arc<Ctx>, id: &str) {
    let id2 = id.to_string();
    if let Ok(Some(d)) = ctx.store.run(move |s| s.get_device(&id2)).await {
        if d.trust == DeviceTrust::Trusted {
            unblock_hid(ctx, id).await;
        }
    }
}

async fn unblock_hid(ctx: &Arc<Ctx>, id: &str) {
    let m = ctx.backends.monitors.clone();
    let did = id.to_string();
    let res = tokio::task::spawn_blocking(move || m.unblock_hid(&did)).await;
    if let Ok(Err(e)) = res {
        tracing::warn!(device = %id, error = %e, "cannot unblock HID device");
    }
}

/// Alert that asks the user to approve or block a device.
fn decision_alert(dev: &DeviceInfo, severity: Severity, title: &str, message: String) -> Alert {
    let mut a = actions::alert(AlertKind::Device, severity, title, message);
    a.device_id = Some(dev.id.clone());
    a.actions = vec![
        AlertAction::TrustDevice,
        AlertAction::BlockDevice,
        AlertAction::Acknowledge,
    ];
    a
}

/// An alert was raised with this dedupe key in the last hour.
async fn alerted_with_key(ctx: &Arc<Ctx>, key: &str) -> bool {
    let key = key.to_string();
    let since = pb_core::now_ts() - 3600;
    ctx.store
        .run(move |s| s.find_recent_alert_by(AlertKind::Device, AlertKey::Title(&key), since))
        .await
        .ok()
        .flatten()
        .is_some()
}

/// An alert about this device was raised in the last hour.
async fn recently_alerted(ctx: &Arc<Ctx>, id: &str, now: i64) -> bool {
    let id = id.to_string();
    ctx.store
        .run(move |s| s.find_recent_alert_by(AlertKind::Device, AlertKey::Device(&id), now - 3600))
        .await
        .ok()
        .flatten()
        .is_some()
}

/// Handle a device event from the watcher.
pub async fn handle_event(ctx: &Arc<Ctx>, ev: DeviceEvent) {
    let now = pb_core::now_ts();
    let initial = ev.initial;
    let mut dev = ev.device;
    // DMGs mounted by the engine itself under tmp/ are not user devices.
    if dev.kind == DeviceKind::Volume
        && mount_point(&dev)
            .map(|m| std::path::Path::new(&m).starts_with(ctx.paths.tmp_dir()))
            .unwrap_or(false)
    {
        return;
    }
    let id = dev.id.clone();
    let existing = match ctx.store.run(move |s| s.get_device(&id)).await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(error = %e, "device lookup failed");
            return;
        }
    };
    if ev.change == DeviceChange::Disconnected {
        if let Some(mut e) = existing {
            e.connected = false;
            e.last_seen = now;
            save(ctx, &e).await;
            publish(ctx, &e, DeviceChange::Disconnected);
        }
        return;
    }
    let cfg = ctx.config();
    // A keyboard that is always allowed shows up while the daemon starts: one reported before it may have been
    // left usable for lack of another.
    let allowed_keyboard = is_keyboard(&dev)
        && match &existing {
            _ if is_builtin(&dev) => true,
            Some(p) => is_approved_keyboard(p),
            None => false,
        };
    let review = allowed_keyboard && starting(ctx);
    match existing {
        Some(prev) => {
            dev.first_seen = prev.first_seen;
            dev.trust = prev.trust;
            dev.baseline = prev.baseline;
            dev.connected = true;
            dev.last_seen = now;
            save(ctx, &dev).await;
            publish(ctx, &dev, DeviceChange::Connected);
            match dev.trust {
                DeviceTrust::Blocked => {
                    if let Err(e) = enforce_block(ctx, &dev).await {
                        tracing::warn!(device = %dev.id, error = %e.message, "cannot re-apply block");
                    }
                    if !recently_alerted(ctx, &dev.id, now).await {
                        let mut a = actions::alert(
                            AlertKind::Device,
                            Severity::Medium,
                            "Périphérique bloqué reconnecté",
                            format!("{} a été reconnecté ; il reste bloqué.", describe(&dev)),
                        );
                        a.device_id = Some(dev.id.clone());
                        a.actions = vec![AlertAction::TrustDevice, AlertAction::Acknowledge];
                        actions::raise_alert(ctx, a, None).await;
                    }
                }
                DeviceTrust::Unknown => {
                    if cfg.devices.block_new_hid
                        && is_unapproved_keyboard(&dev)
                        && block_new_keyboard(ctx, &dev).await == KeyboardBlock::OnlyKeyboard
                    {
                        if starting(ctx) {
                            review_later(ctx);
                        } else {
                            alert_only_keyboard(ctx, &dev).await;
                        }
                    }
                    let hold = hold_volume(ctx, &cfg, &mut dev, initial).await;
                    let key = hold.alert_key(&dev.id);
                    let report = match &key {
                        Some(k) => !alerted_with_key(ctx, k).await,
                        None => hold != VolumeHold::NotHeld,
                    };
                    if report {
                        let (title, what) = if initial {
                            ("Volume non approuvé déjà monté", "est branché")
                        } else {
                            ("Volume non approuvé reconnecté", "a été reconnecté")
                        };
                        let a = decision_alert(
                            &dev,
                            Severity::Medium,
                            title,
                            format!(
                                "{} {what}.{}",
                                describe(&dev),
                                hold.note(cfg.devices.scan_volumes)
                            ),
                        );
                        actions::raise_alert(ctx, a, key).await;
                    }
                    if hold != VolumeHold::Unmounted {
                        maybe_scan_volume(ctx, &cfg, &dev).await;
                    }
                }
                DeviceTrust::Trusted => maybe_scan_volume(ctx, &cfg, &dev).await,
            }
        }
        None => {
            dev.first_seen = now;
            dev.last_seen = now;
            dev.connected = true;
            dev.trust = DeviceTrust::Unknown;
            if baseline::in_window(ctx, baseline::Kind::Devices) {
                dev.baseline = true;
                save(ctx, &dev).await;
                publish(ctx, &dev, DeviceChange::New);
                return;
            }
            dev.baseline = false;
            save(ctx, &dev).await;
            ctx.bump_stat(StatField::DevicesNew, 1).await;
            publish(ctx, &dev, DeviceChange::New);
            let mut block_note = String::new();
            let mut key = None;
            let mut only_keyboard = false;
            if cfg.devices.block_new_hid && is_unapproved_keyboard(&dev) {
                match block_new_keyboard(ctx, &dev).await {
                    KeyboardBlock::Blocked => {
                        block_note = " Saisie bloquée jusqu'à votre accord.".into()
                    }
                    KeyboardBlock::Failed(e) => block_note = format!(" Blocage impossible : {e}."),
                    KeyboardBlock::OnlyKeyboard if starting(ctx) => review_later(ctx),
                    KeyboardBlock::OnlyKeyboard => {
                        only_keyboard = true;
                        block_note = ONLY_KEYBOARD_NOTE.into();
                        key = Some(format!("keyboard-usable:{}", dev.id));
                    }
                }
            }
            let hold = hold_volume(ctx, &cfg, &mut dev, initial).await;
            key = key.or_else(|| hold.alert_key(&dev.id));
            let severity = new_device_severity(&cfg, &dev).map(|s| match hold {
                VolumeHold::NotHeld => s,
                // The user has something to decide.
                _ => s.max(Severity::Medium),
            });
            // Said even when alerts about new keyboards are off.
            let severity = if only_keyboard {
                Some(Severity::High)
            } else {
                severity
            };
            if let Some(severity) = severity {
                let (title, msg) = if dev.kind == DeviceKind::Hid && is_keyboard(&dev) {
                    (
                        "Nouveau clavier connecté",
                        format!(
                            "{} vient d'apparaître. Si vous n'avez pas branché de clavier, il peut s'agir d'une attaque BadUSB.{block_note}",
                            describe(&dev)
                        ),
                    )
                } else if dev.kind == DeviceKind::Volume {
                    let mp = mount_point(&dev)
                        .map(|m| format!(" monté sur {m}"))
                        .unwrap_or_default();
                    (
                        "Nouveau volume",
                        format!(
                            "{}{mp}.{}",
                            describe(&dev),
                            hold.note(cfg.devices.scan_volumes)
                        ),
                    )
                } else {
                    (
                        "Nouveau périphérique",
                        format!("{} détecté pour la première fois.", describe(&dev)),
                    )
                };
                let a = decision_alert(&dev, severity, title, msg);
                actions::raise_alert(ctx, a, key).await;
            }
            if hold != VolumeHold::Unmounted {
                maybe_scan_volume(ctx, &cfg, &dev).await;
            }
        }
    }
    if review {
        review_keyboards(ctx, false).await;
    }
}

/// Decide again about the keyboards once the others had time to be reported.
fn review_later(ctx: &Arc<Ctx>) {
    let ctx = ctx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(KEYBOARD_SETTLE).await;
        review_keyboards(&ctx, true).await;
    });
}

async fn maybe_scan_volume(ctx: &Arc<Ctx>, cfg: &Config, dev: &DeviceInfo) {
    if dev.kind != DeviceKind::Volume
        || !cfg.devices.scan_volumes
        || dev.trust == DeviceTrust::Blocked
    {
        return;
    }
    let Some(mp) = mount_point(dev) else {
        tracing::debug!(device = %dev.id, "volume without mount point");
        return;
    };
    if ctx
        .jobs
        .active()
        .iter()
        .any(|j| j.origin() == ScanOrigin::Volume && j.spec.paths.contains(&mp))
    {
        return;
    }
    let spec = JobSpec {
        report_only: false,
        paths: vec![mp.clone()],
        roots: vec![PathBuf::from(&mp)],
        opts: ScanOpts {
            origin: ScanOrigin::Volume,
            use_clamav: cfg.scan.clamav_on_demand,
            recursive: true,
            only_risky_types: true,
            inert_text: false,
            allowed_devices: Vec::new(),
            skip_dataless: false,
        },
    };
    match jobs::submit(ctx, spec).await {
        Ok(id) => tracing::info!(job = %id, mount = %mp, "volume scan queued"),
        Err(e) => tracing::warn!(mount = %mp, error = %e.message, "cannot queue volume scan"),
    }
}

async fn block_hid(ctx: &Arc<Ctx>, dev: &DeviceInfo) -> Result<(), IpcError> {
    let m = ctx.backends.monitors.clone();
    let d = dev.clone();
    tokio::task::spawn_blocking(move || m.block_hid(&d))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(IpcError::from)
}

async fn enforce_block(ctx: &Arc<Ctx>, dev: &DeviceInfo) -> Result<(), IpcError> {
    match dev.kind {
        DeviceKind::Hid => block_hid(ctx, dev).await,
        DeviceKind::Volume => match mount_point(dev) {
            Some(mp) if dev.connected => crate::system::diskutil_unmount_force(&mp)
                .await
                .map_err(|e| IpcError::new(ErrorCode::Unavailable, e)),
            _ => Ok(()),
        },
        // Others: remembered; reconnections raise an alert.
        _ => Ok(()),
    }
}

/// Trust / block / forget (`unknown`) a device.
pub async fn set_device_trust(
    ctx: &Arc<Ctx>,
    id: &str,
    trust: DeviceTrust,
) -> Result<DeviceInfo, IpcError> {
    let id2 = id.to_string();
    let mut dev = ctx
        .store
        .run(move |s| s.get_device(&id2))
        .await?
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::NotFound,
                format!("périphérique {id} introuvable"),
            )
        })?;
    dev.trust = trust;
    save(ctx, &dev).await;
    let did = dev.id.clone();
    let open = ctx
        .store
        .run(move |s| s.open_alerts_by(AlertKey::Device(&did)))
        .await
        .unwrap_or_default();
    for mut a in open {
        a.status = AlertStatus::Resolved;
        a.actions.clear();
        let _ = actions::save_alert(ctx, &a).await;
    }
    publish(
        ctx,
        &dev,
        if dev.connected {
            DeviceChange::Connected
        } else {
            DeviceChange::Disconnected
        },
    );
    match trust {
        DeviceTrust::Blocked => enforce_block(ctx, &dev).await?,
        DeviceTrust::Trusted | DeviceTrust::Unknown => {
            // Whatever the settings are now: a keyboard blocked while `block_new_hid` was on stays blocked
            // after it is turned off, until it is released here (no effect when it is not blocked).
            if dev.kind == DeviceKind::Hid {
                unblock_hid(ctx, &dev.id).await;
            }
        }
    }
    tracing::info!(device = %dev.id, ?trust, "device trust changed");
    Ok(dev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn dev(kind: DeviceKind, name: &str, details: &[(&str, &str)]) -> DeviceInfo {
        DeviceInfo {
            id: format!("x:{name}"),
            kind,
            name: name.into(),
            vendor: None,
            vendor_id: Some(0x05ac),
            product_id: Some(0x0281),
            serial: None,
            transport: Some("USB".into()),
            details: details
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            first_seen: 0,
            last_seen: 0,
            connected: true,
            trust: DeviceTrust::Unknown,
            baseline: false,
        }
    }

    #[test]
    fn classification() {
        assert!(is_keyboard(&dev(DeviceKind::Hid, "Magic Keyboard", &[])));
        assert!(is_keyboard(&dev(
            DeviceKind::Hid,
            "Gadget",
            &[("is_keyboard", "true")]
        )));
        assert!(!is_keyboard(&dev(
            DeviceKind::Hid,
            "Keyboard-ish mouse",
            &[("is_keyboard", "false")]
        )));
        assert!(!is_builtin(&dev(
            DeviceKind::Hid,
            "K",
            &[("built_in", "false")]
        )));
        assert!(is_builtin(&dev(
            DeviceKind::Hid,
            "K",
            &[("built_in", "true")]
        )));
        let cfg = Config::default();
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::Usb, "Hub", &[("has_hid", "true")])),
            None
        );
        assert_eq!(
            new_device_severity(
                &cfg,
                &dev(DeviceKind::Usb, "Serial", &[("has_hid", "false")])
            ),
            Some(Severity::Medium)
        );
        assert!(!is_keyboard(&dev(DeviceKind::Hid, "Mouse", &[])));
        assert!(!is_keyboard(&dev(DeviceKind::Usb, "Keyboard hub", &[])));
        let mut internal = dev(DeviceKind::Hid, "Apple Internal Keyboard", &[]);
        internal.transport = Some("SPI".into());
        assert!(is_builtin(&internal));
        assert_eq!(
            mount_point(&dev(
                DeviceKind::Volume,
                "KEY",
                &[("mount_point", "/Volumes/KEY")]
            ))
            .as_deref(),
            Some("/Volumes/KEY")
        );
        assert_eq!(
            mount_point(&dev(DeviceKind::Volume, "KEY", &[("mount_point", "rel")])),
            None
        );
    }

    #[test]
    fn severities() {
        let mut cfg = Config::default();
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::Hid, "Keyboard", &[])),
            Some(Severity::High)
        );
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::Hid, "Mouse", &[])),
            Some(Severity::Medium)
        );
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::WifiNetwork, "Cafe", &[])),
            Some(Severity::Low)
        );
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::Volume, "KEY", &[])),
            Some(Severity::Info)
        );
        cfg.devices.alert_wifi_networks = false;
        assert_eq!(
            new_device_severity(&cfg, &dev(DeviceKind::WifiNetwork, "Cafe", &[])),
            None
        );
        assert!(describe(&dev(DeviceKind::Hid, "Keyboard", &[])).contains("[05ac:0281]"));
    }

    fn volume(id: &str, details: &[(&str, &str)]) -> DeviceInfo {
        let mut v = dev(DeviceKind::Volume, id, details);
        v.id = id.into();
        v
    }

    #[test]
    fn physical_external_volumes() {
        let usb = &[
            ("device_identifier", "disk4s1"),
            ("internal", "false"),
            ("disk_image", "false"),
        ];
        assert!(is_physical_external(&volume("vol:usb", usb)));
        // Card in the built-in reader.
        assert!(is_physical_external(&volume(
            "vol:sd",
            &[
                ("device_identifier", "disk5s1"),
                ("internal", "true"),
                ("removable", "true")
            ]
        )));
        // Internal fixed disk.
        assert!(!is_physical_external(&volume(
            "vol:int",
            &[
                ("device_identifier", "disk1s7"),
                ("internal", "true"),
                ("removable", "false")
            ]
        )));
        // DMG, or one of Parabellum's encrypted folders.
        let mut dmg = volume(
            "vol:dmg",
            &[
                ("device_identifier", "disk6s1"),
                ("internal", "false"),
                ("disk_image", "true"),
            ],
        );
        assert!(!is_physical_external(&dmg));
        dmg.transport = Some("Virtual".into());
        dmg.details.remove("disk_image");
        assert!(!is_physical_external(&dmg));
        // Network share, user-space file system.
        let mut share = volume("vol:net:x", &[("mount_from", "//nas/partage")]);
        share.transport = Some("Network".into());
        assert!(!is_physical_external(&share));
        assert!(!is_physical_external(&volume(
            "vol:fuse",
            &[("mount_from", "sshfs#hote:/"), ("internal", "false")]
        )));
        // `diskutil` failed: nothing is known, so never unmounted by force.
        let raw = volume(
            "vol:raw",
            &[("mount_from", "/dev/disk4s1"), ("described", "false")],
        );
        assert!(!is_physical_external(&raw) && is_unidentified_disk(&raw));
        assert!(!is_unidentified_disk(&volume("vol:usb", usb)));
        assert!(!is_unidentified_disk(&volume(
            "vol:fuse",
            &[("mount_from", "sshfs#hote:/"), ("described", "false")]
        )));
        let mut hid = dev(DeviceKind::Hid, "K", usb);
        hid.transport = None;
        assert!(!is_physical_external(&hid));
    }

    #[test]
    fn keyboards_that_could_lock_the_user_out() {
        let kb = |name: &str, built_in: &str| {
            dev(
                DeviceKind::Hid,
                name,
                &[("is_keyboard", "true"), ("built_in", built_in)],
            )
        };
        let mut trusted = kb("Approuvé", "false");
        trusted.trust = DeviceTrust::Trusted;
        let mut baseline = kb("Premier jour", "false");
        baseline.baseline = true;
        let mut away = kb("Débranché", "false");
        away.connected = false;
        let mut old_built_in = kb("Interne", "true");
        old_built_in.connected = false;
        let mouse = dev(DeviceKind::Hid, "Souris", &[("is_keyboard", "false")]);
        // None connected is not the same as all approved.
        let mut asleep = trusted.clone();
        asleep.connected = false;
        let mut list = vec![asleep, away, old_built_in, mouse];
        assert_eq!(classify_keyboards(&list), ConnectedKeyboards::default());
        assert!(!classify_keyboards(&list).can_type());
        for approved in [trusted, baseline.clone()] {
            let k = classify_keyboards(&[approved]);
            assert!(k.approved && k.can_type() && k.unapproved.is_empty());
        }
        let mut refused = baseline;
        refused.trust = DeviceTrust::Blocked;
        assert!(!classify_keyboards(&[refused]).can_type());
        list.push(kb("Key\u{1b}[31mchron\n", "false"));
        list.push(kb("\u{7}", "false"));
        list.push(kb("Interne", "true"));
        assert_eq!(
            classify_keyboards(&list),
            ConnectedKeyboards {
                built_in: true,
                approved: false,
                unapproved: vec!["Key[31mchron".into(), "clavier sans nom".into()],
            }
        );
    }

    /// Monitors recording which keyboards are seized.
    #[derive(Default)]
    struct FakeMonitors {
        seized: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl crate::backends::Monitors for FakeMonitors {
        fn start(&self, _ctx: crate::backends::MonitorContext) -> Vec<tokio::task::JoinHandle<()>> {
            vec![]
        }
        fn has_full_disk_access(&self) -> bool {
            false
        }
        fn block_hid(&self, device: &DeviceInfo) -> Result<(), crate::backends::BackendError> {
            self.seized.lock().unwrap().push(device.id.clone());
            Ok(())
        }
        fn unblock_hid(&self, device_id: &str) -> Result<(), crate::backends::BackendError> {
            self.seized.lock().unwrap().retain(|d| d != device_id);
            Ok(())
        }
        async fn run_osquery_pack(
            &self,
            _pack: Option<PathBuf>,
        ) -> Result<Vec<crate::backends::OsqueryRow>, crate::backends::BackendError> {
            Ok(vec![])
        }
    }

    fn ctx(root: &std::path::Path, f: impl FnOnce(&mut Config)) -> (Arc<Ctx>, Arc<FakeMonitors>) {
        let monitors = Arc::new(FakeMonitors::default());
        let mut backends = crate::backends::Backends::unavailable();
        backends.monitors = monitors.clone();
        let mut cfg = Config::default();
        f(&mut cfg);
        let ctx = Arc::new(Ctx::new(
            pb_core::paths::Paths::with_root(root),
            true,
            crate::store::Store::open_in_memory().unwrap(),
            backends,
            cfg,
        ));
        (ctx, monitors)
    }

    async fn send(ctx: &Arc<Ctx>, d: &DeviceInfo, change: DeviceChange) {
        let ev = DeviceEvent {
            device: d.clone(),
            change,
            initial: false,
        };
        handle_event(ctx, ev).await;
    }

    fn keyboard(id: &str, built_in: &str) -> DeviceInfo {
        dev(
            DeviceKind::Hid,
            id,
            &[("is_keyboard", "true"), ("built_in", built_in)],
        )
    }

    fn alerts(ctx: &Ctx, id: &str) -> Vec<Alert> {
        ctx.store
            .list_alerts(50, true)
            .unwrap()
            .into_iter()
            .filter(|a| a.device_id.as_deref() == Some(id))
            .collect()
    }

    /// Long after startup.
    fn settled(ctx: Arc<Ctx>) -> Arc<Ctx> {
        let mut c = Arc::into_inner(ctx).unwrap();
        c.started = std::time::Instant::now().checked_sub(2 * STARTUP).unwrap();
        Arc::new(c)
    }

    #[tokio::test]
    async fn the_only_keyboard_is_never_blocked() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| {
            c.devices.block_new_hid = true;
            c.devices.alert_new_hid = false;
        });
        let ctx = settled(ctx);
        let kb = keyboard("Bluetooth", "false");
        let seized = || monitors.seized.lock().unwrap().clone();
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert!(seized().is_empty());
        let a = alerts(&ctx, &kb.id);
        assert!(a.len() == 1 && a[0].severity == Severity::High);
        assert!(a[0].message.contains("reste utilisable"));
        // Reconnected: same decision, no second alert.
        send(&ctx, &kb, DeviceChange::Disconnected).await;
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert!(seized().is_empty());
        assert_eq!(alerts(&ctx, &kb.id).len(), 1);
        // An approved keyboard that is not connected does not count; connected, it does.
        let mut mine = keyboard("Le mien", "false");
        mine.trust = DeviceTrust::Trusted;
        mine.connected = false;
        ctx.store.upsert_device(&mine).unwrap();
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert!(seized().is_empty());
        send(&ctx, &mine, DeviceChange::Connected).await;
        assert!(seized().is_empty(), "not taken away while in use");
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert_eq!(seized(), vec![kb.id.clone()]);
        // Blocked by hand: always enforced, even alone.
        monitors.seized.lock().unwrap().clear();
        send(&ctx, &mine, DeviceChange::Disconnected).await;
        set_device_trust(&ctx, &kb.id, DeviceTrust::Blocked)
            .await
            .unwrap();
        assert_eq!(seized(), vec![kb.id.clone()]);
    }

    #[tokio::test]
    async fn keyboard_order_at_startup_does_not_matter() {
        // The unapproved keyboard is reported first, then the built-in one: blocked, no false alert.
        let root = tempfile::tempdir().unwrap();
        let (c, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        let kb = keyboard("USB", "false");
        send(&c, &kb, DeviceChange::Connected).await;
        assert!(monitors.seized.lock().unwrap().is_empty());
        send(&c, &keyboard("Interne", "true"), DeviceChange::Connected).await;
        assert!(monitors.seized.lock().unwrap().contains(&kb.id));
        tokio::time::sleep(KEYBOARD_SETTLE * 4).await;
        assert!(alerts(&c, &kb.id)
            .iter()
            .all(|a| !a.message.contains("reste utilisable")));
        // Alone: left usable, and said once the others had time to show up.
        let root = tempfile::tempdir().unwrap();
        let (c, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        send(&c, &kb, DeviceChange::Connected).await;
        for _ in 0..100 {
            if alerts(&c, &kb.id).len() == 2 {
                break;
            }
            tokio::time::sleep(KEYBOARD_SETTLE / 4).await;
        }
        assert!(alerts(&c, &kb.id)
            .iter()
            .any(|a| a.severity == Severity::High && a.message.contains("reste utilisable")));
        assert!(monitors.seized.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stale_connections_are_forgotten_at_startup() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, _) = ctx(root.path(), |_| ());
        let mut old = keyboard("Débranché Mac éteint", "false");
        old.trust = DeviceTrust::Trusted;
        ctx.store.upsert_device(&old).unwrap();
        assert!(connected_keyboards(&ctx).await.unwrap().can_type());
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        run_worker(ctx.clone(), rx).await;
        assert!(!connected_keyboards(&ctx).await.unwrap().can_type());
        let d = ctx.store.get_device(&old.id).unwrap().unwrap();
        assert_eq!(d.trust, DeviceTrust::Trusted);
    }

    #[tokio::test]
    async fn keyboard_is_released_after_the_option_is_turned_off() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        let kb = dev(
            DeviceKind::Hid,
            "Clavier USB",
            &[("is_keyboard", "true"), ("built_in", "false")],
        );
        send(&ctx, &keyboard("Interne", "true"), DeviceChange::Connected).await;
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert_eq!(*monitors.seized.lock().unwrap(), vec![kb.id.clone()]);
        let k = connected_keyboards(&ctx).await.unwrap();
        assert_eq!(k.unapproved, vec!["Clavier USB".to_string()]);
        // High-risk mode turned off, then the keyboard approved.
        ctx.publish_config(Config::default());
        set_device_trust(&ctx, &kb.id, DeviceTrust::Trusted)
            .await
            .unwrap();
        assert!(monitors.seized.lock().unwrap().is_empty());
    }

    #[test]
    fn volume_notes() {
        assert_eq!(VolumeHold::NotHeld.note(true), "");
        assert!(VolumeHold::Unmounted
            .note(true)
            .contains("Volume démonté jusqu'à votre accord : approuvez-le puis rebranchez-le"));
        let failed = VolumeHold::Failed("occupé".into());
        assert!(failed.note(true).contains("(occupé)") && failed.note(true).contains("analyse"));
        assert!(!failed.note(false).contains("analyse"));
    }

    /// `diskutil` only exists on macOS: elsewhere, this covers the failure path (reported *and* scanned) and
    /// what is never unmounted.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn volumes_held_or_scanned() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, _) = ctx(root.path(), |c| c.devices.block_new_volumes = true);
        let cfg = ctx.config();
        let external = |id: &str, mount: &str, image: &str| {
            volume(
                id,
                &[
                    ("mount_point", mount),
                    ("device_identifier", "disk4s1"),
                    ("internal", "false"),
                    ("disk_image", image),
                ],
            )
        };
        let usb = external("vol:usb", "/Volumes/CLE", "false");
        let dmg = external("vol:dmg", "/Volumes/Installer", "true");
        // Only the unapproved physical one is concerned.
        let mut d = usb.clone();
        assert!(matches!(
            hold_volume(&ctx, &cfg, &mut d, false).await,
            VolumeHold::Failed(_)
        ));
        d.trust = DeviceTrust::Trusted;
        assert_eq!(
            hold_volume(&ctx, &cfg, &mut d, false).await,
            VolumeHold::NotHeld
        );
        let mut d = usb.clone();
        d.baseline = true;
        assert_eq!(
            hold_volume(&ctx, &cfg, &mut d, false).await,
            VolumeHold::NotHeld
        );
        let mut d = usb.clone();
        assert_eq!(
            hold_volume(&ctx, &Config::default(), &mut d, false).await,
            VolumeHold::NotHeld
        );

        let alerts = |id: &str| alerts(&ctx, id);
        send(&ctx, &usb, DeviceChange::Connected).await;
        send(&ctx, &dmg, DeviceChange::Connected).await;
        let a = alerts("vol:usb");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Medium);
        assert!(
            a[0].message.contains("Démontage impossible"),
            "{}",
            a[0].message
        );
        let a = alerts("vol:dmg");
        assert!(a.len() == 1 && !a[0].message.contains("émont"));
        // Both scanned.
        let jobs = ctx.store.list_jobs(10).unwrap();
        for m in ["/Volumes/CLE", "/Volumes/Installer"] {
            assert!(jobs.iter().any(|j| j.paths.contains(&m.to_string())), "{m}");
        }
        // Reported by a restarted daemon: already mounted, left alone, said once.
        let initial = |d: &DeviceInfo| DeviceEvent {
            device: d.clone(),
            change: DeviceChange::Connected,
            initial: true,
        };
        handle_event(&ctx, initial(&usb)).await;
        handle_event(&ctx, initial(&usb)).await;
        let a = alerts("vol:usb");
        assert_eq!(a.len(), 2);
        assert!(a[0].message.contains("déjà monté") && !a[0].message.contains("impossible"));
        assert_eq!(
            unapproved_volumes(&ctx).await.unwrap(),
            vec!["vol:usb".to_string()]
        );
        // A real connection is handled whatever the stored state says (here: still connected).
        send(&ctx, &usb, DeviceChange::Connected).await;
        assert_eq!(alerts("vol:usb").len(), 3);
        assert_eq!(alerts("vol:usb")[0].title, "Volume non approuvé reconnecté");
        // Unknown kind: never unmounted, scanned, said once.
        let raw = volume(
            "vol:raw",
            &[
                ("mount_point", "/Volumes/X"),
                ("mount_from", "/dev/disk9s1"),
                ("described", "false"),
            ],
        );
        send(&ctx, &raw, DeviceChange::Connected).await;
        send(&ctx, &raw, DeviceChange::Connected).await;
        let a = alerts("vol:raw");
        assert_eq!(a.len(), 1);
        assert!(a[0]
            .message
            .contains("Volume non identifié, resté accessible"));
        let jobs = ctx.store.list_jobs(10).unwrap();
        assert!(jobs
            .iter()
            .any(|j| j.paths.contains(&"/Volumes/X".to_string())));
    }
}
