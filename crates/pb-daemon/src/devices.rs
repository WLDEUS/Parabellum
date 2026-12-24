//! Devices: first-run baseline, alerts on new devices (BadUSB keyboards first), opt-in HID blocking,
//! volume auto-scan, trust decisions (trust / block / forget).

use crate::actions;
use crate::backends::{MountEntry, ScanOpts};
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
            let _guard = lock_devices();
            for mut d in s.list_devices(None)?.into_iter().filter(|d| d.connected) {
                d.connected = false;
                d.details.remove(MOUNT_POINTS);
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

/// Mounts (JSON list) of a volume mounted at several places: volumes with the same UUID are one device.
const MOUNT_POINTS: &str = "mount_points";
const MAX_MOUNT_POINTS: usize = 256;

/// Where a volume was seen mounted. The path alone does not identify it: a volume can be renamed, and another one
/// mounted there since.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Mount {
    point: String,
    from: Option<String>,
    fsid: Option<String>,
}

impl Mount {
    fn same_source(&self, o: &Mount) -> bool {
        self.from.is_some() && self.from == o.from && self.fsid == o.fsid
    }

    /// Where it is in the mount table now: same source and same file system, renamed or not.
    fn find<'a>(&self, table: &'a [MountEntry]) -> Option<&'a MountEntry> {
        let mut same = table.iter().filter(|e| {
            self.from.as_ref() == Some(&e.mount_from)
                && self.fsid.as_ref() == Some(&pb_monitor::devices::parse::fsid_text(e))
        });
        same.clone()
            .find(|e| e.mount_point.as_os_str() == self.point.as_str())
            .or_else(|| same.next())
    }
}

/// The mount a volume event is about.
fn mount_of(d: &DeviceInfo) -> Option<Mount> {
    let text = |k: &str| detail(d, &[k]).map(str::to_string);
    Some(Mount {
        point: mount_point(d)?,
        from: text("mount_from"),
        fsid: text("fsid"),
    })
}

/// Where a volume is mounted, the last one reported at the end.
fn mounts_of(d: &DeviceInfo) -> Vec<Mount> {
    detail(d, &[MOUNT_POINTS])
        .and_then(|v| serde_json::from_str(v).ok())
        .unwrap_or_else(|| mount_of(d).into_iter().collect())
}

fn set_mounts(d: &mut DeviceInfo, mounts: &[Mount]) {
    d.details.remove(MOUNT_POINTS);
    if let Some(last) = mounts.last() {
        d.details.insert("mount_point".into(), last.point.clone());
        for (key, value) in [("mount_from", &last.from), ("fsid", &last.fsid)] {
            match value {
                Some(v) => d.details.insert(key.into(), v.clone()),
                None => d.details.remove(key),
            };
        }
    }
    if mounts.len() > 1 {
        let skip = mounts.len().saturating_sub(MAX_MOUNT_POINTS);
        if let Ok(v) = serde_json::to_string(&mounts[skip..]) {
            d.details.insert(MOUNT_POINTS.into(), v);
        }
    }
}

/// Remove mounts that are no longer there; returns whether some are left.
fn forget_mounts(d: &mut DeviceInfo, gone: &[Mount]) -> bool {
    let mut left = mounts_of(d);
    left.retain(|m| !gone.iter().any(|g| g == m || g.same_source(m)));
    set_mounts(d, &left);
    !left.is_empty()
}

#[derive(Debug, PartialEq, Eq)]
enum Unmount {
    Done,
    /// This volume is not mounted (any more). What may be at its former place was left alone.
    Gone,
}

/// Unmount `mount` of the volume `dev` by force, after checking in the mount table that it is still this one:
/// force-unmounting another volume could lose data.
async fn unmount(ctx: &Arc<Ctx>, dev: &DeviceInfo, mount: &Mount) -> Result<Unmount, String> {
    let r = unmount_checked(ctx, dev, mount).await;
    if let (Ok(Unmount::Gone), Some(from), Some(fsid)) = (&r, &mount.from, &mount.fsid) {
        // Whatever is, or comes back, there with the same source must be reported again, and decided again.
        ctx.backends.monitors.mount_gone(from, fsid);
    }
    r
}

async fn unmount_checked(
    ctx: &Arc<Ctx>,
    dev: &DeviceInfo,
    mount: &Mount,
) -> Result<Unmount, String> {
    let monitors = &ctx.backends.monitors;
    let find = || match monitors.mounts() {
        Some(table) => Ok(mount.find(&table).cloned()),
        None => Err("table des montages illisible".to_string()),
    };
    if mount.from.is_none() || mount.fsid.is_none() {
        return Err("origine du volume inconnue".into());
    }
    let Some(found) = find()? else {
        return Ok(Unmount::Gone);
    };
    // Another volume may have got the same device node. Without a UUID, the id says nothing of that.
    let m = monitors.clone();
    let id = tokio::task::spawn_blocking(move || m.volume_id(&found))
        .await
        .ok()
        .flatten();
    if has_stable_id(dev) && id.is_some_and(|id| id != dev.id) {
        return Ok(Unmount::Gone);
    }
    let Some(found) = find()? else {
        return Ok(Unmount::Gone);
    };
    match monitors.unmount_volume(&found).await {
        Ok(()) => Ok(Unmount::Done),
        Err(_) if find() == Ok(None) => Ok(Unmount::Gone),
        Err(e) => Err(e),
    }
}

/// `false`: volume without a UUID, another one could get the same id. An approval would cover both.
fn has_stable_id(d: &DeviceInfo) -> bool {
    detail(d, &["stable_id"]) != Some("false")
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

/// A keyboard built into the Mac answers to this id, maybe beside an external one that copies it.
fn has_builtin_keyboard(d: &DeviceInfo) -> bool {
    is_keyboard(d) && (is_builtin(d) || truthy(detail(d, &["built_in_keyboard"])))
}

fn is_external_keyboard(d: &DeviceInfo) -> bool {
    is_keyboard(d) && !is_builtin(d)
}

/// External keyboard that nobody approved: what `devices.block_new_hid` blocks when it connects.
fn is_unapproved_keyboard(d: &DeviceInfo) -> bool {
    is_external_keyboard(d) && d.trust == DeviceTrust::Unknown && !d.baseline
}

/// External keyboard that the user approved (or that was there at the first run).
fn is_approved_keyboard(d: &DeviceInfo) -> bool {
    is_external_keyboard(d)
        && (d.trust == DeviceTrust::Trusted || (d.baseline && d.trust == DeviceTrust::Unknown))
}

/// Keyboards connected now: could the user still type if the unapproved ones were blocked?
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectedKeyboards {
    /// A built-in keyboard, never blocked.
    pub built_in: bool,
    /// At least one approved external keyboard.
    pub approved: bool,
    /// Their names.
    pub approved_names: Vec<String>,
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
    let add = |names: &mut Vec<String>, d: &DeviceInfo| {
        let name = display_name(d, "clavier sans nom");
        if !names.contains(&name) {
            names.push(name);
        }
    };
    for d in devices.iter().filter(|d| d.connected && is_keyboard(d)) {
        k.built_in |= has_builtin_keyboard(d);
        if is_approved_keyboard(d) {
            k.approved = true;
            add(&mut k.approved_names, d);
        } else if is_unapproved_keyboard(d) {
            add(&mut k.unapproved, d);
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
    detail(d, &["mount_from"]).is_some_and(pb_monitor::devices::parse::is_disk_source)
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

/// Held while a device record is read, changed and written: the user may decide about it from another task at
/// any time. Only taken on blocking threads (`Store::run`), never across an `.await`.
static DEVICE_WRITES: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_devices() -> std::sync::MutexGuard<'static, ()> {
    DEVICE_WRITES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Read, change and write a device record in one go. `f` gets the record as it is now and returns the one to
/// store, if any, with its answer.
async fn update_device<R: Send + 'static>(
    ctx: &Ctx,
    id: &str,
    f: impl FnOnce(Option<DeviceInfo>) -> (Option<DeviceInfo>, R) + Send + 'static,
) -> crate::store::Result<R> {
    let id = id.to_string();
    ctx.store
        .run(move |s| {
            let _guard = lock_devices();
            let (store, answer) = f(s.get_device(&id)?);
            if let Some(d) = store {
                // Full disk…: what is connected must be handled all the same.
                if let Err(e) = s.upsert_device(&d) {
                    tracing::error!(error = %e, "cannot store device");
                }
            }
            Ok(answer)
        })
        .await
}

/// The record as it is now, `None` when there is none (or it cannot be read).
async fn stored(ctx: &Ctx, id: &str) -> Option<DeviceInfo> {
    let id = id.to_string();
    ctx.store
        .run(move |s| s.get_device(&id))
        .await
        .ok()
        .flatten()
}

/// What `devices.block_new_volumes` did with a volume that has just been reported.
#[derive(Debug, PartialEq, Eq)]
enum VolumeHold {
    /// Not a volume to hold (or the option is off): scanned as usual.
    NotHeld,
    Unmounted,
    /// Unmounted, but the user approved it meanwhile.
    UnmountedApproved,
    /// Nothing is mounted any more: unplugged, or blocked by the user meanwhile.
    Gone,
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
            VolumeHold::NotHeld | VolumeHold::Gone => String::new(),
            VolumeHold::UnmountedApproved => {
                " Volume démonté pendant que vous l'approuviez : rebranchez-le pour l'utiliser.".into()
            }
            VolumeHold::Unmounted => {
                " Volume démonté jusqu'à votre accord : approuvez-le puis rebranchez-le.".into()
            }
            VolumeHold::Failed(e) => {
                format!(" Démontage impossible ({e}) : le volume reste accessible{scan}.")
            }
            VolumeHold::AlreadyMounted => format!(
                " Il était déjà monté, sous ce nom ou un autre : il n'a pas été démonté et reste accessible{scan}. Éjectez-le si vous ne le connaissez pas."
            ),
            VolumeHold::Unidentified => format!(
                " Volume non identifié, resté accessible : macOS n'a pas dit s'il s'agit d'un support externe{scan}. Éjectez-le si vous ne le connaissez pas."
            ),
        }
    }

    /// Dedupe key of its alert. `None`: always reported (a volume that should have been unmounted was not).
    fn alert_key(&self, id: &str) -> Option<String> {
        let what = match self {
            VolumeHold::NotHeld | VolumeHold::Gone | VolumeHold::Failed(_) => return None,
            VolumeHold::UnmountedApproved => "approved-late",
            VolumeHold::Unmounted => "unmounted",
            VolumeHold::AlreadyMounted => "already-mounted",
            VolumeHold::Unidentified => "unidentified",
        };
        Some(format!("volume-{what}:{id}"))
    }

    /// Something stays mounted, to be scanned.
    fn accessible(&self) -> bool {
        !matches!(
            self,
            VolumeHold::Unmounted | VolumeHold::UnmountedApproved | VolumeHold::Gone
        )
    }
}

/// [`VolumeHold::note`], without asking for an approval that cannot be given.
fn hold_note(hold: &VolumeHold, dev: &DeviceInfo, scanned: bool) -> String {
    match hold {
        VolumeHold::Unmounted if !has_stable_id(dev) => " Volume démonté.".into(),
        _ => hold.note(scanned),
    }
}

/// Unmount an unapproved external volume, unless it was there before monitoring started (`initial`). macOS has
/// already mounted it when the watcher reports it: it stays readable for a short moment before this takes
/// effect. `dev` gets the decision taken by the user meanwhile, if any.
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
    let mount = mount_of(dev);
    let result = match &mount {
        Some(m) => unmount(ctx, dev, m).await,
        None => Err("point de montage inconnu".into()),
    };
    let unmounted = result.is_ok();
    // The watcher only notices at its next snapshot. Everything else in the record is left as it is now.
    let now = update_device(ctx, &dev.id, move |d| {
        let Some(mut d) = d else {
            return (None, None);
        };
        if !unmounted {
            return (None, Some(d));
        }
        d.connected = forget_mounts(&mut d, mount.as_slice());
        (Some(d.clone()), Some(d))
    })
    .await;
    match now {
        Ok(Some(d)) => (dev.trust, dev.connected) = (d.trust, d.connected),
        Ok(None) => dev.connected = !unmounted,
        Err(e) => tracing::error!(error = %e, "cannot store device"),
    }
    match result {
        Ok(Unmount::Gone) => VolumeHold::Gone,
        Ok(Unmount::Done) => {
            tracing::warn!(device = %dev.id, "unapproved external volume unmounted");
            match dev.trust {
                DeviceTrust::Unknown => VolumeHold::Unmounted,
                DeviceTrust::Trusted => VolumeHold::UnmountedApproved,
                DeviceTrust::Blocked => VolumeHold::Gone,
            }
        }
        Err(e) => {
            tracing::warn!(device = %dev.id, error = %e, "cannot unmount external volume");
            if dev.trust == DeviceTrust::Unknown {
                VolumeHold::Failed(e)
            } else {
                VolumeHold::NotHeld
            }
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
    /// The user decided about it meanwhile, or it is no longer there.
    Settled,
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
    let result = block_hid(ctx, dev).await;
    let now = stored(ctx, &dev.id).await;
    if now
        .as_ref()
        .is_some_and(|d| !d.connected || !is_unapproved_keyboard(d))
    {
        if now.is_some_and(|d| d.trust == DeviceTrust::Trusted) {
            unblock_hid(ctx, &dev.id).await;
        }
        note_block(ctx, &dev.id, None);
        return KeyboardBlock::Settled;
    }
    match result {
        Ok(()) => KeyboardBlock::Blocked,
        // Only the built-in one is left under this id: the one that copied it was unplugged.
        Err(e) if e.code == ErrorCode::BadRequest && has_builtin_keyboard(dev) => {
            note_block(ctx, &dev.id, None);
            KeyboardBlock::Settled
        }
        Err(e) => {
            tracing::warn!(device = %dev.id, error = %e.message, "cannot block keyboard");
            KeyboardBlock::Failed(e.message)
        }
    }
}

fn block_failed_key(id: &str) -> String {
    format!("block-failed:{id}")
}

/// Alert, once an hour, that a device to block (`why`) is still usable.
async fn alert_block_failed(ctx: &Arc<Ctx>, dev: &DeviceInfo, why: &str, error: &str) {
    let key = block_failed_key(&dev.id);
    if alerted_with_key(ctx, &key).await {
        return;
    }
    let a = decision_alert(
        dev,
        Severity::High,
        if is_keyboard(dev) {
            "Clavier non bloqué"
        } else {
            "Périphérique non bloqué"
        },
        format!(
            "{} est connecté et reste utilisable : blocage impossible ({error}). {why} Débranchez-le s'il n'est pas à vous.",
            describe(dev)
        ),
    );
    actions::raise_alert(ctx, a, Some(key)).await;
}

const WHY_UNAPPROVED: &str = "Personne ne l'a approuvé.";
const WHY_BLOCKED: &str = "Vous aviez choisi de le bloquer.";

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
            KeyboardBlock::Failed(e) => alert_block_failed(ctx, d, WHY_UNAPPROVED, &e).await,
            _ => {}
        }
    }
}

async fn unblock_hid(ctx: &Arc<Ctx>, id: &str) {
    note_block(ctx, id, None);
    let m = ctx.backends.monitors.clone();
    let did = id.to_string();
    let res = tokio::task::spawn_blocking(move || m.unblock_hid(&did)).await;
    if let Ok(Err(e)) = res {
        tracing::warn!(device = %id, error = %e, "cannot unblock HID device");
    }
}

/// Remember that this keyboard could not be blocked (`None`: no longer the case), for `travel_status`.
fn note_block(ctx: &Ctx, id: &str, failed: Option<String>) {
    if ctx.travel.note_keyboard_block(id, failed) {
        ctx.status_dirty.notify_one();
    }
}

const NO_STABLE_ID_NOTE: &str = " Il ne peut pas être approuvé : macOS n'a pas donné d'identifiant propre à ce volume, un autre pourrait passer pour lui.";

/// Alert that asks the user to approve or block a device. A volume that could be mistaken for another one
/// cannot be approved.
fn decision_alert(dev: &DeviceInfo, severity: Severity, title: &str, message: String) -> Alert {
    let stable = has_stable_id(dev);
    let mut message = message;
    if !stable {
        message.push_str(NO_STABLE_ID_NOTE);
    }
    let mut a = actions::alert(AlertKind::Device, severity, title, message);
    a.device_id = Some(dev.id.clone());
    a.actions = vec![AlertAction::BlockDevice, AlertAction::Acknowledge];
    if stable {
        a.actions.insert(0, AlertAction::TrustDevice);
    }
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

/// What a connected device is to the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arrival {
    New,
    Known,
    /// Known without a keyboard function, it has one now: what was decided about it did not cover that.
    BecameKeyboard,
}

/// Complete a reported device with its record. HID interfaces are reported one after the other: a device once
/// seen as a keyboard stays one, even when its mouse is the first to show up. `in_window`: first-run baseline.
fn merge_arrival(
    prev: Option<DeviceInfo>,
    dev: &mut DeviceInfo,
    now: i64,
    in_window: impl FnOnce() -> bool,
) -> Arrival {
    dev.connected = true;
    dev.last_seen = now;
    let Some(prev) = prev else {
        dev.first_seen = now;
        dev.trust = DeviceTrust::Unknown;
        dev.baseline = in_window();
        return Arrival::New;
    };
    dev.first_seen = prev.first_seen;
    dev.trust = prev.trust;
    dev.baseline = prev.baseline;
    if dev.kind == DeviceKind::Volume && prev.connected {
        if let Some(new) = mount_of(dev) {
            let mut mounts = mounts_of(&prev);
            // Renamed, or its place taken: the former path is no longer its own.
            mounts.retain(|m| m.point != new.point && !m.same_source(&new));
            mounts.push(new);
            set_mounts(dev, &mounts);
        }
    }
    if !has_stable_id(dev) && dev.trust != DeviceTrust::Blocked {
        // Approved before that was refused: another volume could benefit from it.
        dev.trust = DeviceTrust::Unknown;
        dev.baseline = false;
    }
    if is_keyboard(&prev) && !is_keyboard(dev) {
        dev.details.insert("is_keyboard".into(), "true".into());
        dev.details
            .insert("built_in".into(), has_builtin_keyboard(&prev).to_string());
    }
    if is_external_keyboard(dev)
        && !is_external_keyboard(&prev)
        && dev.trust != DeviceTrust::Blocked
    {
        dev.trust = DeviceTrust::Unknown;
        dev.baseline = in_window();
        return Arrival::BecameKeyboard;
    }
    Arrival::Known
}

/// Another interface of a connected HID device that changes nothing to its record: not worth an event.
fn is_same_hid(prev: &DeviceInfo, dev: &DeviceInfo) -> bool {
    dev.kind == DeviceKind::Hid
        && prev.connected
        && prev.name == dev.name
        && is_keyboard(prev) == is_keyboard(dev)
        && is_builtin(prev) == is_builtin(dev)
        && has_builtin_keyboard(prev) == has_builtin_keyboard(dev)
}

/// Handle a device event from the watcher.
pub async fn handle_event(ctx: &Arc<Ctx>, ev: DeviceEvent) {
    let now = pb_core::now_ts();
    let initial = ev.initial;
    let mut dev = ev.device;
    let update_only = dev
        .details
        .remove(pb_monitor::devices::UPDATE_ONLY)
        .is_some();
    // DMGs mounted by the engine itself under tmp/ are not user devices.
    if dev.kind == DeviceKind::Volume
        && mount_point(&dev)
            .map(|m| std::path::Path::new(&m).starts_with(ctx.paths.tmp_dir()))
            .unwrap_or(false)
    {
        return;
    }
    if ev.change == DeviceChange::Disconnected {
        // The seizure ended with the device: plugged in again, it must be blocked again.
        if dev.kind == DeviceKind::Hid {
            unblock_hid(ctx, &dev.id).await;
        }
        let gone = update_device(ctx, &dev.id, move |d| {
            let d = d.map(|mut d| {
                d.connected = false;
                d.last_seen = now;
                d.details.remove(MOUNT_POINTS);
                d
            });
            (d.clone(), d)
        })
        .await;
        match gone {
            Ok(Some(d)) => publish(ctx, &d, DeviceChange::Disconnected),
            Ok(None) => {}
            Err(e) => tracing::error!(error = %e, "cannot store device"),
        }
        return;
    }
    let id = dev.id.clone();
    let (ctx2, reported) = (ctx.clone(), dev.clone());
    let merged = update_device(ctx, &id, move |prev| {
        let mut d = reported;
        let in_window = || baseline::in_window(&ctx2, baseline::Kind::Devices);
        let arrival = merge_arrival(prev.clone(), &mut d, now, in_window);
        let quiet = arrival == Arrival::Known && prev.as_ref().is_some_and(|p| is_same_hid(p, &d));
        (Some(d.clone()), (d, arrival, quiet))
    })
    .await;
    let (arrival, quiet) = match merged {
        Ok((d, arrival, quiet)) => {
            dev = d;
            (arrival, quiet)
        }
        Err(e) => {
            tracing::error!(error = %e, "device lookup failed");
            return;
        }
    };
    let change = match arrival {
        Arrival::New => DeviceChange::New,
        Arrival::Known | Arrival::BecameKeyboard => DeviceChange::Connected,
    };
    if !quiet {
        publish(ctx, &dev, change);
    }
    if arrival != Arrival::Known && dev.baseline {
        return;
    }
    if update_only && is_keyboard(&dev) && is_builtin(&dev) {
        // The external keyboard that used the id of the built-in one is gone, its seizure too.
        unblock_hid(ctx, &dev.id).await;
    }
    // Nothing was connected: no new decision. A volume that the user blocked must not be mounted, though.
    if update_only
        && arrival == Arrival::Known
        && (dev.kind != DeviceKind::Volume || dev.trust != DeviceTrust::Blocked)
    {
        return;
    }
    let cfg = ctx.config();
    // A keyboard that is always allowed shows up while the daemon starts: one reported before it may have been
    // left usable for lack of another.
    let review = starting(ctx) && (has_builtin_keyboard(&dev) || is_approved_keyboard(&dev));
    match arrival {
        Arrival::Known => on_known_device(ctx, &cfg, dev, initial, now).await,
        Arrival::New => {
            ctx.bump_stat(StatField::DevicesNew, 1).await;
            on_new_device(ctx, &cfg, dev, initial, "").await;
        }
        Arrival::BecameKeyboard => {
            // What was said about it no longer holds.
            resolve_alerts(ctx, &dev.id).await;
            let since = if now - dev.first_seen > 60 {
                " Cet appareil était connu sans fonction de clavier : ce que vous aviez décidé pour lui ne vaut pas pour ce clavier."
            } else {
                ""
            };
            on_new_device(ctx, &cfg, dev, initial, since).await;
        }
    }
    if review {
        review_keyboards(ctx, false).await;
    }
}

async fn on_known_device(
    ctx: &Arc<Ctx>,
    cfg: &Config,
    mut dev: DeviceInfo,
    initial: bool,
    now: i64,
) {
    match dev.trust {
        // The built-in keyboard, after an external one that used its id was blocked.
        DeviceTrust::Blocked if is_builtin(&dev) && is_keyboard(&dev) => {}
        DeviceTrust::Blocked => {
            if let Err(e) = enforce_block(ctx, &dev).await {
                tracing::warn!(device = %dev.id, error = %e.message, "cannot re-apply block");
                if stored(ctx, &dev.id)
                    .await
                    .is_none_or(|d| d.connected && d.trust == DeviceTrust::Blocked)
                {
                    alert_block_failed(ctx, &dev, WHY_BLOCKED, &e.message).await;
                }
            } else if !recently_alerted(ctx, &dev.id, now).await {
                let mut a = actions::alert(
                    AlertKind::Device,
                    Severity::Medium,
                    "Périphérique bloqué reconnecté",
                    format!("{} a été reconnecté ; il reste bloqué.", describe(&dev)),
                );
                a.device_id = Some(dev.id.clone());
                a.actions = vec![AlertAction::TrustDevice, AlertAction::Acknowledge];
                if !has_stable_id(&dev) {
                    // Would be refused.
                    a.actions.retain(|x| *x != AlertAction::TrustDevice);
                }
                actions::raise_alert(ctx, a, None).await;
            }
        }
        DeviceTrust::Unknown => {
            if cfg.devices.block_new_hid && is_unapproved_keyboard(&dev) {
                match block_new_keyboard(ctx, &dev).await {
                    KeyboardBlock::OnlyKeyboard if starting(ctx) => review_later(ctx),
                    KeyboardBlock::OnlyKeyboard => alert_only_keyboard(ctx, &dev).await,
                    KeyboardBlock::Failed(e) => {
                        alert_block_failed(ctx, &dev, WHY_UNAPPROVED, &e).await
                    }
                    KeyboardBlock::Blocked | KeyboardBlock::Settled => {}
                }
            }
            let hold = hold_volume(ctx, cfg, &mut dev, initial).await;
            let key = hold.alert_key(&dev.id);
            let report = match (&hold, &key) {
                (VolumeHold::NotHeld | VolumeHold::Gone, _) => false,
                (_, Some(k)) => !alerted_with_key(ctx, k).await,
                (_, None) => true,
            };
            if report {
                let (title, what) = if initial {
                    ("Volume non approuvé déjà monté", "est branché")
                } else {
                    ("Volume non approuvé reconnecté", "a été reconnecté")
                };
                let note = hold_note(&hold, &dev, cfg.devices.scan_volumes);
                let message = format!("{} {what}.{note}", describe(&dev));
                raise_volume_alert(ctx, &dev, &hold, title, Severity::Medium, message, key).await;
            }
            if hold.accessible() {
                maybe_scan_volume(ctx, cfg, &dev).await;
            }
        }
        DeviceTrust::Trusted => maybe_scan_volume(ctx, cfg, &dev).await,
    }
}

/// Alert about a volume that has just been reported, without asking for a decision already taken.
async fn raise_volume_alert(
    ctx: &Arc<Ctx>,
    dev: &DeviceInfo,
    hold: &VolumeHold,
    title: &str,
    severity: Severity,
    message: String,
    key: Option<String>,
) {
    let a = if *hold == VolumeHold::UnmountedApproved {
        let mut a = actions::alert(
            AlertKind::Device,
            Severity::Low,
            "Volume à rebrancher",
            message,
        );
        a.device_id = Some(dev.id.clone());
        a.actions = vec![AlertAction::Acknowledge];
        a
    } else {
        decision_alert(dev, severity, title, message)
    };
    actions::raise_alert(ctx, a, key).await;
}

/// First connection of a device, or of a keyboard function it did not have (`more` says so in the alert).
async fn on_new_device(
    ctx: &Arc<Ctx>,
    cfg: &Config,
    mut dev: DeviceInfo,
    initial: bool,
    more: &str,
) {
    let mut block_note = String::new();
    let mut key = None;
    if cfg.devices.block_new_hid && is_unapproved_keyboard(&dev) {
        match block_new_keyboard(ctx, &dev).await {
            KeyboardBlock::Blocked => block_note = " Saisie bloquée jusqu'à votre accord.".into(),
            KeyboardBlock::Failed(e) => {
                block_note = format!(" Blocage impossible, il reste utilisable : {e}.");
                key = Some(block_failed_key(&dev.id));
            }
            KeyboardBlock::OnlyKeyboard if starting(ctx) => review_later(ctx),
            KeyboardBlock::OnlyKeyboard => {
                block_note = ONLY_KEYBOARD_NOTE.into();
                key = Some(format!("keyboard-usable:{}", dev.id));
            }
            // Decided already, or gone with nothing left to decide now: it is in « Périphériques ».
            KeyboardBlock::Settled => return,
        }
    }
    let left_usable = key.is_some();
    let hold = hold_volume(ctx, cfg, &mut dev, initial).await;
    key = key.or_else(|| hold.alert_key(&dev.id));
    let severity = new_device_severity(cfg, &dev).map(|s| match hold {
        VolumeHold::NotHeld | VolumeHold::Gone => s,
        // The user has something to decide.
        _ => s.max(Severity::Medium),
    });
    // Said even when alerts about new keyboards are off.
    let severity = if left_usable {
        Some(Severity::High)
    } else {
        severity
    };
    let decided = dev.trust != DeviceTrust::Unknown && hold != VolumeHold::UnmountedApproved;
    if let Some(severity) = severity.filter(|_| !decided) {
        let (title, msg) = if is_keyboard(&dev) {
            (
                "Nouveau clavier connecté",
                format!(
                    "{} vient d'apparaître.{more} Si vous n'avez pas branché de clavier, il peut s'agir d'une attaque BadUSB.{block_note}",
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
                    hold_note(&hold, &dev, cfg.devices.scan_volumes)
                ),
            )
        } else {
            (
                "Nouveau périphérique",
                format!("{} détecté pour la première fois.", describe(&dev)),
            )
        };
        raise_volume_alert(ctx, &dev, &hold, title, severity, msg, key).await;
    }
    if hold.accessible() {
        maybe_scan_volume(ctx, cfg, &dev).await;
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
    let r = tokio::task::spawn_blocking(move || m.block_hid(&d))
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))
        .and_then(|r| r.map_err(IpcError::from));
    if is_keyboard(dev) {
        let failed = r.is_err().then(|| display_name(dev, "clavier sans nom"));
        note_block(ctx, &dev.id, failed);
    }
    r
}

async fn enforce_block(ctx: &Arc<Ctx>, dev: &DeviceInfo) -> Result<(), IpcError> {
    match dev.kind {
        // Absent: there is nothing to seize, it is blocked when it connects.
        DeviceKind::Hid if dev.connected => block_hid(ctx, dev).await,
        DeviceKind::Volume if dev.connected => {
            let (mut error, mut gone) = (None, Vec::new());
            for m in mounts_of(dev) {
                match unmount(ctx, dev, &m).await {
                    Ok(Unmount::Done) => {}
                    Ok(Unmount::Gone) => gone.push(m),
                    Err(e) => error = Some(e),
                }
            }
            if !gone.is_empty() {
                let r = update_device(ctx, &dev.id, move |d| {
                    let d = d.map(|mut d| {
                        forget_mounts(&mut d, &gone);
                        d
                    });
                    (d, ())
                });
                if let Err(e) = r.await {
                    tracing::error!(error = %e, "cannot store device");
                }
            }
            error.map_or(Ok(()), |e| Err(IpcError::new(ErrorCode::Unavailable, e)))
        }
        // Others: remembered; reconnections raise an alert.
        _ => Ok(()),
    }
}

/// Close the open alerts about a device.
async fn resolve_alerts(ctx: &Arc<Ctx>, id: &str) {
    let id = id.to_string();
    let open = ctx
        .store
        .run(move |s| s.open_alerts_by(AlertKey::Device(&id)))
        .await
        .unwrap_or_default();
    for mut a in open {
        a.status = AlertStatus::Resolved;
        a.actions.clear();
        let _ = actions::save_alert(ctx, &a).await;
    }
}

/// Trust / block / forget (`unknown`) a device.
pub async fn set_device_trust(
    ctx: &Arc<Ctx>,
    id: &str,
    trust: DeviceTrust,
) -> Result<DeviceInfo, IpcError> {
    let answer = update_device(ctx, id, move |d| match d {
        None => (None, None),
        Some(d) if trust == DeviceTrust::Trusted && !has_stable_id(&d) => (None, Some(Err(()))),
        Some(mut d) => {
            d.trust = trust;
            (Some(d.clone()), Some(Ok(d)))
        }
    });
    let dev = answer
        .await?
        .ok_or_else(|| {
            IpcError::new(
                ErrorCode::NotFound,
                format!("périphérique {id} introuvable"),
            )
        })?
        .map_err(|()| {
            IpcError::new(
                ErrorCode::BadRequest,
                "Ce volume ne peut pas être approuvé : macOS n'a pas donné d'identifiant propre à ce volume, un autre pourrait passer pour lui.",
            )
        })?;
    resolve_alerts(ctx, &dev.id).await;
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
                approved_names: vec![],
                unapproved: vec!["Key[31mchron".into(), "clavier sans nom".into()],
            }
        );
    }

    type Hook = Box<dyn Fn() + Send>;

    /// Monitors recording which keyboards are seized. As a naive blocker would, it does nothing for a device
    /// it already holds: one plugged in again types unless it was released first.
    #[derive(Default)]
    struct FakeMonitors {
        seized: std::sync::Mutex<Vec<String>>,
        /// Plugged in and able to type.
        typing: std::sync::Mutex<Vec<String>>,
        block_error: std::sync::Mutex<Option<String>>,
        /// Mount table; `None` = unreadable.
        table: std::sync::Mutex<Option<Vec<MountEntry>>>,
        /// Id of the volume now behind a source, if `diskutil` tells.
        now_there: std::sync::Mutex<Option<String>>,
        /// Unmounting works, and what was unmounted.
        unmounts: std::sync::Mutex<Option<Vec<String>>>,
        /// Sources to report again.
        gone: std::sync::Mutex<Vec<String>>,
        /// Runs while a device is being blocked or unmounted.
        meanwhile: std::sync::Mutex<Option<Hook>>,
    }

    impl FakeMonitors {
        fn run_meanwhile(&self) {
            if let Some(f) = self.meanwhile.lock().unwrap().take() {
                f();
            }
        }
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
            self.run_meanwhile();
            if let Some(e) = self.block_error.lock().unwrap().clone() {
                return Err(crate::backends::BackendError::Unavailable(e));
            }
            let mut seized = self.seized.lock().unwrap();
            if !seized.contains(&device.id) {
                seized.push(device.id.clone());
                self.typing.lock().unwrap().retain(|d| *d != device.id);
            }
            Ok(())
        }
        fn mounts(&self) -> Option<Vec<MountEntry>> {
            self.table.lock().unwrap().clone()
        }
        fn volume_id(&self, _mount: &MountEntry) -> Option<String> {
            self.now_there.lock().unwrap().clone()
        }
        fn mount_gone(&self, mount_from: &str, _fsid: &str) {
            self.gone.lock().unwrap().push(mount_from.into());
        }
        async fn unmount_volume(&self, mount: &MountEntry) -> Result<(), String> {
            self.run_meanwhile();
            match self.unmounts.lock().unwrap().as_mut() {
                Some(done) => {
                    done.push(mount.mount_point.to_string_lossy().into_owned());
                    if let Some(t) = self.table.lock().unwrap().as_mut() {
                        t.retain(|m| m != mount);
                    }
                    Ok(())
                }
                None => Err("refusé".into()),
            }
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

    /// The user decides about `id` while the daemon is busy with it.
    fn decide_meanwhile(ctx: &Ctx, monitors: &FakeMonitors, id: &str, trust: DeviceTrust) {
        let (store, id) = (ctx.store.clone(), id.to_string());
        *monitors.meanwhile.lock().unwrap() = Some(Box::new(move || {
            let mut d = store.get_device(&id).unwrap().unwrap();
            d.trust = trust;
            store.upsert_device(&d).unwrap();
        }));
    }

    fn record(ctx: &Ctx, id: &str) -> DeviceInfo {
        ctx.store.get_device(id).unwrap().unwrap()
    }

    #[tokio::test]
    async fn a_blocked_keyboard_is_blocked_again_when_replugged() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        let ctx = settled(ctx);
        send(&ctx, &keyboard("Interne", "true"), DeviceChange::Connected).await;
        let kb = keyboard("Piégé", "false");
        for trust in [DeviceTrust::Unknown, DeviceTrust::Blocked] {
            for _ in 0..2 {
                monitors.typing.lock().unwrap().push(kb.id.clone());
                send(&ctx, &kb, DeviceChange::Connected).await;
                assert!(monitors.typing.lock().unwrap().is_empty(), "{trust:?}");
                send(&ctx, &kb, DeviceChange::Disconnected).await;
                assert!(monitors.seized.lock().unwrap().is_empty());
            }
            // Decided while it is unplugged: nothing to seize, no error.
            set_device_trust(&ctx, &kb.id, DeviceTrust::Blocked)
                .await
                .unwrap();
            assert!(monitors.seized.lock().unwrap().is_empty());
            assert_eq!(record(&ctx, &kb.id).trust, DeviceTrust::Blocked);
        }
    }

    #[tokio::test]
    async fn a_mouse_that_becomes_a_keyboard_must_be_approved_again() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        let ctx = settled(ctx);
        send(&ctx, &keyboard("Interne", "true"), DeviceChange::Connected).await;
        let kb = keyboard("Composite", "false");
        let mut mouse = kb.clone();
        mouse.details.insert("is_keyboard".into(), "false".into());
        send(&ctx, &mouse, DeviceChange::Connected).await;
        assert!(monitors.seized.lock().unwrap().is_empty());
        set_device_trust(&ctx, &mouse.id, DeviceTrust::Trusted)
            .await
            .unwrap();
        // Second interface.
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert_eq!(*monitors.seized.lock().unwrap(), vec![kb.id.clone()]);
        assert_eq!(record(&ctx, &kb.id).trust, DeviceTrust::Unknown);
        let open = |id: &str| {
            alerts(&ctx, id)
                .into_iter()
                .filter(|a| a.status == AlertStatus::Open)
                .collect::<Vec<_>>()
        };
        let a = open(&kb.id);
        assert!(a.len() == 1 && a[0].severity == Severity::High);
        assert_eq!(a[0].title, "Nouveau clavier connecté");
        // Third one, then the mouse first after a restart: nothing new.
        for d in [&kb, &mouse, &kb] {
            send(&ctx, d, DeviceChange::Connected).await;
        }
        assert_eq!(alerts(&ctx, &kb.id).len(), 2);
        assert!(is_keyboard(&record(&ctx, &kb.id)));
        // Approved as a keyboard: the order of its interfaces no longer matters.
        set_device_trust(&ctx, &kb.id, DeviceTrust::Trusted)
            .await
            .unwrap();
        for d in [&mouse, &kb] {
            send(&ctx, d, DeviceChange::Disconnected).await;
            send(&ctx, d, DeviceChange::Connected).await;
        }
        assert!(monitors.seized.lock().unwrap().is_empty());
        assert_eq!(record(&ctx, &kb.id).trust, DeviceTrust::Trusted);
        assert!(open(&kb.id).is_empty());
    }

    #[test]
    fn interfaces_and_the_first_run_baseline() {
        let kb = keyboard("K", "false");
        let mut mouse = kb.clone();
        mouse.details.insert("is_keyboard".into(), "false".into());
        mouse.baseline = true;
        for in_window in [true, false] {
            let mut d = kb.clone();
            let a = merge_arrival(Some(mouse.clone()), &mut d, 5, || in_window);
            assert_eq!(a, Arrival::BecameKeyboard);
            assert_eq!(d.baseline, in_window);
        }
        // A built-in keyboard seen through its trackpad first stays built in.
        let internal = keyboard("Interne", "true");
        let mut pad = mouse.clone();
        assert_eq!(
            merge_arrival(Some(internal.clone()), &mut pad, 5, || false),
            Arrival::Known
        );
        assert!(is_keyboard(&pad) && is_builtin(&pad));
        // Blocked stays blocked.
        mouse.trust = DeviceTrust::Blocked;
        let mut d = kb;
        assert_eq!(
            merge_arrival(Some(mouse), &mut d, 5, || false),
            Arrival::Known
        );
        assert_eq!(d.trust, DeviceTrust::Blocked);
    }

    #[tokio::test]
    async fn a_failed_block_is_said_each_time_but_not_repeated() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| {
            c.devices.block_new_hid = true;
            c.devices.alert_new_hid = false;
        });
        let ctx = settled(ctx);
        send(&ctx, &keyboard("Interne", "true"), DeviceChange::Connected).await;
        let kb = keyboard("USB", "false");
        send(&ctx, &kb, DeviceChange::Connected).await;
        assert!(alerts(&ctx, &kb.id).is_empty(), "blocked, alerts are off");
        *monitors.block_error.lock().unwrap() = Some("refusé".into());
        for _ in 0..2 {
            send(&ctx, &kb, DeviceChange::Connected).await;
            review_keyboards(&ctx, true).await;
        }
        let a = alerts(&ctx, &kb.id);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::High);
        assert!(a[0].message.contains("(refusé)") && a[0].message.contains("utilisable"));
        assert!(!ctx.travel.note_keyboard_block(&kb.id, Some("USB".into())));
        // Never seen: same thing, even with alerts off.
        let other = keyboard("Autre", "false");
        send(&ctx, &other, DeviceChange::Connected).await;
        send(&ctx, &other, DeviceChange::Connected).await;
        let a = alerts(&ctx, &other.id);
        assert!(a.len() == 1 && a[0].severity == Severity::High);
        // Blocked by the user: never said to be blocked when it is not.
        let mut refused = keyboard("Refusé", "false");
        refused.trust = DeviceTrust::Blocked;
        ctx.store.upsert_device(&refused).unwrap();
        send(&ctx, &refused, DeviceChange::Connected).await;
        let a = alerts(&ctx, &refused.id);
        assert!(a.len() == 1 && a[0].title == "Clavier non bloqué");
        // Approved while the attempt was failing: nothing to say.
        let mine = keyboard("Le mien", "false");
        decide_meanwhile(&ctx, &monitors, &mine.id, DeviceTrust::Trusted);
        send(&ctx, &mine, DeviceChange::Connected).await;
        assert!(alerts(&ctx, &mine.id).is_empty());
        assert_eq!(record(&ctx, &mine.id).trust, DeviceTrust::Trusted);
        // Gone: no longer in the travel status.
        send(&ctx, &kb, DeviceChange::Disconnected).await;
        assert!(!ctx.travel.note_keyboard_block(&kb.id, None));
    }

    fn entry(point: &str, from: &str, fsid: i32) -> MountEntry {
        MountEntry {
            mount_point: point.into(),
            mount_from: from.into(),
            fstype: "exfat".into(),
            flags: 0,
            fsid: [fsid, 0],
        }
    }

    fn set_table(monitors: &FakeMonitors, table: &[MountEntry]) {
        *monitors.table.lock().unwrap() = Some(table.to_vec());
    }

    /// Volume of [`entry`]`(mount, "/dev/disk" + last letter of its path, 1)`.
    fn usb_volume(id: &str, mount: &str) -> DeviceInfo {
        let from = source(mount);
        volume(
            id,
            &[
                ("mount_point", mount),
                ("mount_from", &from),
                ("fsid", "1:0"),
                ("device_identifier", "disk4s1"),
                ("internal", "false"),
                ("disk_image", "false"),
            ],
        )
    }

    fn source(mount: &str) -> String {
        format!("/dev/disk{}", mount.chars().last().unwrap())
    }

    fn mounted(monitors: &FakeMonitors, mounts: &[&str]) {
        let table: Vec<_> = mounts.iter().map(|m| entry(m, &source(m), 1)).collect();
        set_table(monitors, &table);
    }

    #[tokio::test]
    async fn a_path_taken_over_by_another_volume_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_volumes = true);
        *monitors.unmounts.lock().unwrap() = Some(vec![]);
        let done = || std::mem::take(monitors.unmounts.lock().unwrap().as_mut().unwrap());
        let a = usb_volume("vol:u", "/Volumes/A");
        let other = entry("/Volumes/A", "/dev/disk9", 1);
        // Gone before it could be held, another volume took its place.
        set_table(&monitors, std::slice::from_ref(&other));
        send(&ctx, &a, DeviceChange::Connected).await;
        assert!(done().is_empty());
        let gone = || std::mem::take(&mut *monitors.gone.lock().unwrap());
        assert_eq!(gone(), ["/dev/diskA"]);
        // Renamed before it could be held: followed.
        set_table(
            &monitors,
            &[other.clone(), entry("/Volumes/B", "/dev/diskA", 1)],
        );
        send(&ctx, &a, DeviceChange::Connected).await;
        assert_eq!(done(), ["/Volumes/B"]);
        assert!(gone().is_empty());
        // Same source, other file system id or other volume: not this one.
        set_table(&monitors, &[entry("/Volumes/A", "/dev/diskA", 2)]);
        send(&ctx, &a, DeviceChange::Connected).await;
        mounted(&monitors, &["/Volumes/A"]);
        *monitors.now_there.lock().unwrap() = Some("vol:autre".into());
        send(&ctx, &a, DeviceChange::Connected).await;
        assert!(done().is_empty());
        assert_eq!(gone(), ["/dev/diskA", "/dev/diskA"], "reported again");
        *monitors.now_there.lock().unwrap() = Some("vol:u".into());

        // Renamed once accepted (option off), then blocked by hand: the former path is forgotten.
        ctx.publish_config(Config::default());
        send(&ctx, &a, DeviceChange::Connected).await;
        let mut b = a.clone();
        b.details.insert("mount_point".into(), "/Volumes/B".into());
        b.details
            .insert(pb_monitor::devices::UPDATE_ONLY.into(), "true".into());
        let mut cfg = Config::default();
        cfg.devices.block_new_volumes = true;
        ctx.publish_config(cfg);
        let table = [other, entry("/Volumes/B", "/dev/diskA", 1)];
        set_table(&monitors, &table);
        send(&ctx, &b, DeviceChange::Connected).await;
        assert!(done().is_empty(), "a rename is not a connection");
        let d = record(&ctx, "vol:u");
        assert_eq!(d.details["mount_point"], "/Volumes/B");
        assert!(!d.details.contains_key(MOUNT_POINTS));
        assert!(!d.details.contains_key(pb_monitor::devices::UPDATE_ONLY));
        set_device_trust(&ctx, "vol:u", DeviceTrust::Blocked)
            .await
            .unwrap();
        assert_eq!(done(), ["/Volumes/B"]);
        assert_eq!(monitors.table.lock().unwrap().as_deref(), Some(&table[..1]));
        // Table unreadable: nothing is unmounted blindly.
        *monitors.table.lock().unwrap() = None;
        assert!(set_device_trust(&ctx, "vol:u", DeviceTrust::Blocked)
            .await
            .is_err());
        assert!(done().is_empty());
    }

    #[tokio::test]
    async fn a_copy_of_the_built_in_keyboard_is_blocked() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_hid = true);
        let ctx = settled(ctx);
        let seized = || monitors.seized.lock().unwrap().clone();
        let own = keyboard("Interne", "true");
        send(&ctx, &own, DeviceChange::Connected).await;
        // As merged by the watcher.
        let mut mixed = keyboard("Interne", "false");
        mixed
            .details
            .insert("built_in_keyboard".into(), "true".into());
        for round in 0..2 {
            send(&ctx, &mixed, DeviceChange::Connected).await;
            assert_eq!(seized(), vec![own.id.clone()]);
            let k = connected_keyboards(&ctx).await.unwrap();
            assert!(k.built_in && k.unapproved.len() == 1);
            assert!(!alerts(&ctx, &own.id)
                .iter()
                .any(|a| a.message.contains("reste utilisable")));
            // Any other new keyboard is blocked too.
            let other = keyboard(&format!("Autre {round}"), "false");
            send(&ctx, &other, DeviceChange::Connected).await;
            assert!(seized().contains(&other.id));
            send(&ctx, &other, DeviceChange::Disconnected).await;
            // The copy leaves: the record is the built-in keyboard again, free.
            let mut left = own.clone();
            left.details
                .insert(pb_monitor::devices::UPDATE_ONLY.into(), "true".into());
            send(&ctx, &left, DeviceChange::Connected).await;
            assert!(seized().is_empty());
            let k = connected_keyboards(&ctx).await.unwrap();
            assert!(k.built_in && k.unapproved.is_empty());
            // Even approved, the copy is not covered next time.
            set_device_trust(&ctx, &own.id, DeviceTrust::Trusted)
                .await
                .unwrap();
        }
        // Daemon stopped while the copy was there: the trackpad alone does not make it external again.
        let mut pad = own.clone();
        pad.details.insert("is_keyboard".into(), "false".into());
        assert_eq!(
            merge_arrival(Some(mixed), &mut pad, 5, || false),
            Arrival::Known
        );
        assert!(is_builtin(&pad) && is_keyboard(&pad));
    }

    #[tokio::test]
    async fn every_mount_of_a_volume_is_held() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_volumes = true);
        *monitors.unmounts.lock().unwrap() = Some(vec![]);
        let (a, b) = (
            usb_volume("vol:u", "/Volumes/A"),
            usb_volume("vol:u", "/Volumes/B"),
        );
        mounted(&monitors, &["/Volumes/A", "/Volumes/B"]);
        send(&ctx, &a, DeviceChange::Connected).await;
        send(&ctx, &b, DeviceChange::Connected).await;
        let done = || std::mem::take(monitors.unmounts.lock().unwrap().as_mut().unwrap());
        assert_eq!(done(), ["/Volumes/A", "/Volumes/B"]);
        assert_eq!(alerts(&ctx, "vol:u").len(), 1, "said once");
        assert!(!record(&ctx, "vol:u").connected);
        // Blocked by hand: both.
        mounted(&monitors, &["/Volumes/A", "/Volumes/B"]);
        ctx.publish_config(Config::default());
        send(&ctx, &a, DeviceChange::Connected).await;
        send(&ctx, &b, DeviceChange::Connected).await;
        assert!(done().is_empty());
        set_device_trust(&ctx, "vol:u", DeviceTrust::Blocked)
            .await
            .unwrap();
        assert_eq!(done(), ["/Volumes/A", "/Volumes/B"]);
        send(&ctx, &a, DeviceChange::Disconnected).await;
        assert!(!record(&ctx, "vol:u").details.contains_key(MOUNT_POINTS));
    }

    #[tokio::test]
    async fn a_decision_taken_during_the_unmount_is_kept() {
        for (trust, known, works) in [
            (DeviceTrust::Trusted, false, true),
            (DeviceTrust::Trusted, true, true),
            (DeviceTrust::Trusted, true, false),
            (DeviceTrust::Blocked, true, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_volumes = true);
            *monitors.unmounts.lock().unwrap() = works.then(Vec::new);
            mounted(&monitors, &["/Volumes/A"]);
            let v = usb_volume("vol:u", "/Volumes/A");
            if known {
                let mut old = v.clone();
                old.connected = false;
                ctx.store.upsert_device(&old).unwrap();
            }
            decide_meanwhile(&ctx, &monitors, "vol:u", trust);
            send(&ctx, &v, DeviceChange::Connected).await;
            let d = record(&ctx, "vol:u");
            assert_eq!((d.trust, d.connected), (trust, !works));
            let a = alerts(&ctx, "vol:u");
            if trust == DeviceTrust::Trusted && works {
                assert!(a.len() == 1 && a[0].actions == [AlertAction::Acknowledge]);
                assert!(a[0].message.contains("rebranchez-le"));
            } else {
                assert!(a.is_empty(), "{a:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_volume_without_identifier_cannot_be_approved_from_its_alert() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, monitors) = ctx(root.path(), |c| c.devices.block_new_volumes = true);
        *monitors.unmounts.lock().unwrap() = Some(vec![]);
        let mut v = usb_volume("vol:disk4s1:CLE", "/Volumes/CLE");
        mounted(&monitors, &["/Volumes/CLE"]);
        send(&ctx, &v, DeviceChange::Connected).await;
        assert!(alerts(&ctx, &v.id)[0]
            .actions
            .contains(&AlertAction::TrustDevice));
        v.id = "vol:disk4s1:AUTRE".into();
        v.details.insert("stable_id".into(), "false".into());
        mounted(&monitors, &["/Volumes/CLE"]);
        send(&ctx, &v, DeviceChange::Connected).await;
        let a = &alerts(&ctx, &v.id)[0];
        assert!(!a.actions.contains(&AlertAction::TrustDevice));
        assert!(a.actions.contains(&AlertAction::BlockDevice));
        assert!(a.message.contains("ne peut pas être approuvé"));
        assert!(!a.message.contains("approuvez-le"), "{}", a.message);
        // Nor from the device list.
        let e = set_device_trust(&ctx, &v.id, DeviceTrust::Trusted)
            .await
            .unwrap_err();
        assert!(e.code == ErrorCode::BadRequest && e.message.contains("ne peut pas être approuvé"));
        assert_eq!(record(&ctx, &v.id).trust, DeviceTrust::Unknown);
        // Approved by an older version: until it is seen again.
        let mut old = v.clone();
        old.details.remove("stable_id");
        ctx.store.upsert_device(&old).unwrap();
        let d = set_device_trust(&ctx, &v.id, DeviceTrust::Trusted).await;
        assert_eq!(d.unwrap().trust, DeviceTrust::Trusted);
        send(&ctx, &v, DeviceChange::Connected).await;
        assert_eq!(record(&ctx, &v.id).trust, DeviceTrust::Unknown);
    }
}
