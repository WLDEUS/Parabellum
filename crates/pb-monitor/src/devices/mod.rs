//! [`DeviceWatcher`]: volumes, USB / HID / Thunderbolt (IOKit), Bluetooth, network interfaces and
//! known Wi-Fi networks, reported as `MonitorEvent::Device(DeviceEvent { change: Connected |
//! Disconnected })`. At startup every present device is reported `Connected`; the daemon turns
//! unknown devices into `New` and owns trust / baseline / alerts. Devices of the first snapshot of a source
//! (volumes, network, Bluetooth, Wi-Fi, ioreg) carry `initial`: they were there before the watcher.
//!
//! Device ids (stable across reboots): `vol:<volume uuid>`, `usb:<vid>:<pid>:<serial|loc-…>`,
//! `hid:<vid>:<pid>:<serial|loc-…>`, `tb:<switch uid>`, `bt:<address>`, `net:<bsd name>:<mac>`,
//! `wifi:<ssid>`. Useful `details` keys: volumes `mount_point`, `protocol`, `filesystem`,
//! `internal`, `disk_image` (or `described` = `false` when diskutil could not tell), `stable_id` = `false`
//! when the volume has no UUID; HID `is_keyboard`, `built_in`, `usage_page`, `usage`; USB
//! `interface_classes`, `has_hid`, `has_storage`, `built_in`; Thunderbolt `depth`, `built_in`.
//!
//! One `Connected` per mount of a volume (two can share an id) and per HID interface of a device, each time with
//! what is known of the whole device; one `Disconnected`, when the last mount or interface is gone. A mounted
//! volume that was renamed, or a HID device that lost one of its interfaces, gives a `Connected` marked
//! [`UPDATE_ONLY`]: the record changes, nothing new was connected.
//!
//! Resource use: IOKit notifications and FSEvents are event-driven; the only polls are
//! `getifaddrs` every 15 s, `getfsstat` every 30 s (both cheap syscalls) and `system_profiler
//! SPBluetoothDataType` every 15 min. `diskutil` runs once per new mount (again, at growing intervals, while it
//! fails), `networksetup` only when the interface list changes.

pub mod parse;
pub mod sys;

mod hid_block;
#[cfg(target_os = "macos")]
mod iokit;

pub use hid_block::HidBlocker;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CStr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pb_core::events::MonitorEvent;
use pb_core::model::{DeviceChange, DeviceEvent, DeviceInfo, DeviceKind};
use plist::Dictionary;
use tokio::sync::mpsc;

use crate::util::{
    is_shutdown, read_file_bounded, run_command_ok, send_health, sleep_or_shutdown, wait_shutdown,
    Backoff,
};
use crate::{volume_trigger, MonitorContext, MONITOR_DEVICES};
use parse::{
    hid_from_props, new_device, parse_bluetooth_prefs, parse_diskutil_info, parse_ioreg_archive,
    parse_known_networks, parse_mobile_bluetooth_devices, parse_networksetup_ports,
    parse_system_profiler_bluetooth, parse_system_profiler_thunderbolt, select_mounts,
    thunderbolt_from_props, usb_from_props, volume_from_diskutil, volume_from_mount,
};
use sys::{LinkInterface, MountEntry, VOLUME_ROOTS};

const DISKUTIL: &str = "/usr/sbin/diskutil";
const DISKUTIL_TIMEOUT: Duration = Duration::from_secs(15);
const DISKUTIL_RETRY_PAUSE: Duration = Duration::from_millis(500);
/// Total time `diskutil` may take in one refresh, whatever the number of volumes.
const DISKUTIL_BUDGET: Duration = Duration::from_secs(20);
/// Refreshes in a row that try to describe a volume; then at growing intervals.
const DISKUTIL_ATTEMPTS: u32 = 3;
const DISKUTIL_RETRY_MAX: Duration = Duration::from_secs(600);
/// After an unmount by the daemon, the mount table is read again at once, then after this.
const UNMOUNT_RECHECK: Duration = Duration::from_secs(4);
const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";
const IOREG: &str = "/usr/sbin/ioreg";
const PREFS_DIR: &str = "/Library/Preferences";
const BT_PREFS_DIR: &str = "/Library/Bluetooth/Library/Preferences";
const LEGACY_BT_PLIST: &str = "/Library/Preferences/com.apple.Bluetooth.plist";
const MOBILE_BT_PLIST: &str =
    "/Library/Bluetooth/Library/Preferences/com.apple.MobileBluetooth.devices.plist";
const KNOWN_NETWORKS_PLIST: &str = "/Library/Preferences/com.apple.wifi.known-networks.plist";
const MAX_PREF_PLIST: u64 = 8 * 1024 * 1024;

const NET_POLL: Duration = Duration::from_secs(15);
const VOLUME_POLL: Duration = Duration::from_secs(30);
const BT_PROFILER_POLL: Duration = Duration::from_secs(15 * 60);
const IOREG_POLL: Duration = Duration::from_secs(15);
const NETWORKSETUP_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Interface name prefixes that are virtual / system (ignored unless `networksetup` lists them as
/// a hardware port).
pub const IGNORED_INTERFACE_PREFIXES: &[&str] = &[
    "lo", "utun", "awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "XHC", "ipsec", "pktap",
    "vmenet", "docker", "veth", "br-",
];

/// IORegistry classes followed for USB / HID / Thunderbolt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum IoClass {
    Usb,
    Hid,
    Thunderbolt,
}

impl IoClass {
    pub(crate) const ALL: [IoClass; 3] = [IoClass::Usb, IoClass::Hid, IoClass::Thunderbolt];

    /// IOKit class name (matches subclasses too).
    pub(crate) fn class_name(self) -> &'static CStr {
        match self {
            IoClass::Usb => c"IOUSBHostDevice",
            IoClass::Hid => c"IOHIDDevice",
            IoClass::Thunderbolt => c"IOThunderboltSwitch",
        }
    }

    pub(crate) fn parse(self, d: &Dictionary) -> Option<DeviceInfo> {
        match self {
            IoClass::Usb => usb_from_props(d),
            IoClass::Hid => hid_from_props(d),
            IoClass::Thunderbolt => thunderbolt_from_props(d),
        }
    }
}

/// `details` key of a `Connected` event that only updates what is known of a device already connected.
pub const UPDATE_ONLY: &str = "update_only";

fn update_only(mut device: DeviceInfo) -> DeviceEvent {
    device.details.insert(UPDATE_ONLY.into(), "true".into());
    DeviceEvent {
        device,
        change: DeviceChange::Connected,
        initial: false,
    }
}

/// Compares two snapshots keyed by device id: ids only in `new` -> `Connected` (device from
/// `new`); ids only in `old` -> `Disconnected` (device from `old`, `connected = false`).
pub fn diff_devices(
    old: &BTreeMap<String, DeviceInfo>,
    new: &BTreeMap<String, DeviceInfo>,
) -> Vec<DeviceEvent> {
    let now = pb_core::now_ts();
    let mut out = Vec::new();
    for (id, d) in new {
        if !old.contains_key(id) {
            let mut device = d.clone();
            device.connected = true;
            out.push(DeviceEvent {
                device,
                change: DeviceChange::Connected,
                initial: false,
            });
        }
    }
    for (id, d) in old {
        if !new.contains_key(id) {
            let mut device = d.clone();
            device.connected = false;
            device.last_seen = now;
            out.push(DeviceEvent {
                device,
                change: DeviceChange::Disconnected,
                initial: false,
            });
        }
    }
    out
}

fn is_true(d: &DeviceInfo, key: &str) -> bool {
    d.details.get(key).is_some_and(|v| v == "true")
}

/// One device out of its registry entries (`Interface` = same id). A HID device that types through any of its
/// interfaces is a keyboard; it is built in only if all those that type are. `built_in_keyboard` = `true` when
/// only some are: an external keyboard then uses the id of the Mac's own.
fn merge_interfaces<'a>(entries: impl IntoIterator<Item = &'a DeviceInfo>) -> Option<DeviceInfo> {
    let all: Vec<&DeviceInfo> = entries.into_iter().collect();
    let mut dev = (*all.first()?).clone();
    if dev.kind != DeviceKind::Hid || all.len() == 1 {
        return Some(dev);
    }
    let typing: Vec<&DeviceInfo> = all
        .iter()
        .copied()
        .filter(|d| is_true(d, "is_keyboard"))
        .collect();
    let judged = if typing.is_empty() { &all } else { &typing };
    let built_in = judged.iter().all(|d| is_true(d, "built_in"));
    if !built_in && typing.iter().any(|d| is_true(d, "built_in")) {
        dev.details
            .insert("built_in_keyboard".into(), "true".into());
    }
    let ids: Vec<&str> = all
        .iter()
        .filter_map(|d| d.details.get("registry_id").map(String::as_str))
        .collect();
    let ids = ids.join(",");
    for (key, value) in [("is_keyboard", !typing.is_empty()), ("built_in", built_in)] {
        dev.details.insert(key.into(), value.to_string());
    }
    dev.details.insert("registry_ids".into(), ids);
    Some(dev)
}

/// Registry entries a (merged) device was made from.
fn registry_ids(d: &DeviceInfo) -> BTreeSet<&str> {
    ["registry_ids", "registry_id"]
        .iter()
        .find_map(|k| d.details.get(*k))
        .map(|v| v.split(',').collect())
        .unwrap_or_default()
}

/// [`merge_interfaces`] for a whole snapshot.
fn merge_by_id(devices: impl IntoIterator<Item = DeviceInfo>) -> BTreeMap<String, DeviceInfo> {
    let mut by_id: BTreeMap<String, Vec<DeviceInfo>> = BTreeMap::new();
    for d in devices {
        by_id.entry(d.id.clone()).or_default().push(d);
    }
    by_id
        .into_iter()
        .filter_map(|(id, all)| merge_interfaces(&all).map(|d| (id, d)))
        .collect()
}

/// Follows the registry entries of event-based sources: several (HID interfaces) can map to the same device
/// id. `Connected` for the first one and, for HID devices, for each one added or removed ([`UPDATE_ONLY`]);
/// `Disconnected` when the last one is gone.
#[derive(Debug, Default)]
pub(crate) struct RefTracker {
    entries: HashMap<u64, String>,
    refs: HashMap<String, BTreeMap<u64, DeviceInfo>>,
}

impl RefTracker {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn arrive(&mut self, entry_id: u64, dev: DeviceInfo) -> Option<DeviceEvent> {
        if let Some(prev) = self.entries.get(&entry_id) {
            if *prev == dev.id {
                return None; // duplicate notification
            }
            // Same registry entry re-described with a different id: treat as departure first.
            let _ = self.depart(entry_id);
        }
        self.entries.insert(entry_id, dev.id.clone());
        let entries = self.refs.entry(dev.id.clone()).or_default();
        entries.insert(entry_id, dev);
        let device = merge_interfaces(entries.values())?;
        (entries.len() == 1 || device.kind == DeviceKind::Hid).then_some(DeviceEvent {
            device,
            change: DeviceChange::Connected,
            initial: false,
        })
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn depart(&mut self, entry_id: u64) -> Option<DeviceEvent> {
        let id = self.entries.remove(&entry_id)?;
        let entries = self.refs.get_mut(&id)?;
        let last = entries.remove(&entry_id);
        if !entries.is_empty() {
            return merge_interfaces(entries.values())
                .filter(|d| d.kind == DeviceKind::Hid)
                .map(update_only);
        }
        self.refs.remove(&id);
        let mut device = last?;
        device.connected = false;
        device.last_seen = pb_core::now_ts();
        Some(DeviceEvent {
            device,
            change: DeviceChange::Disconnected,
            initial: false,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.refs.len()
    }
}

/// Mounts that the daemon is unmounting, and those it has just unmounted.
struct Unmounts {
    ongoing: Vec<MountEntry>,
    done: Vec<MountEntry>,
}

static UNMOUNTS: Mutex<Unmounts> = Mutex::new(Unmounts {
    ongoing: Vec::new(),
    done: Vec::new(),
});

fn unmounts() -> std::sync::MutexGuard<'static, Unmounts> {
    UNMOUNTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// To be called before unmounting a volume: if it shows up elsewhere meanwhile, it was mounted again, not
/// renamed.
pub fn volume_unmounting(m: &MountEntry) {
    unmounts().ongoing.push(m.clone());
}

/// To be called after it. Once unmounted, whatever is mounted from there is reported again, even the same volume
/// at the same place, and the mount table is read again without waiting for the next poll.
pub fn volume_unmount_done(m: &MountEntry, unmounted: bool) {
    {
        let mut u = unmounts();
        if let Some(i) = u.ongoing.iter().position(|o| o == m) {
            u.ongoing.swap_remove(i);
        }
        if unmounted {
            u.done.push(m.clone());
        }
    }
    if unmounted {
        volume_trigger().notify_one();
    }
}

/// The daemon found that the volume of this source and file system id ([`parse::fsid_text`]) is gone, or is now
/// another one: same as unmounted.
pub fn volume_gone(mount_from: &str, fsid: &str) {
    let Some(fsid) = parse::fsid_from_text(fsid) else {
        tracing::warn!("unreadable file system id: {fsid}");
        return;
    };
    unmounts().done.push(MountEntry {
        mount_point: PathBuf::new(),
        mount_from: mount_from.to_string(),
        fstype: String::new(),
        flags: 0,
        fsid,
    });
    volume_trigger().notify_one();
}

/// Id of the volume mounted there, as `diskutil` gives it now; `None` when it does not say. Blocking.
pub fn volume_id(m: &MountEntry) -> Option<String> {
    match describe_volume(m, Instant::now() + Duration::from_secs(3)) {
        Described::Volume(d) => d.map(|d| d.id),
        Described::Failed | Described::NotTried => None,
    }
}

/// Builds the network-interface snapshot from `getifaddrs` + `networksetup` hardware ports.
/// The permanent MAC from `networksetup` is preferred (macOS rotates private Wi-Fi addresses).
pub(crate) fn build_net_snapshot(
    ifs: &[LinkInterface],
    ports: &BTreeMap<String, (String, Option<String>)>,
) -> BTreeMap<String, DeviceInfo> {
    let mut out = BTreeMap::new();
    for i in ifs {
        let port = ports.get(&i.name);
        if port.is_none()
            && IGNORED_INTERFACE_PREFIXES
                .iter()
                .any(|p| i.name.starts_with(p))
        {
            continue;
        }
        let Some(mac) = port.and_then(|p| p.1.clone()).or_else(|| i.mac.clone()) else {
            continue;
        };
        let name = port.map(|p| p.0.clone()).unwrap_or_else(|| i.name.clone());
        let mut d = new_device(
            format!("net:{}:{}", parse::id_part(&i.name), mac),
            DeviceKind::NetworkInterface,
            name,
        );
        d.transport = Some("Network".into());
        d.details.insert("bsd_name".into(), i.name.clone());
        d.details.insert("mac".into(), mac);
        if let Some(cur) = &i.mac {
            d.details.insert("current_mac".into(), cur.clone());
        }
        if let Some((p, _)) = port {
            d.details.insert("hardware_port".into(), p.clone());
        }
        out.insert(d.id.clone(), d);
    }
    out
}

/// Marks the devices of the first snapshot of a source.
fn mark_initial(mut events: Vec<DeviceEvent>, first: bool) -> Vec<DeviceEvent> {
    for e in &mut events {
        e.initial = first && e.change == DeviceChange::Connected;
    }
    events
}

/// Outcome of `diskutil info` on a mount.
#[derive(Debug)]
enum Described {
    /// `None` = not to be reported (internal system volume).
    Volume(Option<DeviceInfo>),
    Failed,
    /// No time left in this refresh: does not count as an attempt.
    NotTried,
}

/// Mount point, source, file system id.
type MountKey = (PathBuf, String, [i32; 2]);

fn mount_key(m: &MountEntry) -> MountKey {
    (m.mount_point.clone(), m.mount_from.clone(), m.fsid)
}

/// Same source and same file system id, wherever it is mounted.
fn same_mount(key: &MountKey, m: &MountEntry) -> bool {
    key.1 == m.mount_from && key.2 == m.fsid
}

fn has_stable_id(d: &DeviceInfo) -> bool {
    d.details.get("stable_id").is_none_or(|v| v != "false")
}

/// Pause before trying again to describe a volume after `attempts` failures.
fn describe_retry(attempts: u32) -> Duration {
    match attempts.checked_sub(DISKUTIL_ATTEMPTS) {
        None => Duration::ZERO,
        Some(n) => (Duration::from_secs(60) * 2u32.pow(n.min(8))).min(DISKUTIL_RETRY_MAX),
    }
}

/// A mount already seen.
#[derive(Debug)]
struct VolumeEntry {
    dev: Option<DeviceInfo>,
    /// Id under which it was reported.
    reported: Option<String>,
    described: bool,
    attempts: u32,
    last_try: Instant,
    /// Mounted when monitoring started.
    initial: bool,
    /// Renamed: id under which it was already reported with its real description. If it still has it, nothing
    /// new is to be decided. `true`: that id is its own (volume UUID), not made from its name.
    settled: Option<(String, bool)>,
}

fn describe_volume(m: &MountEntry, deadline: Instant) -> Described {
    let network = matches!(
        m.fstype.as_str(),
        "smbfs" | "afpfs" | "nfs" | "webdav" | "ftp"
    );
    if network {
        return Described::Volume(Some(volume_from_mount(m)));
    }
    if !Path::new(DISKUTIL).is_file() {
        return Described::Failed;
    }
    let mp = m.mount_point.to_string_lossy();
    let mut outcome = Described::NotTried;
    // A disk that has just been plugged in may not answer at once: a second try, then later refreshes.
    for pause in [Duration::ZERO, DISKUTIL_RETRY_PAUSE] {
        let left = deadline.saturating_duration_since(Instant::now());
        if left <= pause {
            break;
        }
        std::thread::sleep(pause);
        outcome = Described::Failed;
        match run_command_ok(
            DISKUTIL,
            &["info", "-plist", &mp],
            DISKUTIL_TIMEOUT.min(left - pause),
            1024 * 1024,
        ) {
            Ok(bytes) => match parse_diskutil_info(&bytes) {
                Ok(d) => return Described::Volume(volume_from_diskutil(&d, m)),
                Err(e) => tracing::debug!(mount = %mp, error = %e, "diskutil output unparsable"),
            },
            Err(e) => tracing::debug!(mount = %mp, error = %e, "diskutil failed"),
        }
    }
    outcome
}

fn read_plist_file<T>(path: &str, parse: fn(&[u8]) -> Result<T, crate::MonitorError>) -> Option<T> {
    match read_file_bounded(Path::new(path), MAX_PREF_PLIST) {
        Ok(b) => parse(&b)
            .map_err(|e| tracing::debug!(path, error = %e, "unparsable preferences"))
            .ok(),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::debug!(path, error = %e, "preferences unreadable");
            }
            None
        }
    }
}

/// Paired Bluetooth devices from the preference plists (modern + legacy).
fn snapshot_bt_plists() -> BTreeMap<String, DeviceInfo> {
    let mut out = BTreeMap::new();
    for list in [
        read_plist_file(MOBILE_BT_PLIST, parse_mobile_bluetooth_devices),
        read_plist_file(LEGACY_BT_PLIST, parse_bluetooth_prefs),
    ]
    .into_iter()
    .flatten()
    {
        for d in list {
            out.entry(d.id.clone()).or_insert(d);
        }
    }
    out
}

fn snapshot_bt_profiler() -> Option<BTreeMap<String, DeviceInfo>> {
    if !Path::new(SYSTEM_PROFILER).is_file() {
        return None;
    }
    let out = run_command_ok(
        SYSTEM_PROFILER,
        &["SPBluetoothDataType", "-json"],
        Duration::from_secs(60),
        4 * 1024 * 1024,
    )
    .map_err(|e| tracing::debug!(error = %e, "system_profiler bluetooth failed"))
    .ok()?;
    let list = parse_system_profiler_bluetooth(&out).ok()?;
    Some(list.into_iter().map(|d| (d.id.clone(), d)).collect())
}

fn merge_bt(
    plists: &BTreeMap<String, DeviceInfo>,
    profiler: &BTreeMap<String, DeviceInfo>,
) -> BTreeMap<String, DeviceInfo> {
    let mut out = plists.clone();
    for (id, d) in profiler {
        match out.get_mut(id) {
            Some(existing) => {
                if let Some(c) = d.details.get("connected_now") {
                    existing.details.insert("connected_now".into(), c.clone());
                }
                if let Some(t) = d.details.get("minor_type") {
                    existing.details.insert("minor_type".into(), t.clone());
                }
            }
            None => {
                out.insert(id.clone(), d.clone());
            }
        }
    }
    out
}

fn snapshot_wifi() -> BTreeMap<String, DeviceInfo> {
    read_plist_file(KNOWN_NETWORKS_PLIST, parse_known_networks)
        .unwrap_or_default()
        .into_iter()
        .map(|d| (d.id.clone(), d))
        .collect()
}

/// `ioreg -a -l -r -d <n> -c <class>` fallback when IOKit notifications are unavailable.
fn snapshot_ioreg(class: IoClass) -> Option<BTreeMap<String, DeviceInfo>> {
    let name = class.class_name().to_str().ok()?;
    let depth = if class == IoClass::Usb { "2" } else { "1" };
    let out = run_command_ok(
        IOREG,
        &["-a", "-l", "-r", "-d", depth, "-c", name],
        Duration::from_secs(15),
        16 * 1024 * 1024,
    )
    .map_err(|e| tracing::debug!(class = name, error = %e, "ioreg failed"))
    .ok()?;
    let entries = parse_ioreg_archive(&out).ok()?;
    Some(merge_by_id(entries.iter().filter_map(|d| class.parse(d))))
}

/// Fills a generic Thunderbolt name / vendor from `system_profiler SPThunderboltDataType -json`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn enrich_thunderbolt(dev: &mut DeviceInfo) {
    let Some(uid) = dev
        .details
        .get("uid")
        .and_then(|u| parse::parse_int_text(u))
        .map(|u| u as u64)
    else {
        return;
    };
    let Ok(out) = run_command_ok(
        SYSTEM_PROFILER,
        &["SPThunderboltDataType", "-json"],
        Duration::from_secs(30),
        4 * 1024 * 1024,
    ) else {
        return;
    };
    if let Some((_, name, vendor)) = parse_system_profiler_thunderbolt(&out)
        .into_iter()
        .find(|(u, _, _)| *u == uid)
    {
        if let Some(n) = name {
            dev.name = n;
        }
        if dev.vendor.is_none() {
            dev.vendor = vendor;
        }
    }
}

/// Watches devices (see module docs).
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceWatcher;

#[derive(Default)]
struct State {
    volumes: HashMap<MountKey, VolumeEntry>,
    /// The daemon is unmounting these, or has just done it.
    unmounting: Vec<MountEntry>,
    /// The daemon has just unmounted something: read the mount table again shortly.
    recheck_volumes: bool,
    /// Sources whose first snapshot has been reported.
    volumes_seen: bool,
    net_seen: bool,
    bt_seen: bool,
    bt_profiled: bool,
    wifi_seen: bool,
    net: BTreeMap<String, DeviceInfo>,
    net_ifs: Vec<LinkInterface>,
    net_ports: BTreeMap<String, (String, Option<String>)>,
    net_ports_at: Option<Instant>,
    bt_plists: BTreeMap<String, DeviceInfo>,
    bt_profiler: BTreeMap<String, DeviceInfo>,
    bt: BTreeMap<String, DeviceInfo>,
    wifi: BTreeMap<String, DeviceInfo>,
    io: RefTracker,
    ioreg: HashMap<IoClass, BTreeMap<String, DeviceInfo>>,
}

impl State {
    fn refresh_net(&mut self) -> Vec<DeviceEvent> {
        let ifs = sys::list_link_interfaces();
        let stale = self
            .net_ports_at
            .map(|t| t.elapsed() >= NETWORKSETUP_MIN_INTERVAL)
            .unwrap_or(true);
        if (ifs != self.net_ifs || self.net_ports_at.is_none())
            && stale
            && Path::new(NETWORKSETUP).is_file()
        {
            match run_command_ok(
                NETWORKSETUP,
                &["-listallhardwareports"],
                Duration::from_secs(10),
                256 * 1024,
            ) {
                Ok(out) => {
                    self.net_ports = parse_networksetup_ports(&String::from_utf8_lossy(&out))
                }
                Err(e) => tracing::debug!(error = %e, "networksetup failed"),
            }
            self.net_ports_at = Some(Instant::now());
        }
        self.net_ifs = ifs;
        let new = build_net_snapshot(&self.net_ifs, &self.net_ports);
        let ev = diff_devices(&self.net, &new);
        self.net = new;
        mark_initial(ev, !std::mem::replace(&mut self.net_seen, true))
    }

    fn refresh_volumes(&mut self, own_root: &Path) -> Vec<DeviceEvent> {
        // Before reading the table: what it still shows afterwards was mounted again.
        let unmounted = std::mem::take(&mut unmounts().done);
        let mut unmounting = unmounts().ongoing.clone();
        let Some(mounts) = sys::list_mounts() else {
            // Not a snapshot: nothing is taken for unmounted, and the first one is still to come.
            tracing::warn!("mount table unreadable");
            unmounts().done.extend(unmounted);
            return Vec::new();
        };
        {
            // Started or finished while the table was being read.
            let u = unmounts();
            unmounting.extend(u.ongoing.iter().chain(&u.done).cloned());
        }
        self.unmounting = unmounting;
        let mounts = select_mounts(mounts, VOLUME_ROOTS, own_root);
        let deadline = Instant::now() + DISKUTIL_BUDGET;
        let mut ev = self.forget_mounts(&unmounted);
        ev.extend(self.apply_mounts(&mounts, |m| describe_volume(m, deadline)));
        ev
    }

    /// The daemon unmounted `unmounted`: what is there now is something else, even if it looks the same.
    fn forget_mounts(&mut self, unmounted: &[MountEntry]) -> Vec<DeviceEvent> {
        self.recheck_volumes = !unmounted.is_empty();
        self.drop_mounts(|key| unmounted.iter().any(|m| same_mount(key, m)))
    }

    /// Renaming a mounted volume moves its mount point: same source, same file system id, elsewhere, without an
    /// unmount by the daemon in between. Its entry follows it, to be described again ([`VolumeEntry::settled`]).
    fn follow_renames(&mut self, mounts: &[MountEntry], live: &HashSet<MountKey>) {
        for m in mounts {
            let key = mount_key(m);
            if self.volumes.contains_key(&key)
                || self.unmounting.iter().any(|u| same_mount(&key, u))
            {
                continue;
            }
            let old = self
                .volumes
                .keys()
                .find(|k| same_mount(k, m) && !live.contains(*k))
                .cloned();
            if let Some(mut e) = old.and_then(|k| self.volumes.remove(&k)) {
                if e.described {
                    let stable = e.dev.as_ref().is_some_and(has_stable_id);
                    e.settled = e.reported.clone().map(|id| (id, stable));
                }
                e.described = false;
                e.attempts = 0;
                self.volumes.insert(key, e);
            }
        }
    }

    /// Forget the mounts chosen by `gone`; `Disconnected` for the ids that have no mount left.
    fn drop_mounts(&mut self, gone: impl Fn(&MountKey) -> bool) -> Vec<DeviceEvent> {
        let mut removed = BTreeMap::new();
        self.volumes.retain(|key, e| {
            let drop = gone(key);
            if drop {
                if let (Some(id), Some(d)) = (&e.reported, &e.dev) {
                    removed.insert(id.clone(), d.clone());
                }
            }
            !drop
        });
        self.disconnected(removed)
    }

    /// `Disconnected` for the volumes of `removed` (by id) that have no mount left.
    fn disconnected(&self, removed: BTreeMap<String, DeviceInfo>) -> Vec<DeviceEvent> {
        let left: HashSet<&String> = self
            .volumes
            .values()
            .filter_map(|e| e.reported.as_ref())
            .collect();
        let now = pb_core::now_ts();
        removed
            .into_iter()
            .filter(|(id, _)| !left.contains(id))
            .map(|(_, mut device)| {
                device.connected = false;
                device.last_seen = now;
                DeviceEvent {
                    device,
                    change: DeviceChange::Disconnected,
                    initial: false,
                }
            })
            .collect()
    }

    /// Diff of the mounted volumes, mount by mount. A mount is described once; one that could not be is
    /// reported from the mount table and tried again later. It then gets its real id, and stays `initial` if it
    /// was mounted before monitoring started.
    fn apply_mounts(
        &mut self,
        mounts: &[MountEntry],
        mut describe: impl FnMut(&MountEntry) -> Described,
    ) -> Vec<DeviceEvent> {
        let first = !std::mem::replace(&mut self.volumes_seen, true);
        let mut ev = Vec::new();
        let live: HashSet<MountKey> = mounts.iter().map(mount_key).collect();
        self.follow_renames(mounts, &live);
        // Volumes that were reported under a provisional id.
        let mut renamed = BTreeMap::new();
        for m in mounts {
            let e = self.volumes.entry(mount_key(m)).or_insert(VolumeEntry {
                dev: None,
                reported: None,
                described: false,
                attempts: 0,
                last_try: Instant::now(),
                initial: first,
                settled: None,
            });
            if e.described || e.last_try.elapsed() < describe_retry(e.attempts) {
                continue;
            }
            let before = e.dev.take();
            match describe(m) {
                Described::Volume(dev) => {
                    e.dev = dev;
                    e.described = true;
                }
                Described::NotTried if e.settled.is_some() => {
                    e.dev = before;
                    continue;
                }
                failed => {
                    e.dev = Some(volume_from_mount(m));
                    if matches!(failed, Described::Failed) {
                        e.attempts = e.attempts.saturating_add(1);
                        e.last_try = Instant::now();
                    }
                }
            }
            let id = e.dev.as_ref().map(|d| d.id.clone());
            let settled = if e.described { e.settled.take() } else { None };
            let renamed_only = settled
                .as_ref()
                .is_some_and(|(s, _)| Some(s) == id.as_ref());
            if let Some((_, was_stable)) = settled.filter(|_| !renamed_only) {
                // Another volume after all; or one without a UUID, whose id follows its name: it was there
                // already, its files may be in use.
                e.initial = !was_stable && !e.dev.as_ref().is_some_and(has_stable_id);
            }
            if id == e.reported {
                if let Some(d) = e.dev.clone().filter(|_| renamed_only) {
                    ev.push(update_only(d));
                }
                continue;
            }
            if let (Some(old), Some(d)) = (std::mem::replace(&mut e.reported, id), before) {
                renamed.insert(old, d);
            }
            if let Some(device) = e.dev.clone() {
                if renamed_only {
                    ev.push(update_only(device));
                    continue;
                }
                ev.push(DeviceEvent {
                    device,
                    change: DeviceChange::Connected,
                    initial: e.initial,
                });
            }
        }
        ev.extend(self.disconnected(renamed));
        ev.extend(self.drop_mounts(|key| !live.contains(key)));
        ev
    }

    fn refresh_bt(&mut self, with_profiler: bool) -> Vec<DeviceEvent> {
        let mut first = !std::mem::replace(&mut self.bt_seen, true);
        self.bt_plists = snapshot_bt_plists();
        if with_profiler {
            if let Some(p) = snapshot_bt_profiler() {
                // Its first answer may come later than the first snapshot.
                first |= !std::mem::replace(&mut self.bt_profiled, true);
                self.bt_profiler = p;
            }
        }
        let new = merge_bt(&self.bt_plists, &self.bt_profiler);
        let ev = diff_devices(&self.bt, &new);
        self.bt = new;
        mark_initial(ev, first)
    }

    fn refresh_wifi(&mut self) -> Vec<DeviceEvent> {
        let first = !std::mem::replace(&mut self.wifi_seen, true);
        let new = snapshot_wifi();
        let ev = diff_devices(&self.wifi, &new);
        self.wifi = new;
        mark_initial(ev, first)
    }

    fn refresh_ioreg(&mut self) -> Vec<DeviceEvent> {
        let mut ev = Vec::new();
        for class in IoClass::ALL {
            if let Some(new) = snapshot_ioreg(class) {
                ev.extend(self.apply_ioreg(class, new));
            }
        }
        ev
    }

    /// `first` is per class: the first successful `ioreg` of a class may be a later retry.
    fn apply_ioreg(
        &mut self,
        class: IoClass,
        new: BTreeMap<String, DeviceInfo>,
    ) -> Vec<DeviceEvent> {
        let first = !self.ioreg.contains_key(&class);
        let old = self.ioreg.entry(class).or_default();
        let mut ev = diff_devices(old, &new);
        // Unplugged and plugged in again between two polls, or an interface more.
        for (id, d) in new.iter().filter(|(_, d)| d.kind == DeviceKind::Hid) {
            let Some(o) = old.get(id) else { continue };
            let (before, now) = (registry_ids(o), registry_ids(d));
            if !now.is_subset(&before) {
                ev.push(DeviceEvent {
                    device: d.clone(),
                    change: DeviceChange::Connected,
                    initial: false,
                });
            } else if now != before {
                ev.push(update_only(d.clone()));
            }
        }
        *old = new;
        mark_initial(ev, first)
    }

    fn count(&self) -> usize {
        let volumes: HashSet<&String> = self
            .volumes
            .values()
            .filter_map(|e| e.reported.as_ref())
            .collect();
        volumes.len()
            + self.net.len()
            + self.bt.len()
            + self.wifi.len()
            + self.io.len()
            + self.ioreg.values().map(|m| m.len()).sum::<usize>()
    }
}

/// What the watcher should refresh, decided from a filesystem event path.
fn classify_fs_path(p: &Path) -> Option<&'static str> {
    if p.starts_with("/Volumes") {
        return Some("volumes");
    }
    let name = p.file_name()?.to_string_lossy();
    if name.starts_with("com.apple.Bluetooth")
        || name.starts_with("com.apple.MobileBluetooth.devices")
    {
        Some("bluetooth")
    } else if name.starts_with("com.apple.wifi.known-networks") {
        Some("wifi")
    } else {
        None
    }
}

/// Runs a blocking closure on the blocking pool, moving the state in and out.
async fn blocking<F>(state: &mut Option<State>, f: F) -> Result<Vec<DeviceEvent>, String>
where
    F: FnOnce(&mut State) -> Vec<DeviceEvent> + Send + 'static,
{
    let mut s = state.take().unwrap_or_default();
    let (s, ev) = tokio::task::spawn_blocking(move || {
        let ev = f(&mut s);
        (s, ev)
    })
    .await
    .map_err(|e| format!("tâche périphériques interrompue : {e}"))?;
    *state = Some(s);
    Ok(ev)
}

async fn emit(tx: &mpsc::Sender<MonitorEvent>, events: Vec<DeviceEvent>) -> bool {
    for e in events {
        if tx.send(MonitorEvent::Device(e)).await.is_err() {
            return false;
        }
    }
    true
}

#[cfg(target_os = "macos")]
type IoEvent = iokit::IoKitEvent;
#[cfg(not(target_os = "macos"))]
type IoEvent = std::convert::Infallible;

impl DeviceWatcher {
    /// Runs until shutdown.
    pub async fn run(self, mut ctx: MonitorContext) {
        let mut backoff = Backoff::new(Duration::from_secs(5), Duration::from_secs(600));
        let mut state = Some(State::default());
        loop {
            if is_shutdown(&ctx.shutdown) {
                return;
            }
            match run_loop(&mut ctx, &mut state).await {
                Ok(()) => return,
                Err(msg) => {
                    send_health(&ctx.tx, MONITOR_DEVICES, false, msg).await;
                    if sleep_or_shutdown(backoff.next_delay(), &mut ctx.shutdown).await {
                        return;
                    }
                }
            }
        }
    }
}

// Off macOS `IoEvent` is uninhabited, so its `select!` arm is unreachable (newer rustc warns).
#[cfg_attr(not(target_os = "macos"), allow(unreachable_code))]
async fn run_loop(ctx: &mut MonitorContext, state: &mut Option<State>) -> Result<(), String> {
    let own_root = ctx.paths.root.clone();
    let tx = ctx.tx.clone();

    // Initial snapshots: everything present is reported Connected (diff against what we already
    // reported if this is a restart).
    let root = own_root.clone();
    let ev = blocking(state, move |s| {
        let mut ev = s.refresh_volumes(&root);
        ev.extend(s.refresh_net());
        ev.extend(s.refresh_bt(true));
        ev.extend(s.refresh_wifi());
        ev
    })
    .await?;
    if !emit(&tx, ev).await {
        return Ok(());
    }

    // IOKit notifications (macOS), ioreg polling as fallback.
    let (io_tx, mut io_rx) = mpsc::channel::<IoEvent>(4096);
    #[cfg(target_os = "macos")]
    let (_iokit, ioreg_fallback) = match tokio::task::spawn_blocking(move || {
        iokit::IoKitMonitor::start(io_tx)
    })
    .await
    {
        Ok(Ok(m)) => (Some(m), false),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "IOKit notifications unavailable, falling back to ioreg polling");
            (None, true)
        }
        Err(e) => {
            tracing::warn!(error = %e, "IOKit start task failed, falling back to ioreg polling");
            (None, true)
        }
    };
    #[cfg(not(target_os = "macos"))]
    let ioreg_fallback = {
        drop(io_tx);
        false
    };
    if ioreg_fallback {
        let ev = blocking(state, |s| s.refresh_ioreg()).await?;
        if !emit(&tx, ev).await {
            return Ok(());
        }
    }

    // FSEvents on /Volumes and the preference folders.
    let (fs_tx, mut fs_rx) = mpsc::channel::<PathBuf>(256);
    let _fs_watcher = {
        use notify::Watcher;
        match notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                for p in ev.paths.into_iter().take(4) {
                    let _ = fs_tx.try_send(p);
                }
            }
        }) {
            Ok(mut w) => {
                for d in ["/Volumes", PREFS_DIR, BT_PREFS_DIR] {
                    if Path::new(d).is_dir() {
                        if let Err(e) = w.watch(Path::new(d), notify::RecursiveMode::NonRecursive) {
                            tracing::debug!(dir = d, error = %e, "cannot watch device folder");
                        }
                    }
                }
                Some(w)
            }
            Err(e) => {
                tracing::warn!(error = %e, "device FSEvents unavailable, polling only");
                None
            }
        }
    };

    let count = state.as_ref().map(State::count).unwrap_or(0);
    let mut msg = format!("{count} périphérique(s) suivi(s)");
    if ioreg_fallback {
        msg.push_str(" ; IOKit indisponible, sondage ioreg toutes les 15 s");
    }
    send_health(&tx, MONITOR_DEVICES, true, msg).await;

    let trigger = volume_trigger();
    let start = tokio::time::Instant::now();
    let mut net_tick = tokio::time::interval_at(start + NET_POLL, NET_POLL);
    let mut vol_tick = tokio::time::interval_at(start + VOLUME_POLL, VOLUME_POLL);
    let mut bt_tick = tokio::time::interval_at(start + BT_PROFILER_POLL, BT_PROFILER_POLL);
    let mut ioreg_tick = tokio::time::interval_at(start + IOREG_POLL, IOREG_POLL);
    for t in [&mut net_tick, &mut vol_tick, &mut bt_tick, &mut ioreg_tick] {
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }
    let mut pending_vol: Option<tokio::time::Instant> = None;
    let mut pending_bt: Option<tokio::time::Instant> = None;
    let mut pending_wifi: Option<tokio::time::Instant> = None;

    loop {
        let deadline = [pending_vol, pending_bt, pending_wifi]
            .into_iter()
            .flatten()
            .min();
        let events: Vec<DeviceEvent> = tokio::select! {
            _ = wait_shutdown(&mut ctx.shutdown) => return Ok(()),
            _ = trigger.notified() => {
                pending_vol.get_or_insert(tokio::time::Instant::now() + Duration::from_secs(1));
                Vec::new()
            }
            Some(p) = fs_rx.recv() => {
                let soon = tokio::time::Instant::now() + Duration::from_secs(2);
                match classify_fs_path(&p) {
                    Some("volumes") => { pending_vol.get_or_insert(tokio::time::Instant::now() + Duration::from_secs(1)); }
                    Some("bluetooth") => { pending_bt.get_or_insert(soon); }
                    Some("wifi") => { pending_wifi.get_or_insert(soon); }
                    _ => {}
                }
                Vec::new()
            }
            Some(io) = io_rx.recv() => handle_io(state, io).await?,
            _ = net_tick.tick() => blocking(state, |s| s.refresh_net()).await?,
            _ = vol_tick.tick() => {
                pending_vol.get_or_insert(tokio::time::Instant::now());
                Vec::new()
            }
            _ = bt_tick.tick() => blocking(state, |s| s.refresh_bt(true)).await?,
            _ = ioreg_tick.tick(), if ioreg_fallback => blocking(state, |s| s.refresh_ioreg()).await?,
            _ = sleep_until_opt(deadline) => {
                let now = tokio::time::Instant::now();
                let do_vol = pending_vol.map(|d| d <= now).unwrap_or(false);
                let do_bt = pending_bt.map(|d| d <= now).unwrap_or(false);
                let do_wifi = pending_wifi.map(|d| d <= now).unwrap_or(false);
                if do_vol { pending_vol = None; }
                if do_bt { pending_bt = None; }
                if do_wifi { pending_wifi = None; }
                let root = own_root.clone();
                blocking(state, move |s| {
                    let mut ev = Vec::new();
                    if do_vol { ev.extend(s.refresh_volumes(&root)); }
                    if do_bt { ev.extend(s.refresh_bt(false)); }
                    if do_wifi { ev.extend(s.refresh_wifi()); }
                    ev
                }).await.inspect(|_| {
                    // A volume put back at once at the same place may have come after this reading.
                    if state.as_mut().is_some_and(|s| std::mem::take(&mut s.recheck_volumes)) {
                        pending_vol.get_or_insert(tokio::time::Instant::now() + UNMOUNT_RECHECK);
                    }
                })?
            }
        };
        if !emit(&tx, events).await {
            return Ok(());
        }
    }
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(target_os = "macos")]
async fn handle_io(state: &mut Option<State>, io: IoEvent) -> Result<Vec<DeviceEvent>, String> {
    let Some(s) = state.as_mut() else {
        return Ok(Vec::new());
    };
    if !io.arrived {
        return Ok(s.io.depart(io.entry_id).into_iter().collect());
    }
    let Some(dev) = io.props.as_ref().and_then(|p| io.class.parse(p)) else {
        return Ok(Vec::new());
    };
    let Some(ev) = s.io.arrive(io.entry_id, dev) else {
        return Ok(Vec::new());
    };
    let generic = ev.device.kind == DeviceKind::Thunderbolt
        && ev
            .device
            .details
            .get("built_in")
            .map(|b| b == "false")
            .unwrap_or(false)
        && (ev.device.vendor.is_none()
            || ev.device.name == "Thunderbolt"
            || ev.device.name.starts_with("IOThunderbolt"));
    if generic {
        let DeviceEvent {
            device,
            change,
            initial,
        } = ev;
        let fallback = device.clone();
        let device = tokio::task::spawn_blocking(move || {
            let mut d = device;
            enrich_thunderbolt(&mut d);
            d
        })
        .await
        .unwrap_or(fallback);
        return Ok(vec![DeviceEvent {
            device,
            change,
            initial,
        }]);
    }
    Ok(vec![ev])
}

#[cfg(not(target_os = "macos"))]
async fn handle_io(_state: &mut Option<State>, io: IoEvent) -> Result<Vec<DeviceEvent>, String> {
    match io {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::config::Config;
    use pb_core::paths::Paths;
    use tokio::sync::watch;

    fn dev(id: &str, kind: DeviceKind) -> DeviceInfo {
        new_device(id.into(), kind, id.into())
    }

    #[test]
    fn diff_reports_connections_and_disconnections() {
        let mut old = BTreeMap::new();
        old.insert("a".to_string(), dev("a", DeviceKind::Volume));
        old.insert("b".to_string(), dev("b", DeviceKind::Volume));
        let mut new = BTreeMap::new();
        new.insert("b".to_string(), dev("b", DeviceKind::Volume));
        new.insert("c".to_string(), dev("c", DeviceKind::Volume));
        let ev = diff_devices(&old, &new);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].change, DeviceChange::Connected);
        assert_eq!(ev[0].device.id, "c");
        assert!(ev[0].device.connected);
        assert_eq!(ev[1].change, DeviceChange::Disconnected);
        assert_eq!(ev[1].device.id, "a");
        assert!(!ev[1].device.connected);
        // startup: everything is Connected
        assert_eq!(
            diff_devices(&BTreeMap::new(), &new)
                .iter()
                .filter(|e| e.change == DeviceChange::Connected)
                .count(),
            2
        );
        assert!(diff_devices(&new, &new).is_empty());
    }

    #[test]
    fn ref_tracker_counts_interfaces() {
        let mut t = RefTracker::default();
        let kb = dev("hid:05ac:0221:loc-1", DeviceKind::Hid);
        assert_eq!(
            t.arrive(1, kb.clone()).map(|e| e.change),
            Some(DeviceChange::Connected)
        );
        assert!(
            t.arrive(2, kb.clone()).is_some(),
            "second interface, or a second identical keyboard"
        );
        assert!(t.arrive(2, kb.clone()).is_none(), "duplicate notification");
        let left = t.depart(1).expect("still there");
        assert!(left.change == DeviceChange::Connected && is_true(&left.device, UPDATE_ONLY));
        let ev = t.depart(2).expect("last interface gone");
        assert_eq!(ev.change, DeviceChange::Disconnected);
        assert!(!ev.device.connected);
        assert!(t.depart(99).is_none());
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn net_snapshot_prefers_hardware_mac_and_ignores_virtual() {
        let ifs = vec![
            LinkInterface {
                name: "en0".into(),
                mac: Some("aa:aa:aa:aa:aa:01".into()),
            },
            LinkInterface {
                name: "en5".into(),
                mac: Some("00:e0:4c:68:01:02".into()),
            },
            LinkInterface {
                name: "utun3".into(),
                mac: None,
            },
            LinkInterface {
                name: "awdl0".into(),
                mac: Some("12:34:56:78:9a:bc".into()),
            },
            LinkInterface {
                name: "bridge0".into(),
                mac: Some("36:7d:da:00:11:22".into()),
            },
        ];
        let mut ports = BTreeMap::new();
        ports.insert(
            "en0".to_string(),
            ("Wi-Fi".to_string(), Some("3c:22:fb:01:02:03".to_string())),
        );
        ports.insert(
            "bridge0".to_string(),
            ("Thunderbolt Bridge".to_string(), None),
        );
        let snap = build_net_snapshot(&ifs, &ports);
        let ids: Vec<&str> = snap.keys().map(String::as_str).collect();
        assert_eq!(
            ids,
            vec![
                "net:bridge0:36:7d:da:00:11:22",
                "net:en0:3c:22:fb:01:02:03",
                "net:en5:00:e0:4c:68:01:02"
            ]
        );
        let wifi = &snap["net:en0:3c:22:fb:01:02:03"];
        assert_eq!(wifi.name, "Wi-Fi");
        assert_eq!(wifi.details["current_mac"], "aa:aa:aa:aa:aa:01");
        // a rotated private address does not change the id
        let ifs2 = vec![LinkInterface {
            name: "en0".into(),
            mac: Some("aa:aa:aa:aa:aa:02".into()),
        }];
        assert!(build_net_snapshot(&ifs2, &ports).contains_key("net:en0:3c:22:fb:01:02:03"));
    }

    #[test]
    fn bluetooth_merge_and_fs_classification() {
        let mut plists = BTreeMap::new();
        plists.insert("bt:aa".to_string(), dev("bt:aa", DeviceKind::Bluetooth));
        let mut prof = BTreeMap::new();
        let mut p = dev("bt:aa", DeviceKind::Bluetooth);
        p.details.insert("connected_now".into(), "true".into());
        prof.insert("bt:aa".to_string(), p);
        prof.insert("bt:bb".to_string(), dev("bt:bb", DeviceKind::Bluetooth));
        let m = merge_bt(&plists, &prof);
        assert_eq!(m.len(), 2);
        assert_eq!(m["bt:aa"].details["connected_now"], "true");
        assert_eq!(classify_fs_path(Path::new("/Volumes/USB")), Some("volumes"));
        assert_eq!(
            classify_fs_path(Path::new(
                "/Library/Preferences/com.apple.wifi.known-networks.plist"
            )),
            Some("wifi")
        );
        assert_eq!(
            classify_fs_path(Path::new(
                "/Library/Preferences/com.apple.Bluetooth.plist.aBcD"
            )),
            Some("bluetooth")
        );
        assert_eq!(
            classify_fs_path(Path::new("/Library/Preferences/com.apple.other.plist")),
            None
        );
    }

    fn mount(name: &str, from: &str) -> MountEntry {
        MountEntry {
            mount_point: PathBuf::from("/Volumes").join(name),
            mount_from: from.into(),
            fstype: "exfat".into(),
            flags: 0,
            fsid: [0; 2],
        }
    }

    fn described(m: &MountEntry) -> Described {
        let mut d = volume_from_mount(m);
        d.id = format!("vol:uuid-{}", m.mount_from);
        d.details.remove("stable_id");
        d.details.remove("described");
        d.details.insert("internal".into(), "false".into());
        Described::Volume(Some(d))
    }

    #[test]
    fn only_volumes_of_the_first_snapshot_are_initial() {
        let mut s = State::default();
        let (a, b) = (mount("A", "/dev/disk4s1"), mount("B", "/dev/disk5s1"));
        let ev = s.apply_mounts(std::slice::from_ref(&a), described);
        assert!(ev.len() == 1 && ev[0].initial);
        let ev = s.apply_mounts(&[a.clone(), b.clone()], described);
        assert!(ev.len() == 1 && !ev[0].initial, "mounted later");
        // Unplugged, then plugged in again: no longer initial.
        let ev = s.apply_mounts(std::slice::from_ref(&b), described);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Disconnected && !ev[0].initial);
        let ev = s.apply_mounts(&[a, b], described);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Connected && !ev[0].initial);
        // An empty first snapshot counts too.
        let mut s = State::default();
        assert!(s.apply_mounts(&[], described).is_empty());
        assert!(!s.apply_mounts(&[mount("A", "/dev/disk4s1")], described)[0].initial);
    }

    #[test]
    fn undescribed_volume_is_retried_then_kept_as_it_is() {
        for initial in [true, false] {
            let mut s = State::default();
            if !initial {
                s.apply_mounts(&[], described);
            }
            let m = [mount("A", "/dev/disk4s1")];
            let ev = s.apply_mounts(&m, |_| Described::Failed);
            assert_eq!(ev[0].device.details["described"], "false");
            assert_eq!(ev[0].initial, initial);
            assert!(s.apply_mounts(&m, |_| Described::NotTried).is_empty());
            // Described at last: real id, same origin.
            let ev = s.apply_mounts(&m, described);
            assert_eq!(ev.len(), 2);
            let c = ev
                .iter()
                .find(|e| e.change == DeviceChange::Connected)
                .unwrap();
            assert_eq!(c.device.id, "vol:uuid-/dev/disk4s1");
            assert_eq!(c.initial, initial);
        }
        // Bounded number of attempts.
        let mut s = State::default();
        let mut calls = 0;
        for _ in 0..10 {
            s.apply_mounts(&[mount("A", "/dev/disk4s1")], |_| {
                calls += 1;
                Described::Failed
            });
        }
        assert_eq!(calls, DISKUTIL_ATTEMPTS as usize);
        // Then again, less and less often, and never given up.
        let mut before = Duration::ZERO;
        for n in DISKUTIL_ATTEMPTS..DISKUTIL_ATTEMPTS + 20 {
            let pause = describe_retry(n);
            assert!(pause >= before && pause >= VOLUME_POLL && pause <= DISKUTIL_RETRY_MAX);
            before = pause;
        }
        let e = s.volumes.values_mut().next().unwrap();
        e.last_try -= describe_retry(e.attempts);
        let ev = s.apply_mounts(&[mount("A", "/dev/disk4s1")], described);
        assert_eq!(ev[0].device.id, "vol:uuid-/dev/disk4s1");
    }

    /// Same volume id whatever the disk, as with a cloned key.
    fn twin(m: &MountEntry) -> Described {
        let mut d = volume_from_mount(m);
        d.id = "vol:twin".into();
        d.details.remove("stable_id");
        Described::Volume(Some(d))
    }

    #[test]
    fn volumes_with_the_same_id_are_followed_mount_by_mount() {
        let mut s = State::default();
        s.apply_mounts(&[], twin);
        let (a, b) = (mount("A", "/dev/disk4s1"), mount("B", "/dev/disk5s1"));
        let ev = s.apply_mounts(&[a.clone(), b.clone()], twin);
        let points: Vec<&str> = ev
            .iter()
            .map(|e| e.device.details["mount_point"].as_str())
            .collect();
        assert_eq!(points, ["/Volumes/A", "/Volumes/B"]);
        assert!(ev.iter().all(|e| e.change == DeviceChange::Connected));
        assert_eq!(s.count(), 1);
        // One unmounted: the other is still there.
        assert!(s.apply_mounts(std::slice::from_ref(&b), twin).is_empty());
        let ev = s.apply_mounts(&[a.clone(), b], twin);
        assert_eq!(ev.len(), 1, "back");
        let ev = s.apply_mounts(&[], twin);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Disconnected);
    }

    #[test]
    fn a_quick_remount_is_a_new_connection() {
        let mut s = State::default();
        let m = [mount("A", "/dev/disk4s1"), mount("B", "/dev/disk5s1")];
        s.apply_mounts(&m, described);
        assert!(s.apply_mounts(&m, described).is_empty());
        // Unmounted by the daemon, already back.
        let ev = s.forget_mounts(&m[..1]);
        assert!(s.recheck_volumes);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Disconnected);
        let ev = s.apply_mounts(&m, described);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Connected && !ev[0].initial);
        assert_eq!(ev[0].device.details["mount_point"], "/Volumes/A");
        // Not back: an ordinary disconnection.
        assert_eq!(s.forget_mounts(&m[..1]).len(), 1);
        assert!(s.apply_mounts(&m[1..], described).is_empty());
        // Remounted by something else, with another file system id.
        let mut other = m[1].clone();
        other.fsid = [7, 1];
        let ev = s.apply_mounts(&[other], described);
        assert!(ev.len() == 1 && ev[0].change == DeviceChange::Connected);
        assert!(s.forget_mounts(&[]).is_empty() && !s.recheck_volumes);
    }

    #[test]
    fn renaming_a_mounted_volume_is_not_a_connection() {
        let moved = |m: &MountEntry, name: &str| MountEntry {
            mount_point: PathBuf::from("/Volumes").join(name),
            ..m.clone()
        };
        let a = mount("A", "/dev/disk4s1");
        let b = moved(&a, "B");
        let one = std::slice::from_ref::<MountEntry>;
        for initial in [true, false] {
            let mut s = State::default();
            if !initial {
                s.apply_mounts(&[], described);
            }
            s.apply_mounts(one(&a), described);
            let ev = s.apply_mounts(one(&b), described);
            assert!(
                ev.len() == 1 && is_true(&ev[0].device, UPDATE_ONLY),
                "{ev:?}"
            );
            assert_eq!(ev[0].device.details["mount_point"], "/Volumes/B");
            assert!(s.apply_mounts(one(&b), described).is_empty());
            // Not described at once: an unknown volume meanwhile, still not a new one in the end.
            assert!(s.apply_mounts(one(&a), |_| Described::NotTried).is_empty());
            let ev = s.apply_mounts(one(&a), |_| Described::Failed);
            assert!(ev.len() == 2 && ev[0].device.details["described"] == "false");
            let ev = s.apply_mounts(one(&a), described);
            assert!(is_true(&ev[0].device, UPDATE_ONLY));
            assert_eq!(ev[1].change, DeviceChange::Disconnected);
        }
        let new = |ev: &[DeviceEvent]| {
            ev.iter().any(|e| {
                e.change == DeviceChange::Connected
                    && !e.initial
                    && !is_true(&e.device, UPDATE_ONLY)
            })
        };
        let start = || {
            let mut s = State::default();
            s.apply_mounts(one(&a), described);
            s
        };
        // Another volume behind the same device node, or another file system id.
        assert!(new(&start().apply_mounts(one(&b), twin)));
        let mut remounted = b.clone();
        remounted.fsid = [7, 1];
        assert!(new(&start().apply_mounts(one(&remounted), described)));
        // Unmounted by the daemon, or being unmounted: put back elsewhere, it is held again.
        let mut s = start();
        s.forget_mounts(one(&a));
        assert!(new(&s.apply_mounts(one(&b), described)));
        let mut s = start();
        s.unmounting = vec![a.clone()];
        assert!(new(&s.apply_mounts(one(&b), described)));
        // Without a UUID, the id changes with the name: said, but not taken for a new connection.
        let nameless = |m: &MountEntry| {
            let mut d = volume_from_mount(m);
            d.details.remove("described");
            Described::Volume(Some(d))
        };
        let mut s = State::default();
        s.apply_mounts(&[], nameless);
        assert!(new(&s.apply_mounts(one(&a), nameless)));
        let ev = s.apply_mounts(one(&b), nameless);
        assert!(ev.len() == 2 && ev[0].initial);
        // Not identified yet: what it is stays to be decided, and it keeps its origin.
        for initial in [true, false] {
            let mut s = State::default();
            if !initial {
                s.apply_mounts(&[], described);
            }
            s.apply_mounts(one(&a), |_| Described::Failed);
            let ev = s.apply_mounts(one(&b), described);
            assert!(!is_true(&ev[0].device, UPDATE_ONLY) && ev[0].initial == initial);
        }
    }

    fn hid(entry: u64, keyboard: bool, built_in: bool) -> DeviceInfo {
        let mut d = dev("hid:1", DeviceKind::Hid);
        for (k, v) in [
            ("is_keyboard", keyboard.to_string()),
            ("built_in", built_in.to_string()),
            ("registry_id", entry.to_string()),
        ] {
            d.details.insert(k.into(), v);
        }
        d
    }

    #[test]
    fn a_keyboard_behind_a_mouse_is_seen() {
        let mut t = RefTracker::default();
        let ev = t.arrive(1, hid(1, false, false)).unwrap();
        assert!(!is_true(&ev.device, "is_keyboard"));
        let ev = t.arrive(2, hid(2, true, false)).unwrap();
        assert!(ev.change == DeviceChange::Connected && is_true(&ev.device, "is_keyboard"));
        assert_eq!(ev.device.details["registry_ids"], "1,2");
        // Whatever comes next, it stays one.
        let ev = t.arrive(3, hid(3, false, false)).unwrap();
        assert!(is_true(&ev.device, "is_keyboard"));
        // Built in only if every part that types is.
        assert!(is_true(
            &merge_interfaces(&[hid(1, false, false), hid(2, true, true)]).unwrap(),
            "built_in"
        ));
        // An external keyboard that copies the id of the built-in one: both are said, until it leaves.
        let mut t = RefTracker::default();
        let ev = t.arrive(1, hid(1, true, true)).unwrap();
        assert!(!ev.device.details.contains_key("built_in_keyboard"));
        let ev = t.arrive(2, hid(2, true, false)).unwrap();
        assert!(!is_true(&ev.device, "built_in") && is_true(&ev.device, "built_in_keyboard"));
        let ev = t.depart(2).unwrap();
        assert!(is_true(&ev.device, "built_in") && is_true(&ev.device, UPDATE_ONLY));
    }

    #[test]
    fn ioreg_merges_interfaces_and_sees_replugging() {
        let snap = |l: &[(u64, bool)]| merge_by_id(l.iter().map(|(e, k)| hid(*e, *k, false)));
        let mut s = State::default();
        let ev = s.apply_ioreg(IoClass::Hid, snap(&[(1, false), (2, true)]));
        assert!(ev.len() == 1 && is_true(&ev[0].device, "is_keyboard"));
        assert!(s
            .apply_ioreg(IoClass::Hid, snap(&[(1, false), (2, true)]))
            .is_empty());
        let ev = s.apply_ioreg(IoClass::Hid, snap(&[(2, true)]));
        assert!(ev.len() == 1 && is_true(&ev[0].device, UPDATE_ONLY));
        for added in [vec![(2, true), (3, true)], vec![(4, true)]] {
            let ev = s.apply_ioreg(IoClass::Hid, snap(&added));
            assert!(ev.len() == 1 && ev[0].change == DeviceChange::Connected && !ev[0].initial);
        }
    }

    #[test]
    fn late_first_ioreg_answer_is_initial_per_class() {
        let mut s = State::default();
        let one = |id: &str| BTreeMap::from([(id.to_string(), dev(id, DeviceKind::Hid))]);
        assert!(s.apply_ioreg(IoClass::Hid, one("hid:1"))[0].initial);
        assert!(s.apply_ioreg(IoClass::Usb, one("usb:1"))[0].initial);
        let ev = s.apply_ioreg(IoClass::Hid, one("hid:2"));
        assert!(ev.len() == 2 && ev.iter().all(|e| !e.initial));
    }

    #[tokio::test]
    async fn watcher_reports_startup_devices_then_health_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        let (_c, cfg_rx) = watch::channel(Config::default());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (tx, mut rx) = mpsc::channel(1024);
        let ctx = MonitorContext {
            paths: Paths::with_root(dir.path()),
            config: cfg_rx,
            user: None,
            tx,
            shutdown: stop_rx,
        };
        let task = tokio::spawn(DeviceWatcher.run(ctx));
        loop {
            match tokio::time::timeout(Duration::from_secs(30), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                MonitorEvent::Device(e) => {
                    assert_eq!(e.change, DeviceChange::Connected);
                    assert!(e.initial);
                }
                MonitorEvent::MonitorHealth { ok, monitor, .. } => {
                    assert!(ok);
                    assert_eq!(monitor, MONITOR_DEVICES);
                    break;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // trigger path works without panicking
        volume_trigger().notify_one();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }
}
