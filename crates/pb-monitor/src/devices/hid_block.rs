//! [`HidBlocker`]: opt-in, best-effort blocking of a HID device's input by *seizing* it
//! (`IOHIDDeviceOpen(dev, kIOHIDOptionsTypeSeizeDevice)`): while Parabellum holds the device
//! exclusively, its reports (keystrokes) no longer reach the rest of the system.
//!
//! Caveats (documented, **untested on real hardware**):
//! - opening keyboards may require the Input Monitoring permission (TCC `ListenEvent`) for
//!   `parabellumd`; without it `IOHIDDeviceOpen` fails with `kIOReturnNotPermitted`,
//! - a BadUSB device can type before the daemon reacts (tens to hundreds of ms),
//! - devices whose transport is SPI / FIFO or that carry the `Built-In` flag are **never** seized.
//!
//! Devices are located with `IOServiceGetMatchingServices(IOServiceMatching("IOHIDDevice"))`,
//! matched on the same id as [`crate::devices::parse::hid_from_props`] and wrapped with
//! `IOHIDDeviceCreate`; every interface of the device that matches is seized. A seizure ends with
//! [`HidBlocker::unblock`], drop, or the unplugging of the device: plugged in again, it types until
//! [`HidBlocker::block`] is called again, which looks at what is present each time ([`reconcile`]).

use crate::MonitorError;

/// One present interface of the device to block.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Interface<S> {
    /// IORegistry entry id, 0 when it could not be read.
    entry: u64,
    keyboard: bool,
    built_in: bool,
    service: S,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    NotFound,
    BuiltIn,
    Open(String),
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
struct Reconciled<H> {
    held: Vec<(u64, H)>,
    /// Interfaces that are gone: to be released.
    stale: Vec<H>,
    /// Number of interfaces held.
    result: Result<usize, Failure>,
}

/// Seizes (`open`) every present interface that is not already in `held`. Fails when one that types could not
/// be seized, or when nothing is; what was seized is kept anyway. Built-in interfaces are never seized.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn reconcile<S, H>(
    held: Vec<(u64, H)>,
    present: Vec<Interface<S>>,
    mut open: impl FnMut(S) -> Result<H, String>,
) -> Reconciled<H> {
    let (mut held, stale): (Vec<_>, Vec<_>) = held
        .into_iter()
        .partition(|(entry, _)| present.iter().any(|i| i.entry == *entry));
    let mut built_in = false;
    let (mut keyboard_error, mut other_error) = (None, None);
    for i in present {
        if i.built_in {
            built_in = true;
            continue;
        }
        if held.iter().any(|(entry, _)| *entry == i.entry) {
            continue;
        }
        let opened = if i.entry == 0 {
            Err("identifiant de registre illisible".to_string())
        } else {
            open(i.service)
        };
        match opened {
            Ok(h) => held.push((i.entry, h)),
            Err(e) if i.keyboard => keyboard_error = Some(e),
            Err(e) => other_error = Some(e),
        }
    }
    let result = match (keyboard_error, held.len()) {
        (Some(e), _) => Err(Failure::Open(e)),
        (None, 0) => Err(match other_error {
            Some(e) => Failure::Open(e),
            None if built_in => Failure::BuiltIn,
            None => Failure::NotFound,
        }),
        (None, n) => Ok(n),
    };
    Reconciled {
        held,
        stale: stale.into_iter().map(|(_, h)| h).collect(),
        result,
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use core_foundation::base::{kCFAllocatorDefault, CFRelease, CFTypeRef};
    use core_foundation::dictionary::CFDictionaryRef;
    use io_kit_sys::hid::base::IOHIDDeviceRef;
    use io_kit_sys::hid::device::{IOHIDDeviceClose, IOHIDDeviceCreate, IOHIDDeviceOpen};
    use io_kit_sys::hid::keys::{kIOHIDOptionsTypeNone, kIOHIDOptionsTypeSeizeDevice};
    use io_kit_sys::types::{io_iterator_t, io_object_t, IO_OBJECT_NULL};
    use io_kit_sys::{
        IOIteratorNext, IOObjectRelease, IOServiceGetMatchingServices, IOServiceMatching,
    };

    use super::{reconcile, Failure, Interface};
    use crate::devices::iokit::{read_properties, registry_entry_id};
    use crate::devices::parse::hid_from_props;
    use crate::MonitorError;

    struct Seized(IOHIDDeviceRef);
    // SAFETY: IOHIDDeviceRef is a CF object; open/close/release are thread-safe and we only touch
    // it under the blocker's mutex.
    unsafe impl Send for Seized {}

    impl Seized {
        fn release(self) {
            // SAFETY: we opened (seized) and own one reference to this device.
            unsafe {
                IOHIDDeviceClose(self.0, kIOHIDOptionsTypeNone);
                CFRelease(self.0 as CFTypeRef);
            }
        }
    }

    /// An IOKit object we own.
    struct Object(io_object_t);

    impl Drop for Object {
        fn drop(&mut self) {
            // SAFETY: we own exactly one reference.
            unsafe { IOObjectRelease(self.0) };
        }
    }

    fn seize(service: Object) -> Result<Seized, String> {
        // SAFETY: valid service; returns a +1 IOHIDDeviceRef or null.
        let hid = unsafe { IOHIDDeviceCreate(kCFAllocatorDefault, service.0) };
        if hid.is_null() {
            return Err("IOHIDDeviceCreate a échoué".into());
        }
        // SAFETY: valid device reference.
        let r = unsafe { IOHIDDeviceOpen(hid, kIOHIDOptionsTypeSeizeDevice) };
        if r != 0 {
            // SAFETY: balanced with IOHIDDeviceCreate.
            unsafe { CFRelease(hid as CFTypeRef) };
            return Err(format!(
                "IOHIDDeviceOpen(seize) a échoué : 0x{r:08x} (autorisation « Surveillance de l'entrée » requise ?)"
            ));
        }
        Ok(Seized(hid))
    }

    /// Interfaces of `device_id` present now.
    fn interfaces(device_id: &str) -> Result<Vec<Interface<Object>>, MonitorError> {
        // SAFETY: NUL-terminated class name; the +1 dictionary is consumed below.
        let matching = unsafe { IOServiceMatching(c"IOHIDDevice".as_ptr()) };
        if matching.is_null() {
            return Err(MonitorError::IoKit(
                "IOServiceMatching(IOHIDDevice) a échoué".into(),
            ));
        }
        let mut iter: io_iterator_t = IO_OBJECT_NULL;
        // SAFETY: consumes `matching`; on success we own `iter`.
        let kr = unsafe { IOServiceGetMatchingServices(0, matching as CFDictionaryRef, &mut iter) };
        if kr != 0 {
            return Err(MonitorError::IoKit(format!(
                "IOServiceGetMatchingServices: 0x{kr:08x}"
            )));
        }
        let iter = Object(iter);
        let mut out = Vec::new();
        loop {
            // SAFETY: valid iterator.
            let service = unsafe { IOIteratorNext(iter.0) };
            if service == IO_OBJECT_NULL {
                return Ok(out);
            }
            let service = Object(service);
            let dev = read_properties(service.0, false).and_then(|p| hid_from_props(&p));
            if let Some(dev) = dev.filter(|d| d.id == device_id) {
                let is = |k: &str, unknown: bool| {
                    dev.details.get(k).map(|v| v == "true").unwrap_or(unknown)
                };
                out.push(Interface {
                    entry: registry_entry_id(service.0),
                    keyboard: is("is_keyboard", true),
                    built_in: is("built_in", true),
                    service,
                });
            }
        }
    }

    #[derive(Default)]
    pub struct Inner {
        /// Seized interfaces by device id, each with its registry entry id.
        seized: Mutex<HashMap<String, Vec<(u64, Seized)>>>,
    }

    impl Inner {
        pub fn block(&self, device_id: &str) -> Result<usize, MonitorError> {
            if !device_id.starts_with("hid:") {
                return Err(MonitorError::Refused(format!(
                    "{device_id} n'est pas un périphérique HID"
                )));
            }
            let mut map = self.seized.lock().unwrap_or_else(|e| e.into_inner());
            let present = interfaces(device_id)?;
            let r = reconcile(map.remove(device_id).unwrap_or_default(), present, seize);
            r.stale.into_iter().for_each(Seized::release);
            if !r.held.is_empty() {
                map.insert(device_id.to_string(), r.held);
            }
            r.result.map_err(|e| match e {
                Failure::NotFound => MonitorError::NotFound(device_id.to_string()),
                Failure::BuiltIn => {
                    MonitorError::Refused("périphérique intégré : jamais bloqué".into())
                }
                Failure::Open(e) => MonitorError::IoKit(e),
            })
        }

        pub fn unblock(&self, device_id: &str) -> bool {
            let mut map = self.seized.lock().unwrap_or_else(|e| e.into_inner());
            match map.remove(device_id) {
                Some(v) => {
                    v.into_iter().for_each(|(_, s)| s.release());
                    true
                }
                None => false,
            }
        }

        pub fn blocked(&self) -> Vec<String> {
            let map = self.seized.lock().unwrap_or_else(|e| e.into_inner());
            let mut v: Vec<String> = map.keys().cloned().collect();
            v.sort();
            v
        }
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            let mut map = self.seized.lock().unwrap_or_else(|e| e.into_inner());
            for (_, v) in map.drain() {
                v.into_iter().for_each(|(_, s)| s.release());
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use crate::MonitorError;

    #[derive(Default)]
    pub struct Inner;

    impl Inner {
        pub fn block(&self, _device_id: &str) -> Result<usize, MonitorError> {
            Err(MonitorError::Unsupported("blocage HID (macOS uniquement)"))
        }
        pub fn unblock(&self, _device_id: &str) -> bool {
            false
        }
        pub fn blocked(&self) -> Vec<String> {
            Vec::new()
        }
    }
}

/// Seizes HID devices to block their input (see module docs). Thread-safe; share it with `Arc`.
#[derive(Default)]
pub struct HidBlocker {
    inner: imp::Inner,
}

impl std::fmt::Debug for HidBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HidBlocker")
            .field("blocked", &self.inner.blocked())
            .finish()
    }
}

impl HidBlocker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seizes every interface of the HID device `device_id` (`hid:<vid>:<pid>:<serial|loc-…>`).
    /// To be called again each time the device or one of its interfaces appears: only what is not held yet is
    /// seized. Returns the number of interfaces held. Errors: not found, built-in device (refused), one of its
    /// keyboard interfaces not seized (`IOHIDDeviceOpen` failure, permission; the others stay seized),
    /// unsupported platform. Blocking IOKit calls: run it in `spawn_blocking`.
    pub fn block(&self, device_id: &str) -> Result<usize, MonitorError> {
        self.inner.block(device_id)
    }

    /// Releases a seized device. Returns `false` if it was not blocked.
    pub fn unblock(&self, device_id: &str) -> bool {
        self.inner.unblock(device_id)
    }

    /// Ids currently blocked.
    pub fn blocked(&self) -> Vec<String> {
        self.inner.blocked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(entry: u64, keyboard: bool) -> Interface<u64> {
        Interface {
            entry,
            keyboard,
            built_in: false,
            service: entry,
        }
    }

    #[test]
    fn replugged_and_added_interfaces_are_seized() {
        let r = reconcile(vec![], vec![iface(1, true)], Ok);
        assert_eq!((r.held.clone(), r.result), (vec![(1, 1)], Ok(1)));
        // Nothing new: not opened twice.
        let r = reconcile(r.held, vec![iface(1, true)], |_| panic!("already held"));
        assert_eq!(r.result, Ok(1));
        // A second interface, or a second identical keyboard.
        let r = reconcile(r.held, vec![iface(1, true), iface(2, true)], |s| {
            assert_eq!(s, 2);
            Ok(s)
        });
        assert_eq!(r.result, Ok(2));
        // Unplugged and plugged in again: new entries, the old ones are released.
        let r = reconcile(r.held, vec![iface(3, true)], Ok);
        assert_eq!((r.held, r.stale), (vec![(3, 3)], vec![1, 2]));
        // Gone.
        let r = reconcile(vec![(3, 3)], Vec::<Interface<u64>>::new(), Ok);
        assert!(r.held.is_empty() && r.stale == [3] && r.result == Err(Failure::NotFound));
    }

    #[test]
    fn a_keyboard_interface_left_free_is_a_failure() {
        let refuse = |n: u64| {
            move |s: u64| {
                if s == n {
                    Err("non".to_string())
                } else {
                    Ok(s)
                }
            }
        };
        let both = || vec![iface(1, true), iface(2, true), iface(3, false)];
        let r = reconcile(vec![], both(), refuse(2));
        assert_eq!(r.result, Err(Failure::Open("non".into())));
        assert_eq!(r.held, vec![(1, 1), (3, 3)], "kept");
        // Tried again next time.
        assert_eq!(reconcile(r.held, both(), Ok).result, Ok(3));
        // One that does not type may fail, unless it is the only one.
        assert_eq!(reconcile(vec![], both(), refuse(3)).result, Ok(2));
        let r = reconcile(vec![], vec![iface(3, false)], refuse(3));
        assert_eq!(r.result, Err(Failure::Open("non".into())));
        // Entry id unreadable: it could not be followed.
        assert!(reconcile(vec![], vec![iface(0, true)], Ok).result.is_err());
        // Built-in: never; an external one that copies its identity is seized all the same.
        let built_in = |entry| Interface {
            built_in: true,
            ..iface(entry, true)
        };
        let r = reconcile(vec![], vec![built_in(1)], Ok);
        assert_eq!(r.result, Err(Failure::BuiltIn));
        let r = reconcile(vec![], vec![built_in(1), iface(2, true)], Ok);
        assert_eq!((r.held, r.result), (vec![(2, 2)], Ok(1)));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn unsupported_off_macos() {
        let b = HidBlocker::new();
        assert!(matches!(
            b.block("hid:05ac:0221:loc-1"),
            Err(MonitorError::Unsupported(_))
        ));
        assert!(!b.unblock("hid:05ac:0221:loc-1"));
        assert!(b.blocked().is_empty());
    }
}
