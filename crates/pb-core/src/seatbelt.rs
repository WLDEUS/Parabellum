//! Seatbelt entry point shared by the scan worker (pb-daemon) and the document worker (pb-cli). Each
//! caller owns its profile.

#[cfg(target_os = "macos")]
mod ffi {
    use std::os::raw::{c_char, c_int};
    extern "C" {
        // <sandbox.h>: with flags 0, `profile` is the text of an SBPL profile.
        pub fn sandbox_init(
            profile: *const c_char,
            flags: u64,
            errorbuf: *mut *mut c_char,
        ) -> c_int;
        pub fn sandbox_free_error(errorbuf: *mut c_char);
    }
}

/// Applies `profile` to this process (irreversible; children inherit it). Off macOS: unsupported.
pub fn enter(profile: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let c = std::ffi::CString::new(profile).map_err(|_| "profil invalide".to_string())?;
        let mut err: *mut std::os::raw::c_char = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated profile; `err` is an out-pointer freed below.
        let rc = unsafe { ffi::sandbox_init(c.as_ptr(), 0, &mut err) };
        if rc == 0 {
            return Ok(());
        }
        let msg = if err.is_null() {
            "sandbox_init a échoué".to_string()
        } else {
            // SAFETY: on failure `err` points at a NUL-terminated message owned by libsandbox.
            let m = unsafe { std::ffi::CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: allocated by sandbox_init.
            unsafe { ffi::sandbox_free_error(err) };
            m
        };
        Err(format!("Seatbelt : {msg}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = profile;
        Err("Seatbelt n'existe que sur macOS".into())
    }
}
