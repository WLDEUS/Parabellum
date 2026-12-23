//! Cible témoin : elle doit échouer. Elle prouve que le harnais et la CI voient un crash et gardent
//! l'entrée. Elle ne teste rien de Parabellum.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    assert!(!data.starts_with(b"PB!"), "crash volontaire");
});
