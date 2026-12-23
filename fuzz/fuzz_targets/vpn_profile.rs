//! Profil VPN importé (lien ou fichier WireGuard) et configuration sing-box qui en découle.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_core::config::is_host_or_ip;
use pb_vpn::profile::{parse, MAX_PROFILE_BYTES};
use pb_vpn::singbox::{build_config, SingBoxOptions};
use std::net::{IpAddr, Ipv4Addr};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(profile) = parse(text, 1_700_000_000) else {
        return;
    };
    assert!(text.len() <= MAX_PROFILE_BYTES);
    assert!(profile.port > 0);
    assert!(is_host_or_ip(&profile.server), "serveur non validé");
    assert!(!profile.name.is_empty());
    assert!(!profile.name.chars().any(char::is_control));

    let info = profile.info();
    assert_eq!(info.port, profile.port);
    assert_eq!(info.warnings, profile.security_warnings());
    serde_json::to_vec(&info).expect("description sérialisable");

    for flags in [false, true] {
        let opts = SingBoxOptions {
            server_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            tunnel_ipv6: flags,
            allow_lan: flags,
            local_dns: flags.then(|| (Ipv4Addr::LOCALHOST, 53).into()),
        };
        let config = build_config(&profile, &opts);
        assert!(config.is_object());
        serde_json::to_vec(&config).expect("configuration sérialisable");
    }
});
