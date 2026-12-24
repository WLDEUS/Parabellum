//! sing-box configuration of the Tor mode. Same rules, in the same order, as docs/TOR-MODE.md: the first match
//! wins, `direct` is only reachable by an identified program that is not chosen, everything else ends in Tor.

use super::apps::TorApp;
use crate::singbox::{TUN_ADDRESS_V4, TUN_ADDRESS_V6};
use serde_json::{json, Value};
use std::path::Path;

/// Port where dnscrypt-proxy forwards the questions it did not block.
pub const DNS_PORT: u16 = 17053;
/// Fake addresses: 198.19.0.0/16 cut into this many /18.
pub const FAKE_RANGES: u8 = 4;
const DOH_SERVER: &str = "9.9.9.9";
const DOH_NAME: &str = "dns.quad9.net";
/// Shared outbounds: system services working for a chosen application, and unidentified connections.
const SYSTEM_TAG: &str = "system";
const REST_TAG: &str = "rest";
const MDNS_RESPONDER: &str = "/usr/sbin/mDNSResponder";
const TRUSTD: &str = "/usr/libexec/trustd";
/// The system copy or the one of a Safari update (`/System/Volumes/Preboot/Cryptexes/…`).
const WEBKIT_REGEX: &str = r"/com\.apple\.WebKit\.Networking$";

/// Names that only exist on a local network (list of dnscrypt-proxy's `block_undelegated`, without the default names
/// of routers nobody uses), and `.onion` left out: a chosen application needs it.
const LOCAL_SUFFIXES: [&str; 28] = [
    "alt",
    "corp",
    "dhcp",
    "domain",
    "example",
    "fritz.box",
    "grp",
    "home",
    "home.arpa",
    "hub",
    "internal",
    "intra",
    "intranet",
    "invalid",
    "lan",
    "loc",
    "local",
    "localdomain",
    "localhost",
    "localnet",
    "mail",
    "modem",
    "priv",
    "private",
    "prv",
    "router",
    "test",
    "workgroup",
];
/// Names without a dot, then the reverse zones of private, shared, link-local and loopback addresses.
const LOCAL_REGEXES: [&str; 3] = [
    r"^[^.]+$",
    r"(^|\.)(0|10|127|254\.169|168\.192|(1[6-9]|2[0-9]|3[01])\.172|(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.100)\.in-addr\.arpa$",
    r"(^|\.)([cd]\.f|[89ab]\.e\.f|[01](\.0){31})\.ip6\.arpa$",
];

pub struct TorConfig<'a> {
    pub apps: &'a [TorApp],
    /// Executable of the Tor client.
    pub client: &'a Path,
    /// Executable of our dnscrypt-proxy, which only has to reach 127.0.0.1 in this mode.
    pub dns_proxy: &'a Path,
    pub socks_port: u16,
    /// Random ends of the SOCKS user names, one per outbound: applications, then system services, then the rest.
    /// Only sing-box knows them, so that no other program of the Mac can share the circuits of an application.
    pub secrets: &'a [String],
    /// Which /18 of fake addresses, see [`FAKE_RANGES`].
    pub fake_range: u8,
}

/// The SOCKS user name selects the Tor circuits.
fn socks(tag: &str, secret: &str, port: u16) -> Value {
    json!({
        "type": "socks", "tag": tag,
        "server": "127.0.0.1", "server_port": port, "version": "5",
        "username": format!("{tag}-{secret}"), "password": "x",
        "bind_interface": "lo0",
    })
}

fn doh(tag: &str) -> Value {
    json!({
        "type": "https", "tag": tag, "server": DOH_SERVER,
        "tls": {"enabled": true, "server_name": DOH_NAME},
    })
}

/// `matcher` goes to the SOCKS outbound `tag`, its UDP is refused (Tor only carries TCP).
fn through_tor(rules: &mut Vec<Value>, matcher: Value, tag: &str) {
    let mut udp = matcher.clone();
    udp["network"] = json!("udp");
    udp["action"] = json!("reject");
    let mut rest = matcher;
    rest["action"] = json!("route");
    rest["outbound"] = json!(tag);
    rules.extend([udp, rest]);
}

pub fn build_config(c: &TorConfig) -> Value {
    let mut tags: Vec<String> = c.apps.iter().map(TorApp::tag).collect();
    tags.extend([SYSTEM_TAG.into(), REST_TAG.into()]);
    let mut outbounds: Vec<Value> = tags
        .iter()
        .zip(c.secrets)
        .map(|(tag, secret)| socks(tag, secret, c.socks_port))
        .collect();
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut rules = vec![
        json!({"inbound": "dns-in", "action": "hijack-dns"}),
        json!({"port": 53, "action": "hijack-dns"}),
        json!({"process_path": [MDNS_RESPONDER, c.dns_proxy.to_string_lossy()], "action": "reject"}),
        json!({"process_path": [c.client.to_string_lossy()], "action": "route", "outbound": "direct"}),
    ];
    for a in c.apps {
        let matcher = json!({"process_path_regex": [a.pattern()]});
        through_tor(&mut rules, matcher, &a.tag());
    }
    through_tor(&mut rules, json!({"process_path": [TRUSTD]}), SYSTEM_TAG);
    if c.apps.iter().any(|a| a.uses_webkit) {
        let matcher = json!({"process_path_regex": [WEBKIT_REGEX]});
        through_tor(&mut rules, matcher, SYSTEM_TAG);
    }
    rules.extend([
        json!({"domain_suffix": ["onion"], "action": "reject"}),
        json!({"process_path_regex": ["."], "action": "route", "outbound": "direct"}),
        json!({"network": "udp", "action": "reject"}),
    ]);

    let mut dns_tor = doh("dns-tor");
    dns_tor["detour"] = json!(REST_TAG);
    let range = u32::from(c.fake_range % FAKE_RANGES) * 64;
    json!({
        // Not "error": those lines hold the names of the sites.
        "log": {"level": "fatal", "timestamp": true},
        "dns": {
            "servers": [
                {"type": "fakeip", "tag": "dns-fake", "inet4_range": format!("198.19.{range}.0/18")},
                doh("dns-direct"),
                dns_tor,
            ],
            // A local name says a lot about the network: answered here, never sent to a resolver.
            // HTTPS and SVCB get an empty answer from fakeip: a real one could carry real addresses.
            "rules": [
                {
                    "domain_suffix": LOCAL_SUFFIXES,
                    "domain_regex": LOCAL_REGEXES,
                    "action": "predefined", "rcode": "NXDOMAIN",
                },
                {
                    "query_type": ["A", "AAAA", "HTTPS", "SVCB"],
                    "action": "route", "server": "dns-fake", "rewrite_ttl": 1,
                },
            ],
            "final": "dns-tor",
        },
        "inbounds": [
            {
                "type": "tun", "tag": "tun-in",
                "address": [TUN_ADDRESS_V4, TUN_ADDRESS_V6],
                "auto_route": true, "strict_route": true,
            },
            {"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": DNS_PORT},
        ],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": REST_TAG,
            "auto_detect_interface": true,
            "default_domain_resolver": {"server": "dns-direct", "strategy": "prefer_ipv4"},
        },
    })
}
