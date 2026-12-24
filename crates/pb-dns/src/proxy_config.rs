//! `dnscrypt-proxy.toml` generation.
//!
//! Option names and the `public-resolvers` source (URLs + minisign key) were checked against
//! `dnscrypt-proxy/example-dnscrypt-proxy.toml` (DNSCrypt/dnscrypt-proxy master, 2026-10-25):
//! `listen_addresses`, `server_names`, `user_name` ("not supported on Windows" ⇒ supported on macOS; the
//! process re-execs itself with the same PID after binding), `require_dnssec/nolog/nofilter`,
//! `bootstrap_resolvers`, `ignore_system_dns`, `netprobe_timeout`, `netprobe_address`, `cache*`,
//! `log_file`, `log_file_latest`, `log_files_max_size/age/backups` (also rotate plugin logs),
//! `[blocked_names] blocked_names_file/log_file/log_format`, `[allowed_names] allowed_names_file`,
//! `[sources.public-resolvers] urls/cache_file/minisign_key/refresh_delay/prefix`. Hot reload stays off
//! (default since 2.1.10): the supervisor restarts the proxy when the lists change.
//!
//! Private relay ([`Upstream::Relay`], Anonymized DNSCrypt): `[anonymized_dns] routes/skip_incompatible/
//! direct_cert_fallback` and `[sources.relays]` checked against the 2.1.22 sources and `-check`.
//!
//! Tor mode ([`Upstream::Tor`], docs/TOR-MODE.md): `offline_mode` and `forwarding_rules` checked against the
//! 2.1.22 sources and run with 2.1.20.

use crate::DnsError;
use std::net::SocketAddr;
use std::path::Path;

/// Official resolver list URLs (example config, `[sources.public-resolvers]`).
pub const PUBLIC_RESOLVERS_URLS: [&str; 3] = [
    "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md",
    "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md",
    "https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md",
];
/// minisign key of the resolver lists (example config).
pub const PUBLIC_RESOLVERS_MINISIGN_KEY: &str =
    "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

/// Official relay list URLs (example config, `[sources.relays]`), signed with the same key.
pub const RELAYS_URLS: [&str; 3] = [
    "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/relays.md",
    "https://download.dnscrypt.info/resolvers-list/v3/relays.md",
    "https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/relays.md",
];
/// Resolvers of the relay mode, run by Quad9 and dnscry.pt.
///
/// The operators of [`RELAY_SERVERS`] and [`RELAYS`] must stay disjoint: a resolver and a relay in the
/// same hands could put the IP address and the names back together.
pub const RELAY_SERVERS: [&str; 3] = [
    "quad9-dnscrypt-ip4-filter-pri",
    "dnscry.pt-paris-ipv4",
    "dnscry.pt-amsterdam-ipv4",
];
/// Relays: `anon-cs-*` run by CryptoStorm, `anon-scaleway-ams` and `anon-kama` by Frank Denis (see
/// [`RELAY_SERVERS`] for the rule on operators).
pub const RELAYS: [&str; 5] = [
    "anon-cs-fr",
    "anon-cs-de",
    "anon-cs-nl",
    "anon-scaleway-ams",
    "anon-kama",
];

/// Loopback port where the sing-box of the Tor mode answers DNS queries. Same value as
/// `pb_vpn::torapps::config::DNS_PORT` (this crate does not depend on pb-vpn).
pub const TOR_DNS_PORT: u16 = 17053;

/// Content of the forwarding rules file in Tor mode: every name goes to sing-box.
pub fn tor_forwarding_rules() -> String {
    format!(". 127.0.0.1:{TOR_DNS_PORT}\n")
}

/// Where the proxy sends the queries.
#[derive(Debug, Clone, Copy)]
pub enum Upstream<'a> {
    /// Straight to these servers (`dns.upstream_servers`): they see our IP address.
    Direct(&'a [String]),
    /// To [`RELAY_SERVERS`], only ever through [`RELAYS`].
    Relay,
    /// To the sing-box of the Tor mode only, through this file ([`tor_forwarding_rules`]). No resolver is
    /// contacted and no name is written.
    Tor(&'a Path),
}

/// Inputs of [`render`].
#[derive(Debug, Clone)]
pub struct ProxyConfigParams<'a> {
    pub listen: &'a str,
    pub upstream: Upstream<'a>,
    pub blocked_names_file: &'a Path,
    pub allowed_names_file: &'a Path,
    /// Writable by the proxy (logs, resolver list cache).
    pub runtime_dir: &'a Path,
    /// Drop privileges to this user after binding port 53 (root only).
    pub user_name: Option<&'a str>,
}

/// Parse and validate the listen address: must be a loopback socket address.
pub fn parse_listen(listen: &str) -> Result<SocketAddr, DnsError> {
    let addr: SocketAddr = listen
        .trim()
        .parse()
        .map_err(|_| DnsError::Config(format!("adresse d'écoute invalide : {listen}")))?;
    if !addr.ip().is_loopback() {
        return Err(DnsError::Config(format!(
            "l'adresse d'écoute doit être locale (127.0.0.1 / ::1) : {listen}"
        )));
    }
    Ok(addr)
}

fn valid_server_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// TOML basic string with escaping.
fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn qp(p: &Path) -> String {
    q(&p.to_string_lossy())
}

fn list(items: &[String]) -> String {
    format!(
        "[{}]",
        items.iter().map(|s| q(s)).collect::<Vec<_>>().join(", ")
    )
}

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Top-level options.
fn push_main(
    c: &mut String,
    listen: &str,
    user_name: Option<&str>,
    upstream: Upstream<'_>,
    log_file: Option<&Path>,
) -> Result<(), DnsError> {
    push_listen(c, listen, user_name)?;
    let pinned = names(&RELAY_SERVERS);
    match upstream {
        Upstream::Direct(servers) => push_resolvers(c, servers, false)?,
        Upstream::Relay => push_resolvers(c, &pinned, true)?,
        Upstream::Tor(rules) => push_tor(c, rules),
    }
    // Notice: dnscrypt-proxy only writes query names to this log at the "info" and "debug" levels.
    c.push_str("log_level = 2\n");
    if let Some(log_file) = log_file {
        c.push_str(&format!("log_file = {}\n", qp(log_file)));
        c.push_str("log_file_latest = true\n");
        c.push_str("log_files_max_size = 5\nlog_files_max_age = 2\nlog_files_max_backups = 1\n");
    }
    c.push('\n');
    Ok(())
}

/// Listen address and unprivileged user.
fn push_listen(c: &mut String, listen: &str, user_name: Option<&str>) -> Result<(), DnsError> {
    let listen = parse_listen(listen)?;
    c.push_str(
        "# Généré par Parabellum (pb-dns) — ne pas modifier, réécrit à chaque changement.\n\n",
    );
    c.push_str(&format!(
        "listen_addresses = {}\n",
        list(&[listen.to_string()])
    ));
    c.push_str("max_clients = 250\n");
    if let Some(u) = user_name {
        if !valid_server_name(u) {
            return Err(DnsError::Config(format!("utilisateur invalide : {u:?}")));
        }
        c.push_str(&format!("user_name = {}\n", q(u)));
    }
    Ok(())
}

/// Tor mode: no resolver at all, every query that is not blocked goes to sing-box.
fn push_tor(c: &mut String, forwarding_rules: &Path) {
    // `offline_mode` loads neither servers nor sources. An unreachable sing-box therefore means no answer,
    // never another path.
    //
    // Without `bootstrap_resolvers` / `netprobe_address`, dnscrypt-proxy uses public defaults (8.8.8.8,
    // 9.9.9.9). Nothing needs them here; set to sing-box so that even a future use stays on the Mac.
    //
    // No cache: sing-box answers with addresses that are only valid for its current run.
    //
    // Forwarding comes after the name lists but before `block_unqualified` / `block_undelegated`: with the
    // catch-all rule they have no effect. Local names are refused by sing-box instead. `block_undelegated`
    // is still turned off explicitly: it includes `.onion`.
    c.push_str(&format!(
        "offline_mode = true\n\
         forwarding_rules = {}\n\
         dnscrypt_servers = false\n\
         doh_servers = false\n\
         odoh_servers = false\n\
         timeout = 5000\n\
         bootstrap_resolvers = ['127.0.0.1:{TOR_DNS_PORT}']\n\
         ignore_system_dns = true\n\
         netprobe_timeout = 0\n\
         netprobe_address = '127.0.0.1:{TOR_DNS_PORT}'\n\
         block_ipv6 = false\n\
         block_undelegated = false\n\
         reject_ttl = 10\n\
         cache = false\n",
        qp(forwarding_rules)
    ));
}

/// Encrypted resolvers: `server_names`, straight or through the relays.
fn push_resolvers(c: &mut String, server_names: &[String], relay: bool) -> Result<(), DnsError> {
    if let Some(bad) = server_names.iter().find(|s| !valid_server_name(s)) {
        return Err(DnsError::Config(format!(
            "nom de serveur invalide : {bad:?}"
        )));
    }
    if !server_names.is_empty() {
        c.push_str(&format!("server_names = {}\n", list(server_names)));
    }
    c.push_str(
        "ipv4_servers = true\n\
         ipv6_servers = false\n\
         dnscrypt_servers = true\n",
    );
    // Relays only carry the DNSCrypt protocol.
    c.push_str(&format!("doh_servers = {}\n", !relay));
    c.push_str(
        "odoh_servers = false\n\
         require_dnssec = false\n\
         require_nolog = true\n\
         require_nofilter = false\n\
         force_tcp = false\n\
         timeout = 5000\n\
         keepalive = 30\n\
         cert_refresh_delay = 240\n",
    );
    // Bootstrap (looking up the list mirrors) and the network probe show our IP address: in relay mode,
    // never to Quad9, which is one of the relayed resolvers.
    //
    // The network probe runs before the listeners are bound (`initializeNetworking`). Off (0) in relay mode:
    // the proxy binds, or exits because the port is taken, right away. The supervisor health-checks anyway.
    let (bootstrap, netprobe, netprobe_timeout) = if relay {
        ("'1.1.1.1:53', '1.0.0.1:53'", "1.1.1.1:53", 0)
    } else {
        ("'9.9.9.9:53', '1.1.1.1:53'", "9.9.9.9:53", 30)
    };
    c.push_str(&format!(
        "bootstrap_resolvers = [{bootstrap}]\n\
         ignore_system_dns = true\n\
         netprobe_timeout = {netprobe_timeout}\n\
         netprobe_address = '{netprobe}'\n"
    ));
    if relay {
        // One key pair per query: a resolver cannot link our queries together by their key.
        c.push_str("dnscrypt_ephemeral_keys = true\n");
    }
    c.push_str(
        "block_ipv6 = false\n\
         block_unqualified = true\n\
         block_undelegated = true\n\
         reject_ttl = 10\n\
         cache = true\n\
         cache_size = 4096\n\
         cache_min_ttl = 600\n\
         cache_max_ttl = 86400\n\
         cache_neg_min_ttl = 60\n\
         cache_neg_max_ttl = 600\n",
    );
    Ok(())
}

/// Every pinned server gets an explicit route: a server without one would be queried directly.
fn push_routes(c: &mut String) {
    c.push_str("[anonymized_dns]\nroutes = [\n");
    let via = list(&names(&RELAYS));
    for server in RELAY_SERVERS {
        c.push_str(&format!(
            "  {{ server_name = {}, via = {via} }},\n",
            q(server)
        ));
    }
    c.push_str("]\n");
    // Essential. With dnscrypt-proxy's default (`false`), `fetchDNSCryptServerInfo` drops the relay of a
    // server it finds "incompatible" and queries that server directly, showing it our IP address with a
    // mere warning in the log. `direct_cert_fallback = true` would leak it when fetching certificates.
    c.push_str("skip_incompatible = true\ndirect_cert_fallback = false\n\n");
}

fn push_source(c: &mut String, name: &str, urls: &[&str], cache_file: &Path) {
    c.push_str(&format!("[sources.{name}]\n"));
    c.push_str(&format!("urls = {}\n", list(&names(urls))));
    c.push_str(&format!("cache_file = {}\n", qp(cache_file)));
    c.push_str(&format!(
        "minisign_key = {}\n",
        q(PUBLIC_RESOLVERS_MINISIGN_KEY)
    ));
    c.push_str("refresh_delay = 73\nprefix = ''\n");
}

fn push_sources(c: &mut String, relay: bool, runtime_dir: &Path) {
    c.push_str("[sources]\n\n");
    push_source(
        c,
        "public-resolvers",
        &PUBLIC_RESOLVERS_URLS,
        &runtime_dir.join("public-resolvers.md"),
    );
    if relay {
        c.push('\n');
        push_source(c, "relays", &RELAYS_URLS, &runtime_dir.join("relays.md"));
    }
}

/// Render the configuration file.
pub fn render(p: &ProxyConfigParams<'_>) -> Result<String, DnsError> {
    let relay = matches!(p.upstream, Upstream::Relay);
    let tor = matches!(p.upstream, Upstream::Tor(_));
    let mut c = String::with_capacity(4096);
    push_main(
        &mut c,
        p.listen,
        p.user_name,
        p.upstream,
        Some(&p.runtime_dir.join("dnscrypt-proxy.log")),
    )?;

    c.push_str("[blocked_names]\n");
    c.push_str(&format!(
        "blocked_names_file = {}\n",
        qp(p.blocked_names_file)
    ));
    if !tor {
        c.push_str(&format!(
            "log_file = {}\n",
            qp(&p.runtime_dir.join(crate::BLOCKED_LOG_FILE))
        ));
        c.push_str("log_format = 'ltsv'\n");
    }
    c.push('\n');

    c.push_str("[allowed_names]\n");
    c.push_str(&format!(
        "allowed_names_file = {}\n\n",
        qp(p.allowed_names_file)
    ));

    if tor {
        return Ok(c); // no query log, no resolver source
    }

    // Intelligence (domain model): every query name is written to the proxy's stdout, which the
    // supervisor pipes to the daemon (scored in memory, never written to disk).
    c.push_str("[query_log]\n");
    c.push_str("file = '/dev/stdout'\n");
    c.push_str("format = 'ltsv'\n");
    c.push_str("ignored_qtypes = ['DNSKEY', 'NS', 'PTR', 'SOA', 'DS']\n\n");

    if relay {
        push_routes(&mut c);
    }
    push_sources(&mut c, relay, p.runtime_dir);
    Ok(c)
}

/// Configuration of the short-lived trial proxy which proves that the relays answer before the real one
/// is switched to them: relay mode on another loopback port, no filtering, no log file of any kind.
pub fn render_relay_check(
    listen: &str,
    runtime_dir: &Path,
    user_name: Option<&str>,
) -> Result<String, DnsError> {
    let mut c = String::with_capacity(4096);
    push_main(&mut c, listen, user_name, Upstream::Relay, None)?;
    push_routes(&mut c);
    push_sources(&mut c, true, runtime_dir);
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNAPSHOT: &str = r#"# Généré par Parabellum (pb-dns) — ne pas modifier, réécrit à chaque changement.

listen_addresses = ["127.0.0.1:53"]
max_clients = 250
user_name = "nobody"
server_names = ["cloudflare", "quad9-doh-ip4-port443-filter-pri"]
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = true
doh_servers = true
odoh_servers = false
require_dnssec = false
require_nolog = true
require_nofilter = false
force_tcp = false
timeout = 5000
keepalive = 30
cert_refresh_delay = 240
bootstrap_resolvers = ['9.9.9.9:53', '1.1.1.1:53']
ignore_system_dns = true
netprobe_timeout = 30
netprobe_address = '9.9.9.9:53'
block_ipv6 = false
block_unqualified = true
block_undelegated = true
reject_ttl = 10
cache = true
cache_size = 4096
cache_min_ttl = 600
cache_max_ttl = 86400
cache_neg_min_ttl = 60
cache_neg_max_ttl = 600
log_level = 2
log_file = "/Library/Application Support/Parabellum/dns/runtime/dnscrypt-proxy.log"
log_file_latest = true
log_files_max_size = 5
log_files_max_age = 2
log_files_max_backups = 1

[blocked_names]
blocked_names_file = "/Library/Application Support/Parabellum/dns/blocked-names.txt"
log_file = "/Library/Application Support/Parabellum/dns/runtime/blocked.log"
log_format = 'ltsv'

[allowed_names]
allowed_names_file = "/Library/Application Support/Parabellum/dns/allowed-names.txt"

[query_log]
file = '/dev/stdout'
format = 'ltsv'
ignored_qtypes = ['DNSKEY', 'NS', 'PTR', 'SOA', 'DS']

[sources]

[sources.public-resolvers]
urls = ["https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md", "https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md", "https://cdn.jsdelivr.net/gh/DNSCrypt/dnscrypt-resolvers@master/v3/public-resolvers.md"]
cache_file = "/Library/Application Support/Parabellum/dns/runtime/public-resolvers.md"
minisign_key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
refresh_delay = 73
prefix = ''
"#;

    fn params<'a>(
        servers: &'a [String],
        rt: &'a Path,
        b: &'a Path,
        a: &'a Path,
    ) -> ProxyConfigParams<'a> {
        ProxyConfigParams {
            listen: "127.0.0.1:53",
            upstream: Upstream::Direct(servers),
            blocked_names_file: b,
            allowed_names_file: a,
            runtime_dir: rt,
            user_name: Some("nobody"),
        }
    }

    #[test]
    fn snapshot_and_valid_toml() {
        let dns = Path::new("/Library/Application Support/Parabellum/dns");
        let rt = dns.join("runtime");
        let (b, a) = (dns.join("blocked-names.txt"), dns.join("allowed-names.txt"));
        let servers = pb_core::config::DnsConfig::default().upstream_servers;
        let out = render(&params(&servers, &rt, &b, &a)).unwrap();
        assert_eq!(out, SNAPSHOT);
        let v: toml::Value = toml::from_str(&out).unwrap();
        assert_eq!(v["listen_addresses"][0].as_str(), Some("127.0.0.1:53"));
        assert_eq!(v["blocked_names"]["log_format"].as_str(), Some("ltsv"));
        assert_eq!(
            v["sources"]["public-resolvers"]["minisign_key"].as_str(),
            Some(PUBLIC_RESOLVERS_MINISIGN_KEY)
        );
        assert_eq!(v["ignore_system_dns"].as_bool(), Some(true));
        assert_eq!(v["query_log"]["file"].as_str(), Some("/dev/stdout"));
    }

    #[test]
    fn rejects_bad_inputs() {
        let dns = Path::new("/x");
        let (rt, b, a) = (dns.join("r"), dns.join("b"), dns.join("a"));
        let bad = vec!["cloud\"flare".to_string()];
        assert!(render(&params(&bad, &rt, &b, &a)).is_err());
        let ok: Vec<String> = vec![];
        let mut p = params(&ok, &rt, &b, &a);
        p.listen = "0.0.0.0:53";
        assert!(render(&p).is_err(), "never listen on the LAN");
        p.listen = "[::1]:53";
        assert!(render(&p)
            .unwrap()
            .contains("listen_addresses = [\"[::1]:53\"]"));
        assert_eq!(q("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    /// Everything that keeps the IP address away from the resolver, in both relay renderings.
    fn assert_relay_only(v: &toml::Value) {
        let servers: Vec<&str> = v["server_names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert_eq!(servers, RELAY_SERVERS);
        assert_eq!(v["dnscrypt_servers"].as_bool(), Some(true));
        assert_eq!(v["doh_servers"].as_bool(), Some(false));
        assert_eq!(v["odoh_servers"].as_bool(), Some(false));
        assert_eq!(v["dnscrypt_ephemeral_keys"].as_bool(), Some(true));
        let main = format!("{:?} {:?}", v["bootstrap_resolvers"], v["netprobe_address"]);
        assert!(!main.contains("9.9.9.9"), "Quad9 is a relayed resolver");
        assert_eq!(
            v["netprobe_timeout"].as_integer(),
            Some(0),
            "bind the port at once, or exit"
        );
        let anon = &v["anonymized_dns"];
        assert_eq!(
            anon["skip_incompatible"].as_bool(),
            Some(true),
            "false (the default) silently queries the server directly"
        );
        assert_eq!(anon["direct_cert_fallback"].as_bool(), Some(false));
        let routes = anon["routes"].as_array().unwrap();
        let routed: Vec<&str> = routes
            .iter()
            .map(|r| r["server_name"].as_str().unwrap())
            .collect();
        assert_eq!(routed, servers, "one explicit route per server");
        for r in routes {
            let via: Vec<&str> = r["via"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap())
                .collect();
            assert_eq!(via, RELAYS);
        }
        let src = &v["sources"]["relays"];
        assert_eq!(src["urls"].as_array().unwrap().len(), 3);
        assert_eq!(
            src["minisign_key"].as_str(),
            Some(PUBLIC_RESOLVERS_MINISIGN_KEY)
        );
        assert_eq!(src["cache_file"].as_str(), Some("/x/runtime/relays.md"));
        assert_eq!(src["refresh_delay"].as_integer(), Some(73));
        assert_eq!(
            v["sources"]["public-resolvers"]["cache_file"].as_str(),
            Some("/x/runtime/public-resolvers.md")
        );
    }

    #[test]
    fn relay_mode_never_reaches_a_server_directly() {
        let dns = Path::new("/x");
        let (rt, b, a) = (dns.join("runtime"), dns.join("b"), dns.join("a"));
        let user_servers = vec!["cloudflare".to_string()];
        let direct = render(&params(&user_servers, &rt, &b, &a)).unwrap();
        assert!(!direct.contains("anonymized_dns") && !direct.contains("relays"));

        let mut p = params(&user_servers, &rt, &b, &a);
        p.upstream = Upstream::Relay;
        let v: toml::Value = toml::from_str(&render(&p).unwrap()).unwrap();
        assert_relay_only(&v);
        assert_eq!(v["listen_addresses"][0].as_str(), Some("127.0.0.1:53"));
        assert_eq!(v["user_name"].as_str(), Some("nobody"));
        assert_eq!(
            v["blocked_names"]["blocked_names_file"].as_str(),
            Some("/x/b")
        );
        assert_eq!(
            v["allowed_names"]["allowed_names_file"].as_str(),
            Some("/x/a")
        );
        assert_eq!(v["query_log"]["file"].as_str(), Some("/dev/stdout"));
    }

    /// Every string value of a TOML document, with its key.
    fn strings(key: &str, v: &toml::Value, out: &mut Vec<(String, String)>) {
        match v {
            toml::Value::String(s) => out.push((key.to_string(), s.clone())),
            toml::Value::Array(a) => a.iter().for_each(|v| strings(key, v, out)),
            toml::Value::Table(t) => t.iter().for_each(|(k, v)| strings(k, v, out)),
            _ => {}
        }
    }

    #[test]
    fn tor_mode_contacts_no_resolver() {
        let dns = Path::new("/x");
        let (rt, b, a) = (dns.join("runtime"), dns.join("b"), dns.join("a"));
        let rules = dns.join("fwd");
        let mut p = params(&[], &rt, &b, &a);
        p.upstream = Upstream::Tor(&rules);
        let v: toml::Value = toml::from_str(&render(&p).unwrap()).unwrap();

        // The whole path of a query: our lists, then sing-box.
        assert_eq!(tor_forwarding_rules(), ". 127.0.0.1:17053\n");
        assert_eq!(v["forwarding_rules"].as_str(), Some("/x/fwd"));
        assert_eq!(v["offline_mode"].as_bool(), Some(true));
        assert_eq!(v["cache"].as_bool(), Some(false));
        assert_eq!(v["listen_addresses"][0].as_str(), Some("127.0.0.1:53"));
        assert_eq!(v["user_name"].as_str(), Some("nobody"));
        assert_eq!(
            v["allowed_names"]["allowed_names_file"].as_str(),
            Some("/x/a")
        );

        // No resolver.
        for absent in ["sources", "static", "server_names", "anonymized_dns"] {
            assert!(v.get(absent).is_none(), "{absent}");
        }
        for off in ["dnscrypt_servers", "doh_servers", "odoh_servers"] {
            assert_eq!(v[off].as_bool(), Some(false), "{off}");
        }
        assert_eq!(v["netprobe_timeout"].as_integer(), Some(0));
        // These two have public defaults: they must be there.
        assert_eq!(
            v["bootstrap_resolvers"],
            toml::Value::Array(vec!["127.0.0.1:17053".into()])
        );
        assert_eq!(v["netprobe_address"].as_str(), Some("127.0.0.1:17053"));
        let mut all = Vec::new();
        strings("", &v, &mut all);
        for (key, s) in &all {
            assert!(!s.contains("://"), "{key} = {s}");
            if let Ok(addr) = s.parse::<SocketAddr>() {
                assert!(addr.ip().is_loopback(), "{key} = {s}");
            } else {
                assert!(s.starts_with('/') || s == "nobody", "{key} = {s}");
            }
        }

        // No name written: no plugin log, and the technical log stays above the levels that name queries.
        for absent in ["query_log", "nx_log"] {
            assert!(v.get(absent).is_none(), "{absent}");
        }
        let blocked = v["blocked_names"].as_table().unwrap();
        assert_eq!(blocked.len(), 1, "no log_file: {blocked:?}");
        assert_eq!(blocked["blocked_names_file"].as_str(), Some("/x/b"));
        assert_eq!(v["allowed_names"].as_table().unwrap().len(), 1);
        assert!(v["log_level"].as_integer() >= Some(2));

        // `.onion` is "undelegated".
        assert_eq!(v["block_undelegated"].as_bool(), Some(false));
    }

    #[test]
    fn relay_check_is_relay_only_and_logs_no_query() {
        let rt = Path::new("/x/runtime");
        let out = render_relay_check("127.0.0.1:40123", rt, Some("nobody")).unwrap();
        let v: toml::Value = toml::from_str(&out).unwrap();
        assert_relay_only(&v);
        assert_eq!(v["listen_addresses"][0].as_str(), Some("127.0.0.1:40123"));
        assert_eq!(v["user_name"].as_str(), Some("nobody"));
        for absent in ["log_file", "query_log", "blocked_names", "allowed_names"] {
            assert!(v.get(absent).is_none(), "{absent}");
        }
        assert!(render_relay_check("0.0.0.0:40123", rt, None).is_err());
    }

    #[test]
    fn relays_and_servers_have_different_operators() {
        /// Operator by name prefix; an unknown name must be classified here first.
        fn operator(name: &str) -> &'static str {
            match name.strip_prefix("anon-").unwrap_or(name) {
                n if n.starts_with("cs-") => "CryptoStorm",
                n if n.starts_with("scaleway-") || n == "kama" => "Frank Denis",
                n if n.starts_with("quad9-") => "Quad9",
                n if n.starts_with("dnscry.pt-") => "dnscry.pt",
                n => panic!("unknown operator: {n}"),
            }
        }
        for s in RELAY_SERVERS {
            for r in RELAYS {
                assert!(r.starts_with("anon-"), "{r} is a relay");
                assert_ne!(operator(s), operator(r), "{s} via {r}");
            }
        }
    }
}
