//! Kill switch: pf rules in the `com.apple/250.Parabellum` anchor.
//!
//! The stock `/etc/pf.conf` evaluates `anchor "com.apple/*"`, so rules loaded into a child anchor apply
//! without editing any system file. pf itself is enabled with a reference token (`pfctl -E`, released with
//! `pfctl -X <token>`), so other users of pf (e.g. Internet Sharing) are not disturbed. The token and the
//! anchor name are saved in `killswitch.json` for crash recovery.
//!
//! Policy (outbound only; replies to allowed traffic are stateful): loopback, the tunnel interfaces, DHCP
//! v4/v6 towards the local network only, ICMPv6 neighbour discovery, the VPN server IPs on the VPN's own
//! ports (every port when they are unknown: VPN driven by macOS) and — with `allow_lan` — the private,
//! link-local and multicast ranges; everything else is refused (`block return`: applications fail fast
//! instead of hanging).
//!
//! VPN key ([`render_key_rules`]): the remote computer calls this Mac, from an address that may change. Incoming
//! connections to the key listener open a state that lets their replies out; the only outbound rule covers
//! the listener port towards the current remote computer, for a session opened before the rules were loaded.
//! Both only match sockets of the `sshd` account (`user`): another program holding the port gets nothing.
//!
//! Guest key ([`render_guest_rules`]): the same two rules, whatever the exit is; the guest's traffic itself leaves
//! like any other, through the tunnel or not at all.
//!
//! DHCP (audit VPN-1): "any address, port 67" let any program that binds port 68 talk to an Internet host
//! outside the tunnel. Renewal by unicast reaches a server on a private, link-local or CGNAT address; with
//! a server on a public address that unicast is refused and the client rebinds by broadcast before the
//! lease ends (RFC 2131, T2). DHCPv6 clients only ever write to the link-local multicast scope.

use crate::fsutil;
use crate::profile::{Protocol, VpnProfile};
use crate::sys::{System, CMD_TIMEOUT, PFCTL};
use crate::VpnError;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// pf anchor holding the rules.
pub const ANCHOR: &str = "com.apple/250.Parabellum";
/// Stock pf configuration (loaded only if the main ruleset lacks the `com.apple/*` anchor hook).
pub const PF_CONF: &str = "/etc/pf.conf";
/// DHCP towards the local network and IPv6 neighbour discovery.
pub(crate) const LINK_RULES: &str =
    "pass out quick inet proto udp from any port 68 to { 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } port 67\n\
     pass in quick inet proto udp from any port 67 to any port 68 no state\n\
     pass out quick inet6 proto udp from any port 546 to ff02::/16 port 547\n\
     pass in quick inet6 proto udp from any port 547 to any port 546 no state\n\
     pass quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv, redir }\n";
/// Private, link-local and multicast ranges.
pub(crate) const LAN_RULES: &str =
    "pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }\n\
     pass out quick inet6 from any to { fe80::/10, fc00::/7, ff00::/8 }\n";
const RULES_FILE: &str = "killswitch.pf";
const STATE_FILE: &str = "killswitch.json";

/// What the rules must let through.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillSwitchRules {
    /// Tunnel interfaces (`utunN`): the VPN's own plus the system's existing ones.
    pub tunnel_interfaces: Vec<String>,
    /// VPN server addresses.
    pub server_ips: Vec<IpAddr>,
    /// Server ports, inclusive ranges, TCP and UDP. Empty = unknown: every protocol and port.
    pub server_ports: Vec<(u16, u16)>,
    pub allow_lan: bool,
}

/// pf expands each port range into one rule per protocol and address.
const MAX_PORT_RANGES: usize = 64;

/// Every port `profile` may use, so that a reconnection (Hysteria2 port hopping included) always goes
/// through. Overlapping or adjacent ranges are merged. Empty (= no port restriction) if one of them cannot
/// be read or if more than [`MAX_PORT_RANGES`] remain: the VPN must stay reachable, and `pfctl` must not
/// choke on the rules.
pub fn profile_ports(profile: &VpnProfile) -> Vec<(u16, u16)> {
    let mut out = vec![(profile.port, profile.port)];
    if let Protocol::Hysteria2 { server_ports, .. } = &profile.protocol {
        for range in server_ports {
            let parsed = range
                .split_once(':')
                .and_then(|(a, b)| Some((a.parse::<u16>().ok()?, b.parse::<u16>().ok()?)));
            match parsed {
                Some((a, b)) if a <= b => out.push((a, b)),
                _ => return Vec::new(),
            }
        }
    }
    out.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (a, b) in out {
        match merged.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    if merged.len() > MAX_PORT_RANGES {
        merged.clear();
    }
    merged
}

pub(crate) fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
        && s.as_bytes()[0].is_ascii_alphabetic()
}

/// What a VPN key used as exit needs instead of the server rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRules {
    /// Port of the dedicated `sshd`, which must be running.
    pub listen_port: u16,
    /// Account `sshd` runs as.
    pub uid: u32,
    /// Remote computer, while connected.
    pub peer: Option<IpAddr>,
}

/// Render the anchor rules (pure).
pub fn render_rules(r: &KillSwitchRules) -> String {
    render(r, None, &[])
}

/// Same for a VPN key (pure): `r.server_ips` and `r.server_ports` are ignored.
pub fn render_key_rules(r: &KillSwitchRules, key: KeyRules) -> String {
    render(r, Some(key), &[])
}

/// [`render_key_rules`] or, without `key`, [`render_rules`], plus what the session of each guest key needs (pure).
pub fn render_guest_rules(
    r: &KillSwitchRules,
    key: Option<KeyRules>,
    guests: &[KeyRules],
) -> String {
    render(r, key, guests)
}

fn push_key_rules(out: &mut String, key: KeyRules) {
    let (port, uid) = (key.listen_port, key.uid);
    out.push_str(&format!(
        "pass in quick proto tcp from any to any port {port} user {uid} flags S/SA keep state\n"
    ));
    if let Some(ip) = key.peer {
        let fam = if ip.is_ipv4() { "inet" } else { "inet6" };
        // `no state`: a state created in the middle of a connection lacks its window scaling and stalls it.
        out.push_str(&format!(
            "pass out quick {fam} proto tcp from any port {port} to {ip} user {uid} flags any no state\n"
        ));
    }
}

fn render(r: &KillSwitchRules, key: Option<KeyRules>, guests: &[KeyRules]) -> String {
    let mut out = String::from(
        "# Parabellum kill switch (generated; removed when the VPN is not wanted)\n\
         pass quick on lo0 all\n",
    );
    let mut ifs: Vec<&String> = r
        .tunnel_interfaces
        .iter()
        .filter(|i| valid_ifname(i))
        .collect();
    ifs.sort();
    ifs.dedup();
    for i in ifs {
        out.push_str(&format!("pass quick on {i} all\n"));
    }
    out.push_str(LINK_RULES);
    let mut incoming = String::new();
    for guest in guests {
        push_key_rules(&mut incoming, *guest);
    }
    let mut ips = match key {
        Some(key) => {
            push_key_rules(&mut out, key);
            vec![]
        }
        None => r.server_ips.clone(),
    };
    for line in incoming.split_inclusive('\n') {
        if !out.contains(line) {
            out.push_str(line);
        }
    }
    ips.sort();
    ips.dedup();
    let mut ports = r.server_ports.clone();
    ports.sort_unstable();
    ports.dedup();
    let ports: Vec<String> = ports
        .iter()
        .map(|(a, b)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}:{b}")
            }
        })
        .collect();
    for ip in ips {
        let fam = if ip.is_ipv4() { "inet" } else { "inet6" };
        if ports.is_empty() {
            out.push_str(&format!("pass out quick {fam} from any to {ip}\n"));
        } else {
            out.push_str(&format!(
                "pass out quick {fam} proto {{ tcp, udp }} from any to {ip} port {{ {} }}\n",
                ports.join(", ")
            ));
        }
    }
    if r.allow_lan {
        out.push_str(LAN_RULES);
    }
    out.push_str("block return out quick all\n");
    out
}

/// Crash-recovery record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KillSwitchRecord {
    pub anchor: String,
    /// `pfctl -E` reference token, if we enabled pf.
    #[serde(default)]
    pub token: Option<String>,
    pub applied_at: i64,
}

/// `Token : 1234567890` in `pfctl -E` output.
pub fn parse_token(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case("token"))
            .then(|| v.trim().to_string())
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// The main ruleset hooks the `com.apple/*` anchors (`pfctl -s rules`).
pub fn main_has_apple_anchor(out: &str) -> bool {
    out.lines()
        .any(|l| l.trim_start().starts_with("anchor \"com.apple/*\""))
}

/// Applies / removes the anchor rules.
pub struct KillSwitch {
    sys: Arc<dyn System>,
    dir: PathBuf,
    /// Rules currently loaded (to skip identical reloads).
    applied: std::sync::Mutex<Option<String>>,
}

impl KillSwitch {
    pub fn new(sys: Arc<dyn System>, dir: &Path) -> Self {
        Self {
            sys,
            dir: dir.to_path_buf(),
            applied: std::sync::Mutex::new(None),
        }
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_FILE)
    }

    /// Rules are loaded.
    pub fn is_applied(&self) -> bool {
        self.applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    async fn pfctl(&self, args: &[&str]) -> Result<crate::sys::CmdOutput, VpnError> {
        let out = self
            .sys
            .run(PFCTL, args, CMD_TIMEOUT)
            .await
            .map_err(VpnError::Failed)?;
        Ok(out)
    }

    /// Load `rules` (no-op when identical to the loaded ones) and make sure pf is enabled and evaluates the
    /// anchor.
    pub async fn apply(&self, rules: &str, now: i64) -> Result<(), VpnError> {
        if !self.sys.is_macos() {
            return Err(VpnError::Unavailable(
                "coupe-circuit indisponible (macOS uniquement)".into(),
            ));
        }
        if self
            .applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(rules)
        {
            return Ok(());
        }
        let path = self.dir.join(RULES_FILE);
        fsutil::write_private(&path, rules.as_bytes())
            .map_err(|e| VpnError::Failed(format!("règles pf : {e}")))?;
        let path_s = path.to_string_lossy().to_string();
        let out = self.pfctl(&["-a", ANCHOR, "-f", &path_s]).await?;
        if !out.success() {
            return Err(VpnError::Failed(format!(
                "pfctl a refusé les règles : {}",
                last_line(&out.combined())
            )));
        }
        // Enable pf once (reference counted) and remember the token.
        let mut record: KillSwitchRecord = fsutil::read_json(&self.state_path())
            .ok()
            .flatten()
            .unwrap_or_default();
        if record.token.is_none() {
            let out = self.pfctl(&["-E"]).await?;
            record.token = parse_token(&out.combined());
            if record.token.is_none() {
                tracing::warn!(output = %out.combined(), "pfctl -E returned no token");
            }
        }
        record.anchor = ANCHOR.into();
        record.applied_at = now;
        fsutil::write_json(&self.state_path(), &record)
            .map_err(|e| VpnError::Failed(format!("état du coupe-circuit : {e}")))?;
        // The anchor is only evaluated if the main ruleset hooks com.apple/*.
        let main = self.pfctl(&["-s", "rules"]).await?;
        if !main_has_apple_anchor(&main.stdout) {
            tracing::warn!("pf main ruleset lacks the com.apple anchor hook: loading /etc/pf.conf");
            let out = self.pfctl(&["-f", PF_CONF]).await?;
            let main = self.pfctl(&["-s", "rules"]).await?;
            if !out.success() || !main_has_apple_anchor(&main.stdout) {
                let _ = self.remove().await;
                return Err(VpnError::Failed(
                    "pf n'évalue pas l'ancre com.apple (configuration /etc/pf.conf modifiée ?)"
                        .into(),
                ));
            }
        }
        *self.applied.lock().unwrap_or_else(|e| e.into_inner()) = Some(rules.to_string());
        Ok(())
    }

    /// Flush the anchor and release our pf reference (fail open). Idempotent.
    pub async fn remove(&self) -> Result<(), VpnError> {
        let had = self
            .applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some();
        let record: Option<KillSwitchRecord> = fsutil::read_json(&self.state_path()).ok().flatten();
        if !self.sys.is_macos() {
            return Ok(());
        }
        if !had && record.is_none() {
            return Ok(());
        }
        let mut errors = Vec::new();
        match self.pfctl(&["-a", ANCHOR, "-F", "all"]).await {
            Ok(o) if o.success() => {}
            Ok(o) => errors.push(last_line(&o.combined())),
            Err(e) => errors.push(e.to_string()),
        }
        if let Some(token) = record.and_then(|r| r.token) {
            match self.pfctl(&["-X", &token]).await {
                Ok(o) if o.success() => {}
                // An unknown token (reboot) is not an error.
                Ok(o) => tracing::debug!(output = %o.combined(), "pfctl -X"),
                Err(e) => errors.push(e.to_string()),
            }
        }
        let _ = fsutil::remove(&self.state_path());
        let _ = fsutil::remove(&self.dir.join(RULES_FILE));
        if errors.is_empty() {
            Ok(())
        } else {
            Err(VpnError::Failed(format!(
                "retrait du coupe-circuit incomplet : {}",
                errors.join(" ; ")
            )))
        }
    }

    /// Startup: whatever a previous run left is removed (the service re-applies what is wanted). The anchor
    /// is flushed even without a record (crash between load and save).
    pub async fn recover(&self) {
        if !self.sys.is_macos() {
            return;
        }
        let record: Option<KillSwitchRecord> = fsutil::read_json(&self.state_path()).ok().flatten();
        if record.is_some() {
            tracing::warn!("kill switch left by a previous run: removing it");
        }
        *self.applied.lock().unwrap_or_else(|e| e.into_inner()) = Some(String::new());
        if let Err(e) = self.remove().await {
            tracing::warn!(error = %e, "kill switch recovery");
        }
    }
}

pub(crate) fn last_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.contains("ALTQ"))
        .unwrap_or("erreur inconnue")
        .chars()
        .take(300)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::FakeSystem;

    #[test]
    fn rules_text() {
        let r = KillSwitchRules {
            tunnel_interfaces: vec![
                "utun4".into(),
                "utun0".into(),
                "bad name".into(),
                "utun4".into(),
            ],
            server_ips: vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
            server_ports: vec![],
            allow_lan: true,
        };
        let t = render_rules(&r);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[1], "pass quick on lo0 all");
        assert_eq!(lines[2], "pass quick on utun0 all");
        assert_eq!(lines[3], "pass quick on utun4 all");
        assert!(!t.contains("bad name"));
        assert!(t.contains("pass out quick inet from any to 203.0.113.7\n"));
        assert!(t.contains("pass out quick inet6 from any to 2001:db8::1\n"));
        assert!(t.contains("192.168.0.0/16"));
        assert!(t.contains("icmp6-type { routersol"));
        assert_eq!(*lines.last().unwrap(), "block return out quick all");
        let no_lan = render_rules(&KillSwitchRules {
            allow_lan: false,
            ..r
        });
        assert!(!no_lan.contains("pass out quick inet from any to {"));
        assert!(!no_lan.contains("fc00::/7"));
        assert!(no_lan.contains("port 67"));
    }

    /// Audit VPN-1: port 68 -> 67 (546 -> 547) must not reach the Internet, and an incoming packet must
    /// not open a state that lets the answer out.
    #[test]
    fn dhcp_stays_on_the_local_network() {
        let t = render_rules(&KillSwitchRules::default());
        let dhcp: Vec<&str> = t
            .lines()
            .filter(|l| l.contains("port 67") || l.contains("port 547"))
            .collect();
        assert_eq!(dhcp.len(), 4, "{t}");
        for l in dhcp {
            if l.starts_with("pass out") {
                assert!(!l.contains("to any"), "{l}");
            } else {
                assert!(l.ends_with(" no state"), "{l}");
            }
        }
        // Discovery / rebinding (broadcast) and unicast renewal with a home, shared or CGNAT server.
        for dst in [
            "255.255.255.255",
            "192.168.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "100.64.0.0/10",
            "ff02::/16",
        ] {
            assert!(t.contains(dst), "{dst}");
        }
    }

    /// Audit VPN-1: the server is only reachable on the VPN's ports.
    #[test]
    fn server_rule_is_limited_to_the_vpn_ports() {
        let mut r = KillSwitchRules {
            server_ips: vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
            server_ports: vec![(2000, 3000), (443, 443), (443, 443)],
            ..Default::default()
        };
        let t = render_rules(&r);
        assert!(t.contains(
            "pass out quick inet proto { tcp, udp } from any to 203.0.113.7 port { 443, 2000:3000 }\n"
        ));
        assert!(t.contains(
            "pass out quick inet6 proto { tcp, udp } from any to 2001:db8::1 port { 443, 2000:3000 }\n"
        ));
        assert!(!t.contains("to 203.0.113.7\n"));
        // Unknown ports (VPN driven by macOS): the server stays reachable.
        r.server_ports.clear();
        assert!(render_rules(&r).contains("pass out quick inet from any to 203.0.113.7\n"));
    }

    #[test]
    fn key_rules_text() {
        let r = KillSwitchRules {
            tunnel_interfaces: vec!["utun4".into()],
            // Left over from an imported profile: not reachable while a key is used.
            server_ips: vec!["203.0.113.7".parse().unwrap()],
            server_ports: vec![],
            allow_lan: false,
        };
        let key = |peer: Option<&str>| KeyRules {
            listen_port: 8822,
            uid: 75,
            peer: peer.map(|p| p.parse().unwrap()),
        };
        // Everything but the key's own lines is the common part of the rules.
        let common = render_rules(&KillSwitchRules {
            server_ips: vec![],
            ..r.clone()
        });
        let end = "block return out quick all\n";
        let head = common.strip_suffix(end).unwrap();
        let incoming =
            "pass in quick proto tcp from any to any port 8822 user 75 flags S/SA keep state\n";
        assert_eq!(
            render_key_rules(&r, key(None)),
            format!("{head}{incoming}{end}")
        );
        assert_eq!(
            render_key_rules(&r, key(Some("192.0.2.9"))),
            format!(
                "{head}{incoming}pass out quick inet proto tcp from any port 8822 to 192.0.2.9 user 75 flags any no state\n{end}"
            )
        );
        assert_eq!(
            render_key_rules(&r, key(Some("2001:db8::9"))),
            format!(
                "{head}{incoming}pass out quick inet6 proto tcp from any port 8822 to 2001:db8::9 user 75 flags any no state\n{end}"
            )
        );
    }

    #[test]
    fn guest_rules_text() {
        let r = KillSwitchRules {
            server_ips: vec!["203.0.113.7".parse().unwrap()],
            server_ports: vec![(443, 443)],
            ..Default::default()
        };
        let guest = |peer: Option<&str>| KeyRules {
            listen_port: 8822,
            uid: 75,
            peer: peer.map(|p| p.parse().unwrap()),
        };
        assert_eq!(render_guest_rules(&r, None, &[]), render_rules(&r));
        let own = |rules: &str| -> Vec<String> {
            let l = rules.lines().filter(|l| l.contains("8822"));
            l.map(str::to_string).collect()
        };
        let incoming =
            "pass in quick proto tcp from any to any port 8822 user 75 flags S/SA keep state";
        let t = render_guest_rules(&r, None, &[guest(None)]);
        assert_eq!(own(&t), [incoming]);
        assert!(t.contains("to 203.0.113.7 port { 443 }\n"));
        assert!(t.ends_with("block return out quick all\n"));
        // Next to a key used as exit: nothing twice.
        let exit = guest(Some("192.0.2.9"));
        let t = render_guest_rules(&r, Some(exit), &[guest(Some("198.51.100.4")), guest(None)]);
        let l = own(&t);
        assert_eq!((l.len(), l[0].as_str()), (3, incoming));
        assert!(l[1].contains("to 192.0.2.9 user 75") && l[2].contains("to 198.51.100.4 user 75"));
        assert!(!t.contains("203.0.113.7"));
    }

    /// The real `pfctl` reads the generated rules (`-n`: parsed, never loaded). It needs root to open
    /// `/dev/pf`, hence `sudo -n`, on the macOS CI runners only.
    #[cfg(target_os = "macos")]
    #[test]
    fn pfctl_accepts_the_rules() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("rules.pf");
        let key = |peer: &str| {
            let peer = Some(peer.parse().unwrap());
            let (listen_port, uid) = (8822, 75);
            let key = KeyRules {
                listen_port,
                uid,
                peer,
            };
            render_key_rules(&Default::default(), key)
        };
        let mut all = vec![key("192.0.2.9"), key("2001:db8::9")];
        let guest = KeyRules {
            listen_port: 8822,
            uid: 75,
            peer: Some("192.0.2.9".parse().unwrap()),
        };
        all.push(render_guest_rules(&Default::default(), None, &[guest]));
        for server_ports in [vec![], vec![(443, 443), (2000, 3000)]] {
            all.push(render_rules(&KillSwitchRules {
                tunnel_interfaces: vec!["utun4".into()],
                server_ips: vec![
                    "203.0.113.7".parse().unwrap(),
                    "2001:db8::1".parse().unwrap(),
                ],
                server_ports,
                allow_lan: true,
            }));
        }
        for rules in all {
            std::fs::write(&f, &rules).unwrap();
            let out = std::process::Command::new("/usr/bin/sudo")
                .args(["-n", PFCTL, "-n", "-a", ANCHOR, "-f"])
                .arg(&f)
                .output()
                .unwrap();
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{err}\n{rules}");
        }
    }

    #[test]
    fn profile_ports_cover_port_hopping() {
        let parse = |l: &str| crate::profile::parse(l, 1).unwrap();
        let p = parse("trojan://pw@203.0.113.9:8443?sni=vpn.example.com#x");
        assert_eq!(profile_ports(&p), vec![(8443, 8443)]);
        let mut p =
            parse("hysteria2://pw@203.0.113.9:443?sni=vpn.example.com&mport=2000-3000,4000#x");
        assert_eq!(
            profile_ports(&p),
            vec![(443, 443), (2000, 3000), (4000, 4000)]
        );
        // Unreadable range: no restriction rather than a VPN that cannot reconnect.
        if let Protocol::Hysteria2 { server_ports, .. } = &mut p.protocol {
            server_ports.push("abc".into());
        }
        assert!(profile_ports(&p).is_empty());
        let mut set = |ranges: Vec<String>| {
            if let Protocol::Hysteria2 { server_ports, .. } = &mut p.protocol {
                *server_ports = ranges;
            }
            profile_ports(&p)
        };
        // Overlapping / adjacent ranges, up to the last port.
        assert_eq!(
            set(["444:500", "450:600", "65000:65535", "65535:65535"]
                .map(String::from)
                .to_vec()),
            vec![(443, 600), (65000, 65535)]
        );
        // Too many separate ranges for pf.
        assert!(set((1..=100)
            .map(|i| format!("{0}:{0}", 1000 + 2 * i))
            .collect())
        .is_empty());
    }

    #[test]
    fn parsers() {
        assert_eq!(
            parse_token("No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 6286225592545306079\n"),
            Some("6286225592545306079".into())
        );
        assert_eq!(parse_token("pf already enabled"), None);
        assert!(main_has_apple_anchor(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
        ));
        assert!(!main_has_apple_anchor("pass all\n"));
    }

    #[tokio::test]
    async fn apply_and_remove_with_token() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        sys.respond(
            PFCTL,
            &["-a", ANCHOR, "-f"],
            0,
            "",
            "No ALTQ support in kernel\n",
        );
        sys.respond(PFCTL, &["-E"], 0, "", "pf enabled\nToken : 42\n");
        sys.respond(
            PFCTL,
            &["-s", "rules"],
            0,
            "anchor \"com.apple/*\" all\n",
            "",
        );
        sys.respond(
            PFCTL,
            &["-a", ANCHOR, "-F", "all"],
            0,
            "",
            "rules cleared\n",
        );
        sys.respond(PFCTL, &["-X", "42"], 0, "", "pf disabled\n");
        let ks = KillSwitch::new(sys.clone(), d.path());
        let rules = render_rules(&KillSwitchRules::default());
        ks.apply(&rules, 10).await.unwrap();
        assert!(ks.is_applied());
        let rec: KillSwitchRecord = fsutil::read_json(&d.path().join(STATE_FILE))
            .unwrap()
            .unwrap();
        assert_eq!(rec.token.as_deref(), Some("42"));
        // Same rules: nothing re-run.
        let n = sys.calls().len();
        ks.apply(&rules, 11).await.unwrap();
        assert_eq!(sys.calls().len(), n);
        // Different rules: reload only, pf not enabled twice.
        ks.apply(&format!("{rules}#x\n"), 12).await.unwrap();
        assert_eq!(sys.count(PFCTL, &["-E"]), 1);
        ks.remove().await.unwrap();
        assert!(!ks.is_applied());
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
        assert!(!d.path().join(STATE_FILE).exists());
        // Idempotent.
        ks.remove().await.unwrap();
        assert_eq!(sys.count(PFCTL, &["-X", "42"]), 1);
    }

    #[tokio::test]
    async fn loads_pf_conf_when_hook_missing_and_fails_open() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::macos();
        sys.respond(PFCTL, &["-a", ANCHOR, "-f"], 0, "", "");
        sys.respond(PFCTL, &["-E"], 0, "", "Token : 7\n");
        sys.respond(PFCTL, &["-s", "rules"], 0, "", "");
        sys.respond(PFCTL, &["-f", PF_CONF], 0, "", "");
        sys.respond(PFCTL, &["-a", ANCHOR, "-F", "all"], 0, "", "");
        sys.respond(PFCTL, &["-X", "7"], 0, "", "");
        let ks = KillSwitch::new(sys.clone(), d.path());
        let err = ks
            .apply("block return out quick all\n", 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("com.apple"));
        assert_eq!(sys.count(PFCTL, &["-f", PF_CONF]), 1);
        assert_eq!(sys.count(PFCTL, &["-a", ANCHOR, "-F", "all"]), 1);
        assert!(!ks.is_applied());
    }

    #[tokio::test]
    async fn recover_flushes_stale_state_and_linux_is_unavailable() {
        let d = tempfile::tempdir().unwrap();
        fsutil::write_json(
            &d.path().join(STATE_FILE),
            &KillSwitchRecord {
                anchor: ANCHOR.into(),
                token: Some("9".into()),
                applied_at: 1,
            },
        )
        .unwrap();
        let sys = FakeSystem::macos();
        sys.respond(PFCTL, &["-a", ANCHOR, "-F", "all"], 0, "", "");
        sys.respond(PFCTL, &["-X", "9"], 1, "", "pfctl: bad token\n");
        let ks = KillSwitch::new(sys.clone(), d.path());
        ks.recover().await;
        assert_eq!(sys.count(PFCTL, &["-X", "9"]), 1);
        assert!(!d.path().join(STATE_FILE).exists());

        let linux = FakeSystem::linux();
        let ks = KillSwitch::new(linux, d.path());
        assert!(matches!(
            ks.apply("x", 1).await,
            Err(VpnError::Unavailable(_))
        ));
        ks.remove().await.unwrap();
    }
}
