use super::*;
use crate::killswitch::ANCHOR;
use crate::netprobe::fixtures;
use crate::sys::{ARP, IFCONFIG, IPCONFIG, PFCTL, ROUTE, SCUTIL};
use crate::testutil::FakeSystem;
use crate::VpnHooks;
use async_trait::async_trait;
use pb_core::paths::Paths;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

#[derive(Default)]
struct Hooks {
    statuses: Mutex<Vec<VpnStatus>>,
    alerts: Mutex<Vec<NetAlert>>,
    trusted: Mutex<Option<Vec<String>>>,
    no_engine: bool,
}

#[async_trait]
impl VpnHooks for Hooks {
    fn status_changed(&self, s: &VpnStatus) {
        self.statuses.lock().unwrap().push(s.clone());
    }
    fn alert(&self, a: NetAlert) {
        self.alerts.lock().unwrap().push(a);
    }
    async fn ensure_singbox(&self) -> Result<PathBuf, VpnError> {
        if self.no_engine {
            return Err(VpnError::Unavailable("sing-box non installé".into()));
        }
        Ok(PathBuf::from("/pb/components/sing-box/sing-box"))
    }
    async fn save_trusted_networks(&self, ids: Vec<String>) -> Result<(), VpnError> {
        *self.trusted.lock().unwrap() = Some(ids);
        Ok(())
    }
}

impl Hooks {
    fn alert_keys(&self) -> Vec<String> {
        self.alerts
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.key.clone())
            .collect()
    }
}

const HOME_ID: &str = "gw:00:24:d4:a1:b2:c3";

fn macos_sys() -> Arc<FakeSystem> {
    let sys = FakeSystem::macos();
    sys.respond(ROUTE, &["-n", "get", "default"], 0, fixtures::ROUTE_GET, "");
    sys.respond(ARP, &["-an"], 0, fixtures::ARP_OUT, "");
    sys.respond(IPCONFIG, &["getsummary"], 0, fixtures::IPCONFIG_WIFI, "");
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1\n", "");
    sys.respond(PFCTL, &["-a", ANCHOR, "-f"], 0, "", "");
    sys.respond(PFCTL, &["-E"], 0, "", "Token : 77\n");
    sys.respond(
        PFCTL,
        &["-s", "rules"],
        0,
        "anchor \"com.apple/*\" all\n",
        "",
    );
    sys.respond(PFCTL, &["-a", ANCHOR, "-F", "all"], 0, "", "");
    sys.respond(PFCTL, &["-X"], 0, "", "");
    sys.respond(SCUTIL, &["--nc", "list"], 0, "", "");
    // End-to-end check through the tunnel succeeds by default.
    sys.http(TUNNEL_CHECK_URLS[0], Ok(""));
    sys
}

fn setup(sys: Arc<FakeSystem>, hooks: Arc<Hooks>) -> (tempfile::TempDir, Arc<VpnService>) {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(d.path());
    std::fs::create_dir_all(paths.vpn_dir()).unwrap();
    let svc = VpnService::with_system(paths, hooks, sys);
    (d, svc)
}

fn cfg(f: impl FnOnce(&mut Config)) -> Arc<Config> {
    let mut c = Config::default();
    f(&mut c);
    Arc::new(c)
}

/// Force the next probe (bypass the poll interval).
async fn reprobe(svc: &VpnService) {
    svc.rt.lock().await.last_probe = None;
}

#[tokio::test]
async fn singbox_always_with_kill_switch() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443?sni=vpn.example.com#Paris")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    let p = sys.last_process().expect("sing-box spawned");
    assert_eq!(p.program, Path::new("/pb/components/sing-box/sing-box"));
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connecting);
    assert!(s.wanted);
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    assert_eq!(s.network.as_ref().map(|n| n.id.as_str()), Some(HOME_ID));
    assert_eq!(s.profile.as_ref().unwrap().name, "Paris");
    let rules = std::fs::read_to_string(svc.dir.join("killswitch.pf")).unwrap();
    assert!(rules
        .contains("pass out quick inet proto { tcp, udp } from any to 203.0.113.9 port { 443 }\n"));
    // The TUN appears.
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connected);
    assert_eq!(s.interface.as_deref(), Some("utun7"));
    assert_eq!(s.kill_switch, KillSwitchState::Armed);
    let rules = std::fs::read_to_string(svc.dir.join("killswitch.pf")).unwrap();
    assert!(rules.contains("pass quick on utun7 all"));
    // sing-box dies: Blocking + alert mentioning captive portals, restart scheduled.
    p.exited.store(true, Ordering::SeqCst);
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    let keys = hooks.alert_keys();
    assert!(keys.contains(&"vpn-drop".to_string()), "{keys:?}");
    assert!(keys.contains(&"killswitch-blocking".to_string()));
    let a = hooks
        .alerts
        .lock()
        .unwrap()
        .iter()
        .find(|a| a.key == "killswitch-blocking")
        .cloned()
        .unwrap();
    assert!(a.message.contains("portail captif"));
    // Shutdown: sing-box stopped, rules removed (fail open).
    svc.shutdown().await;
    assert!(!svc.killswitch.is_applied());
    assert!(sys.count(PFCTL, &["-X", "77"]) >= 1);
    assert!(!hooks.statuses.lock().unwrap().is_empty());
}

#[tokio::test]
async fn kill_switch_first_arm_timeout_fails_open() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    assert!(svc.killswitch.is_applied());
    svc.rt.lock().await.ks_first_deadline = Some(Instant::now() - Duration::from_secs(1));
    svc.tick().await;
    assert!(!svc.killswitch.is_applied());
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Error);
    assert!(hooks
        .alert_keys()
        .contains(&"killswitch-first-arm".to_string()));
    // Latched: not re-applied while still connecting.
    svc.tick().await;
    assert!(!svc.killswitch.is_applied());
    // Once the tunnel is up, the kill switch arms again.
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun3\n", "");
    svc.tick().await;
    svc.tick().await;
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Armed);
    assert!(svc.killswitch.is_applied());
}

#[tokio::test]
async fn untrusted_networks_mode_and_override() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::UntrustedNetworks;
        c.vpn.trusted_networks = vec![HOME_ID.into()];
    }));
    svc.tick().await;
    let s = svc.status().await;
    assert!(!s.wanted);
    assert_eq!(s.state, VpnState::Disconnected);
    assert!(s.network.as_ref().unwrap().trusted);
    assert!(sys.last_process().is_none());
    // Manual connect on a trusted network.
    sys.respond_after_spawn(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun9\n", "");
    let s = svc.connect().await.unwrap();
    assert_eq!(s.state, VpnState::Connected);
    assert_eq!(s.manual_override, Some(true));
    // Manual disconnect holds until the network changes.
    let s = svc.disconnect().await.unwrap();
    assert_eq!(s.state, VpnState::Disconnected);
    assert_eq!(s.manual_override, Some(false));
    // Move to another (untrusted) network: override cleared, tunnel wanted.
    sys.respond(
        ARP,
        &["-an"],
        0,
        "? (192.168.1.254) at 12:34:56:78:9a:bc on en0 ifscope [ethernet]\n",
        "",
    );
    sys.respond(
        IPCONFIG,
        &["getsummary"],
        0,
        "<dictionary> {\n  InterfaceType : WiFi\n  SSID : Gare-WiFi\n  Security : None\n}\n",
        "",
    );
    reprobe(&svc).await;
    svc.rt.lock().await.last_snapshot = None; // disconnection in between
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.manual_override, None);
    assert!(s.wanted);
    assert_eq!(s.network.as_ref().unwrap().name, "Gare-WiFi");
    assert!(!s.network.as_ref().unwrap().trusted);
    // Trusting it (through the daemon hook) turns the tunnel off.
    let info = svc
        .set_network_trust("gw:12:34:56:78:9a:bc", true)
        .await
        .unwrap();
    assert!(info.trusted && info.current);
    assert_eq!(
        hooks.trusted.lock().unwrap().clone().unwrap(),
        vec![HOME_ID.to_string(), "gw:12:34:56:78:9a:bc".to_string()]
    );
    svc.tick().await;
    assert!(!svc.status().await.wanted);
    assert!(matches!(
        svc.set_network_trust("gw:99:99:99:99:99:99", true).await,
        Err(VpnError::NotFound(_))
    ));
    assert!(matches!(
        svc.set_network_trust("nope", true).await,
        Err(VpnError::Invalid(_))
    ));
    assert_eq!(svc.networks().await.len(), 2);
}

#[tokio::test]
async fn arp_spoofing_alert_and_auto_vpn() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::UntrustedNetworks;
        c.vpn.trusted_networks = vec![HOME_ID.into()];
    }));
    svc.tick().await;
    assert!(!svc.status().await.wanted);
    // Same router IP and Wi-Fi, new MAC, no disconnection: spoofing.
    sys.respond(
        ARP,
        &["-an"],
        0,
        "? (192.168.1.254) at de:ad:be:ef:0:1 on en0 ifscope [ethernet]\n",
        "",
    );
    reprobe(&svc).await;
    svc.tick().await;
    assert!(hooks
        .alert_keys()
        .contains(&"arp-spoof:192.168.1.254:de:ad:be:ef:00:01".to_string()));
    // The impostor's network is untrusted: the VPN is wanted (no profile -> error state, reported).
    let s = svc.status().await;
    assert!(s.wanted);
    assert_eq!(s.state, VpnState::Error);
    assert!(s.message.unwrap().contains("profil"));
}

#[tokio::test]
async fn external_backend() {
    let sys = macos_sys();
    sys.respond(
        SCUTIL,
        &["--nc", "status", "Shadowrocket"],
        0,
        "Disconnected\n",
        "",
    );
    sys.respond(SCUTIL, &["--nc", "start", "Shadowrocket"], 0, "", "");
    sys.respond(SCUTIL, &["--nc", "stop", "Shadowrocket"], 0, "", "");
    sys.dns("sr.example.com", &["198.51.100.20"]);
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.backend = VpnBackend::External;
        c.vpn.external_service = Some("Shadowrocket".into());
        c.vpn.external_server_addresses = vec!["sr.example.com".into()];
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    assert_eq!(sys.count(SCUTIL, &["--nc", "start", "Shadowrocket"]), 1);
    assert_eq!(svc.status().await.state, VpnState::Connecting);
    let rules = std::fs::read_to_string(svc.dir.join("killswitch.pf")).unwrap();
    assert!(rules.contains("198.51.100.20"));
    sys.respond(
        SCUTIL,
        &["--nc", "status", "Shadowrocket"],
        0,
        "Connected\nExtended Status <dictionary> {\n  InterfaceName : utun4\n}\n",
        "",
    );
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connected);
    assert_eq!(s.interface.as_deref(), Some("utun4"));
    assert_eq!(s.kill_switch, KillSwitchState::Armed);
    svc.disconnect().await.unwrap();
    assert_eq!(sys.count(SCUTIL, &["--nc", "stop", "Shadowrocket"]), 1);
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Off);
    assert!(!svc.killswitch.is_applied());
}

#[tokio::test]
async fn leak_test_and_home_ip() {
    let sys = macos_sys();
    sys.respond(SCUTIL, &["--dns"], 0, fixtures::SCUTIL_DNS, "");
    sys.respond(IFCONFIG, &["en0"], 0, fixtures::IFCONFIG_EN0, "");
    sys.http(crate::leak::IPV4_URL, Ok("{\"ip\":\"90.12.34.56\"}"));
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.set_cfg(cfg(|c| c.network.enabled = true));
    // VPN down on a known network: home IP recorded.
    svc.tick().await;
    {
        let rt = svc.rt.lock().await;
        assert_eq!(
            rt.networks.get(HOME_ID).unwrap().home_ipv4.as_deref(),
            Some("90.12.34.56")
        );
    }
    let r = svc.leak_test().await.unwrap();
    assert!(!r.ok);
    assert!(!r.vpn_connected);
    let ipv4 = r.checks.iter().find(|c| c.id == "ipv4").unwrap();
    assert!(!ipv4.ok, "same IP as without VPN");
    // Rate limit: same result within 15 s.
    sys.http(crate::leak::IPV4_URL, Ok("{\"ip\":\"203.0.113.9\"}"));
    assert_eq!(svc.leak_test().await.unwrap(), r);
    assert_eq!(svc.status().await.last_leak_test, Some(r));
}

#[tokio::test]
async fn errors_and_linux() {
    let hooks = Arc::new(Hooks {
        no_engine: true,
        ..Default::default()
    });
    let sys = FakeSystem::linux();
    let (d, svc) = setup(sys.clone(), hooks.clone());
    assert!(matches!(svc.connect().await, Err(VpnError::Unavailable(_))));
    assert!(matches!(
        svc.import_profile("garbage").await,
        Err(VpnError::Invalid(_))
    ));
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    let mode = std::fs::metadata(Paths::with_root(d.path()).vpn_dir().join(PROFILE_FILE)).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    // sing-box missing: error reported, no panic.
    let err = svc.connect().await.unwrap_err();
    assert!(err.to_string().contains("sing-box"));
    // Engine available on Linux: runs without system tools, kill switch stays off.
    let hooks = Arc::new(Hooks::default());
    let (_d2, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| c.vpn.kill_switch = true));
    let s = svc.connect().await.unwrap();
    assert_eq!(s.state, VpnState::Connected);
    assert_eq!(s.kill_switch, KillSwitchState::Off);
    svc.remove_profile().await.unwrap();
    let s = svc.status().await;
    assert!(s.profile.is_none());
    assert!(sys
        .last_process()
        .unwrap()
        .terminated
        .load(Ordering::SeqCst));
    assert!(svc.list_services().await.is_empty());
}

#[tokio::test]
async fn config_change_restarts_singbox() {
    let sys = FakeSystem::linux();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    let c1 = cfg(|c| c.vpn.mode = VpnMode::Always);
    svc.set_cfg(c1.clone());
    svc.tick().await;
    svc.tick().await;
    assert_eq!(svc.status().await.state, VpnState::Connected);
    let first = sys.last_process().unwrap();
    let c2 = cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.dns.enabled = true;
    });
    svc.set_cfg(c2.clone());
    svc.on_config_change(&c1, &c2).await;
    assert!(first.terminated.load(Ordering::SeqCst));
    svc.tick().await;
    let second = sys.last_process().unwrap();
    assert_ne!(first.pid, second.pid);
    let conf: serde_json::Value =
        serde_json::from_slice(&std::fs::read(svc.dir.join(crate::runner::CONFIG_FILE)).unwrap())
            .unwrap();
    assert_eq!(conf["dns"]["final"], "dns-local");
    // Mode off: tunnel stopped.
    let c3 = cfg(|c| c.vpn.mode = VpnMode::Off);
    svc.set_cfg(c3.clone());
    svc.on_config_change(&c2, &c3).await;
    svc.tick().await;
    assert!(second.terminated.load(Ordering::SeqCst));
    assert_eq!(svc.status().await.state, VpnState::Disconnected);
}

#[tokio::test]
async fn run_loop_stops_on_shutdown() {
    let sys = FakeSystem::linux();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys, hooks);
    let (_ctx, crx) = watch::channel(Arc::new(Config::default()));
    let (stx, srx) = watch::channel(false);
    let h = tokio::spawn(svc.clone().run(crx, srx));
    tokio::time::sleep(Duration::from_millis(50)).await;
    stx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), h)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tun_without_traffic_is_not_connected() {
    let sys = macos_sys();
    sys.http(TUNNEL_CHECK_URLS[0], Err("timeout"));
    sys.http(TUNNEL_CHECK_URLS[1], Err("timeout"));
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://wrong@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    // TUN up but no traffic: still connecting, kill switch not considered armed.
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connecting);
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    assert!(!svc.rt.lock().await.ks_ever_armed);
    // The verification times out: attempt failed, sing-box stopped.
    svc.rt
        .lock()
        .await
        .runner
        .backdate(TUNNEL_VERIFY_TIMEOUT + Duration::from_secs(1));
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Error);
    assert!(s.message.unwrap().contains("ne répond pas"));
    assert!(sys
        .last_process()
        .unwrap()
        .terminated
        .load(Ordering::SeqCst));
    // The first-arm timeout then releases the network.
    svc.rt.lock().await.ks_first_deadline = Some(Instant::now() - Duration::from_secs(1));
    svc.tick().await;
    assert!(!svc.killswitch.is_applied());
    assert!(hooks
        .alert_keys()
        .contains(&"killswitch-first-arm".to_string()));
}

#[tokio::test]
async fn failing_health_checks_restart_the_tunnel() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| c.vpn.mode = VpnMode::Always));
    svc.tick().await;
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    assert_eq!(svc.status().await.state, VpnState::Connected);
    let first = sys.last_process().unwrap();
    sys.http(TUNNEL_CHECK_URLS[0], Err("timeout"));
    sys.http(TUNNEL_CHECK_URLS[1], Err("timeout"));
    for _ in 0..HEALTH_MAX_FAILURES {
        svc.rt.lock().await.health_checked = Some(Instant::now() - HEALTH_INTERVAL);
        svc.tick().await;
    }
    assert!(first.terminated.load(Ordering::SeqCst));
    assert_ne!(svc.status().await.state, VpnState::Connected);
    assert!(hooks.alert_keys().contains(&"vpn-drop".to_string()));
}

#[tokio::test]
async fn crashing_engine_releases_the_kill_switch() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Armed);
    // sing-box keeps exiting (config rejected after an update…).
    svc.rt.lock().await.engine_failures = ENGINE_FAILURE_LIMIT;
    sys.last_process()
        .unwrap()
        .exited
        .store(true, Ordering::SeqCst);
    svc.tick().await;
    assert!(!svc.killswitch.is_applied());
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Error);
    assert!(hooks
        .alert_keys()
        .contains(&"killswitch-engine".to_string()));
}

#[tokio::test]
async fn shutdown_removes_rules_before_stopping_sing_box() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.import_profile("trojan://pw@203.0.113.9:443")
        .await
        .unwrap();
    svc.set_cfg(cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = true;
    }));
    svc.tick().await;
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    assert!(svc.killswitch.is_applied());
    let p = sys.last_process().unwrap();
    let flushes_before = sys.count(PFCTL, &["-a", ANCHOR, "-F", "all"]);
    svc.shutdown().await;
    assert!(sys.count(PFCTL, &["-a", ANCHOR, "-F", "all"]) > flushes_before);
    assert!(p.terminated.load(Ordering::SeqCst));
    assert!(!svc.killswitch.is_applied());
}

// ----- speed: list_networks never waits behind a tick -----

#[tokio::test]
async fn networks_do_not_wait_behind_a_running_tick() {
    let sys = macos_sys();
    let hooks = Arc::new(Hooks::default());
    let (_d, svc) = setup(sys.clone(), hooks.clone());
    svc.set_cfg(cfg(|c| c.network.enabled = true));
    // Before any list exists, a caller waits for the lock (nothing better to answer).
    {
        let held = svc.rt.lock().await;
        let pending = tokio::time::timeout(Duration::from_millis(50), svc.networks()).await;
        assert!(pending.is_err(), "no snapshot yet: waits for the runtime");
        drop(held);
    }
    svc.tick().await;
    let fresh = svc.networks().await;
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].id, HOME_ID);
    assert!(!fresh[0].trusted);

    // A tick holding the runtime (probe, tunnel start, leak test…): the last list comes back at once,
    // with trust flags from the current configuration.
    let held = svc.rt.lock().await;
    svc.set_cfg(cfg(|c| {
        c.network.enabled = true;
        c.vpn.trusted_networks = vec![HOME_ID.to_string()];
    }));
    let during = tokio::time::timeout(Duration::from_millis(200), svc.networks())
        .await
        .expect("answered from the snapshot");
    assert_eq!(during.len(), 1);
    assert!(during[0].trusted && during[0].current);
    drop(held);
    assert!(svc.networks().await[0].trusted);
}

// ----- VPN key as exit -----

const KEY_ID: &str = "0000000a";
const KEY_PEER: &str = "192.0.2.9";
const KEY_IN_RULE: &str =
    "pass in quick proto tcp from any to any port 8822 user 4075 flags S/SA keep state\n";

fn write_keys(svc: &VpnService, expires_at: i64, in_use: bool) {
    let store = KeyStore {
        keys: vec![crate::vpnkey::store::tests::key(KEY_ID, 17080, expires_at)],
        in_use: in_use.then(|| KEY_ID.to_string()),
        ..Default::default()
    };
    store.save(&svc.dir).unwrap();
}

/// One valid key, its listener running, nothing connected yet.
async fn key_setup(
    hooks: &Arc<Hooks>,
    in_use: bool,
) -> (tempfile::TempDir, Arc<VpnService>, Arc<FakeSystem>) {
    let sys = macos_sys();
    sys.respond(crate::sys::PS, &[], 0, "", "");
    let (d, svc) = setup(sys.clone(), hooks.clone());
    write_keys(&svc, now_ts() + 9999, in_use);
    svc.keys.tick().await;
    (d, svc, sys)
}

fn key_connects(sys: &FakeSystem, ip: &str) {
    let uid = crate::testutil::FAKE_SSH_UID;
    sys.listeners.lock().unwrap().insert(17080, uid);
    sys.peers.lock().unwrap().insert(17080, ip.parse().unwrap());
}

/// The sing-box processes started so far.
fn engines(sys: &FakeSystem) -> Vec<Arc<crate::testutil::FakeProcess>> {
    let all = sys.spawned.lock().unwrap();
    all.iter()
        .filter(|p| p.program.ends_with("sing-box"))
        .cloned()
        .collect()
}

fn stopped(p: &crate::testutil::FakeProcess) -> bool {
    p.terminated.load(Ordering::SeqCst)
}

fn engine_config(svc: &VpnService) -> serde_json::Value {
    let path = svc.dir.join(crate::runner::CONFIG_FILE);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn pf_rules(svc: &VpnService) -> String {
    std::fs::read_to_string(svc.dir.join("killswitch.pf")).unwrap()
}

/// Tunnel started, its TUN visible, then connected.
async fn key_tunnel_up(svc: &VpnService, sys: &FakeSystem) {
    key_connects(sys, KEY_PEER);
    svc.tick().await;
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    assert_eq!(svc.status().await.state, VpnState::Connected);
    // As before the start, for the next one.
    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1\n", "");
}

fn always(kill_switch: bool) -> Arc<Config> {
    cfg(|c| {
        c.vpn.mode = VpnMode::Always;
        c.vpn.kill_switch = kill_switch;
    })
}

#[tokio::test(start_paused = true)]
async fn vpn_key_is_used_as_exit() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, false).await;
    svc.import_profile("trojan://pw@203.0.113.9:443?sni=vpn.example.com#Paris")
        .await
        .unwrap();
    let profile = std::fs::read(svc.profile_path()).unwrap();
    svc.set_cfg(always(true));
    svc.tick().await;
    assert_eq!(svc.status().await.profile.unwrap().name, "Paris");
    let first = engines(&sys).pop().unwrap();

    // The key replaces the profile: its tunnel stops at once.
    key_connects(&sys, KEY_PEER);
    let s = svc.key_use(Some(KEY_ID)).await.unwrap();
    assert!(stopped(&first));
    assert_eq!(engines(&sys).len(), 2);
    assert_eq!(s.state, VpnState::Connecting);
    let p = s.profile.unwrap();
    assert_eq!(
        (
            p.name.as_str(),
            p.protocol.as_str(),
            p.server.as_str(),
            p.port
        ),
        ("Chez Léa", "vpn_key", KEY_PEER, 17080)
    );
    let c = engine_config(&svc);
    assert_eq!(c["outbounds"][0]["type"], "socks");
    assert_eq!(c["outbounds"][0]["server_port"], 17080);
    assert!(c["inbounds"][0]["route_exclude_address"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("192.0.2.9/32")));
    let rules = pf_rules(&svc);
    assert!(rules.contains(KEY_IN_RULE));
    assert!(rules.contains(
        "pass out quick inet proto tcp from any port 8822 to 192.0.2.9 user 4075 flags any no state\n"
    ));
    assert!(!rules.contains("203.0.113.9"), "{rules}");

    sys.respond(IFCONFIG, &["-l"], 0, "lo0 en0 utun0 utun1 utun7\n", "");
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connected);
    assert_eq!(s.kill_switch, KillSwitchState::Armed);

    // Choosing it again changes nothing; neither does the stored profile.
    svc.key_use(Some(KEY_ID)).await.unwrap();
    svc.import_profile("trojan://pw@203.0.113.10:443#Lyon")
        .await
        .unwrap();
    assert_eq!(engines(&sys).len(), 2);
    assert_eq!(svc.status().await.state, VpnState::Connected);
    std::fs::write(svc.profile_path(), &profile).unwrap();

    // Back to the profile, without any alert about the change itself.
    let s = svc.key_use(None).await.unwrap();
    assert!(stopped(&engines(&sys)[1]));
    assert_eq!(engines(&sys).len(), 3);
    assert_eq!(s.profile.unwrap().name, "Lyon");
    assert_eq!(engine_config(&svc)["outbounds"][0]["type"], "trojan");
    assert!(!pf_rules(&svc).contains("8822"));
    let keys = hooks.alert_keys();
    assert!(!keys.iter().any(|k| k.starts_with("vpn-")), "{keys:?}");
}

#[tokio::test(start_paused = true)]
async fn imported_profile_is_untouched_by_a_key() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, false).await;
    svc.import_profile("trojan://pw@203.0.113.9:443#Paris")
        .await
        .unwrap();
    let before = std::fs::read(svc.profile_path()).unwrap();
    svc.set_cfg(always(false));
    svc.key_use(Some(KEY_ID)).await.unwrap();
    key_tunnel_up(&svc, &sys).await;
    assert_eq!(std::fs::read(svc.profile_path()).unwrap(), before);
    // Removing the profile does not cut the key's tunnel either.
    svc.remove_profile().await.unwrap();
    assert_eq!(svc.status().await.state, VpnState::Connected);
    assert!(!stopped(&engines(&sys)[0]));
}

#[tokio::test(start_paused = true)]
async fn vpn_key_is_awaited_without_alert() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    svc.set_cfg(cfg(|c| c.vpn.kill_switch = true));
    // No imported profile, and an answer without waiting for someone to start the key.
    let begin = tokio::time::Instant::now();
    let s = svc.connect().await.unwrap();
    assert!(begin.elapsed() < Duration::from_secs(1));
    assert_eq!(s.state, VpnState::Connecting);
    assert_eq!(
        s.message.as_deref(),
        Some("en attente de la clé VPN « Chez Léa »")
    );
    assert_eq!(s.profile.unwrap().server, "127.0.0.1");
    assert_eq!(svc.next_delay().await, KEY_WAIT_POLL);
    // The key can come in through the kill switch, nothing goes out to anyone.
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    let rules = pf_rules(&svc);
    assert!(rules.contains(KEY_IN_RULE) && !rules.contains("from any port 8822"));
    for _ in 0..5 {
        svc.tick().await;
    }
    assert!(engines(&sys).is_empty());
    assert!(hooks.alert_keys().is_empty(), "{:?}", hooks.alert_keys());
    {
        let mut rt = svc.rt.lock().await;
        assert_eq!(rt.backoff, BACKOFF_MIN);
        assert!(rt.next_attempt.is_none());
        rt.ks_first_deadline = Some(Instant::now() - Duration::from_secs(1));
    }
    // Never armed: Internet comes back, the wait goes on.
    svc.tick().await;
    assert!(!svc.killswitch.is_applied());
    assert_eq!(hooks.alert_keys(), ["killswitch-first-arm"]);
    assert_eq!(svc.status().await.state, VpnState::Connecting);
    // A port held without a known address is not enough.
    let uid = crate::testutil::FAKE_SSH_UID;
    sys.listeners.lock().unwrap().insert(17080, uid);
    svc.tick().await;
    assert!(engines(&sys).is_empty());

    key_tunnel_up(&svc, &sys).await;
    let s = svc.status().await;
    assert_eq!(s.message, None);
    assert_eq!(s.kill_switch, KillSwitchState::Armed);
}

#[tokio::test(start_paused = true)]
async fn lost_vpn_key_session_stops_the_tunnel() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    svc.set_cfg(always(true));
    key_tunnel_up(&svc, &sys).await;
    // Address unreadable for once: the tunnel stays.
    sys.peers.lock().unwrap().clear();
    svc.tick().await;
    assert_eq!(svc.status().await.state, VpnState::Connected);
    assert!(pf_rules(&svc).contains(KEY_PEER));
    sys.listeners.lock().unwrap().clear();
    svc.tick().await;
    assert!(stopped(&engines(&sys)[0]));
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connecting);
    assert!(s.message.unwrap().starts_with("en attente"));
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    let rules = pf_rules(&svc);
    assert!(rules.contains(KEY_IN_RULE) && !rules.contains(KEY_PEER));
    svc.tick().await;
    assert_eq!(hooks.alert_keys(), ["vpn-drop", "killswitch-blocking"]);
    // Back from elsewhere: restarted without waiting.
    key_connects(&sys, "198.51.100.7");
    svc.tick().await;
    assert_eq!(engines(&sys).len(), 2);
    assert!(pf_rules(&svc).contains("from any port 8822 to 198.51.100.7 "));
}

#[tokio::test(start_paused = true)]
async fn vpn_key_from_another_address_restarts_the_tunnel() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    svc.set_cfg(always(false));
    // Not connected yet: no alert.
    key_connects(&sys, "198.51.100.7");
    svc.tick().await;
    key_connects(&sys, KEY_PEER);
    svc.tick().await;
    assert!(stopped(&engines(&sys)[0]));
    assert_eq!(engines(&sys).len(), 2);
    assert!(hooks.alert_keys().is_empty());
    key_tunnel_up(&svc, &sys).await;
    // Connected: alert, then a new start.
    key_connects(&sys, "2001:db8::7");
    svc.tick().await;
    assert!(stopped(&engines(&sys)[1]));
    assert_eq!(hooks.alert_keys(), ["vpn-drop"]);
    svc.rt.lock().await.next_attempt = None;
    svc.tick().await;
    assert_eq!(engines(&sys).len(), 3);
    assert!(engine_config(&svc)["inbounds"][0]["route_exclude_address"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("2001:db8::7/128")));
}

#[tokio::test(start_paused = true)]
async fn revoked_or_expired_vpn_key_in_use() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    svc.set_cfg(always(false));
    key_tunnel_up(&svc, &sys).await;
    {
        let mut rt = svc.rt.lock().await;
        assert_eq!(rt.exit_changed(), None);
        rt.key.as_mut().unwrap().expired = true;
        assert!(rt.exit_changed().unwrap().ends_with("a expiré"));
    }
    svc.key_revoke(KEY_ID).await.unwrap();
    svc.tick().await;
    assert!(stopped(engines(&sys).last().unwrap()));
    assert_eq!(hooks.alert_keys(), ["vpn-drop"]);
    let alert = hooks.alerts.lock().unwrap()[0].message.clone();
    assert!(alert.contains("révoquée"), "{alert}");
    assert!(svc.status().await.profile.is_none());

    // Chosen, but expired since: no way in or out for the listener port.
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    write_keys(&svc, now_ts() - 1, true);
    let svc = VpnService::with_system(svc.paths.clone(), hooks.clone(), sys.clone());
    svc.set_cfg(always(true));
    svc.tick().await;
    let s = svc.status().await;
    assert_eq!(s.state, VpnState::Connecting);
    assert!(s.message.unwrap().contains("a expiré"));
    assert_eq!(s.kill_switch, KillSwitchState::Blocking);
    assert!(!pf_rules(&svc).contains("8822"));
    assert!(engines(&sys).is_empty() && hooks.alert_keys().is_empty());
}

#[tokio::test(start_paused = true)]
async fn key_use_checks_its_input() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, _sys) = key_setup(&hooks, false).await;
    assert!(matches!(
        svc.key_use(Some("0000000b")).await,
        Err(VpnError::NotFound(_))
    ));
    svc.set_cfg(cfg(|c| c.vpn.backend = VpnBackend::External));
    let e = svc.key_use(Some(KEY_ID)).await.unwrap_err();
    assert!(matches!(&e, VpnError::Invalid(m) if m.contains("sing-box")));
    assert!(svc.keys.selected().await.is_none());
    svc.key_use(None).await.unwrap();
    // Chosen before the engine changed: ignored.
    svc.keys.select(Some(KEY_ID)).await.unwrap();
    svc.tick().await;
    assert!(svc.status().await.profile.is_none());

    let (_d, svc, _sys) = key_setup(&hooks, false).await;
    write_keys(&svc, now_ts() - 1, false);
    let svc = VpnService::with_system(svc.paths.clone(), hooks, svc.sys.clone());
    assert!(matches!(
        svc.key_use(Some(KEY_ID)).await,
        Err(VpnError::Invalid(_))
    ));
}

#[tokio::test(start_paused = true)]
async fn kill_switch_opens_the_key_port_only_for_a_running_listener() {
    let hooks = Arc::new(Hooks::default());
    let (_d, svc, sys) = key_setup(&hooks, true).await;
    svc.set_cfg(always(true));
    svc.tick().await;
    assert!(pf_rules(&svc).contains(KEY_IN_RULE));
    // Our sshd stops (port taken by another program…).
    let sshd = sys.spawned.lock().unwrap()[0].clone();
    sshd.exited.store(true, Ordering::SeqCst);
    svc.tick().await;
    assert_eq!(svc.status().await.kill_switch, KillSwitchState::Blocking);
    assert!(!pf_rules(&svc).contains("8822"));
}
