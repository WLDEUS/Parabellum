use super::apps::tests::bundle;
use super::config::{build_config, TorConfig};
use super::guard::{render, GuardRecord, STATE_FILE};
use super::*;
use crate::fsutil;
use crate::sys::{CmdOutput, SshAccount, IFCONFIG, PFCTL};
use crate::testutil::{FakeProcess, FakeSystem};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const DATE: &str = "Thu Dec 24 01:28:30 2026";
const HOOK: &str = "anchor \"com.apple/*\" all\n";
const TUN: &str = "pass quick on utun7 all";

/// A Mac whose pf keeps the rules of our anchor and whose sing-box creates `utun7` while it runs.
struct Mac {
    fake: Arc<FakeSystem>,
    rules: Mutex<String>,
    pf_on: AtomicBool,
    pf_broken: AtomicBool,
    /// sing-box never creates its interface.
    no_tun: AtomicBool,
    dns_port_taken: AtomicBool,
    /// `scutil` waits for it when set.
    slow_vpn_check: Mutex<Option<Arc<Notify>>>,
    /// Rules in force each time a process was started.
    rules_at_spawn: Mutex<Vec<(PathBuf, String)>>,
}

impl Mac {
    fn new() -> Arc<Self> {
        let fake = FakeSystem::macos();
        fake.respond("/usr/sbin/sysctl", &[], 0, "BOOT-1\n", "");
        fake.respond(SCUTIL, &["--nc", "list"], 0, "", "");
        fake.respond(PS, &[], 0, "", "");
        fake.respond(DSCACHEUTIL, &[], 0, "", "");
        fake.respond(KILLALL, &[], 0, "", "");
        fake.respond(PFCTL, &[], 0, "", "");
        Arc::new(Self {
            fake,
            rules: Mutex::default(),
            pf_on: AtomicBool::new(false),
            pf_broken: AtomicBool::new(false),
            no_tun: AtomicBool::new(false),
            dns_port_taken: AtomicBool::new(false),
            slow_vpn_check: Mutex::default(),
            rules_at_spawn: Mutex::default(),
        })
    }

    fn rules(&self) -> String {
        self.rules.lock().unwrap().clone()
    }

    /// Nothing but root, and our TUN when `tun`, gets out.
    fn assert_closed(&self, tun: bool) {
        let rules = self.rules();
        assert_eq!(rules, render(tun.then_some("utun7")));
        assert!(self.pf_on.load(Ordering::SeqCst));
    }

    fn processes(&self, name: &str) -> Vec<Arc<FakeProcess>> {
        let all = self.fake.spawned.lock().unwrap();
        all.iter()
            .filter(|p| p.program.ends_with(name))
            .cloned()
            .collect()
    }

    fn engine(&self) -> Arc<FakeProcess> {
        self.processes("sing-box").last().unwrap().clone()
    }

    fn alive(p: &FakeProcess) -> bool {
        !p.exited.load(Ordering::SeqCst)
    }

    fn kill(p: &FakeProcess) {
        p.exited.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl System for Mac {
    fn is_macos(&self) -> bool {
        true
    }
    async fn run(&self, p: &str, args: &[&str], t: Duration) -> Result<CmdOutput, String> {
        if p == IFCONFIG {
            // Another VPN's interface is always there.
            let mut stdout = "utun3: flags=8051<UP>\n\tinet 10.8.0.2 --> 10.8.0.1\n".to_string();
            let tun = !self.no_tun.load(Ordering::SeqCst);
            if tun && self.processes("sing-box").iter().any(|p| Self::alive(p)) {
                stdout.push_str("utun7: flags=8051<UP>\n\tinet 198.18.0.1 --> 198.18.0.1\n");
            }
            return Ok(CmdOutput {
                status: Some(0),
                stdout,
                ..Default::default()
            });
        }
        let slow = self.slow_vpn_check.lock().unwrap().clone();
        if let Some(go) = slow.filter(|_| p == SCUTIL) {
            go.notified().await;
        }
        let mut out = self.fake.run(p, args, t).await?;
        if p != PFCTL {
            return Ok(out);
        }
        if self.pf_broken.load(Ordering::SeqCst) {
            out.status = Some(1);
            out.stderr = "pfctl: broken\n".into();
            return Ok(out);
        }
        match args {
            ["-a", ANCHOR, "-f", file] => {
                *self.rules.lock().unwrap() = std::fs::read_to_string(file).unwrap()
            }
            ["-a", ANCHOR, "-F", "rules"] => self.rules.lock().unwrap().clear(),
            ["-a", ANCHOR, "-s", "rules"] => out.stdout = self.rules(),
            ["-s", "rules"] => out.stdout = HOOK.into(),
            ["-s", "info"] if self.pf_on.load(Ordering::SeqCst) => {
                out.stdout = "Status: Enabled for 0 days\n".into()
            }
            ["-E"] => {
                self.pf_on.store(true, Ordering::SeqCst);
                out.stderr = "pf enabled\nToken : 42\n".into();
            }
            _ => {}
        }
        Ok(out)
    }
    async fn run_as_console_user(
        &self,
        _: &str,
        _: &[&str],
        _: Duration,
    ) -> Result<CmdOutput, String> {
        unreachable!()
    }
    async fn http_get(&self, _: &str, _: Duration) -> Result<String, String> {
        unreachable!()
    }
    async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>, String> {
        unreachable!()
    }
    async fn spawn(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let entry = (program.to_path_buf(), self.rules());
        self.rules_at_spawn.lock().unwrap().push(entry);
        self.fake.spawn(program, args, log).await
    }
    async fn spawn_on_socket(
        &self,
        program: &Path,
        args: &[String],
        log: &Path,
        _: &SshAccount,
        socket: TcpListener,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        assert!(socket.local_addr().unwrap().ip().is_loopback());
        self.spawn(program, args, log).await
    }
    fn port_is_free(&self, port: u16) -> bool {
        assert_eq!(port, config::DNS_PORT);
        !self.dns_port_taken.load(Ordering::SeqCst)
    }
    fn nobody_account(&self) -> Result<SshAccount, String> {
        self.fake.ssh_account()
    }
    fn process_runs(&self, pid: i32, exe: &Path) -> bool {
        self.fake.process_runs(pid, exe)
    }
    fn signal(&self, pid: i32, signal: i32) {
        self.fake.signal(pid, signal);
    }
}

#[derive(Default)]
struct Hooks {
    alerts: Mutex<Vec<String>>,
    states: Mutex<Vec<TorState>>,
}

impl TorHooks for Hooks {
    fn status_changed(&self, status: &TorStatus) {
        self.states.lock().unwrap().push(status.state);
    }
    fn alert(&self, alert: NetAlert) {
        self.alerts.lock().unwrap().push(alert.key);
    }
}

impl Hooks {
    fn count(&self, key: &str) -> usize {
        let alerts = self.alerts.lock().unwrap();
        alerts.iter().filter(|k| *k == key).count()
    }
}

struct Setup {
    dir: tempfile::TempDir,
    paths: Paths,
    mac: Arc<Mac>,
    hooks: Arc<Hooks>,
    tor: Arc<TorApps>,
    apps: Vec<String>,
    /// Milliseconds a step waits for the background.
    patience: u32,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(dir.path().join("root"));
        let engine = paths.bin_dir().join("parabellum");
        for file in [&engine, &crate::singbox_binary(&paths)] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
        }
        let apps = ["One.app", "Two (2).app"]
            .map(|n| bundle(dir.path(), n, "org.example.x", b"#!"))
            .map(|p| p.to_str().unwrap().to_string())
            .to_vec();
        let (mac, hooks) = (Mac::new(), Arc::new(Hooks::default()));
        let tor = Self::service(&paths, &mac, &hooks);
        Self {
            dir,
            paths,
            mac,
            hooks,
            tor,
            apps,
            patience: 5000,
        }
    }

    fn service(paths: &Paths, mac: &Arc<Mac>, hooks: &Arc<Hooks>) -> Arc<TorApps> {
        let engine = paths.bin_dir().join("parabellum");
        let client = SandboxedClient::new(&engine, &paths.tor_dir());
        TorApps::with_system(paths, Arc::new(client), hooks.clone(), mac.clone())
    }

    async fn on() -> Self {
        let s = Self::new();
        s.tor.enable(&s.apps).await.unwrap();
        s
    }

    fn record_path(&self) -> PathBuf {
        self.paths.vpn_dir().join(STATE_FILE)
    }

    fn record(&self) -> Option<GuardRecord> {
        fsutil::read_json(&self.record_path()).unwrap()
    }

    /// Let `seconds` pass, one step a second; what is read in the background has time to end.
    async fn pass(&self, seconds: u64) {
        for _ in 0..seconds {
            tokio::time::advance(STEP).await;
            let mut rt = self.tor.rt.lock().await;
            self.tor.step(&mut rt).await;
            let busy = |rt: &Runtime| {
                rt.facts.as_ref().is_some_and(|j| !j.is_finished())
                    || rt.analysis.as_ref().is_some_and(|j| !j.is_finished())
            };
            for _ in 0..self.patience {
                if !busy(&rt) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    fn ps(&self, executable: &str) {
        let line = format!("  10     1 {DATE} {executable}\n");
        self.mac.fake.respond(PS, &[], 0, &line, "");
    }

    fn engines(&self) -> usize {
        self.mac.processes("sing-box").len()
    }

    fn outbound(&self, executable: &str) -> String {
        outcome(&self.engine_config(), Some(executable), "tcp", "a.example")
    }

    fn client_says(&self, percent: u8, ready: bool) {
        let pid = self.mac.processes("sandbox-exec").last().unwrap().pid;
        let text = json!({
            "v": 1, "pid": pid, "updated": pb_core::now_ts(),
            "percent": percent, "ready": ready, "blocked": null,
        });
        let file = self.paths.tor_dir().join("run/status.json");
        std::fs::write(file, text.to_string()).unwrap();
    }

    fn engine_config(&self) -> Value {
        let file = self.paths.vpn_dir().join("tor/sing-box.json");
        fsutil::read_json(&file).unwrap().unwrap()
    }
}

#[test]
fn rules_text() {
    let open = render(Some("utun7"));
    let lines: Vec<&str> = open.lines().collect();
    assert_eq!(lines[..2], ["pass quick on lo0 all", TUN]);
    assert!(lines[2..7].iter().all(|l| l.contains("port 67")
        || l.contains("port 68")
        || l.contains("port 54")
        || l.contains("icmp6-type")));
    assert_eq!(
        lines[7..9],
        [
            "pass out quick proto { tcp udp } all user root",
            "block return out quick proto { tcp udp } to any port { 53 853 }"
        ]
    );
    assert!(lines[9].starts_with("pass out quick inet from any to { 10.0.0.0/8"));
    assert!(lines[10].starts_with("pass out quick inet6 from any to { fe80::/10"));
    assert_eq!(lines[11..], ["block return out quick all"]);
    assert_eq!(render(None), open.replace(&format!("{TUN}\n"), ""));
    for bad in ["en0", "utun7 all\npass out", "utun 7", ""] {
        assert_eq!(render(Some(bad)), render(None));
    }
    // After the panic button, before the VPN's kill switch.
    assert!(crate::netcut::ANCHOR < ANCHOR && ANCHOR < crate::killswitch::ANCHOR);
}

/// The real `pfctl` reads the rules (`-n`: parsed, never loaded), on the macOS CI runners only.
#[cfg(target_os = "macos")]
#[test]
fn pfctl_accepts_the_rules() {
    if std::env::var_os("GITHUB_ACTIONS").is_none() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("rules.pf");
    for rules in [render(None), render(Some("utun7"))] {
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

fn sample_apps(webkit: bool) -> Vec<TorApp> {
    let d = tempfile::tempdir().unwrap();
    let mut apps: Vec<TorApp> = ["One.app", "Café (2).app"]
        .iter()
        .map(|n| {
            TorApp::open(
                &bundle(d.path(), n, "org.example.x", b"#!"),
                &mut Budget::new(),
            )
            .unwrap()
        })
        .collect();
    apps[1].slot = 1;
    apps[1].uses_webkit = webkit;
    apps
}

fn sample_config(apps: &[TorApp]) -> Value {
    let secrets: Vec<String> = (0..apps.len() + 2).map(|i| format!("s{i}")).collect();
    build_config(&TorConfig {
        apps,
        client: Path::new("/pb/parabellum"),
        dns_proxy: Path::new("/pb/dnscrypt-proxy"),
        secrets: &secrets,
        socks_port: 19050,
        fake_range: 3,
    })
}

#[test]
fn engine_rules_in_order() {
    let apps = sample_apps(true);
    let c = sample_config(&apps);
    let app = |i: usize| json!([apps[i].pattern()]);
    let webkit = json!([r"/com\.apple\.WebKit\.Networking$"]);
    let expected = json!([
        {"inbound": "dns-in", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"process_path": ["/usr/sbin/mDNSResponder", "/pb/dnscrypt-proxy"], "action": "reject"},
        {"process_path": ["/pb/parabellum"], "action": "route", "outbound": "direct"},
        {"process_path_regex": app(0), "network": "udp", "action": "reject"},
        {"process_path_regex": app(0), "action": "route", "outbound": "app-0"},
        {"process_path_regex": app(1), "network": "udp", "action": "reject"},
        {"process_path_regex": app(1), "action": "route", "outbound": "app-1"},
        {"process_path": ["/usr/libexec/trustd"], "network": "udp", "action": "reject"},
        {"process_path": ["/usr/libexec/trustd"], "action": "route", "outbound": "system"},
        {"process_path_regex": webkit, "network": "udp", "action": "reject"},
        {"process_path_regex": webkit, "action": "route", "outbound": "system"},
        {"domain_suffix": ["onion"], "action": "reject"},
        {"process_path_regex": ["."], "action": "route", "outbound": "direct"},
        {"network": "udp", "action": "reject"},
    ]);
    assert_eq!(c["route"]["rules"], expected);
    assert_eq!(c["route"]["final"], "rest");
    assert_eq!(
        c["route"]["default_domain_resolver"]["server"],
        "dns-direct"
    );
    assert_eq!(c["log"]["level"], "fatal");
    assert_eq!(c["dns"]["final"], "dns-tor");
    assert!(c["dns"].get("independent_cache").is_none());
    let dns = c["dns"]["rules"].as_array().unwrap();
    assert_eq!(dns.len(), 2);
    assert_eq!(
        (&dns[0]["action"], &dns[0]["rcode"]),
        (&json!("predefined"), &json!("NXDOMAIN"))
    );
    assert_eq!(
        (&dns[1]["server"], &dns[1]["rewrite_ttl"]),
        (&json!("dns-fake"), &json!(1))
    );
    assert_eq!(c["dns"]["servers"][0]["inet4_range"], "198.19.192.0/18");
    assert_eq!(c["dns"]["servers"][2]["detour"], "rest");
    assert_eq!(
        c["inbounds"][0]["address"],
        json!(["198.18.0.1/30", "fdfe:dcba:9876::1/126"])
    );
    for (i, name) in ["app-0", "app-1", "system", "rest"].into_iter().enumerate() {
        let all = c["outbounds"].as_array().unwrap();
        let o = all.iter().find(|o| o["tag"] == name).unwrap();
        assert_eq!(
            (&o["type"], &o["username"]),
            (&json!("socks"), &json!(format!("{name}-s{i}")))
        );
        assert_eq!(
            (&o["server"], &o["server_port"]),
            (&json!("127.0.0.1"), &json!(19050))
        );
    }
    let without = sample_config(&sample_apps(false)).to_string();
    assert!(!without.contains("WebKit"));
}

#[test]
fn local_names_are_answered_here() {
    let c = sample_config(&sample_apps(false));
    let rule = &c["dns"]["rules"][0];
    let list = |key: &str| -> Vec<String> {
        let all = rule[key].as_array().unwrap().iter();
        all.map(|v| v.as_str().unwrap().to_string()).collect()
    };
    let (suffixes, regexes) = (list("domain_suffix"), list("domain_regex"));
    let local = |name: &str| {
        suffixes
            .iter()
            .any(|s| name == s || name.ends_with(&format!(".{s}")))
            || regexes
                .iter()
                .any(|r| regex::Regex::new(r).unwrap().is_match(name))
    };
    for name in [
        "imprimante",
        "box.lan",
        "intranet.corp",
        "nas.home.arpa",
        "x.y.internal",
        "1.1.168.192.in-addr.arpa",
        "4.3.2.10.in-addr.arpa",
        "1.0.31.172.in-addr.arpa",
        "1.0.254.169.in-addr.arpa",
        "1.0.64.100.in-addr.arpa",
        "1.0.0.d.f.ip6.arpa",
        "0.0.c.f.ip6.arpa",
        "0.8.e.f.ip6.arpa",
    ] {
        assert!(local(name), "{name}");
    }
    for name in [
        "example.com",
        "wlan.fr",
        "lan.example.org",
        "aaaa.onion",
        "1.0.32.172.in-addr.arpa",
        "1.0.0.110.in-addr.arpa",
        "1.0.128.100.in-addr.arpa",
        "8.8.8.8.in-addr.arpa",
        "8.b.d.0.1.0.0.2.ip6.arpa",
        "home.arpa.example.net",
    ] {
        assert!(!local(name), "{name}");
    }
}

/// Outbound (or "reject") sing-box would choose for a connection.
fn outcome(config: &Value, process: Option<&str>, network: &str, domain: &str) -> String {
    let holds = |rule: &Value| {
        rule.as_object()
            .unwrap()
            .iter()
            .all(|(k, v)| match k.as_str() {
                "action" | "outbound" => true,
                "inbound" => false,
                "port" => v == 443,
                "network" => v == network,
                "domain_suffix" => domain.ends_with(v[0].as_str().unwrap()),
                "process_path" => {
                    process.is_some_and(|p| v.as_array().unwrap().contains(&json!(p)))
                }
                "process_path_regex" => process.is_some_and(|p| {
                    regex::Regex::new(v[0].as_str().unwrap())
                        .unwrap()
                        .is_match(p)
                }),
                other => panic!("{other}"),
            })
    };
    let rules = config["route"]["rules"].as_array().unwrap();
    let rule = rules.iter().find(|r| holds(r));
    match rule {
        Some(r) if r["action"] == "reject" => "reject".into(),
        Some(r) => r["outbound"].as_str().unwrap().into(),
        None => config["route"]["final"].as_str().unwrap().into(),
    }
}

#[test]
fn chosen_and_unidentified_traffic_never_goes_direct() {
    let apps = sample_apps(true);
    let c = sample_config(&apps);
    let inside = format!("{}/Contents/Frameworks/x/helper", apps[1].path.display());
    let moved = "/private/var/folders/x/T/AppTranslocation/AB-1/d/Café (2).app/Contents/MacOS/main";
    let webkit = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/\
                  Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/\
                  com.apple.WebKit.Networking";
    for (process, tag) in [
        (Some(inside.as_str()), "app-1"),
        (Some(moved), "app-1"),
        (Some("/usr/libexec/trustd"), "system"),
        (Some(webkit), "system"),
        (None, "rest"),
        // The kernel knows the process but not its path.
        (Some(""), "rest"),
    ] {
        assert_eq!(outcome(&c, process, "tcp", "a.example"), tag, "{process:?}");
        assert_eq!(
            outcome(&c, process, "udp", "a.example"),
            "reject",
            "{process:?}"
        );
    }
    assert_eq!(outcome(&c, Some(&inside), "tcp", "x.onion"), "app-1");
    for silent in ["/usr/sbin/mDNSResponder", "/pb/dnscrypt-proxy"] {
        for network in ["tcp", "udp"] {
            assert_eq!(outcome(&c, Some(silent), network, "9.9.9.9"), "reject");
        }
    }
    let curl = Some("/usr/bin/curl");
    assert_eq!(outcome(&c, curl, "tcp", "x.onion"), "reject");
    assert_eq!(outcome(&c, curl, "udp", "a.example"), "direct");
}

#[tokio::test(start_paused = true)]
async fn activation_closes_first_then_starts() {
    let s = Setup::on().await;
    s.mac.assert_closed(true);
    let started = s.mac.rules_at_spawn.lock().unwrap().clone();
    let names: Vec<_> = started
        .iter()
        .map(|(p, _)| p.file_name().unwrap())
        .collect();
    assert_eq!(names, ["sandbox-exec", "sing-box"]);
    assert!(started.iter().all(|(_, rules)| *rules == render(None)));
    let rec = s.record().unwrap();
    assert!(rec.proven);
    assert_eq!(rec.token.as_deref(), Some("42"));
    assert_eq!(rec.boot.as_deref(), Some("BOOT-1"));
    assert_eq!(s.mac.fake.count(DSCACHEUTIL, &["-flushcache"]), 1);
    assert_eq!(s.mac.fake.count(KILLALL, &["-HUP", "mDNSResponder"]), 1);

    let client = s.mac.processes("sandbox-exec")[0].clone();
    assert_eq!(client.args[0], "-f");
    assert_eq!(client.args[3], "tor-proxy");
    assert_eq!(
        (client.args[4].as_str(), client.args[6].as_str()),
        ("--state-dir", "--status-file")
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(s.paths.tor_dir()), 0o711);
    assert_eq!(mode(s.paths.tor_dir().join("state")), 0o700);
    assert_eq!(mode(s.paths.vpn_dir().join("tor/sing-box.json")), 0o600);
    assert_eq!(mode(s.record_path()), 0o600);

    // Tor itself is still connecting: not a failure.
    assert_eq!(s.tor.status().state, TorState::Starting);
    s.client_says(40, false);
    s.pass(1).await;
    let status = s.tor.status();
    assert_eq!((status.state, status.percent), (TorState::Starting, 40));
    s.client_says(100, true);
    s.pass(1).await;
    assert_eq!(s.tor.status().state, TorState::Connected);
}

#[tokio::test(start_paused = true)]
async fn stays_closed_when_the_engine_dies() {
    let s = Setup::on().await;
    s.client_says(100, true);
    s.pass(1).await;
    let first = s.engine_config();
    // It never comes back up for a while.
    s.mac.no_tun.store(true, Ordering::SeqCst);
    let mut started = 1;
    for _ in 0..200 {
        Mac::kill(&s.mac.engine());
        s.pass(1).await;
        // Closed in the very step that sees it dead, its interface included.
        s.mac.assert_closed(false);
        started = started.max(s.mac.processes("sing-box").len());
    }
    assert!((5..15).contains(&started), "growing delay: {started}");
    let status = s.tor.status();
    assert!(status.enabled && status.state == TorState::Error);
    assert_eq!(s.hooks.count("tor-engine"), 1);
    assert_eq!(s.mac.fake.count(PFCTL, &["-a", ANCHOR, "-F"]), 0);
    assert!(s.record().unwrap().proven);

    // Still trying, long after the delay of a first activation.
    s.mac.no_tun.store(false, Ordering::SeqCst);
    s.pass(70).await;
    s.mac.assert_closed(true);
    assert_eq!(s.mac.fake.count(DSCACHEUTIL, &["-flushcache"]), 2);
    s.client_says(100, true);
    s.pass(1).await;
    assert_eq!(s.tor.status().state, TorState::Connected);
    // After a while the delays are short again, and addresses kept by the applications mean nothing.
    s.pass(70).await;
    let range = |c: &Value| c["dns"]["servers"][0]["inet4_range"].clone();
    Mac::kill(&s.mac.engine());
    let before = s.engine_config();
    s.pass(5).await;
    assert_ne!(range(&before), range(&s.engine_config()));
    // Same client port all along.
    let port = |c: &Value| c["outbounds"][0]["server_port"].clone();
    assert_eq!(port(&first), port(&s.engine_config()));
    // Neither the interface of another VPN.
    assert!(!s.mac.rules().contains("utun3"));
}

#[tokio::test(start_paused = true)]
async fn the_client_restarts_alone_and_keeps_its_port() {
    let s = Setup::on().await;
    s.client_says(100, true);
    s.pass(1).await;
    let engine = s.mac.engine();
    Mac::kill(&s.mac.processes("sandbox-exec")[0]);
    s.pass(1).await;
    assert_eq!(s.tor.status().state, TorState::Reconnecting);
    let port = s.engine_config()["outbounds"][0]["server_port"]
        .as_u64()
        .unwrap() as u16;
    let taken = TcpListener::bind(("127.0.0.1", port));
    assert!(taken.is_err(), "no other program can take the port");
    s.pass(3).await;
    assert_eq!(s.mac.processes("sandbox-exec").len(), 2);
    assert!(Mac::alive(&engine) && s.mac.processes("sing-box").len() == 1);
    s.mac.assert_closed(true);
    // What the dead client had written does not count.
    assert_eq!(s.tor.status().percent, 0);
}

#[tokio::test(start_paused = true)]
async fn failed_first_activation_gives_the_network_back() {
    let s = Setup::new();
    s.mac.no_tun.store(true, Ordering::SeqCst);
    let start = Instant::now();
    let err = s.tor.enable(&s.apps).await.unwrap_err().to_string();
    assert!(start.elapsed() >= FIRST_START_TIMEOUT, "{err}");
    assert!(start.elapsed() < FIRST_START_TIMEOUT * 2);
    assert!(err.contains("45 s"), "{err}");
    assert_eq!(s.mac.rules(), "");
    assert_eq!(s.mac.fake.count(PFCTL, &["-X", "42"]), 1);
    assert!(s.record().is_none());
    let all = s.mac.fake.spawned.lock().unwrap().clone();
    assert!(all.iter().all(|p| !Mac::alive(p)));
    let status = s.tor.status();
    assert!(!status.enabled && status.state == TorState::Error);

    // pf refuses: undone at once, and again later when it works.
    let s = Setup::new();
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    assert!(s.tor.enable(&s.apps).await.is_err());
    assert!(s.mac.fake.last_process().is_none());
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    s.pass(6).await;
    assert!(s.record().is_none());
}

#[tokio::test(start_paused = true)]
async fn refuses_to_start_without_what_it_needs() {
    let s = Setup::new();
    let vpn =
        "* (Connected)   0-0 VPN (com.wireguard.macos) \"Paris\"   [VPN/com.wireguard.macos]\n";
    s.mac.fake.respond(SCUTIL, &["--nc", "list"], 0, vpn, "");
    let err = s.tor.enable(&s.apps).await.unwrap_err().to_string();
    assert!(err.contains("Paris"), "{err}");
    s.mac.fake.respond(SCUTIL, &["--nc", "list"], 1, "", "");
    assert!(s.tor.enable(&s.apps).await.is_err());
    s.mac.fake.respond(SCUTIL, &["--nc", "list"], 0, "", "");
    assert!(s.tor.enable(&[]).await.is_err());
    let twice = [s.apps[0].clone(), s.apps[0].clone()];
    assert!(s.tor.enable(&twice).await.is_err());
    std::fs::remove_file(crate::singbox_binary(&s.paths)).unwrap();
    let err = s.tor.enable(&s.apps).await.unwrap_err();
    assert!(matches!(err, VpnError::Unavailable(_)));
    assert!(s.record().is_none() && s.mac.rules().is_empty());
}

#[tokio::test(start_paused = true)]
async fn startup_closes_again_first() {
    let s = Setup::on().await;
    s.tor.shutdown().await;
    // The Mac restarts: pf is empty, its tokens mean nothing.
    let restart = || {
        s.mac.rules.lock().unwrap().clear();
        s.mac.pf_on.store(false, Ordering::SeqCst);
        s.mac
            .fake
            .respond("/usr/sbin/sysctl", &[], 0, "BOOT-2\n", "");
    };
    restart();
    recover(s.mac.clone(), &s.paths.vpn_dir(), true).await;
    s.mac.assert_closed(false);
    assert_eq!(s.record().unwrap().boot.as_deref(), Some("BOOT-2"));

    // Unreadable record: closed too.
    restart();
    std::fs::write(s.record_path(), "{").unwrap();
    recover(s.mac.clone(), &s.paths.vpn_dir(), true).await;
    s.mac.assert_closed(false);

    // The next service never opens the network by itself, even with nothing working.
    std::fs::remove_file(crate::singbox_binary(&s.paths)).unwrap();
    std::fs::remove_dir_all(&s.apps[1]).unwrap();
    let next = Setup::service(&s.paths, &s.mac, &s.hooks);
    let status = next.enable(&s.apps).await.unwrap();
    assert!(status.enabled && status.apps[1].missing);
    for _ in 0..100 {
        tokio::time::advance(STEP).await;
        next.step(&mut *next.rt.lock().await).await;
        s.mac.assert_closed(false);
    }
    next.disable().await.unwrap();
    assert_eq!(s.mac.rules(), "");

    // Nothing armed: nothing touched.
    let calls = s.mac.fake.count(PFCTL, &[]);
    recover(s.mac.clone(), &s.paths.vpn_dir(), true).await;
    assert_eq!(s.mac.fake.count(PFCTL, &[]), calls);
}

/// The record decides, not the configuration.
#[tokio::test(start_paused = true)]
async fn only_a_release_opens_a_proven_mode() {
    let s = Setup::on().await;
    s.tor.shutdown().await;
    let dir = s.paths.vpn_dir();
    let proven = std::fs::read_to_string(s.record_path()).unwrap();
    let start = |record: &str| {
        std::fs::write(s.record_path(), record).unwrap();
        *s.mac.rules.lock().unwrap() = render(None);
    };
    for record in [proven.as_str(), "{"] {
        start(record);
        s.mac.rules.lock().unwrap().clear();
        recover(s.mac.clone(), &dir, false).await;
        s.mac.assert_closed(false);
        assert!(guard::armed_on_disk(&dir));
    }
    // An activation that never worked, the configuration taken back.
    start(r#"{"since":1,"proven":false}"#);
    recover(s.mac.clone(), &dir, false).await;
    assert!(s.mac.rules().is_empty() && !s.record_path().exists());
    // Turned off, but the record could not be erased.
    for enabled in [false, true] {
        start(r#"{"since":1,"proven":true,"released":true}"#);
        assert!(!guard::armed_on_disk(&dir));
        recover(s.mac.clone(), &dir, enabled).await;
        assert!(s.mac.rules().is_empty() && !s.record_path().exists());
    }

    // Refused by pf: closed at the next start too, until it works.
    start(&proven);
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    let tor = Setup::service(&s.paths, &s.mac, &s.hooks);
    tor.disable().await.unwrap_err();
    assert!(!s.record().unwrap().released && guard::armed_on_disk(&dir));
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    tor.disable().await.unwrap();
    assert!(s.mac.rules().is_empty() && !guard::armed_on_disk(&dir));

    // A mark left behind does not weaken the next activation.
    start(r#"{"since":1,"proven":true,"released":true}"#);
    tor.enable(&s.apps).await.unwrap();
    let record = s.record().unwrap();
    assert!(record.proven && !record.released);
}

#[tokio::test(start_paused = true)]
async fn shutdown_keeps_the_rules_and_disable_removes_them() {
    let s = Setup::on().await;
    s.tor.shutdown().await;
    s.mac.assert_closed(false);
    assert!(s.record().unwrap().proven);
    let all = s.mac.fake.spawned.lock().unwrap().clone();
    assert!(all.iter().all(|p| !Mac::alive(p)));

    let s = Setup::on().await;
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    assert!(s.tor.disable().await.is_err());
    // Not removed: still on, and complete again once pf answers.
    assert!(s.tor.status().enabled && Mac::alive(&s.mac.engine()));
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    s.pass(1).await;
    s.mac.assert_closed(true);

    let status = s.tor.disable().await.unwrap();
    assert_eq!(status, TorStatus::default());
    assert_eq!(s.mac.rules(), "");
    assert_eq!(s.mac.fake.count(PFCTL, &["-X", "42"]), 1);
    assert!(!s.record_path().exists());
    assert!(!Mac::alive(&s.mac.engine()));
    s.pass(100).await;
    assert_eq!(s.mac.rules(), "");
}

#[tokio::test(start_paused = true)]
async fn rules_removed_by_another_program_come_back() {
    let s = Setup::on().await;
    s.mac.rules.lock().unwrap().clear();
    s.pass(CHECK_RULES_EVERY.as_secs() + 1).await;
    s.mac.assert_closed(true);
    s.mac.pf_on.store(false, Ordering::SeqCst);
    s.pass(CHECK_RULES_EVERY.as_secs() + 1).await;
    s.mac.assert_closed(true);
}

#[tokio::test(start_paused = true)]
async fn changing_the_list_keeps_circuits_apart() {
    let s = Setup::on().await;
    let new = bundle(s.dir.path(), "Three.app", "org.example.y", b"#!");
    let list = [s.apps[1].clone(), new.to_str().unwrap().to_string()];
    let bad = [s.apps[1].clone(), "/System/Applications/Mail.app".into()];
    assert!(s.tor.set_apps(&bad).await.is_err());
    assert_eq!(s.mac.processes("sing-box").len(), 1);
    s.tor.set_apps(&list).await.unwrap();
    let spawned = s.mac.rules_at_spawn.lock().unwrap().last().unwrap().clone();
    assert_eq!(spawned.1, render(None));
    s.pass(1).await;
    s.mac.assert_closed(true);
    let rules = s.engine_config()["route"]["rules"].clone();
    let tags: Vec<&str> = rules
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["outbound"].as_str())
        .filter(|o| o.starts_with("app-"))
        .collect();
    assert_eq!(tags, ["app-1", "app-2"]);
}

#[tokio::test(start_paused = true)]
async fn uncovered_children_are_reported_once() {
    let s = Setup::on().await;
    let ps = format!(
        "  10     1 {DATE} {}/Contents/MacOS/main\n  11    10 {DATE} /usr/bin/git\n",
        s.apps[0]
    );
    s.mac
        .fake
        .respond(PS, &["-axo", "pid=,ppid=,lstart=,comm="], 0, &ps, "");
    s.pass(20).await;
    let expected = TorUncovered {
        app: "One".into(),
        path: "/usr/bin/git".into(),
    };
    assert_eq!(s.tor.status().uncovered, [expected]);
    s.mac.fake.respond(PS, &[], 0, "", "");
    s.pass(6).await;
    assert!(s.tor.status().uncovered.is_empty());
    s.mac.fake.respond(PS, &[], 0, &ps, "");
    s.pass(6).await;
    assert_eq!(s.hooks.count("tor-uncovered:/usr/bin/git"), 1);
}

#[tokio::test(start_paused = true)]
async fn nothing_stops_while_the_rules_cannot_be_closed() {
    let s = Setup::on().await;
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    let engine = s.mac.engine();
    assert!(s.tor.set_apps(&s.apps[..1]).await.is_err());
    assert!(Mac::alive(&engine));
    assert_eq!(s.tor.rt.lock().await.apps.len(), 2);
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    s.pass(1).await;
    s.mac.assert_closed(true);
    assert_eq!(s.mac.processes("sing-box").len(), 1);

    // Daemon stop: several attempts, then an alert.
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    s.tor.shutdown().await;
    assert_eq!(s.hooks.count("tor-guard"), 1);

    // Next start: the old sing-box is left alone until the rules are back.
    let binary = crate::singbox_binary(&s.paths);
    let pid_file = s.paths.vpn_dir().join("tor/sing-box.pid");
    let running = (4242, binary.clone());
    s.mac.fake.running_pids.lock().unwrap().push(running);
    record_pid(&pid_file, 4242, &binary);
    recover(s.mac.clone(), &s.paths.vpn_dir(), true).await;
    assert!(s.mac.fake.signals.lock().unwrap().is_empty());
    let next = Setup::service(&s.paths, &s.mac, &s.hooks);
    let started = s.mac.processes("sing-box").len();
    next.enable(&s.apps).await.unwrap();
    assert!(s.mac.fake.signals.lock().unwrap().is_empty());
    assert_eq!(s.mac.processes("sing-box").len(), started);
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    recover(s.mac.clone(), &s.paths.vpn_dir(), true).await;
    let first = s.mac.fake.signals.lock().unwrap()[0];
    assert_eq!(first, (4242, libc::SIGTERM));
    s.mac.assert_closed(false);
}

#[tokio::test(start_paused = true)]
async fn lost_rules_come_back_without_the_old_connections() {
    let s = Setup::on().await;
    let flushes = || s.mac.fake.count(PFCTL, &["-F", "states"]);
    let before = flushes();
    s.pass(20).await;
    assert_eq!(flushes(), before);
    s.mac.rules.lock().unwrap().clear();
    s.pass(6).await;
    s.mac.assert_closed(true);
    assert_eq!(flushes(), before + 1);

    // A check that fails is not a good sign either.
    s.mac.pf_broken.store(true, Ordering::SeqCst);
    s.pass(6).await;
    assert_eq!(s.hooks.count("tor-guard"), 0);
    s.pass(30).await;
    assert_eq!(s.hooks.count("tor-guard"), 1);
    assert_eq!(s.tor.status().state, TorState::Error);
    assert!(Mac::alive(&s.mac.engine()));
    s.mac.pf_broken.store(false, Ordering::SeqCst);
    s.pass(6).await;
    s.mac.assert_closed(true);
}

#[tokio::test(start_paused = true)]
async fn disable_does_not_wait_for_an_activation_being_prepared() {
    let s = Setup::new();
    let go = Arc::new(Notify::new());
    *s.mac.slow_vpn_check.lock().unwrap() = Some(go.clone());
    let (tor, apps) = (s.tor.clone(), s.apps.clone());
    let enabling = tokio::spawn(async move { tor.enable(&apps).await });
    tokio::time::sleep(STEP).await;
    let start = Instant::now();
    s.tor.disable().await.unwrap();
    assert!(start.elapsed().is_zero());
    go.notify_one();
    assert!(enabling.await.unwrap().is_err());
    assert!(s.record().is_none() && s.mac.rules().is_empty());
    assert_eq!(s.tor.status(), TorStatus::default());
}

#[tokio::test(start_paused = true)]
async fn an_app_moved_while_running_stays_covered() {
    let s = Setup::on().await;
    let place = s.apps[0].replace("One.app", "One 2.app");
    let exe = format!("{place}/Contents/MacOS/main");
    s.ps(&format!("{}/Contents/MacOS/main", s.apps[0]));
    s.pass(6).await;
    assert_eq!(s.mac.processes("sing-box").len(), 1);
    std::fs::rename(&s.apps[0], &place).unwrap();
    s.ps(&exe);
    s.pass(6).await;
    assert_eq!(s.hooks.count(&format!("tor-moved:{place}")), 1);
    assert_eq!(s.mac.processes("sing-box").len(), 2);
    let closed = s
        .mac
        .rules_at_spawn
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .1
        .clone();
    assert_eq!(closed, render(None));
    assert_eq!(s.outbound(&exe), "app-0");
    s.pass(20).await;
    s.mac.assert_closed(true);
    assert_eq!(s.mac.processes("sing-box").len(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_update_that_brings_webkit_changes_the_rules() {
    use super::webkit::tests::{macho, WEBKIT};
    let s = Setup::on().await;
    assert!(!s.engine_config().to_string().contains("WebKit"));
    let contents = Path::new(&s.apps[0]).join("Contents");
    std::fs::create_dir(contents.join("Helpers")).unwrap();
    std::fs::write(contents.join("Helpers/h"), macho(WEBKIT)).unwrap();
    for _ in 0..100 {
        s.pass(1).await;
        std::thread::sleep(Duration::from_millis(5));
        if s.mac.processes("sing-box").len() == 2 {
            break;
        }
    }
    assert!(s.engine_config().to_string().contains("WebKit"));
    assert!(s.tor.status().apps[0].uses_webkit);
}

#[tokio::test(start_paused = true)]
async fn an_update_without_webkit_changes_nothing() {
    use super::webkit::tests::{macho, WEBKIT};
    let s = Setup::new();
    let exe = Path::new(&s.apps[0]).join("Contents/MacOS/main");
    std::fs::write(&exe, macho(WEBKIT)).unwrap();
    s.tor.enable(&s.apps).await.unwrap();
    let before = s.tor.rt.lock().await.apps[0].stamp.clone();
    std::fs::remove_file(&exe).unwrap();
    std::fs::write(exe.with_file_name("other"), "#!").unwrap();
    s.pass(20).await;
    // The update was seen.
    assert_ne!(s.tor.rt.lock().await.apps[0].stamp, before);
    assert_eq!(s.engines(), 1);
    assert!(s.engine_config().to_string().contains("WebKit"));
    assert!(s.tor.status().apps[0].uses_webkit);
}

#[tokio::test(start_paused = true)]
async fn places_survive_a_restart_of_the_daemon() {
    let mut s = Setup::on().await;
    let (from, to) = (PathBuf::from(&s.apps[1]), s.dir.path().join("Moved.app"));
    let to = to
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("Moved.app");
    let exe = |app: &Path| app.join("Contents/MacOS/main").display().to_string();
    s.ps(&exe(&from));
    s.pass(7).await;
    std::fs::rename(&from, &to).unwrap();
    s.ps(&exe(&to));
    s.pass(7).await;
    assert_eq!(s.outbound(&exe(&to)), "app-1");
    assert!(s.tor.status().apps[1].missing);
    s.tor.shutdown().await;

    s.tor = Setup::service(&s.paths, &s.mac, &s.hooks);
    let before = s.engines();
    s.tor.enable(&s.apps).await.unwrap();
    s.pass(3).await;
    assert_eq!(s.engines(), before + 1);
    assert_eq!(s.outbound(&exe(&to)), "app-1");

    // Forgotten with the application, then with the mode.
    assert_eq!(s.record().unwrap().places.len(), 1);
    s.tor.set_apps(&s.apps[..1]).await.unwrap();
    assert!(s.record().unwrap().places.is_empty());
    s.tor.disable().await.unwrap();
    assert!(s.record().is_none());
}

#[test]
fn bad_places_do_not_spoil_the_record() {
    for places in [json!(3), json!({"/A.app": 3}), json!(null)] {
        let rec = json!({"since": 1, "proven": false, "places": places});
        let rec: GuardRecord = serde_json::from_value(rec).unwrap();
        assert!(!rec.proven && rec.places.is_empty());
    }
    let mut app = sample_apps(false).remove(0);
    let mut places: Vec<String> = ["", "/", "x.app", "/a\nb.app"].map(String::from).to_vec();
    places.extend((0..50).map(|i| format!("/{i}.app")));
    app.restore_places(&places);
    assert_eq!(app.places(), &places[4..12]);
}

#[tokio::test(start_paused = true)]
async fn a_bundle_replaced_by_a_link_stays_covered() {
    let mut s = Setup::on().await;
    let dir = s.dir.path().canonicalize().unwrap();
    let target = bundle(&dir.join("else"), "Real.app", "org.example.y", b"#!");
    let refused = bundle(&dir.join("else"), "Apple.app", "com.apple.x", b"#!");
    let exe = |app: &Path| app.join("Contents/MacOS/main").display().to_string();
    for (app, to) in s.apps.iter().zip([&target, &refused]) {
        std::fs::remove_dir_all(app).unwrap();
        std::os::unix::fs::symlink(to, app).unwrap();
    }
    s.pass(12).await;
    assert_eq!(s.engines(), 2);
    assert_eq!(s.outbound(&exe(&target)), "app-0");
    assert_eq!(s.outbound(&exe(&refused)), "direct");
    let missing: Vec<bool> = s.tor.status().apps.iter().map(|a| a.missing).collect();
    assert_eq!(missing, [false, true]);
    s.pass(20).await;
    assert_eq!(s.engines(), 2);

    s.tor.shutdown().await;
    s.tor = Setup::service(&s.paths, &s.mac, &s.hooks);
    s.tor.enable(&s.apps).await.unwrap();
    assert_eq!(s.tor.status().apps[0].path, s.apps[0]);
    for path in [&exe(&target), &format!("{}/Contents/MacOS/main", s.apps[0])] {
        assert_eq!(s.outbound(path), "app-0");
    }
}

#[tokio::test(start_paused = true)]
async fn a_disk_that_never_answers_holds_up_nothing() {
    let mut s = Setup::on().await;
    s.patience = 0;
    let (answer, wait) = std::sync::mpsc::channel::<()>();
    s.tor.rt.lock().await.facts = Some(tokio::task::spawn_blocking(move || {
        let _ = wait.recv();
        (None, Facts::default())
    }));
    let ps = format!(
        "  10     1 {DATE} {}/Contents/MacOS/main\n  11    10 {DATE} /usr/bin/git\n",
        s.apps[0]
    );
    s.mac.fake.respond(PS, &[], 0, &ps, "");
    s.pass(20).await;
    // What needs no disk still works.
    assert_eq!(s.tor.status().uncovered.len(), 1);
    assert!(s.tor.status().apps.iter().all(|a| !a.missing));
    let job = s.tor.rt.lock().await;
    assert!(!job.facts.as_ref().unwrap().is_finished());
    drop(job);
    s.tor.disable().await.unwrap();
    assert_eq!(s.mac.rules(), "");
    drop(answer);
}

#[tokio::test(start_paused = true)]
async fn a_taken_dns_port_is_named_and_stays_closed() {
    let s = Setup::on().await;
    s.mac.dns_port_taken.store(true, Ordering::SeqCst);
    let lsof = "p1\ncdnscrypt-proxy\nf7\nn127.0.0.1:5000->127.0.0.1:17053\np2\ncnode\nf3\nn127.0.0.1:17053\n";
    s.mac.fake.respond(LSOF, &[], 0, lsof, "");
    Mac::kill(&s.mac.engine());
    s.pass(30).await;
    s.mac.assert_closed(false);
    assert_eq!(s.hooks.count("tor-dns-port"), 1);
    assert_eq!(s.hooks.count("tor-engine"), 0);
    let message = s.tor.status().message.unwrap();
    assert!(
        message.contains("17053") && message.contains("« node »"),
        "{message}"
    );
    s.mac.dns_port_taken.store(false, Ordering::SeqCst);
    s.pass(70).await;
    s.mac.assert_closed(true);
}

#[tokio::test(start_paused = true)]
async fn socks_names_are_secret_and_change() {
    let s = Setup::on().await;
    let names = || -> Vec<String> {
        let c = s.engine_config();
        let all = c["outbounds"].as_array().unwrap().clone();
        all.iter()
            .filter_map(|o| Some(o["username"].as_str()?.to_string()))
            .collect()
    };
    let first = names();
    let form = regex::Regex::new("^(app-0|app-1|system|rest)-[0-9a-f]{32}$").unwrap();
    assert_eq!(first.len(), 4);
    assert!(first.iter().all(|n| form.is_match(n)), "{first:?}");
    let secrets: HashSet<&str> = first
        .iter()
        .map(|n| n.rsplit('-').next().unwrap())
        .collect();
    assert_eq!(secrets.len(), 4);
    Mac::kill(&s.mac.engine());
    s.pass(5).await;
    assert!(names().iter().all(|n| !first.contains(n)));
}

#[test]
fn the_record_is_written_again_after_a_failure() {
    let d = tempfile::tempdir().unwrap();
    let mut guard = Guard::new(FakeSystem::macos(), d.path());
    guard.arm().unwrap();
    let proven = || {
        let rec: GuardRecord = fsutil::read_json(&d.path().join(STATE_FILE))
            .unwrap()
            .unwrap();
        rec.proven
    };
    let obstacle = d.path().join(format!("{STATE_FILE}.tmp"));
    std::fs::create_dir(&obstacle).unwrap();
    guard.mark_proven();
    guard.sync();
    assert!(guard.proven() && !proven());
    std::fs::remove_dir(&obstacle).unwrap();
    guard.sync();
    assert!(proven());
}
