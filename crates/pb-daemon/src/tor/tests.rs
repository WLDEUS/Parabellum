use super::*;
use crate::backends::{BackendError, Backends, Dns, NullDns};
use crate::router::{handle, Peer};
use crate::store::Store;
use async_trait::async_trait;
use pb_core::config::VpnBackend;
use pb_core::ipc::Request;
use pb_vpn::sys::{CmdOutput, ProcessHandle, System};
use pb_vpn::torapps::client::ClientLauncher;
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use tokio::sync::watch;

/// pf, sing-box, `scutil` and `ps` of a Mac.
#[derive(Default)]
struct Mac {
    rules: StdMutex<String>,
    pf_on: AtomicBool,
    /// pf refuses new rules.
    load_fails: AtomicBool,
    /// pf refuses to let rules go.
    release_fails: AtomicBool,
    /// sing-box never opens its tunnel.
    no_tun: AtomicBool,
    engines: StdMutex<Vec<Arc<AtomicBool>>>,
    external_vpn: AtomicBool,
    /// While held, pf does not answer.
    hold: Mutex<()>,
}

impl Mac {
    fn closed(&self) -> bool {
        lock(&self.rules).contains("block")
    }
    fn engine_runs(&self) -> bool {
        lock(&self.engines).iter().any(|e| e.load(Ordering::SeqCst))
    }
}

struct Process(Arc<AtomicBool>);

#[async_trait]
impl ProcessHandle for Process {
    fn pid(&self) -> Option<u32> {
        None
    }
    async fn exited(&self) -> Option<String> {
        (!self.0.load(Ordering::SeqCst)).then(|| "terminé".into())
    }
    async fn terminate(&self, _: Duration) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[async_trait]
impl System for Mac {
    fn is_macos(&self) -> bool {
        true
    }
    async fn run(&self, program: &str, args: &[&str], _: Duration) -> Result<CmdOutput, String> {
        let mut out = CmdOutput {
            status: Some(0),
            ..Default::default()
        };
        let on = |flag: &AtomicBool| flag.load(Ordering::SeqCst);
        if program.ends_with("pfctl") {
            drop(self.hold.lock().await);
        }
        match program.rsplit('/').next().unwrap() {
            "ifconfig" if self.engine_runs() && !on(&self.no_tun) => {
                out.stdout = "utun7: flags=8051<UP>\n\tinet 198.18.0.1 --> 198.18.0.1\n".into();
            }
            "scutil" if args.starts_with(&["--nc", "start"]) => {
                self.external_vpn.store(true, Ordering::SeqCst)
            }
            "scutil" if args.starts_with(&["--nc", "stop"]) => {
                self.external_vpn.store(false, Ordering::SeqCst)
            }
            "scutil" if args.starts_with(&["--nc", "status"]) => {
                out.stdout = match on(&self.external_vpn) {
                    true => "Connected\n".into(),
                    false => "Disconnected\n".into(),
                }
            }
            "pfctl" => match args {
                ["-a", _, "-f", _] if on(&self.load_fails) => out.status = Some(1),
                ["-a", _, "-F", _] if on(&self.release_fails) => out.status = Some(1),
                ["-a", a, "-f", file] if a.contains("Tor") => {
                    *lock(&self.rules) = std::fs::read_to_string(file).unwrap()
                }
                ["-a", a, "-F", _] if a.contains("Tor") => lock(&self.rules).clear(),
                ["-a", a, "-s", "rules"] if a.contains("Tor") => {
                    out.stdout = lock(&self.rules).clone()
                }
                ["-s", "rules"] => out.stdout = "anchor \"com.apple/*\" all\n".into(),
                ["-s", "info"] if on(&self.pf_on) => out.stdout = "Status: Enabled\n".into(),
                ["-E"] => {
                    self.pf_on.store(true, Ordering::SeqCst);
                    out.stderr = "Token : 42\n".into();
                }
                _ => {}
            },
            _ => {}
        }
        Ok(out)
    }
    async fn run_as_console_user(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<CmdOutput, String> {
        self.run(program, args, timeout).await
    }
    async fn http_get(&self, _: &str, _: Duration) -> Result<String, String> {
        Err("hors ligne".into())
    }
    async fn resolve(&self, _: &str) -> Result<Vec<IpAddr>, String> {
        Err("hors ligne".into())
    }
    async fn spawn(
        &self,
        _: &Path,
        _: &[String],
        _: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        let alive = Arc::new(AtomicBool::new(true));
        lock(&self.engines).push(alive.clone());
        Ok(Box::new(Process(alive)))
    }
    fn process_runs(&self, _: i32, _: &Path) -> bool {
        false
    }
    fn signal(&self, _: i32, _: i32) {}
}

struct Client(PathBuf);

#[async_trait]
impl ClientLauncher for Client {
    fn executable(&self) -> &Path {
        &self.0
    }
    fn status_file(&self) -> PathBuf {
        self.0.with_extension("status")
    }
    async fn launch(
        &self,
        _: &dyn System,
        _: TcpListener,
        _: u16,
        _: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        Ok(Box::new(Process(Arc::new(AtomicBool::new(true)))))
    }
}

/// dnscrypt-proxy answers as soon as it is enabled.
#[derive(Default)]
struct FakeDns {
    disabled: AtomicBool,
}

#[async_trait]
impl Dns for FakeDns {
    async fn recover_on_startup(&self) {}
    async fn enable(&self, cfg: &Config) -> Result<DnsStatus, BackendError> {
        Ok(self.status(cfg).await)
    }
    async fn disable(&self) -> Result<DnsStatus, BackendError> {
        self.disabled.store(true, Ordering::SeqCst);
        Ok(DnsStatus::default())
    }
    async fn restore_system_dns(&self) -> Result<(), BackendError> {
        Ok(())
    }
    async fn status(&self, cfg: &Config) -> DnsStatus {
        DnsStatus {
            running: cfg.dns.enabled,
            ..NullDns.status(cfg).await
        }
    }
    async fn rebuild_lists(&self, _: &Config) -> Result<u64, BackendError> {
        Ok(0)
    }
    fn start_supervisor(
        &self,
        _: watch::Receiver<Arc<Config>>,
        _: watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        None
    }
}

struct Rig {
    dir: tempfile::TempDir,
    ctx: Arc<Ctx>,
    mac: Arc<Mac>,
    dns: Arc<FakeDns>,
}

impl Rig {
    /// A daemon of which `config` was read at startup, with applications "A" and "B" installed.
    fn new(config: impl FnOnce(&mut Config, &Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let paths = Paths::with_root(&root);
        crate::setup::prepare_dirs(&paths, false).unwrap();
        let engine = paths.bin_dir().join("parabellum");
        for file in [engine.clone(), pb_updater::singbox_binary(&paths)] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        for name in ["A", "B"] {
            let contents = root.join(format!("{name}.app/Contents"));
            std::fs::create_dir_all(contents.join("MacOS")).unwrap();
            std::fs::write(contents.join("MacOS/main"), "#!/bin/sh\n").unwrap();
            let plist = format!(
                "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key>\
                 <string>org.example.{name}</string></dict></plist>"
            );
            std::fs::write(contents.join("Info.plist"), plist).unwrap();
        }
        let mut cfg = Config::default();
        config(&mut cfg, &root);
        crate::setup::save_config(&paths, &cfg).unwrap();
        Self::on(dir, Arc::default(), Arc::default(), paths, cfg)
    }

    /// The daemon itself, on a Mac that may have a past.
    fn on(
        dir: tempfile::TempDir,
        mac: Arc<Mac>,
        dns: Arc<FakeDns>,
        paths: Paths,
        cfg: Config,
    ) -> Self {
        let mut backends = Backends::unavailable();
        backends.dns = dns.clone();
        let store = Store::open_in_memory().unwrap();
        let ctx = Arc::new(Ctx::new(paths.clone(), false, store, backends, cfg));
        let hooks = Arc::new(Hooks {
            ctx: Arc::downgrade(&ctx),
        });
        let client = Arc::new(Client(paths.bin_dir().join("parabellum")));
        let svc = TorApps::with_system(&paths, client, hooks, mac.clone());
        assert!(ctx.tor.service.set(svc).is_ok());
        *lock(&ctx.tor.engine_check) = |_| Ok(());
        Self { dir, ctx, mac, dns }
    }

    /// Application "A" chosen, nothing on.
    fn ready() -> Self {
        Self::new(|c, root| c.tor.apps = vec![app(root, "A")])
    }

    /// The mode was on and working when the daemon stopped.
    fn restarted() -> Self {
        let rig = Self::new(|c, root| {
            c.tor.apps = vec![app(root, "A")];
            c.dns.enabled = true;
            c.tor.enabled = true;
        });
        rig.arm(true);
        rig
    }

    /// What a previous daemon left.
    fn arm(&self, proven: bool) {
        let file = self.ctx.paths.vpn_dir().join("tor-guard.json");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, format!(r#"{{"since":1,"proven":{proven}}}"#)).unwrap();
        *lock(&self.mac.rules) = "block return out quick all\n".into();
        self.mac.pf_on.store(true, Ordering::SeqCst);
    }

    fn app(&self, name: &str) -> String {
        app(&self.dir.path().canonicalize().unwrap(), name)
    }

    fn saved(&self) -> Config {
        Config::load(&self.ctx.paths.config_file()).unwrap()
    }

    fn assert_enabled(&self, on: bool) {
        assert_eq!(self.ctx.config().tor.enabled, on);
        assert_eq!(self.saved().tor.enabled, on);
        self.ctx.config().validate().unwrap();
    }

    fn assert_open(&self) {
        self.assert_enabled(false);
        assert!(!self.mac.closed() && !guard_armed(&self.ctx) && !self.mac.engine_runs());
    }

    async fn start_vpn(&self) {
        let hooks = crate::vpn::DaemonVpnHooks::new(&self.ctx);
        let svc = pb_vpn::VpnService::with_system(self.ctx.paths.clone(), hooks, self.mac.clone());
        assert!(self.ctx.vpn.set(svc.clone()).is_ok());
        tokio::spawn(svc.run(self.ctx.config_rx(), self.ctx.shutdown_rx()));
        // The first step reads the configuration.
        for _ in 0..100 {
            let status = self.ctx.vpn.get().unwrap().status().await;
            if status.external_service.is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the VPN service did not start");
    }
}

fn app(root: &Path, name: &str) -> String {
    root.join(format!("{name}.app"))
        .to_string_lossy()
        .into_owned()
}

/// As root, through the router.
async fn call(rig: &Rig, req: Request) -> Result<serde_json::Value, IpcError> {
    let peer = Peer {
        uid: 0,
        pid: None,
        exe: None,
        can_mutate: true,
        admin: true,
        cli: false,
    };
    handle(&rig.ctx, &peer, req).await
}

fn refused(r: Result<impl std::fmt::Debug, IpcError>, word: &str) {
    let e = r.unwrap_err();
    assert!(e.message.contains(word), "{word}: {e:?}");
}

#[test]
fn dns_port_is_shared() {
    assert_eq!(
        pb_dns::proxy_config::TOR_DNS_PORT,
        pb_vpn::torapps::config::DNS_PORT
    );
}

#[tokio::test]
async fn enables_and_disables() {
    let rig = Rig::ready();
    rig.ctx.dns_paused_until.send_replace(Some(i64::MAX));
    let s = enable(&rig.ctx).await.unwrap();
    assert!(s.enabled && s.apps.len() == 1);
    // Said, since it is not undone later.
    assert!(s.message.unwrap().contains("blocage DNS"));
    rig.assert_enabled(true);
    assert!(rig.ctx.config().dns.enabled && rig.ctx.dns_paused().is_none());
    assert!(rig.mac.closed() && rig.mac.engine_runs() && guard_armed(&rig.ctx));
    assert!(enable(&rig.ctx).await.unwrap().enabled, "already on");

    let s = disable(&rig.ctx).await.unwrap();
    assert!(!s.enabled && s.message.unwrap().contains("reste activé"));
    assert_eq!(s.apps.len(), 1, "the list is kept");
    rig.assert_open();
    assert!(rig.ctx.config().dns.enabled);
    assert!(!disable(&rig.ctx).await.unwrap().enabled, "already off");
}

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
const FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The local proxies of the VPN keys would let a chosen application avoid Tor.
#[tokio::test]
async fn a_valid_vpn_key_refuses_the_tor_mode() {
    let now = pb_core::now_ts();
    // Kind, end of validity, first use, refused.
    let cases = [
        ("guest", now + 3600, None, true),
        ("exit", now + 3600, None, true),
        ("guest", now + 3600, Some(now - 60), false),
        ("guest", now - 60, None, false),
    ];
    for (kind, expires_at, used_at, refuses) in cases {
        let rig = Rig::new(|c, root| {
            c.tor.apps = vec![app(root, "A")];
            c.vpn.external_service = Some("Bureau".into());
        });
        let key = serde_json::json!({
            "id": "0a0b0c0d", "label": "x", "public_key": PUBLIC_KEY, "fingerprint": FINGERPRINT,
            "socks_port": if kind == "exit" { 17080 } else { 0 }, "created_at": now - 7200,
            "expires_at": expires_at, "kind": kind, "once": kind == "guest", "used_at": used_at,
        });
        let list = if kind == "guest" { "once_keys" } else { "keys" };
        let dir = rig.ctx.paths.vpn_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let file = serde_json::json!({ "listen_port": 8822, list: [key] });
        std::fs::write(dir.join("keys.json"), file.to_string()).unwrap();
        if kind == "guest" && used_at.is_none() {
            std::fs::write(dir.join("key-once-0a0b0c0d"), "").unwrap();
        }
        rig.start_vpn().await;
        if !refuses {
            enable(&rig.ctx).await.unwrap();
            continue;
        }
        refused(enable(&rig.ctx).await, "révoquez vos clés VPN");
        rig.assert_open();
        // Checked again at the last moment.
        let stops = rig.ctx.tor.stops.load(Ordering::SeqCst);
        let late = save_enabled(&rig.ctx, stops).await;
        refused(late, "révoquez vos clés VPN");
        rig.assert_open();
        let key_id = "0a0b0c0d".into();
        let _ = call(&rig, Request::VpnKeyRevoke { key_id }).await;
        enable(&rig.ctx).await.unwrap();
    }
}

/// A key being created when the mode is turned on must not be born next to it.
#[tokio::test]
async fn key_creation_waits_for_the_tor_mode() {
    let rig = Rig::ready();
    let exclusion = rig.ctx.tor.exclusion.lock().await;
    let options = pb_vpn::vpnkey::KeyOptions::default();
    let mut creation = Box::pin(crate::vpn::key_create(&rig.ctx, "x", &[], options));
    let early = tokio::time::timeout(Duration::from_millis(50), &mut creation);
    assert!(early.await.is_err(), "not under the lock");
    rig.arm(true);
    drop(exclusion);
    refused(creation.await, "mode Tor");
}

#[tokio::test]
async fn vpn_and_tor_exclude_each_other() {
    let rig = Rig::new(|c, root| {
        c.tor.apps = vec![app(root, "A")];
        c.dns.enabled = true;
        c.vpn.backend = VpnBackend::External;
        c.vpn.external_service = Some("Bureau".into());
    });
    rig.start_vpn().await;
    // A VPN brought up by hand: the configuration says nothing of it.
    crate::vpn::connect(&rig.ctx).await.unwrap();
    refused(enable(&rig.ctx).await, "VPN");
    rig.assert_open();
    // Being brought up right now.
    crate::vpn::service(&rig.ctx)
        .unwrap()
        .disconnect()
        .await
        .unwrap();
    {
        let _connecting = rig.ctx.tor.exclusion.lock().await;
        refused(enable(&rig.ctx).await, "VPN");
        rig.assert_open();
    }
    // Automatic: on every network, or on those that are not trusted.
    for mode in [VpnMode::Always, VpnMode::UntrustedNetworks] {
        let set = |mode| crate::router::update_config(&rig.ctx, move |c| c.vpn.mode = mode);
        set(mode).await.unwrap();
        refused(enable(&rig.ctx).await, "VPN");
        rig.assert_open();
        set(VpnMode::Off).await.unwrap();
    }
    for _ in 0..200 {
        let s = rig.ctx.vpn.get().unwrap().status().await;
        if !s.wanted && s.state == VpnState::Disconnected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    enable(&rig.ctx).await.unwrap();
    // The other way round, whoever asks.
    refused(call(&rig, Request::VpnConnect).await, "mode Tor");
    let key_id = Some("0a0b0c0d".into());
    refused(call(&rig, Request::VpnKeyUse { key_id }).await, "mode Tor");
    let key = Request::VpnKeyCreate {
        label: "x".into(),
        addresses: vec![],
        expires_days: None,
        kind: Default::default(),
        once: false,
    };
    refused(call(&rig, key).await, "mode Tor");
    for mode in [VpnMode::Always, VpnMode::UntrustedNetworks] {
        let mut config = (*rig.ctx.config()).clone();
        config.vpn.mode = mode;
        let base = None;
        refused(
            call(&rig, Request::SetConfig { config, base }).await,
            "mode Tor",
        );
        let edit = |c: &mut Config| c.vpn.mode = mode;
        refused(
            crate::router::update_config(&rig.ctx, edit).await,
            "mode Tor",
        );
        let edit = |c: &mut Config| c.vpn.mode = mode;
        let r = crate::router::update_config_saved_only(&rig.ctx, edit).await;
        refused(r, "mode Tor");
    }
    rig.assert_enabled(true);
    let vpn = rig.ctx.vpn.get().unwrap().status().await;
    assert!(!vpn.wanted && !rig.mac.external_vpn.load(Ordering::SeqCst));
}

#[tokio::test]
async fn dns_blocking_stays_on() {
    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    let off = Request::SetDns { enabled: false };
    refused(call(&rig, off).await, "blocage DNS");
    refused(
        call(&rig, Request::DnsPause { minutes: 5 }).await,
        "blocage DNS",
    );
    let mut config = (*rig.ctx.config()).clone();
    config.dns.enabled = false;
    let base = None;
    refused(
        call(&rig, Request::SetConfig { config, base }).await,
        "blocage DNS",
    );
    assert!(!rig.dns.disabled.load(Ordering::SeqCst));
    assert!(rig.ctx.dns_paused().is_none() && rig.saved().dns.enabled);
    // Even a pause that slipped through is not followed.
    rig.ctx.dns_paused_until.send_replace(Some(i64::MAX));
    assert!(rig.ctx.dns_config_rx().borrow().dns.enabled);
}

/// `[tor]` goes with rules and processes: the settings cannot change it, not even with an old file.
#[tokio::test]
async fn settings_do_not_touch_the_tor_section() {
    let rig = Rig::ready();
    let mut config = Config::default();
    config.updates.daily_hour = 7;
    let base = None;
    call(&rig, Request::SetConfig { config, base })
        .await
        .unwrap();
    assert_eq!(rig.saved().tor.apps, vec![rig.app("A")]);
    assert_eq!(rig.saved().updates.daily_hour, 7);
    let mut config = (*rig.ctx.config()).clone();
    config.dns.enabled = true;
    config.tor.enabled = true;
    config.tor.apps.push(rig.app("B"));
    let base = Some((*rig.ctx.config()).clone());
    call(&rig, Request::SetConfig { config, base })
        .await
        .unwrap();
    assert_eq!(rig.saved().tor.apps, vec![rig.app("A")]);
    rig.assert_enabled(false);
}

#[tokio::test]
async fn refusals_change_nothing() {
    let rig = Rig::new(|_, _| {});
    refused(enable(&rig.ctx).await, "au moins une app");
    rig.assert_open();

    let rig = Rig::ready();
    *lock(&rig.ctx.tor.engine_check) = check_engine;
    let engine = rig.ctx.paths.bin_dir().join("parabellum");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o777)).unwrap();
    refused(enable(&rig.ctx).await, "modifiable");
    std::fs::remove_file(&engine).unwrap();
    refused(enable(&rig.ctx).await, "introuvable");
    std::fs::remove_file(pb_updater::singbox_binary(&rig.ctx.paths)).unwrap();
    refused(enable(&rig.ctx).await, "sing-box");
    rig.assert_open();
    assert!(
        !rig.ctx.config().dns.enabled,
        "checked before anything changes"
    );

    // The panic button comes first.
    let rig = Rig::ready();
    let cut = rig.ctx.paths.vpn_dir().join("netcut.json");
    std::fs::create_dir_all(cut.parent().unwrap()).unwrap();
    std::fs::write(cut, "{}").unwrap();
    refused(enable(&rig.ctx).await, "bouton panique");
    rig.assert_open();
}

#[tokio::test]
async fn failed_activation_is_taken_back() {
    let rig = Rig::ready();
    rig.mac.load_fails.store(true, Ordering::SeqCst);
    // What was turned on and stays on is said.
    refused(enable(&rig.ctx).await, "blocage DNS");
    rig.assert_open();
}

/// The configuration cannot be written any more: the daemon at least stops following it.
#[tokio::test]
async fn failed_activation_is_taken_back_without_a_disk() {
    let rig = Rig::ready();
    rig.mac.no_tun.store(true, Ordering::SeqCst);
    let ctx = rig.ctx.clone();
    let activation = tokio::spawn(async move { enable(&ctx).await });
    while !rig.mac.closed() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let file = rig.ctx.paths.config_file();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir_all(file.join("x")).unwrap();
    refused(disable(&rig.ctx).await, "prochain démarrage");
    activation.await.unwrap().unwrap_err();
    assert!(!rig.ctx.config().tor.enabled);
    assert!(!rig.mac.closed() && !guard_armed(&rig.ctx));
}

#[tokio::test]
async fn disable_answers_during_an_activation() {
    let rig = Rig::ready();
    rig.mac.no_tun.store(true, Ordering::SeqCst);
    let ctx = rig.ctx.clone();
    let activation = tokio::spawn(async move { enable(&ctx).await });
    while !rig.mac.closed() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    refused(add_app(&rig.ctx, &rig.app("B")).await, "en cours");
    let s = tokio::time::timeout(Duration::from_secs(10), disable(&rig.ctx))
        .await
        .expect("disable waits for the activation")
        .unwrap();
    assert!(!s.enabled);
    refused(activation.await.unwrap(), "annulée");
    rig.assert_open();
}

/// Turned off before the activation has reached the service.
#[tokio::test]
async fn disable_stops_an_activation_that_has_not_begun() {
    let rig = Rig::ready();
    let write = rig.ctx.config_write.lock().await;
    let ctx = rig.ctx.clone();
    let activation = tokio::spawn(async move { enable(&ctx).await });
    while rig.ctx.tor.arming.try_lock().is_ok() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let ctx = rig.ctx.clone();
    let stop = tokio::spawn(async move { disable(&ctx).await });
    while rig.ctx.tor.stops.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(write);
    refused(activation.await.unwrap(), "annulée");
    stop.await.unwrap().unwrap();
    rig.assert_open();
}

#[tokio::test]
async fn failed_release_keeps_the_mode() {
    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    rig.mac.release_fails.store(true, Ordering::SeqCst);
    refused(disable(&rig.ctx).await, "coupe-circuit");
    rig.assert_enabled(true);
    assert!(rig.mac.closed() && status(&rig.ctx).enabled);
    rig.mac.release_fails.store(false, Ordering::SeqCst);
    disable(&rig.ctx).await.unwrap();
    rig.assert_open();
}

#[tokio::test]
async fn list_of_applications() {
    let rig = Rig::new(|_, _| {});
    refused(add_app(&rig.ctx, "A.app").await, "chemin complet");
    assert!(add_app(&rig.ctx, "/nowhere/C.app").await.is_err());
    let a = add_app(&rig.ctx, &rig.app("A")).await.unwrap().apps;
    assert_eq!((a.len(), a[0].path.clone()), (1, rig.app("A")));
    assert_eq!(
        add_app(&rig.ctx, &rig.app("A")).await.unwrap().apps.len(),
        1
    );

    enable(&rig.ctx).await.unwrap();
    // Without the last one the mode would protect nothing.
    refused(remove_app(&rig.ctx, &rig.app("A")).await, "dernière app");
    assert_eq!(rig.saved().tor.apps, vec![rig.app("A")]);
    // Applied at once.
    assert_eq!(
        add_app(&rig.ctx, &rig.app("B")).await.unwrap().apps.len(),
        2
    );
    let s = remove_app(&rig.ctx, &rig.app("A")).await.unwrap();
    assert_eq!((s.apps.len(), s.apps[0].path.clone()), (1, rig.app("B")));
    assert_eq!(rig.saved().tor.apps, vec![rig.app("B")]);
    refused(
        remove_app(&rig.ctx, &rig.app("A")).await,
        "pas dans la liste",
    );

    disable(&rig.ctx).await.unwrap();
    remove_app(&rig.ctx, &rig.app("B")).await.unwrap();
    assert!(rig.saved().tor.apps.is_empty());
}

/// A thread blocked on a dead network share keeps its turn: the others are told, and nothing changes.
#[tokio::test]
async fn an_application_that_cannot_be_read_is_given_up() {
    let rig = Rig::ready();
    let _blocked = rig.ctx.tor.reading.clone().lock_owned().await;
    refused(add_app(&rig.ctx, &rig.app("B")).await, "ne répond pas");
    assert_eq!(rig.saved().tor.apps, vec![rig.app("A")]);
    // The rest still answers.
    assert_eq!(status(&rig.ctx).apps.len(), 1);
    enable(&rig.ctx).await.unwrap();
    disable(&rig.ctx).await.unwrap();
}

#[tokio::test]
async fn weakening_needs_an_administrator() {
    use crate::ipc::{decide, Access};
    let path = || "/Applications/A.app".to_string();
    for req in [Request::TorDisable, Request::TorRemoveApp { path: path() }] {
        for cli in [false, true] {
            let access = decide(&req, false, true, false, false, cli);
            assert_eq!(access, Access::AuthRequired, "{req:?}");
        }
        let root = decide(&req, true, true, false, false, true);
        assert_eq!(root, Access::Allowed { admin: true });
    }
    for req in [Request::TorEnable, Request::TorAddApp { path: path() }] {
        let app = decide(&req, false, true, false, false, false);
        assert_eq!(app, Access::Allowed { admin: false });
        // Any program can start the CLI.
        let cli = decide(&req, false, true, false, false, true);
        assert_eq!(cli, Access::AuthRequired);
        // Not from any program.
        let other = decide(&req, false, false, false, false, false);
        assert_eq!(other, Access::PermissionDenied);
    }
}

#[tokio::test]
async fn safe_mode_stays_closed_and_can_be_turned_off() {
    let rig = Rig::restarted();
    rig.ctx.tor.safe_mode.store(true, Ordering::SeqCst);
    let s = status(&rig.ctx);
    assert_eq!((s.enabled, s.state), (true, TorState::Error));
    let message = s.message.unwrap();
    assert!(message.contains("Internet reste coupé") && message.contains("désactivez le mode Tor"));
    refused(enable(&rig.ctx).await, "sans échec");
    refused(add_app(&rig.ctx, &rig.app("B")).await, "sans échec");
    assert!(rig.mac.closed() && !rig.mac.engine_runs());
    disable(&rig.ctx).await.unwrap();
    rig.assert_open();
    assert!(!status(&rig.ctx).enabled);
}

#[tokio::test]
async fn resumes_after_a_restart() {
    let rig = Rig::restarted();
    assert_eq!(status(&rig.ctx).state, TorState::Starting);
    refused(crate::vpn::connect(&rig.ctx).await, "mode Tor");
    resume(rig.ctx.clone()).await;
    assert!(rig.mac.closed() && rig.mac.engine_runs());
    rig.assert_enabled(true);

    // Interrupted before it had ever worked, and failing again: said, and undone.
    let rig = Rig::restarted();
    rig.arm(false);
    rig.mac.load_fails.store(true, Ordering::SeqCst);
    resume(rig.ctx.clone()).await;
    rig.assert_open();
    let alerts = rig.ctx.store.run(|s| s.list_alerts_page(10, true, None));
    let alerts = alerts.await.unwrap();
    assert!(alerts[0].title.contains("sortent en direct"), "{alerts:?}");
}

impl Rig {
    /// The Mac restarts: what `main` does first, then the daemon with the configuration it finds.
    async fn restart(self) -> Self {
        let Self { dir, mac, dns, ctx } = self;
        let paths = ctx.paths.clone();
        lock(&mac.rules).clear();
        lock(&mac.engines).clear();
        mac.pf_on.store(false, Ordering::SeqCst);
        let enabled = wanted_at_start(&paths);
        pb_vpn::torapps::recover(mac.clone(), &paths.vpn_dir(), enabled).await;
        let cfg = crate::setup::load_config(&paths).config;
        let rig = Self::on(dir, mac, dns, paths, cfg);
        resume(rig.ctx.clone()).await;
        rig
    }

    async fn assert_stuck_closed(&self) {
        assert!(self.mac.closed() && guard_armed(&self.ctx));
        let s = status(&self.ctx);
        assert_eq!((s.enabled, s.state), (true, TorState::Error));
        assert!(s.message.unwrap().contains("Internet reste coupé"));
        let alerts = self.ctx.store.run(|s| s.list_alerts_page(10, true, None));
        let alerts = alerts.await.unwrap();
        assert!(alerts
            .iter()
            .any(|a| a.title.contains("Internet est coupé")));
    }
}

/// The record of the rules decides, not a configuration that was lost or written again with the defaults.
#[tokio::test]
async fn lost_configuration_never_opens_the_network() {
    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    let file = rig.ctx.paths.config_file();
    let copy = crate::setup::backup_path(&file);
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_file(&copy).unwrap();
    let rig = rig.restart().await;
    rig.assert_stuck_closed().await;
    // The defaults are on the disk now.
    let rig = rig.restart().await;
    rig.assert_stuck_closed().await;
    disable(&rig.ctx).await.unwrap();
    rig.assert_open();
    let rig = rig.restart().await;
    rig.assert_open();

    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    std::fs::write(file_of(&rig), "[[[").unwrap();
    std::fs::write(crate::setup::backup_path(&file_of(&rig)), "[[[").unwrap();
    let rig = rig.restart().await;
    rig.assert_stuck_closed().await;
    // Any setting writes a valid file again.
    crate::router::set_dns(&rig.ctx, true).await.unwrap();
    assert!(rig.saved().dns.enabled && !rig.saved().tor.enabled);
    let rig = rig.restart().await;
    rig.assert_stuck_closed().await;
    disable(&rig.ctx).await.unwrap();
    rig.assert_open();
}

fn file_of(rig: &Rig) -> PathBuf {
    rig.ctx.paths.config_file()
}

/// The service starts with the list it was given: what was added meanwhile must not go out directly.
#[tokio::test]
async fn application_added_during_a_resume_is_covered() {
    let rig = Rig::restarted();
    // pf holds up the start.
    let held = rig.mac.hold.lock().await;
    let resuming = tokio::spawn(resume(rig.ctx.clone()));
    while rig.ctx.tor.arming.try_lock().is_ok() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ctx = rig.ctx.clone();
    let b = rig.app("B");
    let adding = tokio::spawn(async move { add_app(&ctx, &b).await });
    while rig.ctx.config().tor.apps.len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(held);
    adding.await.unwrap().unwrap();
    resuming.await.unwrap();
    let covered = |rig: &Rig| {
        let svc = service(&rig.ctx).unwrap().status();
        svc.apps.into_iter().map(|a| a.path).collect::<Vec<_>>()
    };
    assert_eq!(covered(&rig), vec![rig.app("A"), rig.app("B")]);

    // Same without the help of the service: only the configuration changed.
    let svc = service(&rig.ctx).unwrap();
    crate::router::update_config_saved_only(&rig.ctx, |c| {
        c.tor.apps.pop();
    })
    .await
    .unwrap();
    catch_up(&rig.ctx, &svc, vec![rig.app("A"), rig.app("B")]).await;
    assert_eq!(covered(&rig), vec![rig.app("A")]);
    // An application that cannot be covered does not stay in the list.
    let gone = rig.app("Gone");
    crate::router::update_config_saved_only(&rig.ctx, move |c| c.tor.apps.push(gone))
        .await
        .unwrap();
    catch_up(&rig.ctx, &svc, vec![rig.app("A")]).await;
    assert_eq!(rig.saved().tor.apps, vec![rig.app("A")]);
}

#[tokio::test]
async fn applications_are_hidden_from_other_programs() {
    let rig = Rig::ready();
    let ask = |can_mutate, cli, req| {
        let ctx = rig.ctx.clone();
        async move {
            let peer = Peer {
                uid: 501,
                pid: None,
                exe: None,
                can_mutate,
                admin: false,
                cli,
            };
            handle(&ctx, &peer, req).await.unwrap()
        }
    };
    let path = rig.app("A");
    let shown = |v: &serde_json::Value| v.to_string().contains(&path);
    assert!(
        shown(&ask(true, false, Request::TorStatus).await),
        "the app"
    );
    for (can_mutate, cli) in [(false, false), (true, true)] {
        let v = ask(can_mutate, cli, Request::TorStatus).await;
        assert!(
            !shown(&v) && v["apps"].as_array().unwrap().len() == 1,
            "{v}"
        );
    }
    let v = ask(true, false, Request::GetConfig).await;
    assert!(!shown(&v));
    // Valid as it is, and restored when sent back.
    let mut masked: Config = serde_json::from_value(v).unwrap();
    masked.validate().unwrap();
    crate::router::unredact(&mut masked, &rig.ctx.config());
    assert_eq!(masked.tor, rig.ctx.config().tor);
}

/// A lost configuration never opens the network by itself.
#[tokio::test]
async fn rules_without_configuration_stay() {
    let rig = Rig::ready();
    rig.arm(true);
    resume(rig.ctx.clone()).await;
    let s = status(&rig.ctx);
    assert_eq!((s.enabled, s.state), (true, TorState::Error));
    refused(enable(&rig.ctx).await, "désactivez-le");
    refused(crate::vpn::connect(&rig.ctx).await, "mode Tor");
    // Nor by travel mode, even with a VPN that could be used.
    crate::router::update_config_saved_only(&rig.ctx, |c| {
        c.vpn.backend = pb_core::config::VpnBackend::External;
        c.vpn.external_service = Some("Bureau".into());
    })
    .await
    .unwrap();
    let s = crate::travel::enable_high_risk(&rig.ctx).await.unwrap();
    assert!(s.warnings.iter().any(|w| w.contains("mode Tor")));
    let vpn = rig.ctx.config().vpn.clone();
    assert!(vpn.mode == VpnMode::Off && !vpn.kill_switch);
    crate::travel::disable(&rig.ctx).await.unwrap();
    assert!(rig.mac.closed());
    disable(&rig.ctx).await.unwrap();
    rig.assert_open();
}

#[tokio::test]
async fn daemon_stop_leaves_the_rules() {
    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    rig.ctx.shutdown.send_replace(true);
    shutdown(&rig.ctx).await;
    assert!(rig.mac.closed() && guard_armed(&rig.ctx) && !rig.mac.engine_runs());
    rig.assert_enabled(true);

    // During the activation too: the next start decides.
    let rig = Rig::ready();
    rig.mac.no_tun.store(true, Ordering::SeqCst);
    let ctx = rig.ctx.clone();
    let activation = tokio::spawn(async move { enable(&ctx).await });
    while !rig.mac.closed() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    rig.ctx.shutdown.send_replace(true);
    shutdown(&rig.ctx).await;
    activation.await.unwrap().unwrap_err();
    assert!(rig.mac.closed() && guard_armed(&rig.ctx));
    rig.assert_enabled(true);
}

#[tokio::test]
async fn travel_mode_leaves_vpn_and_dns_alone() {
    let rig = Rig::ready();
    enable(&rig.ctx).await.unwrap();
    let s = crate::travel::enable(&rig.ctx, false).await.unwrap();
    assert!(
        s.active
            && s.warnings
                .iter()
                .any(|w| w.contains("mode Tor") || w.contains("Mode Tor"))
    );
    assert_eq!(rig.ctx.config().vpn.mode, VpnMode::Off);
    // Same for the stricter level, which sets its own protections.
    let s = crate::travel::enable_high_risk(&rig.ctx).await.unwrap();
    assert!(s.high_risk && s.warnings.iter().any(|w| w.contains("mode Tor")));
    let cfg = rig.ctx.config();
    assert!(cfg.vpn.mode == VpnMode::Off && !cfg.vpn.kill_switch && cfg.devices.block_new_volumes);
    rig.assert_enabled(true);
    crate::travel::disable(&rig.ctx).await.unwrap();
    assert!(!rig.ctx.config().devices.block_new_volumes);
    rig.assert_enabled(true);
    disable(&rig.ctx).await.unwrap();

    // Travel mode first: it turned DNS blocking on, and must not turn it off under the Tor mode.
    crate::router::update_config_saved_only(&rig.ctx, |c| c.dns.enabled = false)
        .await
        .unwrap();
    crate::travel::enable(&rig.ctx, false).await.unwrap();
    assert!(rig.ctx.config().dns.enabled);
    enable(&rig.ctx).await.unwrap();
    let s = crate::travel::disable(&rig.ctx).await.unwrap();
    assert!(!s.active && s.message.unwrap().contains("mode Tor"));
    rig.assert_enabled(true);
    assert!(rig.ctx.config().dns.enabled && !rig.dns.disabled.load(Ordering::SeqCst));
}

#[test]
fn unreadable_configuration_counts_as_on() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::with_root(d.path());
    let file = paths.config_file();
    assert!(!wanted_at_start(&paths), "first start");
    for (text, on) in [
        ("", false),
        ("[tor]\nenabled = false\n", false),
        (
            "[dns]\nenabled = true\n[tor]\nenabled = true\napps = [\"/Applications/A.app\"]\n",
            true,
        ),
        // Refused by the checks, or not even TOML.
        ("[tor]\nenabled = true\n", true),
        ("[[[", true),
    ] {
        std::fs::write(&file, text).unwrap();
        assert_eq!(wanted_at_start(&paths), on, "{text}");
    }
}
