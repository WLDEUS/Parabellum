//! Tor mode on a real Mac (contract: docs/TOR-MODE.md): real pf rules, real sing-box, real applications. Tor itself is
//! never reached: a SOCKS server in this process stands in for it, and the real client runs cut off from the network.
//!
//! Cuts the network of the machine and changes its DNS servers, so it only runs when asked, as root, on a throwaway
//! Mac:
//! - `PB_REAL_TOR_TEST=1`: run; whatever is missing is then a failure.
//! - `PB_TOR_SINGBOX`, `PB_TOR_CLIENT`: the sing-box and `parabellum` executables.
//!
//! No test harness (`harness = false`): copies of this executable are also the probes run by the applications and
//! inside the Seatbelt profile, see `main`.

use async_trait::async_trait;
use pb_core::model::{TorState, TorStatus};
use pb_core::paths::Paths;
use pb_vpn::sys::{CmdOutput, ProcessHandle, RealSystem, SshAccount, System};
use pb_vpn::torapps::client::{read_status, ClientLauncher, SandboxedClient};
use pb_vpn::torapps::config::DNS_PORT;
use pb_vpn::torapps::{TorApps, TorHooks, ANCHOR};
use pb_vpn::NetAlert;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

const PFCTL: &str = "/sbin/pfctl";
const NETWORKSETUP: &str = "/usr/sbin/networksetup";
/// Cuts `nobody` off while the real Tor client runs.
const TEST_ANCHOR: &str = "com.apple/230.ParabellumTorTest";
/// Site of the chosen application; the fake Tor client knows its address beforehand and never asks for it.
const CHOSEN_HOST: &str = "example.com";
const OTHER_HOST: &str = "github.com";
const LOCAL_HOST: &str = "box.lan";
/// Answers on port 80, but the fake Tor client refuses it: once the mode is on, a packet to it on the network card is a
/// leak.
const SENTINEL: &str = "1.0.0.1";
/// Same for the application moved while it runs, which is only covered again after a few seconds.
const MOVED_SENTINEL: &str = "1.1.1.1";
const CHOSEN: &str = "Café (test).app";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["probe-udp", to] => return probe_udp(to),
        ["probe-loop", to, seconds] => return probe_loop(to, seconds),
        ["tor-proxy", "--state-dir", state, ..] => return probe_sandbox(Path::new(state)),
        _ => {}
    }
    if std::env::var_os("PB_REAL_TOR_TEST").is_none() {
        println!("tor_apps skipped: cuts the network, needs PB_REAL_TOR_TEST=1 on a throwaway Mac");
        return;
    }
    // SAFETY: geteuid(2) has no precondition and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    assert!(cfg!(target_os = "macos") && root, "needs macOS and root");
    let mut failed = 0;
    failed += scenario("real_client_in_its_sandbox", 180, |m| async move {
        real_client_in_its_sandbox(&m).await
    });
    failed += scenario("chosen_app_only_leaves_through_tor", 480, |m| async move {
        chosen_app_only_leaves_through_tor(&m).await
    });
    println!("\ntest result: {} passed; {failed} failed", 2 - failed);
    std::process::exit(failed);
}

/// Number of failures: 0 or 1. The network is given back in every case, after `limit` seconds at the latest.
fn scenario<F: Future<Output = ()>>(
    name: &str,
    limit: u64,
    body: impl FnOnce(Arc<Machine>) -> F,
) -> i32 {
    println!("\n##### {name}");
    let run = || {
        let machine = Arc::new(Machine::new());
        let _restored = Restore(machine.clone());
        let _watchdog = watchdog(machine.clone(), Duration::from_secs(limit));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            // Before the runtime, and with it the programs of the service, is gone.
            let _told = DiagnoseFailure(machine.clone());
            body(machine.clone()).await;
        });
    };
    let ok = catch_unwind(AssertUnwindSafe(run)).is_ok();
    println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
    i32::from(!ok)
}

fn step(what: &str) {
    println!("\n=== {what}");
}

// ----- Probes: what copies of this executable do -----

fn probe_udp(to: &str) {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    for _ in 0..3 {
        println!("udp {to}: {:?}", socket.send_to(&[1; 40], to));
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn probe_loop(to: &str, seconds: &str) {
    let to: SocketAddr = to.parse().unwrap();
    let end = Instant::now() + Duration::from_secs(seconds.parse().unwrap());
    while Instant::now() < end {
        let _ = TcpStream::connect_timeout(&to, Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// In the place of the Tor client, as `nobody` and in its profile: one line per attempt, `refused` when the sandbox
/// said no (EPERM: ordinary permissions answer EACCES).
fn probe_sandbox(state: &Path) {
    fn tell<T>(what: &str, result: std::io::Result<T>) {
        match result {
            Ok(_) => println!("{what}: done"),
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => println!("{what}: refused"),
            Err(e) => println!("{what}: other error, {e}"),
        }
    }
    let local: SocketAddr = ([127, 0, 0, 1], 1).into();
    let outside: SocketAddr = (SENTINEL.parse::<IpAddr>().unwrap(), 80).into();
    let wait = Duration::from_secs(3);
    tell("write state", std::fs::write(state.join("probe"), "x"));
    tell(
        "write tmp",
        std::fs::write("/private/tmp/pb-tor-probe", "x"),
    );
    let readable = state.parent().unwrap().join("readable");
    tell("read outside", std::fs::read(readable));
    tell("udp", UdpSocket::bind("0.0.0.0:0"));
    tell("local tcp", TcpStream::connect_timeout(&local, wait));
    let resolver = "/private/var/run/mDNSResponder";
    tell("dns", std::os::unix::net::UnixStream::connect(resolver));
    tell("tcp", TcpStream::connect_timeout(&outside, wait));
    // Not `Command`: macOS's `posix_spawnp` turns the refusal into ENOENT. Last: a success never returns.
    let program = c"/usr/bin/true";
    let args = [program.as_ptr(), std::ptr::null()];
    // SAFETY: a NUL-terminated path and a NULL-terminated array of such strings, both alive.
    unsafe { libc::execv(program.as_ptr(), args.as_ptr()) };
    tell::<()>("run", Err(std::io::Error::last_os_error()));
}

// ----- The machine: folders, diagnosis, and giving the network back -----

/// Runs a small tool. Also used while unwinding: never panics.
fn tool(program: &str, args: &[&str]) -> String {
    match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => {
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
        }
        Err(e) => format!("{program}: {e}\n"),
    }
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

struct Machine {
    /// Root-owned, 0755: `nobody` must reach the applications and the Tor client.
    dir: tempfile::TempDir,
    paths: Paths,
    /// Network service whose DNS servers were changed, with the previous ones.
    dns: Mutex<Option<(String, Vec<String>)>>,
    /// `pfctl -E` reference taken by the test itself.
    pf_token: Mutex<Option<String>>,
    journal: Mutex<Vec<Asked>>,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("pb tor ")
            .tempdir_in("/private/var/db")
            .unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let paths = Paths::with_root(dir.path());
        Self {
            dir,
            paths,
            dns: Mutex::default(),
            pf_token: Mutex::default(),
            journal: Mutex::default(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Copy of an executable that everyone may run.
    fn install(&self, from: &Path, to: &str) -> PathBuf {
        let to = self.path(to);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, &to).unwrap_or_else(|e| panic!("{}: {e}", from.display()));
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).unwrap();
        to
    }

    fn diagnose(&self) {
        println!("\n##### state of the machine at the failure");
        let show = |title: &str, text: &str| println!("--- {title}\n{}", text.trim_end());
        for anchor in [ANCHOR, TEST_ANCHOR] {
            show(
                &format!("rules of {anchor}"),
                &tool(PFCTL, &["-a", anchor, "-sr"]),
            );
        }
        show("main rules", &tool(PFCTL, &["-sr"]));
        show("pf", &tail(&tool(PFCTL, &["-si"]), 60));
        show("ifconfig", &tool("/sbin/ifconfig", &["-a"]));
        let routes = tool("/usr/sbin/netstat", &["-rn", "-f", "inet"]);
        show("routes", &tail(&routes, 50));
        show("DNS", &tail(&tool("/usr/sbin/scutil", &["--dns"]), 60));
        let processes = tool("/bin/ps", &["-axo", "pid,user,command"]);
        let ours = self.dir.path().to_string_lossy();
        let ours: Vec<&str> = processes
            .lines()
            .filter(|l| l.contains(&*ours) || l.contains("tcpdump"))
            .collect();
        show("processes", &ours.join("\n"));
        let engine = self.paths.vpn_dir().join("tor");
        for log in [
            engine.join("sing-box.log"),
            engine.join("tor-client.log"),
            self.path("client.log"),
            self.path("probe.log"),
            self.path("loop.log"),
            self.path("tcpdump.log"),
        ] {
            if let Ok(bytes) = std::fs::read(&log) {
                let text = String::from_utf8_lossy(&bytes);
                show(&log.to_string_lossy(), &tail(&text, 40));
            }
        }
        let journal = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        let last = &journal[journal.len().saturating_sub(40)..];
        println!("--- asked to the fake Tor client\n{last:#?}");
        let sandbox = [
            "show",
            "--last",
            "3m",
            "--style",
            "compact",
            "--predicate",
            "sender == \"Sandbox\" AND eventMessage CONTAINS \"deny\"",
        ];
        let denied: Vec<String> = tool("/usr/bin/log", &sandbox)
            .lines()
            .filter(|l| l.contains("parabellum") || l.contains("probe"))
            .map(str::to_string)
            .collect();
        show("refused by the sandbox", &tail(&denied.join("\n"), 40));
    }

    fn restore(&self) {
        // Whatever still runs from our own folder: sing-box, the clients, the probes. First: the rules hold them.
        let ours = format!("{}/", self.dir.path().display());
        tool("/usr/bin/pkill", &["-9", "-f", &ours]);
        for anchor in [ANCHOR, TEST_ANCHOR] {
            tool(PFCTL, &["-a", anchor, "-F", "rules"]);
        }
        let token = self.pf_token.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(token) = &*token {
            tool(PFCTL, &["-X", token]);
        }
        self.restore_dns();
    }

    fn restore_dns(&self) {
        let previous = self.dns.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((service, servers)) = previous {
            let mut args = vec!["-setdnsservers", service.as_str()];
            match servers.is_empty() {
                true => args.push("empty"),
                false => args.extend(servers.iter().map(String::as_str)),
            }
            println!("DNS servers put back {}", tool(NETWORKSETUP, &args));
            flush_dns();
        }
    }
}

struct DiagnoseFailure(Arc<Machine>);

impl Drop for DiagnoseFailure {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.diagnose();
        }
    }
}

struct Restore(Arc<Machine>);

impl Drop for Restore {
    fn drop(&mut self) {
        self.0.restore();
    }
}

/// Gives the network back and ends the process after `limit`, unless the returned value is dropped before.
fn watchdog(machine: Arc<Machine>, limit: Duration) -> mpsc::Sender<()> {
    let (alive, ended) = mpsc::channel();
    std::thread::spawn(move || {
        if ended.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
            println!("\nstill running after {limit:?}: stopped");
            machine.diagnose();
            machine.restore();
            std::process::exit(1);
        }
    });
    alive
}

fn flush_dns() {
    tool("/usr/bin/dscacheutil", &["-flushcache"]);
    tool("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
}

async fn run(program: &str, args: &[&str]) -> CmdOutput {
    let out = RealSystem::new()
        .run(program, args, Duration::from_secs(30))
        .await
        .unwrap();
    println!("$ {program} {}", args.join(" "));
    println!("  {:?} {}", out.status, out.combined().trim_end());
    out
}

async fn run_as_nobody(program: &str, args: &[&str]) -> CmdOutput {
    let sudo = ["-n", "-u", "nobody", program];
    run("/usr/bin/sudo", &[&sudo, args].concat()).await
}

/// HTTP code and address used: `000` when nothing answered.
async fn fetch(curl: &Path, url: &str) -> (String, String) {
    let format = "%{http_code} %{remote_ip}";
    let args = ["-q", "-sS", "-m", "8", "-o", "/dev/null", "-w", format, url];
    let out = run_as_nobody(&curl.to_string_lossy(), &args).await;
    let (code, ip) = out.stdout.split_once(' ').unwrap_or_else(|| {
        panic!("curl did not run: {out:?}");
    });
    (code.to_string(), ip.trim().to_string())
}

async fn rules() -> String {
    run(PFCTL, &["-a", ANCHOR, "-s", "rules"]).await.stdout
}

// ----- Fake Tor client -----

#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    Name(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone)]
struct Asked {
    at: Instant,
    user: String,
    host: Host,
    port: u16,
}

impl Asked {
    fn by_app(&self) -> bool {
        self.user.starts_with("app-")
    }
}

/// SOCKS server in this process, whose connections sing-box must let out directly.
struct FakeTor {
    machine: Arc<Machine>,
    exe: PathBuf,
    /// Address of [`CHOSEN_HOST`].
    site: IpAddr,
    up: AtomicBool,
    task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl FakeTor {
    fn status_path(&self) -> PathBuf {
        self.machine.path("fake-status.json")
    }

    fn stop(&self) {
        self.up.store(false, Ordering::SeqCst);
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    fn start(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

struct FakeClient(JoinHandle<()>);

impl Drop for FakeClient {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[async_trait]
impl ProcessHandle for FakeClient {
    fn pid(&self) -> Option<u32> {
        None
    }

    async fn exited(&self) -> Option<String> {
        self.0.is_finished().then(|| "stopped".into())
    }

    async fn terminate(&self, _: Duration) {
        self.0.abort();
    }
}

#[async_trait]
impl ClientLauncher for FakeTor {
    fn executable(&self) -> &Path {
        &self.exe
    }

    fn status_file(&self) -> PathBuf {
        self.status_path()
    }

    async fn launch(
        &self,
        _: &dyn System,
        socket: TcpListener,
        port: u16,
        _: &Path,
    ) -> Result<Box<dyn ProcessHandle>, String> {
        if !self.up.load(Ordering::SeqCst) {
            return Err("kept down by the test".into());
        }
        println!("fake Tor client on port {port}");
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::TcpListener::from_std(socket).map_err(|e| e.to_string())?;
        let task = tokio::spawn(serve(
            listener,
            self.machine.clone(),
            self.site,
            self.status_path(),
        ));
        *self.task.lock().unwrap() = Some(task.abort_handle());
        Ok(Box::new(FakeClient(task)))
    }
}

async fn serve(
    listener: tokio::net::TcpListener,
    machine: Arc<Machine>,
    site: IpAddr,
    status: PathBuf,
) {
    // Dropped with this task, and their connections with them.
    let mut connections = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                let text = format!(
                    r#"{{"v":1,"pid":{},"updated":{},"percent":100,"ready":true,"blocked":null}}"#,
                    std::process::id(),
                    pb_core::now_ts()
                );
                let new = status.with_extension("new");
                std::fs::write(&new, text).unwrap();
                std::fs::rename(&new, &status).unwrap();
            }
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let machine = machine.clone();
                    connections.spawn(async move {
                        let _ = relay(stream, &machine, site).await;
                    });
                }
            }
        }
    }
}

async fn read_vec(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![0; usize::from(stream.read_u8().await?)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

/// One SOCKS5 connection (RFC 1928 and 1929).
async fn relay(
    mut client: tokio::net::TcpStream,
    machine: &Machine,
    site: IpAddr,
) -> std::io::Result<()> {
    client.read_u8().await?;
    if !read_vec(&mut client).await?.contains(&2) {
        println!("SOCKS connection without a user name: refused");
        return client.write_all(&[5, 0xff]).await;
    }
    client.write_all(&[5, 2]).await?;
    client.read_u8().await?;
    let user = String::from_utf8_lossy(&read_vec(&mut client).await?).into_owned();
    read_vec(&mut client).await?;
    client.write_all(&[1, 0]).await?;

    let mut head = [0; 4];
    client.read_exact(&mut head).await?;
    let host = match head[3] {
        1 => Host::Ip(IpAddr::from(client.read_u32().await?.to_be_bytes())),
        4 => Host::Ip(IpAddr::from(client.read_u128().await?.to_be_bytes())),
        _ => Host::Name(String::from_utf8_lossy(&read_vec(&mut client).await?).into_owned()),
    };
    let port = client.read_u16().await?;
    let to = match &host {
        Host::Name(name) => (name == CHOSEN_HOST).then_some(site),
        Host::Ip(ip) => {
            let known = [SENTINEL, MOVED_SENTINEL].contains(&ip.to_string().as_str());
            (!known).then_some(*ip)
        }
    };
    println!("SOCKS {user} -> {host:?} port {port}");
    let at = Instant::now();
    machine.journal.lock().unwrap().push(Asked {
        at,
        user,
        host,
        port,
    });
    let answer = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    // Refused rather than resolved: this process must not ask the system for a name.
    let Some(to) = to.filter(|_| head[1] == 1) else {
        return client.write_all(&answer(2)).await;
    };
    let connecting = tokio::net::TcpStream::connect((to, port));
    match timeout(Duration::from_secs(8), connecting).await {
        Ok(Ok(mut remote)) => {
            client.write_all(&answer(0)).await?;
            tokio::io::copy_bidirectional(&mut client, &mut remote).await?;
            Ok(())
        }
        _ => client.write_all(&answer(5)).await,
    }
}

// ----- What goes out of the network card -----

struct Capture {
    log: PathBuf,
    _tcpdump: Box<dyn ProcessHandle>,
}

impl Capture {
    async fn start(machine: &Machine, interface: &str) -> Self {
        let log = machine.path("tcpdump.log");
        let filter = format!("host {SENTINEL} or host {MOVED_SENTINEL} or port 53");
        let args = ["-i", interface, "-n", "-l", &filter].map(String::from);
        let tcpdump = RealSystem::new()
            .spawn(Path::new("/usr/sbin/tcpdump"), &args, &log)
            .await
            .unwrap();
        let capture = Self {
            log,
            _tcpdump: tcpdump,
        };
        let end = Instant::now() + Duration::from_secs(15);
        while !capture.lines().iter().any(|l| l.contains("listening on")) {
            assert!(Instant::now() < end, "tcpdump did not start");
            sleep(Duration::from_millis(200)).await;
        }
        capture
    }

    fn lines(&self) -> Vec<String> {
        let bytes = std::fs::read(&self.log).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        text.lines().map(str::to_string).collect()
    }

    /// Packets from line `from` on that carry `what`, once tcpdump has had the time to write them.
    async fn since(&self, from: usize, what: &str) -> Vec<String> {
        sleep(Duration::from_secs(2)).await;
        let lines = self.lines();
        lines
            .into_iter()
            .skip(from)
            .filter(|l| l.contains(what))
            .collect()
    }

    async fn assert_no_leak(&self, from: usize, when: &str) {
        // Address followed by the port, name in a DNS question.
        // IPv6 is not covered: the runners have none.
        for what in [
            &format!(" {SENTINEL}."),
            CHOSEN_HOST,
            OTHER_HOST,
            LOCAL_HOST,
        ] {
            let leaks = self.since(from, what).await;
            assert!(leaks.is_empty(), "leak, {when}: {leaks:#?}");
        }
        println!("no leak, {when}");
    }
}

// ----- Tor mode -----

#[derive(Default)]
struct Hooks(Mutex<Vec<String>>);

impl TorHooks for Hooks {
    fn status_changed(&self, status: &TorStatus) {
        let (state, message) = (&status.state, &status.message);
        println!("status: {state:?} {}% {message:?}", status.percent);
    }

    fn alert(&self, alert: NetAlert) {
        println!("alert {}: {}", alert.key, alert.message);
        self.0.lock().unwrap().push(alert.key);
    }
}

struct Service {
    tor: Arc<TorApps>,
    shutdown: watch::Sender<bool>,
    running: JoinHandle<()>,
}

impl Service {
    fn start(machine: &Machine, launcher: Arc<FakeTor>, hooks: Arc<Hooks>) -> Self {
        let sys = Arc::new(RealSystem::new());
        let tor = TorApps::with_system(&machine.paths, launcher, hooks, sys);
        let (shutdown, stopped) = watch::channel(false);
        let running = tokio::spawn(tor.clone().run(stopped));
        Self {
            tor,
            shutdown,
            running,
        }
    }

    async fn stop(self) {
        self.shutdown.send(true).unwrap();
        timeout(Duration::from_secs(30), self.running)
            .await
            .expect("the service does not stop")
            .unwrap();
    }

    async fn wait_connected(&self) {
        let end = Instant::now() + Duration::from_secs(60);
        while self.tor.status().state != TorState::Connected {
            let status = self.tor.status();
            assert!(Instant::now() < end, "not connected: {status:?}");
            sleep(Duration::from_millis(300)).await;
        }
    }
}

/// `curl` and `probe`, as `nobody`.
struct App {
    bundle: PathBuf,
}

impl App {
    fn new(machine: &Machine, name: &str, id: &str) -> Self {
        let folder = format!("apps/{name}/Contents/MacOS");
        // Not signed again: an arm64e program signed by anyone but Apple does not start.
        machine.install(Path::new("/usr/bin/curl"), &format!("{folder}/curl"));
        machine.install(&this_program(), &format!("{folder}/probe"));
        let bundle = machine.path(&format!("apps/{name}"));
        let info = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>CFBundleIdentifier</key><string>{id}</string>\
             <key>CFBundleExecutable</key><string>curl</string></dict></plist>\n"
        );
        std::fs::write(bundle.join("Contents/Info.plist"), info).unwrap();
        Self { bundle }
    }

    fn program(&self, name: &str) -> PathBuf {
        self.bundle.join("Contents/MacOS").join(name)
    }

    async fn get(&self, url: &str) -> (String, String) {
        fetch(&self.program("curl"), url).await
    }

    async fn assert_blocked(&self, url: &str) {
        let (code, _) = self.get(url).await;
        assert_eq!(code, "000", "{} reached {url}", self.bundle.display());
    }

    async fn wait_ok(&self, url: &str, seconds: u64) -> String {
        let start = Instant::now();
        loop {
            let (code, ip) = self.get(url).await;
            if code == "200" {
                println!("{url} reached after {:?}", start.elapsed());
                return ip;
            }
            assert!(
                start.elapsed() < Duration::from_secs(seconds),
                "{} cannot reach {url}: HTTP {code}",
                self.bundle.display()
            );
            sleep(Duration::from_secs(1)).await;
        }
    }

    async fn send_udp(&self) {
        let to = format!("{SENTINEL}:4433");
        let program = self.program("probe");
        let sent = run_as_nobody(&program.to_string_lossy(), &["probe-udp", &to]).await;
        assert!(sent.stdout.contains("udp "), "the probe did not run");
    }

    /// Connects to `ip` several times per second until stopped.
    async fn keep_connecting(&self, machine: &Machine, ip: &str) -> Box<dyn ProcessHandle> {
        let sys = RealSystem::new();
        let account: SshAccount = sys.nobody_account().unwrap();
        let args = ["probe-loop", &format!("{ip}:80"), "300"].map(String::from);
        let log = machine.path("loop.log");
        let program = self.program("probe");
        sys.spawn_as(&program, &args, &log, &account).await.unwrap()
    }
}

async fn stop_loop(process: Box<dyn ProcessHandle>) {
    let early = process.exited().await;
    assert_eq!(early, None, "the probe stopped by itself");
    process.terminate(Duration::from_secs(1)).await;
}

/// The path the kernel reports.
fn this_program() -> PathBuf {
    std::env::current_exe().unwrap().canonicalize().unwrap()
}

fn given(variable: &str) -> PathBuf {
    let path = std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is not set"));
    PathBuf::from(path)
}

/// Interface of the default route and its network service.
async fn network() -> (String, String) {
    let route = run("/sbin/route", &["-n", "get", "default"]).await.stdout;
    let interface = route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: "))
        .expect("no default route")
        .to_string();
    let order = run(NETWORKSETUP, &["-listnetworkserviceorder"])
        .await
        .stdout;
    let mut service = "";
    for line in order.lines() {
        // `(1) Ethernet`, then `(Hardware Port: Ethernet, Device: en0)`.
        if line.ends_with(&format!("Device: {interface})")) {
            return (interface, service.to_string());
        }
        service = line.split_once(") ").map_or("", |(_, name)| name);
    }
    panic!("no network service for {interface}");
}

/// Stands in for dnscrypt-proxy: the system asks 127.0.0.1, which forwards to sing-box.
async fn serve_dns(machine: &Machine, service: String) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:53")
        .await
        .expect("port 53 is taken");
    let socket = Arc::new(socket);
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let Ok((size, from)) = socket.recv_from(&mut buffer).await else {
                continue;
            };
            let (question, socket) = (buffer[..size].to_vec(), socket.clone());
            tokio::spawn(async move {
                let asked = timeout(Duration::from_secs(5), ask_engine(&question)).await;
                let answer = match asked {
                    Ok(Ok(answer)) => answer,
                    _ if question.len() < 12 => return,
                    _ => {
                        // SERVFAIL: the system would otherwise stop asking for a while.
                        let mut failure = question;
                        failure[2] |= 0x80;
                        failure[3] = 0x82;
                        failure
                    }
                };
                let _ = socket.send_to(&answer, from).await;
            });
        }
    });
    let current = run(NETWORKSETUP, &["-getdnsservers", &service]).await;
    let servers = current.stdout.lines().map(str::trim);
    let servers = servers
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect();
    *machine.dns.lock().unwrap() = Some((service.clone(), servers));
    let set = ["-setdnsservers", &service, "127.0.0.1"];
    assert!(run(NETWORKSETUP, &set).await.success());
    flush_dns();
}

async fn ask_engine(question: &[u8]) -> std::io::Result<Vec<u8>> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(("127.0.0.1", DNS_PORT)).await?;
    socket.send(question).await?;
    let mut answer = vec![0; 4096];
    let size = socket.recv(&mut answer).await?;
    answer.truncate(size);
    Ok(answer)
}

async fn dig(name: &str) -> String {
    let args = ["+time=5", "+tries=2", name, "A", "@8.8.8.8"];
    run_as_nobody("/usr/bin/dig", &args).await.stdout
}

async fn chosen_app_only_leaves_through_tor(machine: &Arc<Machine>) {
    step("before the mode");
    let before = rules().await;
    assert_eq!(before.trim(), "", "the Tor mode is already on");
    let singbox = machine.install(&given("PB_TOR_SINGBOX"), "components/sing-box/sing-box");
    let singbox_away = singbox.with_extension("away");
    let guard_record = machine.paths.vpn_dir().join("tor-guard.json");
    let chosen = App::new(machine, CHOSEN, "org.example.chosen");
    let other = App::new(machine, "Other.app", "org.example.other");
    let chosen_url = format!("https://{CHOSEN_HOST}/");
    let other_url = format!("https://{OTHER_HOST}/");
    let sentinel_url = format!("http://{SENTINEL}/");
    let site = RealSystem::new().resolve(CHOSEN_HOST).await.unwrap();
    let site = *site.iter().find(|ip| ip.is_ipv4()).expect("no IPv4");
    let (interface, service) = network().await;

    // What must never be seen later is seen now: the checks below can fail.
    let capture = Capture::start(machine, &interface).await;
    for app in [&chosen, &other] {
        let (code, _) = app.get(&sentinel_url).await;
        assert_ne!(code, "000", "no direct Internet access before the test");
    }
    chosen.send_udp().await;
    let seen = capture.since(0, &format!(" {SENTINEL}.")).await;
    let udp = seen.iter().any(|l| l.contains(".4433: UDP"));
    assert!(udp && seen.iter().any(|l| l.contains("Flags")), "{seen:#?}");

    step("on");
    serve_dns(machine, service).await;
    let launcher = Arc::new(FakeTor {
        machine: machine.clone(),
        exe: this_program(),
        site,
        up: AtomicBool::new(true),
        task: Mutex::default(),
    });
    let hooks = Arc::new(Hooks::default());
    let on = Service::start(machine, launcher.clone(), hooks.clone());
    let mark = capture.lines().len();
    let apps = [chosen.bundle.to_string_lossy().into_owned()];
    let status = on.tor.enable(&apps).await.unwrap();
    println!("{status:?}");
    on.wait_connected().await;
    let loaded = rules().await;
    assert!(loaded.contains("pass quick on utun"), "{loaded}");
    let file = machine.paths.vpn_dir().join("tor-guard.pf");
    let checked = run(PFCTL, &["-a", ANCHOR, "-nf", &file.to_string_lossy()]).await;
    assert!(checked.success());

    step("the chosen application goes through Tor, by name");
    let asked = |test: &dyn Fn(&Asked) -> bool| {
        let journal = machine.journal.lock().unwrap();
        journal.iter().filter(|a| test(a)).count()
    };
    let name = |a: &Asked, name: &str| a.host == Host::Name(name.into());
    let ip = |a: &Asked, ip: &str| a.host == Host::Ip(ip.parse().unwrap());
    let address = chosen.wait_ok(&chosen_url, 20).await;
    assert!(address.starts_with("198.19."), "real address: {address}");
    let through = |a: &Asked| {
        a.user.starts_with("app-0-") && a.user.len() > 20 && a.port == 443 && name(a, CHOSEN_HOST)
    };
    assert!(asked(&through) > 0, "not seen by the Tor client");

    step("the other one connects directly");
    let address = other.wait_ok(&other_url, 20).await;
    assert!(address.starts_with("198.19."), "real address: {address}");

    step("chosen application: address without a name, UDP");
    chosen.assert_blocked(&sentinel_url).await;
    assert!(asked(&|a| a.by_app() && ip(a, SENTINEL)) > 0);
    chosen.send_udp().await;

    step("names, even with a DNS server written in a program");
    let answer = dig(CHOSEN_HOST).await;
    assert!(answer.contains("\t198.19."), "{answer}");
    let answer = dig(LOCAL_HOST).await;
    assert!(answer.contains("status: NXDOMAIN"), "{answer}");
    capture.assert_no_leak(mark, "mode on").await;

    step("Tor client stopped");
    launcher.stop();
    chosen.assert_blocked(&chosen_url).await;
    chosen.assert_blocked(&sentinel_url).await;
    other.wait_ok(&other_url, 10).await;
    capture.assert_no_leak(mark, "Tor client stopped").await;
    launcher.start();
    chosen.wait_ok(&chosen_url, 60).await;

    step("sing-box killed");
    let connecting = chosen.keep_connecting(machine, SENTINEL).await;
    sleep(Duration::from_secs(1)).await;
    let record = std::fs::read(machine.paths.vpn_dir().join("tor/sing-box.pid")).unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let pid = i32::try_from(record["pid"].as_i64().unwrap()).unwrap();
    // Without its executable the service cannot start it again: time to look.
    std::fs::rename(&singbox, &singbox_away).unwrap();
    RealSystem::new().signal(pid, libc::SIGKILL);
    for _ in 0..3 {
        tokio::join!(
            chosen.assert_blocked(&sentinel_url),
            other.assert_blocked(&sentinel_url),
            chosen.assert_blocked(&chosen_url),
            other.assert_blocked(&other_url),
            chosen.send_udp(),
            other.send_udp(),
        );
        sleep(Duration::from_secs(1)).await;
    }
    capture.assert_no_leak(mark, "sing-box killed").await;
    std::fs::rename(&singbox_away, &singbox).unwrap();
    other.wait_ok(&other_url, 90).await;
    chosen.wait_ok(&chosen_url, 30).await;
    stop_loop(connecting).await;
    capture.assert_no_leak(mark, "sing-box started again").await;

    step("application moved while it runs");
    let connecting = chosen.keep_connecting(machine, MOVED_SENTINEL).await;
    // Long enough for the service to have seen it at its place.
    sleep(Duration::from_secs(12)).await;
    let direct = format!(" {MOVED_SENTINEL}.");
    let leaks = capture.since(mark, &direct).await;
    assert!(leaks.is_empty(), "before the move: {leaks:#?}");
    assert!(asked(&|a| a.by_app() && ip(a, MOVED_SENTINEL)) > 0);
    let elsewhere = machine.path("apps/Déplacée.app");
    let from = capture.lines().len();
    let moved = Instant::now();
    std::fs::rename(&chosen.bundle, &elsewhere).unwrap();
    sleep(Duration::from_secs(10)).await;
    let covered = capture.lines().len();
    let again =
        |a: &Asked| a.by_app() && ip(a, MOVED_SENTINEL) && a.at > moved + Duration::from_secs(10);
    while asked(&again) == 0 {
        let waited = moved.elapsed();
        assert!(waited < Duration::from_secs(40), "not through Tor again");
        sleep(Duration::from_millis(500)).await;
    }
    println!("through Tor {:?} after the move", moved.elapsed());
    let leaks = capture.since(covered, &direct).await;
    assert!(leaks.is_empty(), "10 s after the move: {leaks:#?}");
    let direct = capture.since(from, &direct).await.len();
    println!("{direct} direct packets before it was noticed");
    let alerts = hooks.0.lock().unwrap().clone();
    let told = alerts.iter().any(|key| key.starts_with("tor-moved:"));
    assert!(told, "{alerts:?}");
    stop_loop(connecting).await;
    std::fs::rename(&elsewhere, &chosen.bundle).unwrap();
    chosen.wait_ok(&chosen_url, 30).await;

    step("service stopped: the rules stay");
    let connecting = chosen.keep_connecting(machine, SENTINEL).await;
    on.stop().await;
    let closed = async |when: &str| {
        let rules = rules().await;
        assert!(rules.contains("block return out quick all"), "{rules}");
        assert!(!rules.contains("utun"), "{rules}");
        tokio::join!(
            chosen.assert_blocked(&sentinel_url),
            other.assert_blocked(&sentinel_url),
            chosen.send_udp(),
            other.send_udp(),
        );
        capture.assert_no_leak(mark, when).await;
    };
    closed("service stopped").await;
    stop_loop(connecting).await;

    step("next start: closed first, then as before");
    // Like a restart of the Mac, which forgets the rules.
    run(PFCTL, &["-a", ANCHOR, "-F", "rules"]).await;
    pb_vpn::recover_tor_guard(&machine.paths, true).await;
    closed("next start").await;
    let connecting = chosen.keep_connecting(machine, SENTINEL).await;
    let on = Service::start(machine, launcher, hooks);
    on.tor.enable(&apps).await.unwrap();
    on.wait_connected().await;
    chosen.wait_ok(&chosen_url, 60).await;
    other.wait_ok(&other_url, 30).await;
    stop_loop(connecting).await;
    capture.assert_no_leak(mark, "on again").await;

    let journal = machine.journal.lock().unwrap().clone();
    for a in &journal {
        assert!(!name(a, OTHER_HOST), "through Tor: {a:?}");
        let expected = name(a, CHOSEN_HOST) || ip(a, SENTINEL) || ip(a, MOVED_SENTINEL);
        assert!(!a.by_app() || expected, "unexpected: {a:?}");
    }

    step("off");
    machine.restore_dns();
    let mark = capture.lines().len();
    on.tor.disable().await.unwrap();
    let left = rules().await;
    assert_eq!(left.trim(), "", "rules left");
    assert!(!guard_record.exists(), "record left");
    let interfaces = tool("/sbin/ifconfig", &["-a"]);
    assert!(!interfaces.contains("inet 198.18.0.1 "), "{interfaces}");
    for (app, url) in [(&chosen, &chosen_url), (&other, &other_url)] {
        let address = app.wait_ok(url, 30).await;
        assert!(!address.starts_with("198.19."), "fake address: {address}");
    }
    let (code, _) = chosen.get(&sentinel_url).await;
    assert_ne!(code, "000", "still blocked");
    let direct = capture.since(mark, &format!(" {SENTINEL}.")).await;
    assert!(!direct.is_empty(), "the capture no longer sees anything");
    let before = journal.iter().filter(|a| a.by_app()).count();
    assert_eq!(asked(&Asked::by_app), before, "still through Tor");
    on.stop().await;
}

// ----- The real Tor client -----

/// Nothing goes out for `nobody`, as on a Mac that is offline.
async fn cut_nobody_off(machine: &Machine) {
    let main = run(PFCTL, &["-s", "rules"]).await.stdout;
    if !main.contains("com.apple") {
        assert!(run(PFCTL, &["-f", "/etc/pf.conf"]).await.success());
    }
    let file = machine.path("test.pf");
    let rules = "pass quick on lo0 all\nblock return out quick proto { tcp udp } all user nobody\n";
    std::fs::write(&file, rules).unwrap();
    let load = ["-a", TEST_ANCHOR, "-f", &file.to_string_lossy()];
    assert!(run(PFCTL, &load).await.success());
    let enabled = run(PFCTL, &["-E"]).await.combined();
    let token = enabled.lines().find_map(|l| l.strip_prefix("Token : "));
    *machine.pf_token.lock().unwrap() = token.map(|t| t.trim().to_string());
    let url = format!("http://{SENTINEL}/");
    let (code, _) = fetch(Path::new("/usr/bin/curl"), &url).await;
    assert_eq!(code, "000", "nobody still reaches the Internet");
}

/// Reply code to a CONNECT.
async fn socks_connect(port: u16, host: &str) -> std::io::Result<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    stream.write_all(&[5, 1, 2]).await?;
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).await?;
    assert_eq!(answer, [5, 2]);
    stream.write_all(b"\x01\x05app-0\x01x").await?;
    stream.read_exact(&mut answer).await?;
    assert_eq!(answer, [1, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    request.extend(host.as_bytes());
    request.extend(443_u16.to_be_bytes());
    stream.write_all(&request).await?;
    stream.read_exact(&mut answer).await?;
    Ok(answer[1])
}

async fn real_client_in_its_sandbox(machine: &Arc<Machine>) {
    cut_nobody_off(machine).await;
    let sys = RealSystem::new();

    step("what the profile refuses");
    let log = machine.path("probe.log");
    let probe = machine.install(&this_program(), "bin/probe");
    let folder = machine.path("probe-files");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("readable"), "x").unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let client = SandboxedClient::new(&probe, &folder);
    let process = client.launch(&sys, socket, port, &log).await.unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while process.exited().await.is_none() {
        assert!(Instant::now() < end, "the probe does not end");
        sleep(Duration::from_millis(200)).await;
    }
    let said = std::fs::read_to_string(&log).unwrap();
    println!("{said}");
    let has = |line: &str| said.lines().any(|l| l == line);
    assert!(has("write state: done"), "{said}");
    for refused in [
        "write tmp",
        "read outside",
        "run",
        "udp",
        "local tcp",
        "dns",
    ] {
        assert!(has(&format!("{refused}: refused")), "{refused}: {said}");
    }
    // Left to pf, which cuts it here.
    assert!(said.contains("tcp: other error"), "{said}");

    step("the real client, offline");
    let log = machine.path("client.log");
    let engine = machine.install(&given("PB_TOR_CLIENT"), "bin/parabellum");
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let client = SandboxedClient::new(&engine, &machine.paths.tor_dir());
    let process = client.launch(&sys, socket, port, &log).await.unwrap();
    let pid = process.pid();
    assert!(pid.is_some());
    let file = client.status_file();
    let status = || read_status(&file, pid, pb_core::now_ts());
    let end = Instant::now() + Duration::from_secs(40);
    while status().is_none() {
        let exited = process.exited().await;
        assert_eq!(exited, None, "the client stopped");
        assert!(Instant::now() < end, "no status from the client");
        sleep(Duration::from_millis(300)).await;
    }
    let first = std::fs::read_to_string(&file).unwrap();
    let asking = socks_connect(port, CHOSEN_HOST);
    let reply = timeout(Duration::from_secs(20), asking).await;
    let reply = reply.expect("no answer to SOCKS").unwrap();
    assert_eq!(reply, 3, "network unreachable expected");
    sleep(Duration::from_secs(8)).await;
    assert_eq!(process.exited().await, None, "the client stopped");
    let last = std::fs::read_to_string(&file).unwrap();
    println!("{first}\n{last}");
    assert_ne!(first, last, "the status is no longer written");
    let now = status().expect("status refused");
    assert!(!now.ready, "ready without a network: {now:?}");
    process.terminate(Duration::from_secs(5)).await;
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    println!("--- log of the client\n{}", tail(&said, 20));
}
