//! The Tor client (Arti) behind [`crate::serve()`], [`crate::fetch()`] and [`crate::proxy`].
//!
//! Its configuration is written here and nowhere else: no file, no environment variable. Someone able to change
//! it could point the app at a Tor network of their own and see both ends of a transfer.
//!
//! Logs: this crate logs neither addresses, URLs nor keys, and Arti hides most of an onion address. Other
//! libraries do not: rustls writes the name of the https server at the `debug` level. A program that uses this
//! crate must not turn `debug` on for everything.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::status::{BootstrapEvents, BootstrapStatus};
use arti_client::{
    ErrorKind, HasKind, IsolationToken, StreamPrefs, TorAddr, TorClient, TorClientConfig,
};
use futures::future::BoxFuture;
use futures::{stream, FutureExt, Stream, StreamExt};
use safelog::DisplayRedacted;
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::TlsConnector;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_guardmgr::VanguardMode;
use tor_hsservice::config::{OnionServiceConfigBuilder, TokenBucketConfig};
use tor_hsservice::{HsNickname, RunningOnionService, StreamRequest};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::fetch::Connect;
use crate::http::BoxIo;
use crate::{Result, Source, TransferError};

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
/// Finding the service, building the circuits and meeting halfway.
pub(crate) const ONION_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const HOST_TIMEOUT: Duration = Duration::from_secs(60);
const TLS_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const ONION_PORT: u16 = 80;
/// Above this, Arti drops what its slowest streams hold. Its own default follows the memory of the Mac.
const MAX_MEMORY: usize = 512 * 1024 * 1024;

// Whoever has the link can open circuits to our service at will: these bound what that costs us.
/// Circuits handled at once. More than the connections served, so that idle ones do not block the others.
const MAX_CIRCUITS: usize = 32;
/// Longest wait for a circuit to be built towards a visitor.
const CIRCUIT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long, in all, a circuit may stay without an open connection.
const CIRCUIT_IDLE: Duration = Duration::from_secs(30);
/// A circuit that opens more connections than this at once is closed by Arti.
const MAX_STREAMS_PER_CIRCUIT: u32 = 16;
/// Visits let through by each introduction point, per second and at once.
const VISITS: (u32, u32) = (5, 25);

/// What this process uses Tor for: one side of a transfer, or the traffic of the chosen apps. Each keeps its own
/// state: Tor must reuse the same few entry relays ("guards") over time, but nothing else should tie what a user
/// sends to what they receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Send,
    Receive,
    Apps,
}

pub struct TorConfig {
    state_root: PathBuf,
    #[cfg(feature = "test-network")]
    private_network: Option<TorClientConfig>,
}

impl TorConfig {
    /// The public Tor network. `state_root` is a private folder of the user, kept from one transfer to the next.
    pub fn public(state_root: &Path) -> Self {
        Self {
            state_root: state_root.to_owned(),
            #[cfg(feature = "test-network")]
            private_network: None,
        }
    }

    /// **Tests only**: another Tor network. `client` must use `<state_root>/<role>/state` and
    /// `<state_root>/<role>/cache`, where the role is `send`, `receive` or `apps`.
    #[cfg(feature = "test-network")]
    pub fn private_network_for_tests(state_root: &Path, client: TorClientConfig) -> Self {
        Self {
            state_root: state_root.to_owned(),
            private_network: Some(client),
        }
    }

    fn role_dir(&self, role: Role) -> PathBuf {
        self.state_root.join(match role {
            Role::Send => "send",
            Role::Receive => "receive",
            Role::Apps => "apps",
        })
    }

    fn client_config(&self, role: Role) -> Result<TorClientConfig> {
        #[cfg(feature = "test-network")]
        if let Some(config) = &self.private_network {
            return Ok(config.clone());
        }
        let dir = self.role_dir(role);
        let mut builder =
            TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache"));
        let storage = builder.storage();
        storage
            .keystore()
            .primary()
            .kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
        // Arti would otherwise let a variable switch off its checks on the folders' permissions.
        storage.permissions().ignore_environment();
        builder.system().memory().max(MAX_MEMORY);
        if role == Role::Send {
            // A service can be made to open circuits at will by whoever knows its address: full vanguards make
            // it much harder to find its guard that way.
            builder
                .vanguards()
                .mode(ExplicitOrAuto::Explicit(VanguardMode::Full));
        }
        builder.build().map_err(|_| TransferError::TorState)
    }
}

/// The folder of a role, held by one process at a time.
struct RoleDir {
    path: PathBuf,
    /// Released by `drop`.
    lock: File,
}

impl RoleDir {
    fn acquire(path: PathBuf) -> Result<Self> {
        let state_error = |_: io::Error| TransferError::TorState;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .map_err(state_error)?;
        fs::set_permissions(&path, Permissions::from_mode(0o700)).map_err(state_error)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path.join("lock"))
            .map_err(state_error)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(TransferError::Busy),
            Err(TryLockError::Error(error)) => return Err(state_error(error)),
        }
        // `forget_tor_state` may have deleted the folder between our `open` and our lock.
        let same = |at_path: fs::Metadata| {
            let held = lock.metadata()?;
            Ok((held.dev(), held.ino()) == (at_path.dev(), at_path.ino()))
        };
        if !matches!(fs::metadata(path.join("lock")).and_then(same), Ok(true)) {
            return Err(TransferError::Busy);
        }
        let dir = Self { path, lock };
        // A crash can leave the state of an old service behind.
        dir.remove_services().map_err(state_error)?;
        Ok(dir)
    }

    /// What Arti keeps about our onion services: introduction points and replay logs, no key (memory only).
    fn remove_services(&self) -> io::Result<()> {
        remove_if_there(&self.path.join("state").join("hss"))
    }
}

fn remove_if_there(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

impl Drop for RoleDir {
    fn drop(&mut self) {
        if let Err(error) = self.remove_services() {
            tracing::warn!(kind = ?error.kind(), "onion service state not removed, next start will");
        }
        // Closing is not enough: a program being started by another thread may hold a copy of the descriptor for
        // an instant, and the lock with it.
        let _ = self.lock.unlock();
    }
}

/// Deletes everything Tor keeps between transfers: entry relays, directory of the network, dates. Refused
/// (`busy`) during a transfer. The next one starts slower, with new entry relays, so this is not for every day.
/// The files are deleted, not overwritten. What [`crate::proxy`] keeps is left alone.
pub fn forget_tor_state(state_root: &Path) -> Result<()> {
    let config = TorConfig::public(state_root);
    let mut held = Vec::new();
    for role in [Role::Send, Role::Receive] {
        let path = config.role_dir(role);
        if path.exists() {
            held.push(RoleDir::acquire(path)?);
        }
    }
    let state_error = |_: io::Error| TransferError::TorState;
    // Moved away first: a transfer that starts meanwhile gets a new folder, not one being emptied.
    for role in [Role::Send, Role::Receive] {
        let path = config.role_dir(role);
        let deleted = path.with_extension("deleted");
        // An interrupted call may have left it.
        remove_if_there(&deleted).map_err(state_error)?;
        if let Some(dir) = held.iter_mut().find(|dir| dir.path == path) {
            fs::rename(&path, &deleted).map_err(state_error)?;
            dir.path = deleted;
            remove_if_there(&dir.path).map_err(state_error)?;
        }
    }
    Ok(())
}

/// Removes what a sender that crashed left behind, unless a transfer is using it.
fn clean_after_crash(config: &TorConfig) {
    let send = config.role_dir(Role::Send);
    if send.join("state").join("hss").exists() {
        // Taking the folder cleans it.
        let _ = RoleDir::acquire(send);
    }
}

/// Joins the network, however long it takes.
async fn join(client: &TorClient<PreferredRuntime>) {
    while let Err(error) = client.bootstrap().await {
        tracing::info!(kind = ?error.kind(), "Tor bootstrap failed, trying again");
        sleep(Duration::from_secs(5)).await;
    }
}

async fn bootstrap(
    client: &TorClient<PreferredRuntime>,
    progress: &mut impl FnMut(u8),
) -> Result<()> {
    let mut events = client.bootstrap_events();
    let bootstrap = join(client);
    let deadline = sleep(BOOTSTRAP_TIMEOUT);
    tokio::pin!(bootstrap, deadline);
    let mut last = 0;
    progress(0);
    loop {
        tokio::select! {
            () = &mut bootstrap => break,
            () = &mut deadline => return Err(TransferError::TorUnreachable),
            Some(status) = events.next() => {
                let percent = (status.as_frac() * 100.0) as u8;
                if percent > last && percent < 100 {
                    last = percent;
                    progress(percent);
                }
            }
        }
    }
    progress(100);
    Ok(())
}

/// A running Tor client.
pub(crate) struct Session {
    // Dropped in this order: the client stops before its folder is cleaned and unlocked.
    client: Arc<TorClient<PreferredRuntime>>,
    tls: TlsConnector,
    dir: RoleDir,
}

impl Session {
    /// Joins the network, telling `progress` a percentage.
    pub(crate) async fn start(
        config: &TorConfig,
        role: Role,
        mut progress: impl FnMut(u8),
    ) -> Result<Self> {
        let session = Self::create(config, role).await?;
        bootstrap(&session.client, &mut progress).await?;
        Ok(session)
    }

    /// A client that has not joined the network yet: see [`Session::join`].
    pub(crate) async fn create(config: &TorConfig, role: Role) -> Result<Self> {
        // Arti's TLS needs a process-wide provider; an error means that one is already there.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = RoleDir::acquire(config.role_dir(role))?;
        if role == Role::Receive {
            clean_after_crash(config);
        }
        let client = TorClient::builder()
            .config(config.client_config(role)?)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| {
                tracing::warn!(kind = ?error.kind(), "Tor client not created");
                match error.kind() {
                    ErrorKind::LocalResourceAlreadyInUse => TransferError::Busy,
                    _ => TransferError::TorState,
                }
            })?;

        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        // Each connection uses a circuit of its own: a resumed session would tie them together.
        tls.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            client,
            tls: TlsConnector::from(Arc::new(tls)),
            dir,
        })
    }

    pub(crate) async fn join(&self) {
        join(&self.client).await;
    }

    pub(crate) fn status(&self) -> BootstrapStatus {
        self.client.bootstrap_status()
    }

    pub(crate) fn status_events(&self) -> BootstrapEvents {
        self.client.bootstrap_events()
    }

    /// A connection that shares its circuits only with those of the same token. Arti refuses local addresses.
    pub(crate) async fn open_isolated(
        &self,
        to: TorAddr,
        isolation: IsolationToken,
    ) -> arti_client::Result<BoxIo> {
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(isolation);
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        let stream = self.client.connect_with_prefs(to, &prefs).await?;
        Ok(Box::new(stream))
    }

    async fn open(&self, host: &str, port: u16, onion: bool) -> arti_client::Result<BoxIo> {
        let mut prefs = StreamPrefs::new();
        prefs.new_isolation_group();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(onion));
        let stream = self.client.connect_with_prefs((host, port), &prefs).await?;
        Ok(Box::new(stream))
    }

    /// Starts an onion service with a new address. The returned streams are the connections to its port 80.
    pub(crate) fn launch_service(
        &self,
    ) -> Result<(
        OnionService,
        impl Stream<Item = Visit<BoxIo>> + Send + use<>,
    )> {
        let failed = |_| TransferError::ServiceUnreachable;
        // Random: it names files, and Arti logs it.
        let nickname: HsNickname = format!("t{}", uuid::Uuid::new_v4().simple())
            .parse()
            .map_err(|_| TransferError::ServiceUnreachable)?;
        let config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
            .max_concurrent_streams_per_circuit(MAX_STREAMS_PER_CIRCUIT)
            .rate_limit_at_intro(Some(TokenBucketConfig::new(VISITS.0, VISITS.1)))
            .build()
            .map_err(failed)?;
        let (service, requests) = self
            .client
            .launch_onion_service(config)
            .map_err(|error| {
                tracing::warn!(kind = ?error.kind(), "onion service not started");
                TransferError::ServiceUnreachable
            })?
            .ok_or(TransferError::ServiceUnreachable)?;
        let address = service
            .onion_address()
            .ok_or(TransferError::ServiceUnreachable)?
            .display_unredacted()
            .to_string();
        let circuits = requests.map(|request| async move { request.accept().await.ok() }.boxed());
        let streams = visits(circuits).filter_map(|(request, circuit)| {
            let visit = accept(request).map(|open| Visit {
                open,
                _circuit: circuit,
            });
            std::future::ready(visit)
        });
        Ok((OnionService { service, address }, streams))
    }

    /// Stops the client and removes what the service left. [`RoleDir`] does it too if this never runs; here the
    /// background tasks also get time to end, so that none writes after the removal.
    pub(crate) async fn stop(self) {
        let Self {
            client,
            tls: _,
            dir,
        } = self;
        drop(client);
        for _ in 0..10 {
            sleep(Duration::from_millis(50)).await;
            if dir.remove_services().is_ok() && !dir.path.join("state").join("hss").exists() {
                break;
            }
        }
    }
}

/// A connection to our service.
pub(crate) struct Visit<S> {
    pub(crate) open: BoxFuture<'static, io::Result<S>>,
    /// Kept as long as the connection is: tells [`visits`] that the circuit is in use.
    pub(crate) _circuit: Arc<()>,
}

/// The connection requests of all circuits. Each comes with a token to keep as long as the connection is open.
///
/// `tor_hsservice::handle_rend_requests` does this without any limit. Here [`MAX_CIRCUITS`] are handled at once
/// and the next ones wait, so a circuit has to leave its place: when it takes too long to build, or once it has
/// spent [`CIRCUIT_IDLE`] without a connection. That time never starts again, or a request now and then would
/// hold the place for ever. A circuit in use is left alone: dropping its requests would cut its connections.
fn visits<R: Stream + Send + 'static>(
    circuits: impl Stream<Item = BoxFuture<'static, Option<R>>> + Send,
) -> impl Stream<Item = (R::Item, Arc<()>)> + Send
where
    R::Item: Send,
{
    circuits.flat_map_unordered(MAX_CIRCUITS, |circuit| {
        stream::once(timeout(CIRCUIT_TIMEOUT, circuit))
            .filter_map(|built| std::future::ready(built.ok().flatten()))
            .flat_map(|requests| {
                let state = (Box::pin(requests), Arc::new(()), CIRCUIT_IDLE);
                stream::unfold(state, |(mut requests, token, mut idle_left)| async move {
                    loop {
                        let in_use = Arc::strong_count(&token) > 1;
                        // Looks again now and then: nothing tells when the last connection closes.
                        let mut wait = Duration::from_secs(5);
                        if !in_use {
                            wait = wait.min(idle_left);
                        }
                        let start = Instant::now();
                        let next = timeout(wait, requests.next()).await;
                        // Also when the last connection closed during the wait: short ones, again and again,
                        // would otherwise cost nothing.
                        if !in_use || Arc::strong_count(&token) == 1 {
                            idle_left = idle_left.saturating_sub(start.elapsed());
                            if idle_left.is_zero() {
                                return None;
                            }
                        }
                        if let Ok(request) = next {
                            let visit = (request?, token.clone());
                            return Some((visit, (requests, token, idle_left)));
                        }
                    }
                })
            })
            .boxed()
    })
}

/// Only the port we announce exists. Anything else closes the circuit, as other onion services do: a scan of the
/// ports costs one circuit each.
fn accept(request: StreamRequest) -> Option<BoxFuture<'static, io::Result<BoxIo>>> {
    match request.request() {
        IncomingStreamRequest::Begin(begin) if begin.port().get() == ONION_PORT => {}
        _ => {
            let _ = request.shutdown_circuit();
            return None;
        }
    }
    let accepted = async move {
        let stream = request
            .accept(Connected::new_empty())
            .await
            .map_err(io::Error::other)?;
        Ok(Box::new(stream) as BoxIo)
    };
    Some(accepted.boxed())
}

/// The service stops when this is dropped.
pub(crate) struct OnionService {
    service: Arc<RunningOnionService>,
    pub(crate) address: String,
}

impl OnionService {
    /// Waits until Arti believes the service is reachable, or `max`: on a small network it never does.
    pub(crate) async fn settle(&self, max: Duration) {
        let end = Instant::now() + max;
        while !self.service.status().state().is_fully_reachable() && Instant::now() < end {
            sleep(Duration::from_millis(250)).await;
        }
    }
}

impl Connect for Session {
    fn connect<'a>(&'a self, to: &'a Source) -> BoxFuture<'a, Result<BoxIo>> {
        async move {
            match to {
                Source::Onion(address) => {
                    match timeout(ONION_TIMEOUT, self.open(address, ONION_PORT, true)).await {
                        Ok(Ok(io)) => Ok(io),
                        Ok(Err(error)) => {
                            tracing::debug!(kind = ?error.kind(), "onion connection failed");
                            Err(TransferError::OnionUnreachable)
                        }
                        Err(_) => Err(TransferError::OnionUnreachable),
                    }
                }
                Source::Https(url) => {
                    let unreachable = TransferError::HostUnreachable;
                    let Some(host) = url.host_str() else {
                        return Err(unreachable);
                    };
                    let Ok(name) = rustls::pki_types::ServerName::try_from(host.to_owned()) else {
                        return Err(unreachable);
                    };
                    let io = match timeout(HOST_TIMEOUT, self.open(host, 443, false)).await {
                        Ok(Ok(io)) => io,
                        Ok(Err(error)) => {
                            tracing::debug!(kind = ?error.kind(), "connection to the host failed");
                            return Err(unreachable);
                        }
                        Err(_) => return Err(unreachable),
                    };
                    // A wrong certificate can be the doing of one exit relay: the next try uses another circuit.
                    match timeout(TLS_TIMEOUT, self.tls.connect(name, io)).await {
                        Ok(Ok(io)) => Ok(Box::new(io) as BoxIo),
                        _ => Err(unreachable),
                    }
                }
                Source::File => Err(TransferError::InvalidLink("ce lien n'a pas d'adresse")),
            }
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_transfer_per_role_and_old_services_are_removed() {
        let root = tempfile::tempdir().unwrap();
        let config = TorConfig::public(&root.path().join("tor"));
        let send = config.role_dir(Role::Send);
        fs::create_dir_all(send.join("state/hss/told")).unwrap();
        fs::write(send.join("state/hss/told/x"), "x").unwrap();
        fs::create_dir_all(send.join("state/state")).unwrap();
        fs::write(send.join("state/state/guards.json"), "{}").unwrap();

        let held = RoleDir::acquire(send.clone()).unwrap();
        assert!(!send.join("state/hss").exists());
        assert!(send.join("state/state/guards.json").exists());
        assert_eq!(
            fs::metadata(&send).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(matches!(
            RoleDir::acquire(send.clone()),
            Err(TransferError::Busy)
        ));
        let receive = RoleDir::acquire(config.role_dir(Role::Receive)).unwrap();
        fs::create_dir_all(send.join("state/hss/tnew")).unwrap();
        drop(held);
        assert!(!send.join("state/hss").exists());
        RoleDir::acquire(send).unwrap();
        drop(receive);
    }

    #[test]
    fn public_configuration() {
        let root = tempfile::tempdir().unwrap();
        let config = TorConfig::public(root.path());
        for role in [Role::Send, Role::Receive, Role::Apps] {
            let client = config.client_config(role).unwrap();
            assert_eq!(
                client.keystore().primary_kind(),
                Some(ArtiKeystoreKind::Ephemeral)
            );
            let vanguards: &tor_guardmgr::VanguardConfig = client.as_ref();
            assert_eq!(vanguards.mode() == VanguardMode::Full, role == Role::Send);
        }
    }

    /// Silent circuits, circuits that never get built and circuits that ask for something now and then all leave
    /// their place; one with an open connection keeps it.
    #[tokio::test(start_paused = true)]
    async fn circuits_are_bounded() {
        type Requests = stream::BoxStream<'static, u32>;
        fn circuit(requests: Requests) -> BoxFuture<'static, Option<Requests>> {
            std::future::ready(Some(requests)).boxed()
        }
        let every = |period, name| {
            stream::unfold((), move |()| async move {
                sleep(Duration::from_secs(period)).await;
                Some((name, ()))
            })
            .boxed()
        };
        let mut circuits = vec![
            // Opens a connection at once and another one much later.
            circuit(stream::iter([1]).chain(every(1000, 2)).boxed()),
            std::future::ready(None).boxed(),
        ];
        circuits.extend((0..10).map(|_| circuit(stream::pending().boxed())));
        circuits.extend((0..10).map(|_| std::future::pending().boxed()));
        circuits.extend((0..11).map(|_| circuit(every(7, 0))));
        // Waits behind the others.
        circuits.push(circuit(stream::iter([3]).boxed()));

        let start = Instant::now();
        let visits = visits(stream::iter(circuits).chain(stream::pending()));
        tokio::pin!(visits);
        let mut open = None;
        let mut last = None;
        while start.elapsed() < Duration::from_secs(2100) {
            let Ok(Some((name, token))) = timeout(Duration::from_secs(1500), visits.next()).await
            else {
                break;
            };
            match name {
                0 => assert!(start.elapsed() < Duration::from_secs(40)),
                1 => open = Some(token),
                2 => {
                    // Closing the connection frees the circuit, which then asks nothing more.
                    assert!(open.take().is_some());
                    assert!(last.is_some());
                }
                _ => {
                    last = Some(start.elapsed());
                }
            }
        }
        assert!(open.is_none());
        assert!(last.unwrap() < Duration::from_secs(61), "{last:?}");
        assert!(start.elapsed() < Duration::from_secs(2600));
    }

    #[tokio::test(start_paused = true)]
    async fn short_connections_do_not_hold_a_circuit() {
        let requests = stream::unfold((), |()| async {
            sleep(Duration::from_secs(4)).await;
            Some(((), ()))
        })
        .boxed();
        let circuit = std::future::ready(Some(requests)).boxed();
        let visits = visits(stream::iter([circuit]));
        tokio::pin!(visits);
        let all = async {
            while let Some(((), token)) = visits.next().await {
                tokio::spawn(async move {
                    sleep(Duration::from_secs(3)).await;
                    drop(token);
                });
            }
        };
        timeout(Duration::from_secs(60), all).await.unwrap();
    }

    #[test]
    fn traces_of_a_crash_and_forgetting() {
        let root = tempfile::tempdir().unwrap();
        let config = TorConfig::public(root.path());
        let (send, receive) = (config.role_dir(Role::Send), config.role_dir(Role::Receive));
        let apps_root = tempfile::tempdir().unwrap();
        let apps = TorConfig::public(apps_root.path()).role_dir(Role::Apps);
        fs::create_dir_all(apps.join("state/state")).unwrap();
        forget_tor_state(apps_root.path()).unwrap();
        assert!(apps.join("state/state").exists());
        // Nothing yet: nothing is created either.
        clean_after_crash(&config);
        forget_tor_state(root.path()).unwrap();
        assert!(!send.exists() && !receive.exists());
        // Left by an interrupted call.
        fs::create_dir_all(root.path().join("send.deleted/state")).unwrap();
        forget_tor_state(root.path()).unwrap();
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        let service = send.join("state/hss/told");
        fs::create_dir_all(&service).unwrap();
        clean_after_crash(&config);
        assert!(!service.exists());

        let sending = RoleDir::acquire(send.clone()).unwrap();
        fs::create_dir_all(&service).unwrap();
        fs::create_dir_all(receive.join("state/state")).unwrap();
        clean_after_crash(&config);
        assert!(service.exists(), "in use");
        assert!(matches!(
            forget_tor_state(root.path()),
            Err(TransferError::Busy)
        ));
        assert!(receive.join("state/state").exists());
        drop(sending);
        forget_tor_state(root.path()).unwrap();
        assert!(!send.exists() && !receive.exists());
    }
}
