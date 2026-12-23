//! The Tor client (Arti) behind [`crate::serve()`] and [`crate::fetch()`].
//!
//! Its configuration is written here and nowhere else: no file, no environment variable. Someone able to change
//! it could point the app at a Tor network of their own and see both ends of a transfer.
//!
//! Logs: Arti hides most of an onion address by itself; this crate logs neither addresses, URLs nor keys.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{ErrorKind, HasKind, StreamPrefs, TorClient, TorClientConfig};
use futures::future::BoxFuture;
use futures::{FutureExt, Stream, StreamExt};
use safelog::DisplayRedacted;
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::TlsConnector;
use tor_cell::relaycell::msg::Connected;
use tor_config::ExplicitOrAuto;
use tor_guardmgr::VanguardMode;
use tor_hsservice::{HsNickname, RunningOnionService, StreamRequest};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::fetch::Connect;
use crate::http::BoxIo;
use crate::{Result, Source, TransferError};

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
/// Finding the service, building the circuits and meeting halfway.
const ONION_TIMEOUT: Duration = Duration::from_secs(120);
const HOST_TIMEOUT: Duration = Duration::from_secs(60);
const TLS_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const ONION_PORT: u16 = 80;

/// Which side of a transfer this process plays. Each keeps its own state: Tor must reuse the same few entry
/// relays ("guards") over time, but nothing else should tie what a user sends to what they receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Send,
    Receive,
}

pub struct TorConfig {
    state_root: PathBuf,
    private_network: Option<TorClientConfig>,
}

impl TorConfig {
    /// The public Tor network. `state_root` is a private folder of the user, kept from one transfer to the next.
    pub fn public(state_root: &Path) -> Self {
        Self {
            state_root: state_root.to_owned(),
            private_network: None,
        }
    }

    /// **Tests only**: another Tor network. `client` must use `<state_root>/<role>/state` and
    /// `<state_root>/<role>/cache`, where the role is `send` or `receive`.
    #[doc(hidden)]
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
        })
    }

    fn client_config(&self, role: Role) -> Result<TorClientConfig> {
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

/// The folder of a role, held by one transfer at a time.
struct RoleDir {
    path: PathBuf,
    /// Released when closed.
    _lock: File,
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
        let dir = Self { path, _lock: lock };
        // A crash can leave the state of an old service behind.
        dir.remove_services().map_err(state_error)?;
        Ok(dir)
    }

    /// What Arti keeps about our onion services: introduction points and replay logs, no key (memory only).
    fn remove_services(&self) -> io::Result<()> {
        match fs::remove_dir_all(self.path.join("state").join("hss")) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

impl Drop for RoleDir {
    fn drop(&mut self) {
        if let Err(error) = self.remove_services() {
            tracing::warn!(kind = ?error.kind(), "onion service state not removed, next start will");
        }
    }
}

async fn bootstrap(
    client: &TorClient<PreferredRuntime>,
    progress: &mut impl FnMut(u8),
) -> Result<()> {
    let mut events = client.bootstrap_events();
    let bootstrap = async {
        while let Err(error) = client.bootstrap().await {
            tracing::info!(kind = ?error.kind(), "Tor bootstrap failed, trying again");
            sleep(Duration::from_secs(5)).await;
        }
    };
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
        // Arti's TLS needs a process-wide provider; an error means that one is already there.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = RoleDir::acquire(config.role_dir(role))?;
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

        bootstrap(&client, &mut progress).await?;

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
        impl Stream<Item = BoxFuture<'static, io::Result<BoxIo>>> + Send + use<>,
    )> {
        let failed = |_| TransferError::ServiceUnreachable;
        // Random: it names files, and Arti logs it.
        let nickname: HsNickname = format!("t{}", uuid::Uuid::new_v4().simple())
            .parse()
            .map_err(|_| TransferError::ServiceUnreachable)?;
        let config = OnionServiceConfigBuilder::default()
            .nickname(nickname)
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
        let streams = tor_hsservice::handle_rend_requests(requests)
            .filter_map(|request| std::future::ready(accept(request)));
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
        for role in [Role::Send, Role::Receive] {
            let client = config.client_config(role).unwrap();
            assert_eq!(
                client.keystore().primary_kind(),
                Some(ArtiKeystoreKind::Ephemeral)
            );
            let vanguards: &tor_guardmgr::VanguardConfig = client.as_ref();
            assert_eq!(vanguards.mode() == VanguardMode::Full, role == Role::Send);
        }
    }
}
