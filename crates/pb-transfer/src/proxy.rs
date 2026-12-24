//! The SOCKS proxy of the Tor mode for chosen apps (design: `docs/TOR-MODE.md`).
//!
//! SOCKS5, `CONNECT` only. The user name is mandatory and picks the circuits: two names never share one. Tor is
//! the only way out ([`Outlet`]); when it fails, the connection fails. No destination and no user name is logged
//! or published.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arti_client::status::{BlockageKind, BootstrapStatus};
use arti_client::{DangerouslyIntoTorAddr, ErrorKind, HasKind, IntoTorAddr, IsolationToken};
use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::{interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::http::{BoxIo, Io};
use crate::tor::{Role, Session, TorConfig, HOST_TIMEOUT, ONION_TIMEOUT};
use crate::Result;

const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Above this, a new connection is closed at once.
const MAX_CONNECTIONS: usize = 512;
/// Names whose circuits are remembered. The next ones get new circuits for each connection.
const MAX_USERS: usize = 64;
const MAX_USER_NAME: usize = 64;
/// Longest name in the DNS.
const MAX_HOST_NAME: usize = 253;
const STATUS_INTERVAL: Duration = Duration::from_secs(5);

const SOCKS: u8 = 5;
/// Version of the user name negotiation (RFC 1929).
const AUTH: u8 = 1;
const USER_AND_PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xFF;
const CONNECT: u8 = 1;

/// Reply codes of RFC 1928.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Reply {
    Success = 0,
    Failure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    Refused = 5,
    TimedOut = 6,
    UnknownCommand = 7,
    UnknownAddressType = 8,
}

/// What the program that started the proxy may know about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub v: u32,
    pub pid: u32,
    /// Seconds since 1970.
    pub updated: u64,
    pub percent: u8,
    /// Connections are attempted; otherwise they fail at once.
    pub ready: bool,
    /// Why Tor makes no progress, in French.
    pub blocked: Option<String>,
}

impl ProxyStatus {
    fn new(tor: &BootstrapStatus) -> Self {
        let ready = tor.ready_for_traffic();
        Self {
            v: 1,
            pid: std::process::id(),
            updated: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            percent: match ready {
                true => 100,
                false => ((tor.as_frac() * 100.0) as u8).min(99),
            },
            ready,
            blocked: tor
                .blocked()
                .map(|blockage| explain(&blockage.kind()).to_owned()),
        }
    }

    fn same_state(&self, other: &Self) -> bool {
        (self.percent, self.ready, &self.blocked) == (other.percent, other.ready, &other.blocked)
    }
}

fn explain(kind: &BlockageKind) -> &'static str {
    match kind {
        BlockageKind::Offline => "pas de connexion à Internet",
        BlockageKind::Filtering => "Tor semble bloqué sur ce réseau",
        BlockageKind::ClockSkewed => "la date ou l'heure du Mac semble fausse",
        BlockageKind::CantBootstrap => "l'annuaire du réseau Tor n'a pas pu être téléchargé",
        _ => "le réseau Tor est injoignable",
    }
}

/// Serves `listener` until `stop`. Tor is joined in the background, however long it takes. `publish` gets the
/// state at each change and every 5 seconds.
pub async fn run(
    config: &TorConfig,
    listener: TcpListener,
    publish: impl Fn(&ProxyStatus),
    stop: &CancellationToken,
) -> Result<()> {
    let session = Arc::new(Session::create(config, Role::Apps).await?);
    let mut connections = JoinSet::new();
    let join_and_report = async { tokio::join!(session.join(), report(&session, publish)) };
    tokio::select! {
        () = stop.cancelled() => {}
        () = serve(&listener, &session, &mut connections) => {}
        _ = join_and_report => {}
    }
    drop(listener);
    connections.shutdown().await;
    if let Some(session) = Arc::into_inner(session) {
        session.stop().await;
    }
    Ok(())
}

async fn report(session: &Session, publish: impl Fn(&ProxyStatus)) {
    let mut events = session.status_events();
    let mut tick = interval(STATUS_INTERVAL);
    let mut last: Option<ProxyStatus> = None;
    loop {
        // The tick also catches what no event tells: a directory of the network that expires.
        let due = tokio::select! {
            _ = tick.tick() => true,
            Some(_) = events.next() => false,
        };
        let status = ProxyStatus::new(&session.status());
        if due || !last.as_ref().is_some_and(|last| last.same_state(&status)) {
            publish(&status);
            last = Some(status);
        }
    }
}

/// Where a connection goes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    Name(String),
    Ip(IpAddr),
}

/// The only way out. The tests replace Tor here.
trait Outlet: Send + Sync + 'static {
    fn ready(&self) -> bool;
    fn connect<'a>(
        &'a self,
        host: &'a Host,
        port: u16,
        isolation: IsolationToken,
    ) -> BoxFuture<'a, std::result::Result<BoxIo, Reply>>;
}

impl Outlet for Session {
    fn ready(&self) -> bool {
        self.status().ready_for_traffic()
    }

    fn connect<'a>(
        &'a self,
        host: &'a Host,
        port: u16,
        isolation: IsolationToken,
    ) -> BoxFuture<'a, std::result::Result<BoxIo, Reply>> {
        async move {
            let to = match host {
                Host::Name(name) => (name.as_str(), port).into_tor_addr(),
                Host::Ip(ip) => (*ip, port).into_tor_addr_dangerously(),
            };
            let to = to.map_err(|_| Reply::Failure)?;
            self.open_isolated(to, isolation).await.map_err(|error| {
                tracing::debug!(kind = ?error.kind(), "connection through Tor failed");
                reply_for(error.kind())
            })
        }
        .boxed()
    }
}

fn reply_for(kind: ErrorKind) -> Reply {
    match kind {
        ErrorKind::RemoteConnectionRefused => Reply::Refused,
        ErrorKind::RemoteHostNotFound
        | ErrorKind::RemoteHostResolutionFailed
        | ErrorKind::OnionServiceNotFound
        | ErrorKind::OnionServiceNotRunning
        | ErrorKind::OnionServiceConnectionFailed => Reply::HostUnreachable,
        ErrorKind::ExitPolicyRejected
        | ErrorKind::NoExit
        | ErrorKind::InvalidStreamTarget
        | ErrorKind::ForbiddenStreamTarget
        | ErrorKind::OnionServiceAddressInvalid => Reply::NotAllowed,
        ErrorKind::TorAccessFailed
        | ErrorKind::BootstrapRequired
        | ErrorKind::DirectoryExpired
        | ErrorKind::RemoteNetworkFailed => Reply::NetworkUnreachable,
        ErrorKind::ExitTimeout | ErrorKind::TorNetworkTimeout | ErrorKind::RemoteNetworkTimeout => {
            Reply::TimedOut
        }
        _ => Reply::Failure,
    }
}

/// The circuits of each user name.
#[derive(Default)]
struct Users(Mutex<HashMap<Vec<u8>, IsolationToken>>);

impl Users {
    fn isolation(&self, name: Vec<u8>) -> IsolationToken {
        let mut users = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(token) = users.get(&name) {
            return *token;
        }
        let token = IsolationToken::new();
        if users.len() < MAX_USERS {
            users.insert(name, token);
        }
        token
    }
}

/// Never returns.
async fn serve<O: Outlet>(listener: &TcpListener, outlet: &Arc<O>, connections: &mut JoinSet<()>) {
    let users = Arc::new(Users::default());
    loop {
        let accepted = tokio::select! {
            Some(_) = connections.join_next() => continue,
            accepted = listener.accept() => accepted,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(kind = ?error.kind(), "connection not accepted");
                // No descriptor left, most likely.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if connections.len() >= MAX_CONNECTIONS {
            continue;
        }
        let _ = stream.set_nodelay(true);
        let (outlet, users) = (outlet.clone(), users.clone());
        connections.spawn(async move {
            // An error only says that one side left.
            let _ = handle(stream, &*outlet, &users).await;
        });
    }
}

async fn handle(mut client: impl Io, outlet: &impl Outlet, users: &Users) -> io::Result<()> {
    let Some(request) = timeout(NEGOTIATION_TIMEOUT, negotiate(&mut client)).await?? else {
        return client.shutdown().await;
    };
    let onion = matches!(&request.host, Host::Name(name) if is_onion(name));
    let limit = if onion { ONION_TIMEOUT } else { HOST_TIMEOUT };
    let connected = if outlet.ready() {
        let isolation = users.isolation(request.user);
        let connect = outlet.connect(&request.host, request.port, isolation);
        timeout(limit, connect)
            .await
            .unwrap_or(Err(Reply::TimedOut))
    } else {
        Err(Reply::NetworkUnreachable)
    };
    match connected {
        Ok(mut remote) => {
            reply(&mut client, Reply::Success).await?;
            copy_bidirectional(&mut client, &mut remote).await?;
            Ok(())
        }
        Err(code) => {
            reply(&mut client, code).await?;
            client.shutdown().await
        }
    }
}

fn is_onion(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|last| last.eq_ignore_ascii_case("onion"))
}

struct Request {
    user: Vec<u8>,
    host: Host,
    port: u16,
}

/// Reads the request and not one byte more: what follows belongs to the destination. `None`: refused, and the
/// client was told.
async fn negotiate(client: &mut impl Io) -> io::Result<Option<Request>> {
    if client.read_u8().await? != SOCKS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let methods = read_field(client).await?;
    if !methods.contains(&USER_AND_PASSWORD) {
        client.write_all(&[SOCKS, NO_METHOD]).await?;
        return Ok(None);
    }
    client.write_all(&[SOCKS, USER_AND_PASSWORD]).await?;

    if client.read_u8().await? != AUTH {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let user = read_field(client).await?;
    let _password = read_field(client).await?;
    if user.is_empty() || user.len() > MAX_USER_NAME {
        client.write_all(&[AUTH, 1]).await?;
        return Ok(None);
    }
    client.write_all(&[AUTH, 0]).await?;

    let mut head = [0; 4];
    client.read_exact(&mut head).await?;
    let [version, command, _, address_type] = head;
    if version != SOCKS {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let host = match address_type {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Some(Host::Ip(ip.into()))
        }
        3 => {
            let name = read_field(client).await?;
            String::from_utf8(name)
                .ok()
                .filter(|name| !name.is_empty() && name.len() <= MAX_HOST_NAME)
                .map(Host::Name)
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Some(Host::Ip(ip.into()))
        }
        _ => {
            reply(client, Reply::UnknownAddressType).await?;
            return Ok(None);
        }
    };
    let port = client.read_u16().await?;
    if command != CONNECT {
        reply(client, Reply::UnknownCommand).await?;
        return Ok(None);
    }
    let Some(host) = host else {
        reply(client, Reply::Failure).await?;
        return Ok(None);
    };
    Ok(Some(Request { user, host, port }))
}

/// One byte of length, then as many bytes.
async fn read_field(client: &mut impl Io) -> io::Result<Vec<u8>> {
    let mut field = vec![0; client.read_u8().await?.into()];
    client.read_exact(&mut field).await?;
    Ok(field)
}

async fn reply(client: &mut impl Io, code: Reply) -> io::Result<()> {
    // The address of the far end of the circuit is unknown: 0.0.0.0:0.
    client
        .write_all(&[SOCKS, code as u8, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::io::duplex;
    use tokio::net::TcpStream;
    use tokio::time::Instant;

    use super::*;

    /// Not Tor. Echoes what it gets, or fails.
    struct Fake {
        ready: bool,
        fails: Option<Reply>,
        hangs: bool,
        seen: Mutex<Vec<(Host, u16, IsolationToken)>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                ready: true,
                fails: None,
                hangs: false,
                seen: Mutex::default(),
            }
        }
    }

    impl Outlet for Fake {
        fn ready(&self) -> bool {
            self.ready
        }

        fn connect<'a>(
            &'a self,
            host: &'a Host,
            port: u16,
            isolation: IsolationToken,
        ) -> BoxFuture<'a, std::result::Result<BoxIo, Reply>> {
            async move {
                let attempt = (host.clone(), port, isolation);
                self.seen.lock().unwrap().push(attempt);
                if self.hangs {
                    std::future::pending::<()>().await;
                }
                if let Some(code) = self.fails {
                    return Err(code);
                }
                let (near, far) = duplex(1024);
                tokio::spawn(async move {
                    let (mut read, mut write) = tokio::io::split(far);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                    let _ = write.shutdown().await;
                });
                Ok(Box::new(near) as BoxIo)
            }
            .boxed()
        }
    }

    fn login(user: &[u8]) -> Vec<u8> {
        let mut bytes = vec![SOCKS, 1, USER_AND_PASSWORD, AUTH, user.len() as u8];
        bytes.extend(user);
        bytes.extend([1, b'x']);
        bytes
    }

    fn request(command: u8, host: &Host, port: u16) -> Vec<u8> {
        let mut bytes = vec![SOCKS, command, 0];
        match host {
            Host::Name(name) => {
                bytes.extend([3, name.len() as u8]);
                bytes.extend(name.as_bytes());
            }
            Host::Ip(IpAddr::V4(ip)) => {
                bytes.push(1);
                bytes.extend(ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                bytes.push(4);
                bytes.extend(ip.octets());
            }
        }
        bytes.extend(port.to_be_bytes());
        bytes
    }

    fn name(name: &str) -> Host {
        Host::Name(name.to_owned())
    }

    /// Sends `bytes`, closes that direction, and returns all that comes back.
    async fn exchange(outlet: &Fake, users: &Users, bytes: &[u8]) -> Vec<u8> {
        let (mut client, server) = duplex(4096);
        client.write_all(bytes).await.unwrap();
        client.shutdown().await.unwrap();
        let _ = handle(server, outlet, users).await;
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        answer
    }

    fn answer(code: Reply) -> Vec<u8> {
        let logged_in = [SOCKS, USER_AND_PASSWORD, AUTH, 0];
        [&logged_in[..], &[SOCKS, code as u8, 0, 1, 0, 0, 0, 0, 0, 0]].concat()
    }

    #[tokio::test]
    async fn socks_needs_a_user_and_never_connects_directly() {
        let destination = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        destination.set_nonblocking(true).unwrap();
        let target = destination.local_addr().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let outlet = Arc::new(Fake {
            fails: Some(Reply::NetworkUnreachable),
            ..Fake::new()
        });
        let server = tokio::spawn({
            let outlet = outlet.clone();
            async move { serve(&listener, &outlet, &mut JoinSet::new()).await }
        });
        let ask = |bytes: Vec<u8>| async move {
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client.write_all(&bytes).await.unwrap();
            let mut answer = Vec::new();
            let read = client.read_to_end(&mut answer);
            timeout(Duration::from_secs(5), read)
                .await
                .unwrap()
                .unwrap();
            answer
        };

        // "No authentication" is all this client offers.
        assert_eq!(ask(vec![SOCKS, 1, 0]).await, [SOCKS, NO_METHOD]);
        let nobody = ask(login(b"")).await;
        assert_eq!(nobody, [SOCKS, USER_AND_PASSWORD, AUTH, 1]);
        assert!(outlet.seen.lock().unwrap().is_empty());

        for host in [Host::Ip(target.ip()), name("localhost")] {
            let bytes = [login(b"app-1"), request(CONNECT, &host, target.port())].concat();
            assert_eq!(ask(bytes).await, answer(Reply::NetworkUnreachable));
        }
        assert_eq!(outlet.seen.lock().unwrap().len(), 2);

        // A connection would be waiting here, had there been one.
        let direct = destination.accept().map(|_| ()).unwrap_err();
        assert_eq!(direct.kind(), io::ErrorKind::WouldBlock);
        // The destination was reachable all along.
        let _direct = std::net::TcpStream::connect(target).unwrap();
        destination.set_nonblocking(false).unwrap();
        destination.accept().unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn carries_bytes_both_ways() {
        let hosts = [
            name("example.com"),
            name("abc.onion"),
            Host::Ip(Ipv4Addr::new(192, 0, 2, 1).into()),
            Host::Ip(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()),
        ];
        let outlet = Fake::new();
        let users = Users::default();
        for host in &hosts {
            // Sent together: the first bytes for the destination must not be lost in the negotiation.
            let mut bytes = [login(b"app-1"), request(CONNECT, host, 443)].concat();
            bytes.extend(b"bonjour");
            let mut expected = answer(Reply::Success);
            expected.extend(b"bonjour");
            assert_eq!(exchange(&outlet, &users, &bytes).await, expected);
        }
        let seen = outlet.seen.lock().unwrap();
        assert_eq!(seen.len(), hosts.len());
        for ((host, port, _), expected) in seen.iter().zip(&hosts) {
            assert_eq!((host, *port), (expected, 443));
        }
    }

    #[tokio::test]
    async fn refuses_what_it_does_not_do() {
        let outlet = Fake::new();
        let users = Users::default();
        let site = name("example.com");
        // No method at all.
        let none = exchange(&outlet, &users, &[SOCKS, 0]).await;
        assert_eq!(none, [SOCKS, NO_METHOD]);
        // SOCKS4, then a request to an HTTP proxy.
        for other in [&[4, 1, 0, 80][..], b"GET / HTTP/1.1\r\n\r\n"] {
            assert!(exchange(&outlet, &users, other).await.is_empty());
        }
        let long = exchange(&outlet, &users, &login(&[b'a'; MAX_USER_NAME + 1])).await;
        assert_eq!(long, [SOCKS, USER_AND_PASSWORD, AUTH, 1]);

        let mut unknown_type = request(CONNECT, &site, 443);
        unknown_type[3] = 9;
        let mut not_text = request(CONNECT, &site, 443);
        not_text[5] = 0xFF;
        let long = name(&"a".repeat(MAX_HOST_NAME + 1));
        for (bytes, code) in [
            // BIND and UDP ASSOCIATE.
            (request(2, &site, 443), Reply::UnknownCommand),
            (request(3, &site, 443), Reply::UnknownCommand),
            (unknown_type, Reply::UnknownAddressType),
            (not_text, Reply::Failure),
            (request(CONNECT, &long, 443), Reply::Failure),
            (request(CONNECT, &name(""), 443), Reply::Failure),
        ] {
            let bytes = [login(b"app-1"), bytes].concat();
            assert_eq!(exchange(&outlet, &users, &bytes).await, answer(code));
        }
        assert!(outlet.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn one_set_of_circuits_per_user() {
        let outlet = Fake::new();
        let users = Users::default();
        for user in [b"app-1", b"app-2", b"app-1"] {
            let host = name("example.com");
            let bytes = [login(user), request(CONNECT, &host, 443)].concat();
            exchange(&outlet, &users, &bytes).await;
        }
        let tokens: Vec<_> = outlet.seen.lock().unwrap().iter().map(|s| s.2).collect();
        assert_eq!(tokens[0], tokens[2]);
        assert_ne!(tokens[0], tokens[1]);

        // A full table neither grows nor mixes two names.
        for index in 0..2 * MAX_USERS {
            users.isolation(format!("other-{index}").into_bytes());
        }
        assert_eq!(users.0.lock().unwrap().len(), MAX_USERS);
        let late = users.isolation(b"late".to_vec());
        assert_ne!(late, users.isolation(b"late".to_vec()));
        assert_eq!(tokens[0], users.isolation(b"app-1".to_vec()));
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_waits_for_ever() {
        let users = Users::default();
        // A silent client, and one that stops halfway.
        for bytes in [vec![], login(b"app-1")] {
            let (mut client, server) = duplex(4096);
            client.write_all(&bytes).await.unwrap();
            let start = Instant::now();
            let error = handle(server, &Fake::new(), &users).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(start.elapsed().as_secs(), 10);
        }

        let hanging = Fake {
            hangs: true,
            ..Fake::new()
        };
        let not_ready = Fake {
            ready: false,
            ..Fake::new()
        };
        for (outlet, host, seconds, code) in [
            (&hanging, "example.com", 60, Reply::TimedOut),
            (&hanging, "abc.ONION", 120, Reply::TimedOut),
            (&not_ready, "example.com", 0, Reply::NetworkUnreachable),
        ] {
            let bytes = [login(b"app-1"), request(CONNECT, &name(host), 443)].concat();
            let start = Instant::now();
            assert_eq!(exchange(outlet, &users, &bytes).await, answer(code));
            assert_eq!(start.elapsed().as_secs(), seconds);
        }
        assert!(not_ready.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn connections_are_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let mut connections = JoinSet::new();
        for _ in 0..MAX_CONNECTIONS {
            connections.spawn(std::future::pending());
        }
        let outlet = Arc::new(Fake::new());
        let server = tokio::spawn(async move { serve(&listener, &outlet, &mut connections).await });
        let mut refused = TcpStream::connect(proxy).await.unwrap();
        let mut byte = [0; 1];
        let read = timeout(Duration::from_secs(5), refused.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
        server.abort();
    }

    #[test]
    fn status_format() {
        let status = ProxyStatus {
            v: 1,
            pid: 42,
            updated: 1_800_000_000,
            percent: 15,
            ready: false,
            blocked: None,
        };
        let text =
            r#"{"v":1,"pid":42,"updated":1800000000,"percent":15,"ready":false,"blocked":null}"#;
        assert_eq!(serde_json::to_string(&status).unwrap(), text);

        let start = ProxyStatus::new(&BootstrapStatus::default());
        assert!(!start.ready && start.percent < 100);
    }
}
