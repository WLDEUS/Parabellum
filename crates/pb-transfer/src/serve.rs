//! The sender's side of a direct transfer: a throwaway onion service that hands over one encrypted file.
//!
//! It answers `GET /` and `HEAD /`, so Tor Browser or `curl` can download the file too. `DELETE /` is the
//! receipt: Parabellum sends it once the file is decrypted and put away, and the service then stops.

use std::fs::File;
use std::future::Future;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use futures::stream::{FuturesUnordered, Stream, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{interval, sleep, timeout, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::fetch::Connect;
use crate::http::{self, Io, Method, Request, Throttle};
use crate::tor::{OnionService, Role, Session, Visit};
use crate::{Result, Source, TorConfig, TransferError};

const MAX_STREAMS: usize = 8;
/// When all the places are taken, a new connection takes the one of the slowest, once that one has had this long.
/// An honest but slow recipient that loses its place has received enough by then to resume further.
const PROTECTED: Duration = Duration::from_secs(60);
/// A connection that takes no byte for this long is dropped.
const IDLE: Duration = Duration::from_secs(120);
/// After a complete delivery, how long to wait for the receipt (or another download) before stopping.
const RECEIPT_WAIT: Duration = Duration::from_secs(600);
/// How long to wait for our own address to answer.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(180);
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ServeOptions {
    /// The service stops after this time, counted from [`ServeEvent::Ready`], even during a download.
    pub lifetime: Duration,
}

/// No `Debug`: the address must not end up in a log.
pub enum ServeEvent {
    /// Connection to the Tor network, in percent.
    TorProgress(u8),
    /// Tor is ready; the address is being announced and tested.
    Publishing,
    /// The address (`….onion`) answers: the link can be given.
    Ready {
        onion: String,
    },
    RecipientConnected,
    /// `sent` never goes back, even when the recipient resumes earlier.
    Progress {
        sent: u64,
        total: u64,
    },
    /// The recipient's connection ended early; they can resume.
    Interrupted,
    /// Everything was sent; waiting for the receipt.
    AllSent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `confirmed`: the recipient's Parabellum said the file is decrypted and put away. Otherwise it was only
    /// downloaded in full.
    Delivered {
        confirmed: bool,
    },
    Expired,
    Cancelled,
}

/// Serves `sealed` until it is delivered, `options.lifetime` is over or `cancel` is triggered. The address and
/// its key only ever exist in memory.
pub async fn serve(
    config: &TorConfig,
    sealed: File,
    options: ServeOptions,
    events: &(dyn Fn(ServeEvent) + Send + Sync),
    cancel: &CancellationToken,
) -> Result<Outcome> {
    let server = Server::new(sealed, events)?;
    let session = tokio::select! {
        biased;
        () = cancel.cancelled() => return Ok(Outcome::Cancelled),
        session = Session::start(config, Role::Send, |p| events(ServeEvent::TorProgress(p))) => session?,
    };
    events(ServeEvent::Publishing);
    let outcome = async {
        let (service, incoming) = session.launch_service()?;
        let ready = async {
            check_reachable(&session, &service, server.total).await?;
            events(ServeEvent::Ready {
                onion: service.address.clone(),
            });
            Ok(())
        };
        server.run(incoming, ready, options.lifetime, cancel).await
    }
    .await;
    session.stop().await;
    outcome
}

/// Asks our own address for the file's size, through Tor like a recipient would: a link is only shown once it
/// works.
async fn check_reachable(session: &Session, service: &OnionService, total: u64) -> Result<()> {
    let deadline = Instant::now() + PUBLISH_TIMEOUT;
    let address = Source::Onion(service.address.clone());
    // Asking too early only gets "unknown address" from the directories.
    service.settle(Duration::from_secs(10)).await;
    loop {
        let probe = async {
            let mut io = session.connect(&address).await?;
            let head = http::request_head("HEAD", &service.address, "/", 0);
            http::write_all(&mut io, head.as_bytes(), IDLE, |_| {}).await?;
            http::flush(&mut io, IDLE).await?;
            let (response, _) = http::read_response(&mut io).await?;
            Ok::<_, TransferError>(response.status == 200 && response.content_length == Some(total))
        };
        let end = deadline.min(Instant::now() + Duration::from_secs(45));
        if let Ok(Ok(true)) = timeout_at(end, probe).await {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(TransferError::ServiceUnreachable);
        }
        sleep(Duration::from_secs(2)).await;
    }
}

struct State {
    /// The file was sent without a gap up to here. A recipient can only resume from a byte it has received, so
    /// this follows every honest download.
    sent: u64,
    /// One answer reached the end of the file and its connection was closed normally.
    downloaded: bool,
    confirmed: bool,
    last_activity: Instant,
    throttle: Throttle,
}

/// The place of one connection.
struct Slot {
    id: u64,
    since: Instant,
    /// Bytes of the file it took.
    taken: Arc<AtomicU64>,
    stop: CancellationToken,
}

impl Slot {
    fn speed(&self) -> f64 {
        self.taken.load(Ordering::Relaxed) as f64 / self.since.elapsed().as_secs_f64()
    }
}

/// Makes sure there is a place for one more connection. Returns false when there is none.
fn make_room(slots: &mut Vec<Slot>) -> bool {
    if slots.len() < MAX_STREAMS {
        return true;
    }
    let slowest = slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| slot.since.elapsed() >= PROTECTED)
        .min_by(|(_, a), (_, b)| a.speed().total_cmp(&b.speed()))
        .map(|(index, _)| index);
    match slowest {
        Some(index) => {
            slots.swap_remove(index).stop.cancel();
            true
        }
        None => false,
    }
}

struct Server<'a> {
    file: File,
    total: u64,
    events: &'a (dyn Fn(ServeEvent) + Send + Sync),
    state: Mutex<State>,
}

impl<'a> Server<'a> {
    fn new(file: File, events: &'a (dyn Fn(ServeEvent) + Send + Sync)) -> Result<Self> {
        let total = file.metadata()?.len();
        Ok(Self {
            file,
            total,
            events,
            state: Mutex::new(State {
                sent: 0,
                downloaded: false,
                confirmed: false,
                last_activity: Instant::now(),
                throttle: Throttle::default(),
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers `incoming` connections. `lifetime` starts when `ready` completes.
    async fn run<S: Io>(
        &self,
        incoming: impl Stream<Item = Visit<S>>,
        ready: impl Future<Output = Result<()>>,
        lifetime: Duration,
        cancel: &CancellationToken,
    ) -> Result<Outcome> {
        let mut active = FuturesUnordered::new();
        let mut slots = Vec::new();
        let mut next_id = 0;
        let mut started: Option<(Instant, SystemTime)> = None;
        let mut tick = interval(Duration::from_secs(1));
        tokio::pin!(incoming, ready);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Ok(match self.state().confirmed {
                        true => Outcome::Delivered { confirmed: true },
                        false => Outcome::Cancelled,
                    });
                }
                Some((id, served)) = active.next() => {
                    slots.retain(|slot: &Slot| slot.id != id);
                    served?;
                    let mut state = self.state();
                    state.last_activity = Instant::now();
                    if state.confirmed {
                        return Ok(Outcome::Delivered { confirmed: true });
                    }
                }
                _ = tick.tick() => {
                    let Some((instant, clock)) = started else { continue };
                    // `Instant` stops while a Mac sleeps, the clock can be set back: the first one wins.
                    let elapsed = instant.elapsed().max(clock.elapsed().unwrap_or_default());
                    let state = self.state();
                    let quiet = active.is_empty() && state.last_activity.elapsed() >= RECEIPT_WAIT;
                    if state.downloaded && (quiet || elapsed >= lifetime) {
                        return Ok(Outcome::Delivered { confirmed: state.confirmed });
                    }
                    if elapsed >= lifetime {
                        return Ok(Outcome::Expired);
                    }
                }
                result = &mut ready, if started.is_none() => {
                    result?;
                    started = Some((Instant::now(), SystemTime::now()));
                }
                visit = incoming.next() => match visit {
                    Some(visit) if make_room(&mut slots) => {
                        next_id += 1;
                        let slot = Slot {
                            id: next_id,
                            since: Instant::now(),
                            taken: Arc::default(),
                            stop: CancellationToken::new(),
                        };
                        active.push(self.attend(slot.id, visit, slot.taken.clone(), slot.stop.clone()));
                        slots.push(slot);
                    }
                    // Dropped unanswered: the stream is closed and the recipient tries again later.
                    Some(_) => {}
                    None => return Err(TransferError::ServiceUnreachable),
                },
            }
        }
    }

    /// One connection, until its end or until its place is given to another. Returns `id`.
    async fn attend<S: Io>(
        &self,
        id: u64,
        visit: Visit<S>,
        taken: Arc<AtomicU64>,
        stop: CancellationToken,
    ) -> (u64, Result<()>) {
        let Visit { open, _circuit } = visit;
        let served = async {
            match open.await {
                Ok(io) => self.answer(io, &taken).await,
                Err(_) => Ok(()),
            }
        };
        let served = tokio::select! {
            biased;
            served = served => served,
            () = stop.cancelled() => {
                if taken.load(Ordering::Relaxed) > 0 && self.state().sent < self.total {
                    (self.events)(ServeEvent::Interrupted);
                }
                Ok(())
            }
        };
        (id, served)
    }

    /// One connection. Only a problem with our own file is an error: whatever the other side does wrong ends
    /// its connection and nothing else.
    async fn answer(&self, mut io: impl Io, taken: &AtomicU64) -> Result<()> {
        let request = match http::read_request(&mut io).await {
            Ok(request) => request,
            Err(TransferError::BadResponse(_)) => {
                let _ = respond(&mut io, "400 Bad Request", 0, "").await;
                close(&mut io).await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let answered = match (&request.method, request.target.as_str()) {
            (Method::Get, "/") => return self.send_file(io, &request, taken).await,
            (Method::Head, "/") => respond(&mut io, "200 OK", self.total, FILE_HEADERS).await,
            (Method::Delete, "/") => {
                let delivered = {
                    let mut state = self.state();
                    state.confirmed |= state.sent == self.total;
                    state.confirmed
                };
                let status = if delivered { "200 OK" } else { "409 Conflict" };
                respond(&mut io, status, 0, "").await
            }
            (_, "/") => respond(&mut io, "405 Method Not Allowed", 0, "Allow: GET, HEAD\r\n").await,
            _ => respond(&mut io, "404 Not Found", 0, "").await,
        };
        if answered.is_ok() {
            close(&mut io).await;
        }
        Ok(())
    }

    async fn send_file(&self, mut io: impl Io, request: &Request, taken: &AtomicU64) -> Result<()> {
        let total = self.total;
        let start = request.range_start.unwrap_or(0);
        if start > 0 && start >= total {
            let range = format!("Content-Range: bytes */{total}\r\n");
            if respond(&mut io, "416 Range Not Satisfiable", 0, &range)
                .await
                .is_ok()
            {
                close(&mut io).await;
            }
            return Ok(());
        }
        (self.events)(ServeEvent::RecipientConnected);
        let (status, range) = match request.range_start {
            None => ("200 OK", String::new()),
            Some(_) => (
                "206 Partial Content",
                format!(
                    "Content-Range: bytes {start}-{}/{total}\r\n",
                    total.saturating_sub(1)
                ),
            ),
        };
        let headers = format!("{range}{FILE_HEADERS}");
        let mut sent = respond(&mut io, status, total - start, &headers).await;

        let mut position = start;
        let mut chunk = vec![0; CHUNK];
        while sent.is_ok() && position < total {
            let len = (total - position).min(CHUNK as u64) as usize;
            // At an explicit offset: the connections share the file, not a cursor.
            self.file.read_exact_at(&mut chunk[..len], position)?;
            sent = http::write_all(&mut io, &chunk[..len], IDLE, |n| {
                self.advance(position, position + n as u64);
                position += n as u64;
                taken.fetch_add(n as u64, Ordering::Relaxed);
            })
            .await;
        }
        if sent.is_ok() {
            sent = http::flush(&mut io, IDLE).await;
        }
        if sent.is_err() {
            (self.events)(ServeEvent::Interrupted);
            return Ok(());
        }
        if self.state().sent == total {
            (self.events)(ServeEvent::AllSent);
        }
        let closed = close(&mut io).await;
        let mut state = self.state();
        state.downloaded |= closed && state.sent == total;
        Ok(())
    }

    fn advance(&self, from: u64, to: u64) {
        let total = self.total;
        let mut state = self.state();
        if from > state.sent || to <= state.sent {
            return;
        }
        state.sent = to;
        if state.throttle.ready() || to == total {
            drop(state);
            (self.events)(ServeEvent::Progress { sent: to, total });
        }
    }
}

const FILE_HEADERS: &str = "Content-Type: application/octet-stream\r\n\
    Content-Disposition: attachment; filename=\"transfert.age\"\r\n\
    Accept-Ranges: bytes\r\n";

async fn respond(io: &mut impl Io, status: &str, length: u64, headers: &str) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {length}\r\n{headers}Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n"
    );
    http::write_all(io, head.as_bytes(), IDLE, |_| {}).await?;
    http::flush(io, IDLE).await
}

/// Waits for the other side to close: dropping a Tor stream loses what is still on its way. A client that knows
/// the length closes by itself; the others get our own end first. Returns false if the connection broke instead.
async fn close(io: &mut impl Io) -> bool {
    let patience = Duration::from_secs(30);
    if let Ok(closed) = timeout(patience, closed_by_peer(io)).await {
        return closed;
    }
    if timeout(patience, io.shutdown()).await.is_err() {
        return false;
    }
    timeout(IDLE, closed_by_peer(io)).await.unwrap_or(false)
}

async fn closed_by_peer(io: &mut impl Io) -> bool {
    // One request per connection: more data than this is not a client of ours.
    let mut allowance = CHUNK;
    let mut buffer = [0; 1024];
    loop {
        match io.read(&mut buffer).await {
            Ok(0) => return true,
            Ok(n) if n <= allowance => allowance -= n,
            Ok(_) => return false,
            // Arti reports a stream closed by dropping it (END, reason MISC) as `Other`, and a dead circuit as
            // `ConnectionReset`.
            Err(error) => {
                return matches!(
                    error.kind(),
                    io::ErrorKind::Other | io::ErrorKind::UnexpectedEof
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use futures::FutureExt;
    use tokio::io::{duplex, DuplexStream};
    use tokio::sync::mpsc;

    use super::*;

    const HOUR: ServeOptions = ServeOptions {
        lifetime: Duration::from_secs(3600),
    };
    const TOTAL: usize = 300_000;

    fn content() -> Vec<u8> {
        (0..TOTAL).map(|i| (i % 251) as u8).collect()
    }

    fn sealed() -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&content()).unwrap();
        file
    }

    #[derive(Clone)]
    struct Client(mpsc::UnboundedSender<DuplexStream>);

    impl Client {
        fn connect(&self) -> DuplexStream {
            let (near, far) = duplex(4096);
            self.0.send(far).unwrap();
            near
        }

        async fn send(&self, request: &str) -> DuplexStream {
            let mut io = self.connect();
            io.write_all(request.as_bytes()).await.unwrap();
            io
        }

        /// Head and body of the answer; closes the connection.
        async fn ask(&self, method: &str, target: &str, headers: &str) -> (String, Vec<u8>) {
            let mut io = self
                .send(&format!("{method} {target} HTTP/1.1\r\n{headers}\r\n"))
                .await;
            let mut data = Vec::new();
            let end = loop {
                assert_ne!(io.read_buf(&mut data).await.unwrap(), 0);
                if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let body = data.split_off(end);
            let head = String::from_utf8(data).unwrap();
            let (_, after) = head.split_once("Content-Length: ").unwrap();
            let length: usize = after.split("\r\n").next().unwrap().parse().unwrap();
            let mut body = body;
            if method != "HEAD" {
                while body.len() < length {
                    assert_ne!(io.read_buf(&mut body).await.unwrap(), 0);
                }
                assert_eq!(body.len(), length);
            }
            (head, body)
        }
    }

    /// Runs a server next to `client`, returns the outcome and the events.
    async fn with_server<F: Future<Output = ()>>(
        options: ServeOptions,
        client: impl FnOnce(Client, CancellationToken) -> F,
    ) -> (Result<Outcome>, Vec<String>) {
        let log = Mutex::new(Vec::new());
        let events = |event: ServeEvent| {
            log.lock().unwrap().push(match event {
                ServeEvent::Progress { sent, total } => format!("{sent}/{total}"),
                ServeEvent::RecipientConnected => "connected".into(),
                ServeEvent::Interrupted => "interrupted".into(),
                ServeEvent::AllSent => "all sent".into(),
                _ => "other".into(),
            });
        };
        let (sender, receiver) = mpsc::unbounded_channel();
        let incoming = futures::stream::unfold(receiver, |mut receiver| async {
            let io: DuplexStream = receiver.recv().await?;
            let visit = Visit {
                open: std::future::ready(Ok(io)).boxed(),
                _circuit: Arc::default(),
            };
            Some((visit, receiver))
        });
        let cancel = CancellationToken::new();
        let server = Server::new(sealed(), &events).unwrap();
        let run = server.run(incoming, async { Ok(()) }, options.lifetime, &cancel);
        let keep = Client(sender);
        let (outcome, ()) = tokio::join!(run, client(keep.clone(), cancel.clone()));
        (outcome, log.into_inner().unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_then_receipt() {
        let (outcome, events) = with_server(HOUR, |client, _| async move {
            let (head, _) = client.ask("HEAD", "/", "").await;
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(head.contains("filename=\"transfert.age\"\r\n"));
            assert!(head.contains("Cache-Control: no-store\r\n"));
            assert!(!head.contains("Server:") && !head.contains("Date:"));

            assert!(client
                .ask("DELETE", "/", "")
                .await
                .0
                .starts_with("HTTP/1.1 409"));
            let (_, body) = client.ask("GET", "/", "").await;
            assert!(body == content());
            assert!(client
                .ask("DELETE", "/", "")
                .await
                .0
                .starts_with("HTTP/1.1 200"));
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Delivered { confirmed: true });
        assert_eq!(events.first().unwrap(), "connected");
        assert!(events.contains(&format!("{TOTAL}/{TOTAL}")));
        assert_eq!(events.last().unwrap(), "all sent");
    }

    #[tokio::test(start_paused = true)]
    async fn delivery_without_receipt_ends_after_ten_quiet_minutes() {
        let begun = Instant::now();
        let (outcome, _) = with_server(HOUR, |client, _| async move {
            client.ask("GET", "/", "").await;
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Delivered { confirmed: false });
        assert!((RECEIPT_WAIT..RECEIPT_WAIT * 2).contains(&begun.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn resumed_delivery() {
        let (outcome, events) = with_server(HOUR, |client, _| async move {
            let mut cut = client.send("GET / HTTP/1.1\r\n\r\n").await;
            cut.read_exact(&mut vec![0; 100_000]).await.unwrap();
            drop(cut);
            assert!(client
                .ask("DELETE", "/", "")
                .await
                .0
                .starts_with("HTTP/1.1 409"));

            let (head, body) = client.ask("GET", "/", "Range: bytes=99000-\r\n").await;
            assert!(head.starts_with("HTTP/1.1 206"));
            assert!(head.contains("Content-Range: bytes 99000-299999/300000\r\n"));
            assert!(body == content()[99_000..]);
            assert!(client
                .ask("DELETE", "/", "")
                .await
                .0
                .starts_with("HTTP/1.1 200"));
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Delivered { confirmed: true });
        assert!(events.contains(&"interrupted".to_owned()));
    }

    /// Asking for the last byte only must not pass for a delivery.
    #[tokio::test(start_paused = true)]
    async fn skipping_the_start_is_not_a_delivery() {
        let (outcome, events) = with_server(HOUR, |client, _| async move {
            client.ask("GET", "/", "Range: bytes=299999-\r\n").await;
            assert!(client
                .ask("DELETE", "/", "")
                .await
                .0
                .starts_with("HTTP/1.1 409"));
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Expired);
        assert!(!events.contains(&"all sent".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn other_requests() {
        let (outcome, events) = with_server(HOUR, |client, cancel| async move {
            for (method, target, headers, status) in [
                ("GET", "/other", "", "404"),
                ("GET", "/?x", "", "404"),
                ("DELETE", "/other", "", "404"),
                ("POST", "/", "", "405"),
                ("GET", "/", "Range: bytes=300000-\r\n", "416"),
                ("GET", "/", "Range: bytes=1-\r\nRange: bytes=2-\r\n", "400"),
            ] {
                let (head, _) = client.ask(method, target, headers).await;
                assert!(
                    head.starts_with(&format!("HTTP/1.1 {status}")),
                    "{method} {target}"
                );
            }
            cancel.cancel();
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Cancelled);
        assert!(events.is_empty(), "{events:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn too_many_connections_and_silent_ones() {
        let (outcome, _) = with_server(HOUR, |client, cancel| async move {
            let mut silent: Vec<_> = (0..MAX_STREAMS).map(|_| client.connect()).collect();
            // These two never read their answer.
            for io in &mut silent[..2] {
                io.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            }
            tokio::task::yield_now().await;
            let mut refused = client.connect();
            assert_eq!(refused.read(&mut [0; 1]).await.unwrap(), 0);
            sleep(IDLE + Duration::from_secs(1)).await;
            assert!(client.ask("GET", "/", "").await.1 == content());
            cancel.cancel();
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Cancelled);
    }

    /// Every place is held by a reader just fast enough not to be idle: the recipient gets one all the same, and
    /// keeps it at the speed of a slow Tor circuit while others still come.
    #[tokio::test(start_paused = true)]
    async fn slow_readers_give_up_their_place() {
        let (outcome, events) = with_server(HOUR, |client, _| async move {
            let slow_reader = |client: Client| async move {
                loop {
                    let mut io = client.send("GET / HTTP/1.1\r\n\r\n").await;
                    while matches!(io.read(&mut [0; 4096]).await, Ok(1..)) {
                        sleep(Duration::from_secs(20)).await;
                    }
                    // Lost its place: comes back.
                    sleep(Duration::from_secs(1)).await;
                }
            };
            let attack = futures::future::join_all((0..12).map(|_| slow_reader(client.clone())));
            let recipient = async {
                sleep(Duration::from_secs(5)).await;
                let mut received = Vec::new();
                let mut tries = 0;
                while received.len() < TOTAL {
                    tries += 1;
                    assert!(tries < 40);
                    sleep(Duration::from_secs(5)).await;
                    let head =
                        format!("GET / HTTP/1.1\r\nRange: bytes={}-\r\n\r\n", received.len());
                    let mut io = client.connect();
                    let _ = io.write_all(head.as_bytes()).await;
                    let mut answer = Vec::new();
                    let end = loop {
                        if !matches!(io.read_buf(&mut answer).await, Ok(1..)) {
                            break None;
                        }
                        if let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(end + 4);
                        }
                    };
                    let Some(end) = end else { continue };
                    received.extend_from_slice(&answer[end..]);
                    let mut buffer = [0; 1024];
                    while received.len() < TOTAL {
                        match io.read(&mut buffer).await {
                            Ok(n @ 1..) => received.extend_from_slice(&buffer[..n]),
                            _ => break,
                        }
                        // 10 KiB/s.
                        sleep(Duration::from_millis(100)).await;
                    }
                }
                assert!(received == content());
                for _ in 0..40 {
                    let mut io = client.connect();
                    let _ = io.write_all(b"DELETE / HTTP/1.1\r\n\r\n").await;
                    let mut answer = Vec::new();
                    let _ = io.read_buf(&mut answer).await;
                    if answer.starts_with(b"HTTP/1.1 200") {
                        return;
                    }
                    sleep(Duration::from_secs(5)).await;
                }
                panic!("receipt refused");
            };
            tokio::select! {
                _ = attack => {}
                () = recipient => {}
            }
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Delivered { confirmed: true });
        assert!(events.contains(&"interrupted".to_owned()));
    }

    #[tokio::test(start_paused = true)]
    async fn expires_during_a_slow_download() {
        let options = ServeOptions {
            lifetime: Duration::from_secs(300),
        };
        let begun = Instant::now();
        let (outcome, _) = with_server(options, |client, _| async move {
            let mut io = client.send("GET / HTTP/1.1\r\n\r\n").await;
            while matches!(io.read(&mut [0; 4096]).await, Ok(1..)) {
                sleep(Duration::from_secs(60)).await;
            }
        })
        .await;
        assert_eq!(outcome.unwrap(), Outcome::Expired);
        assert!(begun.elapsed() < Duration::from_secs(400));
    }
}
