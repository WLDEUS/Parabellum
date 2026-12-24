//! The receiver's side: downloads the encrypted file through Tor, from the sender's onion service or from an
//! https address, and resumes when a connection breaks. The server is not trusted: its bytes are only decrypted
//! afterwards, so this only has to bound what it can make us store, wait for or connect to.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::time::Duration;

use futures::future::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, timeout_at, Instant};
use tokio_util::sync::CancellationToken;

use crate::http::{self, BoxIo, Response, Throttle};
use crate::tor::{Role, Session};
use crate::{Result, Source, TorConfig, TransferError};

/// Failures in a row before giving up, once the file has been found…
const MAX_FAILURES: u32 = 10;
/// … and before it has: there is nothing to save yet, and each try can last two minutes.
const MAX_FIRST_FAILURES: u32 = 5;
/// A try that brings less than this counts as a failure, and so does this long without as much ([`WINDOW`]): a
/// server could otherwise keep us busy one byte at a time.
const PROGRESS_STEP: u64 = 64 * 1024;
const WINDOW: Duration = Duration::from_secs(300);
const MAX_REDIRECTS: usize = 5;
const IDLE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchEvent {
    /// Connection to the Tor network, in percent.
    TorProgress(u8),
    /// Tor is ready; looking for the file.
    Connecting,
    /// The first one, with `received: 0`, announces the size.
    Progress { received: u64, total: u64 },
    /// The connection broke or could not be made; trying again after a pause.
    Retrying { attempt: u32, max: u32 },
}

/// Opens a connection to a checked address, each time over a new circuit. The tests replace Tor here.
pub(crate) trait Connect: Send + Sync {
    fn connect<'a>(&'a self, to: &'a Source) -> BoxFuture<'a, Result<BoxIo>>;
}

/// A finished download. Tor stays connected until this is dropped, for [`Fetched::acknowledge`].
pub struct Fetched {
    pub bytes: u64,
    session: Session,
    source: Source,
}

impl Fetched {
    /// Tells the sender's Mac that the file is decrypted and put away, so that it stops serving it. A failure
    /// has no consequence for the received files. Does nothing for an https address.
    pub async fn acknowledge(self) -> Result<()> {
        let result = acknowledge(&self.session, &self.source).await;
        self.session.stop().await;
        result
    }
}

/// Downloads `source` into `out` (its content is replaced; the cursor ends at the start). Refuses a file larger
/// than `max_bytes`. After an error, `out` may hold a part of the file.
pub async fn fetch(
    config: &TorConfig,
    source: &Source,
    out: &mut File,
    max_bytes: u64,
    events: &(dyn Fn(FetchEvent) + Send + Sync),
    cancel: &CancellationToken,
) -> Result<Fetched> {
    if *source == Source::File {
        return Err(TransferError::InvalidLink("ce lien n'a pas d'adresse"));
    }
    let download = async {
        let session = Session::start(config, Role::Receive, |p| {
            events(FetchEvent::TorProgress(p));
        })
        .await?;
        events(FetchEvent::Connecting);
        let bytes = Download::new(&session, source, out, max_bytes, events)
            .run()
            .await?;
        Ok(Fetched {
            bytes,
            session,
            source: source.clone(),
        })
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(TransferError::Cancelled),
        result = download => result,
    }
}

async fn acknowledge(connect: &dyn Connect, source: &Source) -> Result<()> {
    if !matches!(source, Source::Onion(_)) {
        return Ok(());
    }
    let attempts = async {
        let mut tries = 0;
        loop {
            let result = async {
                let (_io, response, _) = request(connect, source, "DELETE", 0).await?;
                match response.status {
                    200 | 204 => Ok(()),
                    status => Err(TransferError::HttpStatus { status }),
                }
            }
            .await;
            tries += 1;
            if result.is_ok() || tries == 3 {
                return result;
            }
            sleep(Duration::from_secs(2)).await;
        }
    };
    timeout(Duration::from_secs(90), attempts)
        .await
        .unwrap_or(Err(TransferError::Timeout))
}

/// Sends one request and reads the head of the answer.
async fn request(
    connect: &dyn Connect,
    to: &Source,
    method: &str,
    range_start: u64,
) -> Result<(BoxIo, Response, Vec<u8>)> {
    let head = match to {
        Source::Onion(address) => http::request_head(method, address, "/", range_start),
        Source::Https(url) => {
            let target = match url.query() {
                Some(query) => format!("{}?{query}", url.path()),
                None => url.path().to_owned(),
            };
            let host = url.host_str().unwrap_or_default();
            http::request_head(method, host, &target, range_start)
        }
        Source::File => return Err(TransferError::InvalidLink("ce lien n'a pas d'adresse")),
    };
    let mut io = connect.connect(to).await?;
    http::write_all(&mut io, head.as_bytes(), IDLE, |_| {}).await?;
    http::flush(&mut io, IDLE).await?;
    let (response, body) = http::read_response(&mut io).await?;
    Ok((io, response, body))
}

/// The address a redirection leads to, checked like the one of a link: https on a public domain name. An onion
/// service never redirects.
fn redirection(from: &Source, location: Option<&str>) -> Result<Source> {
    let refused = TransferError::BadResponse("redirection vers une adresse refusée");
    let (Source::Https(url), Some(location)) = (from, location) else {
        return Err(refused);
    };
    // `join` would silently repair these.
    if !location.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return Err(refused);
    }
    url.join(location)
        .ok()
        .and_then(|url| Source::https(url.as_str()).ok())
        .ok_or(refused)
}

/// Worth another try, over another circuit.
fn is_temporary(error: &TransferError) -> bool {
    match error {
        TransferError::OnionUnreachable
        | TransferError::HostUnreachable
        | TransferError::ConnectionLost
        | TransferError::Timeout => true,
        TransferError::HttpStatus { status } => matches!(status, 408 | 429 | 500..=599),
        _ => false,
    }
}

struct Download<'a> {
    connect: &'a dyn Connect,
    source: &'a Source,
    out: &'a mut File,
    max_bytes: u64,
    events: &'a (dyn Fn(FetchEvent) + Send + Sync),
    /// Known from the first answer; it must not change after that.
    total: Option<u64>,
    received: u64,
    /// Everything stored so far, parts received again included.
    stored: u64,
    throttle: Throttle,
}

impl<'a> Download<'a> {
    fn new(
        connect: &'a dyn Connect,
        source: &'a Source,
        out: &'a mut File,
        max_bytes: u64,
        events: &'a (dyn Fn(FetchEvent) + Send + Sync),
    ) -> Self {
        Self {
            connect,
            source,
            out,
            max_bytes,
            events,
            total: None,
            received: 0,
            stored: 0,
            throttle: Throttle::default(),
        }
    }

    async fn run(&mut self) -> Result<u64> {
        self.out.set_len(0)?;
        let mut failures = 0;
        // The furthest point that reset `failures`. Restarting from zero is not progress.
        let mut mark = 0;
        loop {
            let error = match self.attempt().await {
                Ok(()) => {
                    self.out.seek(SeekFrom::Start(0))?;
                    return Ok(self.received);
                }
                Err(error) if is_temporary(&error) => error,
                Err(error) => return Err(error),
            };
            if self.received >= mark + PROGRESS_STEP {
                mark = self.received;
                failures = 0;
            }
            failures += 1;
            let max = match self.total {
                Some(_) => MAX_FAILURES,
                None => MAX_FIRST_FAILURES,
            };
            tracing::debug!(code = error.code(), failures, "download attempt failed");
            if failures >= max {
                return Err(error);
            }
            (self.events)(FetchEvent::Retrying {
                attempt: failures,
                max,
            });
            sleep(Duration::from_secs(1 << (failures - 1).min(5))).await;
        }
    }

    async fn attempt(&mut self) -> Result<()> {
        // From the link again, not from the last redirection: those addresses often expire.
        let mut target = self.source.clone();
        let mut redirects = 0;
        let (mut io, response, body) = loop {
            let (io, response, body) = request(self.connect, &target, "GET", self.received).await?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                break (io, response, body);
            }
            redirects += 1;
            if redirects > MAX_REDIRECTS {
                return Err(TransferError::BadResponse("trop de redirections"));
            }
            target = redirection(&target, response.location.as_deref())?;
        };
        self.accept(&response)?;
        self.receive(&mut io, &body).await?;
        let _ = timeout(Duration::from_secs(5), io.shutdown()).await;
        Ok(())
    }

    /// Checks what the answer announces before any of its body is stored, and sets the position it starts from.
    fn accept(&mut self, response: &Response) -> Result<()> {
        let bad = TransferError::BadResponse;
        match response.status {
            200 | 206 => {}
            416 if self.received > 0 => return Err(TransferError::RemoteChanged),
            status => return Err(TransferError::HttpStatus { status }),
        }
        if response.encoded {
            return Err(bad("fichier transmis dans un format non pris en charge"));
        }
        let length = response.content_length.ok_or(bad("taille absente"))?;
        let (start, total) = match (response.status, &response.content_range) {
            (200, _) => (0, length),
            (_, Some(range)) if self.received > 0 => {
                if range.start != self.received
                    || range.end.checked_add(1) != Some(range.total)
                    || range.total.checked_sub(range.start) != Some(length)
                {
                    return Err(bad("la suite envoyée n'est pas celle demandée"));
                }
                (range.start, range.total)
            }
            _ => return Err(bad("suite envoyée sans être demandée")),
        };
        if self.total.is_some_and(|known| known != total) {
            return Err(TransferError::RemoteChanged);
        }
        if total > self.max_bytes {
            return Err(TransferError::TooLarge {
                max: self.max_bytes,
            });
        }
        if self.total.is_none() {
            let disk = rustix::fs::fstatvfs(&*self.out).map_err(std::io::Error::from)?;
            if disk.f_bavail.saturating_mul(disk.f_frsize) < total {
                return Err(TransferError::DiskFull);
            }
            self.total = Some(total);
            (self.events)(FetchEvent::Progress { received: 0, total });
        }
        // A server that cannot resume (200) sends everything again. Not without end: at most three times the
        // size of the file is downloaded in all.
        if start != self.received {
            if self.stored > total.saturating_mul(2) {
                return Err(bad(
                    "il recommence l'envoi depuis le début à chaque coupure",
                ));
            }
            self.out.set_len(start)?;
            self.received = start;
        }
        Ok(())
    }

    /// Stores the body: `Content-Length` decides where it ends, never the end of the connection.
    async fn receive(&mut self, io: &mut BoxIo, first: &[u8]) -> Result<()> {
        self.store(first)?;
        let mut buffer = vec![0; 64 * 1024];
        let mut window = (Instant::now() + WINDOW, self.received);
        while Some(self.received) != self.total {
            let now = Instant::now();
            if self.received >= window.1 + PROGRESS_STEP {
                window = (now + WINDOW, self.received);
            }
            let deadline = window.0.min(now + IDLE);
            match timeout_at(deadline, io.read(&mut buffer)).await {
                Err(_) => return Err(TransferError::Timeout),
                Ok(Ok(0) | Err(_)) => return Err(TransferError::ConnectionLost),
                Ok(Ok(n)) => self.store(&buffer[..n])?,
            }
        }
        Ok(())
    }

    fn store(&mut self, data: &[u8]) -> Result<()> {
        let total = self.total.unwrap_or(0);
        let left = usize::try_from(total - self.received).unwrap_or(usize::MAX);
        let data = &data[..data.len().min(left)];
        self.out.write_all_at(data, self.received)?;
        self.received += data.len() as u64;
        self.stored += data.len() as u64;
        if !data.is_empty() && (self.throttle.ready() || self.received == total) {
            (self.events)(FetchEvent::Progress {
                received: self.received,
                total,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::{Arc, Mutex};

    use super::*;
    use futures::FutureExt;

    const ONION: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    const URL: &str = "https://files.example.com/dir/a.age?x=1";

    /// What the server does with one connection, after reading the request.
    #[derive(Clone)]
    enum Step {
        /// Sends these bytes, then closes.
        Say(Vec<u8>),
        /// Sends these bytes, then stays silent.
        Hang(Vec<u8>),
        /// Sends these bytes, then one more every 100 s.
        Drip(Vec<u8>),
        Refuse,
    }
    use Step::{Drip, Hang, Refuse, Say};

    /// A server that follows its steps in order, the last one again and again.
    struct Script {
        steps: Vec<Step>,
        next: Mutex<usize>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl Connect for Script {
        fn connect<'a>(&'a self, _: &'a Source) -> BoxFuture<'a, Result<BoxIo>> {
            let step = {
                let mut next = self.next.lock().unwrap();
                let step = self.steps[(*next).min(self.steps.len() - 1)].clone();
                *next += 1;
                step
            };
            let (hang, drip) = (matches!(step, Hang(_)), matches!(step, Drip(_)));
            let data = match step {
                Say(data) | Hang(data) | Drip(data) => data,
                Refuse => return async { Err(TransferError::OnionUnreachable) }.boxed(),
            };
            let (near, mut far) = tokio::io::duplex(4096);
            let requests = self.requests.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    if far.read_buf(&mut head).await.unwrap() == 0 {
                        return;
                    }
                }
                requests
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(head).unwrap());
                let _ = far.write_all(&data).await;
                while drip && far.write_all(b"x").await.is_ok() {
                    sleep(Duration::from_secs(100)).await;
                }
                if hang {
                    std::future::pending::<()>().await;
                }
            });
            async { Ok(Box::new(near) as BoxIo) }.boxed()
        }
    }

    struct Run {
        result: Result<u64>,
        file: Vec<u8>,
        requests: Vec<String>,
        events: Vec<FetchEvent>,
    }

    async fn download(source: &str, steps: Vec<Step>) -> Run {
        let source = match source.ends_with(".onion") {
            true => Source::onion(source).unwrap(),
            false => Source::https(source).unwrap(),
        };
        let script = Script {
            steps,
            next: Mutex::new(0),
            requests: Arc::default(),
        };
        let events = Mutex::new(Vec::new());
        let log = |event| events.lock().unwrap().push(event);
        let mut out = tempfile::tempfile().unwrap();
        out.write_all_at(b"old content", 0).unwrap();
        let result = Download::new(&script, &source, &mut out, 1_000_000, &log)
            .run()
            .await;
        let mut file = Vec::new();
        out.seek(SeekFrom::Start(0)).unwrap();
        out.read_to_end(&mut file).unwrap();
        let requests = script.requests.lock().unwrap().clone();
        Run {
            result,
            file,
            requests,
            events: events.into_inner().unwrap(),
        }
    }

    fn content(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn message(head: &str, body: &[u8]) -> Vec<u8> {
        let head = head.replace('\n', "\r\n");
        [format!("HTTP/1.1 {head}\r\n\r\n").as_bytes(), body].concat()
    }

    fn full(len: usize, body: &[u8]) -> Vec<u8> {
        message(&format!("200 OK\nContent-Length: {len}"), body)
    }

    fn part(start: usize, total: usize, body: &[u8]) -> Vec<u8> {
        let head = format!(
            "206 Partial Content\nContent-Length: {}\nContent-Range: bytes {start}-{}/{total}",
            total - start,
            total - 1
        );
        message(&head, body)
    }

    fn redirect(location: &str) -> Vec<u8> {
        message(
            &format!("302 Found\nLocation: {location}\nContent-Length: 0"),
            b"",
        )
    }

    fn code(run: &Run) -> &'static str {
        run.result.as_ref().unwrap_err().code()
    }

    #[tokio::test(start_paused = true)]
    async fn plain_download() {
        let data = content(200_000);
        let run = download(ONION, vec![Say(full(data.len(), &data))]).await;
        assert_eq!(run.result.unwrap(), 200_000);
        assert!(run.file == data);
        assert_eq!(
            run.requests,
            [format!(
                "GET / HTTP/1.1\r\nHost: {ONION}\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n"
            )]
        );
        let total = 200_000;
        assert_eq!(run.events[0], FetchEvent::Progress { received: 0, total });
        assert_eq!(
            *run.events.last().unwrap(),
            FetchEvent::Progress {
                received: total,
                total
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn resumes_after_a_cut_and_a_silence() {
        let data = content(200_000);
        let run = download(
            ONION,
            vec![
                Refuse,
                Say(full(200_000, &data[..70_000])),
                Hang(part(70_000, 200_000, &data[70_000..150_000])),
                Say(b"HTTP/1.1 200".to_vec()),
                Say(message("503 Busy", b"")),
                Say(part(150_000, 200_000, &data[150_000..])),
            ],
        )
        .await;
        assert_eq!(run.result.unwrap(), 200_000);
        assert!(run.file == data);
        assert!(run.requests[1].contains("\r\nRange: bytes=70000-\r\n"));
        assert!(run.requests[4].contains("\r\nRange: bytes=150000-\r\n"));
        assert!(run.events.contains(&FetchEvent::Retrying {
            attempt: 1,
            max: 10
        }));
    }

    #[tokio::test(start_paused = true)]
    async fn starts_again_when_the_server_cannot_resume() {
        let data = content(200_000);
        let other = vec![9; 100_000];
        let run = download(
            URL,
            vec![Say(full(200_000, &other)), Say(full(200_000, &data))],
        )
        .await;
        assert_eq!(run.result.unwrap(), 200_000);
        assert!(run.file == data);
    }

    #[tokio::test(start_paused = true)]
    async fn gives_up_without_progress() {
        let run = download(ONION, vec![Refuse]).await;
        assert_eq!(code(&run), "onion_unreachable");
        assert_eq!(run.events.len(), 4);

        // Found once, then gone.
        let run = download(ONION, vec![Say(full(100, b"abc")), Refuse]).await;
        assert_eq!(code(&run), "onion_unreachable");
        assert_eq!(run.file, b"abc");

        // Always cut at the same place, and never able to resume: "progress" is not counted twice.
        let start = Instant::now();
        let data = content(70_000);
        let run = download(ONION, vec![Say(full(400_000, &data))]).await;
        assert_eq!(code(&run), "connection_lost");
        assert_eq!(run.requests.len(), 10);
        assert!(start.elapsed() < Duration::from_secs(300));

        let run = download(ONION, vec![Hang(Vec::new())]).await;
        assert_eq!(code(&run), "timeout");
        let run = download(ONION, vec![Say(message("404 Not Found", b""))]).await;
        assert_eq!(code(&run), "http_status");
        assert_eq!(run.requests.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dripping_server_is_left() {
        let data = content(200_000);
        let start = Instant::now();
        let run = download(
            ONION,
            vec![
                Drip(full(200_000, &data[..100_000])),
                Say(message("404 Not Found", b"")),
            ],
        )
        .await;
        assert_eq!(code(&run), "http_status");
        assert!(run.events.contains(&FetchEvent::Retrying {
            attempt: 1,
            max: 10
        }));
        assert!(start.elapsed() < Duration::from_secs(400));

        let start = Instant::now();
        let run = download(ONION, vec![Drip(full(200_000, b""))]).await;
        assert_eq!(code(&run), "timeout");
        assert!(start.elapsed() < Duration::from_secs(4000));
    }

    /// Always answers from the start, and goes 64 KiB further each time.
    #[tokio::test(start_paused = true)]
    async fn endless_restarts_are_refused() {
        let total = 1_000_000;
        let data = content(total);
        let steps = (1..15)
            .map(|n| Say(full(total, &data[..n * 65_536])))
            .collect();
        let run = download(URL, steps).await;
        assert_eq!(code(&run), "bad_response");
        // 1 + 2 + … + 8 times 64 KiB is above twice the size; the ninth try is refused.
        assert_eq!(run.requests.len(), 9);
    }

    #[tokio::test(start_paused = true)]
    async fn never_more_than_announced() {
        let data = content(150_000);
        let run = download(ONION, vec![Say(full(100_000, &data))]).await;
        assert_eq!(run.result.unwrap(), 100_000);
        assert!(run.file == data[..100_000]);

        let run = download(ONION, vec![Say(full(1_000_001, &data))]).await;
        assert_eq!(code(&run), "too_large");
        assert!(run.file.is_empty());
        assert!(run.events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn lying_servers() {
        let data = content(100_000);
        let begun = || Say(full(200_000, &data));
        let resumed = |start, total, body: &[u8]| Say(part(start, total, body));
        for (what, code_, steps) in [
            ("size changed", "remote_changed", vec![begun(), resumed(100_000, 200_001, b"x")]),
            ("size changed, no resume", "remote_changed", vec![begun(), Say(full(5, b"12345"))]),
            ("range gone", "remote_changed", vec![begun(), Say(message("416 No", b""))]),
            ("earlier part", "bad_response", vec![begun(), resumed(99_999, 200_000, b"x")]),
            ("later part", "bad_response", vec![begun(), resumed(100_001, 200_000, b"x")]),
            (
                "length and range disagree",
                "bad_response",
                vec![
                    begun(),
                    Say(message(
                        "206 P\nContent-Length: 5\nContent-Range: bytes 100000-199999/200000",
                        b"12345",
                    )),
                ],
            ),
            (
                "not up to the end",
                "bad_response",
                vec![
                    begun(),
                    Say(message(
                        "206 P\nContent-Length: 5\nContent-Range: bytes 100000-100004/200000",
                        b"12345",
                    )),
                ],
            ),
            (
                "backwards range",
                "bad_response",
                vec![
                    begun(),
                    Say(message(
                        "206 P\nContent-Length: 1\nContent-Range: bytes 100000-18446744073709551615/0",
                        b"1",
                    )),
                ],
            ),
            ("part not asked", "bad_response", vec![resumed(0, 200_000, b"x")]),
            ("no size", "bad_response", vec![Say(message("200 OK", b"abc"))]),
            (
                "chunked",
                "bad_response",
                vec![Say(message("200 OK\nContent-Length: 3\nTransfer-Encoding: chunked", b"abc"))],
            ),
            (
                "two sizes",
                "bad_response",
                vec![Say(message("200 OK\nContent-Length: 3\nContent-Length: 4", b"abc"))],
            ),
        ] {
            let run = download(ONION, steps).await;
            assert_eq!(code(&run), code_, "{what}");
            assert!(run.file.len() <= data.len(), "{what}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn redirections() {
        let run = download(
            URL,
            vec![
                Say(redirect("../b.age?y=2")),
                Say(redirect("https://cdn.example.net/c")),
                Say(full(3, b"abc")),
            ],
        )
        .await;
        assert_eq!(run.result.unwrap(), 3);
        let starts: Vec<_> = run
            .requests
            .iter()
            .map(|r| r.lines().take(2).collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            starts,
            [
                "GET /dir/a.age?x=1 HTTP/1.1 Host: files.example.com",
                "GET /b.age?y=2 HTTP/1.1 Host: files.example.com",
                "GET /c HTTP/1.1 Host: cdn.example.net",
            ]
        );

        let onion = format!("https://{ONION}/");
        for hostile in [
            "http://files.example.com/a",
            "https://127.0.0.1/a",
            "https://[::1]/a",
            "https://2130706433/a",
            "//192.168.1.1/a",
            "https://localhost/a",
            "https://printer.local/a",
            "https://files.example.com:8443/a",
            "https://user@files.example.com/a",
            "file:///etc/passwd",
            "/\\127.0.0.1/a",
            "/a b",
            "/a#b",
            &onion,
        ] {
            let run = download(URL, vec![Say(redirect(hostile)), Say(full(3, b"abc"))]).await;
            assert_eq!(code(&run), "bad_response", "{hostile}");
            assert_eq!(run.requests.len(), 1, "{hostile}");
        }
        let run = download(URL, vec![Say(message("302 Found", b""))]).await;
        assert_eq!(code(&run), "bad_response");
        let run = download(URL, vec![Say(redirect("/again"))]).await;
        assert_eq!(code(&run), "bad_response");
        assert_eq!(run.requests.len(), MAX_REDIRECTS + 1);
        // An onion service has no reason to send us elsewhere.
        let run = download(ONION, vec![Say(redirect(URL)), Say(full(3, b"abc"))]).await;
        assert_eq!(code(&run), "bad_response");
    }

    #[tokio::test(start_paused = true)]
    async fn receipt() {
        let script = |steps| Script {
            steps,
            next: Mutex::new(0),
            requests: Arc::default(),
        };
        let onion = Source::onion(ONION).unwrap();
        let server = script(vec![Refuse, Say(message("200 OK\nContent-Length: 0", b""))]);
        acknowledge(&server, &onion).await.unwrap();
        assert!(server.requests.lock().unwrap()[0].starts_with("DELETE / HTTP/1.1\r\n"));

        let server = script(vec![Refuse]);
        assert!(acknowledge(&server, &onion).await.is_err());
        acknowledge(&server, &Source::https(URL).unwrap())
            .await
            .unwrap();
        assert!(server.requests.lock().unwrap().is_empty());
    }
}
