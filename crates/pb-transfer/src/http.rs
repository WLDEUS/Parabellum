//! The little HTTP/1.1 this crate needs, over any byte stream: one request per connection, bodies announced by
//! `Content-Length` only. Both ends treat the other as hostile.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, Instant};

use crate::{Result, TransferError};

const MAX_HEAD: usize = 16 * 1024;
const MAX_LINES: usize = 100;
/// Longest wait for a complete head.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(60);
/// What `curl` sends: a common value, which does not name this app. It is not a disguise: an https server can
/// still tell our TLS handshake (rustls) from the one of `curl`.
const USER_AGENT: &str = "curl/8.5.0";

/// A two-way byte stream: Tor, TLS inside Tor, or an in-memory pipe in the tests.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub type BoxIo = Box<dyn Io>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Delete,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub target: String,
    /// First byte asked by `Range: bytes=N-`. Other forms are ignored, as RFC 9110 allows: the answer is then
    /// the whole file.
    pub range_start: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ContentRange {
    pub start: u64,
    pub end: u64,
    pub total: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_length: Option<u64>,
    pub content_range: Option<ContentRange>,
    pub location: Option<String>,
    /// The body is not the plain bytes of the file: `Transfer-Encoding` or `Content-Encoding`.
    pub encoded: bool,
}

/// The head a client sends. `host` and `target` come from a checked [`crate::Source`]: no space, no line break.
pub fn request_head(method: &str, host: &str, target: &str, range_start: u64) -> String {
    let range = match range_start {
        0 => String::new(),
        start => format!("Range: bytes={start}-\r\n"),
    };
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{range}User-Agent: {USER_AGENT}\r\nAccept: */*\r\n\r\n")
}

/// Reads up to the empty line. Returns the head without it, and the first bytes of the body.
async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> Result<(String, Vec<u8>)> {
    let malformed = TransferError::BadResponse("en-têtes mal formés");
    let mut data = Vec::with_capacity(1024);
    let deadline = Instant::now() + HEAD_TIMEOUT;
    let end = loop {
        let read = tokio::time::timeout_at(deadline, io.read_buf(&mut data));
        match read.await {
            Err(_) => return Err(TransferError::Timeout),
            Ok(Ok(0) | Err(_)) => return Err(TransferError::ConnectionLost),
            Ok(Ok(_)) => {}
        }
        // At most 16 KiB: searching from the start each time is cheap enough.
        let window = &data[..data.len().min(MAX_HEAD)];
        if let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if data.len() >= MAX_HEAD {
            return Err(TransferError::BadResponse("en-têtes trop longs"));
        }
    };
    let body = data.split_off(end + 4);
    data.truncate(end);
    let head = String::from_utf8(data).map_err(|_| malformed)?;
    Ok((head, body))
}

/// The start line and the headers, names in lowercase.
fn split_head(head: &str) -> Result<(&str, Vec<(String, &str)>)> {
    let malformed = || TransferError::BadResponse("en-têtes mal formés");
    let mut lines = head.split("\r\n");
    let start = lines.next().ok_or_else(malformed)?;
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() + 1 >= MAX_LINES {
            return Err(TransferError::BadResponse("trop d'en-têtes"));
        }
        let (name, value) = line.split_once(':').ok_or_else(malformed)?;
        // Also refuses the obsolete continuation lines, which start with a space.
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(malformed());
        }
        headers.push((name.to_ascii_lowercase(), value.trim_matches([' ', '\t'])));
    }
    // A lone CR or LF inside a line would be read as a line end by other programs.
    if head
        .replace("\r\n", "")
        .contains(|c: char| c.is_control() && c != '\t')
    {
        return Err(malformed());
    }
    Ok((start, headers))
}

/// The value of a header that must not be repeated.
fn single<'a>(headers: &[(String, &'a str)], name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.iter().filter(|(n, _)| n == name).map(|(_, v)| *v);
    let value = values.next();
    if values.next().is_some() {
        return Err(TransferError::BadResponse("en-tête répété"));
    }
    Ok(value)
}

/// Digits only: `parse` alone would also take a leading `+`.
fn number(text: &str) -> Option<u64> {
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn content_length(headers: &[(String, &str)]) -> Result<Option<u64>> {
    single(headers, "content-length")?
        .map(|v| number(v).ok_or(TransferError::BadResponse("taille incorrecte")))
        .transpose()
}

pub async fn read_request(io: &mut (impl AsyncRead + Unpin)) -> Result<Request> {
    let (head, _) = read_head(io).await?;
    parse_request(&head)
}

fn parse_request(head: &str) -> Result<Request> {
    let malformed = TransferError::BadResponse("requête mal formée");
    let (start, headers) = split_head(head)?;
    let mut parts = start.split(' ');
    let (Some(method), Some(target), Some("HTTP/1.1" | "HTTP/1.0"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed);
    };
    // No request we answer has a body.
    if content_length(&headers)?.is_some_and(|n| n > 0)
        || single(&headers, "transfer-encoding")?.is_some()
    {
        return Err(malformed);
    }
    Ok(Request {
        method: match method {
            "GET" => Method::Get,
            "HEAD" => Method::Head,
            "DELETE" => Method::Delete,
            _ => Method::Other,
        },
        target: target.to_owned(),
        range_start: single(&headers, "range")?
            .and_then(|v| v.strip_prefix("bytes=")?.strip_suffix('-'))
            .and_then(number),
    })
}

/// The response head and the first bytes of its body.
pub async fn read_response(io: &mut (impl AsyncRead + Unpin)) -> Result<(Response, Vec<u8>)> {
    let (head, body) = read_head(io).await?;
    Ok((parse_response(&head)?, body))
}

fn parse_response(head: &str) -> Result<Response> {
    let malformed = || TransferError::BadResponse("en-têtes mal formés");
    let (start, headers) = split_head(head)?;
    let status = start
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| start.strip_prefix("HTTP/1.0 "))
        .map(|rest| rest.split(' ').next().unwrap_or(rest))
        .filter(|code| code.len() == 3)
        .and_then(number)
        .and_then(|code| u16::try_from(code).ok())
        .ok_or_else(malformed)?;
    let content_range = match single(&headers, "content-range")? {
        // 416 answers with `bytes */<total>`.
        Some(value) if status == 206 => Some(parse_content_range(value).ok_or_else(malformed)?),
        _ => None,
    };
    let encoded = single(&headers, "transfer-encoding")?.is_some()
        || single(&headers, "content-encoding")?
            .is_some_and(|v| !v.eq_ignore_ascii_case("identity"));
    Ok(Response {
        status,
        content_length: content_length(&headers)?,
        content_range,
        location: single(&headers, "location")?.map(str::to_owned),
        encoded,
    })
}

fn parse_content_range(value: &str) -> Option<ContentRange> {
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    Some(ContentRange {
        start: number(start)?,
        end: number(end)?,
        total: number(total)?,
    })
}

/// Writes everything, as long as the other side takes some bytes every `idle`. `sent` is told each step.
pub async fn write_all(
    io: &mut (impl AsyncWrite + Unpin),
    mut data: &[u8],
    idle: Duration,
    mut sent: impl FnMut(usize),
) -> Result<()> {
    while !data.is_empty() {
        match timeout(idle, io.write(data)).await {
            Err(_) => return Err(TransferError::Timeout),
            Ok(Ok(0) | Err(_)) => return Err(TransferError::ConnectionLost),
            Ok(Ok(n)) => {
                sent(n);
                data = &data[n..];
            }
        }
    }
    Ok(())
}

pub async fn flush(io: &mut (impl AsyncWrite + Unpin), idle: Duration) -> Result<()> {
    match timeout(idle, io.flush()).await {
        Err(_) => Err(TransferError::Timeout),
        Ok(Err(_)) => Err(TransferError::ConnectionLost),
        Ok(Ok(())) => Ok(()),
    }
}

/// Limits how often progress is reported: twice a second is enough for a progress bar.
#[derive(Default)]
pub struct Throttle(Option<Instant>);

impl Throttle {
    pub fn ready(&mut self) -> bool {
        let now = Instant::now();
        let ready = self
            .0
            .is_none_or(|last| now - last >= Duration::from_millis(500));
        if ready {
            self.0 = Some(now);
        }
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &str) -> Result<Request> {
        parse_request(text)
    }

    #[test]
    fn requests() {
        let get = request("GET / HTTP/1.1\r\nHost: x\r\nRange: bytes=12-").unwrap();
        assert_eq!(get.method, Method::Get);
        assert_eq!(get.target, "/");
        assert_eq!(get.range_start, Some(12));
        for ignored in [
            "bytes=1-5",
            "bytes=-5",
            "bytes=1-,3-",
            "items=1-",
            "bytes=+1-",
        ] {
            let head = format!("GET / HTTP/1.1\r\nRange: {ignored}");
            assert_eq!(request(&head).unwrap().range_start, None, "{ignored}");
        }
        assert_eq!(request("PUT / HTTP/1.1").unwrap().method, Method::Other);
        for bad in [
            "",
            "GET /",
            "GET  / HTTP/1.1",
            "GET / HTTP/2",
            "GET / HTTP/1.1 x",
            "GET / HTTP/1.1\r\nno colon",
            "GET / HTTP/1.1\r\nA: b\r\n folded: x",
            "GET / HTTP/1.1\r\nA : b",
            "GET / HTTP/1.1\r\nA: b\nRange: bytes=1-",
            "GET / HTTP/1.1\r\nRange: bytes=1-\r\nRange: bytes=2-",
            "GET / HTTP/1.1\r\nContent-Length: 3",
            "GET / HTTP/1.1\r\nTransfer-Encoding: chunked",
        ] {
            assert!(request(bad).is_err(), "{bad:?}");
        }
        let sent = request_head("GET", "h.example", "/a?b", 7);
        let parsed = request(sent.strip_suffix("\r\n\r\n").unwrap()).unwrap();
        assert_eq!(
            (parsed.target.as_str(), parsed.range_start),
            ("/a?b", Some(7))
        );
        assert!(!sent.to_lowercase().contains("parabellum"));
    }

    #[test]
    fn responses() {
        let ok = parse_response(
            "HTTP/1.1 206 Partial Content\r\ncontent-LENGTH: 5\r\nContent-Range: bytes 5-9/10",
        )
        .unwrap();
        assert_eq!(ok.status, 206);
        assert_eq!(ok.content_length, Some(5));
        assert_eq!(
            ok.content_range,
            Some(ContentRange {
                start: 5,
                end: 9,
                total: 10
            })
        );
        assert!(!ok.encoded);
        assert!(
            parse_response("HTTP/1.1 200\r\nTransfer-Encoding: chunked")
                .unwrap()
                .encoded
        );
        assert!(
            parse_response("HTTP/1.1 200 OK\r\nContent-Encoding: gzip")
                .unwrap()
                .encoded
        );
        for bad in [
            "HTTP/1.1 20 OK",
            "HTTP/2 200 OK",
            "HTTP/1.1 +20 OK",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5",
            "HTTP/1.1 200 OK\r\nContent-Length: 5, 5",
            "HTTP/1.1 200 OK\r\nContent-Length: +5",
            "HTTP/1.1 200 OK\r\nContent-Length: -5",
            "HTTP/1.1 200 OK\r\nContent-Length:",
            "HTTP/1.1 200 OK\r\nContent-Length: 0x5",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999",
            "HTTP/1.1 206 OK\r\nContent-Range: bytes 5-9/*",
            "HTTP/1.1 302 Found\r\nLocation: a\r\nLocation: b",
        ] {
            assert!(parse_response(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn heads_are_bounded_in_size_lines_and_time() {
        async fn read(data: Vec<u8>) -> Result<(String, Vec<u8>)> {
            read_head(&mut data.as_slice()).await
        }
        let (head, body) = read(b"A\r\nb: c\r\n\r\nbody".to_vec()).await.unwrap();
        assert_eq!(
            (head.as_str(), body.as_slice()),
            ("A\r\nb: c", &b"body"[..])
        );

        let long = format!("GET / HTTP/1.1\r\na: {}\r\n\r\n", "x".repeat(MAX_HEAD));
        assert_eq!(read(long.into()).await.unwrap_err().code(), "bad_response");
        let many = format!("GET / HTTP/1.1{}", "\r\na: b".repeat(MAX_LINES));
        assert_eq!(request(&many).unwrap_err().code(), "bad_response");
        assert_eq!(
            read(b"GET".to_vec()).await.unwrap_err().code(),
            "connection_lost"
        );

        let (mut near, _far) = tokio::io::duplex(64);
        assert_eq!(read_head(&mut near).await.unwrap_err().code(), "timeout");
    }
}
