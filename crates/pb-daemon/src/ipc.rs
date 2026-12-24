//! Unix-socket JSON-lines server.
//!
//! One task per connection; requests are answered in order; after `subscribe` the connection also receives
//! events, interleaved. Malformed lines get a `bad_request` response (id 0 when it cannot be read) and never
//! crash the daemon. A line longer than [`MAX_FRAME`] closes the connection. A subscriber that cannot keep up
//! (bus lag or full output buffer) is disconnected rather than slowing anything down.
//!
//! Authorization: mutating commands require root, or the console user running the installed app / CLI
//! (executable path checked with `proc_pidpath`). Development instances (`PARABELLUM_ROOT`) skip the
//! executable check and also accept the daemon's own uid.

use crate::ctx::Ctx;
use crate::router::{self, Peer};
use crate::system;
use pb_core::ipc::*;
use pb_core::paths::Paths;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc, Notify, Semaphore};

/// Installed executables allowed to send mutating commands (with the console user's uid).
pub const APP_EXECUTABLE: &str = "/Applications/Parabellum.app/Contents/MacOS/Parabellum";
pub const CLI_EXECUTABLE: &str = "/Library/Application Support/Parabellum/bin/parabellum";
/// Concurrent client connections.
pub const MAX_CONNECTIONS: usize = 64;
/// Concurrent connections of one process: one program cannot take every slot (audit IPC-5). The app
/// and root also get past a full table.
pub const MAX_CONNECTIONS_PER_PID: usize = 8;
/// Longest request line. Responses (CLI, app) may still be up to [`MAX_FRAME`]; a request is small (the
/// largest are a VPN subscription and `set_config`). An 8 MiB line cost ~270 MB of RAM to parse before
/// any access check (audit IPC-4).
pub const MAX_REQUEST_FRAME: usize = 1024 * 1024;
/// Outgoing lines buffered per connection.
pub const OUT_BUFFER: usize = 512;
/// A connection without subscription, request in flight or incoming frame for this long is closed
/// (clients reconnect on their next request), so abandoned connections do not exhaust the slots.
pub const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// A client that does not take one response/event line within this time is disconnected.
pub const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Once reading stopped (EOF), how long pending responses may still take to be delivered.
pub const PENDING_RESPONSES_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Timeouts of one connection (constants above; shorter in tests).
#[derive(Debug, Clone, Copy)]
struct ConnLimits {
    idle: std::time::Duration,
    write: std::time::Duration,
    pending: std::time::Duration,
}

const CONN_LIMITS: ConnLimits = ConnLimits {
    idle: IDLE_TIMEOUT,
    write: WRITE_TIMEOUT,
    pending: PENDING_RESPONSES_TIMEOUT,
};

/// One connection counted against its process (released on drop).
struct PidSlot {
    table: Arc<std::sync::Mutex<std::collections::HashMap<i32, usize>>>,
    pid: i32,
}

impl PidSlot {
    fn take(
        table: &Arc<std::sync::Mutex<std::collections::HashMap<i32, usize>>>,
        pid: i32,
    ) -> Option<Self> {
        let mut t = table.lock().unwrap_or_else(|e| e.into_inner());
        let n = t.entry(pid).or_insert(0);
        if *n >= MAX_CONNECTIONS_PER_PID {
            return None;
        }
        *n += 1;
        Some(Self {
            table: table.clone(),
            pid,
        })
    }
}

impl Drop for PidSlot {
    fn drop(&mut self) {
        let mut t = self.table.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = t.get_mut(&self.pid) {
            *n -= 1;
            if *n == 0 {
                t.remove(&self.pid);
            }
        }
    }
}

/// May this peer run mutating commands?
pub fn authorize(
    peer_uid: u32,
    exe: Option<&Path>,
    console_uid: Option<u32>,
    daemon_uid: u32,
    dev_mode: bool,
) -> bool {
    if peer_uid == 0 {
        return true;
    }
    if dev_mode {
        return Some(peer_uid) == console_uid || peer_uid == daemon_uid;
    }
    Some(peer_uid) == console_uid
        && exe
            .map(|e| e == Path::new(APP_EXECUTABLE) || e == Path::new(CLI_EXECUTABLE))
            .unwrap_or(false)
}

/// Bind the socket: remove a stale one, then restrict it (root:admin 0660, or 0600 in dev mode).
pub fn bind(paths: &Paths, dev_mode: bool) -> std::io::Result<UnixListener> {
    let path = &paths.socket;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            use std::os::unix::fs::FileTypeExt;
            if !md.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{} existe et n'est pas une socket", path.display()),
                ));
            }
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("un daemon écoute déjà sur {}", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    if dev_mode || !system::is_root() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    } else {
        std::os::unix::fs::chown(path, Some(0), Some(system::ADMIN_GID))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    }
    Ok(listener)
}

/// Accept loop (until shutdown).
pub async fn serve(ctx: Arc<Ctx>, listener: UnixListener) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let per_pid = Arc::new(std::sync::Mutex::new(
        std::collections::HashMap::<i32, usize>::new(),
    ));
    let mut shutdown = ctx.shutdown_rx();
    loop {
        tokio::select! {
            r = listener.accept() => match r {
                Ok((stream, _)) => {
                    let cred = peer_cred(&stream);
                    // Root (uninstall script, `sudo parabellum dns off`) and the installed app are never
                    // locked out by connections other processes keep open.
                    let privileged = cred.as_ref().is_some_and(|c| {
                        c.uid == 0
                            || system::peer_executable(c).as_deref()
                                == Some(Path::new(APP_EXECUTABLE))
                    });
                    let pid = cred.as_ref().and_then(|c| c.pid);
                    let guard = match pid {
                        Some(pid) if !privileged => match PidSlot::take(&per_pid, pid) {
                            Some(g) => Some(g),
                            None => {
                                tracing::warn!(pid, "too many IPC connections from one process");
                                continue;
                            }
                        },
                        _ => None,
                    };
                    let permit = match slots.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(_) if privileged => None,
                        Err(_) => {
                            tracing::warn!("too many IPC connections, refusing one");
                            continue;
                        }
                    };
                    let ctx = ctx.clone();
                    tokio::spawn(async move {
                        handle_connection(ctx, stream, CONN_LIMITS).await;
                        drop(permit);
                        drop(guard);
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            },
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Result of reading one frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    Line,
    Eof,
    TooLong,
}

/// Read one `\n`-terminated line into `buf` (without the newline), refusing more than `max` bytes.
/// Cancel-safe: the bytes of a line still incomplete stay in `buf` and the next call completes it, so
/// the caller empties `buf` once it has used a [`Frame::Line`] (`std::mem::take`).
pub async fn read_frame<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<Frame> {
    loop {
        let available = r.fill_buf().await?;
        if available.is_empty() {
            return Ok(if buf.is_empty() {
                Frame::Eof
            } else {
                Frame::Line
            });
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(i) => {
                if buf.len() + i > max {
                    r.consume(i + 1);
                    buf.clear();
                    return Ok(Frame::TooLong);
                }
                buf.extend_from_slice(&available[..i]);
                r.consume(i + 1);
                return Ok(Frame::Line);
            }
            None => {
                let n = available.len();
                if buf.len() + n > max {
                    r.consume(n);
                    buf.clear();
                    return Ok(Frame::TooLong);
                }
                buf.extend_from_slice(available);
                r.consume(n);
            }
        }
    }
}

fn line_of<T: serde::Serialize>(msg: &T) -> Vec<u8> {
    encode_line(msg).unwrap_or_else(|_| {
        b"{\"id\":0,\"ok\":false,\"error\":{\"code\":\"internal\",\"message\":\"encode\"}}\n"
            .to_vec()
    })
}

/// Parse a request line; on failure return the best-effort id and an error.
pub fn parse_request(line: &[u8]) -> Result<RequestEnvelope, (u64, IpcError)> {
    match serde_json::from_slice::<RequestEnvelope>(line) {
        Ok(r) => Ok(r),
        Err(e) => {
            let id = serde_json::from_slice::<serde_json::Value>(line)
                .ok()
                .and_then(|v| v.get("id").and_then(|i| i.as_u64()))
                .unwrap_or(0);
            Err((
                id,
                IpcError::new(ErrorCode::BadRequest, format!("requête invalide : {e}")),
            ))
        }
    }
}

/// Access policy knobs (production: root is admin, no bypass; dev mode: bypass, logged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessPolicy {
    /// Development instance: `requires_admin` commands are accepted from peers allowed to mutate (logged).
    pub dev_bypass: bool,
    /// Peers running as uid 0 count as administrators (`sudo parabellum …`). Off only in tests.
    pub root_is_admin: bool,
}

impl AccessPolicy {
    pub fn for_mode(dev_mode: bool) -> Self {
        Self {
            dev_bypass: dev_mode,
            root_is_admin: true,
        }
    }
}

/// Outcome of the access check of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// `admin`: root or administrator-approved (secrets may be returned).
    Allowed {
        admin: bool,
    },
    AuthRequired,
    PermissionDenied,
}

/// Access rules. `requires_admin` (and, for the non-root CLI, `cli_needs_admin`) ⇒ root, or (installed
/// client of the console user **and** valid `auth`), or the dev bypass; other mutating commands ⇒ root
/// or installed client of the console user.
pub fn decide(
    req: &Request,
    is_root: bool,
    can_mutate: bool,
    auth_ok: bool,
    dev_bypass: bool,
    cli_peer: bool,
) -> Access {
    let admin = is_root || (can_mutate && auth_ok);
    if needs_admin(req, cli_peer && !is_root) {
        return if admin || (dev_bypass && can_mutate) {
            Access::Allowed { admin: true }
        } else {
            Access::AuthRequired
        };
    }
    if req.is_mutating() && !(can_mutate || is_root) {
        return Access::PermissionDenied;
    }
    Access::Allowed {
        admin: admin || (dev_bypass && can_mutate),
    }
}

/// Administrator approval needed for this request from this kind of peer.
pub fn needs_admin(req: &Request, cli_peer: bool) -> bool {
    req.requires_admin() || (cli_peer && req.cli_needs_admin())
}

fn peer_cred(stream: &UnixStream) -> Option<system::PeerCred> {
    match system::peer_credentials(stream.as_raw_fd()) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!(error = %e, "cannot read peer credentials");
            None
        }
    }
}

/// Re-evaluated for every request: the peer may have exec'd another image or the console user changed.
fn current_peer(ctx: &Ctx, cred: &system::PeerCred) -> Peer {
    let exe: Option<PathBuf> = system::peer_executable(cred);
    let console = system::console_user().map(|u| u.uid);
    let can_mutate = authorize(
        cred.uid,
        exe.as_deref(),
        console,
        system::euid(),
        ctx.dev_mode,
    );
    let is_root = cred.uid == 0 && ctx.access.root_is_admin;
    let cli = cred.uid != 0 && !ctx.dev_mode && exe.as_deref() == Some(Path::new(CLI_EXECUTABLE));
    Peer {
        uid: cred.uid,
        pid: cred.pid,
        exe,
        can_mutate,
        admin: is_root,
        cli,
    }
}

/// Check access for one request (verifies `auth` with Authorization Services only when it matters).
async fn check_access(ctx: &Ctx, peer: &mut Peer, env: &RequestEnvelope) -> Result<(), IpcError> {
    // A scan outside the user's own locations needs approval (`router::scan_root_allowed`): the app
    // retries such an `auth_required` answer with `auth`, which must then be checked.
    let wants_admin = needs_admin(&env.request, peer.cli)
        || env.request == Request::GetConfig
        || (env.auth.is_some() && matches!(env.request, Request::Scan { .. }));
    let is_root = peer.admin;
    let auth_ok = match (&env.auth, wants_admin && !is_root) {
        (Some(a), true) => {
            let a = a.clone();
            tokio::task::spawn_blocking(move || crate::auth::verify_admin_auth(&a))
                .await
                .unwrap_or(false)
        }
        _ => false,
    };
    match decide(
        &env.request,
        is_root,
        peer.can_mutate,
        auth_ok,
        ctx.access.dev_bypass,
        peer.cli,
    ) {
        Access::Allowed { admin } => {
            if needs_admin(&env.request, peer.cli) && !is_root && !auth_ok {
                tracing::warn!(uid = peer.uid, "dev mode: administrator approval bypassed");
            }
            peer.admin = admin;
            Ok(())
        }
        Access::AuthRequired => {
            tracing::warn!(uid = peer.uid, exe = ?peer.exe, with_auth = env.auth.is_some(), "admin command refused");
            Err(IpcError::new(
                ErrorCode::AuthRequired,
                crate::auth::AUTH_REQUIRED_MESSAGE,
            ))
        }
        Access::PermissionDenied => {
            tracing::warn!(uid = peer.uid, exe = ?peer.exe, "mutating command refused");
            Err(IpcError::new(
                ErrorCode::PermissionDenied,
                "commande réservée à root ou à l'app/CLI Parabellum de l'utilisateur connecté",
            ))
        }
    }
}

async fn handle_connection(ctx: Arc<Ctx>, stream: UnixStream, limits: ConnLimits) {
    let Some(cred) = peer_cred(&stream) else {
        return;
    };
    tracing::debug!(uid = cred.uid, pid = ?cred.pid, "ipc client");
    let (rd, mut wr) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(OUT_BUFFER);
    let kill = Arc::new(Notify::new());
    let writer_kill = kill.clone();
    let mut writer = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            match tokio::time::timeout(limits.write, wr.write_all(&line)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    // The client stopped reading: stop the reader too.
                    writer_kill.notify_one();
                    break;
                }
            }
        }
        let _ = tokio::time::timeout(limits.write, wr.shutdown()).await;
    });
    let mut forwarder: Option<tokio::task::JoinHandle<()>> = None;
    let in_flight = Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
    let mut reader = BufReader::with_capacity(64 * 1024, rd);
    let mut buf = Vec::new();
    let mut shutdown = ctx.shutdown_rx();
    let idle = tokio::time::sleep(limits.idle);
    tokio::pin!(idle);
    // How the read loop ended: client gone / not reading / daemon stopping (no point waiting).
    let mut abandon = false;
    loop {
        let frame = tokio::select! {
            f = read_frame(&mut reader, &mut buf, MAX_REQUEST_FRAME) => f,
            _ = kill.notified() => {
                tracing::info!(uid = cred.uid, "slow client disconnected");
                abandon = true;
                break;
            }
            _ = shutdown.changed() => {
                abandon = true;
                break;
            }
            _ = &mut idle, if forwarder.is_none() => {
                if in_flight.available_permits() < MAX_IN_FLIGHT {
                    // Still answering: not idle (read_frame is cancel-safe).
                    idle.as_mut().reset(tokio::time::Instant::now() + limits.idle);
                    continue;
                }
                tracing::debug!(uid = cred.uid, "idle IPC connection closed");
                break;
            }
        };
        idle.as_mut()
            .reset(tokio::time::Instant::now() + limits.idle);
        let response = match frame {
            Err(_) | Ok(Frame::Eof) => break,
            Ok(Frame::TooLong) => {
                let r = ResponseEnvelope::err(
                    0,
                    IpcError::new(ErrorCode::BadRequest, "ligne trop longue"),
                );
                let _ = out_tx.send(line_of(&r)).await;
                break;
            }
            Ok(Frame::Line) => {
                let line = std::mem::take(&mut buf);
                let trimmed = line.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                match parse_request(trimmed) {
                    Err((id, e)) => ResponseEnvelope::err(id, e),
                    Ok(env) => {
                        let id = env.id;
                        let mut peer = current_peer(&ctx, &cred);
                        if let Err(e) = check_access(&ctx, &mut peer, &env).await {
                            ResponseEnvelope::err(id, e)
                        } else if env.request == Request::Subscribe {
                            if forwarder.is_none() {
                                forwarder = Some(spawn_forwarder(
                                    ctx.bus.subscribe(),
                                    out_tx.clone(),
                                    kill.clone(),
                                    peer.sees_sensitive(),
                                ));
                            }
                            ResponseEnvelope::ok_empty(id)
                        } else {
                            // Each request runs on its own task: a slow command (leak test, snapshot,
                            // breach check…) must not hold up the status / list requests the app sends on
                            // the same connection. Responses carry their id, so order does not matter.
                            let Ok(permit) = in_flight.clone().acquire_owned().await else {
                                break;
                            };
                            let ctx = ctx.clone();
                            let out = out_tx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let response = respond(&ctx, &peer, id, env.request).await;
                                let _ = out.send(line_of(&response)).await;
                            });
                            continue;
                        }
                    }
                }
            }
        };
        if out_tx.send(line_of(&response)).await.is_err() {
            break;
        }
    }
    if let Some(f) = forwarder {
        f.abort();
    }
    drop(out_tx);
    // Deliver the responses still being computed (bounded); never hold the slot for a client that is
    // gone or not reading (the writer could otherwise wait forever).
    let wait = if abandon {
        std::time::Duration::from_secs(2)
    } else {
        limits.pending
    };
    if tokio::time::timeout(wait, &mut writer).await.is_err() {
        writer.abort();
    }
}

/// Requests of one connection handled at the same time.
const MAX_IN_FLIGHT: usize = 8;

async fn respond(ctx: &Arc<Ctx>, peer: &Peer, id: u64, request: Request) -> ResponseEnvelope {
    match router::handle(ctx, peer, request).await {
        Ok(v) if v.is_null() => ResponseEnvelope::ok_empty(id),
        Ok(v) => ResponseEnvelope {
            id,
            ok: true,
            data: Some(v),
            error: None,
        },
        Err(e) => ResponseEnvelope::err(id, e),
    }
}

/// Events only the app (or root / an approved CLI) may receive: they carry paths of scanned files (an
/// approved full scan walks other users' homes, Mail, Messages), alert details, LAN devices, report
/// highlights. Any admin-group process can open the socket and subscribe (audit IPC-2).
pub fn event_is_sensitive(ev: &DaemonEvent) -> bool {
    matches!(
        ev,
        DaemonEvent::Lan(_)
            | DaemonEvent::Alert(_)
            | DaemonEvent::ScanProgress(_)
            | DaemonEvent::ScanFinished(_)
            | DaemonEvent::Quarantined(_)
            | DaemonEvent::DailyReport(_)
            | DaemonEvent::Device(_)
    )
}

/// What an untrusted subscriber gets of an event that is not dropped altogether.
fn redact_event(ev: DaemonEvent) -> DaemonEvent {
    match ev {
        DaemonEvent::Vpn(s) => DaemonEvent::Vpn(pb_core::ipc::hide_vpn_status(s)),
        DaemonEvent::Tor(s) => DaemonEvent::Tor(pb_core::ipc::hide_tor_status(s)),
        other => other,
    }
}

fn spawn_forwarder(
    mut rx: broadcast::Receiver<DaemonEvent>,
    out: mpsc::Sender<Vec<u8>>,
    kill: Arc<Notify>,
    trusted: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) if !trusted && event_is_sensitive(&ev) => {}
                Ok(ev) => match out.try_send(line_of(&if trusted { ev } else { redact_event(ev) }))
                {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        kill.notify_one();
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                },
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!(missed = n, "subscriber lagged");
                    kill.notify_one();
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn one_process_cannot_take_every_slot() {
        let table = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let held: Vec<_> = (0..MAX_CONNECTIONS_PER_PID)
            .map(|_| PidSlot::take(&table, 42).unwrap())
            .collect();
        assert!(PidSlot::take(&table, 42).is_none());
        assert!(
            PidSlot::take(&table, 43).is_some(),
            "other processes unaffected"
        );
        drop(held);
        assert!(PidSlot::take(&table, 42).is_some(), "released on drop");
    }

    /// Audit IPC-1: the non-root CLI (any program can start it) needs approval to hide alerts, stop
    /// scans or read personal data; the app does not; root always may.
    #[test]
    fn cli_peer_needs_approval_for_hiding_and_personal_data() {
        use pb_core::model::AlertAction;
        let dismiss = Request::ResolveAlert {
            alert_id: 1,
            action: AlertAction::Dismiss,
        };
        let cancel = Request::CancelScan { job_id: "j".into() };
        for req in [
            &dismiss,
            &cancel,
            &Request::MailAgentStatus,
            &Request::BreachList,
            &Request::VisibilityReport,
            &Request::BreachSetHandled {
                email: "a@example.com".into(),
                breach: "Shop".into(),
                handled: true,
            },
        ] {
            // CLI, no approval.
            assert_eq!(
                decide(req, false, true, false, false, true),
                Access::AuthRequired,
                "{req:?}"
            );
            // CLI with approval, app, root.
            assert_eq!(
                decide(req, false, true, true, false, true),
                Access::Allowed { admin: true }
            );
            assert!(matches!(
                decide(req, false, true, false, false, false),
                Access::Allowed { .. }
            ));
            assert!(matches!(
                decide(req, true, false, false, false, true),
                Access::Allowed { .. }
            ));
        }
        // Scanning and status stay open to the CLI.
        let ping = Request::Ping;
        assert!(matches!(
            decide(&ping, false, true, false, false, true),
            Access::Allowed { .. }
        ));
    }

    use super::*;

    #[test]
    fn authorization_rules() {
        let app = Path::new(APP_EXECUTABLE);
        let cli = Path::new(CLI_EXECUTABLE);
        let other = Path::new("/tmp/evil");
        assert!(authorize(0, None, None, 0, false));
        assert!(authorize(501, Some(app), Some(501), 0, false));
        assert!(authorize(501, Some(cli), Some(501), 0, false));
        assert!(!authorize(501, Some(other), Some(501), 0, false));
        assert!(!authorize(501, None, Some(501), 0, false));
        assert!(!authorize(502, Some(app), Some(501), 0, false));
        assert!(!authorize(501, Some(app), None, 0, false));
        // Dev mode: no executable check, daemon's own uid accepted.
        assert!(authorize(501, Some(other), Some(501), 1000, true));
        assert!(authorize(1000, None, None, 1000, true));
        assert!(!authorize(1001, None, Some(501), 1000, true));
    }

    #[test]
    fn access_decisions() {
        let fp = Request::ReportFalsePositive {
            sha256: "a".repeat(64),
            path: None,
            note: None,
        };
        let scan = Request::Scan {
            paths: vec!["/x".into()],
            recursive: true,
            use_clamav: None,
            report_only: false,
        };
        // requires_admin: root, or installed client + valid auth, or dev bypass.
        assert_eq!(
            decide(&fp, true, false, false, false, false),
            Access::Allowed { admin: true }
        );
        assert_eq!(
            decide(&fp, false, true, true, false, false),
            Access::Allowed { admin: true }
        );
        assert_eq!(
            decide(&fp, false, true, false, false, false),
            Access::AuthRequired
        );
        assert_eq!(
            decide(&fp, false, false, true, false, false),
            Access::AuthRequired
        );
        assert_eq!(
            decide(&fp, false, true, false, true, false),
            Access::Allowed { admin: true }
        );
        assert_eq!(
            decide(&fp, false, false, false, true, false),
            Access::AuthRequired
        );
        // plain mutating
        assert_eq!(
            decide(&scan, false, true, false, false, false),
            Access::Allowed { admin: false }
        );
        assert_eq!(
            decide(&scan, false, false, false, false, false),
            Access::PermissionDenied
        );
        assert_eq!(
            decide(&scan, true, false, false, false, false),
            Access::Allowed { admin: true }
        );
        // read-only: anyone; secrets only for admins
        assert_eq!(
            decide(&Request::GetConfig, false, false, false, false, false),
            Access::Allowed { admin: false }
        );
        assert_eq!(
            decide(&Request::GetConfig, false, true, true, false, false),
            Access::Allowed { admin: true }
        );
        assert_eq!(
            decide(
                &Request::SetDns { enabled: true },
                false,
                true,
                false,
                false,
                false
            ),
            Access::Allowed { admin: false }
        );
        assert_eq!(
            decide(
                &Request::SetDns { enabled: false },
                false,
                true,
                false,
                false,
                false
            ),
            Access::AuthRequired
        );
    }

    #[test]
    fn request_parsing_errors_keep_id() {
        assert_eq!(parse_request(br#"{"id":4,"cmd":"ping"}"#).unwrap().id, 4);
        let (id, e) = parse_request(br#"{"id":9,"cmd":"nope"}"#).unwrap_err();
        assert_eq!((id, e.code), (9, ErrorCode::BadRequest));
        let (id, _) = parse_request(b"not json").unwrap_err();
        assert_eq!(id, 0);
        let (id, _) = parse_request(br#"{"id":-3,"cmd":"ping"}"#).unwrap_err();
        assert_eq!(id, 0);
    }

    #[tokio::test]
    async fn frames() {
        let data = b"abc\n\nxyz".to_vec();
        let mut r = BufReader::new(&data[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_frame(&mut r, &mut buf, 100).await.unwrap(),
            Frame::Line
        );
        assert_eq!(std::mem::take(&mut buf), b"abc");
        assert_eq!(
            read_frame(&mut r, &mut buf, 100).await.unwrap(),
            Frame::Line
        );
        assert!(buf.is_empty());
        assert_eq!(
            read_frame(&mut r, &mut buf, 100).await.unwrap(),
            Frame::Line
        );
        assert_eq!(std::mem::take(&mut buf), b"xyz");
        assert_eq!(read_frame(&mut r, &mut buf, 100).await.unwrap(), Frame::Eof);
        let long = [b'a'; 50];
        let mut r = BufReader::with_capacity(8, &long[..]);
        assert_eq!(
            read_frame(&mut r, &mut buf, 10).await.unwrap(),
            Frame::TooLong
        );
        assert!(buf.is_empty());
    }

    /// A read interrupted mid-line (select! on another branch) resumes without losing bytes.
    #[tokio::test]
    async fn read_frame_is_cancel_safe() {
        let (client, server) = tokio::io::duplex(64);
        let (mut client, server) = (client, server);
        let mut r = BufReader::new(server);
        let mut buf = Vec::new();
        client.write_all(b"{\"id\":1,").await.unwrap();
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            read_frame(&mut r, &mut buf, 100),
        )
        .await;
        assert!(first.is_err(), "no newline yet");
        client.write_all(b"\"cmd\":\"ping\"}\n").await.unwrap();
        assert_eq!(
            read_frame(&mut r, &mut buf, 100).await.unwrap(),
            Frame::Line
        );
        assert_eq!(buf, br#"{"id":1,"cmd":"ping"}"#);
    }

    fn test_ctx(root: &Path) -> Arc<Ctx> {
        let paths = Paths::with_root(root);
        crate::setup::prepare_dirs(&paths, false).unwrap();
        Arc::new(Ctx::new(
            paths,
            true,
            crate::store::Store::open_in_memory().unwrap(),
            crate::backends::Backends::unavailable(),
            pb_core::config::Config::default(),
        ))
    }

    const TEST_LIMITS: ConnLimits = ConnLimits {
        idle: std::time::Duration::from_millis(600),
        write: std::time::Duration::from_millis(300),
        pending: std::time::Duration::from_secs(5),
    };

    /// An abandoned connection (nothing sent, nothing in flight) is closed after the idle timeout.
    #[tokio::test]
    async fn idle_connection_is_closed() {
        let d = tempfile::tempdir().unwrap();
        let ctx = test_ctx(d.path());
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_connection(ctx, server, TEST_LIMITS));
        // Activity re-arms the timer: a ping just before the deadline keeps the connection.
        tokio::time::sleep(TEST_LIMITS.idle - std::time::Duration::from_millis(200)).await;
        let (rd, mut wr) = client.into_split();
        wr.write_all(b"{\"id\":7,\"cmd\":\"ping\"}\n")
            .await
            .unwrap();
        let mut lines = BufReader::new(rd).lines();
        let reply = lines.next_line().await.unwrap().unwrap();
        assert!(reply.contains("\"id\":7"), "{reply}");
        tokio::time::sleep(TEST_LIMITS.idle - std::time::Duration::from_millis(200)).await;
        assert!(!task.is_finished(), "activity re-armed the idle timer");
        tokio::time::timeout(TEST_LIMITS.idle * 3, task)
            .await
            .expect("closed after the idle timeout")
            .unwrap();
        assert_eq!(lines.next_line().await.unwrap(), None, "EOF for the client");
    }

    /// v2-new review #7: LAN events reach only the installed app/CLI (or root), like `lan_status`.
    #[tokio::test]
    async fn untrusted_subscribers_do_not_get_lan_events() {
        for trusted in [false, true] {
            let (tx, rx) = broadcast::channel(8);
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let f = spawn_forwarder(rx, out_tx, Arc::new(Notify::new()), trusted);
            tx.send(DaemonEvent::Lan(pb_core::model::LanStatus::default()))
                .unwrap();
            let comp =
                DaemonEvent::Component(crate::spyware::component_status(Path::new("/nonexistent")));
            tx.send(comp).unwrap();
            let first = String::from_utf8(out_rx.recv().await.unwrap()).unwrap();
            assert_eq!(first.starts_with(r#"{"event":"lan""#), trusted, "{first}");
            f.abort();
        }
    }

    #[tokio::test]
    async fn untrusted_subscribers_do_not_get_vpn_key_names() {
        for trusted in [false, true] {
            let (tx, rx) = broadcast::channel(8);
            let (out_tx, mut out_rx) = mpsc::channel(8);
            let f = spawn_forwarder(rx, out_tx, Arc::new(Notify::new()), trusted);
            tx.send(DaemonEvent::Vpn(pb_core::model::VpnStatus {
                message: Some("en attente de la clé VPN « Chez Alice »".into()),
                ..Default::default()
            }))
            .unwrap();
            let line = String::from_utf8(out_rx.recv().await.unwrap()).unwrap();
            assert!(line.starts_with(r#"{"event":"vpn""#), "{line}");
            assert_eq!(line.contains("Alice"), trusted, "{line}");
            f.abort();
        }
    }

    /// A subscriber that stops reading is dropped and its slot released, even with the socket full.
    #[tokio::test]
    async fn stalled_subscriber_releases_its_slot() {
        let d = tempfile::tempdir().unwrap();
        let ctx = test_ctx(d.path());
        let (client, server) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_connection(ctx.clone(), server, TEST_LIMITS));
        let (rd, mut wr) = client.into_split();
        wr.write_all(b"{\"id\":1,\"cmd\":\"subscribe\"}\n")
            .await
            .unwrap();
        let mut lines = BufReader::new(rd);
        let mut ack = String::new();
        lines.read_line(&mut ack).await.unwrap();
        assert!(ack.contains("\"ok\":true"), "{ack}");
        // Never read again; flood events until the connection gives up.
        let ev =
            DaemonEvent::Component(crate::spyware::component_status(Path::new("/nonexistent")));
        for _ in 0..20_000 {
            ctx.bus.publish(ev.clone());
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("connection task ends")
            .unwrap();
        drop(lines);
        drop(wr);
    }

    #[test]
    fn stale_socket_is_replaced_but_files_are_not() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::with_root(d.path());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let l = bind(&paths, true).unwrap();
            drop(l); // socket file left behind
            let _l2 = bind(&paths, true).unwrap();
            assert_eq!(
                std::fs::metadata(&paths.socket)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            // Someone listening: refuse.
            assert!(bind(&paths, true).is_err());
        });
        let other = Paths {
            socket: d.path().join("plainfile"),
            ..Paths::with_root(d.path())
        };
        std::fs::write(&other.socket, b"x").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async { assert!(bind(&other, true).is_err()) });
    }
}
