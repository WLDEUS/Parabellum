//! `parabellum tor-proxy` (hidden): the Tor client of the chosen apps (docs/TOR-MODE.md), started by the daemon
//! without privileges, with an empty environment and a listening socket as standard input.

use std::fs::File;
use std::io::{self, Write};
use std::net::TcpListener;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use pb_transfer::{proxy, CancellationToken, ProxyStatus, TorConfig, TransferError};
use tokio::runtime::Runtime;
use tokio::signal::unix::{signal, SignalKind};

use crate::commands::{CliError, Output, EXIT_OK};

/// Descriptors: up to 512 connections, and what Tor opens. macOS starts programs with 256.
const OPEN_FILES: libc::rlim_t = 2048;

#[derive(Debug, Args)]
pub struct TorProxyArgs {
    /// Dossier privé du client Tor.
    #[arg(long, value_name = "DOSSIER")]
    pub state_dir: PathBuf,
    /// Fichier où écrire l'état (JSON).
    #[arg(long, value_name = "FICHIER")]
    pub status_file: PathBuf,
}

pub fn run(io: &Output<'_>, args: &TorProxyArgs) -> Result<i32, CliError> {
    if io.is_root {
        let message = "le client Tor ne se lance pas en root";
        return Err(CliError::Usage(message.to_owned()));
    }
    let listener = take_stdin()?;
    raise_file_limit();
    let runtime = Runtime::new()?;
    let done = runtime.block_on(serve(listener, args));
    // Tor's background tasks hold nothing that has to be cleaned.
    runtime.shutdown_timeout(Duration::from_secs(1));
    done.map(|()| EXIT_OK)
}

async fn serve(listener: TcpListener, args: &TorProxyArgs) -> Result<(), CliError> {
    let stop = CancellationToken::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::spawn({
        let stop = stop.clone();
        async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            stop.cancel();
        }
    });
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let publish = |status: &ProxyStatus| {
        // Not fatal (full disk): the daemon sees that the file gets old.
        if let Err(error) = write_status(&args.status_file, status) {
            let _ = writeln!(io::stderr(), "état non écrit : {error}");
        }
    };
    let config = TorConfig::public(&args.state_dir);
    proxy::run(&config, listener, publish, &stop)
        .await
        .map_err(|error| {
            CliError::Usage(match error {
                TransferError::Busy => "un autre client Tor utilise déjà ce dossier".to_owned(),
                error => error.to_string(),
            })
        })
}

/// The listening socket, out of descriptor 0, which becomes `/dev/null`: nothing else may read or inherit it.
fn take_stdin() -> Result<TcpListener, CliError> {
    let listener = check_listener(io::stdin().as_fd().try_clone_to_owned()?)?;
    let null = File::open("/dev/null")?;
    // SAFETY: both descriptors are open; no Rust object owns descriptor 0.
    if unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(listener)
}

fn check_listener(fd: OwnedFd) -> Result<TcpListener, CliError> {
    let mut listens: libc::c_int = 0;
    let mut size = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the descriptor is open, `listens` and `size` are valid for writes and `size` is the size of `listens`.
    let asked = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&raw mut listens).cast(),
            &mut size,
        )
    };
    let listener = TcpListener::from(fd);
    // `local_addr` fails for what is not an internet socket.
    let local = listener
        .local_addr()
        .is_ok_and(|address| address.ip().is_loopback());
    if asked != 0 || listens == 0 || !local {
        let message = "l'entrée standard doit être une socket TCP en écoute sur la boucle locale";
        return Err(CliError::Usage(message.to_owned()));
    }
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Best effort: with fewer descriptors, fewer connections fit.
fn raise_file_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for writes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let wanted = OPEN_FILES.min(limit.rlim_max);
    if limit.rlim_cur < wanted {
        limit.rlim_cur = wanted;
        // SAFETY: `limit` is a valid structure.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    }
}

/// Whoever reads the file sees the old state or the new one, never half of one.
fn write_status(path: &Path, status: &ProxyStatus) -> io::Result<()> {
    let folder = path.parent().unwrap_or(Path::new("/"));
    let mut file = tempfile::NamedTempFile::new_in(folder)?;
    serde_json::to_writer(&mut file, status)?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpStream, UdpSocket};
    use std::os::unix::net::UnixListener;

    #[test]
    fn only_a_local_listening_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let folder = tempfile::tempdir().unwrap();
        let refused: [OwnedFd; 5] = [
            client.into(),
            TcpListener::bind("0.0.0.0:0").unwrap().into(),
            UdpSocket::bind("127.0.0.1:0").unwrap().into(),
            UnixListener::bind(folder.path().join("s")).unwrap().into(),
            File::open("/dev/null").unwrap().into(),
        ];
        for fd in refused {
            assert!(matches!(check_listener(fd), Err(CliError::Usage(_))));
        }

        let taken = check_listener(listener.into()).unwrap();
        assert_eq!(taken.local_addr().unwrap(), address);
        taken.accept().unwrap();
        let empty = taken.accept().unwrap_err();
        assert_eq!(empty.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn status_replaces_the_file() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("status.json");
        let mut status = ProxyStatus {
            v: 1,
            pid: 42,
            updated: 1_800_000_000,
            percent: 15,
            ready: false,
            blocked: Some("Tor semble bloqué sur ce réseau".to_owned()),
        };
        for percent in [15, 40] {
            status.percent = percent;
            write_status(&path, &status).unwrap();
            let read: ProxyStatus = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(read, status);
        }
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 1);
    }
}
